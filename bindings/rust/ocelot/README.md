# Ocelot for Rust applications

A has IDs 1, 2 and 5. B has 1 and 3. How can B learn which IDs to add and remove?

**For these inputs, two coded cells suffice.** The shared ID cancels and the decoder verifies the result. The frame is 90 bytes, including a 48-byte header.

## How do I run it?

In your application, add the package with `cargo add purrfec-ocelot` or [use a local checkout](https://github.com/catid/ocelot/blob/main/bindings/rust/README.md#how-do-i-use-the-checkout-in-another-project). The default build needs a C++20 compiler and an archiver. Save this as `src/main.rs` and run `cargo run --release`.

```rust
use purrfec_ocelot::{StreamConfig, StreamDecoder, StreamEncoder};

fn main() -> purrfec_ocelot::Result<()> {
    let mut session = [0; 16];
    session[0] = 1;
    let cfg = StreamConfig::new(8, 8, 16, 8)?.with_session_id(session);
    let mut sender = StreamEncoder::new(cfg)?;
    let mut receiver = StreamDecoder::new(cfg)?;

    let a = [1_u64, 2, 5].map(u64::to_le_bytes);
    let b = [1_u64, 3].map(u64::to_le_bytes);
    sender.ingest_batch(&a.concat())?;
    receiver.ingest_local_batch(&b.concat())?;

    let mut frame = [0; 90];
    let used = sender.emit_cells(0, 2, &mut frame)?;
    receiver.ingest_frame(&frame[..used])?;
    assert!(receiver.poll(u32::MAX, true)?.is_verified());

    let diff = receiver.diff_view()?;
    assert_eq!(diff.remote_only.as_bytes(), [2_u64, 5].map(u64::to_le_bytes).concat());
    assert_eq!(diff.local_only.as_bytes(), 3_u64.to_le_bytes());
    println!("Add 2 and 5, remove 3 ({used} bytes)");
    Ok(())
}
```

`StreamConfig::new` takes the key width in bytes, maximum retained keys, maximum cells and maximum differences. The example fixes the session for reproducibility. For a live exchange, agree on a fresh session ID and use `with_exporter` with 32 bytes from your authenticated channel.

### What if two cells aren't enough?

Ask `cfg.plan(1)?.frame_bytes(start, count)?` for the size of each frame. Begin at cell zero. Advance by the number of cells you actually sent.

| Result of polling | What to do |
| --- | --- |
| `Progress::NeedInput` | Send the next range within the configured capacity. |
| `Progress::MoreWork` | Poll again with a work budget. |
| `Progress::Verified { .. }` | Read `diff_view()` or copy the result. |
| `Err(err)` | Handle the error. Stop at the configured limits. |

Keys are packed consecutively and sorted in the output by unsigned bytes. Little-endian integer encoding works if both peers use it, though sorting by bytes can differ from sorting by integer value.

## What can I reuse?

`StreamEncoder::new` and `StreamDecoder::new` own aligned workspaces. Choose `with_threads` to add a worker pool or `with_scratch` to borrow an existing `MtScratch` across repeated stream or sync sessions. Finish using a borrowed result before mutating its decoder.

| Operation | Storage |
| --- | --- |
| `emit_cells` (stream), `emit_frame_into` (sync) | Write into your byte slice and return its used length |
| `diff_view()` | Borrow sorted `remote_only` and `local_only` from the decoder |
| `extract_diff_into` | Copy into two caller buffers |
| `extract_diff()`, `emit_frame` (sync) | Allocate owned output |

Handles can move between threads. Serialize access to each handle. The [longer example](https://github.com/catid/ocelot/blob/main/bindings/rust/ocelot/examples/p2p_reconcile.rs) shows how to run the codec with four workers.

## Which handle fits my data?

| Data | Types and decisions |
| --- | --- |
| Changing set | `StreamEncoder` and `StreamDecoder`. The encoder supports `add_key` and `remove_key`. |
| One-way set snapshot | `SyncEncoder` and `SyncDecoder`. Feed frames in order, then use `poll()` without a budget argument. |
| Key-value map | `KvEncoder` and `KvDecoder` take a `KvConfig` by reference. Use `KvBatch`, then `entries()` after verification. Fetch values reported as oversize. |
| Signed counts | Use `KvMode::Multiset`, `KvValueKind::Fixed`, zero value width and `KvBatch::multiplicities`. |
| Page images | `PageSync` supports `PageMode::Patch1Rtt` and `PageMode::Oneway0Rtt`. Inspect `PageResult::actions` and fetch any pages marked `NeedsFullFetch`. |

<details>
<summary>How does one-way sync decide which peer owns each ID?</summary>

Start with `SyncConfig::authenticated`. Select `Orientation::MemberIndex` on both sides and `Storage::None` at the sender. At B, choose `Storage::OwnedIndex` with a positive capacity or `Storage::SortedView` and call `set_sorted_local` with strictly increasing, unique keys.

The sorted slice stays borrowed by the decoder. To operate without retained keys, choose `Orientation::Mod4` and `Storage::None` on both peers and call `ingest_local_batch` at B. The extra orientation bits travel with the sketch.

</details>

[Crate source](https://github.com/catid/ocelot/blob/main/bindings/rust/ocelot/src/lib.rs) · [Integration tests](https://github.com/catid/ocelot/blob/main/bindings/rust/ocelot/tests/integration.rs) · [Worked example and algorithms](https://github.com/catid/ocelot/blob/main/codec_details.md) · [Limits and session setup](https://github.com/catid/ocelot/blob/main/docs/USAGE.md)
