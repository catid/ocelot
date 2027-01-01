# Ocelot for Python

A has the IDs 1, 2 and 5. B has 1 and 3. Which keys should B add and remove to match A?

The answer fits in a **90-byte frame** for this example. The two peers agree on a session and encode every ID as eight bytes. B receives two coded cells, cancels the shared ID and verifies the difference.

## How do I install it?

The distribution is `purrfec-ocelot`. Import it as `ocelot`. Use Python 3.9 or newer in a virtual environment.

```bash
python3 -m pip install purrfec-ocelot
```

To build from a checkout, run `python3 -m pip install ./bindings/python` from the repository root. A source build needs Python development headers and C and C++20 compilers. The wheel includes the native library and the `_py_mt` extension.

## How do I recover the IDs?

Run this from a directory outside `bindings/python` so Python imports the installed package.

```python
import struct
import ocelot

cfg = ocelot.StreamConfig(
    key_bytes=8, max_keys=8, max_cells=16, max_diff=8,
    session_id=b"\x01" + bytes(15),
)

with ocelot.StreamEncoder(cfg) as sender, ocelot.StreamDecoder(cfg) as receiver:
    sender.ingest_batch(struct.pack("<3Q", 1, 2, 5))
    receiver.ingest_local_batch(struct.pack("<2Q", 1, 3))

    frame = sender.emit_cells(0, 2)
    receiver.ingest_frame(frame)
    progress = receiver.poll(force_attempt=True)
    if not progress.is_verified:
        raise RuntimeError(progress.kind)

    add, remove = receiver.extract_diff()

print(len(frame), struct.unpack("<2Q", add), struct.unpack("<Q", remove))
```

The output is `90 (2, 5) (3,)`. The two byte strings contain whole keys in unsigned bytewise order. Both peers must agree on the encoding, here little-endian integers as specified by `<`.

The fixed session is for this local example. For live traffic, use a fresh 16-byte `session_id` and supply `exporter` with 32 bytes of key material from an authenticated channel.

### How do I handle an unknown difference count?

Start at cell zero. A `StreamConfig` with `max_cells=0` selects an automatic limit. Resolve the limit before splitting the stream into ranges.

```python
limit = cfg.max_cells or ocelot.stream_auto_max_cells(cfg.max_diff, cfg.schedule)
```

When `progress.kind` is `ocelot.ProgressKind.NEED_INPUT`, send another range with `start + count <= limit`. For `MORE_WORK`, poll again. Read the answer only after `progress.is_verified`.

For a small gap on four- or eight-byte keys, set `pinsketch_d32=True` on both peers and provision the receiver to retain its local keys. Sending the first 16 default cells then costs 640 bytes. [The demo](https://github.com/catid/ocelot/blob/main/bindings/python/demo.py) exercises this case and a one-way exchange.

A failed native call raises `ocelot.OcelotError`. Its `code` can be compared with `ocelot.Status` members. Handle an exhausted budget or a failed check before changing the local collection.

## Which calls copy data?

| Stream or sync operation | What you receive |
| --- | --- |
| `emit_cells` or `emit_frame` | A new `bytes` object |
| `emit_cells_into` or `emit_frame_into` | Number of bytes written into your buffer |
| `diff_view()` | A `DiffView` containing **copies** of both lists as immutable `bytes`, plus counts and key width |
| `extract_diff()` | The two copied byte strings |
| `extract_diff_into` | Two **key counts** after writing to your two buffers |

Pass C-contiguous buffers. Output buffers must be writable. A configured `key_bytes=0` selects eight-byte keys. After verification, use the resolved width to allocate both buffers while the receiver is still open.

```python
width = cfg.effective_key_bytes()
remote = bytearray(progress.remote_count * width)
local = bytearray(progress.local_count * width)
remote_count, local_count = receiver.extract_diff_into(remote, local)
```

Stream and sync accept `num_threads=` and optional reusable `MtScratch`. The native extension releases the GIL around computation, so keep input buffers unchanged while a call runs. Use context managers to close handles and create fresh handles in child processes.

## What if the data is different?

| Task | Python entry point |
| --- | --- |
| One-way snapshot | `SyncConfig.authenticated`, `SyncEncoder` and `SyncDecoder`. Feed intact frames in sequence and call `poll()`. |
| Key-value map | `KvConfig` with `KvMode.MAP`. Pass `values`, `value_offsets` and `value_lengths` for packed variable-length data. Read `KvDecoder.entries()` after verification. |
| Signed counts | `KvMode.MULTISET` with `KvValueKind.FIXED` and zero value width. Pass `multiplicities` and read `delta_multiplicity`. |
| Page images | `PageSync.ingest_pages` takes page numbers and consecutive page bytes. Pass `replica_pages` to `apply` for mutations. Inspect `PageResult.actions` and `needs_full_fetch`. An `OcelotError` with `Status.NEED_MORE` calls for more sketch cells. |

For sync with `Orientation.MEMBER_INDEX`, use `Storage.NONE` on the sender. On the receiver, choose `Storage.OWNED_INDEX` with a positive `max_keys` or `Storage.SORTED_VIEW` and call `set_sorted_local` with immutable `bytes` containing strictly increasing unique keys. The binding pins that object.

To avoid retaining membership, use `Orientation.MOD4` and `Storage.NONE` on both peers. The receiver still ingests its keys. Use `SyncConfig.public` only when you deliberately want public session keys.

<details>
<summary>How do I tell an updated value from an insert?</summary>

A key present on both sides with different bytes produces one `MUTATE` entry. This example uses six-byte fixed values and explicitly selects public session keys for the local test.

```python
import ocelot

cfg = ocelot.KvConfig(
    key_bytes=8, value_kind=ocelot.KvValueKind.FIXED, value_slot_bytes=6,
    max_records=8, max_diff=8, max_cells=16, session_id=b"\x01" * 16,
    flags=ocelot.OCELOT_KV_FLAG_PUBLIC_SESSION,
)
key = (2).to_bytes(8, "little")
with ocelot.KvEncoder(cfg) as sender, ocelot.KvDecoder(cfg) as receiver:
    sender.ingest_batch(key, values=b"orange")
    receiver.ingest_local_batch(key, values=b"yellow")
    receiver.ingest_frame(sender.emit_cells(0, 16))
    progress = receiver.poll()
    if not progress.is_verified:
        raise RuntimeError(progress.kind)
    change, = receiver.entries()
    print(change.op.name, change.value)
```

The output is `MUTATE b'orange'`. With `KvValueKind.VARLEN`, a value larger than the configured inline width produces an oversize operation. Use its length and `remote_digest128` when fetching the bytes from the same snapshot.

</details>

<details>
<summary>How do I test the installed wheel from a checkout?</summary>

From the repository root, run the following after installing the package. Linux tests also use `nm` and `objdump`.

```bash
python3 -m pip install pytest
python3 -m pytest -o pythonpath= bindings/python/tests
python3 -O -m pytest -o pythonpath= bindings/python/tests
python3 -I bindings/python/demo.py
```

The empty `pythonpath` override keeps [pytest's local configuration](https://github.com/catid/ocelot/blob/main/bindings/python/pyproject.toml) from selecting the unbuilt package directory. `-I` gives the demo the same isolation from that directory. The tests include [the shared sync cases](https://github.com/catid/ocelot/blob/main/tests/vectors/ocsy_4lang_kats.txt).

</details>

[Python API](https://github.com/catid/ocelot/blob/main/bindings/python/ocelot/__init__.py) · [More examples](https://github.com/catid/ocelot/blob/main/bindings/python/tests/test_ocelot.py) · [Protocol and limits](https://github.com/catid/ocelot/blob/main/docs/USAGE.md) · [How it works](https://github.com/catid/ocelot/blob/main/codec_details.md)
