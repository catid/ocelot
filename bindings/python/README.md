# PurrFEC Ocelot Python Bindings (`purrfec-ocelot` 2.1.0)

Self-contained zero-allocation Python bindings (`ocelot`) for **Ocelot** (`OCELOT_2.0` / `OCELOT_2.1`, all 80 C99 ABI exports), providing 1-RTT Packet-0 PinSketch + coded-cell streaming set reconciliation, one-way rateless Coupled Haar sync (`OCSY 1.0`), key-value and signed-multiset reconciliation (`ocelot_kv_*`), and sub-page block delta healing (`ocelot_page_*`).

## Install

```bash
pip install purrfec-ocelot
```

## Quick Start

```python
import struct
import ocelot

common = [0x1000_0000_0000_0000 + i for i in range(256)]
remote_keys = b"".join(struct.pack("<Q", k) for k in common + [0xAAAA_0001, 0xAAAA_0002])
local_keys = b"".join(struct.pack("<Q", k) for k in common + [0xBBBB_0001])

cfg = ocelot.StreamConfig(
    key_bytes=8,
    max_keys=1024,
    max_cells=256,
    max_diff=256,
    pinsketch_d32=True,
    session_id=b"\x42" + b"\x00" * 15,
)
with ocelot.StreamEncoder(cfg) as enc, ocelot.StreamDecoder(cfg) as dec:
    enc.ingest_batch(remote_keys)
    dec.ingest_local_batch(local_keys)
    pkt0 = enc.emit_cells(0, ocelot.OCELOT_STREAM_PACKET0_CELLS)
    dec.ingest_frame(pkt0)
    prog = dec.poll(0xFFFFFFFF, True)
    assert prog.is_verified and prog.remote_count == 2 and prog.local_count == 1
    rem_diff, loc_diff = dec.extract_diff()
```

See the [Ocelot repository](https://github.com/catid/ocelot) and [PurrFEC suite overview](https://purrfec.com) for wire formats, benchmarks, and mathematical documentation.
