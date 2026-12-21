"""Minimal Python demo exercising ocelot_stream_* and ocelot_sync_* (OCELOT_1.0)."""
import struct
import ocelot


def u64s_to_bytes(vals):
    return b"".join(struct.pack("<Q", v) for v in vals)


def main() -> None:
    print(f"Ocelot Python demo (ABI v{ocelot.api_version()}, active ISA={ocelot.active_isa().name})")
    common = [(0x1000000000000000 + i * 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF for i in range(1000)]
    rem_keys = u64s_to_bytes(common + [0xAAAA000000000001 + i for i in range(6)])
    loc_keys = u64s_to_bytes(common + [0xBBBB000000000001 + i for i in range(4)])

    # 1. 1-RTT Packet-0 PinSketch + 4T encoder
    scfg = ocelot.StreamConfig(
        key_bytes=8,
        cell_kind=ocelot.CellKind.PAIR3,
        max_keys=2048,
        max_cells=512,
        max_diff=512,
        pinsketch_d32=True,
        session_id=b"\x42" + b"\x00" * 15,
    )
    with ocelot.StreamEncoder(scfg, num_threads=4) as enc, ocelot.StreamDecoder(scfg) as dec:
        enc.ingest_batch(rem_keys)
        dec.ingest_local_batch(loc_keys)
        pkt0 = enc.emit_cells(0, ocelot.OCELOT_STREAM_PACKET0_CELLS)
        dec.ingest_frame(pkt0)
        prog = dec.poll(0xFFFFFFFF, True)
        if not prog.is_verified:
            raise RuntimeError(f"Expected verified Packet-0, got {prog}")
        print(f"  [1-RTT Packet-0] |A\\B|={prog.remote_count}, |B\\A|={prog.local_count} in {len(pkt0)} wire bytes")

    # 2. One-way rateless OCSY 1.0
    sync_cfg = ocelot.SyncConfig.authenticated(
        key_bytes=8,
        orientation=ocelot.Orientation.MOD4,
        storage=ocelot.Storage.NONE,
        max_diff=64,
        session_id=b"\x77" + b"\x00" * 15,
        exporter=b"\xA5" * 32,
        mtu_bytes=1200,
    )
    with ocelot.SyncEncoder(sync_cfg, num_threads=4) as senc, ocelot.SyncDecoder(sync_cfg) as sdec:
        senc.ingest_batch(rem_keys)
        sdec.ingest_local_batch(loc_keys)
        mtu = bytearray(sync_cfg.effective_mtu_bytes())
        total_wire = 0
        while True:
            n = senc.emit_frame_into(mtu)
            total_wire += n
            sdec.ingest_frame(memoryview(mtu)[:n])
            prog = sdec.poll()
            if prog.is_verified:
                break
        rem, loc = sdec.extract_diff()
        print(f"  [Rateless OCSY 1.0] |A\\B|={len(rem)//8}, |B\\A|={len(loc)//8} in {total_wire} wire bytes")


if __name__ == "__main__":
    main()
