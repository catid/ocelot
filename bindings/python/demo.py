#!/usr/bin/env python3
"""Runnable P2P set-reconciliation demo using ocelot Python bindings."""
import struct
import ocelot


def pack_u64s(vals):
    return b"".join(struct.pack("<Q", v) for v in vals)


def main():
    print(f"Ocelot Python demo (ABI v{ocelot.api_version()}, active ISA={int(ocelot.active_isa())})")
    shared = [(0x1000 + i * 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF for i in range(1000)]
    only_a = [0xAAAA000000000001 + i for i in range(6)]
    only_b = [0xBBBB000000000001 + i for i in range(4)]

    # 1. 1-RTT Packet-0 streaming reconciliation (`ocelot_stream_*`)
    stream_cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=2048,
        max_cells=512,
        max_diff=512,
        flags=ocelot.OCELOT_STREAM_FLAG_PINSKETCH_D32 | ocelot.OCELOT_STREAM_FLAG_PRF_AES128_MMO,
        session_id=b"\x42" * 16,
    )

    with ocelot.StreamEncoder(stream_cfg) as enc, ocelot.StreamDecoder(stream_cfg) as dec:
        enc.ingest_batch_mt(pack_u64s(shared + only_a), num_threads=4)
        dec.ingest_local_batch(pack_u64s(shared + only_b))
        pkt0 = enc.emit_packet0()
        dec.ingest_remote_frame(pkt0)
        if dec.try_packet0() != ocelot.DecodeProgress.SOLVED:
            raise RuntimeError("Packet-0 solve failed")
        diff = dec.extract_diff()
        print(
            f"  [1-RTT Packet-0] |A\\B|={len(diff.remote_keys())}, "
            f"|B\\A|={len(diff.local_keys())} in {len(pkt0)} wire bytes"
        )

    # 2. One-way rateless reconciliation (`ocelot_sync_*`, `OCSY` 1.0) with reusable buffers
    sync_cfg = ocelot.SyncConfig(
        key_bytes=8,
        max_keys=2048,
        max_diff=32,
        mtu_bytes=1200,
        session_id=b"\x42" * 16,
    )
    frame_buf = bytearray(sync_cfg.frame_bytes_bound())
    rem_out = bytearray(16 * 8)
    loc_out = bytearray(16 * 8)

    with ocelot.SyncEncoder(sync_cfg) as sync_enc, ocelot.SyncDecoder(sync_cfg) as sync_dec:
        sync_enc.ingest_batch_mt(pack_u64s(shared + only_a), num_threads=4)
        sync_dec.ingest_local_batch_mt(pack_u64s(shared + only_b), num_threads=4)
        wire_bytes = 0
        solved = False
        for _ in range(32):
            n = sync_enc.emit_frame_into(frame_buf)
            wire_bytes += n
            sync_dec.ingest_frame(memoryview(frame_buf)[:n])
            if sync_dec.decode_mt(num_threads=4) == ocelot.DecodeProgress.SOLVED:
                solved = True
                break
        if not solved:
            raise RuntimeError("Rateless OCSY solve failed")
        rem_n, loc_n = sync_dec.diff_counts()
        sync_dec.extract_diff_into(
            memoryview(rem_out)[: rem_n * 8],
            memoryview(loc_out)[: loc_n * 8],
        )
        print(
            f"  [Rateless OCSY 1.0] |A\\B|={rem_n}, "
            f"|B\\A|={loc_n} in {wire_bytes} wire bytes"
        )


if __name__ == "__main__":
    main()
