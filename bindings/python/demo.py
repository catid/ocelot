#!/usr/bin/env python3
"""Runnable P2P set-reconciliation demo using ocelot Python bindings."""
import struct
import ocelot


def pack_u64s(vals):
    return b"".join(struct.pack("<Q", v) for v in vals)


def main() -> None:
    print(f"Ocelot Python demo (ABI v{ocelot.api_version()}, active ISA={ocelot.active_isa().name})")
    shared = [(0x1000000000000000 + i * 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF for i in range(1000)]
    only_a = [0xAAAA000000000001 + i for i in range(6)]
    only_b = [0xBBBB000000000001 + i for i in range(4)]

    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=2048,
        max_cells=512,
        max_diff=512,
        flags=ocelot.OCELOT_STREAM_FLAG_PINSKETCH_D32 | ocelot.OCELOT_STREAM_FLAG_PRF_AES128_MMO,
        session_id=b"\x42" * 16,
    )

    with ocelot.StreamEncoder(cfg) as enc, ocelot.StreamDecoder(cfg) as dec:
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


if __name__ == "__main__":
    main()
