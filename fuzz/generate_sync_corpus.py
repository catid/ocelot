#!/usr/bin/env python3
"""Deterministic corpus generator for Wave 2 OCSY 1.0 fuzzers (20 sync_gold_*.bin seeds)."""
import hashlib
import pathlib
import struct

CORPUS_DIR = pathlib.Path(__file__).resolve().parent / "corpus"


def make_seed(idx: int) -> bytes:
    # Byte 0 of fuzz_ocelot_wire_and_api: bit 7 == 1 selects fuzz_ocelot_sync_path!
    b0 = 0x80 | (idx & 0x7F)
    # sel: bits 0..1 -> kb (8/16/32), bits 2..3 -> mode (owned/borrowed/stateless),
    #      bit 5 -> large_tier (>1024 max_diff), bit 6 -> deep_count
    kb_idx = idx % 3
    mode = (idx // 3) % 3
    large = 0x20 if (idx >= 10) else 0x00
    deep = 0x40 if (idx % 2 == 1) else 0x00
    sel = (kb_idx & 0x3) | ((mode & 0x3) << 2) | large | deep
    # fl_byte: bit 0 -> G24, bit 4 -> exporter32, bit 5 -> 2T MT, bit 6 -> merge_partial
    fl = 0
    if idx % 4 == 1:
        fl |= 0x01  # G24
    if idx % 5 == 0:
        fl |= 0x10  # 32 B channel_exporter
    if idx % 3 == 2:
        fl |= 0x20  # 2T MT
    if idx in (6, 13, 19):
        fl |= 0x40  # merge_partial

    max_d_off = struct.pack("<H", (idx * 73) % 1200) if large else (bytes([(idx * 29) % 180]) if deep else bytes([(idx * 7) % 48]))
    mtu_raw = struct.pack("<H", 512 + (idx * 47) % 1000)
    sid = hashlib.sha256(f"ocelot-wave2-sid-{idx}".encode()).digest()[:16]
    exp = hashlib.sha256(f"ocelot-wave2-exp-{idx}".encode()).digest() if (fl & 0x10) else b""
    plan = 0x00  # clean_exchange == True so OCELOT_FUZZ_REQUIRE_GOLD_SEED=1 verifies exact solve!
    n_sh = bytes([(idx * 19) % 80])
    d_tot = bytes([(idx * 11) % 64])
    d_r = bytes([(idx * 5) % 64])
    entropy = hashlib.sha512(f"ocelot-wave2-keys-{idx}".encode()).digest()
    return bytes([b0, sel, fl]) + max_d_off + mtu_raw + sid + exp + bytes([plan]) + n_sh + d_tot + d_r + entropy


def main() -> int:
    CORPUS_DIR.mkdir(parents=True, exist_ok=True)
    for old in CORPUS_DIR.glob("sync_gold_*.bin"):
        old.unlink()
    for idx in range(20):
        out = CORPUS_DIR / f"sync_gold_{idx:02d}.bin"
        out.write_bytes(make_seed(idx))
    print(f"Generated 20 deterministic seeds in {CORPUS_DIR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
