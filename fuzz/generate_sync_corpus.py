#!/usr/bin/env python3
"""Deterministic corpus generator for OCSY 1.0 fuzzers:
  1. fuzz/corpus/sync_gold_00..19.bin (20 API/wire control seeds, incl. max_diff=100000 & mtu=8192 boundary configs)
  2. fuzz/corpus_sync/ocsy_frame_00..19.bin (20 serialized multi-frame OCSY wire exchanges for fuzz_ocelot_sync)
"""
from __future__ import annotations

import argparse
import ctypes
import hashlib
import pathlib
import struct
import subprocess
import tempfile

FUZZ_DIR = pathlib.Path(__file__).resolve().parent
REPO_ROOT = FUZZ_DIR.parent
CORPUS_API_DIR = FUZZ_DIR / "corpus"
CORPUS_SYNC_DIR = FUZZ_DIR / "corpus_sync"


class OcelotSyncConfig(ctypes.Structure):
    _fields_ = [
        ("struct_bytes", ctypes.c_uint32),
        ("api_version", ctypes.c_uint32),
        ("profile", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
        ("isa_override", ctypes.c_uint32),
        ("key_bytes", ctypes.c_uint32),
        ("max_keys", ctypes.c_uint32),
        ("max_diff", ctypes.c_uint32),
        ("exporter_bytes", ctypes.c_uint32),
        ("mtu_bytes", ctypes.c_uint32),
        ("session_id", ctypes.c_uint8 * 16),
        ("channel_exporter", ctypes.c_uint8 * 32),
        ("reserved", ctypes.c_uint8 * 40),
    ]


def make_api_seed(idx: int) -> bytes:
    b0 = 0x80 | (idx & 0x7F)
    kb_idx = idx % 3
    mode = (idx // 3) % 3
    max_bounds = idx >= 18  # Seeds 18 & 19 exercise max_diff=100000 & mtu_bytes=8192 boundary!
    large = 0x20 if (10 <= idx < 18) else 0x00
    deep = 0x40 if (idx < 10 and idx % 2 == 1) else 0x00
    sel = (kb_idx & 0x3) | ((mode & 0x3) << 2) | large | deep
    fl = (
        (0x01 if (idx % 2 == 1) else 0x00)
        | (0x10 if (idx % 4 == 0) else 0x00)
        | (0x20 if (idx % 3 == 0) else 0x00)
        | (0x40 if max_bounds else 0x00)
    )
    if max_bounds or large:
        max_d_off = struct.pack("<H", (idx * 37) % 1000)
    else:
        max_d_off = bytes([(idx * 7) % 48])
    mtu_raw = struct.pack("<H", 512 + (idx * 47) % 1000)
    sid = hashlib.sha256(f"ocelot-ocsy-sid-{idx}".encode()).digest()[:16]
    exp = hashlib.sha256(f"ocelot-ocsy-exp-{idx}".encode()).digest() if (fl & 0x10) else b""
    plan = 0x00  # clean_exchange == True so OCELOT_FUZZ_REQUIRE_GOLD_SEED=1 verifies exact solve!
    n_sh = bytes([(idx * 19) % 80])
    d_tot = bytes([(idx * 11) % 64])
    d_r = bytes([(idx * 5) % 64])
    entropy = hashlib.sha512(f"ocelot-ocsy-keys-{idx}".encode()).digest()
    return bytes([b0, sel, fl]) + max_d_off + mtu_raw + sid + exp + bytes([plan]) + n_sh + d_tot + d_r + entropy


def _load_or_build_shared_lib(explicit_lib: pathlib.Path | None) -> tuple[ctypes.CDLL, tempfile.TemporaryDirectory | None]:
    if explicit_lib is not None and explicit_lib.is_file():
        return ctypes.CDLL(str(explicit_lib)), None
    for cand in (
        REPO_ROOT / "build" / "libocelot.so",
        REPO_ROOT / "bindings" / "python" / "ocelot" / "libocelot_native.so",
    ):
        if cand.is_file():
            return ctypes.CDLL(str(cand)), None
    td = tempfile.TemporaryDirectory()
    bdir = pathlib.Path(td.name) / "b"
    subprocess.run(
        ["cmake", "-S", str(REPO_ROOT), "-B", str(bdir), "-G", "Ninja", "-DCMAKE_BUILD_TYPE=Release", "-DOCELOT_BUILD_TESTS=OFF"],
        check=True,
    )
    subprocess.run(["cmake", "--build", str(bdir), "--target", "ocelot_shared", "-j"], check=True)
    so = next(p for p in bdir.glob("libocelot.so*") if p.is_file() and not p.is_symlink())
    return ctypes.CDLL(str(so)), td


def make_dedicated_sync_seeds(lib: ctypes.CDLL) -> list[bytes]:
    lib.ocelot_sync_config_init.argtypes = [ctypes.POINTER(OcelotSyncConfig), ctypes.c_size_t]
    lib.ocelot_sync_config_init.restype = ctypes.c_int
    lib.ocelot_sync_encoder_workspace_bytes.argtypes = [ctypes.POINTER(OcelotSyncConfig), ctypes.POINTER(ctypes.c_size_t)]
    lib.ocelot_sync_encoder_workspace_bytes.restype = ctypes.c_int
    lib.ocelot_sync_decoder_workspace_bytes.argtypes = [ctypes.POINTER(OcelotSyncConfig), ctypes.POINTER(ctypes.c_size_t)]
    lib.ocelot_sync_decoder_workspace_bytes.restype = ctypes.c_int
    lib.ocelot_sync_frame_bytes_bound.argtypes = [ctypes.POINTER(OcelotSyncConfig), ctypes.POINTER(ctypes.c_size_t)]
    lib.ocelot_sync_frame_bytes_bound.restype = ctypes.c_int
    lib.ocelot_sync_encoder_init.argtypes = [ctypes.POINTER(OcelotSyncConfig), ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_void_p)]
    lib.ocelot_sync_encoder_init.restype = ctypes.c_int
    lib.ocelot_sync_decoder_init.argtypes = [ctypes.POINTER(OcelotSyncConfig), ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_void_p)]
    lib.ocelot_sync_decoder_init.restype = ctypes.c_int
    lib.ocelot_sync_encoder_ingest_batch.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
    lib.ocelot_sync_encoder_ingest_batch.restype = ctypes.c_int
    lib.ocelot_sync_decoder_ingest_local_batch.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
    lib.ocelot_sync_decoder_ingest_local_batch.restype = ctypes.c_int
    lib.ocelot_sync_encoder_emit_frame.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
    lib.ocelot_sync_encoder_emit_frame.restype = ctypes.c_int
    lib.ocelot_sync_decoder_ingest_frame.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
    lib.ocelot_sync_decoder_ingest_frame.restype = ctypes.c_int
    lib.ocelot_sync_decoder_decode.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
    lib.ocelot_sync_decoder_decode.restype = ctypes.c_int

    kbs = [8, 16, 32]
    seeds: list[bytes] = []
    for idx in range(20):
        kb_idx = idx % 3
        mode = (idx // 3) % 3
        use_g24 = (idx % 2) == 1
        use_mt = (idx % 3) == 0
        ctl0 = (kb_idx % 3) | ((mode & 0x3) << 2) | (0x20 if use_g24 else 0x00) | (0x40 if use_mt else 0x00)
        ctl1 = (32 + idx * 9) % 240
        n_loc = idx % 8
        mtu_step = (idx % 14) + 1  # mtu = 96 + step * 64 in [160..992] <= 2047 (fits 11-bit length prefix!)
        ctl2 = (mtu_step & 0x0F) | ((n_loc & 0x07) << 4)

        cfg = OcelotSyncConfig()
        if not (lib.ocelot_sync_config_init(ctypes.byref(cfg), ctypes.sizeof(cfg)) == 0):
            raise RuntimeError('check failed: lib.ocelot_sync_config_init(ctypes.byref(cfg), ctypes.sizeof(cfg)) == 0')
        cfg.key_bytes = kbs[ctl0 % 3]
        cfg.max_keys = 0 if mode == 2 else 64
        cfg.max_diff = 16 + (ctl1 % 240)
        cfg.mtu_bytes = 96 + ((ctl2 & 15) * 64)
        cfg.flags = (0x00000002 if (ctl0 & 0x20) else 0) | (0x00000100 if mode == 1 else 0)

        kb = cfg.key_bytes
        loc_bytes = b"".join(bytes([i + 1]) * kb for i in range(n_loc))
        # Shared subset of local keys + remote-only keys (ensuring multi-frame exchanges too!)
        n_sh = n_loc // 2
        d_rem = 2 + (idx * 3) % min(40, cfg.max_diff - n_loc)
        rem_list = [bytes([i + 1]) * kb for i in range(n_sh)]
        for r in range(d_rem):
            h = hashlib.sha256(f"rem-{idx}-{r}".encode()).digest()[:kb]
            if h not in rem_list and h not in [bytes([i + 1]) * kb for i in range(n_loc)]:
                rem_list.append(h)
        rem_bytes = b"".join(rem_list)

        ews = ctypes.c_size_t()
        dws = ctypes.c_size_t()
        fb = ctypes.c_size_t()
        if not (lib.ocelot_sync_encoder_workspace_bytes(ctypes.byref(cfg), ctypes.byref(ews)) == 0):
            raise RuntimeError('check failed: lib.ocelot_sync_encoder_workspace_bytes(ctypes.byref(cfg), ctypes.byref(ews)) == 0')
        if not (lib.ocelot_sync_decoder_workspace_bytes(ctypes.byref(cfg), ctypes.byref(dws)) == 0):
            raise RuntimeError('check failed: lib.ocelot_sync_decoder_workspace_bytes(ctypes.byref(cfg), ctypes.byref(dws)) == 0')
        if not (lib.ocelot_sync_frame_bytes_bound(ctypes.byref(cfg), ctypes.byref(fb)) == 0):
            raise RuntimeError('check failed: lib.ocelot_sync_frame_bytes_bound(ctypes.byref(cfg), ctypes.byref(fb)) == 0')

        ebuf = (ctypes.c_uint8 * (ews.value + 64))()
        dbuf = (ctypes.c_uint8 * (dws.value + 64))()
        eaddr = (ctypes.addressof(ebuf) + 63) & ~63
        daddr = (ctypes.addressof(dbuf) + 63) & ~63
        enc = ctypes.c_void_p()
        dec = ctypes.c_void_p()
        if not (lib.ocelot_sync_encoder_init(ctypes.byref(cfg), eaddr, ews.value, ctypes.byref(enc)) == 0):
            raise RuntimeError('check failed: lib.ocelot_sync_encoder_init(ctypes.byref(cfg), eaddr, ews.value, ctypes.byref(enc)) == 0')
        if not (lib.ocelot_sync_decoder_init(ctypes.byref(cfg), daddr, dws.value, ctypes.byref(dec)) == 0):
            raise RuntimeError('check failed: lib.ocelot_sync_decoder_init(ctypes.byref(cfg), daddr, dws.value, ctypes.byref(dec)) == 0')

        rem_arr = (ctypes.c_uint8 * len(rem_bytes)).from_buffer_copy(rem_bytes)
        loc_arr = (ctypes.c_uint8 * len(loc_bytes)).from_buffer_copy(loc_bytes)
        if not (lib.ocelot_sync_encoder_ingest_batch(enc, rem_arr if rem_bytes else None, len(rem_list)) == 0):
            raise RuntimeError('check failed: lib.ocelot_sync_encoder_ingest_batch(enc, rem_arr if rem_bytes else None, len(rem_list)) == 0')
        if not (lib.ocelot_sync_decoder_ingest_local_batch(dec, loc_arr if loc_bytes else None, n_loc) == 0):
            raise RuntimeError('check failed: lib.ocelot_sync_decoder_ingest_local_batch(dec, loc_arr if loc_bytes else None, n_loc) == 0')

        fbuf = (ctypes.c_uint8 * fb.value)()
        out = bytearray([ctl0, ctl1, ctl2])
        solved = False
        for _step in range(32):
            flen = ctypes.c_size_t()
            if not (lib.ocelot_sync_encoder_emit_frame(enc, fbuf, fb.value, ctypes.byref(flen)) == 0):
                raise RuntimeError('check failed: lib.ocelot_sync_encoder_emit_frame(enc, fbuf, fb.value, ctypes.byref(flen)) == 0')
            if not (flen.value <= 2047):
                raise RuntimeError('check failed: flen.value <= 2047')
            raw_f = bytes(fbuf[: flen.value])
            out.extend(struct.pack("<H", flen.value))
            out.extend(raw_f)
            if not (lib.ocelot_sync_decoder_ingest_frame(dec, fbuf, flen.value) == 0):
                raise RuntimeError('check failed: lib.ocelot_sync_decoder_ingest_frame(dec, fbuf, flen.value) == 0')
            st = lib.ocelot_sync_decoder_decode(
                dec,
                (loc_arr if loc_bytes else ctypes.cast(1, ctypes.c_void_p)) if mode == 1 else None,
                n_loc if mode == 1 else 0,
            )
            if st == 0:
                solved = True
                break
        if not (solved):
            raise RuntimeError(f"seed {idx} did not solve within 32 frames")
        seeds.append(bytes(out))
    return seeds


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--shared-lib", type=pathlib.Path, default=None)
    args = ap.parse_args()

    CORPUS_API_DIR.mkdir(parents=True, exist_ok=True)
    for old in CORPUS_API_DIR.glob("sync_gold_*.bin"):
        old.unlink()
    for idx in range(20):
        (CORPUS_API_DIR / f"sync_gold_{idx:02d}.bin").write_bytes(make_api_seed(idx))

    lib, td = _load_or_build_shared_lib(args.shared_lib)
    try:
        CORPUS_SYNC_DIR.mkdir(parents=True, exist_ok=True)
        for old in CORPUS_SYNC_DIR.glob("ocsy_frame_*.bin"):
            old.unlink()
        for idx, blob in enumerate(make_dedicated_sync_seeds(lib)):
            (CORPUS_SYNC_DIR / f"ocsy_frame_{idx:02d}.bin").write_bytes(blob)
    finally:
        if td is not None:
            td.cleanup()

    print(f"Generated 20 API seeds in {CORPUS_API_DIR} and 20 OCSY multi-frame seeds in {CORPUS_SYNC_DIR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
