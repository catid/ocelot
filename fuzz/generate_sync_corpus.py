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
        ("key_bytes", ctypes.c_uint8),
        ("orientation", ctypes.c_uint8),
        ("storage", ctypes.c_uint8),
        ("head_moments", ctypes.c_uint8),
        ("isa", ctypes.c_uint8),
        ("flags", ctypes.c_uint8),
        ("mtu_bytes", ctypes.c_uint16),
        ("max_keys", ctypes.c_uint32),
        ("max_diff", ctypes.c_uint32),
        ("session_id", ctypes.c_uint8 * 16),
        ("exporter_32", ctypes.c_void_p),
    ]


class OcelotSyncPlan(ctypes.Structure):
    _fields_ = [
        ("encoder_workspace_bytes", ctypes.c_size_t),
        ("decoder_workspace_bytes", ctypes.c_size_t),
        ("encoder_scratch_bytes", ctypes.c_size_t),
        ("decoder_scratch_bytes", ctypes.c_size_t),
        ("alignment", ctypes.c_size_t),
        ("max_frame_bytes", ctypes.c_size_t),
        ("canonical_max_diff", ctypes.c_uint32),
        ("resolved_isa", ctypes.c_int),
    ]


class OcelotProgress(ctypes.Structure):
    _fields_ = [
        ("kind", ctypes.c_int),
        ("remote_count", ctypes.c_size_t),
        ("local_count", ctypes.c_size_t),
    ]


def make_api_seed(idx: int) -> bytes:
    b0 = 0x80 | (idx & 0x7F)
    kb_idx = idx % 3
    mode = (idx // 3) % 3
    max_bounds = idx >= 18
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
    sid = bytearray(hashlib.sha256(f"ocelot-ocsy-sid-{idx}".encode()).digest()[:16])
    sid[0] |= 1
    exp = hashlib.sha256(f"ocelot-ocsy-exp-{idx}".encode()).digest() if (fl & 0x10) else b""
    plan = 0x00
    n_sh = bytes([(idx * 19) % 80])
    d_tot = bytes([(idx * 11) % 64])
    d_r = bytes([(idx * 5) % 64])
    entropy = hashlib.sha512(f"ocelot-ocsy-keys-{idx}".encode()).digest()
    return bytes([b0, sel, fl]) + max_d_off + mtu_raw + bytes(sid) + exp + bytes([plan]) + n_sh + d_tot + d_r + entropy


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
    lib.ocelot_sync_plan.argtypes = [ctypes.POINTER(OcelotSyncConfig), ctypes.c_uint32, ctypes.POINTER(OcelotSyncPlan)]
    lib.ocelot_sync_plan.restype = ctypes.c_int
    lib.ocelot_sync_encoder_init.argtypes = [
        ctypes.POINTER(OcelotSyncConfig), ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)
    ]
    lib.ocelot_sync_encoder_init.restype = ctypes.c_int
    lib.ocelot_sync_decoder_init.argtypes = [
        ctypes.POINTER(OcelotSyncConfig), ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p, ctypes.POINTER(ctypes.c_void_p)
    ]
    lib.ocelot_sync_decoder_init.restype = ctypes.c_int
    lib.ocelot_sync_encoder_ingest_batch.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
    lib.ocelot_sync_encoder_ingest_batch.restype = ctypes.c_int
    lib.ocelot_sync_decoder_ingest_local_batch.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
    lib.ocelot_sync_decoder_ingest_local_batch.restype = ctypes.c_int
    lib.ocelot_sync_decoder_set_sorted_local.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
    lib.ocelot_sync_decoder_set_sorted_local.restype = ctypes.c_int
    lib.ocelot_sync_encoder_emit_frame.argtypes = [
        ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)
    ]
    lib.ocelot_sync_encoder_emit_frame.restype = ctypes.c_int
    lib.ocelot_sync_decoder_ingest_frame.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
    lib.ocelot_sync_decoder_ingest_frame.restype = ctypes.c_int
    lib.ocelot_sync_decoder_poll.argtypes = [ctypes.c_void_p, ctypes.POINTER(OcelotProgress)]
    lib.ocelot_sync_decoder_poll.restype = ctypes.c_int

    kbs = (8, 16, 32)
    seeds: list[bytes] = []
    for idx in range(20):
        kb_idx = idx % 3
        mode = (idx // 3) % 3
        g24 = (idx % 2) == 1
        use_mt = (idx % 5) == 0
        ctl0 = (kb_idx % 3) | (mode << 2) | (0x20 if g24 else 0x00) | (0x40 if use_mt else 0x00)
        ctl1 = (idx * 29) % 240
        n_loc = idx % 8
        mtu_slot = (idx * 3) % 16
        ctl2 = (n_loc << 4) | mtu_slot

        kb = kbs[kb_idx]
        ecfg = OcelotSyncConfig()
        ecfg.key_bytes = kb
        ecfg.orientation = 1 if mode == 2 else 0
        ecfg.storage = 0
        ecfg.head_moments = 24 if g24 else 12
        ecfg.flags = 0x01  # OCELOT_SYNC_FLAG_PUBLIC_SESSION
        ecfg.max_keys = 0
        ecfg.max_diff = 16 + ctl1
        ecfg.mtu_bytes = 96 + mtu_slot * 64
        ecfg.session_id[0] = 0x5A

        dcfg = OcelotSyncConfig()
        ctypes.memmove(ctypes.byref(dcfg), ctypes.byref(ecfg), ctypes.sizeof(OcelotSyncConfig))
        dcfg.storage = 0 if mode == 2 else (2 if mode == 1 else 1)
        dcfg.max_keys = 64 if mode == 0 else 0

        loc_bytes = b"".join(bytes([i + 1]) * kb for i in range(n_loc))
        n_sh = min(n_loc, idx % 5)
        d_rem = (idx * 3) % min(24, int(ecfg.max_diff) - (n_loc - n_sh))
        rem_list = [bytes([i + 1]) * kb for i in range(n_sh)]
        for r in range(d_rem):
            h = hashlib.sha256(f"rem-{idx}-{r}".encode()).digest()[:kb]
            if h not in rem_list and h not in [bytes([i + 1]) * kb for i in range(n_loc)]:
                rem_list.append(h)
        rem_bytes = b"".join(rem_list)

        eplan = OcelotSyncPlan()
        dplan = OcelotSyncPlan()
        if lib.ocelot_sync_plan(ctypes.byref(ecfg), 1, ctypes.byref(eplan)) != 0:
            raise RuntimeError("ocelot_sync_plan(enc) failed")
        if lib.ocelot_sync_plan(ctypes.byref(dcfg), 1, ctypes.byref(dplan)) != 0:
            raise RuntimeError("ocelot_sync_plan(dec) failed")

        ebuf = (ctypes.c_uint8 * (eplan.encoder_workspace_bytes + 64))()
        dbuf = (ctypes.c_uint8 * (dplan.decoder_workspace_bytes + 64))()
        eaddr = (ctypes.addressof(ebuf) + 63) & ~63
        daddr = (ctypes.addressof(dbuf) + 63) & ~63
        enc = ctypes.c_void_p()
        dec = ctypes.c_void_p()
        if lib.ocelot_sync_encoder_init(ctypes.byref(ecfg), eaddr, eplan.encoder_workspace_bytes, None, ctypes.byref(enc)) != 0:
            raise RuntimeError("ocelot_sync_encoder_init failed")
        if lib.ocelot_sync_decoder_init(ctypes.byref(dcfg), daddr, dplan.decoder_workspace_bytes, None, ctypes.byref(dec)) != 0:
            raise RuntimeError("ocelot_sync_decoder_init failed")

        rem_arr = (ctypes.c_uint8 * len(rem_bytes)).from_buffer_copy(rem_bytes)
        loc_arr = (ctypes.c_uint8 * len(loc_bytes)).from_buffer_copy(loc_bytes)
        if lib.ocelot_sync_encoder_ingest_batch(enc, rem_arr if rem_bytes else None, len(rem_list)) != 0:
            raise RuntimeError("ocelot_sync_encoder_ingest_batch failed")
        if mode == 1:
            rc = lib.ocelot_sync_decoder_set_sorted_local(dec, loc_arr if loc_bytes else None, n_loc)
        else:
            rc = lib.ocelot_sync_decoder_ingest_local_batch(dec, loc_arr if loc_bytes else None, n_loc)
        if rc != 0:
            raise RuntimeError("local ingest failed")

        fbuf = (ctypes.c_uint8 * eplan.max_frame_bytes)()
        out = bytearray([ctl0, ctl1, ctl2])
        solved = False
        for _step in range(32):
            flen = ctypes.c_size_t()
            if lib.ocelot_sync_encoder_emit_frame(enc, fbuf, eplan.max_frame_bytes, ctypes.byref(flen)) != 0:
                raise RuntimeError("emit_frame failed")
            if flen.value > 2047:
                raise RuntimeError("flen.value > 2047")
            raw_f = bytes(fbuf[: flen.value])
            out.extend(struct.pack("<H", flen.value))
            out.extend(raw_f)
            if lib.ocelot_sync_decoder_ingest_frame(dec, fbuf, flen.value) != 0:
                raise RuntimeError("ingest_frame failed")
            prog = OcelotProgress()
            if lib.ocelot_sync_decoder_poll(dec, ctypes.byref(prog)) != 0:
                raise RuntimeError("poll failed")
            if prog.kind == 2:
                solved = True
                break
        if not solved:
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
