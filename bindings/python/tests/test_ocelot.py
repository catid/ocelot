"""Comprehensive tests for catid/ocelot Python bindings (OCELOT_2.0 / OCELOT_2.1, exact 80 exports).

All assertions route through `check(...)` so EVERY check executes under both `pytest` and `python -O -m pytest`!
"""
from __future__ import annotations

import gc
import os
import pathlib
import re
import struct
import subprocess
import sys
import tracemalloc

import pytest

import ocelot
from ocelot import _ffi, _py_mt


def check(cond: bool, msg: str = "") -> None:
    if not cond:
        raise AssertionError(msg or "check failed")


def u64s_to_bytes(vals) -> bytes:
    return b"".join(struct.pack("<Q", v & 0xFFFFFFFFFFFFFFFF) for v in vals)


def decode_hex(s: str) -> bytes:
    if not s or s == "-":
        return b""
    return bytes.fromhex(s)


def test_exact_50_ocelot_exports_and_baseline_py_mt_isolation():
    lib_path = pathlib.Path(_ffi.lib_path)
    check(lib_path.is_file(), f"missing {lib_path}")
    if sys.platform.startswith("linux"):
        out = subprocess.check_output(["nm", "-D", "--defined-only", str(lib_path)], text=True)
        exports_20 = sorted(
            m.group(1)
            for line in out.splitlines()
            for m in [re.search(r"\bT\s+(ocelot_[a-z0-9_]+)@@OCELOT_2\.0$", line)]
            if m
        )
        exports_21 = sorted(
            m.group(1)
            for line in out.splitlines()
            for m in [re.search(r"\bT\s+(ocelot_[a-z0-9_]+)@@OCELOT_2\.1$", line)]
            if m
        )
        check(len(exports_20) == 78, f"expected exact 78 @@OCELOT_2.0 exports, got {len(exports_20)}: {exports_20}")
        check(
            exports_21 == ["ocelot_kv_encoder_commitment", "ocelot_stream_encoder_commitment"],
            f"expected exact 2 @@OCELOT_2.1 exports, got {exports_21}",
        )
        # Verify _py_mt has 0 AVX/AVX2/AVX512/FMA leaks (strict baseline compile)
        py_mt_path = pathlib.Path(_py_mt.__file__)
        dis = subprocess.check_output(["objdump", "-d", str(py_mt_path)], text=True)
        for bad in ("\tvmov", "\tvpxor", "\tvpadd", "\tzmm", "\tymm"):
            check(bad not in dis, f"SIMD leak {bad!r} in {py_mt_path}")


def test_diagnostics_20b_cont_header_and_orthogonal_stream_profiles():
    check(ocelot.api_version() == ocelot.OCELOT_API_VERSION)
    check(ocelot.workspace_alignment() == 64)
    check(ocelot.active_isa(ocelot.ISA.SCALAR) == ocelot.ISA.SCALAR)
    check(ocelot.stream_estimated_wire_crossover(10000, 8) > 0)
    check(ocelot.stream_burst_interleave32_frame(0) == 0)
    check(ocelot.stream_schedule_tx_frame(0, 4, True) == 0)

    plan_cfg = ocelot.StreamConfig(key_bytes=8, max_cells=128, max_diff=32)
    plan = plan_cfg.plan(1)
    sid = bytes(range(0x10, 0x20))
    anchor = ocelot.StreamWireHeader(
        magic=ocelot.OCELOT_STREAM_WIRE_MAGIC_ANCHOR,
        version_major=1,
        version_minor=0,
        profile=plan.wire_profile,
        flags=plan.wire_flags,
        cell_start=0,
        cell_count=16,
        session_id=sid,
    )
    raw_a = anchor.encode()
    check(len(raw_a) == 48)
    dec_a, n_a = ocelot.StreamWireHeader.decode(raw_a)
    check(n_a == 48 and dec_a.session_id == sid)

    cont = ocelot.StreamWireHeader(
        magic=ocelot.OCELOT_STREAM_WIRE_MAGIC_CONT,
        version_major=1,
        version_minor=0,
        profile=plan.wire_profile,
        flags=plan.wire_flags,
        cell_start=16,
        cell_count=32,
        session_id=sid,
    )
    raw_c = cont.encode()
    check(len(raw_c) == 20, f"expected 20B cont header, got {len(raw_c)}")
    dec_c, n_c = ocelot.StreamWireHeader.decode(memoryview(raw_c))
    check(n_c == 20 and dec_c.session_id[:8] == sid[:8])

    cases = [
        (4, ocelot.CountWidth.PACKED8, ocelot.Schedule.AUTO, ocelot.Prf.AES128_MMO),
        (8, ocelot.CountWidth.PACKED8_TAG24, ocelot.Schedule.BETA_120, ocelot.Prf.SIPHASH24),
        (8, ocelot.CountWidth.ALIGNED32, ocelot.Schedule.HARMONIC, ocelot.Prf.AES128_MMO),
        (16, ocelot.CountWidth.PACKED8, ocelot.Schedule.BETA_162, ocelot.Prf.AES128_MMO),
        (32, ocelot.CountWidth.PACKED8, ocelot.Schedule.AUTO, ocelot.Prf.AES128_MMO),
    ]
    for kb, cw, sched, prf in cases:
        cfg = ocelot.StreamConfig(
            key_bytes=kb,
            count_width=cw,
            schedule=sched,
            prf=prf,
            max_keys=4096,
            max_cells=256,
            max_diff=64,
            session_id=bytes([kb]) * 16,
        )
        rem = bytearray(2500 * kb)
        loc = bytearray(2498 * kb)
        for i in range(2495):
            v = ((i + 1) * 0x9E3779B97F4A7C15) & 0xFFFFFFFF
            struct.pack_into("<I", rem, i * kb, v)
            struct.pack_into("<I", loc, i * kb, v)
        for i in range(5):
            struct.pack_into("<I", rem, (2495 + i) * kb, 0xAA000000 + i)
        for i in range(3):
            struct.pack_into("<I", loc, (2495 + i) * kb, 0xBB000000 + i)

        with ocelot.StreamEncoder(cfg, num_threads=4) as enc, ocelot.StreamDecoder(cfg, num_threads=4) as dec:
            enc.ingest_batch(rem)
            dec.ingest_local_batch(loc)
            f0 = enc.emit_cells(0, 64)
            f1 = enc.emit_cells(64, 64)
            # Ingest + benign duplicate retransmissions (O-32)
            dec.ingest_frame(f0)
            dec.ingest_frame(f0)
            check(dec.has_anchor() and dec.contiguous_prefix_cells() == 64)
            dec.ingest_frame(f1)
            dec.ingest_frame(f1)
            prog = dec.poll(0xFFFFFFFF, True)
            check(prog.is_verified and prog.remote_count == 5 and prog.local_count == 3)
            dv = dec.diff_view()
            r_out, l_out = dec.extract_diff()
            check(dv.remote_only == r_out and dv.local_only == l_out)


def test_stream_live_ops_merge_and_fail_closed_mt_scratch():
    # O-7: Fail-closed MtScratch on worker spawn failure
    with pytest.raises(ocelot.OcelotError) as ei:
        ocelot.MtScratch(4096, 4, _fail_after=1)
    check(ei.value.code == ocelot.Status.CAPACITY)

    cfg = ocelot.StreamConfig(key_bytes=8, max_keys=128, max_cells=128, max_diff=32, session_id=b"\x99" * 16)
    with ocelot.StreamEncoder(cfg) as e1, ocelot.StreamEncoder(cfg) as e2:
        e1.add_key(struct.pack("<Q", 101))
        e1.add_key(struct.pack("<Q", 202))
        e1.remove_key(struct.pack("<Q", 202))
        e2.add_key(struct.pack("<Q", 303))
        with pytest.raises(ocelot.OcelotError) as self_err:
            e1.merge_partial(e1)
        check(self_err.value.code == ocelot.Status.INVALID_INPUT)
        e1.merge_partial(e2)


def test_sync_security_mtu0_empty_buf_hdr_cap_sorted_pin_and_multicast():
    # O-6 / O-31: All-zero session_id rejected; missing exporter without public_session rejected
    with pytest.raises(ocelot.OcelotError) as ei0:
        ocelot.SyncConfig.public(
            key_bytes=8,
            orientation=ocelot.Orientation.MOD4,
            storage=ocelot.Storage.NONE,
            max_diff=1024,
            session_id=b"\x00" * 16,
        ).plan(1)
    check(ei0.value.code == ocelot.Status.INVALID_INPUT)

    missing_opt = ocelot.SyncConfig(
        key_bytes=8,
        orientation=ocelot.Orientation.MOD4,
        storage=ocelot.Storage.NONE,
        mtu_bytes=0,  # O-10: normalizes to 1408
        max_diff=1024,
        session_id=b"\x33" * 16,
        public_session=False,
        exporter=None,
    )
    check(missing_opt.effective_mtu_bytes() == 1408)
    with pytest.raises(ocelot.OcelotError) as ei1:
        missing_opt.plan(1)
    check(ei1.value.code == ocelot.Status.INVALID_INPUT)

    pub_mtu0 = ocelot.SyncConfig.public(
        key_bytes=8,
        orientation=ocelot.Orientation.MOD4,
        storage=ocelot.Storage.NONE,
        max_diff=1024,
        session_id=b"\x33" * 16,
        mtu_bytes=0,
    )
    check(pub_mtu0.plan(1).max_frame_bytes == 1408)

    # O-10: SyncWireHeader.decode zero-copy via _py_mt capped at 8192 B (rejects 8193 B without copying!)
    huge = bytearray(ocelot.OCELOT_SYNC_MAX_MTU + 1)
    with pytest.raises(ocelot.OcelotError) as ei_huge:
        ocelot.SyncWireHeader.decode(memoryview(huge))
    check(ei_huge.value.code == ocelot.Status.INVALID_SIZE)

    # O-10 + O-15 + O-20(b) + O-31: 1-to-3 heterogeneous multicast (100k -> {1024, 10k, 100k})
    sid = b"\x88" * 16
    exp = b"\xA7" * 32
    enc_cfg = ocelot.SyncConfig.authenticated(
        key_bytes=8,
        orientation=ocelot.Orientation.MOD4,
        storage=ocelot.Storage.NONE,
        max_diff=100000,
        session_id=sid,
        exporter=exp,
    )
    common = [(i + 1) * 0x9E3779B97F4A7C15 for i in range(512)]
    rem_keys = u64s_to_bytes(common + [0x1111, 0x2222, 0x3333, 0x4444])
    loc_raw = u64s_to_bytes(common + [0x5555, 0x6666, 0x7777])
    sorted_loc = bytearray(b"".join(sorted(loc_raw[i : i + 8] for i in range(0, len(loc_raw), 8))))

    d1_cfg = ocelot.SyncConfig.authenticated(
        key_bytes=8, orientation=ocelot.Orientation.MOD4, storage=ocelot.Storage.OWNED_INDEX,
        max_keys=2048, max_diff=1024, session_id=sid, exporter=exp,
    )
    d2_cfg = ocelot.SyncConfig.authenticated(
        key_bytes=8, orientation=ocelot.Orientation.MOD4, storage=ocelot.Storage.SORTED_VIEW,
        max_diff=10000, session_id=sid, exporter=exp,
    )
    d3_cfg = ocelot.SyncConfig.authenticated(
        key_bytes=8, orientation=ocelot.Orientation.MOD4, storage=ocelot.Storage.NONE,
        max_diff=100000, session_id=sid, exporter=exp,
    )

    with (
        ocelot.SyncEncoder(enc_cfg, num_threads=4) as enc,
        ocelot.SyncDecoder(d1_cfg, num_threads=4) as d1,
        ocelot.SyncDecoder(d2_cfg, num_threads=4) as d2,
        ocelot.SyncDecoder(d3_cfg) as d3,
    ):
        # Empty buffer ingest (O-10)
        enc.ingest_batch(b"")
        enc.ingest_batch(rem_keys)
        d1.ingest_local_batch(b"")
        d1.ingest_local_batch(loc_raw)
        # P1-21: mutable bytearray / memoryview MUST be rejected; immutable bytes accepted!
        with pytest.raises(TypeError):
            d2.set_sorted_local(sorted_loc)
        with pytest.raises(TypeError):
            d2.set_sorted_local(memoryview(sorted_loc))
        d2.set_sorted_local(bytes(sorted_loc))
        d3.ingest_local_batch(loc_raw)

        s1 = s2 = s3 = False
        while not (s1 and s2 and s3):
            fr = enc.emit_frame()
            if not s1:
                d1.ingest_frame(fr)
                s1 = d1.poll().is_verified
            if not s2:
                d2.ingest_frame(fr)
                s2 = d2.poll().is_verified
            if not s3:
                d3.ingest_frame(fr)
                s3 = d3.poll().is_verified

        r1, l1 = d1.extract_diff()
        r2, l2 = d2.extract_diff()
        r3, l3 = d3.extract_diff()
        check(len(r1) == 4 * 8 and len(l1) == 3 * 8)
        check(r1 == r2 == r3 and l1 == l2 == l3)

        # Reset releases the PEP 3118 pin so sorted_loc becomes resizable again!
        d2.reset()
        sorted_loc.append(0)
        sorted_loc.pop()


def test_zero_alloc_tracemalloc_4t_stream_and_sync_and_readonly_memoryview():
    common = [(i + 1) * 0x9E3779B97F4A7C15 for i in range(8192)]
    rem_mv = memoryview(u64s_to_bytes(common + [0xAA000000 + i for i in range(6)]))
    loc_mv = memoryview(u64s_to_bytes(common + [0xBB000000 + i for i in range(4)]))

    scfg = ocelot.StreamConfig(key_bytes=8, max_keys=16384, max_cells=256, max_diff=128, session_id=b"\x42" * 16)
    s_enc_scr = ocelot.MtScratch.for_stream_encoder(scfg, 4)
    s_dec_scr = ocelot.MtScratch.for_stream_decoder(scfg, 4)
    s_frame = bytearray(scfg.plan(4).frame_bytes(0, 128))
    out_r = bytearray(16 * 8)
    out_l = bytearray(16 * 8)

    with (
        s_enc_scr,
        s_dec_scr,
        ocelot.StreamEncoder(scfg, num_threads=4, scratch=s_enc_scr) as enc,
        ocelot.StreamDecoder(scfg, num_threads=4, scratch=s_dec_scr) as dec,
    ):
        # Warmup
        enc.ingest_batch(rem_mv)
        dec.ingest_local_batch(loc_mv)
        n = enc.emit_cells_into(0, 128, s_frame)
        dec.ingest_frame(memoryview(s_frame)[:n])
        check(dec.poll(0xFFFFFFFF, True).is_verified)
        check(dec.extract_diff_into(out_r, out_l) == (6, 4))

        d0 = _py_mt.total_mt_dispatches()
        gc.collect()
        tracemalloc.start()
        try:
            enc.reset()
            dec.reset()
            t_start_cur, _ = tracemalloc.get_traced_memory()
            tracemalloc.reset_peak()
            enc.ingest_batch(rem_mv)
            dec.ingest_local_batch(loc_mv)
            n = enc.emit_cells_into(0, 128, s_frame)
            dec.ingest_frame(memoryview(s_frame)[:n])
            prog = dec.poll(0xFFFFFFFF, True)
            rc, lc = dec.extract_diff_into(out_r, out_l)
            t_end_cur, t_peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        check(prog.is_verified and rc == 6 and lc == 4)
        check(_py_mt.total_mt_dispatches() > d0, "expected real 4T dispatches in stream loop")
        # Strictly zero-copy hot path (no full key-buffer copy; tiny Python tuple overhead only if any)
        check(t_peak - t_start_cur < 4096, f"unexpected heap allocation in 4T stream hot path: {t_peak - t_start_cur} B")

    # Sync 4T zero-copy loop
    sync_enc_cfg = ocelot.SyncConfig.authenticated(
        key_bytes=8, orientation=ocelot.Orientation.MEMBER_INDEX, storage=ocelot.Storage.NONE,
        max_diff=2500, session_id=b"\x55" * 16, exporter=b"\x7E" * 32,
    )
    sync_dec_cfg = ocelot.SyncConfig.authenticated(
        key_bytes=8, orientation=ocelot.Orientation.MEMBER_INDEX, storage=ocelot.Storage.OWNED_INDEX,
        max_keys=16384, max_diff=2500, session_id=b"\x55" * 16, exporter=b"\x7E" * 32,
    )
    sy_frame = bytearray(sync_enc_cfg.plan(4).max_frame_bytes)
    with (
        ocelot.SyncEncoder(sync_enc_cfg, num_threads=4) as senc,
        ocelot.SyncDecoder(sync_dec_cfg, num_threads=4) as sdec,
    ):
        senc.ingest_batch(rem_mv)
        sdec.ingest_local_batch(loc_mv)
        while True:
            fn = senc.emit_frame_into(sy_frame)
            sdec.ingest_frame(memoryview(sy_frame)[:fn])
            if sdec.poll().is_verified:
                break
        check(sdec.extract_diff_into(out_r, out_l) == (6, 4))

        d0 = _py_mt.total_mt_dispatches()
        gc.collect()
        tracemalloc.start()
        try:
            senc.reset()
            sdec.reset()
            t_start_cur, _ = tracemalloc.get_traced_memory()
            tracemalloc.reset_peak()
            senc.ingest_batch(rem_mv)
            sdec.ingest_local_batch(loc_mv)
            while True:
                fn = senc.emit_frame_into(sy_frame)
                sdec.ingest_frame(memoryview(sy_frame)[:fn])
                p = sdec.poll()
                if p.is_verified:
                    break
            rc, lc = sdec.extract_diff_into(out_r, out_l)
            t_end_cur, t_peak = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        check(rc == 6 and lc == 4)
        check(_py_mt.total_mt_dispatches() > d0, "expected real 4T dispatches in sync loop")
        check(t_peak - t_start_cur < 4096, f"unexpected heap allocation in 4T sync hot path: {t_peak - t_start_cur} B")


@pytest.mark.skipif(not hasattr(os, "fork"), reason="os.fork unavailable")
def test_os_fork_safety_after_mt_pool_warmup():
    common = [(i + 1) * 0x9E3779B97F4A7C15 for i in range(4096)]
    rem = u64s_to_bytes(common + [0xCAFE0001, 0xCAFE0002])
    loc = u64s_to_bytes(common + [0xBEEF0001])
    cfg = ocelot.SyncConfig.authenticated(
        key_bytes=8, orientation=ocelot.Orientation.MOD4, storage=ocelot.Storage.NONE,
        max_diff=256, session_id=b"\x61" * 16, exporter=b"\x62" * 32,
    )
    enc = ocelot.SyncEncoder(cfg, num_threads=4)
    dec = ocelot.SyncDecoder(cfg, num_threads=4)
    # Warm up worker pthreads before fork
    enc.ingest_batch(rem)
    dec.ingest_local_batch(loc)

    pid = os.fork()
    if pid == 0:
        try:
            # Child inherits pre-fork SyncEncoder/SyncDecoder: reset re-initializes cleanly & works!
            enc.reset()
            dec.reset()
            enc.ingest_batch(rem)
            dec.ingest_local_batch(loc)
            while True:
                fr = enc.emit_frame()
                dec.ingest_frame(fr)
                if dec.poll().is_verified:
                    break
            r_out, l_out = dec.extract_diff()
            enc.close()
            dec.close()
            os._exit(0 if (len(r_out) == 16 and len(l_out) == 8) else 2)
        except BaseException:
            os._exit(3)
    else:
        _, status = os.waitpid(pid, 0)
        check(os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, f"fork child failed: status={status}")
        # Parent still reconciles cleanly!
        while True:
            fr = enc.emit_frame()
            dec.ingest_frame(fr)
            if dec.poll().is_verified:
                break
        r_out, l_out = dec.extract_diff()
        check(len(r_out) == 16 and len(l_out) == 8)
        enc.close()
        dec.close()


def test_ocsy_4lang_kat_parity():
    kat_path = pathlib.Path(__file__).resolve().parents[3] / "tests" / "vectors" / "ocsy_4lang_kats.txt"
    check(kat_path.is_file(), f"missing KAT corpus {kat_path}")
    pos_cnt = neg_hdr_cnt = neg_dec_cnt = 0

    for raw_line in kat_path.read_text().splitlines():
        line = raw_line.rstrip("\r\n")
        if not line or line.startswith("#"):
            continue
        cols = line.split("\t")
        kind = cols[0]
        if kind == "POS":
            check(len(cols) == 15)
            pos_cnt += 1
            name = cols[1]
            kb = int(cols[2])
            mode = int(cols[3])
            g24 = int(cols[4])
            max_keys = int(cols[5])
            max_diff = int(cols[6])
            mtu = int(cols[7])
            sid = decode_hex(cols[8])
            exp = decode_hex(cols[9])
            rem_k = decode_hex(cols[10])
            loc_k = decode_hex(cols[11])
            frames = [decode_hex(h) for h in cols[12].split(",")]
            exp_rem = decode_hex(cols[13])
            exp_loc = decode_hex(cols[14])

            orient = ocelot.Orientation.MOD4 if mode == 2 else ocelot.Orientation.MEMBER_INDEX
            dec_storage = (
                ocelot.Storage.OWNED_INDEX
                if mode == 0
                else (ocelot.Storage.SORTED_VIEW if mode == 1 else ocelot.Storage.NONE)
            )
            if exp:
                enc_cfg = ocelot.SyncConfig.authenticated(
                    key_bytes=kb, orientation=orient, storage=ocelot.Storage.NONE,
                    max_diff=max_diff, session_id=sid, exporter=exp,
                    head_moments=24 if g24 else 12, mtu_bytes=mtu,
                )
            else:
                enc_cfg = ocelot.SyncConfig.public(
                    key_bytes=kb, orientation=orient, storage=ocelot.Storage.NONE,
                    max_diff=max_diff, session_id=sid,
                    head_moments=24 if g24 else 12, mtu_bytes=mtu,
                )
            dec_cfg = ocelot.SyncConfig(
                key_bytes=kb, orientation=orient, storage=dec_storage,
                head_moments=24 if g24 else 12, public_session=(not bool(exp)),
                mtu_bytes=mtu, max_keys=max_keys if dec_storage == ocelot.Storage.OWNED_INDEX else 0,
                max_diff=max_diff, session_id=sid, exporter=exp if exp else None,
            )

            with ocelot.SyncEncoder(enc_cfg) as enc:
                enc.ingest_batch(rem_k)
                for fi, exp_fr in enumerate(frames):
                    got_fr = enc.emit_frame()
                    check(got_fr == exp_fr, f"POS {name} frame {fi} mismatch")

            with ocelot.SyncDecoder(dec_cfg) as dec:
                if mode == 1:
                    dec.set_sorted_local(loc_k)
                else:
                    dec.ingest_local_batch(loc_k)
                solved = False
                for fi, fr in enumerate(frames):
                    hdr = ocelot.SyncWireHeader.decode(fr)
                    check(hdr.frame_seq == fi)
                    dec.ingest_frame(fr)
                    prog = dec.poll()
                    if fi + 1 < len(frames):
                        check(prog.kind == ocelot.ProgressKind.NEED_INPUT, f"POS {name} frame {fi}")
                    else:
                        check(prog.is_verified, f"POS {name} final frame")
                        solved = True
                check(solved)
                got_r, got_l = dec.extract_diff()
                check(got_r == exp_rem and got_l == exp_loc, f"POS {name} diff mismatch")

        elif kind == "NEG_HDR":
            check(len(cols) == 3)
            neg_hdr_cnt += 1
            raw = decode_hex(cols[2])
            with pytest.raises(ocelot.OcelotError):
                ocelot.SyncWireHeader.decode(raw)

        elif kind == "NEG_DEC":
            check(len(cols) == 11)
            neg_dec_cnt += 1
            name = cols[1]
            kb = int(cols[2])
            mode = int(cols[3])
            g24 = int(cols[4])
            max_keys = int(cols[5])
            max_diff = int(cols[6])
            mtu = int(cols[7])
            sid = decode_hex(cols[8])
            phase = cols[9]
            frames = [decode_hex(h) for h in cols[10].split(",")]

            orient = ocelot.Orientation.MOD4 if mode == 2 else ocelot.Orientation.MEMBER_INDEX
            dec_storage = (
                ocelot.Storage.OWNED_INDEX
                if mode == 0
                else (ocelot.Storage.SORTED_VIEW if mode == 1 else ocelot.Storage.NONE)
            )
            cfg = ocelot.SyncConfig.public(
                key_bytes=kb, orientation=orient, storage=dec_storage,
                max_keys=max_keys if dec_storage == ocelot.Storage.OWNED_INDEX else 0,
                max_diff=max_diff, session_id=sid,
                head_moments=24 if g24 else 12, mtu_bytes=mtu,
            )
            with ocelot.SyncDecoder(cfg) as dec:
                if mode == 1:
                    dec.set_sorted_local(b"")
                if phase == "ingest":
                    with pytest.raises(ocelot.OcelotError):
                        dec.ingest_frame(frames[0])
                else:
                    got_code = None
                    for fr in frames:
                        try:
                            dec.ingest_frame(fr)
                            p = dec.poll()
                            check(not p.is_verified, f"NEG_DEC {name} unexpectedly verified")
                        except ocelot.OcelotError as exc:
                            got_code = exc.code
                            break
                    check(got_code is not None, f"NEG_DEC {name} did not raise")
                    if name == "neg_dec_capacity_exceeded":
                        check(got_code == ocelot.Status.CAPACITY)
                    if name == "neg_dec_tampered_vtc128":
                        check(got_code == ocelot.Status.CORRUPT)
        else:
            raise AssertionError(f"unknown KAT record {kind}")

    check(pos_cnt == 18 and neg_hdr_cnt == 6 and neg_dec_cnt == 4)


def test_python_r2_bounds_types_strided_copy_empty_and_exact_wakeups():
    import copy

    with pytest.raises(ocelot.OcelotError) as e_kb:
        ocelot.StreamConfig(key_bytes=264, max_cells=256, max_diff=32).plan()
    check(e_kb.value.code == ocelot.Status.INVALID_INPUT)

    with pytest.raises(ocelot.OcelotError) as e_md:
        ocelot.StreamConfig(key_bytes=8, max_cells=256, max_diff=(1 << 32) + 64).plan()
    check(e_md.value.code == ocelot.Status.INVALID_INPUT)

    with pytest.raises(ocelot.OcelotError) as e_mtu:
        ocelot.SyncConfig(key_bytes=8, mtu_bytes=65536, public_session=True, session_id=b"\x11" * 16).plan()
    check(e_mtu.value.code == ocelot.Status.INVALID_INPUT)

    with pytest.raises(ocelot.OcelotError) as e_hm:
        ocelot.SyncConfig(key_bytes=8, head_moments=268, public_session=True, session_id=b"\x11" * 16).plan()
    check(e_hm.value.code == ocelot.Status.INVALID_INPUT)

    with pytest.raises(TypeError):
        ocelot.SyncConfig(key_bytes=8, public_session="false", session_id=b"\x11" * 16).plan()  # type: ignore[arg-type]

    with pytest.raises(TypeError):
        ocelot.SyncConfig(key_bytes=8, exporter=32, session_id=b"\x11" * 16).plan()  # type: ignore[arg-type]

    with pytest.raises(TypeError):
        ocelot.StreamConfig(key_bytes=8, pinsketch_d32=1).plan()  # type: ignore[arg-type]

    strided = memoryview(bytearray(64))[::2]
    scfg = ocelot.StreamConfig(key_bytes=8, max_cells=256, max_diff=32, session_id=b"\x22" * 16)
    with ocelot.StreamEncoder(scfg) as enc, ocelot.StreamDecoder(scfg) as dec:
        with pytest.raises(BufferError):
            enc.ingest_batch(strided)
        with pytest.raises(BufferError):
            dec.ingest_local_batch(strided)
        with pytest.raises(BufferError):
            dec.ingest_frame(strided)

        for obj in (enc, dec, enc._arena, dec._arena):
            with pytest.raises(TypeError):
                copy.copy(obj)
            with pytest.raises(TypeError):
                copy.deepcopy(obj)

        with pytest.raises(ocelot.OcelotError) as e_sh:
            ocelot.StreamWireHeader.decode(b"")
        check(e_sh.value.code == ocelot.Status.INCOMPLETE)
        with pytest.raises(ocelot.OcelotError) as e_sd:
            dec.ingest_frame(b"")
        check(e_sd.value.code == ocelot.Status.INCOMPLETE)

    with pytest.raises(ocelot.OcelotError) as e_yh:
        ocelot.SyncWireHeader.decode(b"")
    check(e_yh.value.code == ocelot.Status.INCOMPLETE)

    ycfg = ocelot.SyncConfig(
        key_bytes=8,
        orientation=ocelot.Orientation.MOD4,
        storage=ocelot.Storage.NONE,
        public_session=True,
        max_diff=64,
        session_id=b"\x33" * 16,
    )
    with ocelot.SyncDecoder(ycfg) as ydec, ocelot.SyncEncoder(ycfg) as yenc:
        with pytest.raises(ocelot.OcelotError) as e_yd:
            ydec.ingest_frame(b"")
        check(e_yd.value.code == ocelot.Status.CORRUPT)
        for obj in (yenc, ydec):
            with pytest.raises(TypeError):
                copy.copy(obj)
            with pytest.raises(TypeError):
                copy.deepcopy(obj)

    plan8 = ycfg.plan(8)
    with ocelot.MtScratch(plan8.encoder_scratch_bytes, 8) as scr8:
        with pytest.raises(TypeError):
            copy.copy(scr8)
        with pytest.raises(TypeError):
            copy.copy(scr8._native)
        with ocelot.SyncEncoder(ycfg, num_threads=2, scratch=scr8) as e2:
            keys = b"".join(struct.pack("<Q", i * 17 + 3) for i in range(4096))
            w0 = scr8._native.worker_wakeups
            d0 = ocelot._py_mt.total_mt_dispatches()
            e2.ingest_batch(keys)
            w1 = scr8._native.worker_wakeups
            d1 = ocelot._py_mt.total_mt_dispatches()
            dispatches = d1 - d0
            wakeups = w1 - w0
            check(dispatches >= 1, f"expected >= 1 MT dispatch, got {dispatches}")
            check(wakeups == dispatches, f"2T job on 8T pool must wake 1 worker/dispatch, got {wakeups}/{dispatches}")


def test_python_r2_stream_merge_partial_and_reset_cleanup():
    scfg = ocelot.StreamConfig(key_bytes=8, max_cells=256, max_diff=64, session_id=b"\x44" * 16)
    k_a = b"".join(struct.pack("<Q", 100 + i) for i in range(20))
    k_b = b"".join(struct.pack("<Q", 200 + i) for i in range(20))
    with ocelot.StreamEncoder(scfg) as e1, ocelot.StreamEncoder(scfg) as e2, ocelot.StreamDecoder(scfg) as dec:
        e1.ingest_batch(k_a)
        e2.ingest_batch(k_b)
        with pytest.raises(ocelot.OcelotError) as e_self:
            e1.merge_partial(e1)
        check(e_self.value.code == ocelot.Status.INVALID_INPUT)
        e1.merge_partial(e2)
        dec.ingest_local_batch(k_a)
        fr = e1.emit_cells(0, 128)
        dec.ingest_frame(fr)
        prog = dec.poll(0xFFFFFFFF, True)
        check(prog.is_verified and prog.remote_count == 20 and prog.local_count == 0)
        dv = dec.diff_view()
        check(isinstance(dv.remote_only, bytes) and len(dv.remote_only) == 20 * 8)
        bad_cfg = ocelot.StreamConfig(key_bytes=8, max_cells=4096, max_diff=2048, session_id=b"\x44" * 16)
        with pytest.raises(ocelot.OcelotError):
            dec.reset(bad_cfg)
        dec.reset(scfg)

    # R2-P1-10: bytes subclass overriding __buffer__ MUST be rejected by set_sorted_local (PyBytes_CheckExact)
    class _EvilBytes(bytes):
        pass
    scfg_sv = ocelot.SyncConfig.public(
        key_bytes=8,
        orientation=ocelot.Orientation.MEMBER_INDEX,
        storage=ocelot.Storage.SORTED_VIEW,
        max_keys=0,
        max_diff=64,
        session_id=b"\x55" * 16,
    )
    with ocelot.SyncDecoder(scfg_sv) as sv_dec:
        with pytest.raises(TypeError):
            sv_dec.set_sorted_local(_EvilBytes(struct.pack("<2Q", 1, 2)))

    # R2-P0-1: SyncDecoder.ingest_frame with shared MtScratch MUST serialize & fail closed after scratch.close()
    scfg_mt = ocelot.SyncConfig.public(
        key_bytes=8,
        orientation=ocelot.Orientation.MOD4,
        storage=ocelot.Storage.NONE,
        max_keys=0,
        max_diff=64,
        session_id=b"\x66" * 16,
    )
    from ocelot import _py_mt, _FN_SYNC_DEC_INGEST_FRAME, _FN_SYNC_DEC_RESET
    plan4 = scfg_mt.plan(4)
    need = max(plan4.encoder_scratch_bytes, plan4.decoder_scratch_bytes)
    if os.name != "nt":
        with ocelot.MtScratch(need, 4) as sc_shared:
            with ocelot.SyncEncoder(scfg_mt, num_threads=4, scratch=sc_shared) as e_mt, \
                 ocelot.SyncDecoder(scfg_mt, num_threads=4, scratch=sc_shared) as d_mt:
                e_mt.ingest_batch(struct.pack("<4Q", 10, 20, 30, 40))
                d_mt.ingest_local_batch(struct.pack("<4Q", 10, 20, 50, 60))
                fr0 = e_mt.emit_frame()
                # R3-P0-1(a): Direct 3-arg fastpath omitting scratch on live MT-bound arena MUST fail closed
                st_3arg = _py_mt.sync_dec_ingest_frame_fast(_FN_SYNC_DEC_INGEST_FRAME, d_mt._arena, fr0)
                check(int(st_3arg) == int(ocelot.Status.BAD_STATE))
                # R3-P0-1(b): Mismatched distinct live MtScratch MUST fail closed
                with ocelot.MtScratch(need, 4) as sc_other:
                    st_mismatch = _py_mt.sync_dec_ingest_frame_fast(
                        _FN_SYNC_DEC_INGEST_FRAME, d_mt._arena, fr0, sc_other._native
                    )
                    check(int(st_mismatch) == int(ocelot.Status.BAD_STATE))
                # R3-P0-1(c): Closing AND re-initializing wrapper sc_shared MUST NOT bypass retired bound scratch!
                sc_shared.close()
                sc_shared.__init__(need, 4)
                with pytest.raises(ocelot.OcelotError) as exc_info:
                    d_mt.ingest_frame(fr0)
                check(exc_info.value.code == ocelot.Status.BAD_STATE)

        # R4-P0-1: Fork with active MT SyncDecoder bound to live MtScratch; trigger scratch_ensure_gen() then close dec -> sc!
        if hasattr(os, "fork"):
            sc_fk = ocelot.MtScratch(need, 4)
            d_fk = ocelot.SyncDecoder(scfg_mt, num_threads=4, scratch=sc_fk)
            try:
                d_fk.ingest_local_batch(struct.pack("<4Q", 1, 2, 3, 4))
                pid = os.fork()
                if pid == 0:
                    try:
                        # Trigger scratch_ensure_gen() BEFORE closing bound decoder, then close dec -> sc -> GC!
                        with sc_fk._native:
                            pass
                        d_fk.close()
                        sc_fk.close()
                        del d_fk
                        del sc_fk
                        os._exit(0)
                    except BaseException:
                        os._exit(99)
                _, wstatus = os.waitpid(pid, 0)
                check(os.WIFEXITED(wstatus) and os.WEXITSTATUS(wstatus) == 0)
            finally:
                d_fk.close()
                sc_fk.close()

    # R3-P1-2, R3-P1-3 & R4-P1-1: Mismatched OR omitted reset epoch on initialized arena rejected without mutation
    with ocelot.SyncDecoder(scfg_mt) as d_rst:
        raw_cfg, _e = scfg_mt._to_c()
        st_bad_ep, _, _ = d_rst._arena.exec_sync_reset(
            True, False, _FN_SYNC_DEC_RESET, memoryview(raw_cfg).cast("B"), 8, plan4.decoder_workspace_bytes, None, 1, 999999
        )
        check(int(st_bad_ep) == int(ocelot.Status.BAD_STATE))
        st_omit_ep, _, _ = d_rst._arena.exec_sync_reset(
            True, False, _FN_SYNC_DEC_RESET, memoryview(raw_cfg).cast("B"), 8, plan4.decoder_workspace_bytes, None, 1
        )
        check(int(st_omit_ep) == int(ocelot.Status.BAD_STATE))
        d_rst.reset(scfg_mt)



def test_kv_map_varlen_and_multiset_v2():
    sid = b"\x31" * 16
    exp = b"\x72" * 32
    cfg = ocelot.KvConfig(
        key_bytes=16,
        mode=ocelot.KvMode.MAP,
        value_kind=ocelot.KvValueKind.VARLEN,
        value_slot_bytes=64,
        max_records=128,
        max_diff=32,
        session_id=sid,
        exporter=exp,
    )
    k_shared = b"\x01" * 16
    v_shared = b"shared-val"
    k_ins = b"\x02" * 16
    v_ins = b"inserted-val"
    k_del = b"\x03" * 16
    v_del = b"deleted-val"
    k_mut = b"\x04" * 16
    v_mut_a = b"remote-mutated-A"
    v_mut_b = b"local-mutated-B"
    k_big = b"\x05" * 16
    v_big = b"\xCD" * 140

    def pack(items):
        keys = b"".join(k for k, _ in items)
        offs, lens, vals = [], [], bytearray()
        for _, v in items:
            offs.append(len(vals))
            lens.append(len(v))
            vals.extend(v)
        return keys, bytes(vals), offs, lens, len(items)

    with ocelot.KvEncoder(cfg) as enc, ocelot.KvDecoder(cfg) as dec:
        rk, rv, ro, rl, rc = pack([(k_shared, v_shared), (k_ins, v_ins), (k_mut, v_mut_a), (k_big, v_big)])
        lk, lv, lo, ll, lc = pack([(k_shared, v_shared), (k_del, v_del), (k_mut, v_mut_b)])
        enc.ingest_batch(rk, count=rc, values=rv, value_offsets=ro, value_lengths=rl)
        dec.ingest_local_batch(lk, count=lc, values=lv, value_offsets=lo, value_lengths=ll)
        frame = enc.emit_cells(0, enc.plan.resolved_max_cells)
        dec.ingest_frame(frame)
        prog = dec.poll()
        check(prog.is_verified, f"KV MAP poll failed: {prog}")
        by_key = {e.key: e for e in dec.entries()}
        check(len(by_key) == 4)
        check(by_key[k_ins].op == ocelot.KvDiffOp.INSERT and by_key[k_ins].value == v_ins)
        check(by_key[k_del].op == ocelot.KvDiffOp.DELETE)
        check(by_key[k_mut].op == ocelot.KvDiffOp.MUTATE and by_key[k_mut].value == v_mut_a)
        check(by_key[k_big].op == ocelot.KvDiffOp.INSERT_OVERSIZE and by_key[k_big].value_bytes == 140)

    ms_cfg = ocelot.KvConfig(
        key_bytes=8,
        mode=ocelot.KvMode.MULTISET,
        value_kind=ocelot.KvValueKind.FIXED,
        value_slot_bytes=0,
        max_records=64,
        max_diff=16,
        session_id=sid,
        exporter=exp,
    )
    with ocelot.KvEncoder(ms_cfg) as enc, ocelot.KvDecoder(ms_cfg) as dec:
        k1 = struct.pack("<Q", 9001)
        enc.upsert(k1, None, 425)
        dec.ingest_local_batch(k1, count=1, multiplicities=[25])
        dec.ingest_frame(enc.emit_cells(0, enc.plan.resolved_max_cells))
        check(dec.poll().is_verified)
        ents = dec.entries()
        check(len(ents) == 1 and ents[0].delta_multiplicity == 400)


def test_page_sync_patch_1rtt_and_oneway_0rtt_v2():
    sid = b"\x52" * 16
    exp = b"\x94" * 32
    rep_map = {
        0: bytes(((i * 17 + 3) & 0xFF) for i in range(4096)),
        1: bytes(((i * 31 + 9) & 0xFF) for i in range(4096)),
        2: bytes(((i * 43 + 5) & 0xFF) for i in range(4096)),
    }
    p1_mut = bytearray(rep_map[1])
    p1_mut[128:256] = b"\xFE" * 128
    prim_map = {0: rep_map[0], 1: bytes(p1_mut), 2: rep_map[2]}

    pnos = [0, 1, 2]
    rep_flat = b"".join(rep_map[p] for p in pnos)
    prim_flat = b"".join(prim_map[p] for p in pnos)

    cfg1 = ocelot.PageConfig(page_bytes=4096, mode=ocelot.PageMode.PATCH_1RTT, subpage_correct_t=1, max_pages=16, max_dirty_pages=8, session_id=sid, exporter=exp)
    with ocelot.PageSync(cfg1) as prim, ocelot.PageSync(cfg1) as rep:
        prim.ingest_pages(pnos, prim_flat)
        rep.ingest_pages(pnos, rep_flat)
        sk = rep.emit_sketch(0, rep.plan.resolved_max_cells)
        patch = prim.build_patch([sk], prim_map)
        res = rep.apply(patch, rep_map)
        check(res.healed_count == 1 and res.actions[0].healed_page == prim_map[1])

    cfg0 = ocelot.PageConfig(page_bytes=4096, mode=ocelot.PageMode.ONEWAY_0RTT, subpage_correct_t=4, max_pages=16, max_dirty_pages=8, session_id=sid, exporter=exp)
    with ocelot.PageSync(cfg0) as prim, ocelot.PageSync(cfg0) as rep:
        prim.ingest_pages(pnos, prim_flat)
        rep.ingest_pages(pnos, rep_flat)
        sk0 = prim.emit_sketch(0, prim.plan.resolved_max_cells)
        res0 = rep.apply(sk0, rep_map)
        check(res0.healed_count == 1 and res0.actions[0].healed_page == prim_map[1])


def test_o2_08_uint32_overflow_rejection_and_scratch_close_drain():
    import threading
    import time

    bad_u32_vals = (-1, 1 << 32, (1 << 32) + 4)
    scfg = ocelot.StreamConfig(key_bytes=8, max_cells=64, max_diff=16)
    splan = scfg.plan(1)
    sycfg = ocelot.SyncConfig(key_bytes=8, max_diff=64, session_id=b"\x11" * 16, exporter=b"\x22" * 32)
    kvcfg = ocelot.KvConfig(key_bytes=8, max_diff=16, session_id=b"\x11" * 16, exporter=b"\x22" * 32)
    pgcfg = ocelot.PageConfig(page_bytes=4096, max_dirty_pages=8, session_id=b"\x11" * 16, exporter=b"\x22" * 32)

    for bad in bad_u32_vals:
        for fn in (
            lambda b=bad: scfg.plan(b),
            lambda b=bad: sycfg.plan(b),
            lambda b=bad: kvcfg.plan(b),
            lambda b=bad: pgcfg.plan(b),
            lambda b=bad: splan.frame_bytes(b, 16),
            lambda b=bad: splan.frame_bytes(0, b),
            lambda b=bad: ocelot.stream_estimated_wire_crossover(b, 8),
            lambda b=bad: ocelot.stream_estimated_wire_crossover(100, b),
            lambda b=bad: ocelot.stream_burst_interleave32_frame(b),
            lambda b=bad: ocelot.stream_schedule_tx_frame(b, 4, True),
            lambda b=bad: ocelot.stream_schedule_tx_frame(0, b, True),
        ):
            raised = False
            try:
                fn()
            except ocelot.OcelotError as e:
                raised = (e.code == ocelot.Status.INVALID_INPUT)
            check(raised, f"Expected INVALID_INPUT on uint32 overflow {bad}")

    # Concurrent NativeScratch.close() while another thread holds `with scratch._native:` and runs an MT ingest!
    mt_cfg = ocelot.StreamConfig(key_bytes=8, max_keys=0, max_cells=4096, max_diff=256)
    keys_blob = u64s_to_bytes(range(1, 65537))
    for _ in range(4):
        scratch = ocelot.MtScratch.for_stream_encoder(mt_cfg, max_threads=4)
        enc = ocelot.StreamEncoder(mt_cfg, num_threads=4, scratch=scratch)
        entered = threading.Event()
        worker_err = []

        def holder(sc=scratch, e=enc, ev=entered, errs=worker_err):
            try:
                with sc._native:
                    ev.set()
                    time.sleep(0.015)  # start MT op inside the 50ms timedwait window!
                    e.ingest_batch(keys_blob)
            except ocelot.OcelotError as oe:
                if oe.code != ocelot.Status.BAD_STATE:
                    errs.append(oe)
            except Exception as exc:
                errs.append(exc)

        t = threading.Thread(target=holder)
        t.start()
        entered.wait(timeout=2.0)
        time.sleep(0.003)
        scratch.close()
        t.join(timeout=5.0)
        enc.close()
        check(not worker_err, f"Unexpected worker error during NativeScratch.close drain: {worker_err}")


def test_c_header_python_enum_status_and_78_exports_parity():
    check(ocelot.api_version() == 2 and ocelot.OCELOT_API_VERSION == 2)
    repo_root = pathlib.Path(__file__).resolve().parents[3]
    hdr = (repo_root / "include" / "ocelot.h").read_text(encoding="utf-8")
    c_apis = sorted(set(re.findall(r"(?m)^OCELOT_API\s+[^;(]+?\b(ocelot_[a-z0-9_]+)\s*\(", hdr)))
    check(len(c_apis) == 80, f"Expected 80 OCELOT_API exports in include/ocelot.h, got {len(c_apis)}")
    for sym in c_apis:
        check(hasattr(_ffi.lib, sym), f"Missing ctypes declaration for {sym} in _ffi.py")

    def c_val(name: str) -> int:
        m = re.search(rf"\b{name}\b\s*(?:=\s*)?(0x[0-9a-fA-F]+u?|\d+u?)", hdr)
        check(m is not None, f"Missing {name} in include/ocelot.h")
        tok = m.group(1).rstrip("uU")
        return int(tok, 0)

    for e in ocelot.Status:
        check(int(e) == c_val(f"OCELOT_{e.name}"), f"Status.{e.name} mismatch")
    for e in ocelot.ISA:
        check(int(e) == c_val(f"OCELOT_ISA_{e.name}"), f"ISA.{e.name} mismatch")
    for e in ocelot.KvMode:
        check(int(e) == c_val(f"OCELOT_KV_MODE_{e.name}"), f"KvMode.{e.name} mismatch")
    for e in ocelot.KvValueKind:
        check(int(e) == c_val(f"OCELOT_KV_VALUE_{e.name}"), f"KvValueKind.{e.name} mismatch")
    for e in ocelot.KvDiffOp:
        check(int(e) == c_val(f"OCELOT_KV_OP_{e.name}"), f"KvDiffOp.{e.name} mismatch")
    for e in ocelot.PageMode:
        check(int(e) == c_val(f"OCELOT_PAGE_MODE_{e.name}"), f"PageMode.{e.name} mismatch")
    for e in ocelot.PageActionOp:
        check(int(e) == c_val(f"OCELOT_PAGE_OP_{e.name}"), f"PageActionOp.{e.name} mismatch")



def test_round3_kv_fixed_value_lengths_and_int32_multiplicity_bounds():
    sid = b"\x42" * 16
    exp = b"\x99" * 32
    fcfg = ocelot.KvConfig(
        key_bytes=8,
        mode=ocelot.KvMode.MAP,
        value_kind=ocelot.KvValueKind.FIXED,
        value_slot_bytes=16,
        max_records=16,
        max_diff=8,
        session_id=sid,
        exporter=exp,
    )
    with ocelot.KvEncoder(fcfg) as enc, ocelot.KvDecoder(fcfg) as dec:
        # B-BUG-P0-03: FIXED mode rejects non-None value_lengths
        for fn in (
            lambda: enc.ingest_batch(b"\x01" * 8, values=b"\xaa" * 16, value_lengths=[8]),
            lambda: dec.ingest_local_batch(b"\x01" * 8, values=b"\xaa" * 16, value_lengths=[8]),
        ):
            raised = False
            try:
                fn()
            except ocelot.OcelotError as e:
                raised = (e.code == ocelot.Status.INVALID_INPUT)
            check(raised, "Expected INVALID_INPUT for FIXED KV batch with value_lengths")

    mcfg = ocelot.KvConfig(
        key_bytes=8,
        mode=ocelot.KvMode.MULTISET,
        value_kind=ocelot.KvValueKind.FIXED,
        value_slot_bytes=0,
        max_records=16,
        max_diff=8,
        session_id=sid,
        exporter=exp,
    )
    with ocelot.KvEncoder(mcfg) as menc, ocelot.KvDecoder(mcfg) as mdec:
        # B-BUG-P2-37: Out-of-range int32 multiplicities rejected instead of mod-2^32 wrap
        for bad_m in (1 << 31, (1 << 32) + 1, -(1 << 31) - 1, -(1 << 40)):
            for fn in (
                lambda m=bad_m: menc.ingest_batch(b"\x02" * 8, multiplicities=[m]),
                lambda m=bad_m: mdec.ingest_local_batch(b"\x02" * 8, multiplicities=[m]),
                lambda m=bad_m: menc.upsert(b"\x02" * 8, None, m),
            ):
                raised = False
                try:
                    fn()
                except ocelot.OcelotError as e:
                    raised = (e.code == ocelot.Status.INVALID_INPUT)
                check(raised, f"Expected INVALID_INPUT for out-of-range multiplicity {bad_m}")


def test_round5_python_commitments_auto_max_cells_public_session_digest_only_and_overflow():
    check(ocelot.OCELOT_VERSION_MAJOR == 2 and ocelot.OCELOT_VERSION_MINOR == 1 and ocelot.OCELOT_VERSION_PATCH == 0)
    for name in ocelot.__all__:
        check(hasattr(ocelot, name), f"Missing {name} in ocelot module despite __all__")

    sid = b"\x45" * 16
    exp = b"\x89" * 32

    # 1. stream_auto_max_cells & max_cells == 0 auto-sizing across all 4 schedules + peel_gate_x100
    check(ocelot.stream_auto_max_cells(0, ocelot.Schedule.AUTO) == ocelot.stream_auto_max_cells(64, ocelot.Schedule.AUTO))
    check(ocelot.stream_auto_max_cells(100_000_000, ocelot.Schedule.BETA_120) == 16777216)
    for sched in (ocelot.Schedule.AUTO, ocelot.Schedule.BETA_120, ocelot.Schedule.BETA_162, ocelot.Schedule.HARMONIC):
        auto_c = ocelot.stream_auto_max_cells(48, sched)
        cfg0 = ocelot.StreamConfig(key_bytes=8, schedule=sched, max_cells=0, max_diff=48, peel_gate_x100=115, session_id=sid, exporter=exp)
        cfgE = ocelot.StreamConfig(key_bytes=8, schedule=sched, max_cells=auto_c, max_diff=48, peel_gate_x100=115, session_id=sid, exporter=exp)
        p0 = cfg0.plan(1)
        pE = cfgE.plan(1)
        check(p0.encoder_workspace_bytes == pE.encoder_workspace_bytes)
        check(p0.decoder_workspace_bytes == pE.decoder_workspace_bytes)
        rem_k = u64s_to_bytes(list(range(1, 80)) + [9001, 9002, 9003])
        loc_k = u64s_to_bytes(list(range(1, 80)) + [8001, 8002])
        with ocelot.StreamEncoder(cfg0) as enc, ocelot.StreamDecoder(cfg0) as dec:
            enc.ingest_batch(rem_k)
            dec.ingest_local_batch(loc_k)
            dec.ingest_frame(enc.emit_cells(0, auto_c))
            prog = dec.poll(0xFFFFFFFF, True)
            check(prog.is_verified and prog.remote_count == 3 and prog.local_count == 2)

    # 2. StreamEncoder.commitment() stateful vs stateless (track_commitment) + remote_commitment verification
    rem_keys = u64s_to_bytes(range(100, 140))
    loc_keys = u64s_to_bytes(list(range(100, 135)) + [500, 501])
    scfg_stateful = ocelot.StreamConfig(key_bytes=8, max_keys=128, max_cells=0, max_diff=32, session_id=sid, exporter=exp)
    scfg_lazy_off = ocelot.StreamConfig(key_bytes=8, max_keys=0, max_cells=0, max_diff=32, session_id=sid, exporter=exp, track_commitment=False)
    scfg_lazy_on = ocelot.StreamConfig(key_bytes=8, max_keys=0, max_cells=0, max_diff=32, session_id=sid, exporter=exp, track_commitment=True)

    with ocelot.StreamEncoder(scfg_lazy_off) as e_off:
        e_off.ingest_batch(rem_keys)
        with pytest.raises(ocelot.OcelotError) as exc_off:
            e_off.commitment()
        check(exc_off.value.code == ocelot.Status.BAD_STATE)

    with ocelot.StreamEncoder(scfg_stateful) as e_st, ocelot.StreamEncoder(scfg_lazy_on) as e_on:
        e_st.ingest_batch(rem_keys)
        e_on.ingest_batch(rem_keys)
        cmt_st = e_st.commitment()
        cmt_on = e_on.commitment()
        check(len(cmt_st) == 32 and cmt_st == cmt_on)
        frame = e_on.emit_cells(0, ocelot.stream_auto_max_cells(32))

    # Closed encoder fails closed with BAD_STATE
    with pytest.raises(ocelot.OcelotError) as exc_closed:
        e_st.commitment()
    check(exc_closed.value.code == ocelot.Status.BAD_STATE)

    dec_ok_cfg = ocelot.StreamConfig(key_bytes=8, max_keys=128, max_cells=0, max_diff=32, session_id=sid, exporter=exp, remote_commitment=cmt_st)
    with ocelot.StreamDecoder(dec_ok_cfg) as dec_ok:
        dec_ok.ingest_local_batch(loc_keys)
        dec_ok.ingest_frame(frame)
        check(dec_ok.poll(0xFFFFFFFF, True).is_verified)

    bad_cmt = bytearray(cmt_st)
    bad_cmt[0] ^= 0x01
    dec_bad_cfg = ocelot.StreamConfig(key_bytes=8, max_keys=128, max_cells=0, max_diff=32, session_id=sid, exporter=exp, remote_commitment=bytes(bad_cmt))
    with ocelot.StreamDecoder(dec_bad_cfg) as dec_bad:
        dec_bad.ingest_local_batch(loc_keys)
        dec_bad.ingest_frame(frame)
        with pytest.raises(ocelot.OcelotError) as exc_tamper:
            dec_bad.poll(0xFFFFFFFF, True)
        check(exc_tamper.value.code == ocelot.Status.CORRUPT)

    # 3. Enforce PUBLIC_SESSION on KV and Page when exporter is None
    with pytest.raises(ocelot.OcelotError) as exc_kv_pub:
        ocelot.KvConfig(key_bytes=8, max_diff=16, session_id=sid, exporter=None, flags=0).plan(1)
    check(exc_kv_pub.value.code == ocelot.Status.INVALID_INPUT)
    check(ocelot.KvConfig(key_bytes=8, max_diff=16, session_id=sid, exporter=None, flags=ocelot.OCELOT_KV_FLAG_PUBLIC_SESSION).plan(1).resolved_max_cells > 0)

    with pytest.raises(ocelot.OcelotError) as exc_pg_pub:
        ocelot.PageConfig(page_bytes=4096, max_dirty_pages=8, session_id=sid, exporter=None, flags=0).plan(1)
    check(exc_pg_pub.value.code == ocelot.Status.INVALID_INPUT)
    check(ocelot.PageConfig(page_bytes=4096, max_dirty_pages=8, session_id=sid, exporter=None, flags=ocelot.OCELOT_PAGE_FLAG_PUBLIC_SESSION).plan(1).resolved_max_cells > 0)

    # 4. KvEncoder.commitment(), merge_partial, reset, KvWireHeader.decode & remote_commitment
    kv_st_cfg = ocelot.KvConfig(
        key_bytes=8, mode=ocelot.KvMode.MAP, value_kind=ocelot.KvValueKind.VARLEN, value_slot_bytes=32,
        flags=ocelot.OCELOT_KV_FLAG_PUBLIC_SESSION, max_records=64, max_diff=16, session_id=sid, exporter=None,
    )
    kv_lz_off = ocelot.KvConfig(
        key_bytes=8, mode=ocelot.KvMode.MAP, value_kind=ocelot.KvValueKind.VARLEN, value_slot_bytes=32,
        flags=ocelot.OCELOT_KV_FLAG_PUBLIC_SESSION, max_records=0, max_diff=16, session_id=sid, exporter=None,
    )
    kv_lz_on = ocelot.KvConfig(
        key_bytes=8, mode=ocelot.KvMode.MAP, value_kind=ocelot.KvValueKind.VARLEN, value_slot_bytes=32,
        flags=ocelot.OCELOT_KV_FLAG_PUBLIC_SESSION | ocelot.OCELOT_KV_FLAG_COMMITMENT,
        max_records=0, max_diff=16, session_id=sid, exporter=None,
    )
    k_a, v_a = struct.pack("<Q", 11), b"alpha"
    k_b, v_b = struct.pack("<Q", 22), b"bravo-val"

    with ocelot.KvEncoder(kv_lz_off) as ke_off:
        ke_off.ingest_batch(k_a, count=1, values=v_a, value_lengths=[len(v_a)])
        with pytest.raises(ocelot.OcelotError) as exc_kv_off:
            ke_off.commitment()
        check(exc_kv_off.value.code == ocelot.Status.BAD_STATE)

    with ocelot.KvEncoder(kv_st_cfg) as ke_st, ocelot.KvEncoder(kv_lz_on) as ke_p1, ocelot.KvEncoder(kv_lz_on) as ke_p2:
        ke_st.upsert(k_a, v_a)
        ke_st.upsert(k_b, v_b)
        ke_p1.ingest_batch(k_a, count=1, values=v_a, value_lengths=[len(v_a)])
        ke_p2.ingest_batch(k_b, count=1, values=v_b, value_lengths=[len(v_b)])
        ke_p1.merge_partial(ke_p2)
        kv_cmt = ke_st.commitment()
        check(len(kv_cmt) == 32 and kv_cmt == ke_p1.commitment())

        f0 = ke_st.emit_cells(0, 16)
        f1 = ke_st.emit_cells(16, ke_st.plan.resolved_max_cells - 16)
        h0, hb0 = ocelot.decode_kv_wire_header(f0)
        h1, hb1 = ocelot.KvWireHeader.decode(f1)
        check(hb0 == 48 and h0.magic == ocelot.OCELOT_KV_WIRE_MAGIC_ANCHOR and h0.session_id == sid)
        check(hb1 == 20 and h1.magic == ocelot.OCELOT_KV_WIRE_MAGIC_CONT and h1.cell_start == 16)

        # Reset keep_records=True onto rotated session updates session-keyed commitment
        sid2 = b"\x46" * 16
        kv_st_cfg2 = ocelot.KvConfig(
            key_bytes=8, mode=ocelot.KvMode.MAP, value_kind=ocelot.KvValueKind.VARLEN, value_slot_bytes=32,
            flags=ocelot.OCELOT_KV_FLAG_PUBLIC_SESSION, max_records=64, max_diff=16, session_id=sid2, exporter=None,
        )
        ke_st.reset(kv_st_cfg2, keep_records=True)
        kv_cmt2 = ke_st.commitment()
        check(kv_cmt2 != kv_cmt)
        f_rot = ke_st.emit_cells(0, ke_st.plan.resolved_max_cells)

    kv_dec_ok = ocelot.KvConfig(
        key_bytes=8, mode=ocelot.KvMode.MAP, value_kind=ocelot.KvValueKind.VARLEN, value_slot_bytes=32,
        flags=ocelot.OCELOT_KV_FLAG_PUBLIC_SESSION, max_records=64, max_diff=16, session_id=sid,
        exporter=None, remote_commitment=kv_cmt,
    )
    with ocelot.KvDecoder(kv_dec_ok) as kd:
        kd.ingest_local_batch(k_a, count=1, values=v_a, value_lengths=[len(v_a)])
        kd.ingest_frame(f0)
        kd.ingest_frame(f1)
        check(kd.poll().is_verified and len(kd.entries()) == 1 and kd.entries()[0].value == v_b)

        # Reset decoder onto rotated session with kv_cmt2
        kv_dec_rot = ocelot.KvConfig(
            key_bytes=8, mode=ocelot.KvMode.MAP, value_kind=ocelot.KvValueKind.VARLEN, value_slot_bytes=32,
            flags=ocelot.OCELOT_KV_FLAG_PUBLIC_SESSION, max_records=64, max_diff=16, session_id=sid2,
            exporter=None, remote_commitment=kv_cmt2,
        )
        kd.reset(kv_dec_rot, keep_records=True)
        kd.ingest_frame(f_rot)
        check(kd.poll().is_verified and len(kd.entries()) == 1)

        bad_kv_cmt = bytearray(kv_cmt2)
        bad_kv_cmt[31] ^= 0x80
        kv_dec_bad = ocelot.KvConfig(
            key_bytes=8, mode=ocelot.KvMode.MAP, value_kind=ocelot.KvValueKind.VARLEN, value_slot_bytes=32,
            flags=ocelot.OCELOT_KV_FLAG_PUBLIC_SESSION, max_records=64, max_diff=16, session_id=sid2,
            exporter=None, remote_commitment=bytes(bad_kv_cmt),
        )
        kd.reset(kv_dec_bad, keep_records=True)
        kd.ingest_frame(f_rot)
        with pytest.raises(ocelot.OcelotError) as exc_kv_bad:
            kd.poll()
        check(exc_kv_bad.value.code == ocelot.Status.CORRUPT)

    # 5. PageSync DIGEST_ONLY (44 B cells across 4/8/16 KiB) + PageSync.reset
    for pb in (4096, 8192, 16384):
        dcfg = ocelot.PageConfig(
            page_bytes=pb, mode=ocelot.PageMode.PATCH_1RTT,
            flags=ocelot.OCELOT_PAGE_FLAG_PUBLIC_SESSION | ocelot.OCELOT_PAGE_FLAG_DIGEST_ONLY,
            max_pages=8, max_dirty_pages=4, session_id=sid, exporter=None,
        )
        check(dcfg.plan(1).sketch_cell_bytes == 44)
    with pytest.raises(ocelot.OcelotError) as exc_do_0rtt:
        ocelot.PageConfig(
            page_bytes=4096, mode=ocelot.PageMode.ONEWAY_0RTT,
            flags=ocelot.OCELOT_PAGE_FLAG_PUBLIC_SESSION | ocelot.OCELOT_PAGE_FLAG_DIGEST_ONLY,
            max_dirty_pages=4, session_id=sid, exporter=None,
        ).plan(1)
    check(exc_do_0rtt.value.code == ocelot.Status.UNSUPPORTED_FLAGS)

    pg_do_cfg = ocelot.PageConfig(
        page_bytes=4096, mode=ocelot.PageMode.PATCH_1RTT,
        flags=ocelot.OCELOT_PAGE_FLAG_PUBLIC_SESSION | ocelot.OCELOT_PAGE_FLAG_DIGEST_ONLY,
        max_pages=8, max_dirty_pages=4, session_id=sid, exporter=None,
    )
    p0_base = bytes((i * 13 + 7) & 0xFF for i in range(4096))
    p1_base = bytes((i * 29 + 3) & 0xFF for i in range(4096))
    p1_prim = bytearray(p1_base)
    p1_prim[512:576] = b"\xAA" * 64
    rep_m = {0: p0_base, 1: p1_base}
    prim_m = {0: p0_base, 1: bytes(p1_prim)}
    with ocelot.PageSync(pg_do_cfg) as ps_p, ocelot.PageSync(pg_do_cfg) as ps_r:
        ps_p.ingest_pages([0, 1], p0_base + bytes(p1_prim))
        ps_r.ingest_pages([0, 1], p0_base + p1_base)
        sk = ps_r.emit_sketch(0, ps_r.plan.resolved_max_cells)
        patch = ps_p.build_patch([sk], prim_m)
        res = ps_r.apply(patch, rep_m)
        check(res.healed_count == 1 and res.actions[0].healed_page == bytes(p1_prim))
        ps_p.reset()
        ps_r.reset()

    # 6. MULTISET signed int32_t overflow guard (INT32_MAX / -(INT32_MAX) succeed; +2^31 and -2^31 fail closed with CAPACITY)
    ms_cfg = ocelot.KvConfig(
        key_bytes=8, mode=ocelot.KvMode.MULTISET, value_kind=ocelot.KvValueKind.FIXED, value_slot_bytes=0,
        flags=ocelot.OCELOT_KV_FLAG_PUBLIC_SESSION, max_records=16, max_diff=8, session_id=sid, exporter=None,
    )
    k_ms = struct.pack("<Q", 0xCAFE1234)
    with ocelot.KvEncoder(ms_cfg) as me, ocelot.KvDecoder(ms_cfg) as md:
        me.upsert(k_ms, None, 2147483647)
        md.ingest_frame(me.emit_cells(0, me.plan.resolved_max_cells))
        check(md.poll().is_verified and md.entries()[0].delta_multiplicity == 2147483647)

        me.reset()
        md.reset()
        me.upsert(k_ms, None, 2000000000)
        md.ingest_local_batch(k_ms, count=1, multiplicities=[-147483648])
        md.ingest_frame(me.emit_cells(0, me.plan.resolved_max_cells))
        with pytest.raises(ocelot.OcelotError) as exc_ovf_pos:
            md.poll()
        check(exc_ovf_pos.value.code == ocelot.Status.CAPACITY)

        me.reset()
        md.reset()
        me.upsert(k_ms, None, -1)
        md.ingest_local_batch(k_ms, count=1, multiplicities=[2147483647])
        md.ingest_frame(me.emit_cells(0, me.plan.resolved_max_cells))
        with pytest.raises(ocelot.OcelotError) as exc_ovf_neg:
            md.poll()
        check(exc_ovf_neg.value.code == ocelot.Status.CAPACITY)


def test_round6_adversarial_regressions() -> None:
    sid = b"\x6B" + b"\x00" * 15
    kcfg = ocelot.KvConfig(
        key_bytes=8,
        mode=ocelot.KvMode.MAP,
        value_kind=ocelot.KvValueKind.VARLEN,
        value_slot_bytes=16,
        flags=ocelot.OCELOT_KV_FLAG_PUBLIC_SESSION,
        max_records=16,
        max_diff=8,
        session_id=sid,
    )
    with ocelot.KvEncoder(kcfg) as ke, ocelot.KvDecoder(kcfg) as kd:
        # Reject integer fake-zero-buffer injection (`bytes(int)`) across all KV entrypoints
        with pytest.raises(TypeError):
            ke.ingest_batch(64)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            ke.ingest_batch(b"\x01" * 8, count=1, values=16, value_lengths=[4])  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            ke.upsert(b"\x01" * 8, 16)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            kd.ingest_local_batch(64)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            kd.ingest_frame(64)  # type: ignore[arg-type]
        with pytest.raises(ocelot.OcelotError) as exc_stride:
            ke.ingest_batch(b"\x01" * 8, count=1, values=b"abcd", value_lengths=[4], value_stride=-1)
        check(exc_stride.value.code == ocelot.Status.INVALID_SIZE)

    pcfg = ocelot.PageConfig(
        page_bytes=4096,
        mode=ocelot.PageMode.PATCH_1RTT,
        subpage_correct_t=1,
        flags=ocelot.OCELOT_PAGE_FLAG_PUBLIC_SESSION,
        max_pages=16,
        max_dirty_pages=4,
        session_id=sid,
    )
    with ocelot.PageSync(pcfg) as ps:
        # Reject integer / non-sequence fake-zero-buffer injection and 618 GB OOM on emit_sketch
        with pytest.raises(TypeError):
            ps.ingest_pages([0], 4096)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            ps.ingest_pages([], 4096)  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            ps.build_patch(b"OCPG", {})  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            ps.build_patch([64], {})  # type: ignore[list-item]
        with pytest.raises(TypeError):
            ps.apply(64, {})  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            ps.apply(b"OCPD", [b"\x00" * 4096])  # type: ignore[arg-type]
        with pytest.raises(ocelot.OcelotError):
            ps.apply(b"OCPD", {-1: b"\x00" * 4096})

        with pytest.raises(ocelot.OcelotError) as exc_sk1:
            ps.emit_sketch(0, 0xFFFFFFFF)
        check(exc_sk1.value.code == ocelot.Status.INVALID_SIZE)
        with pytest.raises(ocelot.OcelotError) as exc_sk0:
            ps.emit_sketch(0, 0)
        check(exc_sk0.value.code == ocelot.Status.INVALID_SIZE)
