import os
import copy
import gc
import importlib.util
import pathlib
import signal
import struct
import subprocess
import sys
import threading
import time
import tracemalloc
import weakref
import pytest

import ocelot
from ocelot import _py_mt


def _pack_u64s(vals):
    return b"".join(struct.pack("<Q", v) for v in vals)


def test_exact_59_ocelot_exports_in_shared_library():
    """P1-27 / C8 / R2-Nit-01: Assert exact 59 (59 @@OCELOT_1.0) exports (versioned on ELF, _ocelot_* on Mach-O)."""
    macho = sys.platform == "darwin"
    out = subprocess.check_output(
        ["nm", *(["-gU"] if macho else ["-D", "--defined-only"]), str(ocelot.LIB_PATH)], text=True
    )
    exported = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 3 and (macho or parts[1] == "T"):
            assert parts[1] == "T", line
            exported.add(parts[2])
    if macho:
        expected = {f"_{sym}" for sym in ocelot.EXPORTS_59}
    else:
        expected = {f"{sym}@@OCELOT_1.0" for sym in ocelot.EXPORTS_59}
    assert len(ocelot.EXPORTS_59) == 59
    assert exported == expected, f"mismatch: {exported ^ expected}"
    assert len(exported) == 59


def test_diagnostics_defaults_and_wire_header():
    assert ocelot.api_version() == ocelot.OCELOT_API_VERSION
    assert ocelot.workspace_alignment() == 64
    assert ocelot.active_isa(ocelot.Isa.SCALAR) == ocelot.Isa.SCALAR
    assert ocelot.status_string(0) == "OCELOT_OK"
    assert ocelot.stream_recommended_max_diff(10000, 8, ocelot.StreamProfile.PAIR3_21B) > 0

    # P1-25: Default flags must match C ocelot_stream_config_init (OCELOT_STREAM_FLAG_S3_ESCAPE)
    cfg_default = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=512,
        max_cells=256,
        max_diff=128,
    )
    assert cfg_default.flags == ocelot.OCELOT_STREAM_FLAG_S3_ESCAPE

    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=512,
        max_cells=256,
        max_diff=128,
        flags=ocelot.OCELOT_STREAM_FLAG_PINSKETCH_D32,
        session_id=b"\xAB" * 16,
    )
    ew, dw = cfg.pinsketch_workspace_bytes()
    assert ew > 0 and dw > 0

    hdr = ocelot.StreamWireHeader(
        magic=ocelot.OCELOT_STREAM_WIRE_MAGIC_ANCHOR,
        version_major=1,
        version_minor=0,
        profile=int(ocelot.StreamProfile.PAIR3_21B),
        flags=ocelot.OCELOT_STREAM_FLAG_PINSKETCH_D32,
        cell_start=0,
        cell_count=16,
        session_id=b"\x11" * 16,
        vtc_sum128=b"\x22" * 16,
    )
    raw = hdr.encode()
    assert len(raw) == 48
    decoded, consumed = ocelot.StreamWireHeader.decode(memoryview(raw))
    assert consumed == 48
    assert decoded == hdr


def test_packet0_mt_scratch_merge_live_ops_and_reset():
    shared = [(0x1000000000000000 + i * 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF for i in range(600)]
    only_a = [0xAAAA000000000001 + i for i in range(6)]
    only_b = [0xBBBB000000000001 + i for i in range(4)]

    a_bytes = bytearray(_pack_u64s(shared + only_a))
    b_bytes = _pack_u64s(shared + only_b)

    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=2048,
        max_cells=512,
        max_diff=512,
        flags=ocelot.OCELOT_STREAM_FLAG_PINSKETCH_D32 | ocelot.OCELOT_STREAM_FLAG_PRF_AES128_MMO,
        session_id=b"\x42" * 16,
    )

    with ocelot.StreamEncoder(cfg) as e1, ocelot.StreamEncoder(cfg) as e4, ocelot.StreamDecoder(cfg) as dec, ocelot.StreamMtScratch(cfg, 4) as scratch:
        e1.ingest_batch(a_bytes)
        # P1-24 regression: bytearray MUST be immediately resizable (no retained ctypes.cast export cycle)
        orig_len = len(a_bytes)
        a_bytes.extend(b"\x00" * 8)
        del a_bytes[orig_len:]

        # P0-11: caller-owned reusable StreamMtScratch zero-alloc hot path
        e4.ingest_batch_mt_with_scratch(a_bytes, num_threads=4, scratch=scratch)
        tmp = struct.pack("<Q", 0xDEADBEEFCAFEBABE)
        e1.add_key(tmp)
        e1.remove_key(tmp)

        pkt0_1 = e1.emit_packet0()
        pkt0_4 = e4.emit_packet0()
        assert pkt0_1 == pkt0_4

        # Partial merge parity
        half = (len(shared + only_a) // 2) * 8
        with ocelot.StreamEncoder(cfg) as em0, ocelot.StreamEncoder(cfg) as em1:
            em0.ingest_batch(a_bytes[:half])
            em1.ingest_batch(a_bytes[half:])
            em0.merge_partial(em1)
            assert em0.emit_packet0() == pkt0_1

        dec.ingest_local_batch(b_bytes)
        dec.ingest_remote_frame(pkt0_1)
        assert dec.try_packet0() == ocelot.DecodeProgress.SOLVED
        diff = dec.extract_diff()
        assert diff.remote_keys() == [struct.pack("<Q", x) for x in sorted(only_a)]
        assert diff.local_keys() == [struct.pack("<Q", x) for x in sorted(only_b)]

        # Reset(keep_keys=True) with new session ID
        cfg2 = ocelot.StreamConfig(
            profile=cfg.profile,
            key_bytes=cfg.key_bytes,
            max_keys=cfg.max_keys,
            max_cells=cfg.max_cells,
            max_diff=cfg.max_diff,
            flags=cfg.flags,
            session_id=b"\x99" * 16,
        )
        e1.reset(cfg2, keep_keys=True)
        dec.reset(cfg2, keep_keys=True)
        dec.ingest_remote_frame(e1.emit_packet0())
        assert dec.try_packet0() == ocelot.DecodeProgress.SOLVED


def test_p0_7_mt_thread_start_failure_never_silently_reconciles_empty(monkeypatch):
    """P0-7 regression: native pthread_create failure (0 workers spawned) must reconcile exact keys."""
    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=64,
        max_cells=64,
        max_diff=32,
        session_id=b"\x71" * 16,
    )
    remote_keys = _pack_u64s([0x101, 0x202, 0x303, 0x404])

    orig_scratch = _py_mt.NativeScratch
    monkeypatch.setattr(_py_mt, "NativeScratch", lambda b, a, n, _fa=-1: orig_scratch(b, a, n, 0))

    with ocelot.StreamEncoder(cfg) as enc, ocelot.StreamDecoder(cfg) as dec:
        enc.ingest_batch_mt(remote_keys, num_threads=4)
        assert enc._mt_scratch is not None
        assert enc._mt_scratch._native.stats() == (0, 0, True)
        frame = enc.emit_cells(0, 32)
        dec.ingest_local_batch(b"")
        dec.ingest_remote_frame(frame)
        assert dec.peel_all() == ocelot.DecodeProgress.SOLVED
        diff = dec.extract_diff()
        assert diff.remote_keys() == [struct.pack("<Q", x) for x in [0x101, 0x202, 0x303, 0x404]]
        assert diff.local_keys() == []


def test_p0_8_mutable_caller_config_cannot_corrupt_handles():
    """P0-8 regression: mutating caller StreamConfig after init must not affect StreamEncoder or StreamDecoder."""
    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=64,
        max_cells=64,
        max_diff=32,
        session_id=b"\x81" * 16,
    )
    with ocelot.StreamEncoder(cfg) as enc, ocelot.StreamDecoder(cfg) as dec:
        # Mutate caller's StreamConfig aggressively after init
        cfg.key_bytes = 16
        cfg.profile = ocelot.StreamProfile.KEY256_PAIR3
        cfg.flags = 0

        a_keys = _pack_u64s([10, 20])
        enc.ingest_batch(a_keys)
        frame = enc.emit_cells(0, 32)
        dec.ingest_local_batch(b"")
        dec.ingest_remote_frame(frame)
        assert dec.peel_all() == ocelot.DecodeProgress.SOLVED
        diff = dec.extract_diff()
        assert diff.key_bytes == 8
        assert diff.remote_keys() == [struct.pack("<Q", 10), struct.pack("<Q", 20)]


def test_p0_10_p1_22_p2_10_ownership_narrowing_and_failed_ctor():
    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=64,
        max_cells=64,
        max_diff=32,
    )
    # P0-10: Reject copy/deepcopy/pickle + safe concurrent close()
    with ocelot.StreamEncoder(cfg) as enc, ocelot.StreamDecoder(cfg) as dec, ocelot.StreamMtScratch(cfg, 2) as scratch:
        for obj in (enc, dec, scratch):
            with pytest.raises(TypeError):
                copy.copy(obj)
            with pytest.raises(TypeError):
                copy.deepcopy(obj)
        with pytest.raises(ocelot.OcelotError):
            enc.merge_partial(enc)

    # Concurrent close race test
    enc2 = ocelot.StreamEncoder(cfg)
    threads = [threading.Thread(target=enc2.close) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    # P1-22: Reject uint32 narrowing wrap (2^32 + 8 must NOT wrap to 8!)
    bad_cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=(1 << 32) + 8,
        max_keys=64,
        max_cells=64,
        max_diff=32,
    )
    with pytest.raises(OverflowError):
        ocelot.StreamEncoder(bad_cfg)
    with pytest.raises(OverflowError):
        ocelot.stream_frame_bytes_bound(ocelot.StreamProfile.PAIR3_21B, 0, 0, (1 << 32) + 1)
    with pytest.raises(OverflowError):
        ocelot.stream_recommended_max_diff(100, (1 << 32) + 8, ocelot.StreamProfile.PAIR3_21B)

    # P2-10: Early constructor failure must not trigger AttributeError in __del__
    with pytest.raises(ValueError):
        ocelot.StreamEncoder(
            ocelot.StreamConfig(
                profile=ocelot.StreamProfile.PAIR3_21B,
                key_bytes=8,
                max_keys=64,
                max_cells=64,
                max_diff=32,
                session_id=b"short",
            )
        )
    gc.collect()


def test_singleton_s3_escape_and_errors():
    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.SINGLETON_13B,
        key_bytes=8,
        max_keys=256,
        max_cells=128,
        max_diff=64,
        flags=ocelot.OCELOT_STREAM_FLAG_S3_ESCAPE,
        session_id=b"\x19" * 16,
    )
    with ocelot.StreamEncoder(cfg) as enc, ocelot.StreamDecoder(cfg) as dec:
        with pytest.raises(ocelot.OcelotError):
            enc.ingest_batch(b"12345")
        ka = struct.pack("<Q", 0x1111222233334444)
        kb = struct.pack("<Q", 0x5555666677778888)
        enc.ingest_batch(ka)
        dec.ingest_local_batch(kb)
        frame = enc.emit_cells(0, 16)
        dec.ingest_remote_frame(frame)
        prog = dec.peel_all()
        if prog == ocelot.DecodeProgress.STALLED:
            prog = dec.try_s3_escape()
        assert prog == ocelot.DecodeProgress.SOLVED
        diff = dec.extract_diff()
        assert diff.only_remote == ka
        assert diff.only_local == kb


def test_r2_p0_7_no_lingering_callback_across_batches_and_two_keys_four_threads(monkeypatch):
    """R2/R3/R5 P0-7 regression:
    1) Partial pthread_create failures (fail_after=0,1,2) cleanly join started workers, switch to
       sync fallback with 0 live leaked workers, and reconcile exact parity across consecutive batches.
    2) 2 keys with 4 requested threads (eff_threads = 2) succeeds cleanly without poisoning encoder.
    """
    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=64,
        max_cells=64,
        max_diff=32,
        session_id=b"\x72" * 16,
    )
    batch1 = _pack_u64s([0x101, 0x202, 0x303, 0x404])
    batch2 = _pack_u64s([0x505, 0x606, 0x707, 0x808])
    orig_scratch = _py_mt.NativeScratch

    for fail_after in (0, 1, 2):
        with ocelot.StreamEncoder(cfg) as enc, ocelot.StreamDecoder(cfg) as dec:
            monkeypatch.setattr(
                _py_mt, "NativeScratch", lambda b, a, n, _fa=-1, fa=fail_after: orig_scratch(b, a, n, fa)
            )
            enc.ingest_batch_mt(batch1, num_threads=4)
            assert enc._mt_scratch is not None
            w_cnt, spawn_cnt, sync_only = enc._mt_scratch._native.stats()
            assert w_cnt == 0 and spawn_cnt == fail_after and sync_only is True

            monkeypatch.setattr(_py_mt, "NativeScratch", orig_scratch)
            for _ in range(5):
                enc.reset(cfg, keep_keys=False)
                enc.ingest_batch_mt(batch2, num_threads=4)

            frame = enc.emit_cells(0, 32)
            dec.ingest_local_batch(b"")
            dec.ingest_remote_frame(frame)
            assert dec.peel_all() == ocelot.DecodeProgress.SOLVED
            diff = dec.extract_diff()
            assert diff.remote_keys() == [struct.pack("<Q", x) for x in [0x505, 0x606, 0x707, 0x808]]
            assert diff.local_keys() == []

    # 2 keys with 4 requested threads (C++ runs eff_threads=2; must NOT poison encoder!)
    two_keys = _pack_u64s([0x901, 0x902])
    with ocelot.StreamEncoder(cfg) as enc2, ocelot.StreamDecoder(cfg) as dec2, ocelot.StreamMtScratch(cfg, 4) as scratch:
        enc2.ingest_batch_mt(two_keys, num_threads=4)
        frame1 = enc2.emit_cells(0, 32)
        enc2.reset(cfg, keep_keys=False)
        enc2.ingest_batch_mt_with_scratch(two_keys, num_threads=4, scratch=scratch)
        frame2 = enc2.emit_cells(0, 32)
        assert frame1 == frame2

        dec2.ingest_local_batch(b"")
        dec2.ingest_remote_frame(frame2)
        assert dec2.peel_all() == ocelot.DecodeProgress.SOLVED
        diff2 = dec2.extract_diff()
        assert diff2.remote_keys() == [struct.pack("<Q", 0x901), struct.pack("<Q", 0x902)]


def test_r2_p1_reset_shrink_64_to_32_then_default_mt_ingest():
    """R2 Python P1 regression: reset(max_cells 64 -> 32) then default & external MT ingest succeed."""
    cfg64 = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=128,
        max_cells=64,
        max_diff=32,
        session_id=b"\x64" * 16,
    )
    cfg32 = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=128,
        max_cells=32,
        max_diff=16,
        session_id=b"\x32" * 16,
    )
    keys = _pack_u64s([1, 2, 3, 4, 5, 6, 7, 8])
    with ocelot.StreamEncoder(cfg64) as enc, ocelot.StreamDecoder(cfg32) as dec:
        enc.reset(cfg32, keep_keys=False)
        enc.ingest_batch_mt(keys, num_threads=4)
        frame = enc.emit_cells(0, 32)
        with ocelot.StreamMtScratch(cfg32, 4) as scratch32:
            enc.reset(cfg32, keep_keys=False)
            enc.ingest_batch_mt_with_scratch(keys, num_threads=4, scratch=scratch32)
            assert enc.emit_cells(0, 32) == frame
        dec.ingest_local_batch(b"")
        dec.ingest_remote_frame(frame)
        assert dec.peel_all() == ocelot.DecodeProgress.SOLVED
        assert len(dec.extract_diff().remote_keys()) == 8


_WHITEBOX_HOOK_PKG_ROOT = None


def _ensure_whitebox_hook_pkg_root() -> str:
    global _WHITEBOX_HOOK_PKG_ROOT
    if _WHITEBOX_HOOK_PKG_ROOT is not None:
        return _WHITEBOX_HOOK_PKG_ROOT
    import atexit
    import platform
    import shutil
    import subprocess
    import sysconfig
    import tempfile

    tmp_root = pathlib.Path(tempfile.mkdtemp(prefix="ocelot_py_wb_hooks_"))
    atexit.register(lambda: shutil.rmtree(tmp_root, ignore_errors=True))
    src_pkg = pathlib.Path(ocelot.__file__).resolve().parent
    py_root = pathlib.Path(__file__).resolve().parent.parent
    repo_root = py_root.parent.parent
    dst_pkg = tmp_root / "ocelot"
    dst_pkg.mkdir(parents=True, exist_ok=True)
    for item in src_pkg.iterdir():
        if item.name.startswith("_py_mt") and item.suffix in (".so", ".pyd", ".dylib", ".dll"):
            continue
        if item.is_file():
            shutil.copy2(item, dst_pkg / item.name)
    ext_suffix = sysconfig.get_config_var("EXT_SUFFIX") or ".so"
    out_so = dst_pkg / f"_py_mt{ext_suffix}"
    c_src = py_root / "ocelot" / "_py_mt.c"
    inc_root = (py_root / "_ocelot_native" / "include") if (py_root / "_ocelot_native" / "include" / "ocelot.h").is_file() else (repo_root / "include")
    cc = os.environ.get("CC", "gcc" if sys.platform == "win32" else "cc")
    cmd = [
        cc, "-std=c11", "-O2", "-DNDEBUG", "-DOCELOT_PY_ENABLE_TEST_HOOKS=1",
        "-Wall", "-Wextra", "-Wpedantic", "-Wvla", "-Werror",
        "-fno-lto", "-fvisibility=hidden", "-shared",
    ]
    if sys.platform != "win32":
        cmd.extend(["-fPIC", "-pthread"])
    if sys.platform == "darwin":
        cmd.extend(["-undefined", "dynamic_lookup"])
    cmd.append(f"-I{inc_root}")
    for key in ("include", "platinclude"):
        p = sysconfig.get_path(key)
        if p:
            cmd.append(f"-I{p}")
    cmd.extend([str(c_src), "-o", str(out_so)])
    subprocess.run(cmd, check=True)
    _WHITEBOX_HOOK_PKG_ROOT = str(tmp_root)
    return _WHITEBOX_HOOK_PKG_ROOT


def _delegate_if_hooks_compiled_out(test_name: str) -> bool:
    if hasattr(_py_mt, "_arm_test_pause") and hasattr(_py_mt, "test_barrier_sigint"):
        return False
    if os.environ.get("OCELOT_WHITEBOX_CHILD") == "1":
        raise RuntimeError(f"whitebox test hooks still missing inside child for {test_name}")
    import subprocess
    wb_root = _ensure_whitebox_hook_pkg_root()
    env = os.environ.copy()
    env["OCELOT_PY_ENABLE_TEST_HOOKS"] = "1"
    env["OCELOT_WHITEBOX_CHILD"] = "1"
    env["PYTHONPATH"] = wb_root + (os.pathsep + env["PYTHONPATH"] if env.get("PYTHONPATH") else "")
    boot = (
        "import sys; sys.path.insert(0, sys.argv[1]); "
        "import ocelot, ocelot._py_mt as m; "
        "assert hasattr(m, '_arm_test_pause') and hasattr(m, 'test_barrier_sigint'); "
        "import pytest; raise SystemExit(pytest.main(['-q', '-o', 'addopts=', sys.argv[2]]))"
    )
    opt_flags = ["-O"] if not __debug__ else []
    cmd = [sys.executable, *opt_flags, "-B", "-c", boot, wb_root, f"{pathlib.Path(__file__).resolve()}::{test_name}"]
    res = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=60)
    if res.returncode != 0:
        raise AssertionError(
            f"whitebox hook subprocess {test_name} failed (rc={res.returncode}):\nSTDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return True


def _waitpid_bounded(pid: int, timeout_s: float = 10.0) -> int:
    import signal
    deadline = time.monotonic() + timeout_s
    while True:
        wpid, status = os.waitpid(pid, os.WNOHANG)
        if wpid == pid:
            return status
        if time.monotonic() >= deadline:
            try:
                os.kill(pid, signal.SIGKILL)
            except OSError:
                pass
            _, status = os.waitpid(pid, 0)
            raise AssertionError(f"child pid {pid} timed out after {timeout_s}s")
        time.sleep(0.005)


def test_r3_p0_7a_sigint_barrier_immunity_and_p0_7b_exception_gc():
    """R3 P0-7a & P0-7b regression:"""
    if _delegate_if_hooks_compiled_out("test_r3_p0_7a_sigint_barrier_immunity_and_p0_7b_exception_gc"):
        return
    """
    1) SIGINT arriving mid-dispatch cannot abort the C epoch barrier; all 4 workers complete
       before KeyboardInterrupt is delivered to Python, and the pool stays reusable.
    2) Exceptions (OcelotError / KeyboardInterrupt) never retain StreamEncoder/StreamMtScratch/workers across gc.collect().
    """
    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=128,
        max_cells=64,
        max_diff=32,
        session_id=b"\x7a" * 16,
    )
    keys = _pack_u64s(list(range(1, 33)))
    gc.collect()
    base_workers = _py_mt.live_worker_count()
    base_bytes = _py_mt.live_arena_bytes()

    with ocelot.StreamEncoder(cfg) as enc, ocelot.StreamDecoder(cfg) as dec, ocelot.StreamMtScratch(cfg, 4) as scratch:
        assert scratch._native.stats() == (3, 3, False)
        with pytest.raises(KeyboardInterrupt):
            _py_mt.test_barrier_sigint(scratch._native, 4, 20)
        assert _py_mt.last_barrier_probe_counts() == (4, 4)
        assert scratch._native.stats() == (3, 3, False)

        enc.ingest_batch_mt_with_scratch(keys, num_threads=4, scratch=scratch)
        frame = enc.emit_cells(0, 64)
        dec.ingest_local_batch(b"")
        dec.ingest_remote_frame(frame)
        assert dec.peel_all() == ocelot.DecodeProgress.SOLVED
        assert len(dec.extract_diff().remote_keys()) == 32

    # P0-7b: Exceptional paths + missing close() must reclaim StreamEncoder, StreamMtScratch, workers, and arenas
    enc_gc = ocelot.StreamEncoder(cfg)
    scratch_gc = ocelot.StreamMtScratch(cfg, 4)
    small_scratch = ocelot.StreamMtScratch(cfg, 2)
    enc_ref = weakref.ref(enc_gc)
    scratch_ref = weakref.ref(scratch_gc)
    small_ref = weakref.ref(small_scratch)

    with pytest.raises(ocelot.OcelotError):
        enc_gc.ingest_batch_mt_with_scratch(b"12345", num_threads=4, scratch=scratch_gc)
    with pytest.raises(ocelot.OcelotError):
        enc_gc.ingest_batch_mt_with_scratch(keys, num_threads=4, scratch=small_scratch)
    with pytest.raises(KeyboardInterrupt):
        _py_mt.test_barrier_sigint(scratch_gc._native, 4, 5)

    del enc_gc, scratch_gc, small_scratch
    gc.collect()
    assert enc_ref() is None
    assert scratch_ref() is None
    assert small_ref() is None
    assert _py_mt.live_worker_count() == base_workers
    assert _py_mt.live_arena_bytes() == base_bytes


def test_r3_p0_11_zero_alloc_tracemalloc_and_256kib_readonly_memoryview():
    """R3 P0-11 regression:
    1) 0-key, 1-key, and 1-thread ingest_batch_mt allocate 0 B native scratch & 0 B tracemalloc.
    2) Warmed 4T default & explicit StreamMtScratch ingest over a contiguous 256 KiB read-only
       memoryview allocates strictly 0 B in tracemalloc (zero mv.tobytes copy, zero lock
       allocs, zero OS thread spawns) and reconciles bit-exact.
    3) Non-contiguous strided memoryview still works cleanly via cold fallback, and writable
       bytearray remains immediately resizable after both success and error paths.
    """
    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=65536,
        max_cells=256,
        max_diff=128,
        session_id=b"\x11" * 16,
    )
    one_key = _pack_u64s([42])
    batch_256k = _pack_u64s([(i + 1) * 0x9E3779B97F4A7C15 & 0xFFFFFFFFFFFFFFFF for i in range(32768)])
    assert len(batch_256k) == 262144
    ro_mv_256k = memoryview(batch_256k)
    assert ro_mv_256k.readonly and ro_mv_256k.c_contiguous and ro_mv_256k.nbytes == 262144

    # Closed StreamMtScratch must still be rejected even on <= 1 key fast-path
    closed_scratch = ocelot.StreamMtScratch(cfg, 4)
    closed_scratch.close()
    with ocelot.StreamEncoder(cfg) as enc_c:
        with pytest.raises(ocelot.OcelotError) as exc:
            enc_c.ingest_batch_mt_with_scratch(_pack_u64s([7]), num_threads=4, scratch=closed_scratch)
        assert exc.value.code == ocelot._ffi.OCELOT_BAD_STATE

    # Warm CPython bytecode specialization (PEP 659) once before tracemalloc measurement
    with ocelot.StreamEncoder(cfg) as warm_e, ocelot.StreamDecoder(cfg) as warm_d, ocelot.StreamMtScratch(cfg, 4) as warm_s:
        for _ in range(6):
            warm_e.reset(cfg, keep_keys=False)
            warm_e.ingest_batch_mt(b"", 4)
            warm_e.reset(cfg, keep_keys=False)
            warm_e.ingest_batch_mt(one_key, 4)
            warm_e.reset(cfg, keep_keys=False)
            warm_e.ingest_batch_mt(ro_mv_256k[:64], 1)
            warm_e.reset(cfg, keep_keys=False)
            warm_e.ingest_batch_mt(ro_mv_256k[:64], 4)
            warm_e.reset(cfg, keep_keys=False)
            warm_e.ingest_batch_mt_with_scratch(ro_mv_256k[:64], 4, warm_s)
            warm_e.reset(cfg, keep_keys=False)
            warm_e.ingest_batch(ro_mv_256k[:64])
            warm_d.reset(cfg, keep_keys=False)
            warm_d.ingest_local_batch(ro_mv_256k[:64])

    # 1. 0-key, 1-key, and 1T over 256 KiB RO memoryview: 0 B native scratch AND 0 B tracemalloc!
    with ocelot.StreamEncoder(cfg) as enc:
        allocs_before = _py_mt.total_arena_allocs()
        for keys_arg, thr in ((b"", 4), (one_key, 4), (ro_mv_256k, 1)):
            enc.reset(cfg, keep_keys=False)
            gc.collect()
            tracemalloc.start()
            enc.ingest_batch_mt(keys_arg, thr)
            cur, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            assert cur == 0, f"leaked {cur} B for thr={thr}"
            assert peak == 0, f"unexpected peak {peak} B for thr={thr}"
        assert _py_mt.total_arena_allocs() == allocs_before
        assert enc._mt_scratch is None

    # 2. Warmed 4T default & explicit StreamMtScratch + 1T ingest over 256 KiB RO memoryview:
    #    literally 0 B tracemalloc current & peak, 0 native allocs, 0 extra pthread spawns!
    with ocelot.StreamEncoder(cfg) as enc_def, ocelot.StreamEncoder(cfg) as enc_exp, ocelot.StreamDecoder(cfg) as dec, ocelot.StreamMtScratch(cfg, 4) as scratch:
        enc_def.ingest_batch_mt(ro_mv_256k, 4)
        enc_exp.ingest_batch_mt_with_scratch(ro_mv_256k, 4, scratch)
        assert enc_def._mt_scratch is not None
        assert enc_def._mt_scratch._native.stats() == (3, 3, False)
        assert scratch._native.stats() == (3, 3, False)

        allocs_before = _py_mt.total_arena_allocs()
        for _ in range(10):
            enc_def.reset(cfg, keep_keys=False)
            gc.collect()
            tracemalloc.start()
            enc_def.ingest_batch_mt(ro_mv_256k, 4)
            cur, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            assert cur == 0 and peak == 0, f"default 4T alloc: cur={cur} peak={peak}"

            enc_exp.reset(cfg, keep_keys=False)
            gc.collect()
            tracemalloc.start()
            enc_exp.ingest_batch_mt_with_scratch(ro_mv_256k, 4, scratch)
            cur, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            assert cur == 0 and peak == 0, f"explicit 4T alloc: cur={cur} peak={peak}"

            enc_exp.reset(cfg, keep_keys=False)
            gc.collect()
            tracemalloc.start()
            enc_exp.ingest_batch(ro_mv_256k)
            cur, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            assert cur == 0 and peak == 0, f"1T ingest_batch alloc: cur={cur} peak={peak}"

            dec.reset(cfg, keep_keys=False)
            gc.collect()
            tracemalloc.start()
            dec.ingest_local_batch(ro_mv_256k)
            cur, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            assert cur == 0 and peak == 0, f"decoder ingest_local alloc: cur={cur} peak={peak}"

        assert _py_mt.total_arena_allocs() == allocs_before
        assert enc_def._mt_scratch._native.stats() == (3, 3, False)
        assert scratch._native.stats() == (3, 3, False)

        enc_exp.reset(cfg, keep_keys=False)
        enc_exp.ingest_batch_mt_with_scratch(ro_mv_256k, 4, scratch)

        # Bit-exact parity between 4T default, 4T explicit scratch, and 1T over 256 KiB RO memoryview
        f_def = enc_def.emit_cells(0, 64)
        f_exp = enc_exp.emit_cells(0, 64)
        assert f_def == f_exp
        dec.ingest_remote_frame(memoryview(f_def))
        assert dec.peel_all() == ocelot.DecodeProgress.SOLVED
        diff = dec.extract_diff()
        assert diff.remote_keys() == [] and diff.local_keys() == []

        # Writable bytearray remains immediately resizable after both MT ingest and error path
        ba = bytearray(batch_256k[:128])
        enc_exp.reset(cfg, keep_keys=False)
        enc_exp.ingest_batch_mt_with_scratch(ba, 4, scratch)
        ba.extend(b"\x00" * 8)
        del ba[128:]
        bad_ba = bytearray(b"12345")
        with pytest.raises(ocelot.OcelotError):
            enc_exp.ingest_batch_mt_with_scratch(bad_ba, 4, scratch)
        bad_ba.extend(b"678")

        # Non-contiguous strided memoryview still works cleanly via cold fallback
        raw_strided = bytearray(16)
        raw_strided[0::2] = struct.pack("<Q", 0xCAFEBABE12345678)
        strided_mv = memoryview(raw_strided)[::2]
        assert not strided_mv.c_contiguous
        enc_exp.reset(cfg, keep_keys=False)
        enc_exp.ingest_batch_mt_with_scratch(strided_mv, 4, scratch)
        dec.reset(cfg, keep_keys=False)
        dec.ingest_local_batch(b"")
        dec.ingest_remote_frame(enc_exp.emit_cells(0, 32))
        assert dec.peel_all() == ocelot.DecodeProgress.SOLVED
        assert dec.extract_diff().remote_keys() == [struct.pack("<Q", 0xCAFEBABE12345678)]


def test_r4_p0_15_closed_encoder_and_decoder_reject_all_operations():
    """R4 P0-15 regression: StreamDecoder.close() and StreamEncoder.close() must clear _handle_addr == 0
    and reject every subsequent operation with OCELOT_BAD_STATE (zero native UAF).
    """
    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=64,
        max_cells=64,
        max_diff=32,
        session_id=b"\x15" * 16,
    )
    keys = _pack_u64s([1, 2, 3, 4])
    with ocelot.StreamEncoder(cfg) as src_enc:
        src_enc.ingest_batch(keys)
        valid_frame = src_enc.emit_cells(0, 32)

    enc = ocelot.StreamEncoder(cfg)
    dec = ocelot.StreamDecoder(cfg)
    enc.close()
    enc.close()
    dec.close()
    dec.close()

    assert enc._arena is None and enc._handle is None and enc._handle_addr == 0
    assert dec._arena is None and dec._handle is None and dec._handle_addr == 0

    with ocelot.StreamMtScratch(cfg, 2) as scratch:
        for fn in (
            lambda: enc.ingest_batch(keys),
            lambda: enc.ingest_batch_mt(keys, 2),
            lambda: enc.ingest_batch_mt_with_scratch(keys, 2, scratch),
            lambda: enc.add_key(keys[:8]),
            lambda: enc.remove_key(keys[:8]),
            lambda: enc.emit_cells(0, 16),
            lambda: enc.emit_packet0(),
            lambda: enc.reset(cfg, keep_keys=False),
        ):
            with pytest.raises(ocelot.OcelotError) as exc:
                fn()
            assert exc.value.code == ocelot._ffi.OCELOT_BAD_STATE

    for fn in (
        lambda: dec.ingest_local_batch(keys),
        lambda: dec.ingest_remote_frame(valid_frame),
        lambda: dec.try_packet0(),
        lambda: dec.step_peel(16),
        lambda: dec.peel_all(),
        lambda: dec.try_s3_escape(),
        lambda: dec.diff_counts(),
        lambda: dec.extract_diff(),
        lambda: dec.reset(cfg, keep_keys=False),
    ):
        with pytest.raises(ocelot.OcelotError) as exc:
            fn()
        assert exc.value.code == ocelot._ffi.OCELOT_BAD_STATE


def test_r4_p0_16_py_mt_strict_baseline_zero_simd_leaks():
    """R4 P0-16 + R5 P2 regression: audit _py_mt.so using scripts/audit_isa.py's real baseline
    classifier (with a negative fixture proving %xmm0/%ymm0/%zmm0/vzeroupper are caught).
    """
    audit_path = pathlib.Path(__file__).resolve().parents[3] / "scripts" / "audit_isa.py"
    spec = importlib.util.spec_from_file_location("ocelot_audit_isa", str(audit_path))
    assert spec is not None and spec.loader is not None
    audit_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(audit_mod)

    # Mach-O __stub_helper contains dyld binding offsets interleaved with code.
    sections = ["--section=__text"] if sys.platform == "darwin" else []
    dis_text = subprocess.check_output(["objdump", "-d", *sections, _py_mt.__file__], text=True)
    header = dis_text.partition("Disassembly")[0].lower()
    if sys.platform == "darwin" and ("arm64" in header or "aarch64" in header):
        ops, asm, _ = audit_mod.parse_disassembly_text(dis_text)
        assert ops
        assert not audit_mod.check_arm64_disassembly_rules(
            _py_mt.__file__, ops, asm, forbid_all_simd=True
        )
        assert audit_mod.check_arm64_disassembly_rules(
            "synthetic_leak", ["eor"], "eor.16b v0, v1, v2", forbid_all_simd=True
        )
        return
    errs = []
    insns, bad = audit_mod.audit_disassembly_by_symbol_tier(
        _py_mt.__file__, dis_text, {}, errs, default_unmapped_tier="BASELINE"
    )
    assert insns > 0
    assert bad == 0 and errs == [], f"baseline SIMD leak in _py_mt.so ({bad}): {errs[:5]}"

    # Negative fixture: prove numbered XMM/YMM/ZMM registers and vzeroupper fail the classifier
    fake_dis = (
        "0000000000001000 <fake_fn>:\n"
        "  1000:\t66 0f ef c0          \tpxor   %xmm0,%xmm0\n"
        "  1004:\tc5 fd ef c0          \tvpxor  %ymm0,%ymm0,%ymm0\n"
        "  1008:\t62 f1 7d 48 ef c0    \tvpxord %zmm0,%zmm0,%zmm0\n"
        "  100e:\tc5 f8 77             \tvzeroupper\n"
    )
    neg_errs = []
    _, neg_bad = audit_mod.audit_disassembly_by_symbol_tier(
        "synthetic_leak", fake_dis, {}, neg_errs, default_unmapped_tier="BASELINE"
    )
    assert neg_bad == 4 and len(neg_errs) == 4


def test_r5_p0_7b_real_sigint_contention_close_and_zero_arena_leaks(monkeypatch):
    """R5 P0-7b + P1 regression:
    1) Real SIGINT (signal.pthread_kill) delivered while main thread contends on NativeScratch
       mutex during close() can NEVER strand the mutex, leak workers, or deadlock retry close().
    2) Interrupted construction & close across StreamMtScratch, StreamEncoder, and StreamDecoder leak 0 workers
       and 0 B of native aligned arenas (verified via _py_mt.live_worker_count & live_arena_bytes).
    """
    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=64,
        max_cells=64,
        max_diff=32,
        session_id=b"\x7b" * 16,
    )
    gc.collect()
    base_workers = _py_mt.live_worker_count()
    base_bytes = _py_mt.live_arena_bytes()
    main_tid = threading.get_ident()

    # 1. Exact reproduction of Astra R5 P0-7b.2: helper holds scratch mutex while main calls close(),
    #    then releases mutex and fires real SIGINT (pthread_kill) at main thread — 5/5 runs!
    for _ in range(5):
        scratch = ocelot.StreamMtScratch(cfg, 4)
        assert _py_mt.live_worker_count() == base_workers + 3
        locked_ev = threading.Event()

        def helper():
            with scratch._native:
                locked_ev.set()
                time.sleep(0.01)
            signal.pthread_kill(main_tid, signal.SIGINT)

        t = threading.Thread(target=helper)
        t.start()
        locked_ev.wait()
        try:
            scratch.close()
        except KeyboardInterrupt:
            pass
        t.join()

        # Verify lock is NOT stranded: a separate thread can acquire/close immediately without blocking!
        retry_done = threading.Event()

        def cross_thread_retry():
            scratch.close()
            retry_done.set()

        rt = threading.Thread(target=cross_thread_retry)
        rt.start()
        assert retry_done.wait(timeout=2.0), "retry close() deadlocked on stranded lock!"
        rt.join()
        del scratch
        gc.collect()
        assert _py_mt.live_worker_count() == base_workers
        assert _py_mt.live_arena_bytes() == base_bytes

    # 2. Real SIGINT during StreamEncoder.close() and StreamDecoder.close() under lock contention: 0 B leaked, 0 deadlock!
    for cls in (ocelot.StreamEncoder, ocelot.StreamDecoder):
        obj = cls(cfg)
        assert _py_mt.live_arena_bytes() > base_bytes
        locked_ev = threading.Event()

        def helper_handle(target=obj, ev=locked_ev):
            with target._native:
                ev.set()
                time.sleep(0.01)
            signal.pthread_kill(main_tid, signal.SIGINT)

        t = threading.Thread(target=helper_handle)
        t.start()
        locked_ev.wait()
        try:
            obj.close()
        except KeyboardInterrupt:
            pass
        t.join()

        retry_done = threading.Event()
        rt = threading.Thread(target=lambda: (obj.close(), retry_done.set()))
        rt.start()
        assert retry_done.wait(timeout=2.0), f"{cls.__name__}.close() deadlocked after SIGINT!"
        rt.join()
        del obj
        gc.collect()
        assert _py_mt.live_arena_bytes() == base_bytes

    # 3. Interrupted construction after NativeArena/NativeScratch allocation: 0 workers, 0 B leaked!
    orig_enc_init = ocelot._ffi.lib.ocelot_stream_encoder_init
    orig_dec_init = ocelot._ffi.lib.ocelot_stream_decoder_init
    monkeypatch.setattr(
        ocelot._ffi.lib,
        "ocelot_stream_encoder_init",
        lambda *a: (_ for _ in ()).throw(KeyboardInterrupt("enc ctor interrupted")),
    )
    with pytest.raises(KeyboardInterrupt):
        ocelot.StreamEncoder(cfg)
    monkeypatch.setattr(ocelot._ffi.lib, "ocelot_stream_encoder_init", orig_enc_init)

    monkeypatch.setattr(
        ocelot._ffi.lib,
        "ocelot_stream_decoder_init",
        lambda *a: (_ for _ in ()).throw(KeyboardInterrupt("dec ctor interrupted")),
    )
    with pytest.raises(KeyboardInterrupt):
        ocelot.StreamDecoder(cfg)
    monkeypatch.setattr(ocelot._ffi.lib, "ocelot_stream_decoder_init", orig_dec_init)

    # Real SIGINT delivered from a helper thread WHILE NativeScratch(16) is actively spawning workers:
    # verify NativeScratch truly executed posix_memalign + pthread_create (allocs advanced) and
    # still leaked 0 workers and 0 B of native arena memory.
    allocs_before = _py_mt.total_arena_allocs()
    interrupted = False
    stop_ev = threading.Event()
    ready_ev = threading.Event()
    in_ctor = False
    attempt_id = 0

    def killer_loop():
        last_fired_attempt = -1
        ready_ev.set()
        while not stop_ev.is_set():
            cur_attempt = attempt_id
            if in_ctor and cur_attempt != last_fired_attempt and _py_mt.live_worker_count() > base_workers:
                last_fired_attempt = cur_attempt
                signal.pthread_kill(main_tid, signal.SIGINT)
                continue
            os.sched_yield()

    kt = threading.Thread(target=killer_loop)
    kt.start()
    ready_ev.wait()
    try:
        for step_idx in range(1, 201):
            attempt_id = step_idx
            in_ctor = True
            try:
                s_tmp = ocelot.StreamMtScratch(cfg, 16)
            except KeyboardInterrupt:
                interrupted = True
                break
            finally:
                in_ctor = False
            try:
                s_tmp.close()
            except KeyboardInterrupt:
                s_tmp.close()
    finally:
        stop_ev.set()
        kt.join()

    assert interrupted, "expected real SIGINT during active NativeScratch construction"
    assert _py_mt.total_arena_allocs() > allocs_before, "NativeScratch constructor did not allocate!"


    gc.collect()
    assert _py_mt.live_worker_count() == base_workers
    assert _py_mt.live_arena_bytes() == base_bytes


@pytest.mark.skipif(
    sys.version_info < (3, 12),
    reason="PEP 688 Python-level __buffer__ protocol requires Python >= 3.12",
)
def test_r6_p1_cold_mt_custom_buffer_exporter_never_deadlocks():
    """R6 P1 regression: cold StreamEncoder.ingest_batch_mt() must NEVER hold self._native while
    acquiring the caller's buffer (a custom __buffer__ awaiting another thread on the same
    encoder must complete without deadlocking on both cold and warm calls).
    """
    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=128,
        max_cells=64,
        max_diff=32,
        session_id=b"\x61" * 16,
    )
    payload = _pack_u64s(list(range(1, 33)))

    class ReentrantBufferExporter:
        def __init__(self, encoder, raw_bytes):
            self._encoder = encoder
            self._raw = raw_bytes
            self.calls = 0

        def __buffer__(self, flags):
            self.calls += 1
            done = threading.Event()
            err = []

            def other_thread():
                try:
                    self._encoder.ingest_batch(b"")
                except BaseException as exc:
                    err.append(exc)
                finally:
                    done.set()

            th = threading.Thread(target=other_thread)
            th.start()
            ok = done.wait(timeout=2.0)
            th.join(timeout=2.0)
            assert ok, "cold/warm ingest_batch_mt deadlocked holding encoder mutex during __buffer__"
            assert err == [], f"unexpected error in peer thread: {err}"
            return memoryview(self._raw)

    for _ in range(5):
        with ocelot.StreamEncoder(cfg) as enc, ocelot.StreamDecoder(cfg) as dec:
            exp = ReentrantBufferExporter(enc, payload)
            # Cold call (enc._mt_scratch is None -> retries outside self._native)
            enc.ingest_batch_mt(exp, num_threads=4)
            assert exp.calls >= 2
            frame = enc.emit_cells(0, 64)

            # Warm call must also avoid holding mutex across __buffer__
            enc.reset(cfg, keep_keys=False)
            prev_calls = exp.calls
            enc.ingest_batch_mt(exp, num_threads=4)
            assert exp.calls == prev_calls + 1
            assert enc.emit_cells(0, 64) == frame

            dec.ingest_local_batch(b"")
            dec.ingest_remote_frame(frame)
            assert dec.peel_all() == ocelot.DecodeProgress.SOLVED
            assert len(dec.extract_diff().remote_keys()) == 32


def test_r6_p2_extract_diff_passes_key_capacities_and_max_diff_boundary(monkeypatch):
    """R6 P2 regression: StreamDecoder.extract_diff() must pass exact key capacities (not byte lengths)
    to ocelot_stream_decoder_extract_diff, and handle diffs up to exact max_diff boundary cleanly.
    """
    max_d = 16
    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=128,
        max_cells=64,
        max_diff=max_d,
        session_id=b"\x62" * 16,
    )
    shared = list(range(100, 140))
    only_a = list(range(1000, 1000 + 10))  # 10 remote-only keys
    only_b = list(range(2000, 2000 + 6))   # 6 local-only keys -> total diff == exact max_diff (16)

    seen_caps = []
    orig_extract = ocelot._ffi.lib.ocelot_stream_decoder_extract_diff

    def spy_extract(handle, rem_buf, rem_cap, loc_buf, loc_cap):
        seen_caps.append((int(rem_cap), int(loc_cap)))
        return orig_extract(handle, rem_buf, rem_cap, loc_buf, loc_cap)

    monkeypatch.setattr(ocelot._ffi.lib, "ocelot_stream_decoder_extract_diff", spy_extract)

    with ocelot.StreamEncoder(cfg) as enc, ocelot.StreamDecoder(cfg) as dec:
        enc.ingest_batch(_pack_u64s(shared + only_a))
        dec.ingest_local_batch(_pack_u64s(shared + only_b))
        dec.ingest_remote_frame(enc.emit_cells(0, 64))
        assert dec.peel_all() == ocelot.DecodeProgress.SOLVED
        assert dec.diff_counts() == (10, 6)
        diff = dec.extract_diff()
        # Must pass KEY capacities (10, 6), NEVER byte lengths (80, 48)!
        assert seen_caps == [(10, 6)], f"expected key counts (10, 6), got {seen_caps}"
        assert diff.remote_keys() == [struct.pack("<Q", x) for x in only_a]
        assert diff.local_keys() == [struct.pack("<Q", x) for x in only_b]



def test_c8_stateful_mt_scratch_sizing_vs_encoder_workspace():
    """C8: Stateful N=1,000,000, 8B, max_cells=2048, 8T StreamMtScratch allocates ~505 KiB instead of 125.6 MiB."""
    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=1_000_000,
        max_cells=2048,
        max_diff=1024,
        session_id=b"\x71" * 16,
    )
    ws = cfg.encoder_workspace_bytes()
    assert ws > 15_000_000
    assert cfg.encoder_mt_scratch_bytes(1) == 0
    mt8 = cfg.encoder_mt_scratch_bytes(8)
    assert mt8 == 518784
    with ocelot.StreamMtScratch(cfg, 8) as scratch:
        assert scratch.byte_len == mt8
        assert scratch.byte_len < 600_000


@pytest.mark.skipif(not hasattr(os, "fork"), reason="POSIX os.fork() required")
def test_rank13_fork_safety_after_mt_pool_warmup():
    """Rank 13: Forked child after parent StreamMtScratch worker pool dispatch must fall back synchronously without hanging."""
    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=256,
        max_cells=64,
        max_diff=32,
        session_id=b"\x72" * 16,
    )
    keys = _pack_u64s(range(1, 65))
    enc = ocelot.StreamEncoder(cfg)
    scratch = ocelot.StreamMtScratch(cfg, 4)
    try:
        enc.ingest_batch_mt_with_scratch(keys, num_threads=4, scratch=scratch)
        expected_frame = enc.emit_cells(0, 32)

        pid = os.fork()
        if pid == 0:
            try:
                enc.reset(cfg, keep_keys=False)
                enc.ingest_batch_mt_with_scratch(keys, num_threads=4, scratch=scratch)
                child_frame = enc.emit_cells(0, 32)
                ok = (child_frame == expected_frame)
                scratch.close()
                enc.close()
                os._exit(0 if ok else 2)
            except BaseException:
                os._exit(3)
        else:
            deadline = time.monotonic() + 5.0
            done_pid = 0
            status = 0
            while time.monotonic() < deadline:
                done_pid, status = os.waitpid(pid, os.WNOHANG)
                if done_pid == pid:
                    break
                time.sleep(0.01)
            if done_pid != pid:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
                pytest.fail("forked child hung during post-fork StreamMtScratch ingest/close!")
            assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0
    finally:
        scratch.close()
        enc.close()


def test_rank13_unbalanced_enter_dealloc_never_freezes():
    """Rank 13: Unbalanced manual __enter__() on same thread or abandoned background thread must never freeze GC/dealloc."""
    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=64,
        max_cells=32,
        max_diff=16,
        session_id=b"\x73" * 16,
    )
    # 1. Same-thread unbalanced __enter__() followed by GC dealloc
    arena_same = _py_mt.NativeArena(1024, 64)
    _ = arena_same.__enter__()
    del _
    del arena_same
    gc.collect()

    # 2. Cross-thread unbalanced __enter__(): worker enters mutex and drops ref; main thread runs dealloc
    holder = [_py_mt.NativeArena(1024, 64)]
    entered_evt = threading.Event()
    release_thread_evt = threading.Event()

    def abandon_lock():
        obj = holder[0]
        _ = obj.__enter__()
        del _
        del obj
        entered_evt.set()
        release_thread_evt.wait(timeout=2.0)

    t = threading.Thread(target=abandon_lock, daemon=True)
    t.start()
    assert entered_evt.wait(timeout=2.0)
    t0 = time.monotonic()
    holder.clear()
    gc.collect()
    elapsed = time.monotonic() - t0
    release_thread_evt.set()
    t.join(timeout=2.0)
    assert elapsed < 0.5, f"NativeArena_dealloc blocked for {elapsed:.3f}s on abandoned cross-thread lock"


@pytest.mark.skipif(not hasattr(os, "fork"), reason="POSIX fork() only")
def test_r2_p1_06_nonquiescent_fork_with_held_locks_active_workers_and_concurrent_child_scratch():
    """R2 P1-06: Fork while parent threads actively hold StreamEncoder._native, StreamMtScratch._native, and
    dispatch persistent workers; verify child never deadlocks and concurrent child threads
    sharing an inherited StreamMtScratch serialize exclusively without corrupting output frames."""
    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=512,
        max_cells=64,
        max_diff=32,
        session_id=b"\x76" * 16,
    )
    enc_held = ocelot.StreamEncoder(cfg)
    scratch_held = ocelot.StreamMtScratch(cfg, 4)
    enc_active = ocelot.StreamEncoder(cfg)
    scratch_shared = ocelot.StreamMtScratch(cfg, 4)

    key_sets = [_pack_u64s(range(1 + 100 * i, 65 + 100 * i)) for i in range(4)]
    expected_frames = []
    for ks in key_sets:
        e_ref = ocelot.StreamEncoder(cfg)
        e_ref.ingest_batch_mt_with_scratch(ks, num_threads=4, scratch=scratch_shared)
        expected_frames.append(e_ref.emit_cells(0, 32))
        e_ref.close()

    ev_enc_locked = threading.Event()
    ev_scr_locked = threading.Event()
    ev_worker_running = threading.Event()
    ev_release_parent = threading.Event()

    def hold_enc():
        with enc_held._native:
            ev_enc_locked.set()
            ev_release_parent.wait(timeout=5.0)

    def hold_scr():
        with scratch_held._native:
            ev_scr_locked.set()
            ev_release_parent.wait(timeout=5.0)

    def spin_workers():
        while not ev_release_parent.is_set():
            enc_active.reset(cfg, keep_keys=False)
            enc_active.ingest_batch_mt_with_scratch(key_sets[0], num_threads=4, scratch=scratch_shared)
            ev_worker_running.set()

    t1 = threading.Thread(target=hold_enc, daemon=True)
    t2 = threading.Thread(target=hold_scr, daemon=True)
    t3 = threading.Thread(target=spin_workers, daemon=True)
    t1.start()
    t2.start()
    t3.start()
    try:
        assert ev_enc_locked.wait(timeout=2.0)
        assert ev_scr_locked.wait(timeout=2.0)
        assert ev_worker_running.wait(timeout=2.0)

        pid = os.fork()
        if pid == 0:
            try:
                # 1. Held mutexes from dead parent threads must repair cleanly without deadlocking!
                enc_held.reset(cfg, keep_keys=False)
                enc_held.ingest_batch_mt_with_scratch(key_sets[0], num_threads=4, scratch=scratch_held)
                if enc_held.emit_cells(0, 32) != expected_frames[0]:
                    os._exit(2)
                _wc, _sc, so = scratch_held._native.stats()
                if not so:
                    os._exit(3)

                # 2. Four concurrent child threads sharing ONE inherited scratch_shared must lock op_mu exclusively!
                child_encs = [ocelot.StreamEncoder(cfg) for _ in range(4)]
                child_errs = []

                def child_worker(idx: int):
                    try:
                        e = child_encs[idx]
                        for _ in range(12):
                            e.reset(cfg, keep_keys=False)
                            e.ingest_batch_mt_with_scratch(key_sets[idx], num_threads=4, scratch=scratch_shared)
                            if e.emit_cells(0, 32) != expected_frames[idx]:
                                child_errs.append(f"frame mismatch on child thread {idx}")
                                return
                    except BaseException as exc:
                        child_errs.append(repr(exc))

                cthreads = [threading.Thread(target=child_worker, args=(i,)) for i in range(4)]
                for ct in cthreads:
                    ct.start()
                for ct in cthreads:
                    ct.join(timeout=4.0)
                    if ct.is_alive():
                        os._exit(4)
                if child_errs:
                    os._exit(5)

                for ce in child_encs:
                    ce.close()
                scratch_held.close()
                scratch_shared.close()
                enc_held.close()
                enc_active.close()
                os._exit(0)
            except BaseException:
                os._exit(6)
        else:
            ev_release_parent.set()
            t1.join(timeout=2.0)
            t2.join(timeout=2.0)
            t3.join(timeout=2.0)

            deadline = time.monotonic() + 6.0
            done_pid = 0
            status = 0
            while time.monotonic() < deadline:
                done_pid, status = os.waitpid(pid, os.WNOHANG)
                if done_pid == pid:
                    break
                time.sleep(0.01)
            if done_pid != pid:
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
                pytest.fail("forked child hung under non-quiescent parent mutex/worker state!")
            assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, f"child failed status={status}"
    finally:
        ev_release_parent.set()
        scratch_held.close()
        scratch_shared.close()
        enc_held.close()
        enc_active.close()


def test_r2_p1_07_public_wrapper_finalization_and_deferred_reclamation_under_abandoned_enter():
    """R2 P1-07: Public StreamEncoder, StreamDecoder, and StreamMtScratch GC finalization (__del__ + tp_dealloc)
    must never block when another thread holds an abandoned _native.__enter__(), and deferred
    reclamation must free 100% of arena bytes + workers once the final acquisition exits."""
    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=64,
        max_cells=32,
        max_diff=16,
        session_id=b"\x77" * 16,
    )
    gc.collect()
    base_bytes = _py_mt.live_arena_bytes()
    base_workers = _py_mt.live_worker_count()

    # 1. Public StreamEncoder, StreamDecoder, and StreamMtScratch: another thread holds _native.__enter__() across
    #    wrapper GC finalization (__del__), then later calls __exit__() -> 0 block + 0 B leaked!
    for factory in (
        lambda: ocelot.StreamEncoder(cfg),
        lambda: ocelot.StreamDecoder(cfg),
        lambda: ocelot.StreamMtScratch(cfg, 4),
    ):
        box = [factory()]
        entered = threading.Event()
        allow_exit = threading.Event()

        def hold_then_exit():
            nat = box[0]._native
            ctx = nat.__enter__()
            del nat
            entered.set()
            assert allow_exit.wait(timeout=3.0)
            ctx.__exit__(None, None, None)
            del ctx

        th = threading.Thread(target=hold_then_exit, daemon=True)
        th.start()
        assert entered.wait(timeout=2.0)

        t0 = time.monotonic()
        box.clear()
        gc.collect()
        dt = time.monotonic() - t0
        assert dt < 0.4, f"Public wrapper __del__ blocked for {dt:.3f}s on cross-thread __enter__!"

        # Underlying arena/workers stay safely alive until the owning thread releases its acquisition
        assert _py_mt.live_arena_bytes() > base_bytes
        allow_exit.set()
        th.join(timeout=2.0)
        gc.collect()
        assert _py_mt.live_arena_bytes() == base_bytes
        assert _py_mt.live_worker_count() == base_workers

    # 2. Permanent abandonment (owning thread never calls __exit__) on public StreamEncoder wrapper:
    #    GC finalization still completes non-blockingly without crashing or destroying a locked mutex.
    perm_box = [ocelot.StreamEncoder(cfg)]
    perm_entered = threading.Event()
    perm_done = threading.Event()

    def abandon_forever():
        obj = perm_box[0]
        _ = obj._native.__enter__()
        del _
        del obj
        perm_entered.set()
        perm_done.wait(timeout=2.0)

    pth = threading.Thread(target=abandon_forever, daemon=True)
    pth.start()
    assert perm_entered.wait(timeout=2.0)
    t0 = time.monotonic()
    perm_box.clear()
    gc.collect()
    dt_perm = time.monotonic() - t0
    perm_done.set()
    pth.join(timeout=2.0)
    assert dt_perm < 0.4, f"StreamEncoder __del__ blocked for {dt_perm:.3f}s on permanently abandoned lock!"


@pytest.mark.skipif(not hasattr(os, "fork"), reason="POSIX fork() required")
def test_r3_p0_01_fork_during_detached_teardown_no_double_free():
    if _delegate_if_hooks_compiled_out("test_r3_p0_01_fork_during_detached_teardown_no_double_free"):
        return
    """R2-P0-01: Deterministically pause teardown between ownership detachment and reclamation
    while another thread forks; verify child close(), stats(), and finalization never double-free."""
    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=128,
        max_cells=32,
        max_diff=16,
        session_id=b"\x81" * 16,
    )
    gc.collect()
    base_bytes = _py_mt.live_arena_bytes()
    base_workers = _py_mt.live_worker_count()

    for mode, kind in ((1, "arena"), (2, "scratch")):
        enc = ocelot.StreamEncoder(cfg)
        scr = ocelot.StreamMtScratch(cfg, 4)
        _py_mt._arm_test_pause(mode)
        target = enc if kind == "arena" else scr
        closer = threading.Thread(target=target.close)
        closer.start()
        try:
            assert _py_mt._wait_test_pause_hit(2000), f"pause mode {mode} was not hit"
            pid = os.fork()
            if pid == 0:
                try:
                    # Target was already detached before fork: child close/stats/finalize must be safe no-ops!
                    if kind == "scratch":
                        wc, _sc, so = scr._native.stats()
                        if wc != 0 or not so:
                            os._exit(2)
                    scr.close()
                    scr._native.finalize()
                    enc.close()
                    enc._native.finalize()
                    if _py_mt.live_worker_count() != 0:
                        os._exit(3)
                    os._exit(0)
                except BaseException:
                    os._exit(4)
            _py_mt._release_test_pause()
            closer.join(timeout=3.0)
            assert not closer.is_alive()
            status = _waitpid_bounded(pid, 10.0)
            assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, f"child failed: {status}"
        finally:
            _py_mt._release_test_pause()
            enc.close()
            scr.close()
        del enc, scr, target
        gc.collect()
        assert _py_mt.live_arena_bytes() == base_bytes
        assert _py_mt.live_worker_count() == base_workers


@pytest.mark.skipif(not hasattr(os, "fork"), reason="POSIX fork() required")
def test_r3_p1_05_nested_fork_during_repair_and_surviving_recursive_owner():
    if _delegate_if_hooks_compiled_out("test_r3_p1_05_nested_fork_during_repair_and_surviving_recursive_owner"):
        return
    """R2-P1-05:
    1) Nested fork while a child thread holds repair_lock_gen must never deadlock the grandchild.
    2) Surviving recursive ownership (__enter__ depth=2) must be preserved across fork() even when
       a different child thread touches the object first."""
    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=128,
        max_cells=32,
        max_diff=16,
        session_id=b"\x82" * 16,
    )
    keys = _pack_u64s(range(10, 26))

    # Part 1: Nested fork while child-1 thread is paused mid-repair holding repair_lock_gen
    for pause_mode, touch_kind in ((3, "arena"), (4, "scratch")):
        enc = ocelot.StreamEncoder(cfg)
        scr = ocelot.StreamMtScratch(cfg, 4)
        try:
            pid1 = os.fork()
            if pid1 == 0:
                try:
                    _py_mt._arm_test_pause(pause_mode)
                    t_rep = threading.Thread(
                        target=(lambda: enc._native.is_open)
                        if touch_kind == "arena"
                        else (lambda: scr._native.stats())
                    )
                    t_rep.start()
                    if not _py_mt._wait_test_pause_hit(2000):
                        os._exit(2)
                    # Fork grandchild WHILE t_rep holds repair_lock_gen in child 1!
                    pid2 = os.fork()
                    if pid2 == 0:
                        try:
                            enc.reset(cfg, keep_keys=False)
                            enc.ingest_batch_mt_with_scratch(keys, num_threads=4, scratch=scr)
                            frame = enc.emit_cells(0, 32)
                            if len(frame) == 0:
                                os._exit(3)
                            scr.close()
                            enc.close()
                            os._exit(0)
                        except BaseException:
                            os._exit(4)
                    _py_mt._release_test_pause()
                    t_rep.join(timeout=2.0)
                    if t_rep.is_alive():
                        os._exit(7)
                    st2 = _waitpid_bounded(pid2, 10.0)
                    scr.close()
                    enc.close()
                    os._exit(0 if (os.WIFEXITED(st2) and os.WEXITSTATUS(st2) == 0) else 5)
                except BaseException:
                    os._exit(6)
            st1 = _waitpid_bounded(pid1, 10.0)
            assert os.WIFEXITED(st1) and os.WEXITSTATUS(st1) == 0, f"nested repair fork failed: {st1}"
        finally:
            _py_mt._release_test_pause()
            scr.close()
            enc.close()

    # Part 2: Surviving recursive ownership when a DIFFERENT child thread touches the object FIRST
    enc2 = ocelot.StreamEncoder(cfg)
    scr2 = ocelot.StreamMtScratch(cfg, 4)
    try:
        with enc2._native:
            with enc2._native:
                with scr2._native:
                    with scr2._native:
                        pid = os.fork()
                        if pid == 0:
                            try:
                                first_touch_errs = []

                                def other_child_thread_first():
                                    # Triggers arena_ensure_gen / scratch_ensure_gen in child from a DIFFERENT thread
                                    # than surviving owner, and verifies surviving ownership cannot be stolen/popped!
                                    for nat in (enc2._native, scr2._native):
                                        try:
                                            nat.__exit__(None, None, None)
                                            first_touch_errs.append("non-owner __exit__ unexpectedly succeeded")
                                        except RuntimeError:
                                            pass

                                th = threading.Thread(target=other_child_thread_first)
                                th.start()
                                th.join(timeout=2.0)
                                if th.is_alive() or first_touch_errs:
                                    os._exit(2)

                                # Verify a contending thread still blocks until surviving owner unwinds depth 2 -> 0
                                acquired_after_unwind = threading.Event()
                                contender_started = threading.Event()

                                def contender():
                                    contender_started.set()
                                    with enc2._native:
                                        with scr2._native:
                                            acquired_after_unwind.set()

                                cth = threading.Thread(target=contender)
                                cth.start()
                                contender_started.wait(timeout=1.0)
                                time.sleep(0.02)
                                if acquired_after_unwind.is_set():
                                    os._exit(3)

                                # Surviving owner unwinds depth 2 -> 1 first: contender MUST remain blocked [P2-21]!
                                scr2._native.__exit__(None, None, None)
                                enc2._native.__exit__(None, None, None)
                                time.sleep(0.02)
                                if acquired_after_unwind.is_set():
                                    os._exit(6)
                                # Unwind final depth 1 -> 0: contender now acquires!
                                scr2._native.__exit__(None, None, None)
                                enc2._native.__exit__(None, None, None)

                                if not acquired_after_unwind.wait(timeout=2.0):
                                    os._exit(4)
                                cth.join(timeout=2.0)
                                if cth.is_alive():
                                    os._exit(7)
                                scr2.close()
                                enc2.close()
                                os._exit(0)
                            except BaseException:
                                os._exit(5)
                        st = _waitpid_bounded(pid, 10.0)
                        assert os.WIFEXITED(st) and os.WEXITSTATUS(st) == 0, f"surviving owner test failed: {st}"
    finally:
        scr2.close()
        enc2.close()


@pytest.mark.skipif(not hasattr(os, "fork"), reason="POSIX fork() required")
def test_r3_p1_06_fork_during_active_c_mutation_invalidates_until_reconstructed():
    if _delegate_if_hooks_compiled_out("test_r3_p1_06_fork_during_active_c_mutation_invalidates_until_reconstructed"):
        return
    """R2-P1-06: Deterministic mid-mutation barrier across os.fork() must explicitly invalidate
    the interrupted StreamEncoder in the child with OCELOT_BAD_STATE until safely reconstructed via
    reset(cfg, keep_keys=False) or closed, while idle sibling handles remain usable."""
    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=128,
        max_cells=32,
        max_diff=16,
        session_id=b"\x83" * 16,
    )
    gc.collect()
    base_bytes = _py_mt.live_arena_bytes()
    assert base_bytes == 0, f"unexpected leaked arena bytes before R2-P1-06: {base_bytes}"
    keys = _pack_u64s(range(1, 33))
    enc_idle = ocelot.StreamEncoder(cfg)
    enc_idle.ingest_batch(keys)
    expected_frame = enc_idle.emit_cells(0, 32)

    enc_mut = ocelot.StreamEncoder(cfg)
    scr = ocelot.StreamMtScratch(cfg, 4)
    _py_mt._arm_test_pause(5)
    mut_errs = []

    def _run_mut():
        try:
            enc_mut.ingest_batch_mt_with_scratch(keys, num_threads=4, scratch=scr)
        except BaseException as exc:
            mut_errs.append(exc)

    mut_th = threading.Thread(target=_run_mut)
    mut_th.start()
    try:
        assert _py_mt._wait_test_pause_hit(2000), "mid-mutation pause not hit"
        pid = os.fork()
        if pid == 0:
            try:
                # 1. Idle encoder survived fork intact
                if enc_idle.emit_cells(0, 32) != expected_frame:
                    os._exit(2)
                # 2. Interrupted encoder is explicitly marked fork-invalidated and rejects operations
                if not enc_mut._native.is_fork_invalidated or enc_mut._native.is_open:
                    os._exit(3)
                for bad_op in (
                    lambda: enc_mut.emit_cells(0, 32),
                    lambda: enc_mut.ingest_batch(keys),
                    lambda: enc_mut.reset(cfg, keep_keys=True),
                ):
                    try:
                        bad_op()
                        os._exit(4)
                    except ocelot.OcelotError as oe:
                        if oe.code != ocelot._ffi.OCELOT_BAD_STATE:
                            os._exit(5)
                # 3. Full reset(keep_keys=False) reconstructs in-place cleanly!
                enc_mut.reset(cfg, keep_keys=False)
                enc_mut.ingest_batch(keys)
                if enc_mut.emit_cells(0, 32) != expected_frame:
                    os._exit(6)
                scr.close()
                enc_mut.close()
                enc_idle.close()
                if _py_mt.live_arena_bytes() != 0 or _py_mt.live_worker_count() != 0:
                    os._exit(7)
                os._exit(0)
            except BaseException:
                os._exit(8)
        _py_mt._release_test_pause()
        mut_th.join(timeout=3.0)
        assert not mut_th.is_alive()
        assert not mut_errs, f"parent mutation worker failed: {mut_errs}"
        st = _waitpid_bounded(pid, 10.0)
        assert os.WIFEXITED(st) and os.WEXITSTATUS(st) == 0, f"R2-P1-06 child failed: {st}"
    finally:
        _py_mt._release_test_pause()
        scr.close()
        enc_mut.close()
        enc_idle.close()


def test_r3_p1_07_permanent_abandonment_reclaims_arenas_and_workers():
    """R2-P1-07: Permanent __enter__() abandonment (without __exit__()) across StreamEncoder, StreamDecoder,
    and StreamMtScratch must never hang explicit close() and must reclaim 100% of arena bytes and
    persistent workers once the abandoning thread exits."""
    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=64,
        max_cells=32,
        max_diff=16,
        session_id=b"\x84" * 16,
    )
    gc.collect()
    base_bytes = _py_mt.live_arena_bytes()
    base_workers = _py_mt.live_worker_count()

    # 1. Abandoning thread exits without __exit__(), wrapper dropped via GC -> 0 B & 0 workers leaked
    for factory in (
        lambda: ocelot.StreamEncoder(cfg),
        lambda: ocelot.StreamDecoder(cfg),
        lambda: ocelot.StreamMtScratch(cfg, 4),
    ):
        box = [factory()]
        entered = threading.Event()
        finish_thread = threading.Event()

        def abandon_nested_and_exit():
            nat = box[0]._native
            _ = nat.__enter__()
            _ = nat.__enter__()
            del nat, _
            entered.set()
            finish_thread.wait(timeout=2.0)

        th = threading.Thread(target=abandon_nested_and_exit)
        th.start()
        assert entered.wait(timeout=2.0)
        box.clear()
        gc.collect()
        finish_thread.set()
        th.join(timeout=2.0)
        gc.collect()
        assert _py_mt.live_arena_bytes() == base_bytes
        assert _py_mt.live_worker_count() == base_workers

    # 2. Abandoning thread stays alive while main thread calls explicit close() -> no hang, then full reclaim on exit
    for factory in (
        lambda: ocelot.StreamEncoder(cfg),
        lambda: ocelot.StreamMtScratch(cfg, 4),
    ):
        obj = factory()
        entered = threading.Event()
        allow_die = threading.Event()

        def hold_abandoned():
            nat = obj._native
            _ = nat.__enter__()
            del nat, _
            entered.set()
            allow_die.wait(timeout=2.0)

        th = threading.Thread(target=hold_abandoned)
        th.start()
        assert entered.wait(timeout=2.0)
        t0 = time.monotonic()
        obj.close()
        dt = time.monotonic() - t0
        assert dt < 0.4, f"explicit close() hung for {dt:.3f}s on abandoned acquisition"
        allow_die.set()
        th.join(timeout=2.0)
        del obj
        gc.collect()
        assert _py_mt.live_arena_bytes() == base_bytes
        assert _py_mt.live_worker_count() == base_workers


def test_r3_p1_08_nested_same_thread_recursive_close_and_finalize_defers_reclamation():
    """R2-P1-08: Same-thread recursive close() and finalize() inside nested `with _native:`
    must publish logical closure immediately while deferring physical reclamation strictly
    until the outermost __exit__() completes."""
    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=64,
        max_cells=32,
        max_diff=16,
        session_id=b"\x85" * 16,
    )
    gc.collect()
    base_bytes = _py_mt.live_arena_bytes()
    base_workers = _py_mt.live_worker_count()

    for use_finalize in (False, True):
        enc = ocelot.StreamEncoder(cfg)
        dec = ocelot.StreamDecoder(cfg)
        scr = ocelot.StreamMtScratch(cfg, 4)
        enc_nat = enc._native
        dec_nat = dec._native
        scr_nat = scr._native
        wc_spawned, _sc, sync_only = scr_nat.stats()
        expected_workers = 0 if sync_only else wc_spawned
        assert _py_mt.live_worker_count() == base_workers + expected_workers

        for wrapper, nat in ((enc, enc_nat), (dec, dec_nat)):
            with nat:
                with nat:
                    if use_finalize:
                        nat.finalize()
                    else:
                        wrapper.close()
                    assert not nat.is_open
                    assert nat.addr == 0
                    assert not nat.is_reclaimed
                    assert _py_mt.live_arena_bytes() > base_bytes
                assert not nat.is_reclaimed
            assert nat.is_reclaimed

        with scr_nat:
            with scr_nat:
                if use_finalize:
                    scr_nat.finalize()
                else:
                    scr.close()
                assert not scr_nat.is_open
                assert scr.max_threads == 0
                assert scr.byte_len == 0
                assert not scr_nat.is_reclaimed
                assert _py_mt.live_worker_count() == base_workers + expected_workers
            assert not scr_nat.is_reclaimed
            assert _py_mt.live_worker_count() == base_workers + expected_workers

        assert scr_nat.is_reclaimed
        assert _py_mt.live_worker_count() == base_workers
        del enc, dec, scr, enc_nat, dec_nat, scr_nat
        gc.collect()
        assert _py_mt.live_arena_bytes() == base_bytes



def test_r4_p2_20_production_py_mt_exposes_zero_test_hooks():
    """P2-20: Default production builds of ocelot._py_mt must omit SIGINT, pause, and override hooks."""
    if os.environ.get("OCELOT_PY_ENABLE_TEST_HOOKS") == "1":
        assert hasattr(_py_mt, "_arm_test_pause")
        assert hasattr(_py_mt, "_set_test_exec_overrides")
        assert hasattr(_py_mt, "_close_wait_stats")
    else:
        for hook_name in (
            "_arm_test_pause",
            "_wait_test_pause_hit",
            "_release_test_pause",
            "_set_test_exec_overrides",
            "_arena_mut_counters",
            "_close_wait_stats",
            "test_barrier_sigint",
            "last_barrier_probe_counts",
        ):
            assert not hasattr(_py_mt, hook_name), f"production _py_mt leaked test hook {hook_name}"


@pytest.mark.skipif(not hasattr(os, "fork"), reason="POSIX fork() required")
def test_r4_p0_01_fork_across_arena_and_scratch_enter_publication():
    """R3-P0-01: Pause both NativeArena.__enter__ and NativeScratch.__enter__ across acquisition
    publication while another thread forks; exercise balanced child reuse, close, and GC destruction."""
    if _delegate_if_hooks_compiled_out("test_r4_p0_01_fork_across_arena_and_scratch_enter_publication"):
        return
    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=64,
        max_cells=32,
        max_diff=16,
        session_id=b"\x91" * 16,
    )
    keys = _pack_u64s(range(100, 108))
    gc.collect()
    base_bytes = _py_mt.live_arena_bytes()
    base_workers = _py_mt.live_worker_count()

    for pause_mode, kind in ((6, "arena"), (7, "scratch")):
        enc = ocelot.StreamEncoder(cfg)
        scr = ocelot.StreamMtScratch(cfg, 4)
        target_nat = enc._native if kind == "arena" else scr._native
        worker_errs = []

        def enter_and_exit():
            try:
                with target_nat:
                    pass
            except BaseException as exc:
                worker_errs.append(exc)

        _py_mt._arm_test_pause(pause_mode)
        th = threading.Thread(target=enter_and_exit)
        th.start()
        try:
            assert _py_mt._wait_test_pause_hit(2000), f"enter pause mode {pause_mode} was not hit"
            pid = os.fork()
            if pid == 0:
                try:
                    # Entering worker vanished in child; wrapper refcnt MUST NOT underflow!
                    with target_nat:
                        with target_nat:
                            pass
                    enc.ingest_batch_mt_with_scratch(keys, num_threads=4, scratch=scr)
                    frame = enc.emit_cells(0, 32)
                    if len(frame) == 0:
                        os._exit(2)
                    scr.close()
                    enc.close()
                    del target_nat, scr, enc
                    gc.collect()
                    if _py_mt.live_arena_bytes() != 0 or _py_mt.live_worker_count() != 0:
                        os._exit(3)
                    os._exit(0)
                except BaseException:
                    os._exit(4)
            _py_mt._release_test_pause()
            th.join(timeout=3.0)
            assert not th.is_alive()
            assert not worker_errs, f"worker failed: {worker_errs}"
            st = _waitpid_bounded(pid, 10.0)
            assert os.WIFEXITED(st) and os.WEXITSTATUS(st) == 0, f"R3-P0-01 child failed: {st}"
        finally:
            _py_mt._release_test_pause()
            scr.close()
            enc.close()
        del target_nat, scr, enc
        gc.collect()
        assert _py_mt.live_arena_bytes() == base_bytes
        assert _py_mt.live_worker_count() == base_workers


def test_r4_p0_02_reentrant_sigint_handler_exit_and_reenter_during_enter():
    """R3-P0-02: A SIGINT handler firing during NativeArena.__enter__ or NativeScratch.__enter__
    that calls __exit__() (and optionally re-enters before raising) must release each token at most once."""
    import signal

    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=64,
        max_cells=32,
        max_diff=16,
        session_id=b"\x92" * 16,
    )
    gc.collect()
    base_bytes = _py_mt.live_arena_bytes()
    base_workers = _py_mt.live_worker_count()

    for reenter_before_raise in (False, True):
        for kind in ("arena", "scratch"):
            obj = ocelot.StreamEncoder(cfg) if kind == "arena" else ocelot.StreamMtScratch(cfg, 2)
            nat = obj._native
            handler_ran = [False]
            old_handler = signal.getsignal(signal.SIGINT)

            def reentrant_sigint(_signum, _frame):
                handler_ran[0] = True
                nat.__exit__(None, None, None)
                if reenter_before_raise:
                    nat.__enter__()
                raise KeyboardInterrupt("reentrant signal rollback probe")

            # Use a background thread to deliver SIGINT while main thread is inside C __enter__ wait!
            hold_ready = threading.Event()
            release_holder = threading.Event()

            def holder():
                with nat:
                    hold_ready.set()
                    release_holder.wait(timeout=2.0)

            hth = threading.Thread(target=holder)
            hth.start()
            assert hold_ready.wait(timeout=2.0)

            def signal_main_and_release():
                time.sleep(0.015)
                signal.raise_signal(signal.SIGINT)
                time.sleep(0.005)
                release_holder.set()

            sth = threading.Thread(target=signal_main_and_release)
            signal.signal(signal.SIGINT, reentrant_sigint)
            try:
                sth.start()
                with pytest.raises(KeyboardInterrupt):
                    nat.__enter__()
            finally:
                signal.signal(signal.SIGINT, old_handler)
                release_holder.set()
                sth.join(timeout=2.0)
                hth.join(timeout=2.0)

            assert handler_ran[0]
            if reenter_before_raise:
                # Handler's fresh token was preserved; balance it once now!
                nat.__exit__(None, None, None)
            else:
                # Original token was already released once; extra __exit__ MUST fail as unbalanced!
                with pytest.raises(RuntimeError):
                    nat.__exit__(None, None, None)

            # Wrapper reference remains 100% live and reusable!
            with nat:
                pass
            obj.close()
            del nat, obj
            gc.collect()
            assert _py_mt.live_arena_bytes() == base_bytes
            assert _py_mt.live_worker_count() == base_workers


def test_r4_p1_07_08_mutation_ownership_and_abandoned_mutation_close():
    """R3-P1-07 & R3-P1-08:
    1) Non-owner and duplicate end_mutation() raise RuntimeError without altering active mutation counters,
       so a concurrent fork() during a live write still invalidates child state.
    2) Abandoned begin_mutation() followed by __exit__() or thread exit invalidates the handle and
       allows close() to finish immediately without deadlock."""
    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=64,
        max_cells=32,
        max_diff=16,
        session_id=b"\x93" * 16,
    )
    keys = _pack_u64s(range(1, 9))
    gc.collect()
    base_bytes = _py_mt.live_arena_bytes()

    # 1. Duplicate & non-owner end_mutation() rejection + fork during live write
    enc = ocelot.StreamEncoder(cfg)
    nat = enc._native
    with pytest.raises(RuntimeError):
        nat.end_mutation()
    with nat:
        with pytest.raises(RuntimeError):
            nat.end_mutation()
        assert nat.begin_mutation()
        foreign_err = []

        def foreign_end():
            try:
                nat.end_mutation()
            except RuntimeError as exc:
                foreign_err.append(str(exc))

        fth = threading.Thread(target=foreign_end)
        fth.start()
        fth.join(timeout=2.0)
        assert len(foreign_err) == 1 and "non-owning" in foreign_err[0]

        if hasattr(os, "fork"):
            # Foreign end_mutation MUST NOT have cleared in_flight_mut: fork child MUST be invalidated!
            pid = os.fork()
            if pid == 0:
                try:
                    ok = nat.is_fork_invalidated and not nat.is_open
                    nat.end_mutation()
                    nat.__exit__(None, None, None)
                    enc.close()
                    os._exit(0 if ok else 2)
                except BaseException:
                    os._exit(3)
            st = _waitpid_bounded(pid, 10.0)
            assert os.WIFEXITED(st) and os.WEXITSTATUS(st) == 0

        nat.end_mutation()
        with pytest.raises(RuntimeError):
            nat.end_mutation()
    enc.close()
    del nat, enc
    gc.collect()
    assert _py_mt.live_arena_bytes() == base_bytes

    # 2a. Abandoned begin_mutation() on outermost __exit__() -> invalidated + immediate close()
    enc_ab = ocelot.StreamEncoder(cfg)
    nat_ab = enc_ab._native
    nat_ab.__enter__()
    assert nat_ab.begin_mutation()
    nat_ab.__exit__(None, None, None)
    assert nat_ab.is_poisoned and not nat_ab.is_open
    with pytest.raises(ocelot.OcelotError) as exc_info:
        enc_ab.ingest_batch(keys)
    assert exc_info.value.code == ocelot._ffi.OCELOT_BAD_STATE
    t0 = time.monotonic()
    enc_ab.close()
    assert (time.monotonic() - t0) < 0.2
    del nat_ab, enc_ab
    gc.collect()
    assert _py_mt.live_arena_bytes() == base_bytes

    # 2b. Abandoned begin_mutation() across thread exit (no __exit__() and no end_mutation()) -> immediate close()
    enc_th = ocelot.StreamEncoder(cfg)

    def abandon_mut_on_thread():
        n = enc_th._native
        n.__enter__()
        assert n.begin_mutation()

    th = threading.Thread(target=abandon_mut_on_thread)
    th.start()
    th.join(timeout=2.0)
    assert not th.is_alive()
    assert enc_th._native.is_poisoned and not enc_th._native.is_open
    t0 = time.monotonic()
    enc_th.close()
    assert (time.monotonic() - t0) < 0.2
    del enc_th
    gc.collect()
    assert _py_mt.live_arena_bytes() == base_bytes


@pytest.mark.skipif(not hasattr(os, "fork"), reason="POSIX fork() required")
def test_r4_p1_09_recursive_ownership_survives_70_nested_forks():
    """R3-P1-09: Untouched recursively held NativeArena and NativeScratch crossing >64 consecutive
    same-thread forks must retain their exact surviving owner and recursive depth=2 contention."""
    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=32,
        max_cells=16,
        max_diff=8,
        session_id=b"\x94" * 16,
    )
    enc = ocelot.StreamEncoder(cfg)
    scr = ocelot.StreamMtScratch(cfg, 2)
    try:
        with enc._native:
            with enc._native:
                with scr._native:
                    with scr._native:
                        pid0 = os.fork()
                        if pid0 == 0:
                            try:
                                # Fork 70 more generations linearly without touching enc or scr!
                                for _depth in range(70):
                                    cpid = os.fork()
                                    if cpid > 0:
                                        cst = _waitpid_bounded(cpid, 15.0)
                                        os._exit(0 if (os.WIFEXITED(cst) and os.WEXITSTATUS(cst) == 0) else 2)
                                # Generation 72 (>64 gap from sync_gen=1!): verify depth=2 recursive ownership!
                                acquired = threading.Event()
                                started = threading.Event()

                                def contender():
                                    started.set()
                                    with enc._native:
                                        with scr._native:
                                            acquired.set()

                                cth = threading.Thread(target=contender)
                                cth.start()
                                started.wait(timeout=1.0)
                                time.sleep(0.015)
                                if acquired.is_set():
                                    os._exit(3)
                                # First exit (depth 2 -> 1): contender MUST still block!
                                scr._native.__exit__(None, None, None)
                                enc._native.__exit__(None, None, None)
                                time.sleep(0.015)
                                if acquired.is_set():
                                    os._exit(4)
                                # Second exit (depth 1 -> 0): contender MUST now acquire!
                                scr._native.__exit__(None, None, None)
                                enc._native.__exit__(None, None, None)
                                if not acquired.wait(timeout=2.0):
                                    os._exit(5)
                                cth.join(timeout=2.0)
                                scr.close()
                                enc.close()
                                os._exit(0)
                            except BaseException:
                                os._exit(6)
                        st0 = _waitpid_bounded(pid0, 20.0)
                        assert os.WIFEXITED(st0) and os.WEXITSTATUS(st0) == 0, f"70-fork chain failed: {st0}"
    finally:
        scr.close()
        enc.close()


def test_r4_p1_10_11_distinct_thread_exec_ids_and_unmatched_exit_rejection():
    """R3-P1-10 & R3-P1-11: Every concurrent thread has a distinct execution context ID,
    cross-thread entry blocks until release, and cross-context __exit__() fails with original registration intact."""
    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=32,
        max_cells=16,
        max_diff=8,
        session_id=b"\x95" * 16,
    )
    ids = []
    id_lock = threading.Lock()
    bar = threading.Barrier(8)

    def grab_id():
        my_id = _py_mt.current_exec_id()
        bar.wait(timeout=3.0)
        with id_lock:
            ids.append(my_id)

    threads = [threading.Thread(target=grab_id) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=3.0)
    assert len(ids) == 8 and len(set(ids)) == 8 and 0 not in ids

    with ocelot.StreamEncoder(cfg) as enc, ocelot.StreamMtScratch(cfg, 2) as scr:
        for nat in (enc._native, scr._native):
            with nat:
                errs = []

                def foreign_probe():
                    try:
                        nat.__exit__(None, None, None)
                    except RuntimeError as exc:
                        errs.append(str(exc))

                fth = threading.Thread(target=foreign_probe)
                fth.start()
                fth.join(timeout=2.0)
                assert len(errs) == 1 and "non-owning" in errs[0]


def test_r4_p1_12_standalone_sdist_wheel_build_and_isolated_import(tmp_path):
    """R3-P1-12: Build an sdist, unpack it in an isolated temp directory with zero repo checkout visible,
    build a wheel, install into an isolated prefix, and execute native reconciliation."""
    import shutil
    import subprocess
    import tarfile

    py_dir = pathlib.Path(__file__).resolve().parent.parent
    sdist_dir = tmp_path / "sdist_out"
    unpack_dir = tmp_path / "isolated_unpack"
    wheel_dir = tmp_path / "wheel_out"
    site_dir = tmp_path / "site_pkgs"
    run_cwd = tmp_path / "empty_cwd"
    for d in (sdist_dir, unpack_dir, wheel_dir, site_dir, run_cwd):
        d.mkdir(parents=True, exist_ok=True)

    # R4-P2-07: Isolate standalone production sdist/wheel verification from parent whitebox hook env vars!
    clean_env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("OCELOT_PY_ENABLE_TEST_HOOKS", "OCELOT_LIB_PATH", "OCELOT_WHITEBOX_CHILD")
    }

    subprocess.run(
        [sys.executable, "setup.py", "sdist", "--dist-dir", str(sdist_dir)],
        cwd=str(py_dir),
        env=clean_env,
        check=True,
        capture_output=True,
        text=True,
    )
    assert not (py_dir / "_ocelot_native").exists(), "sdist left temporary _ocelot_native in working tree"
    tarballs = list(sdist_dir.glob("*.tar.gz"))
    assert len(tarballs) == 1
    with tarfile.open(tarballs[0], "r:gz") as tf:
        tf.extractall(path=unpack_dir)
    extracted_roots = [p for p in unpack_dir.iterdir() if p.is_dir()]
    assert len(extracted_roots) == 1
    src_dist = extracted_roots[0]
    assert (src_dist / "_ocelot_native" / "include" / "ocelot.h").is_file()
    assert (src_dist / "_ocelot_native" / "cmake" / "ocelot.map").is_file()

    # Build wheel strictly from the isolated unpacked sdist (no repo checkout in parent dirs!)
    subprocess.run(
        [sys.executable, "setup.py", "bdist_wheel", "--dist-dir", str(wheel_dir)],
        cwd=str(src_dist),
        env=clean_env,
        check=True,
        capture_output=True,
        text=True,
    )
    wheels = list(wheel_dir.glob("*.whl"))
    assert len(wheels) == 1
    import zipfile
    with zipfile.ZipFile(wheels[0], "r") as zf:
        zf.extractall(path=site_dir)

    probe_code = (
        f"import sys; sys.path.insert(0, {str(site_dir)!r}); "
        "import struct, ocelot; "
        "assert not hasattr(ocelot._py_mt, '_arm_test_pause'); "
        "assert not hasattr(ocelot._py_mt, '_set_test_exec_overrides'); "
        "cfg = ocelot.StreamConfig(profile=ocelot.StreamProfile.PAIR3_21B, key_bytes=8, max_keys=64, max_cells=32, max_diff=16, "
        "flags=ocelot.OCELOT_STREAM_FLAG_PINSKETCH_D32, session_id=b'S'*16); "
        "enc = ocelot.StreamEncoder(cfg); dec = ocelot.StreamDecoder(cfg); "
        "enc.ingest_batch_mt(b''.join(struct.pack('<Q', i) for i in range(1, 7)), num_threads=2); "
        "dec.ingest_local_batch(b''); dec.ingest_remote_frame(enc.emit_packet0()); "
        "assert dec.try_packet0() == ocelot.DecodeProgress.SOLVED; "
        "assert len(dec.extract_diff().remote_keys()) == 6; "
        "enc.close(); dec.close()"
    )
    subprocess.run(
        [sys.executable, "-B", "-I", "-c", probe_code],
        cwd=str(run_cwd),
        env=clean_env,
        check=True,
    )
    shutil.rmtree(tmp_path, ignore_errors=True)


def test_r4_p1_13_interrupted_encoder_and_decoder_reset_publication_fails_closed():
    """R3-P1-13: Injecting an asynchronous exception immediately after native exec_reset succeeds
    must never leave an StreamEncoder or StreamDecoder usable with stale _cfg metadata."""
    cfg16 = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.KEY128_PAIR3,
        key_bytes=16,
        max_keys=64,
        max_cells=64,
        max_diff=32,
        session_id=b"\x97" * 16,
    )
    cfg8 = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.KEY128_PAIR3,
        key_bytes=16,
        max_keys=64,
        max_cells=16,
        max_diff=8,
        session_id=b"\x96" * 16,
    )

    for is_dec in (False, True):
        for stop_before_try in (True, False):
            obj = ocelot.StreamDecoder(cfg16) if is_dec else ocelot.StreamEncoder(cfg16)
            saw_exec_reset = [False]

            def trace_fn(frame, event, _arg):
                if frame.f_code.co_name == "reset" and event == "line":
                    if "st" in frame.f_locals and frame.f_locals["st"] == 0 and not saw_exec_reset[0]:
                        if stop_before_try:
                            # Interrupt IMMEDIATELY on `if st != _ffi.OCELOT_OK:` BEFORE entering `try:`!
                            saw_exec_reset[0] = True
                            raise KeyboardInterrupt("injected pre-try post-exec_reset interruption")
                        src_lines, start_ln = __import__("inspect").getsourcelines(frame.f_code)
                        rel = frame.f_lineno - start_ln
                        if 0 <= rel < len(src_lines) and "self._cfg = frozen" in src_lines[rel]:
                            saw_exec_reset[0] = True
                            raise KeyboardInterrupt("injected inside-try post-exec_reset interruption")
                return trace_fn

            sys.settrace(trace_fn)
            try:
                with pytest.raises(KeyboardInterrupt):
                    obj.reset(cfg8, keep_keys=False)
            finally:
                sys.settrace(None)

            assert saw_exec_reset[0], "trace did not fire on post-exec_reset publication line"
            assert obj._native.is_poisoned and not obj._native.is_open
            for bad_payload in (b"\x01" * 16, b"\x01" * 8):
                with pytest.raises(ocelot.OcelotError) as exc_info:
                    if is_dec:
                        obj.ingest_local_batch(bad_payload)
                    else:
                        obj.ingest_batch(bad_payload)
                assert exc_info.value.code == ocelot._ffi.OCELOT_BAD_STATE

            # Full reset(keep_keys=False) without interruption recovers cleanly to cfg8!
            obj.reset(cfg8, keep_keys=False)
            assert obj._native.is_open and not obj._native.is_poisoned and obj._cfg == cfg8._freeze()
            if is_dec:
                obj.ingest_local_batch(b"\x01" * 16)
            else:
                obj.ingest_batch(b"\x01" * 16)
            obj.close()


def test_r4_p2_18_19_explicit_small_worker_scratch_and_physical_is_reclaimed():
    """P2-18 & P2-19:
    1) Explicit StreamMtScratch with enough byte_len (from larger max_cells) but fewer worker pthreads
       than num_threads executes all logical partitions without corruption or missing partitions.
    2) During teardown pause, is_detached is True while is_reclaimed stays False and live_arena_bytes > 0
       until physical free completes."""
    if _delegate_if_hooks_compiled_out("test_r4_p2_18_19_explicit_small_worker_scratch_and_physical_is_reclaimed"):
        return

    # 1. P2-18: s2 has max_threads=2 (1 worker) for max_cells=256 (huge byte_len), used at num_threads=4 on max_cells=32!
    big_cell_cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=64,
        max_cells=1024,
        max_diff=16,
        session_id=b"\x98" * 16,
    )
    small_cell_cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=64,
        max_cells=32,
        max_diff=16,
        session_id=b"\x98" * 16,
    )
    keys = _pack_u64s(range(1, 25))
    with ocelot.StreamEncoder(small_cell_cfg) as ref_enc, ocelot.StreamEncoder(small_cell_cfg) as mt_enc, ocelot.StreamMtScratch(big_cell_cfg, 2) as s2:
        assert s2.byte_len >= small_cell_cfg.encoder_mt_scratch_bytes(4)
        ref_enc.ingest_batch(keys)
        mt_enc.ingest_batch_mt_with_scratch(keys, num_threads=4, scratch=s2)
        assert mt_enc.emit_cells(0, 32) == ref_enc.emit_cells(0, 32)

    # 2. P2-19: Physical completion tracking during PAUSE_ARENA_TEARDOWN (1) and PAUSE_SCRATCH_TEARDOWN (2)
    gc.collect()
    base_bytes = _py_mt.live_arena_bytes()
    for mode, kind in ((1, "arena"), (2, "scratch")):
        obj = ocelot.StreamEncoder(small_cell_cfg) if kind == "arena" else ocelot.StreamMtScratch(small_cell_cfg, 3)
        nat = obj._native
        _py_mt._arm_test_pause(mode)
        cth = threading.Thread(target=obj.close)
        cth.start()
        try:
            assert _py_mt._wait_test_pause_hit(2000)
            assert nat.is_detached
            assert not nat.is_reclaimed
            assert _py_mt.live_arena_bytes() > base_bytes
        finally:
            _py_mt._release_test_pause()
            cth.join(timeout=3.0)
        assert nat.is_reclaimed
        del nat, obj
        gc.collect()
        assert _py_mt.live_arena_bytes() == base_bytes


@pytest.mark.skipif(not hasattr(os, "fork"), reason="POSIX fork() required")
def test_r5_p0_01_02_fork_reclaim_post_join_and_nested_repair_sync_storm():
    """R4-P0-01 & R4-P0-02:
    1) Pause NativeScratch teardown AFTER worker pthreads join and RIGHT BEFORE physical free / pointer clear
       (mode 8 = PY_MT_PAUSE_SCRATCH_POST_JOIN) while another thread forks; verify zero double-free and
       exact live_arena_bytes / live_worker_count accounting in both parent and child.
    2) Concurrent multi-thread close() + fork() + nested grandchild repair storm over old_sync replacement."""
    if _delegate_if_hooks_compiled_out("test_r5_p0_01_02_fork_reclaim_post_join_and_nested_repair_sync_storm"):
        return
    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=64,
        max_cells=32,
        max_diff=16,
        session_id=b"\xA1" * 16,
    )
    gc.collect()
    base_bytes = _py_mt.live_arena_bytes()
    base_workers = _py_mt.live_worker_count()

    # 1. Deterministic post-join pre-free fork probe (PY_MT_PAUSE_SCRATCH_POST_JOIN == 8)
    enc = ocelot.StreamEncoder(cfg)
    scr = ocelot.StreamMtScratch(cfg, 4)
    _py_mt._arm_test_pause(8)
    closer = threading.Thread(target=scr.close)
    closer.start()
    try:
        assert _py_mt._wait_test_pause_hit(2000), "post-join pause mode 8 was not hit"
        pid = os.fork()
        if pid == 0:
            try:
                wc, _sc, so = scr._native.stats()
                if wc != 0 or not so:
                    os._exit(2)
                scr.close()
                scr._native.finalize()
                enc.close()
                enc._native.finalize()
                del scr, enc
                gc.collect()
                if _py_mt.live_arena_bytes() != base_bytes or _py_mt.live_worker_count() != base_workers:
                    os._exit(3)
                os._exit(0)
            except BaseException:
                os._exit(4)
        _py_mt._release_test_pause()
        closer.join(timeout=3.0)
        assert not closer.is_alive()
        assert scr._native.is_reclaimed
        st = _waitpid_bounded(pid, 10.0)
        assert os.WIFEXITED(st) and os.WEXITSTATUS(st) == 0, f"post-join fork child failed: {st}"
    finally:
        _py_mt._release_test_pause()
        scr.close()
        enc.close()
    del scr, enc
    gc.collect()
    assert _py_mt.live_arena_bytes() == base_bytes
    assert _py_mt.live_worker_count() == base_workers

    # 2. Concurrent close() + fork() + nested grandchild repair storm (R4-P0-01 + R4-P0-02 old_sync race)
    for _round in range(10):
        arenas = [ocelot.StreamEncoder(cfg) for _ in range(4)]
        scratches = [ocelot.StreamMtScratch(cfg, 3) for _ in range(4)]

        def close_half():
            for idx in range(0, 4, 2):
                scratches[idx].close()
                arenas[idx].close()

        t_close = threading.Thread(target=close_half)
        t_close.start()
        pid1 = os.fork()
        if pid1 == 0:
            try:
                # Race ensure_gen repair against a nested grandchild fork (R4-P0-02 old_sync window)!
                def touch_all():
                    for a in arenas:
                        _ = a._native.is_open
                    for s in scratches:
                        _ = s._native.stats()

                t_rep = threading.Thread(target=touch_all)
                t_rep.start()
                pid2 = os.fork()
                if pid2 == 0:
                    try:
                        for s in scratches:
                            s.close()
                        for a in arenas:
                            a.close()
                        arenas.clear()
                        scratches.clear()
                        gc.collect()
                        os._exit(
                            0
                            if (_py_mt.live_arena_bytes() == base_bytes and _py_mt.live_worker_count() == base_workers)
                            else 5
                        )
                    except BaseException:
                        os._exit(6)
                t_rep.join(timeout=2.0)
                st2 = _waitpid_bounded(pid2, 10.0)
                for s in scratches:
                    s.close()
                for a in arenas:
                    a.close()
                os._exit(0 if (os.WIFEXITED(st2) and os.WEXITSTATUS(st2) == 0) else 7)
            except BaseException:
                os._exit(8)
        t_close.join(timeout=3.0)
        st1 = _waitpid_bounded(pid1, 10.0)
        for s in scratches:
            s.close()
        for a in arenas:
            a.close()
        del arenas, scratches, t_close
        gc.collect()
        assert os.WIFEXITED(st1) and os.WEXITSTATUS(st1) == 0, f"storm child failed: {st1}"
        assert _py_mt.live_arena_bytes() == base_bytes
        assert _py_mt.live_worker_count() == base_workers


@pytest.mark.skipif(not hasattr(os, "fork"), reason="POSIX fork() required")
def test_r5_p0_03_returning_signal_handler_fork_during_scratch_and_arena_new():
    """R4-P0-03: A returning (non-raising) SIGINT handler that calls os.fork() inside
    NativeScratch.__new__ or NativeArena.__new__ at PyErr_CheckSignals() must never tag
    live child worker pthreads with the parent's stale fork generation."""
    if _delegate_if_hooks_compiled_out("test_r5_p0_03_returning_signal_handler_fork_during_scratch_and_arena_new"):
        return
    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=64,
        max_cells=32,
        max_diff=16,
        session_id=b"\xA2" * 16,
    )
    keys = _pack_u64s(range(1, 33))
    gc.collect()
    base_bytes = _py_mt.live_arena_bytes()
    base_workers = _py_mt.live_worker_count()

    for ctor_kind in ("scratch", "arena"):
        child_pids = []
        in_child = [False]
        old_handler = signal.getsignal(signal.SIGINT)

        def returning_fork_sigint(_signum, _frame):
            pid = os.fork()
            if pid == 0:
                in_child[0] = True
            else:
                child_pids.append(pid)
            # Return normally without raising KeyboardInterrupt!

        helper_errs = []

        def queue_sigint_on_ctor_pause():
            try:
                if not _py_mt._wait_test_pause_hit(2000):
                    helper_errs.append("ctor pause mode 9 timeout")
                    return
                signal.raise_signal(signal.SIGINT)
            except BaseException as exc:
                helper_errs.append(repr(exc))
            finally:
                _py_mt._release_test_pause()

        _py_mt._arm_test_pause(9)
        helper = threading.Thread(target=queue_sigint_on_ctor_pause)
        signal.signal(signal.SIGINT, returning_fork_sigint)
        obj = None
        try:
            helper.start()
            obj = ocelot.StreamMtScratch(cfg, 4) if ctor_kind == "scratch" else ocelot.StreamEncoder(cfg)
            if in_child[0]:
                try:
                    # Construction continued inside the forked child! Verify live workers & MT ingest work without UAF!
                    if ctor_kind == "scratch":
                        wc, _sc, so = obj._native.stats()
                        if wc != 3 or so:
                            os._exit(2)
                        with ocelot.StreamEncoder(cfg) as c_enc, ocelot.StreamEncoder(cfg) as ref_enc:
                            c_enc.ingest_batch_mt_with_scratch(keys, num_threads=4, scratch=obj)
                            ref_enc.ingest_batch(keys)
                            if c_enc.emit_cells(0, 32) != ref_enc.emit_cells(0, 32):
                                os._exit(3)
                    else:
                        obj.ingest_batch_mt(keys, num_threads=3)
                        if len(obj.emit_cells(0, 32)) == 0:
                            os._exit(4)
                    obj.close()
                    del obj
                    gc.collect()
                    if _py_mt.live_arena_bytes() != base_bytes or _py_mt.live_worker_count() != base_workers:
                        os._exit(5)
                    os._exit(0)
                except BaseException:
                    os._exit(6)
        finally:
            _py_mt._release_test_pause()
            signal.signal(signal.SIGINT, old_handler)
            helper.join(timeout=2.0)
            if obj is not None:
                obj.close()
                del obj

        assert not helper_errs, f"ctor helper errors: {helper_errs}"
        assert len(child_pids) == 1, f"expected returning SIGINT fork inside {ctor_kind} ctor, got {child_pids}"
        st = _waitpid_bounded(child_pids[0], 10.0)
        assert os.WIFEXITED(st) and os.WEXITSTATUS(st) == 0, f"R4-P0-03 {ctor_kind} child failed: {st}"
        gc.collect()
        assert _py_mt.live_arena_bytes() == base_bytes
        assert _py_mt.live_worker_count() == base_workers


def test_r5_p1_03_reentrant_returning_handler_reset_rejected_and_consistent():
    """R4-P1-03: A reentrant returning handler invoking nested reset(cfg2) or direct native.exec_reset()
    while an outer StreamEncoder.reset(cfg1) or StreamDecoder.reset(cfg1) is mid-publication must be rejected
    cleanly without desynchronizing Python _cfg metadata from native C configuration, and stale
    commit_reset(bad_epoch) calls must fail closed by poisoning the handle."""
    cfg0 = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=64,
        max_cells=64,
        max_diff=32,
        session_id=b"\xB0" * 16,
    )
    cfg1 = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=64,
        max_cells=32,
        max_diff=16,
        session_id=b"\xB1" * 16,
    )
    cfg2 = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.SINGLETON_16B,
        key_bytes=8,
        max_keys=64,
        max_cells=16,
        max_diff=8,
        session_id=b"\xB2" * 16,
    )

    for is_dec in (False, True):
        obj = ocelot.StreamDecoder(cfg0) if is_dec else ocelot.StreamEncoder(cfg0)
        reentrant_results = []
        fired = [False]

        def trace_reentrant_returning(frame, event, _arg):
            if frame.f_code.co_name == "reset" and event == "line" and not fired[0]:
                if "st" in frame.f_locals and frame.f_locals["st"] == 0 and "rst_epoch" in frame.f_locals:
                    fired[0] = True
                    # 1) Nested wrapper reset(cfg2) returning normally (catching OcelotError)!
                    try:
                        obj.reset(cfg2, keep_keys=False)
                        reentrant_results.append("wrapper_unexpected_ok")
                    except ocelot.OcelotError as exc:
                        reentrant_results.append(("wrapper_rejected", exc.code))
                    # 2) Direct C-level exec_reset bypassing Python self._resetting flag!
                    raw_cfg2 = cfg2._freeze().to_c()
                    fn_addr = ocelot._FN_DEC_RESET if is_dec else ocelot._FN_ENC_RESET
                    nst, nh, nepoch = obj._native.exec_reset(
                        is_dec,
                        False,
                        fn_addr,
                        memoryview(raw_cfg2).cast("B"),
                        0,
                        cfg2.key_bytes,
                        0,
                    )
                    reentrant_results.append(("native_rejected", nst, nh, nepoch))
            return trace_reentrant_returning

        sys.settrace(trace_reentrant_returning)
        try:
            obj.reset(cfg1, keep_keys=False)
        finally:
            sys.settrace(None)

        assert fired[0]
        assert reentrant_results == [
            ("wrapper_rejected", ocelot._ffi.OCELOT_BAD_STATE),
            ("native_rejected", ocelot._ffi.OCELOT_BAD_STATE, 0, 0),
        ]
        # Outer reset(cfg1) committed cleanly and native wire header matches cfg1 (NOT cfg2)!
        assert obj._cfg == cfg1._freeze()
        assert obj._native.is_open and not obj._native.is_poisoned
        with ocelot.StreamEncoder(cfg1) as peer_enc, ocelot.StreamDecoder(cfg1) as peer_dec:
            kbytes = _pack_u64s([0x1234, 0x5678])
            if is_dec:
                peer_enc.ingest_batch(kbytes)
                obj.ingest_remote_frame(peer_enc.emit_cells(0, 32))
                assert obj.peel_all() == ocelot.DecodeProgress.SOLVED
            else:
                obj.ingest_batch(kbytes)
                peer_dec.ingest_remote_frame(obj.emit_cells(0, 32))
                assert peer_dec.peel_all() == ocelot.DecodeProgress.SOLVED

        # Direct stale commit_reset(bad_epoch) returns False and poisons the native arena!
        assert obj._native.commit_reset(999999999) is False
        assert obj._native.is_poisoned and not obj._native.is_open
        obj.close()


def test_r5_p1_04_05_06_null_id_returning_handler_exit_fiber_contention_and_mut_fork():
    """R4-P1-04, R4-P1-05, R4-P1-06, and R4-P2-10:
    1) R4-P1-04: Simulated FLS 0ULL identity failure rejects monitor acquire, __enter__, __exit__,
       close, and fastpath ingest without false recursive aliasing across concurrent failing threads.
    2) R4-P1-05: Returning (non-raising) SIGINT handler calling __exit__() during __enter__()
       causes __enter__() to raise RuntimeError instead of returning self without an active token.
    3) R4-P1-06: Simulated sibling fibers (distinct exec_id, identical host os_tid) fail fast with
       RuntimeError / OCELOT_BAD_STATE instead of deadlocking the shared OS thread.
    4) R4-P2-10: Surviving fork owner with active begin_mutation() preserves consistent active_ops /
       in_flight_mut counters through end_mutation(), __exit__(), and close()."""
    if _delegate_if_hooks_compiled_out(
        "test_r5_p1_04_05_06_null_id_returning_handler_exit_fiber_contention_and_mut_fork"
    ):
        return
    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=64,
        max_cells=32,
        max_diff=16,
        session_id=b"\xA5" * 16,
    )
    keys = _pack_u64s(range(1, 9))
    gc.collect()
    base_bytes = _py_mt.live_arena_bytes()
    base_workers = _py_mt.live_worker_count()

    # 1. R4-P1-04: Two concurrent threads with simulated 0ULL identity MUST both fail closed!
    with ocelot.StreamEncoder(cfg) as enc0, ocelot.StreamMtScratch(cfg, 2) as scr0:
        null_results = []
        null_lock = threading.Lock()
        bar = threading.Barrier(2)

        def probe_null_tid():
            _py_mt._set_test_exec_overrides(True, 0, 0)
            try:
                bar.wait(timeout=2.0)
                ok_all = True
                try:
                    _py_mt.current_exec_id()
                    ok_all = False
                except MemoryError:
                    pass
                for nat in (enc0._native, scr0._native):
                    try:
                        nat.__enter__()
                        ok_all = False
                    except (RuntimeError, MemoryError):
                        pass
                    try:
                        nat.__exit__(None, None, None)
                        ok_all = False
                    except RuntimeError:
                        pass
                    try:
                        nat.close()
                        ok_all = False
                    except RuntimeError:
                        pass
                    if nat.is_closed:
                        ok_all = False
                try:
                    enc0.ingest_batch(keys)
                    ok_all = False
                except ocelot.OcelotError as exc:
                    if exc.code != ocelot._ffi.OCELOT_BAD_STATE:
                        ok_all = False
                with null_lock:
                    null_results.append(ok_all)
            finally:
                _py_mt._set_test_exec_overrides(False, 0, 0)

        t1 = threading.Thread(target=probe_null_tid)
        t2 = threading.Thread(target=probe_null_tid)
        t1.start()
        t2.start()
        t1.join(timeout=3.0)
        t2.join(timeout=3.0)
        assert null_results == [True, True]

    # 2. R4-P1-05: Returning (non-raising) SIGINT handler calling __exit__() inside __enter__()!
    for kind in ("arena", "scratch"):
        obj = ocelot.StreamEncoder(cfg) if kind == "arena" else ocelot.StreamMtScratch(cfg, 2)
        nat = obj._native
        handler_ran = [False]
        old_handler = signal.getsignal(signal.SIGINT)

        def returning_consume_sigint(_signum, _frame):
            handler_ran[0] = True
            nat.__exit__(None, None, None)
            # Return normally without raising!

        hold_ready = threading.Event()
        release_holder = threading.Event()

        def holder():
            with nat:
                hold_ready.set()
                release_holder.wait(timeout=2.0)

        hth = threading.Thread(target=holder)
        hth.start()
        assert hold_ready.wait(timeout=2.0)

        def signal_and_release():
            time.sleep(0.015)
            signal.raise_signal(signal.SIGINT)
            time.sleep(0.005)
            release_holder.set()

        sth = threading.Thread(target=signal_and_release)
        signal.signal(signal.SIGINT, returning_consume_sigint)
        try:
            sth.start()
            with pytest.raises(RuntimeError, match="returning signal handler"):
                nat.__enter__()
        finally:
            signal.signal(signal.SIGINT, old_handler)
            release_holder.set()
            sth.join(timeout=2.0)
            hth.join(timeout=2.0)

        assert handler_ran[0]
        # Verify an enclosing acquisition (depth=1) stays intact when inner depth=2 entry is consumed [R5-P2-09]!
        enter_pause_mode = 6 if kind == "arena" else 7
        with nat:
            handler_ran[0] = False

            def queue_nested_sigint():
                try:
                    if _py_mt._wait_test_pause_hit(2000):
                        signal.raise_signal(signal.SIGINT)
                finally:
                    _py_mt._release_test_pause()

            _py_mt._arm_test_pause(enter_pause_mode)
            nth = threading.Thread(target=queue_nested_sigint)
            signal.signal(signal.SIGINT, returning_consume_sigint)
            try:
                nth.start()
                with pytest.raises(RuntimeError, match="returning signal handler"):
                    nat.__enter__()
            finally:
                _py_mt._release_test_pause()
                signal.signal(signal.SIGINT, old_handler)
                nth.join(timeout=2.0)
            assert handler_ran[0]
        # Outer `with nat:` exited depth 1 -> 0 cleanly; any extra __exit__ now fails as unbalanced!
        with pytest.raises(RuntimeError):
            nat.__exit__(None, None, None)
        obj.close()
        del nat, obj

    # 3. R4-P1-06: Simulated sibling fibers (distinct exec_id 0xF1B001 vs 0xF1B002 sharing os_tid 0x777701)!
    enc_f = ocelot.StreamEncoder(cfg)
    scr_f = ocelot.StreamMtScratch(cfg, 2)
    shared_os_tid = 0x777701
    try:
        _py_mt._set_test_exec_overrides(False, 0xF1B001, shared_os_tid)
        enc_f._native.__enter__()
        scr_f._native.__enter__()
        try:
            # Switch simulated FLS fiber on the SAME OS thread to 0xF1B002!
            _py_mt._set_test_exec_overrides(False, 0xF1B002, shared_os_tid)
            t0 = time.monotonic()
            with pytest.raises(RuntimeError, match="same OS thread"):
                enc_f._native.__enter__()
            with pytest.raises(RuntimeError, match="same OS thread"):
                scr_f._native.__enter__()
            with pytest.raises(RuntimeError, match="same OS thread"):
                enc_f.close()
            with pytest.raises(RuntimeError, match="same OS thread"):
                scr_f.close()
            with pytest.raises(ocelot.OcelotError) as exc_info:
                enc_f.ingest_batch(keys)
            assert exc_info.value.code == ocelot._ffi.OCELOT_BAD_STATE
            with pytest.raises(ocelot.OcelotError) as exc_mt:
                enc_f.ingest_batch_mt_with_scratch(keys, num_threads=2, scratch=scr_f)
            assert exc_mt.value.code == ocelot._ffi.OCELOT_BAD_STATE
            assert (time.monotonic() - t0) < 0.2, "same-OS-thread fiber contention blocked instead of failing fast!"
        finally:
            # Switch back to owning fiber 0xF1B001 to release cleanly!
            _py_mt._set_test_exec_overrides(False, 0xF1B001, shared_os_tid)
            scr_f._native.__exit__(None, None, None)
            enc_f._native.__exit__(None, None, None)
    finally:
        _py_mt._set_test_exec_overrides(False, 0, 0)
        scr_f.close()
        enc_f.close()
    del scr_f, enc_f

    # 4. R4-P2-10: Surviving fork owner with nested begin_mutation() depth=2 unwinds cleanly in child!
    if hasattr(os, "fork"):
        enc_m = ocelot.StreamEncoder(cfg)
        nat_m = enc_m._native
        try:
            with nat_m:
                assert nat_m.begin_mutation()
                assert nat_m.begin_mutation()
                pid = os.fork()
                if pid == 0:
                    try:
                        # Touch is_fork_invalidated first to force arena_ensure_gen repair while py_mut_depth == 2!
                        if not nat_m.is_fork_invalidated or nat_m.is_open:
                            os._exit(2)
                        # [R6-P2-05] Assert exact balanced transitions (py_mut_depth, in_flight_mut, active_ops): 2 -> 1 -> 0!
                        if _py_mt._arena_mut_counters(nat_m) != (2, 2, 2):
                            os._exit(10)
                        nat_m.end_mutation()
                        if _py_mt._arena_mut_counters(nat_m) != (1, 1, 1):
                            os._exit(11)
                        nat_m.end_mutation()
                        if _py_mt._arena_mut_counters(nat_m) != (0, 0, 0):
                            os._exit(12)
                        try:
                            nat_m.end_mutation()
                            os._exit(3)
                        except RuntimeError:
                            pass
                        if _py_mt._arena_mut_counters(nat_m) != (0, 0, 0):
                            os._exit(13)
                        nat_m.__exit__(None, None, None)
                        enc_m.close()
                        del nat_m, enc_m
                        gc.collect()
                        os._exit(0 if _py_mt.live_arena_bytes() == base_bytes else 4)
                    except BaseException:
                        os._exit(5)
                st = _waitpid_bounded(pid, 10.0)
                assert os.WIFEXITED(st) and os.WEXITSTATUS(st) == 0, f"R4-P2-10 child failed: {st}"
                assert _py_mt._arena_mut_counters(nat_m) == (2, 2, 2)
                nat_m.end_mutation()
                assert _py_mt._arena_mut_counters(nat_m) == (1, 1, 1)
                nat_m.end_mutation()
                assert _py_mt._arena_mut_counters(nat_m) == (0, 0, 0)
        finally:
            enc_m.close()
        del nat_m, enc_m

    gc.collect()
    assert _py_mt.live_arena_bytes() == base_bytes
    assert _py_mt.live_worker_count() == base_workers


def test_r6_p1_01_02_03_spawn_gen_fallback_fork_reset_recovery_and_rejected_fiber_close():
    """R5-P1-01..03, R5-P2-05, R6-P1-03, R6-P2-02, R6-P2-04, R6-P2-05, and R6-Nit-04:
    1) R5-P1-01 / R6-P1-03 / R6-P2-02: NativeScratch_new localized generation mismatch (mode 10) keeps
       sync_only=1 without mutating global g_fork_gen while an independent live control pool continues
       running and joins cleanly; sync reconstruction failure (mode 12) raises MemoryError with 0 leaks.
    2) R5-P1-02 / R5-P2-05 / R6-P2-04: Cross-thread fork() while Thread A is mid-reset() (mode 11) never
       leaves a stuck reset guard in the child — documented reset(keep_keys=False) child recovery succeeds
       cleanly with bounded thread cleanup; pre-exec_reset validation errors leave handles unpoisoned.
    3) R5-P1-03 / R6-P2-05: Rejected same-OS-thread fiber close() on StreamEncoder (with reserved _mt_scratch)
       and StreamDecoder preserves wrapper metadata and owner usability BEFORE releasing the owning fiber."""
    if _delegate_if_hooks_compiled_out(
        "test_r6_p1_01_02_03_spawn_gen_fallback_fork_reset_recovery_and_rejected_fiber_close"
    ):
        return
    cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=64,
        max_cells=32,
        max_diff=16,
        flags=ocelot.OCELOT_STREAM_FLAG_PINSKETCH_D32,
        session_id=b"\xC6" * 16,
    )
    keys = _pack_u64s(range(1, 17))
    gc.collect()
    base_bytes = _py_mt.live_arena_bytes()
    base_workers = _py_mt.live_worker_count()

    # 1. R5-P1-01 + R6-P1-03 + R6-P2-02: Localized spawn_gen != cur_gen fallback (mode 10) & sync alloc
    #    failure (mode 12) alongside an independent live control pool that MUST stay intact and join cleanly!
    scr_ctrl = ocelot.StreamMtScratch(cfg, 4)
    try:
        assert scr_ctrl._native.stats() == (3, 3, False)
        assert _py_mt.live_worker_count() == base_workers + 3
        ctrl_bytes = _py_mt.live_arena_bytes()

        try:
            _py_mt._arm_test_pause(10)
            scr_fb = ocelot.StreamMtScratch(cfg, 4)
        finally:
            _py_mt._release_test_pause()
        assert scr_fb._native.stats() == (0, 0, True)
        # Independent live control pool MUST remain completely untouched (3 live workers, sync_only=False)!
        assert scr_ctrl._native.stats() == (3, 3, False)
        assert _py_mt.live_worker_count() == base_workers + 3
        with ocelot.StreamEncoder(cfg) as e_fb, ocelot.StreamEncoder(cfg) as e_ctrl, ocelot.StreamEncoder(cfg) as e_ref:
            e_fb.ingest_batch_mt_with_scratch(keys, num_threads=4, scratch=scr_fb)
            e_ctrl.ingest_batch_mt_with_scratch(keys, num_threads=4, scratch=scr_ctrl)
            e_ref.ingest_batch(keys)
            ref_pkt = e_ref.emit_packet0()
            assert e_fb.emit_packet0() == ref_pkt
            assert e_ctrl.emit_packet0() == ref_pkt
        scr_fb.close()
        assert scr_fb._native.is_closed and scr_fb._native.is_reclaimed
        del scr_fb
        gc.collect()
        assert _py_mt.live_arena_bytes() == ctrl_bytes
        assert _py_mt.live_worker_count() == base_workers + 3

        # R6-P2-02: Sync reconstruction allocation failure during constructor mismatch (mode 12)
        # MUST propagate MemoryError, release the object cleanly, and leave scr_ctrl intact!
        try:
            _py_mt._arm_test_pause(12)
            with pytest.raises(MemoryError):
                ocelot.StreamMtScratch(cfg, 4)
        finally:
            _py_mt._release_test_pause()
        gc.collect()
        assert _py_mt.live_arena_bytes() == ctrl_bytes
        assert _py_mt.live_worker_count() == base_workers + 3
        assert scr_ctrl._native.stats() == (3, 3, False)
        with ocelot.StreamEncoder(cfg) as e_ctrl2, ocelot.StreamEncoder(cfg) as e_ref2:
            e_ctrl2.ingest_batch_mt_with_scratch(keys, num_threads=4, scratch=scr_ctrl)
            e_ref2.ingest_batch(keys)
            assert e_ctrl2.emit_packet0() == e_ref2.emit_packet0()
    finally:
        scr_ctrl.close()
    assert scr_ctrl._native.is_closed and scr_ctrl._native.is_reclaimed
    del scr_ctrl
    gc.collect()
    assert _py_mt.live_arena_bytes() == base_bytes
    assert _py_mt.live_worker_count() == base_workers

    # 2a. R5-P2-05: Failed reset validation BEFORE native mutation must leave healthy handle open & unpoisoned!
    bad_kb_cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.KEY128_PAIR3,
        key_bytes=16,
        max_keys=64,
        max_cells=32,
        max_diff=16,
        session_id=b"\xC6" * 16,
    )
    for is_dec in (False, True):
        obj_ok = ocelot.StreamDecoder(cfg) if is_dec else ocelot.StreamEncoder(cfg)
        with pytest.raises(ocelot.OcelotError) as exc_bad:
            obj_ok.reset(bad_kb_cfg, keep_keys=False)
        assert exc_bad.value.code == ocelot._ffi.OCELOT_INVALID_SIZE
        assert obj_ok._native.is_open and not obj_ok._native.is_poisoned and obj_ok._cfg == cfg._freeze()
        if is_dec:
            obj_ok.ingest_local_batch(keys)
        else:
            obj_ok.ingest_batch(keys)
            assert len(obj_ok.emit_packet0()) > 0
        obj_ok.close()
        del obj_ok

    # 2b. R5-P1-02 / R6-P2-04 / R6-Nit-04: Cross-thread fork() while Thread A is paused inside exec_reset (mode 11)!
    if hasattr(os, "fork"):
        for is_dec in (False, True):
            obj = ocelot.StreamDecoder(cfg) if is_dec else ocelot.StreamEncoder(cfg)
            rst_errs = []

            def run_reset():
                try:
                    obj.reset(cfg, keep_keys=False)
                except BaseException as exc:
                    rst_errs.append(exc)

            rth = None
            try:
                _py_mt._arm_test_pause(11)
                rth = threading.Thread(target=run_reset)
                rth.start()
                assert _py_mt._wait_test_pause_hit(2000), "exec_reset pause mode 11 was not hit"
                pid = os.fork()
                if pid == 0:
                    try:
                        # Thread A vanished mid-reset! Child MUST recover cleanly via reset(keep_keys=False)!
                        if not obj._native.is_fork_invalidated:
                            os._exit(2)
                        obj.reset(cfg, keep_keys=False)
                        if not obj._native.is_open or obj._native.is_poisoned:
                            os._exit(3)
                        if is_dec:
                            with ocelot.StreamEncoder(cfg) as c_enc:
                                c_enc.ingest_batch(keys[:48])
                                obj.ingest_remote_frame(c_enc.emit_packet0())
                            if obj.try_packet0() != ocelot.DecodeProgress.SOLVED:
                                os._exit(4)
                        else:
                            obj.ingest_batch(keys[:48])
                            if len(obj.emit_packet0()) == 0:
                                os._exit(5)
                        obj.close()
                        os._exit(0)
                    except BaseException:
                        os._exit(6)
                _py_mt._release_test_pause()
                rth.join(timeout=3.0)
                assert not rth.is_alive() and not rst_errs
                st = _waitpid_bounded(pid, 10.0)
                assert os.WIFEXITED(st) and os.WEXITSTATUS(st) == 0, f"R5-P1-02 child failed: {st}"
            finally:
                _py_mt._release_test_pause()
                if rth is not None and rth.is_alive():
                    rth.join(timeout=3.0)
                assert rth is None or not rth.is_alive()
                obj.close()
            del obj

    # 3. R5-P1-03 + R6-P2-05: Rejected same-OS-thread fiber close() preserves wrapper metadata AND owner
    #    usability BEFORE releasing the simulated owning fiber!
    enc_live = ocelot.StreamEncoder(cfg)
    enc_live.reserve_mt_scratch(3)
    dec_live = ocelot.StreamDecoder(cfg)
    shared_os_tid = 0x888801
    try:
        _py_mt._set_test_exec_overrides(False, 0xF2A001, shared_os_tid)
        enc_live._native.__enter__()
        dec_live._native.__enter__()
        try:
            _py_mt._set_test_exec_overrides(False, 0xF2A002, shared_os_tid)
            with pytest.raises(RuntimeError, match="same OS thread"):
                enc_live.close()
            with pytest.raises(RuntimeError, match="same OS thread"):
                dec_live.close()
            assert not enc_live._native.is_closed and enc_live._handle is not None and enc_live._mt_scratch is not None
            assert not dec_live._native.is_closed and dec_live._handle is not None and dec_live._arena is not None
            # Switch back to owning fiber 0xF2A001 and exercise BOTH fastpath and metadata-dependent methods
            # WHILE STILL HOLDING the simulated owning fiber acquisition (before __exit__) [R6-P2-05]!
            _py_mt._set_test_exec_overrides(False, 0xF2A001, shared_os_tid)
            assert enc_live._cfg == cfg._freeze() and dec_live._cfg == cfg._freeze()
            enc_live.ingest_batch_mt(keys[:48], num_threads=3)
            pkt0 = enc_live.emit_packet0()
            dec_live.ingest_remote_frame(pkt0)
            assert dec_live.try_packet0() == ocelot.DecodeProgress.SOLVED
            assert len(dec_live.extract_diff().remote_keys()) == 6
        finally:
            _py_mt._set_test_exec_overrides(False, 0xF2A001, shared_os_tid)
            dec_live._native.__exit__(None, None, None)
            enc_live._native.__exit__(None, None, None)
    finally:
        _py_mt._set_test_exec_overrides(False, 0, 0)

    enc_live.close()
    dec_live.close()
    assert enc_live._native.is_closed and dec_live._native.is_closed
    del enc_live, dec_live
    gc.collect()
    assert _py_mt.live_arena_bytes() == base_bytes
    assert _py_mt.live_worker_count() == base_workers


def test_r7_p1_02_p2_01_reentrant_abort_reset_ownership_and_enclosing_retry():
    """R6-P1-02 & R6-P2-01:
    1) R6-P1-02: Returning signal handler firing right after abort_reset(epoch) and BEFORE Python
       clears self._cfg = None MUST be rejected while reset_active/reset_publishing remains held
       until epoch-matched release_reset(epoch), preventing stale outer cleanup from erasing a
       recovered _cfg on both StreamEncoder and StreamDecoder.
    2) R6-P2-01: Failed native exec_reset (returning epoch 0) under an enclosing `with obj._native:`
       MUST preserve and release the original begin_reset() claim so an immediate retry inside
       the same enclosing acquisition succeeds cleanly on both StreamEncoder and StreamDecoder."""
    cfg0 = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=64,
        max_cells=64,
        max_diff=32,
        flags=ocelot.OCELOT_STREAM_FLAG_PINSKETCH_D32,
        session_id=b"\xD0" * 16,
    )
    cfg_mid = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=64,
        max_cells=32,
        max_diff=16,
        flags=ocelot.OCELOT_STREAM_FLAG_PINSKETCH_D32,
        session_id=b"\xD1" * 16,
    )
    cfg_rec = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=64,
        max_cells=32,
        max_diff=16,
        flags=ocelot.OCELOT_STREAM_FLAG_PINSKETCH_D32,
        session_id=b"\xD2" * 16,
    )
    bad_kb_cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.KEY128_PAIR3,
        key_bytes=16,
        max_keys=64,
        max_cells=32,
        max_diff=16,
        session_id=b"\xD3" * 16,
    )
    keys = _pack_u64s([0xAA01, 0xAA02, 0xAA03, 0xAA04])

    class _AbortReentrantProxy:
        def __init__(self, real_native, on_abort_return):
            self._real = real_native
            self._on_abort_return = on_abort_return

        def __getattr__(self, name):
            return getattr(self._real, name)

        def __enter__(self):
            return self._real.__enter__()

        def __exit__(self, *args):
            return self._real.__exit__(*args)

        def commit_reset(self, _epoch):
            # Interrupt AFTER exec_reset succeeded natively and BEFORE commit_reset!
            raise KeyboardInterrupt("injected post-exec_reset interrupt")

        def abort_reset(self, epoch):
            res = self._real.abort_reset(epoch)
            # Fires RIGHT AFTER real abort_reset(epoch) returned and BEFORE Python writes `self._cfg = None`!
            self._on_abort_return(res, epoch)
            return res

    for is_dec in (False, True):
        # 1. R6-P1-02: Directed reentrant-abort test during finally cleanup before self._cfg = None
        obj = ocelot.StreamDecoder(cfg0) if is_dec else ocelot.StreamEncoder(cfg0)
        real_native = obj._native
        reentrant_results = []
        abort_returned = []

        def on_abort_return(did_poison, _epoch):
            abort_returned.append(bool(did_poison))
            # Point obj._native back at real_native so reentrant reset() runs directly against the C monitor!
            obj._native = real_native
            try:
                obj.reset(cfg_rec, keep_keys=False)
                reentrant_results.append("wrapper_unexpected_ok")
            except ocelot.OcelotError as exc:
                reentrant_results.append(("wrapper_rejected", exc.code))
            raw_rec = cfg_rec._freeze().to_c()
            fn_addr = ocelot._FN_DEC_RESET if is_dec else ocelot._FN_ENC_RESET
            nst, nh, nepoch = real_native.exec_reset(
                is_dec,
                False,
                fn_addr,
                memoryview(raw_rec).cast("B"),
                0,
                cfg_rec.key_bytes,
                0,
            )
            reentrant_results.append(("native_rejected", nst, nh, nepoch))

        obj._native = _AbortReentrantProxy(real_native, on_abort_return)
        try:
            with pytest.raises(KeyboardInterrupt):
                obj.reset(cfg_mid, keep_keys=False)
        finally:
            obj._native = real_native

        assert abort_returned == [True]
        assert reentrant_results == [
            ("wrapper_rejected", ocelot._ffi.OCELOT_BAD_STATE),
            ("native_rejected", ocelot._ffi.OCELOT_BAD_STATE, 0, 0),
        ]
        assert obj._cfg is None and obj._native.is_poisoned and not obj._native.is_open

        # Post-abort recovery MUST succeed cleanly and restore BOTH native state AND Python _cfg!
        obj.reset(cfg_rec, keep_keys=False)
        assert obj._cfg == cfg_rec._freeze() and obj._native.is_open and not obj._native.is_poisoned
        with ocelot.StreamEncoder(cfg_rec) as peer_enc, ocelot.StreamDecoder(cfg_rec) as peer_dec:
            if is_dec:
                peer_enc.ingest_batch(keys)
                obj.ingest_remote_frame(peer_enc.emit_packet0())
                assert obj.try_packet0() == ocelot.DecodeProgress.SOLVED
                assert len(obj.extract_diff().remote_keys()) == 4
            else:
                obj.ingest_batch(keys)
                peer_dec.ingest_remote_frame(obj.emit_packet0())
                assert peer_dec.try_packet0() == ocelot.DecodeProgress.SOLVED
                assert len(peer_dec.extract_diff().remote_keys()) == 4

        # 2. R6-P2-01: Failed native exec_reset inside an enclosing `with obj._native:` MUST release
        #    the claimed reset epoch immediately so a retry inside the same `with` succeeds!
        with obj._native:
            with pytest.raises(ocelot.OcelotError) as exc_bad:
                obj.reset(bad_kb_cfg, keep_keys=False)
            assert exc_bad.value.code == ocelot._ffi.OCELOT_INVALID_SIZE
            assert obj._cfg == cfg_rec._freeze() and obj._native.is_open and not obj._native.is_poisoned
            # Immediate retry while STILL inside the enclosing acquisition!
            obj.reset(cfg_mid, keep_keys=False)
            assert obj._cfg == cfg_mid._freeze() and obj._native.is_open and not obj._native.is_poisoned
        obj.close()


def test_ocelot_sync_all_profiles_and_lookup_callback():
    sid = b"\x11" * 16
    exporter = b"\x22" * 32

    for prof in (
        ocelot.SyncProfile.SLPB8,
        ocelot.SyncProfile.INDEXED46,
        ocelot.SyncProfile.CYCLIC32,
        ocelot.SyncProfile.LOOKUP32,
    ):
        kb = 32 if prof in (ocelot.SyncProfile.CYCLIC32, ocelot.SyncProfile.LOOKUP32) else 8
        for two_fl in (False, True):
            use_cb = (prof == ocelot.SyncProfile.LOOKUP32 and two_fl)
            flags = (ocelot.OCELOT_SYNC_FLAG_TWO_FLIGHT if two_fl else 0) | ocelot.OCELOT_SYNC_FLAG_JR_IRS
            cfg = ocelot.SyncConfig(
                profile=prof,
                key_bytes=kb,
                max_keys=0 if use_cb else 256,
                max_diff=128,
                flags=flags,
                session_id=sid,
                channel_exporter=exporter,
            )
            assert cfg.encoder_workspace_bytes() > 0
            assert cfg.decoder_workspace_bytes() > 0
            assert cfg.frame_bytes_bound() > 0

            def make_k(tag: int) -> bytes:
                if kb == 8:
                    return struct.pack("<Q", 0x1234000000000000 ^ (tag * 0x9E3779B97F4A7C15 & 0xFFFFFFFFFFFFFFFF))
                return struct.pack(
                    "<4Q",
                    (tag * 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF,
                    (tag * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF,
                    (tag * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF,
                    (tag ^ 0xA5A5A5A55A5A5A5A) & 0xFFFFFFFFFFFFFFFF,
                )

            shared = [make_k(100 + i) for i in range(40)]
            only_rem = sorted(make_k(500 + i) for i in range(19))
            only_loc = sorted(make_k(900 + i) for i in range(14))
            rem_blob = b"".join(shared + only_rem)
            loc_list = shared + only_loc
            loc_blob = b"".join(loc_list)

            by_h0 = {}
            if kb == 32:
                for k in loc_list:
                    h0 = struct.unpack_from("<Q", k, 0)[0]
                    by_h0.setdefault(h0, []).append(k)

            with ocelot.SyncEncoder(cfg) as enc, ocelot.SyncEncoder(cfg) as enc2, ocelot.SyncDecoder(cfg) as dec:
                if use_cb:
                    dec.set_lookup(lambda h0: by_h0.get(h0, ()))
                enc.ingest_batch_mt(rem_blob[: 30 * kb], num_threads=2)
                enc2.ingest_batch(rem_blob[30 * kb :])
                enc.merge_partial(enc2)
                dec.ingest_local_batch(loc_blob)

                f1 = enc.emit_flight1()
                wh = ocelot.SyncWireHeader.decode(f1)
                assert wh.magic == ocelot.OCELOT_SYNC_WIRE_MAGIC
                assert wh.sender_count == 59

                req = dec.process_frame(f1)
                rounds = 0
                while req is not None:
                    assert len(req) == 16
                    f2 = enc.respond(req)
                    req = dec.process_frame(f2)
                    rounds += 1
                    assert rounds <= 1

                assert dec.diff_counts() == (19, 14)
                diff = dec.extract_diff()
                assert diff.remote_keys() == only_rem
                assert diff.local_keys() == only_loc

                # Header tamper must raise OcelotError(OCELOT_SESSION_MISMATCH)
                dec.reset()
                if use_cb:
                    dec.set_lookup(lambda h0: by_h0.get(h0, ()))
                dec.ingest_local_batch(loc_blob)
                bad = bytearray(f1)
                bad[32] ^= 0x01
                with pytest.raises(ocelot.OcelotError) as ei:
                    dec.process_frame(bad)
                assert ei.value.code == ocelot._ffi.OCELOT_SESSION_MISMATCH

    # Verify Python exception inside T5C lookup callback propagates safely without crashing C++
    cb_cfg = ocelot.SyncConfig(
        profile=ocelot.SyncProfile.LOOKUP32,
        key_bytes=32,
        max_keys=0,
        max_diff=64,
        session_id=sid,
    )
    k_rem = b"".join(struct.pack("<4Q", 10 + i, i, i, i) for i in range(30))
    k_loc = b"".join(struct.pack("<4Q", 10 + i, i, i, i) for i in range(40))
    with ocelot.SyncEncoder(cb_cfg) as enc, ocelot.SyncDecoder(cb_cfg) as dec:
        def boom(_h0: int):
            raise RuntimeError("cold_db_io_error")

        dec.set_lookup(boom)
        enc.ingest_batch(k_rem)
        dec.ingest_local_batch(k_loc)
        f1 = enc.emit_flight1()
        with pytest.raises(RuntimeError, match="cold_db_io_error"):
            dec.process_frame(f1)


def test_sync_r2_callback_reset_reentry_copy_scratch_and_collision_hardening():
    sid = bytes(range(1, 17))
    # 1. R1-P0-05: set_lookup rejected on non-T5C profiles
    for bad_prof, kb, mk in (
        (ocelot.SyncProfile.SLPB8, 8, 0),
        (ocelot.SyncProfile.INDEXED46, 8, 64),
        (ocelot.SyncProfile.CYCLIC32, 32, 0),
    ):
        cfg_bad = ocelot.SyncConfig(profile=bad_prof, key_bytes=kb, max_keys=mk, max_diff=24, session_id=sid)
        with ocelot.SyncDecoder(cfg_bad) as dec:
            with pytest.raises(ocelot.OcelotError) as ei:
                dec.set_lookup(lambda _h0: ())
            assert ei.value.code == ocelot._ffi.OCELOT_UNSUPPORTED_PROFILE

    # 2. R1-P1-09: SyncMtScratch, SyncEncoder, SyncDecoder forbid copy / deepcopy
    t5c_cfg = ocelot.SyncConfig(
        profile=ocelot.SyncProfile.LOOKUP32,
        key_bytes=32,
        max_keys=0,
        max_diff=64,
        session_id=sid,
    )
    with ocelot.SyncMtScratch(t5c_cfg, 2) as scr, ocelot.SyncEncoder(t5c_cfg) as enc, ocelot.SyncDecoder(t5c_cfg) as dec:
        for obj in (scr, enc, dec):
            with pytest.raises(TypeError):
                copy.copy(obj)
            with pytest.raises(TypeError):
                copy.deepcopy(obj)

    # 3. R1-P2-13 & R1-P2-16: Exact native MT scratch sizing & 0/1025 thread rejection
    for thr in (2, 3, 4, 8):
        with ocelot.SyncMtScratch(t5c_cfg, thr) as scr:
            assert scr.byte_len == t5c_cfg.encoder_mt_scratch_bytes(thr)
    for bad_thr in (0, 1025):
        with pytest.raises(ocelot.OcelotError) as ei:
            ocelot.SyncMtScratch(t5c_cfg, bad_thr)
        assert ei.value.code == ocelot._ffi.OCELOT_INVALID_SIZE
        with ocelot.SyncEncoder(t5c_cfg) as enc:
            with pytest.raises(ocelot.OcelotError) as ei2:
                enc.ingest_batch_mt(b"", num_threads=bad_thr)
            assert ei2.value.code == ocelot._ffi.OCELOT_INVALID_SIZE

    # 4. R1-P2-16: Uniform empty-input statuses (OCELOT_INCOMPLETE)
    tf_cfg = ocelot.SyncConfig(
        profile=ocelot.SyncProfile.SLPB8,
        key_bytes=8,
        max_keys=0,
        max_diff=64,
        flags=ocelot.OCELOT_SYNC_FLAG_TWO_FLIGHT,
        session_id=sid,
    )
    with pytest.raises(ocelot.OcelotError) as ei_h:
        ocelot.SyncWireHeader.decode(b"")
    assert ei_h.value.code == ocelot._ffi.OCELOT_INCOMPLETE
    with ocelot.SyncEncoder(tf_cfg) as enc, ocelot.SyncDecoder(tf_cfg) as dec:
        with pytest.raises(ocelot.OcelotError) as ei_p:
            dec.process_frame(b"")
        assert ei_p.value.code == ocelot._ffi.OCELOT_INCOMPLETE
        with pytest.raises(ocelot.OcelotError) as ei_r:
            enc.respond(b"")
        assert ei_r.value.code == ocelot._ffi.OCELOT_INCOMPLETE

    # 5. R1-P0-06, R1-P0-07, R1-P1-08 & R1-P0-13:
    #    - Failed reset preserves callback; successful reset(None)/reset(cfg) clears callback
    #    - Reentrant calls inside callback raise BAD_STATE
    #    - Malformed candidates (wrong len, wrong prefix, duplicate) rejected cleanly
    #    - T5C opposite-side (1,1) & (2,2) prefix collisions recover 100%
    # First test (2,2) opposite-side collision + distinct non-colliding keys, then (1,1) opposite-side collision
    rem_keys_11 = [
        struct.pack("<4Q", 0xCAFE_BABE_1234_5678, 0x1111, 0x2222, 0x3333),
        struct.pack("<4Q", 0x0102_0304_0506_0708, 0x7777, 0x8888, 0x9999),
    ]
    loc_keys_11 = [
        struct.pack("<4Q", 0xCAFE_BABE_1234_5678, 0x4444, 0x5555, 0x6666),
        struct.pack("<4Q", 0x1122_3344_5566_7788, 0x1357, 0x2468, 0xACE0),
    ]
    by_h0_11 = {}
    for k in loc_keys_11:
        by_h0_11.setdefault(struct.unpack_from("<Q", k, 0)[0], []).append(k)
    with ocelot.SyncEncoder(t5c_cfg) as enc11, ocelot.SyncDecoder(t5c_cfg) as dec11:
        enc11.ingest_batch(b"".join(rem_keys_11))
        dec11.set_lookup(lambda h0: by_h0_11.get(h0, ()))
        dec11.ingest_local_batch(b"".join(loc_keys_11))
        assert dec11.process_frame(enc11.emit_flight1()) is None
        d11 = dec11.extract_diff()
        assert d11.only_remote == b"".join(sorted(rem_keys_11))
        assert d11.only_local == b"".join(sorted(loc_keys_11))

    rem_keys = [
        struct.pack("<4Q", 0xDEAD_BEEF_9999_0001, 0xAAAA, 0xBBBB, 0xCCCC),
        struct.pack("<4Q", 0xDEAD_BEEF_9999_0001, 0xDDDD, 0xEEEE, 0xFFFF),
        struct.pack("<4Q", 0x5555_6666_7777_8888, 0x1010, 0x2020, 0x3030),
    ]
    loc_keys = [
        struct.pack("<4Q", 0xDEAD_BEEF_9999_0001, 0x1234, 0x5678, 0x9ABC),
        struct.pack("<4Q", 0xDEAD_BEEF_9999_0001, 0x9876, 0x5432, 0x10FE),
        struct.pack("<4Q", 0xAAAA_BBBB_CCCC_DDDD, 0x4040, 0x5050, 0x6060),
    ]
    by_h0 = {}
    for k in loc_keys:
        by_h0.setdefault(struct.unpack_from("<Q", k, 0)[0], []).append(k)

    with ocelot.SyncEncoder(t5c_cfg) as enc, ocelot.SyncDecoder(t5c_cfg) as dec:
        enc.ingest_batch(b"".join(rem_keys))
        f1 = enc.emit_flight1()

        reentry_per_invocation = []
        def good_cb(h0: int):
            inv_outcomes = {}
            for op_name, fn in (
                ("reset", lambda: dec.reset()),
                ("set_lookup", lambda: dec.set_lookup(None)),
                ("close", lambda: dec.close()),
                ("ingest_local_batch", lambda: dec.ingest_local_batch(b"")),
                ("process_frame", lambda: dec.process_frame(f1)),
                ("diff_counts", lambda: dec.diff_counts()),
                ("extract_diff", lambda: dec.extract_diff()),
            ):
                try:
                    fn()
                    inv_outcomes[op_name] = "UNEXPECTED_OK"
                except ocelot.OcelotError as e:
                    inv_outcomes[op_name] = e.code
            reentry_per_invocation.append(inv_outcomes)
            return by_h0.get(h0, ())

        dec.set_lookup(good_cb)
        # Failed reset (invalid key_bytes=4 for T5C) MUST preserve good_cb!
        bad_reset_cfg = ocelot.SyncConfig(
            profile=ocelot.SyncProfile.LOOKUP32, key_bytes=4, max_keys=0, max_diff=64, session_id=sid
        )
        with pytest.raises(ocelot.OcelotError):
            dec.reset(bad_reset_cfg)

        dec.ingest_local_batch(b"".join(loc_keys))
        assert dec.process_frame(f1) is None
        expected_reentry = {
            k: ocelot._ffi.OCELOT_BAD_STATE
            for k in ("reset", "set_lookup", "close", "ingest_local_batch", "process_frame", "diff_counts", "extract_diff")
        }
        assert len(reentry_per_invocation) >= 1
        assert all(inv == expected_reentry for inv in reentry_per_invocation)
        diff = dec.extract_diff()
        assert diff.only_remote == b"".join(sorted(rem_keys))
        assert diff.only_local == b"".join(sorted(loc_keys))

        # Successful reset(None) MUST clear callback (missing local key -> MISSING_KEY / STALLED instead of calling old cb)
        calls = []
        dec.set_lookup(lambda h0: (calls.append(h0), by_h0.get(h0, ()))[1])
        dec.reset(None)
        dec.ingest_local_batch(b"".join(loc_keys))
        with pytest.raises(ocelot.OcelotError):
            dec.process_frame(f1)
        assert calls == []

        # R6-P1-06: Malformed candidate length, prefix, and duplicate must map uniformly to OcelotError(OCELOT_BAD_STATE)
        # with exactly 1 callback invocation, 0 output commit, and preserved genuine user exceptions!
        for bad_cb_fn in (
            lambda h0: [b"short"],
            lambda h0: [struct.pack("<4Q", h0 ^ 1, 1, 2, 3)],
            lambda h0: [struct.pack("<4Q", h0, 1, 2, 3), struct.pack("<4Q", h0, 1, 2, 3)],
        ):
            cb_calls = []
            dec.reset(t5c_cfg)
            dec.set_lookup(lambda h0, fn=bad_cb_fn: (cb_calls.append(h0), fn(h0))[1])
            dec.ingest_local_batch(b"".join(loc_keys))
            with pytest.raises(ocelot.OcelotError) as ei_mc:
                dec.process_frame(f1)
            assert ei_mc.value.code == ocelot._ffi.OCELOT_BAD_STATE
            assert len(cb_calls) == 1
            with pytest.raises(ocelot.OcelotError) as ei_dc_mc:
                dec.diff_counts()
            assert ei_dc_mc.value.code == ocelot._ffi.OCELOT_BAD_STATE
            with pytest.raises(ocelot.OcelotError) as ei_ed_mc:
                dec.extract_diff()
            assert ei_ed_mc.value.code == ocelot._ffi.OCELOT_BAD_STATE

        # Genuine user callback ValueError / KeyError (including inside generator) and bytes-subclass KeyboardInterrupt propagate untouched!
        def user_val_err(_h0: int):
            raise ValueError("genuine_user_db_value_error")

        def user_gen_err(h0: int):
            yield struct.pack("<4Q", h0, 1, 2, 3)
            raise KeyError("genuine_user_generator_key_error")

        for u_fn, u_exc, u_pat in (
            (user_val_err, ValueError, "genuine_user_db_value_error"),
            (user_gen_err, KeyError, "genuine_user_generator_key_error"),
        ):
            dec.reset(t5c_cfg)
            dec.set_lookup(u_fn)
            dec.ingest_local_batch(b"".join(loc_keys))
            with pytest.raises(u_exc, match=u_pat):
                dec.process_frame(f1)
            with pytest.raises(ocelot.OcelotError) as ei_u_dc:
                dec.diff_counts()
            assert ei_u_dc.value.code == ocelot._ffi.OCELOT_BAD_STATE

        # R8-P2-04: User-defined __bytes__ exceptions (KeyboardInterrupt, custom RuntimeError/ValueError
        # subclasses, user-raised TypeError and BufferError) MUST propagate the exact original exception
        # object (`ei.value is exc_instance`) with zero committed diff under both normal Python and `-O`!
        class _CustomBytesRuntimeError(RuntimeError):
            pass

        class _CustomBytesValueError(ValueError):
            pass

        for exc_instance in (
            KeyboardInterrupt("user_bytes_subclass_keyboard_interrupt"),
            _CustomBytesRuntimeError("user_bytes_subclass_custom_runtime_error"),
            _CustomBytesValueError("user_bytes_subclass_custom_value_error"),
            TypeError("user_bytes_subclass_type_error"),
            BufferError("user_bytes_subclass_buffer_error"),
        ):
            for base_cls in (bytes, bytearray):
                class _RaisingBufSub(base_cls):
                    def __bytes__(self):
                        raise exc_instance

                def user_sub_lookup(h0: int, _cls=_RaisingBufSub):
                    return [_cls(struct.pack("<4Q", h0, 1, 2, 3))]

                dec.reset(t5c_cfg)
                dec.set_lookup(user_sub_lookup)
                dec.ingest_local_batch(b"".join(loc_keys))
                with pytest.raises(type(exc_instance)) as ei_sub:
                    dec.process_frame(f1)
                assert ei_sub.value is exc_instance
                n_rem_c = ocelot.ctypes.c_size_t(0)
                n_loc_c = ocelot.ctypes.c_size_t(0)
                out_rem_c = (ocelot.ctypes.c_uint8 * 64)()
                out_loc_c = (ocelot.ctypes.c_uint8 * 64)()
                assert ocelot._ffi.lib.ocelot_sync_decoder_diff_counts(
                    dec._handle,
                    ocelot.ctypes.byref(n_rem_c),
                    ocelot.ctypes.byref(n_loc_c),
                ) == ocelot._ffi.OCELOT_BAD_STATE
                assert ocelot._ffi.lib.ocelot_sync_decoder_extract_diff(
                    dec._handle,
                    out_rem_c,
                    2,
                    out_loc_c,
                    2,
                ) == ocelot._ffi.OCELOT_BAD_STATE
                assert n_rem_c.value == 0 and n_loc_c.value == 0
                assert bytes(out_rem_c) == b"\x00" * 64 and bytes(out_loc_c) == b"\x00" * 64
                with pytest.raises(ocelot.OcelotError) as ei_sub_dc:
                    dec.diff_counts()
                assert ei_sub_dc.value.code == ocelot._ffi.OCELOT_BAD_STATE
                with pytest.raises(ocelot.OcelotError) as ei_sub_ed:
                    dec.extract_diff()
                assert ei_sub_ed.value.code == ocelot._ffi.OCELOT_BAD_STATE

        # R9-P2-03: Malformed subclass conversion results (where the user hook returns normally
        # rather than raising — e.g. `bytes` subclass `__bytes__` returning `bytearray(self)`, or
        # `bytearray` subclass `__buffer__` returning a released `memoryview`) MUST map to
        # `OCELOT_BAD_STATE` with exactly 1 callback invocation, 0 committed diff, and untouched
        # output sentinels under both normal Python and `-O`!
        class _BytesReturningBytearray(bytes):
            def __bytes__(self):
                return bytearray(self)

        class _BytearrayReturningReleasedView(bytearray):
            def __buffer__(self, _flags: int):
                mv_rel = memoryview(bytearray(32))
                mv_rel.release()
                return mv_rel

        for mal_sub_cls in (_BytesReturningBytearray, _BytearrayReturningReleasedView):
            mal_calls = []

            def mal_sub_lookup(h0: int, _cls=mal_sub_cls):
                mal_calls.append(h0)
                return [_cls(struct.pack("<4Q", h0, 1, 2, 3))]

            dec.reset(t5c_cfg)
            dec.set_lookup(mal_sub_lookup)
            dec.ingest_local_batch(b"".join(loc_keys))
            with pytest.raises(ocelot.OcelotError) as ei_mal_sub:
                dec.process_frame(f1)
            assert ei_mal_sub.value.code == ocelot._ffi.OCELOT_BAD_STATE
            assert len(mal_calls) == 1
            n_rem_ms = ocelot.ctypes.c_size_t(0xA5A5)
            n_loc_ms = ocelot.ctypes.c_size_t(0x5A5A)
            out_rem_ms = (ocelot.ctypes.c_uint8 * 64)(*([0xCC] * 64))
            out_loc_ms = (ocelot.ctypes.c_uint8 * 64)(*([0xDD] * 64))
            assert ocelot._ffi.lib.ocelot_sync_decoder_diff_counts(
                dec._handle,
                ocelot.ctypes.byref(n_rem_ms),
                ocelot.ctypes.byref(n_loc_ms),
            ) == ocelot._ffi.OCELOT_BAD_STATE
            assert n_rem_ms.value == 0xA5A5 and n_loc_ms.value == 0x5A5A
            assert ocelot._ffi.lib.ocelot_sync_decoder_extract_diff(
                dec._handle,
                out_rem_ms,
                2,
                out_loc_ms,
                2,
            ) == ocelot._ffi.OCELOT_BAD_STATE
            assert bytes(out_rem_ms) == b"\xcc" * 64 and bytes(out_loc_ms) == b"\xdd" * 64
            with pytest.raises(ocelot.OcelotError) as ei_ms_dc:
                dec.diff_counts()
            assert ei_ms_dc.value.code == ocelot._ffi.OCELOT_BAD_STATE
            with pytest.raises(ocelot.OcelotError) as ei_ms_ed:
                dec.extract_diff()
            assert ei_ms_ed.value.code == ocelot._ffi.OCELOT_BAD_STATE

        # R10-P2-04, R10-P2-05 & R10-P2-06:
        # (1) Forged `__class__ = bytes` on `__bytes__` return value (or candidate item itself)
        #     maps cleanly to `OCELOT_BAD_STATE` without leaking a descriptor `TypeError`;
        # (2) `@staticmethod` and `@classmethod` `__bytes__` / `__buffer__` / `__release_buffer__`
        #     hooks work and preserve exact raised exception identity (`ei.value is exc_instance`);
        # (3) Stateful PEP 688 exporters receive standard `PyBUF_FULL_RO` (284) flags and always
        #     execute `__release_buffer__` across repeated conversions!
        class _ForgedBytesReturnObj:
            __class__ = bytes

        class _BytesReturningForgedClass(bytes):
            def __bytes__(self):
                return _ForgedBytesReturnObj()

        class _ForgedCandidateObj:
            __class__ = bytes

        for forged_factory in (
            lambda h0: _BytesReturningForgedClass(struct.pack("<4Q", h0, 1, 2, 3)),
            lambda _h0: _ForgedCandidateObj(),
        ):
            forged_calls = []
            dec.reset(t5c_cfg)
            dec.set_lookup(lambda h0, _ff=forged_factory: (forged_calls.append(h0), [_ff(h0)])[1])
            dec.ingest_local_batch(b"".join(loc_keys))
            with pytest.raises(ocelot.OcelotError) as ei_fg:
                dec.process_frame(f1)
            assert ei_fg.value.code == ocelot._ffi.OCELOT_BAD_STATE
            assert len(forged_calls) == 1
            n_rem_fg = ocelot.ctypes.c_size_t(0x1111)
            n_loc_fg = ocelot.ctypes.c_size_t(0x2222)
            out_rem_fg = (ocelot.ctypes.c_uint8 * 64)(*([0xEE] * 64))
            out_loc_fg = (ocelot.ctypes.c_uint8 * 64)(*([0xFF] * 64))
            assert ocelot._ffi.lib.ocelot_sync_decoder_diff_counts(
                dec._handle,
                ocelot.ctypes.byref(n_rem_fg),
                ocelot.ctypes.byref(n_loc_fg),
            ) == ocelot._ffi.OCELOT_BAD_STATE
            assert n_rem_fg.value == 0x1111 and n_loc_fg.value == 0x2222
            assert ocelot._ffi.lib.ocelot_sync_decoder_extract_diff(
                dec._handle, out_rem_fg, 2, out_loc_fg, 2
            ) == ocelot._ffi.OCELOT_BAD_STATE
            assert bytes(out_rem_fg) == b"\xee" * 64 and bytes(out_loc_fg) == b"\xff" * 64

        for exc_static in (
            KeyboardInterrupt("static_hook_keyboard_interrupt"),
            _CustomBytesRuntimeError("static_hook_custom_runtime_error"),
            _CustomBytesValueError("static_hook_custom_value_error"),
            TypeError("static_hook_type_error"),
            BufferError("static_hook_buffer_error"),
        ):
            class _StaticBytesRaise(bytes):
                @staticmethod
                def __bytes__():
                    raise exc_static

            class _StaticBufferRaise(bytearray):
                @staticmethod
                def __buffer__(flags: int):
                    if flags != 284:
                        raise RuntimeError(f"unexpected buffer flags {flags}")
                    raise exc_static

            class _ClassBytesRaise(bytes):
                @classmethod
                def __bytes__(cls):
                    raise exc_static

            class _ClassBufferRaise(bytearray):
                @classmethod
                def __buffer__(cls, flags: int):
                    if flags != 284:
                        raise RuntimeError(f"unexpected buffer flags {flags}")
                    raise exc_static

            class _InstanceBufferRaise(bytearray):
                def __buffer__(self, flags: int):
                    if flags != 284:
                        raise RuntimeError(f"unexpected buffer flags {flags}")
                    raise exc_static

            for hook_cls in (_StaticBytesRaise, _ClassBytesRaise, _StaticBufferRaise, _ClassBufferRaise, _InstanceBufferRaise):
                dec.reset(t5c_cfg)
                dec.set_lookup(lambda h0, _hc=hook_cls: [_hc(struct.pack("<4Q", h0, 1, 2, 3))])
                dec.ingest_local_batch(b"".join(loc_keys))
                with pytest.raises(type(exc_static)) as ei_st:
                    dec.process_frame(f1)
                assert ei_st.value is exc_static
                with pytest.raises(ocelot.OcelotError) as ei_st_dc:
                    dec.diff_counts()
                assert ei_st_dc.value.code == ocelot._ffi.OCELOT_BAD_STATE

        class _StaticBytesValid(bytes):
            _payload = b""

            @staticmethod
            def __bytes__():
                return _StaticBytesValid._payload

        dec.reset(t5c_cfg)

        def static_valid_lookup(h0: int):
            for k in by_h0.get(h0, ()):
                _StaticBytesValid._payload = k
                yield _StaticBytesValid(b"ignored")

        # Validate stateful PEP 688 exporter (`PyBUF_FULL_RO == 284` + `__release_buffer__` unlock)
        class _StatefulPep688Exporter(bytearray):
            def __init__(self, raw_b: bytes) -> None:
                super().__init__(raw_b)
                self.acquires = 0
                self.releases = 0
                self.active = 0
                self.flags_seen = []

            def __buffer__(self, flags: int) -> memoryview:
                if flags != 284:
                    raise BufferError(f"expected PyBUF_FULL_RO (284), got {flags}")
                if self.active != 0:
                    raise BufferError("PEP 688 exporter lock leaked across conversion")
                self.acquires += 1
                self.active += 1
                self.flags_seen.append(flags)
                return super().__buffer__(flags)

            def __release_buffer__(self, _mv: memoryview) -> None:
                if self.active != 1:
                    raise BufferError(f"invalid active export count {self.active}")
                self.active -= 1
                self.releases += 1

        pep688_by_h0 = {
            h0: [_StatefulPep688Exporter(k) for k in ks]
            for h0, ks in by_h0.items()
        }
        for _pass_idx in range(2):
            dec.reset(t5c_cfg)
            dec.set_lookup(lambda h0: pep688_by_h0.get(h0, ()))
            dec.ingest_local_batch(b"".join(loc_keys))
            assert dec.process_frame(f1) is None
            d_pep = dec.extract_diff()
            assert d_pep.only_remote == b"".join(sorted(rem_keys))
        all_exporters = [ex for ex_list in pep688_by_h0.values() for ex in ex_list]
        assert sum(ex.acquires for ex in all_exporters) >= 2 * len(rem_keys)
        for ex in all_exporters:
            assert ex.active == 0
            assert ex.acquires == ex.releases
            assert all(fl == 284 for fl in ex.flags_seen)

        # Also verify `@staticmethod __bytes__` positive reconciliation path unconditionally
        dec.reset(t5c_cfg)
        dec.set_lookup(static_valid_lookup)
        dec.ingest_local_batch(b"".join(loc_keys))
        assert dec.process_frame(f1) is None
        assert dec.extract_diff().only_remote == b"".join(sorted(rem_keys))

        # R7-P1-07: Per-item snapshot & validation BEFORE advancing generator:
        # (a) Reusing one mutable bytearray across distinct valid keys reconciles exactly;
        # (b) Releasing each yielded memoryview upon generator resumption reconciles exactly;
        # (c) Enforcing the 8-item bound stops without pulling item 9;
        # (d) Post-yield prefix repair, post-yield empty-buffer expansion, and pre-released memoryview
        #     all terminate immediately with BAD_STATE, 0 committed diff, and empty resumed_after_bad markers!
        def gen_reuse_single_bytearray(h0: int):
            shared_ba = bytearray(32)
            for k in by_h0.get(h0, ()):
                shared_ba[:] = k
                yield shared_ba
            shared_ba[:] = b"\x00" * 32

        def gen_release_memoryview_on_resume(h0: int):
            for k in by_h0.get(h0, ()):
                backing = bytearray(k)
                mv = memoryview(backing)
                try:
                    yield mv
                finally:
                    mv.release()

        for valid_gen in (gen_reuse_single_bytearray, gen_release_memoryview_on_resume):
            dec.reset(t5c_cfg)
            dec.set_lookup(valid_gen)
            dec.ingest_local_batch(b"".join(loc_keys))
            assert dec.process_frame(f1) is None
            d_ok = dec.extract_diff()
            assert d_ok.only_remote == b"".join(sorted(rem_keys))
            assert d_ok.only_local == b"".join(sorted(loc_keys))

        pulled_9th = []
        def gen_eight_bound(h0: int):
            matches_h0 = list(by_h0.get(h0, ()))
            for idx_8 in range(8):
                if idx_8 < len(matches_h0):
                    yield matches_h0[idx_8]
                else:
                    yield struct.pack("<4Q", h0, 0x7000 + idx_8, 0x8000 + idx_8, 0x9000 + idx_8)
            pulled_9th.append(True)
            raise RuntimeError("must_not_pull_9th_candidate")

        dec.reset(t5c_cfg)
        dec.set_lookup(gen_eight_bound)
        dec.ingest_local_batch(b"".join(loc_keys))
        assert dec.process_frame(f1) is None
        assert pulled_9th == []

        resumed_after_bad = []
        def gen_late_prefix_repair(h0: int):
            first = by_h0.get(h0, ())[0]
            ba = bytearray(first)
            ba[:8] = struct.pack("<Q", h0 ^ 0xFF)
            yield ba
            resumed_after_bad.append("prefix")
            ba[:8] = struct.pack("<Q", h0)
            for rest in by_h0.get(h0, ())[1:]:
                yield rest

        def gen_late_empty_expand(h0: int):
            first = by_h0.get(h0, ())[0]
            ba = bytearray()
            yield ba
            resumed_after_bad.append("expand")
            ba[:] = first
            for rest in by_h0.get(h0, ())[1:]:
                yield rest

        def gen_pre_released_mv(_h0: int):
            mv = memoryview(bytearray(32))
            mv.release()
            yield mv
            resumed_after_bad.append("released_mv")

        for bad_gen in (gen_late_prefix_repair, gen_late_empty_expand, gen_pre_released_mv):
            dec.reset(t5c_cfg)
            dec.set_lookup(bad_gen)
            dec.ingest_local_batch(b"".join(loc_keys))
            with pytest.raises(ocelot.OcelotError) as ei_bg:
                dec.process_frame(f1)
            assert ei_bg.value.code == ocelot._ffi.OCELOT_BAD_STATE
            with pytest.raises(ocelot.OcelotError) as ei_bg_dc:
                dec.diff_counts()
            assert ei_bg_dc.value.code == ocelot._ffi.OCELOT_BAD_STATE
            with pytest.raises(ocelot.OcelotError) as ei_bg_ed:
                dec.extract_diff()
            assert ei_bg_ed.value.code == ocelot._ffi.OCELOT_BAD_STATE
        assert resumed_after_bad == []



def test_sync_r3_reset_transaction_crossthread_reentry_zero_alloc_excessive_and_additive_apis():
    sid = b"\x73" * 16
    cfg_small = ocelot.SyncConfig(
        profile=ocelot.SyncProfile.LOOKUP32,
        key_bytes=32,
        max_keys=0,
        max_diff=64,
        session_id=sid,
    )
    cfg_smaller = ocelot.SyncConfig(
        profile=ocelot.SyncProfile.SLPB8,
        key_bytes=8,
        max_keys=0,
        max_diff=32,
        session_id=b"\x74" * 16,
    )

    class _InterruptCommitProxy:
        def __init__(self, real_native):
            self._real = real_native

        def __getattr__(self, name):
            return getattr(self._real, name)

        def __enter__(self):
            return self._real.__enter__()

        def __exit__(self, *args):
            return self._real.__exit__(*args)

        def commit_reset(self, _epoch):
            raise KeyboardInterrupt("injected post-exec_sync_reset interrupt")

    # 1. R2-P0-05: Interrupted SyncEncoder.reset & SyncDecoder.reset must never publish stale metadata
    for is_dec in (False, True):
        obj = ocelot.SyncDecoder(cfg_small) if is_dec else ocelot.SyncEncoder(cfg_small)
        if is_dec:
            obj.set_lookup(lambda _h0: ())
        real_native = obj._native
        obj._native = _InterruptCommitProxy(real_native)
        try:
            with pytest.raises(KeyboardInterrupt):
                obj.reset(cfg_smaller)
        finally:
            obj._native = real_native
        assert obj._cfg is None and obj._native.is_poisoned and not obj._native.is_open
        if is_dec:
            assert obj._lookup_fn is None
            with pytest.raises(ocelot.OcelotError) as ei_p:
                obj.ingest_local_batch(b"")
            assert ei_p.value.code == ocelot._ffi.OCELOT_BAD_STATE
        else:
            with pytest.raises(ocelot.OcelotError) as ei_p:
                obj.ingest_batch(b"")
            assert ei_p.value.code == ocelot._ffi.OCELOT_BAD_STATE
        # reset(None) on poisoned handle must fail closed; reset(cfg_smaller) recovers cleanly!
        with pytest.raises(ocelot.OcelotError) as ei_none:
            obj.reset(None)
        assert ei_none.value.code == ocelot._ffi.OCELOT_BAD_STATE
        obj.reset(cfg_smaller)
        assert obj._cfg == cfg_smaller._freeze() and obj._native.is_open and not obj._native.is_poisoned
        obj.close()

    # 2. R2-P1-09 & R2-P1-10: Commit exclusion on callback failure + cross-thread callback reentry without deadlock
    r_only = struct.pack("<4Q", 0xABCD_EF01_2345_6789, 1, 2, 3)
    with ocelot.SyncEncoder(cfg_small) as enc:
        enc.ingest_batch(r_only)
        f1 = enc.emit_flight1()

    with ocelot.SyncDecoder(cfg_small) as dec:
        # Cross-thread reentry from inside callback MUST fail fast with BAD_STATE (0 deadlock!)
        xt_results = {}

        def crossthread_cb(_h0: int):
            def worker():
                for name, fn in (
                    ("reset", lambda: dec.reset()),
                    ("set_lookup", lambda: dec.set_lookup(None)),
                    ("close", lambda: dec.close()),
                    ("ingest_local_batch", lambda: dec.ingest_local_batch(b"")),
                    ("process_frame", lambda: dec.process_frame(f1)),
                    ("diff_counts", lambda: dec.diff_counts()),
                    ("extract_diff", lambda: dec.extract_diff()),
                ):
                    try:
                        fn()
                        xt_results[name] = "UNEXPECTED_OK"
                    except ocelot.OcelotError as exc:
                        xt_results[name] = exc.code

            t = threading.Thread(target=worker)
            t.start()
            t.join(timeout=3.0)
            assert not t.is_alive(), "cross-thread SyncDecoder callback reentry deadlocked!"
            return ()

        dec.set_lookup(crossthread_cb)
        assert dec.process_frame(f1) is None
        assert xt_results == {
            k: ocelot._ffi.OCELOT_BAD_STATE
            for k in ("reset", "set_lookup", "close", "ingest_local_batch", "process_frame", "diff_counts", "extract_diff")
        }
        # R2-P2-17: Post-reconciled empty ingest_local_batch MUST raise OCELOT_BAD_STATE
        with pytest.raises(ocelot.OcelotError) as ei_empty:
            dec.ingest_local_batch(b"")
        assert ei_empty.value.code == ocelot._ffi.OCELOT_BAD_STATE

        # R2-P1-09: Exception & non-bytes int candidate during remote-only verification MUST NOT commit!
        dec.reset(None)
        dec.set_lookup(lambda _h0: (_ for _ in ()).throw(RuntimeError("backend_down")))
        with pytest.raises(RuntimeError, match="backend_down"):
            dec.process_frame(f1)
        with pytest.raises(ocelot.OcelotError) as ei_dc:
            dec.diff_counts()
        assert ei_dc.value.code == ocelot._ffi.OCELOT_BAD_STATE

        # R2-P2-18 & R6-P1-06: Integer / list / str record rejected before bytes(32) coercion with OcelotError(OCELOT_BAD_STATE) and 1 call!
        for bad_item in (32, [0] * 32, "a" * 32):
            bad_calls = []
            dec.reset(None)
            dec.set_lookup(lambda h0, it=bad_item: (bad_calls.append(h0), [it])[1])
            with pytest.raises(ocelot.OcelotError) as ei_bi:
                dec.process_frame(f1)
            assert ei_bi.value.code == ocelot._ffi.OCELOT_BAD_STATE
            assert len(bad_calls) == 1
            with pytest.raises(ocelot.OcelotError) as ei_dc2:
                dec.diff_counts()
            assert ei_dc2.value.code == ocelot._ffi.OCELOT_BAD_STATE

        # R2-P2-18: Infinite / huge generator bounded to <= 8 items (item #9 raises ZeroDivisionError if touched!)
        def bounded_gen(h0: int):
            for idx in range(8):
                yield struct.pack("<4Q", h0, 100 + idx, 2, 3)
            _ = 1 // 0  # MUST NEVER BE REACHED!

        dec.reset(None)
        dec.set_lookup(bounded_gen)
        assert dec.process_frame(f1) is None
        assert dec.extract_diff().only_remote == r_only

        # R2-P2-19: Callback owner retirement across replacement, set_lookup(None), reset(None), reset(cfg)
        class _TrackedCb:
            def __call__(self, _h0: int):
                return ()

        dec.reset(None)
        c1 = _TrackedCb()
        r1 = weakref.ref(c1)
        dec.set_lookup(c1)
        del c1
        c2 = _TrackedCb()
        r2 = weakref.ref(c2)
        dec.set_lookup(c2)
        del c2
        gc.collect()
        assert r1() is None
        dec.set_lookup(None)
        gc.collect()
        assert r2() is None
        c3 = _TrackedCb()
        r3 = weakref.ref(c3)
        dec.set_lookup(c3)
        del c3
        dec.reset(None)
        gc.collect()
        assert r3() is None
        c4 = _TrackedCb()
        r4 = weakref.ref(c4)
        dec.set_lookup(c4)
        del c4
        dec.reset(cfg_small)
        gc.collect()
        assert r4() is None

    # 3. R2-P2-16, R2-P2-17 & R2-P2-19: Sync MT zero-alloc tracemalloc, 10K->64 shrink, 1024-thread boundary & scratch precedence
    cfg_10k = ocelot.SyncConfig(profile=ocelot.SyncProfile.SLPB8, key_bytes=8, max_keys=0, max_diff=10000, session_id=sid)
    cfg_64 = ocelot.SyncConfig(profile=ocelot.SyncProfile.SLPB8, key_bytes=8, max_keys=0, max_diff=64, session_id=sid)
    ro_keys = memoryview(_pack_u64s([i + 1 for i in range(256)]))
    with ocelot.SyncEncoder(cfg_10k) as synce, ocelot.SyncMtScratch(cfg_64, 4) as scr64, ocelot.SyncMtScratch(cfg_64, 2) as scr2:
        synce.reset(cfg_64)
        synce.ingest_batch_mt(b"", 1024)
        synce.ingest_batch_mt(ro_keys[:8], 1024)
        with pytest.raises(ocelot.OcelotError) as ei_bts:
            synce.ingest_batch_mt_with_scratch(b"", 4, scr2)
        assert ei_bts.value.code == ocelot._ffi.OCELOT_BUFFER_TOO_SMALL

        # Warm PEP 659 bytecode specialization, then assert 0 B tracemalloc on warmed sync MT calls!
        for _ in range(6):
            synce.reset(None)
            synce.ingest_batch_mt(ro_keys, 4)
            synce.reset(None)
            synce.ingest_batch_mt_with_scratch(ro_keys, 4, scr64)
        synce.reset(None)
        gc.collect()
        tracemalloc.start()
        synce.ingest_batch_mt(ro_keys, 4)
        cur1, peak1 = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert cur1 == 0 and peak1 == 0, f"sync default 4T alloc: cur={cur1} peak={peak1}"

        synce.reset(None)
        gc.collect()
        tracemalloc.start()
        synce.ingest_batch_mt_with_scratch(ro_keys, 4, scr64)
        cur2, peak2 = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert cur2 == 0 and peak2 == 0, f"sync explicit 4T alloc: cur={cur2} peak={peak2}"

    # 4. Verify 8 additive OCELOT_1.0 streaming / MT-receiver / gated-peel helpers
    assert ocelot.stream_burst_interleave32_frame(2) == 9
    assert ocelot.stream_schedule_tx_frame(4, 4, True) == 0
    stream_cfg = ocelot.StreamConfig(profile=ocelot.StreamProfile.PAIR3_21B, key_bytes=8, max_keys=0, max_cells=256, max_diff=64)
    with ocelot.StreamEncoder(stream_cfg) as e1, ocelot.StreamDecoder(stream_cfg) as d1, ocelot.StreamMtScratch.for_decoder(stream_cfg, 2) as dscr:
        e1.ingest_batch(ro_keys[:32])
        d1.ingest_local_batch_mt_with_scratch(ro_keys[:16], 2, dscr)
        d1.set_peel_gate(250)
        assert not d1.has_anchor()
        d1.ingest_remote_frame(e1.emit_cells(0, 32))
        assert d1.has_anchor()
        assert d1.contiguous_prefix_cells() == 32
        assert d1.step_peel_gated(force_final_peel=True) == ocelot.DecodeProgress.SOLVED



def test_r4_decoder_mt_atomic_sizing_zero_alloc_and_validation() -> None:
    """R3-P1-09, R3-P2-13, R3-P2-14, R3-P2-17: Atomic StreamDecoder MT, 0B tracemalloc, & validation precedence."""
    from ocelot import _py_mt

    gc.collect()
    base_bytes = _py_mt.live_arena_bytes()
    base_workers = _py_mt.live_worker_count()

    st_cfg_big = ocelot.StreamConfig(profile=ocelot.StreamProfile.PAIR3_21B, key_bytes=8, max_keys=0, max_cells=512, max_diff=128)
    st_cfg_sm = ocelot.StreamConfig(profile=ocelot.StreamProfile.PAIR3_21B, key_bytes=8, max_keys=0, max_cells=128, max_diff=32)
    idx_cfg = ocelot.StreamConfig(profile=ocelot.StreamProfile.PAIR3_21B, key_bytes=8, max_keys=64, max_cells=128, max_diff=32)

    big_keys = memoryview(_pack_u64s([i + 1 for i in range(131072)]))
    sm_keys = big_keys[:64 * 8]

    # 1. Non-stateless max_keys != 0 rejected with OCELOT_INVALID_INPUT across 1T/4T & both MT methods
    with ocelot.StreamDecoder(idx_cfg) as idx_dec, ocelot.StreamMtScratch.for_decoder(st_cfg_sm, 2) as scr2:
        for nt in (1, 2, 4):
            with pytest.raises(ocelot.OcelotError) as ei1:
                idx_dec.ingest_local_batch_mt(sm_keys[:16], nt)
            assert ei1.value.code == ocelot._ffi.OCELOT_INVALID_INPUT
            with pytest.raises(ocelot.OcelotError) as ei2:
                idx_dec.ingest_local_batch_mt_with_scratch(sm_keys[:16], nt, scr2)
            assert ei2.value.code == ocelot._ffi.OCELOT_INVALID_INPUT

    # 2. Genuine >= 131,072-key parallel StreamDecoder.ingest_local_batch_mt 0B tracemalloc + effective-thread check
    with ocelot.StreamDecoder(st_cfg_sm) as dec, ocelot.StreamMtScratch.for_decoder(st_cfg_sm, 4) as scr4, ocelot.StreamMtScratch.for_decoder(st_cfg_sm, 2) as scr2:
        dec.ingest_local_batch_mt_with_scratch(sm_keys[:16], 8, scr2)
        with pytest.raises(ocelot.OcelotError) as ei_bts:
            dec.ingest_local_batch_mt_with_scratch(sm_keys[:32], 4, scr2)
        assert ei_bts.value.code == ocelot._ffi.OCELOT_BUFFER_TOO_SMALL

        for _ in range(4):
            dec.reset(st_cfg_sm)
            dec.ingest_local_batch_mt(big_keys, 4)
            dec.ingest_local_batch_mt_with_scratch(sm_keys, 4, scr4)

        dec.reset(st_cfg_sm)
        gc.collect()
        tracemalloc.start()
        dec.ingest_local_batch_mt(big_keys, 4)
        cur1, peak1 = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert cur1 == 0 and peak1 == 0, f"StreamDecoder 131k MT alloc: cur={cur1} peak={peak1}"

        dec.reset(st_cfg_sm)
        gc.collect()
        tracemalloc.start()
        dec.ingest_local_batch_mt_with_scratch(sm_keys, 4, scr4)
        cur2, peak2 = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert cur2 == 0 and peak2 == 0, f"StreamDecoder explicit MT alloc: cur={cur2} peak={peak2}"

    # 3. Concurrent reset(small <-> big) + close() vs ingest_local_batch_mt: zero crashes or leaked arenas/workers!
    for round_i in range(6):
        dec_r = ocelot.StreamDecoder(st_cfg_big)
        errs = []

        def _ingester() -> None:
            for j in range(12):
                try:
                    dec_r.ingest_local_batch_mt(big_keys if (j & 1) == 0 else sm_keys, 4)
                except ocelot.OcelotError as e:
                    if e.code != ocelot._ffi.OCELOT_BAD_STATE:
                        errs.append(e)

        def _mutator() -> None:
            for j in range(12):
                try:
                    if j == 11 and (round_i & 1) == 1:
                        dec_r.close()
                    else:
                        dec_r.reset(st_cfg_big if (j & 1) == 0 else st_cfg_sm)
                except ocelot.OcelotError as e:
                    if e.code != ocelot._ffi.OCELOT_BAD_STATE:
                        errs.append(e)

        t_a = threading.Thread(target=_ingester)
        t_b = threading.Thread(target=_mutator)
        t_a.start()
        t_b.start()
        t_a.join(timeout=5.0)
        t_b.join(timeout=5.0)
        assert not t_a.is_alive() and not t_b.is_alive()
        dec_r.close()
        assert not errs, f"unexpected concurrent StreamDecoder MT errors: {errs}"

    gc.collect()
    assert _py_mt.live_arena_bytes() == base_bytes
    assert _py_mt.live_worker_count() == base_workers


def test_r4_sync_retained_dereg_cb_and_fork_mid_sync_callback(monkeypatch) -> None:
    """R3-P2-15, R3-P2-16, R3-P2-18: _retained_dereg_cb lifecycle, fork() mid-callback repair, & setup.py clang-cl ARM64."""
    # 1. R3-P2-18: verify setup.py passes -clang:-mno-outline-atomics on Windows ARM64 clang-cl
    setup_src = (pathlib.Path(__file__).resolve().parents[1] / "setup.py").read_text(encoding="utf-8")
    assert setup_src.count("-clang:-mno-outline-atomics") >= 2

    # 2. R3-P2-15: deregistration exception retains c_cb until close(), then close() clears _retained_dereg_cb
    t5c_cfg = ocelot.SyncConfig(profile=ocelot.SyncProfile.LOOKUP32, key_bytes=32, max_keys=0, max_diff=16)
    with ocelot.SyncEncoder(t5c_cfg) as enc:
        enc.ingest_batch(b"\x01" * 32)
        f1 = enc.emit_flight1()

    dec = ocelot.SyncDecoder(t5c_cfg)
    dec.set_lookup(lambda _h0: [])
    real_set_lookup = ocelot._ffi.lib.ocelot_sync_decoder_set_lookup
    calls = {"n": 0}

    def _boom_on_dereg(handle, fn_ptr, ctx):
        calls["n"] += 1
        if calls["n"] == 2:
            raise RuntimeError("simulated deregistration exception")
        return real_set_lookup(handle, fn_ptr, ctx)

    monkeypatch.setattr(ocelot._ffi.lib, "ocelot_sync_decoder_set_lookup", _boom_on_dereg)
    with pytest.raises(RuntimeError, match="simulated deregistration exception"):
        dec.process_frame(f1)
    monkeypatch.setattr(ocelot._ffi.lib, "ocelot_sync_decoder_set_lookup", real_set_lookup)

    assert dec._poisoned_dereg is True
    assert dec._retained_dereg_cb is not None
    with pytest.raises(ocelot.OcelotError) as ei_bad:
        dec.diff_counts()
    assert ei_bad.value.code == ocelot._ffi.OCELOT_BAD_STATE
    dec.close()
    assert dec._retained_dereg_cb is None

    # 3. R3-P2-16: os.fork() on another thread while SyncDecoder is inside lookup callback
    if hasattr(os, "fork"):
        dec_fk = ocelot.SyncDecoder(t5c_cfg)
        in_cb = threading.Event()
        release_cb = threading.Event()

        def _slow_lookup(_h0: int):
            in_cb.set()
            release_cb.wait(timeout=5.0)
            return []

        dec_fk.set_lookup(_slow_lookup)
        t_proc = threading.Thread(target=lambda: dec_fk.process_frame(f1))
        t_proc.start()
        assert in_cb.wait(timeout=5.0)
        try:
            pid = os.fork()
            if pid == 0:
                code = 0
                try:
                    # Child process: parent callback thread is dead; sync_busy MUST repair to False,
                    # allowing reset(t5c_cfg) AND close() cleanly!
                    if dec_fk._native.sync_busy:
                        code = 10
                    else:
                        dec_fk.reset(t5c_cfg)
                        dec_fk.close()
                except BaseException:
                    code = 20
                os._exit(code)
            deadline = time.monotonic() + 5.0
            got_pid = 0
            status = 0
            while time.monotonic() < deadline:
                got_pid, status = os.waitpid(pid, os.WNOHANG)
                if got_pid == pid:
                    break
                time.sleep(0.005)
            if got_pid != pid:
                try:
                    os.kill(pid, 9)
                finally:
                    os.waitpid(pid, 0)
                pytest.fail("forked child timed out (> 5.0s)")
            assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0, f"child failed: status={status}"
        finally:
            release_cb.set()
            t_proc.join(timeout=5.0)
            assert not t_proc.is_alive()
            dec_fk.close()



def test_r5_binding_close_race_dispatch_parity_and_lifecycle(monkeypatch) -> None:
    """R4-P1-09, R4-P2-09, R4-P2-10, R4-P2-11, R4-P2-12: Full R5 Python binding verification."""
    from ocelot import _py_mt

    gc.collect()
    base_bytes = _py_mt.live_arena_bytes()
    base_workers = _py_mt.live_worker_count()

    st_cfg = ocelot.StreamConfig(profile=ocelot.StreamProfile.PAIR3_21B, key_bytes=8, max_keys=0, max_cells=256, max_diff=64)
    sync_cfg = ocelot.SyncConfig(profile=ocelot.SyncProfile.INDEXED46, key_bytes=8, max_keys=0, max_diff=64)

    # ------------------------------------------------------------------
    # 1. R4-P1-09, R5-P1-08 & R6-P2-05: Deterministic whitebox verification of BOTH post-ctor AND
    #    earlier pre-begin_mutation close() interleavings (0 sleep-timing races!):
    #    Synchronizes directly on native wait entry (`active_wait_entered` / `timedwait_entered`)
    #    AND post-50ms-timeout recheck (`post_timedwait_active_wait`), proving close remains
    #    strictly uncommitted (`closed == 0`) while `active_ops > 0`!
    # ------------------------------------------------------------------
    def _run_deterministic_close_races_wb():
        wb_base_workers = _py_mt.live_worker_count()
        wb_base_bytes = _py_mt.live_arena_bytes()
        real_for_dec = ocelot.StreamMtScratch.for_decoder
        in_ctor = threading.Event()
        release_ctor = threading.Event()

        def _gated_for_decoder(cls_cfg, n_thr):
            in_ctor.set()
            assert release_ctor.wait(timeout=5.0)
            return real_for_dec(cls_cfg, n_thr)

        def _poll_until(pred, timeout_s=5.0):
            deadline = time.monotonic() + timeout_s
            while time.monotonic() < deadline:
                val = pred()
                if val:
                    return val
                time.sleep(0.0005)
            raise AssertionError("timed out waiting for native close-wait observation")

        monkeypatch.setattr(ocelot.StreamMtScratch, "for_decoder", staticmethod(_gated_for_decoder))
        try:
            # (a) Close starts after constructor entry while active_ops == 1:
            dec_race = ocelot.StreamDecoder(st_cfg)
            _py_mt._close_wait_stats(dec_race._native, True)
            res_errs = []

            def _reserve_worker():
                try:
                    dec_race.reserve_mt_scratch(4)
                except BaseException as exc:
                    res_errs.append(exc)

            t_res = threading.Thread(target=_reserve_worker)
            t_cls = threading.Thread(target=dec_race.close)
            t_res.start()
            assert in_ctor.wait(timeout=5.0)
            t_cls.start()
            # Deterministic native observation: t_cls entered `while (active_ops > 0)` wait AND close is uncommitted!
            aw, _tw, _twe, _ptw, closed_flag = _poll_until(
                lambda: (lambda s: s if s[0] >= 1 else None)(_py_mt._close_wait_stats(dec_race._native, False))
            )
            _, _, ao_now = _py_mt._arena_mut_counters(dec_race._native)
            assert aw >= 1 and ao_now == 1 and closed_flag == 0 and t_cls.is_alive()
            release_ctor.set()
            t_res.join(timeout=5.0)
            t_cls.join(timeout=5.0)
            assert not t_res.is_alive() and not t_cls.is_alive()
            assert not res_errs, f"unexpected reserve_mt_scratch error while close uncommitted: {res_errs}"
            assert _py_mt._close_wait_stats(dec_race._native, False)[4] == 1
            assert dec_race._dec_mt_scratch is None
            assert _py_mt.live_worker_count() == wb_base_workers
            assert _py_mt.live_arena_bytes() == wb_base_bytes

            # (b) Earlier pre-begin_mutation interleaving across the 50 ms timedwait boundary:
            monkeypatch.setattr(ocelot.StreamMtScratch, "for_decoder", real_for_dec)
            dec_early = ocelot.StreamDecoder(st_cfg)
            dec_early.reserve_mt_scratch(2)
            assert dec_early._dec_mt_scratch is not None

            in_ctor.clear()
            release_ctor.clear()
            monkeypatch.setattr(ocelot.StreamMtScratch, "for_decoder", staticmethod(_gated_for_decoder))
            orig_ensure = dec_early._ensure_open_locked
            entered_pre_mut = threading.Event()
            allow_begin_mut = threading.Event()
            first_call = {"arm": True}

            def _hooked_ensure_open():
                cfg_res = orig_ensure()
                if first_call["arm"]:
                    first_call["arm"] = False
                    entered_pre_mut.set()
                    assert allow_begin_mut.wait(timeout=5.0)
                return cfg_res

            dec_early._ensure_open_locked = _hooked_ensure_open
            _py_mt._close_wait_stats(dec_early._native, True)
            early_errs = []

            def _reserve_early():
                try:
                    dec_early.reserve_mt_scratch(4)
                except BaseException as exc:
                    early_errs.append(exc)

            t_res2 = threading.Thread(target=_reserve_early)
            t_cls2 = threading.Thread(target=dec_early.close)
            t_res2.start()
            assert entered_pre_mut.wait(timeout=5.0)
            t_cls2.start()
            # 1) Deterministically observe t_cls2 entering 50 ms timedwait while active_ops == 0 and closed == 0!
            _aw2, tw2, _twe2, _ptw2, closed_pre = _poll_until(
                lambda: (lambda s: s if s[1] >= 1 else None)(_py_mt._close_wait_stats(dec_early._native, False))
            )
            assert tw2 >= 1 and closed_pre == 0 and t_cls2.is_alive()
            # 2) Release t_res2 into begin_mutation() (`active_ops == 1`) + _gated_for_decoder BEFORE releasing ctor!
            allow_begin_mut.set()
            assert in_ctor.wait(timeout=5.0)
            # 3) R7-P2-06: Deterministically observe ACTUAL 50 ms timedwait expiry (`twe3 >= 1`) AND post-timeout active wait (`ptw3 >= 1`)!
            _aw3, _tw3, twe3, ptw3, closed_post_to = _poll_until(
                lambda: (lambda s: s if (s[2] >= 1 and s[3] >= 1) else None)(_py_mt._close_wait_stats(dec_early._native, False))
            )
            _, _, ao_post = _py_mt._arena_mut_counters(dec_early._native)
            assert twe3 >= 1 and ptw3 >= 1 and ao_post == 1 and closed_post_to == 0 and t_cls2.is_alive()
            # 4) Release constructor -> mutation succeeds with 0 BAD_STATE, close commits and retires all scratch/workers!
            release_ctor.set()
            t_res2.join(timeout=5.0)
            t_cls2.join(timeout=5.0)
            assert not t_res2.is_alive() and not t_cls2.is_alive()
            assert not early_errs, f"unexpected earlier-interleaving error while close uncommitted: {early_errs}"
            assert _py_mt._close_wait_stats(dec_early._native, False)[4] == 1
            assert dec_early._dec_mt_scratch is None
            assert _py_mt.live_worker_count() == wb_base_workers
            assert _py_mt.live_arena_bytes() == wb_base_bytes
        finally:
            monkeypatch.setattr(ocelot.StreamMtScratch, "for_decoder", real_for_dec)

    if hasattr(_py_mt, "_close_wait_stats"):
        _run_deterministic_close_races_wb()
    else:
        wb_root = _ensure_whitebox_hook_pkg_root()
        wb_env = os.environ.copy()
        wb_env["OCELOT_PY_ENABLE_TEST_HOOKS"] = "1"
        wb_env["OCELOT_WHITEBOX_CHILD"] = "1"
        wb_env["OCELOT_ONLY_WB_CLOSE_RACE"] = "1"
        wb_env["PYTHONPATH"] = wb_root + (os.pathsep + wb_env["PYTHONPATH"] if wb_env.get("PYTHONPATH") else "")
        wb_boot = (
            "import sys; sys.path.insert(0, sys.argv[1]); "
            "import ocelot, ocelot._py_mt as m; "
            "assert hasattr(m, '_close_wait_stats'); "
            "import pytest; raise SystemExit(pytest.main(['-q', '-o', 'addopts=', sys.argv[2]]))"
        )
        wb_opt = ["-O"] if not __debug__ else []
        wb_cmd = [
            sys.executable, *wb_opt, "-B", "-c", wb_boot, wb_root,
            f"{pathlib.Path(__file__).resolve()}::test_r5_binding_close_race_dispatch_parity_and_lifecycle",
        ]
        wb_res = subprocess.run(wb_cmd, env=wb_env, capture_output=True, text=True, timeout=60)
        assert wb_res.returncode == 0, (
            f"whitebox close-race subprocess failed (rc={wb_res.returncode}):\n"
            f"STDOUT:\n{wb_res.stdout}\nSTDERR:\n{wb_res.stderr}"
        )
    if os.environ.get("OCELOT_ONLY_WB_CLOSE_RACE") == "1":
        return

    # ------------------------------------------------------------------
    # 2. R4-P2-09 & R5-P2-11: Full 131,072-key parallel dispatch (StreamDecoder & Sync) + 0 B tracemalloc + Windows sync support + receipt
    # ------------------------------------------------------------------
    exp_disp = 0 if sys.platform == "win32" else 1
    big_keys = memoryview(_pack_u64s([(i + 1) * 0x9E3779B97F4A7C15 & 0xFFFFFFFFFFFFFFFF for i in range(131072)]))
    sync_par_keys = big_keys
    rem_extra = _pack_u64s([0xDEAD0001, 0xDEAD0002])
    loc_extra = _pack_u64s([0xBEEF0001])

    with (
        ocelot.StreamEncoder(st_cfg) as enc131,
        ocelot.StreamDecoder(st_cfg) as dec1t,
        ocelot.StreamDecoder(st_cfg) as dec_mt,
        ocelot.StreamMtScratch.for_decoder(st_cfg, 4) as dec_scr4,
    ):
        enc131.ingest_batch_mt(big_keys, 4)
        enc131.ingest_batch(rem_extra)
        frm131 = enc131.emit_cells(0, 256)

        dec1t.ingest_local_batch(big_keys)
        dec1t.ingest_local_batch(loc_extra)
        dec1t.ingest_remote_frame(frm131)
        assert dec1t.peel_all() == ocelot.DecodeProgress.SOLVED
        diff_1t = dec1t.extract_diff()

        # Warm PEP 659 specialization on genuine 131k parallel paths
        for _ in range(4):
            dec_mt.reset(st_cfg, keep_keys=False)
            dec_mt.ingest_local_batch_mt(big_keys, 4)
            dec_mt.reset(st_cfg, keep_keys=False)
            dec_mt.ingest_local_batch_mt_with_scratch(big_keys, 4, dec_scr4)

        # Measure cached 131k StreamDecoder MT: 0 B tracemalloc AND +exp_disp native dispatch
        dec_mt.reset(st_cfg, keep_keys=False)
        gc.collect()
        d0 = _py_mt.total_mt_dispatches()
        tracemalloc.start()
        dec_mt.ingest_local_batch_mt(big_keys, 4)
        cur_dc, peak_dc = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        d1 = _py_mt.total_mt_dispatches()
        assert cur_dc == 0 and peak_dc == 0 and d1 == d0 + exp_disp
        dec_mt.ingest_local_batch(loc_extra)
        dec_mt.ingest_remote_frame(frm131)
        assert dec_mt.peel_all() == ocelot.DecodeProgress.SOLVED
        diff_cached = dec_mt.extract_diff()
        assert diff_cached.only_remote == diff_1t.only_remote and diff_cached.only_local == diff_1t.only_local

        # Measure explicit 131k StreamDecoder MT: 0 B tracemalloc AND +exp_disp native dispatch
        dec_mt.reset(st_cfg, keep_keys=False)
        gc.collect()
        d2 = _py_mt.total_mt_dispatches()
        tracemalloc.start()
        dec_mt.ingest_local_batch_mt_with_scratch(big_keys, 4, dec_scr4)
        cur_de, peak_de = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        d3 = _py_mt.total_mt_dispatches()
        assert cur_de == 0 and peak_de == 0 and d3 == d2 + exp_disp
        dec_mt.ingest_local_batch(loc_extra)
        dec_mt.ingest_remote_frame(frm131)
        assert dec_mt.peel_all() == ocelot.DecodeProgress.SOLVED
        diff_expl = dec_mt.extract_diff()
        assert diff_expl.only_remote == diff_1t.only_remote and diff_expl.only_local == diff_1t.only_local

    with (
        ocelot.SyncEncoder(sync_cfg) as sync_1t,
        ocelot.SyncEncoder(sync_cfg) as sync_mt,
        ocelot.SyncMtScratch(sync_cfg, 4) as sync_scr4,
    ):
        sync_1t.ingest_batch(sync_par_keys)
        sync_1t.ingest_batch(rem_extra)
        sync_f1_1t = sync_1t.emit_flight1()

        for _ in range(4):
            sync_mt.reset(None)
            sync_mt.ingest_batch_mt(sync_par_keys, 4)
            sync_mt.reset(None)
            sync_mt.ingest_batch_mt_with_scratch(sync_par_keys, 4, sync_scr4)

        sync_mt.reset(None)
        gc.collect()
        vd0 = _py_mt.total_mt_dispatches()
        tracemalloc.start()
        sync_mt.ingest_batch_mt(sync_par_keys, 4)
        vcur_c, vpeak_c = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        vd1 = _py_mt.total_mt_dispatches()
        assert vcur_c == 0 and vpeak_c == 0 and vd1 == vd0 + exp_disp
        sync_mt.ingest_batch(rem_extra)
        assert sync_mt.emit_flight1() == sync_f1_1t

        sync_mt.reset(None)
        gc.collect()
        vd2 = _py_mt.total_mt_dispatches()
        tracemalloc.start()
        sync_mt.ingest_batch_mt_with_scratch(sync_par_keys, 4, sync_scr4)
        vcur_e, vpeak_e = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        vd3 = _py_mt.total_mt_dispatches()
        assert vcur_e == 0 and vpeak_e == 0 and vd3 == vd2 + exp_disp
        sync_mt.ingest_batch(rem_extra)
        sync_f1_mt = sync_mt.emit_flight1()
        assert sync_f1_mt == sync_f1_1t
        sync_dec_cfg = ocelot.SyncConfig(profile=ocelot.SyncProfile.INDEXED46, key_bytes=8, max_keys=262144, max_diff=64)
        with ocelot.SyncDecoder(sync_dec_cfg) as sync_dec:
            sync_dec.ingest_local_batch(sync_par_keys)
            sync_dec.ingest_local_batch(loc_extra)
            assert sync_dec.process_frame(sync_f1_mt) is None
            vdiff = sync_dec.extract_diff()
            assert vdiff.only_remote == rem_extra and vdiff.only_local == loc_extra

    print(
        f"ZERO_ALLOC_MT_RECEIPT: dec_explicit={cur_de}/{peak_de}B(disp+{d3 - d2}) "
        f"dec_cached={cur_dc}/{peak_dc}B(disp+{d1 - d0}) "
        f"sync_explicit={vcur_e}/{vpeak_e}B(disp+{vd3 - vd2}) "
        f"sync_cached={vcur_c}/{vpeak_c}B(disp+{vd1 - vd0})"
    )

    # ------------------------------------------------------------------
    # 3. R4-P2-10 & R5-P2-12: Cross-language worker-capacity & thread-cap parity + {0, 1, 1024, 1025} x {0, 1, 2, 8} matrix
    # ------------------------------------------------------------------
    big_cell_cfg = ocelot.StreamConfig(profile=ocelot.StreamProfile.PAIR3_21B, key_bytes=8, max_keys=0, max_cells=2048, max_diff=64)
    with (
        ocelot.StreamDecoder(st_cfg) as dec_p,
        ocelot.StreamMtScratch.for_decoder(st_cfg, 2) as scr_sm2,
        ocelot.StreamMtScratch.for_decoder(big_cell_cfg, 2) as scr_big2,
    ):
        # R5-P2-12: Explicit receiver WithScratch enforces worker-thread capacity consistently across Rust/Go/Python!
        assert scr_big2.max_threads == 2 and scr_big2.byte_len >= st_cfg.decoder_mt_scratch_bytes(4)
        with pytest.raises(ocelot.OcelotError) as ei_wcap:
            dec_p.ingest_local_batch_mt_with_scratch(big_keys[:64], 4, scr_big2)
        assert ei_wcap.value.code == ocelot._ffi.OCELOT_BUFFER_TOO_SMALL

        # Start peeling -> empty serial AND MT ingests MUST return OCELOT_BAD_STATE (even with undersized scratch or 0 threads!)
        dec_p.step_peel(0)
        for bad_call in (
            lambda: dec_p.ingest_local_batch(b""),
            lambda: dec_p.ingest_local_batch_mt(b"", 4),
            lambda: dec_p.ingest_local_batch_mt(b"", 0),
            lambda: dec_p.ingest_local_batch_mt_with_scratch(b"", 4, scr_sm2),
            lambda: dec_p.ingest_local_batch_mt_with_scratch(big_keys[:32], 4, scr_sm2),
        ):
            with pytest.raises(ocelot.OcelotError) as ei_bs:
                bad_call()
            assert ei_bs.value.code == ocelot._ffi.OCELOT_BAD_STATE

    with ocelot.SyncEncoder(sync_cfg) as sync_b, ocelot.SyncMtScratch(sync_cfg, 2) as sync_scr2, ocelot.SyncMtScratch(sync_cfg, 1024) as sync_scr1024:
        # Sync multi-key effective thread cap: 2 keys with 1024 requested threads succeeds on 2-thread scratch!
        sync_b.ingest_batch_mt_with_scratch(big_keys[:16], 1024, sync_scr2)
        for kc in (0, 1, 2, 8):
            sl = big_keys[:kc * 8]
            for bad_nt in (0, 1025):
                with pytest.raises(ocelot.OcelotError) as ei_m1:
                    sync_b.ingest_batch_mt(sl, bad_nt)
                assert ei_m1.value.code == ocelot._ffi.OCELOT_INVALID_SIZE
                with pytest.raises(ocelot.OcelotError) as ei_m2:
                    sync_b.ingest_batch_mt_with_scratch(sl, bad_nt, sync_scr1024)
                assert ei_m2.value.code == ocelot._ffi.OCELOT_INVALID_SIZE
            for ok_nt in (1, 1024):
                sync_b.reset(None)
                sync_b.ingest_batch_mt(sl, ok_nt)
                sync_b.reset(None)
                sync_b.ingest_batch_mt_with_scratch(sl, ok_nt, sync_scr1024)

    # ------------------------------------------------------------------
    # 4. R4-P2-11 & R4-P2-12: All 4 callback interruption points + immediate post-error extraction + reset interrupts
    # ------------------------------------------------------------------
    t5c_cfg = ocelot.SyncConfig(profile=ocelot.SyncProfile.LOOKUP32, key_bytes=32, max_keys=0, max_diff=16)
    with ocelot.SyncEncoder(t5c_cfg) as enc_t5c:
        enc_t5c.ingest_batch(b"" * 32)
        f1_t5c = enc_t5c.emit_flight1()

    # Immediate diff_counts() & extract_diff() rejection right after callback backend failure (R4-P2-12)
    with ocelot.SyncDecoder(t5c_cfg) as dec_err:
        dec_err.set_lookup(lambda _h0: (_ for _ in ()).throw(KeyError("db offline")))
        with pytest.raises(KeyError, match="db offline"):
            dec_err.process_frame(f1_t5c)
        for post_op in (dec_err.diff_counts, dec_err.extract_diff):
            with pytest.raises(ocelot.OcelotError) as ei_post:
                post_op()
            assert ei_post.value.code == ocelot._ffi.OCELOT_BAD_STATE

    # (a) Interruption BEFORE reg_attempted assignment (during SYNC_LOOKUP_FN_TYPE construction) -> NO UnboundLocalError!
    real_cb_type = ocelot._ffi.SYNC_LOOKUP_FN_TYPE
    with ocelot.SyncDecoder(t5c_cfg) as dec_i1:
        dec_i1.set_lookup(lambda _h0: [])
        monkeypatch.setattr(
            ocelot._ffi, "SYNC_LOOKUP_FN_TYPE", lambda _fn: (_ for _ in ()).throw(KeyboardInterrupt("pre-reg-trampoline"))
        )
        with pytest.raises(KeyboardInterrupt, match="pre-reg-trampoline"):
            dec_i1.process_frame(f1_t5c)
        monkeypatch.setattr(ocelot._ffi, "SYNC_LOOKUP_FN_TYPE", real_cb_type)
        assert not dec_i1._poisoned_dereg and dec_i1._retained_dereg_cb is None

    # (b) Interruption AFTER native registration (before process_frame) -> clean deregistration, NOT poisoned!
    real_set_lookup = ocelot._ffi.lib.ocelot_sync_decoder_set_lookup
    real_proc_frame = ocelot._ffi.lib.ocelot_sync_decoder_process_frame
    with ocelot.SyncDecoder(t5c_cfg) as dec_i2:
        dec_i2.set_lookup(lambda _h0: [])
        monkeypatch.setattr(
            ocelot._ffi.lib,
            "ocelot_sync_decoder_process_frame",
            lambda *_a: (_ for _ in ()).throw(KeyboardInterrupt("post-reg-pre-process")),
        )
        with pytest.raises(KeyboardInterrupt, match="post-reg-pre-process"):
            dec_i2.process_frame(f1_t5c)
        monkeypatch.setattr(ocelot._ffi.lib, "ocelot_sync_decoder_process_frame", real_proc_frame)
        assert not dec_i2._poisoned_dereg and dec_i2._retained_dereg_cb is None

    # (c) Interruption BEFORE native deregistration completes -> callback retained & decoder poisoned until close()!
    dec_i3 = ocelot.SyncDecoder(t5c_cfg)
    dec_i3.set_lookup(lambda _h0: [])
    c3_calls = {"n": 0}

    def _int_pre_dereg(h, fn_p, ctx):
        c3_calls["n"] += 1
        if c3_calls["n"] == 2:
            raise KeyboardInterrupt("pre-dereg")
        return real_set_lookup(h, fn_p, ctx)

    monkeypatch.setattr(ocelot._ffi.lib, "ocelot_sync_decoder_set_lookup", _int_pre_dereg)
    with pytest.raises(KeyboardInterrupt, match="pre-dereg"):
        dec_i3.process_frame(f1_t5c)
    monkeypatch.setattr(ocelot._ffi.lib, "ocelot_sync_decoder_set_lookup", real_set_lookup)
    assert dec_i3._poisoned_dereg and dec_i3._retained_dereg_cb is not None
    real_set_lookup(dec_i3._handle, ocelot._ffi.NULL_SYNC_LOOKUP_FN, None)
    dec_i3.close()
    assert dec_i3._retained_dereg_cb is None

    # (d) Interruption AFTER native deregistration already cleared C pointer -> callback released!
    with ocelot.SyncDecoder(t5c_cfg) as dec_i4:
        dec_i4.set_lookup(lambda _h0: [])
        c4_calls = {"n": 0}

        def _int_post_dereg(h, fn_p, ctx):
            c4_calls["n"] += 1
            rc = real_set_lookup(h, fn_p, ctx)
            if c4_calls["n"] == 2:
                raise KeyboardInterrupt("post-dereg")
            return rc

        monkeypatch.setattr(ocelot._ffi.lib, "ocelot_sync_decoder_set_lookup", _int_post_dereg)
        with pytest.raises(KeyboardInterrupt, match="post-dereg"):
            dec_i4.process_frame(f1_t5c)
        monkeypatch.setattr(ocelot._ffi.lib, "ocelot_sync_decoder_set_lookup", real_set_lookup)
    assert dec_i4._retained_dereg_cb is None

    # Immediate post-native exec_sync_reset interruption AND interrupted SyncDecoder.reset(None) (R4-P2-12)
    class _InterruptPostNativeResetProxy:
        def __init__(self, real_nat):
            self._real = real_nat
            self.captured = None

        def __getattr__(self, name):
            return getattr(self._real, name)

        def __enter__(self):
            return self._real.__enter__()

        def __exit__(self, *args):
            return self._real.__exit__(*args)

        def exec_sync_reset(self, *args):
            st, nh, ep = self._real.exec_sync_reset(*args)
            self.captured = (st, nh, ep)
            raise KeyboardInterrupt("immediate-post-native-exec_sync_reset")

    for rst_arg in (None, t5c_cfg):
        dec_rst = ocelot.SyncDecoder(t5c_cfg)
        dec_rst.set_lookup(lambda _h0: [])
        assert dec_rst._lookup_fn is not None and not dec_rst._native.is_poisoned
        rn = dec_rst._native
        proxy = _InterruptPostNativeResetProxy(rn)
        dec_rst._native = proxy
        try:
            with pytest.raises(KeyboardInterrupt, match="immediate-post-native-exec_sync_reset"):
                dec_rst.reset(rst_arg)
        finally:
            dec_rst._native = rn
        # R5-P2-13: Prove native reset succeeded (status == OK, epoch > 0), arena poisoned, and Python cfg/callback cleared!
        assert proxy.captured is not None
        cap_st, _cap_nh, cap_ep = proxy.captured
        assert cap_st == ocelot._ffi.OCELOT_OK and cap_ep > 0
        assert rn.is_poisoned is True
        assert dec_rst._cfg is None and dec_rst._lookup_fn is None and dec_rst._lookup_exc is None
        with pytest.raises(ocelot.OcelotError) as ei_poison:
            dec_rst.diff_counts()
        assert ei_poison.value.code == ocelot._ffi.OCELOT_BAD_STATE
        dec_rst.close()

    gc.collect()
    assert _py_mt.live_worker_count() == base_workers
    assert _py_mt.live_arena_bytes() == base_bytes
