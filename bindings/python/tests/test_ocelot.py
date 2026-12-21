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


def test_exact_61_ocelot_exports_in_shared_library():
    """Assert exact 61 (61 @@OCELOT_1.0) exports (versioned on ELF, _ocelot_* on Mach-O)."""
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
        expected = {f"_{sym}" for sym in ocelot.EXPORTS_61}
    else:
        expected = {f"{sym}@@OCELOT_1.0" for sym in ocelot.EXPORTS_61}
    assert len(ocelot.EXPORTS_61) == 61
    assert exported == expected, f"mismatch: {exported ^ expected}"
    assert len(exported) == 61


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



def test_r5_binding_close_race_dispatch_parity_and_lifecycle(monkeypatch) -> None:
    """R4-P1-09, R4-P2-09, R4-P2-10, R4-P2-11, R4-P2-12: Full R5 Python binding verification."""
    from ocelot import _py_mt

    gc.collect()
    base_bytes = _py_mt.live_arena_bytes()
    base_workers = _py_mt.live_worker_count()

    st_cfg = ocelot.StreamConfig(profile=ocelot.StreamProfile.PAIR3_21B, key_bytes=8, max_keys=0, max_cells=256, max_diff=64)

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

    gc.collect()
    assert _py_mt.live_worker_count() == base_workers
    assert _py_mt.live_arena_bytes() == base_bytes


def test_stream_additive_helpers_and_gated_peel() -> None:
    ro_keys = memoryview(_pack_u64s([i + 1 for i in range(64)]))
    assert ocelot.stream_burst_interleave32_frame(2) == 9
    assert ocelot.stream_schedule_tx_frame(4, 4, True) == 0
    stream_cfg = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=0,
        max_cells=256,
        max_diff=64,
    )
    with (
        ocelot.StreamEncoder(stream_cfg) as e1,
        ocelot.StreamDecoder(stream_cfg) as d1,
        ocelot.StreamMtScratch.for_decoder(stream_cfg, 2) as dscr,
    ):
        e1.ingest_batch(ro_keys[:32])
        d1.ingest_local_batch_mt_with_scratch(ro_keys[:16], 2, dscr)
        d1.set_peel_gate(250)
        assert not d1.has_anchor()
        d1.ingest_remote_frame(e1.emit_cells(0, 32))
        assert d1.has_anchor()
        assert d1.contiguous_prefix_cells() == 32
        assert d1.step_peel_gated(force_final_peel=True) == ocelot.DecodeProgress.SOLVED


def test_sync_abi_offsets_and_setup_arm64_outline_atomics() -> None:
    import ctypes
    from ocelot import _ffi

    assert ctypes.sizeof(_ffi.OcelotSyncConfigC) == 128
    assert _ffi.OcelotSyncConfigC.mtu_bytes.offset == 36
    assert _ffi.OcelotSyncConfigC.session_id.offset == 40
    assert _ffi.OcelotSyncConfigC.channel_exporter.offset == 56
    assert _ffi.OcelotSyncConfigC.reserved.offset == 88

    assert ctypes.sizeof(_ffi.OcelotSyncWireHeaderC) == 16
    assert _ffi.OcelotSyncWireHeaderC.magic.offset == 0
    assert _ffi.OcelotSyncWireHeaderC.session_tag32.offset == 8
    assert _ffi.OcelotSyncWireHeaderC.frame_seq.offset == 12
    assert _ffi.OcelotSyncWireHeaderC.bit_len.offset == 14

    setup_src = (pathlib.Path(__file__).resolve().parents[1] / "setup.py").read_text(encoding="utf-8")
    assert setup_src.count("-clang:-mno-outline-atomics") >= 2


def test_ocelot_sync_rateless_modes_g24_merge_and_malformed_wire() -> None:
    sid = b"\x11" * 16
    exporter = b"\x22" * 32

    def make_key(kb: int, tag: int) -> bytes:
        u0 = (0x517CC1B727220A95 ^ (tag * 0x9E3779B97F4A7C15)) & 0xFFFFFFFFFFFFFFFF
        if kb == 8:
            return struct.pack("<Q", u0)
        if kb == 16:
            return struct.pack("<2Q", u0, (u0 ^ 0xA5A5A5A5A5A5A5A5) & 0xFFFFFFFFFFFFFFFF)
        return struct.pack(
            "<4Q",
            u0,
            (u0 ^ 0x1111222233334444) & 0xFFFFFFFFFFFFFFFF,
            ((u0 + 0x9999AAAABBBBCCCC) & 0xFFFFFFFFFFFFFFFF),
            ((u0 * 3 + 7) & 0xFFFFFFFFFFFFFFFF),
        )

    for kb in (8, 16, 32):
        shared_list = [make_key(kb, 1 + i) for i in range(180)]
        only_rem_list = sorted(make_key(kb, 10_000 + i) for i in range(9))
        only_loc_list = sorted(make_key(kb, 20_000 + i) for i in range(7))
        rem_blob = b"".join(shared_list[:90])
        rem_blob_part2 = b"".join(shared_list[90:] + only_rem_list)
        loc_list = shared_list + only_loc_list
        loc_blob = b"".join(loc_list)
        sorted_loc_blob = b"".join(sorted(loc_list))

        for mode in ("owned", "borrowed", "stateless"):
            for g24 in (False, True):
                flags = ocelot.OCELOT_SYNC_FLAG_G24 if g24 else 0
                max_keys = 512
                if mode == "borrowed":
                    flags |= ocelot.OCELOT_SYNC_FLAG_BORROW_SORTED
                elif mode == "stateless":
                    max_keys = 0

                cfg = ocelot.SyncConfig(
                    key_bytes=kb,
                    max_keys=max_keys,
                    max_diff=64,
                    mtu_bytes=512,
                    flags=flags,
                    session_id=sid,
                    channel_exporter=exporter,
                )
                assert cfg.encoder_workspace_bytes() > 0
                assert cfg.decoder_workspace_bytes() > 0
                assert cfg.frame_bytes_bound() == 512

                frame_buf = bytearray(cfg.frame_bytes_bound())
                with (
                    ocelot.SyncEncoder(cfg) as enc_a,
                    ocelot.SyncEncoder(cfg) as enc_b,
                    ocelot.SyncDecoder(cfg) as dec,
                ):
                    enc_a.ingest_batch(rem_blob)
                    enc_b.ingest_batch(rem_blob_part2)
                    enc_a.merge_partial(enc_b)
                    dec.ingest_local_batch(loc_blob)

                    # Pre-verify extraction must reject with OCELOT_INCOMPLETE without mutating sentinels!
                    rem_guard = bytearray(b"\xEE" * (16 * kb))
                    loc_guard = bytearray(b"\xDD" * (16 * kb))
                    with pytest.raises(ocelot.OcelotError) as ei_pre:
                        dec.diff_counts()
                    assert ei_pre.value.code == ocelot._ffi.OCELOT_INCOMPLETE
                    assert rem_guard == b"\xEE" * (16 * kb)

                    solved = False
                    for seq in range(64):
                        n = enc_a.emit_frame_into(frame_buf)
                        hdr = ocelot.SyncWireHeader.decode(memoryview(frame_buf)[:n])
                        assert hdr.magic == ocelot.OCELOT_SYNC_WIRE_MAGIC
                        assert hdr.version_major == 1 and hdr.version_minor == 0
                        assert hdr.key_bytes == kb
                        assert hdr.frame_seq == seq
                        if mode == "stateless":
                            assert (hdr.flags & ocelot.OCELOT_SYNC_WIRE_STATELESS) != 0
                        if g24:
                            assert (hdr.flags & ocelot.OCELOT_SYNC_WIRE_G24) != 0

                        dec.ingest_frame(memoryview(frame_buf)[:n])
                        if seq == 0:
                            with pytest.raises(ocelot.OcelotError) as ei_inc:
                                dec.extract_diff_into(rem_guard, loc_guard)
                            assert ei_inc.value.code == ocelot._ffi.OCELOT_INCOMPLETE
                            assert rem_guard == b"\xEE" * (16 * kb)
                            assert loc_guard == b"\xDD" * (16 * kb)

                        prog = dec.decode(sorted_loc_blob if mode == "borrowed" else None)
                        if prog == ocelot.DecodeProgress.SOLVED:
                            solved = True
                            break
                    assert solved, f"failed to solve mode={mode} kb={kb} g24={g24}"

                    rn, ln = dec.diff_counts()
                    assert rn == len(only_rem_list) and ln == len(only_loc_list)

                    # Overlapping writable buffers must be rejected without corrupting buffer!
                    shared_rw = bytearray(32 * kb)
                    with pytest.raises(ocelot.OcelotError) as ei_ov:
                        dec.extract_diff_into(
                            memoryview(shared_rw)[: 16 * kb],
                            memoryview(shared_rw)[8 * kb : 24 * kb],
                        )
                    assert ei_ov.value.code == ocelot._ffi.OCELOT_INVALID_INPUT

                    # Read-only bytes buffer must raise BufferError on *_into!
                    with pytest.raises(BufferError):
                        dec.extract_diff_into(bytes(rn * kb), bytearray(ln * kb))
                    with pytest.raises(BufferError):
                        enc_a.emit_frame_into(bytes(512))

                    rem_out = bytearray(rn * kb)
                    loc_out = bytearray(ln * kb)
                    dec.extract_diff_into(rem_out, loc_out)
                    assert [bytes(rem_out[i * kb : (i + 1) * kb]) for i in range(rn)] == only_rem_list
                    assert [bytes(loc_out[i * kb : (i + 1) * kb]) for i in range(ln)] == only_loc_list

                    diff_conv = dec.extract_diff()
                    assert diff_conv.remote_keys() == only_rem_list
                    assert diff_conv.local_keys() == only_loc_list

    # Malformed wire frames & self-merge rejection
    cfg8 = ocelot.SyncConfig(key_bytes=8, max_keys=128, max_diff=16, mtu_bytes=256, session_id=sid)
    with pytest.raises(ocelot.OcelotError) as ei_trunc:
        ocelot.SyncWireHeader.decode(b"short")
    assert ei_trunc.value.code == ocelot._ffi.OCELOT_TRUNCATED_WIRE if hasattr(ocelot._ffi, "OCELOT_TRUNCATED_WIRE") else ei_trunc.value.code in (
        ocelot._ffi.OCELOT_INVALID_SIZE,
        ocelot._ffi.OCELOT_CORRUPT,
        ocelot._ffi.OCELOT_INCOMPLETE,
    )

    with ocelot.SyncEncoder(cfg8) as enc, ocelot.SyncDecoder(cfg8) as dec:
        # Copy / pickle forbidden
        for obj in (enc, dec, ocelot.SyncMtScratch(cfg8, 2)):
            with pytest.raises(TypeError):
                copy.copy(obj)
            with pytest.raises(TypeError):
                copy.deepcopy(obj)
            if isinstance(obj, ocelot.SyncMtScratch):
                obj.close()

        with pytest.raises(ocelot.OcelotError) as ei_self:
            enc.merge_partial(enc)
        assert ei_self.value.code == ocelot._ffi.OCELOT_INVALID_INPUT

        enc.ingest_batch(_pack_u64s([1, 2, 3]))
        good_f0 = bytearray(enc.emit_frame())
        bad_magic = bytearray(good_f0)
        bad_magic[0] ^= 0xFF
        with pytest.raises(ocelot.OcelotError):
            dec.ingest_frame(bad_magic)


def test_sync_mt_zero_alloc_reset_interruption_and_fork_isolation() -> None:
    gc.collect()
    base_bytes = _py_mt.live_arena_bytes()
    base_workers = _py_mt.live_worker_count()
    exp_disp = 0 if sys.platform == "win32" else 1

    cfg = ocelot.SyncConfig(
        key_bytes=8,
        max_keys=0,
        max_diff=64,
        mtu_bytes=1408,
        session_id=b"\x77" * 16,
    )

    # Thread bounds: 1..8 valid, 0 or 9 rejected with OCELOT_INVALID_INPUT
    for bad_thr in (0, 9, 1024):
        with pytest.raises(ocelot.OcelotError) as ei_bt:
            ocelot.SyncMtScratch(cfg, bad_thr)
        assert ei_bt.value.code == ocelot._ffi.OCELOT_INVALID_INPUT

    big_keys = memoryview(_pack_u64s([((i + 1) * 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF for i in range(16384)]))
    rem_extra = _pack_u64s([0xDEAD1001, 0xDEAD1002, 0xDEAD1003])
    loc_extra = _pack_u64s([0xBEEF2001, 0xBEEF2002])
    frame_buf = bytearray(cfg.frame_bytes_bound())
    rem_out = bytearray(8 * 8)
    loc_out = bytearray(8 * 8)

    with (
        ocelot.SyncEncoder(cfg) as enc_1t,
        ocelot.SyncEncoder(cfg) as enc_mt,
        ocelot.SyncDecoder(cfg) as dec_mt,
        ocelot.SyncMtScratch.for_bidirectional(cfg, 4) as scr4,
    ):
        # Byte-for-byte 1T vs 4T frame identity
        enc_1t.ingest_batch(big_keys)
        enc_1t.ingest_batch(rem_extra)
        enc_mt.ingest_batch_mt_with_scratch(big_keys, 4, scr4)
        enc_mt.ingest_batch(rem_extra)
        assert enc_1t.emit_frame() == enc_mt.emit_frame()

        # Warm PEP 659 bytecode specialization on reusable hot-path buffers
        for _ in range(4):
            enc_mt.reset(None)
            dec_mt.reset(None)
            enc_mt.ingest_batch_mt_with_scratch(big_keys, 4, scr4)
            enc_mt.ingest_batch(rem_extra)
            dec_mt.ingest_local_batch_mt_with_scratch(big_keys, 4, scr4)
            dec_mt.ingest_local_batch(loc_extra)
            for _step in range(32):
                n = enc_mt.emit_frame_into(frame_buf)
                dec_mt.ingest_frame(memoryview(frame_buf)[:n])
                if dec_mt.decode_mt_with_scratch(4, scr4) == ocelot.DecodeProgress.SOLVED:
                    break
            dec_mt.extract_diff_into(rem_out[:24], loc_out[:16])

        # Verify native parallel dispatch count increases across MT ingest
        enc_mt.reset(None)
        dec_mt.reset(None)
        d0 = _py_mt.total_mt_dispatches()
        enc_mt.ingest_batch_mt_with_scratch(big_keys, 4, scr4)
        dec_mt.ingest_local_batch_mt_with_scratch(big_keys, 4, scr4)
        d1 = _py_mt.total_mt_dispatches()
        assert d1 >= d0 + 2 * exp_disp

        # Exact 0 B tracemalloc measurement on warmed PEP 659 call sites (MT ingest + extract_diff_into)!
        def _hot_mt_ingest() -> None:
            enc_mt.ingest_batch_mt_with_scratch(big_keys, 4, scr4)
            dec_mt.ingest_local_batch_mt_with_scratch(big_keys, 4, scr4)

        for _ in range(6):
            enc_mt.reset(None)
            dec_mt.reset(None)
            _hot_mt_ingest()
        enc_mt.reset(None)
        dec_mt.reset(None)
        gc.collect()
        tracemalloc.start()
        _hot_mt_ingest()
        cur_hot, peak_hot = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert cur_hot == 0 and peak_hot == 0, f"sync hot-path MT ingest alloc: cur={cur_hot} peak={peak_hot}"

        enc_mt.reset(None)
        dec_mt.reset(None)
        enc_mt.ingest_batch_mt(big_keys, 4)
        enc_mt.ingest_batch(rem_extra)
        dec_mt.ingest_local_batch_mt(big_keys, 4)
        dec_mt.ingest_local_batch(loc_extra)
        solved = False
        for _ in range(32):
            n = enc_mt.emit_frame_into(frame_buf)
            dec_mt.ingest_frame(memoryview(frame_buf)[:n])
            if dec_mt.decode_mt(4) == ocelot.DecodeProgress.SOLVED:
                solved = True
                break
        assert solved
        mv_rem24 = memoryview(rem_out)[:24]
        mv_loc16 = memoryview(loc_out)[:16]

        def _hot_extract() -> None:
            dec_mt.extract_diff_into(mv_rem24, mv_loc16)

        for _ in range(6):
            _hot_extract()
        gc.collect()
        tracemalloc.start()
        _hot_extract()
        cur_ex, peak_ex = tracemalloc.get_traced_memory()
        tracemalloc.stop()
        assert cur_ex == 0 and peak_ex == 0, f"extract_diff_into alloc: cur={cur_ex} peak={peak_ex}"

    # Interrupted post-native exec_sync_reset leaves handle poisoned & uncorrupted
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

    for rst_arg in (None, cfg):
        dec_rst = ocelot.SyncDecoder(cfg)
        rn = dec_rst._native
        proxy = _InterruptPostNativeResetProxy(rn)
        dec_rst._native = proxy
        try:
            with pytest.raises(KeyboardInterrupt, match="immediate-post-native-exec_sync_reset"):
                dec_rst.reset(rst_arg)
        finally:
            dec_rst._native = rn
        assert proxy.captured is not None
        cap_st, _cap_nh, cap_ep = proxy.captured
        assert cap_st == ocelot._ffi.OCELOT_OK and cap_ep > 0
        assert rn.is_poisoned is True
        assert dec_rst._cfg is None
        with pytest.raises(ocelot.OcelotError) as ei_poison:
            dec_rst.diff_counts()
        assert ei_poison.value.code == ocelot._ffi.OCELOT_BAD_STATE
        dec_rst.close()

    # POSIX fork() isolation (SC1-P1-03): inherited SyncEncoder, SyncDecoder, and SyncMtScratch MUST be rejected in child while fresh child handles succeed and close() remains safe!
    if hasattr(os, "fork"):
        parent_enc = ocelot.SyncEncoder(cfg)
        parent_dec = ocelot.SyncDecoder(cfg)
        parent_scr = ocelot.SyncMtScratch.for_bidirectional(cfg, 4)
        parent_enc.reserve_mt_scratch(4)
        parent_enc.ingest_batch_mt(big_keys, 4)
        pid = os.fork()
        if pid == 0:
            code = 0
            try:
                child_enc = ocelot.SyncEncoder(cfg)
                child_enc.ingest_batch_mt(big_keys[:1024], 2)
                _ = child_enc.emit_frame()

                # Inherited handles and scratch MUST reject operational calls and reset with OCELOT_BAD_STATE
                for fn in (
                    lambda: parent_enc.emit_frame(),
                    lambda: parent_enc.ingest_batch(b"\x00" * 8),
                    lambda: parent_enc.reset(cfg),
                    lambda: parent_dec.diff_counts(),
                    lambda: parent_dec.reset(cfg),
                    lambda: parent_scr.max_threads,
                    lambda: child_enc.ingest_batch_mt_with_scratch(big_keys[:64], 2, parent_scr),
                ):
                    try:
                        fn()
                        code = 21
                        break
                    except ocelot.OcelotError as oe:
                        if oe.code != ocelot._ffi.OCELOT_BAD_STATE:
                            code = 22
                            break

                child_enc.close()
                parent_enc.close()
                parent_dec.close()
                parent_scr.close()
            except BaseException:
                code = 17
            os._exit(code)
        _, status = os.waitpid(pid, 0)
        parent_scr.close()
        parent_dec.close()
        parent_enc.close()
        assert os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0

    gc.collect()
    assert _py_mt.live_worker_count() == base_workers
    assert _py_mt.live_arena_bytes() == base_bytes



def _run_r5_reset_conversion_deadlock_cases() -> None:
    """R4-S2A-P1-01 / R5-S2A-P2-01: Subprocess-isolated deadlock regression suite for explicit
    reset(cfg) configuration conversion callbacks across both merge directions on SyncEncoder
    and StreamEncoder, plus reciprocal SyncDecoder and StreamDecoder reset(cfg) callbacks."""

    def _req_dl(cond: bool, msg: str) -> None:
        if not cond:
            raise AssertionError(msg)

    def _abort_if_alive(threads, msg: str) -> None:
        if any(t.is_alive() for t in threads):
            sys.stderr.write(f"DEADLOCK: {msg}\n")
            sys.stderr.flush()
            os._exit(99)

    class _CallbackBytes16:
        def __init__(self, raw16: bytes, fn) -> None:
            self._raw = raw16
            self._fn = fn

        def __bytes__(self) -> bytes:
            self._fn()
            return self._raw

    cfg_rst_spin = ocelot.SyncConfig(
        key_bytes=8, max_keys=0, max_diff=32, mtu_bytes=192, session_id=b"\x7A" * 16
    )
    k_rst = b"".join(struct.pack("<Q", 0xABC000 + i) for i in range(8))

    # (a) SyncEncoder.reset(cfg) + merge_partial in BOTH merge directions across BOTH handle address orders!
    with ocelot.SyncEncoder(cfg_rst_spin) as sy_x, ocelot.SyncEncoder(cfg_rst_spin) as sy_y:
        sy_x.ingest_batch(k_rst[:8])
        sy_y.ingest_batch(k_rst[8:16])
        for rst_target, peer_h in ((sy_x, sy_y), (sy_y, sy_x)):
            for merge_dir in ("peer_into_rst", "rst_into_peer"):
                bar_m = threading.Barrier(2, timeout=2.0)
                errs_m = []

                def _on_sid_bytes():
                    bar_m.wait()
                    peer_h.ingest_batch(k_rst[:8])

                cb_cfg = ocelot.SyncConfig(
                    key_bytes=8,
                    max_keys=0,
                    max_diff=32,
                    mtu_bytes=192,
                    session_id=_CallbackBytes16(b"\x7A" * 16, _on_sid_bytes),
                )

                def _t_rst():
                    try:
                        rst_target.reset(cb_cfg)
                    except Exception as ex_r:
                        errs_m.append(("rst", ex_r))

                def _t_mrg():
                    try:
                        bar_m.wait()
                        if merge_dir == "peer_into_rst":
                            rst_target.merge_partial(peer_h)
                        else:
                            peer_h.merge_partial(rst_target)
                    except Exception as ex_m:
                        errs_m.append(("mrg", ex_m))

                tr_m = threading.Thread(target=_t_rst)
                tm_m = threading.Thread(target=_t_mrg)
                tr_m.start()
                tm_m.start()
                tr_m.join(timeout=2.0)
                tm_m.join(timeout=2.0)
                _abort_if_alive((tr_m, tm_m), f"SyncEncoder reset(cfg)+merge_partial deadlocked ({merge_dir})")
                _req_dl(not errs_m, f"SyncEncoder reset(cfg)+merge_partial error ({merge_dir}): {errs_m!r}")

    # (b) StreamEncoder.reset(cfg) + merge_partial in BOTH merge directions across BOTH id() orders!
    st_cfg_base = ocelot.StreamConfig(
        profile=ocelot.StreamProfile.PAIR3_21B,
        key_bytes=8,
        max_keys=0,
        max_cells=64,
        max_diff=16,
        session_id=b"\x5C" * 16,
    )
    with ocelot.StreamEncoder(st_cfg_base) as st_x, ocelot.StreamEncoder(st_cfg_base) as st_y:
        for rst_target, peer_h in ((st_x, st_y), (st_y, st_x)):
            for merge_dir in ("peer_into_rst", "rst_into_peer"):
                bar_sm = threading.Barrier(2, timeout=2.0)
                errs_sm = []

                def _on_st_sid_bytes():
                    bar_sm.wait()
                    peer_h.ingest_batch(k_rst[:8])

                st_cb_cfg = ocelot.StreamConfig(
                    profile=ocelot.StreamProfile.PAIR3_21B,
                    key_bytes=8,
                    max_keys=0,
                    max_cells=64,
                    max_diff=16,
                    session_id=_CallbackBytes16(b"\x5C" * 16, _on_st_sid_bytes),
                )

                def _t_st_rst():
                    try:
                        rst_target.reset(st_cb_cfg, keep_keys=False)
                    except Exception as ex_r:
                        errs_sm.append(("rst", ex_r))

                def _t_st_mrg():
                    try:
                        bar_sm.wait()
                        if merge_dir == "peer_into_rst":
                            rst_target.merge_partial(peer_h)
                        else:
                            peer_h.merge_partial(rst_target)
                    except Exception as ex_m:
                        errs_sm.append(("mrg", ex_m))

                tr_sm = threading.Thread(target=_t_st_rst)
                tm_sm = threading.Thread(target=_t_st_mrg)
                tr_sm.start()
                tm_sm.start()
                tr_sm.join(timeout=2.0)
                tm_sm.join(timeout=2.0)
                _abort_if_alive((tr_sm, tm_sm), f"StreamEncoder reset(cfg)+merge_partial deadlocked ({merge_dir})")
                _req_dl(not errs_sm, f"StreamEncoder reset(cfg)+merge_partial error ({merge_dir}): {errs_sm!r}")

    # (c) Reciprocal SyncDecoder.reset(cfg) & reciprocal StreamDecoder.reset(cfg) conversion callbacks invoking peer ingestion!
    with ocelot.SyncDecoder(cfg_rst_spin) as syd_1, ocelot.SyncDecoder(cfg_rst_spin) as syd_2:
        bar_dc = threading.Barrier(2, timeout=2.0)
        errs_dc = []

        def _cb_d1():
            bar_dc.wait()
            syd_2.ingest_local_batch(k_rst[:8])

        def _cb_d2():
            bar_dc.wait()
            syd_1.ingest_local_batch(k_rst[8:16])

        dcfg_1 = ocelot.SyncConfig(
            key_bytes=8,
            max_keys=0,
            max_diff=32,
            mtu_bytes=192,
            session_id=_CallbackBytes16(b"\x7A" * 16, _cb_d1),
        )
        dcfg_2 = ocelot.SyncConfig(
            key_bytes=8,
            max_keys=0,
            max_diff=32,
            mtu_bytes=192,
            session_id=_CallbackBytes16(b"\x7A" * 16, _cb_d2),
        )

        def _run_d(dec_h, dc_cfg):
            try:
                dec_h.reset(dc_cfg)
            except Exception as ex_d:
                errs_dc.append(ex_d)

        td1 = threading.Thread(target=_run_d, args=(syd_1, dcfg_1))
        td2 = threading.Thread(target=_run_d, args=(syd_2, dcfg_2))
        td1.start()
        td2.start()
        td1.join(timeout=2.0)
        td2.join(timeout=2.0)
        _abort_if_alive((td1, td2), "Reciprocal SyncDecoder.reset(cfg) deadlocked")
        _req_dl(not errs_dc, f"Reciprocal SyncDecoder.reset(cfg) failed: {errs_dc!r}")

    with ocelot.StreamDecoder(st_cfg_base) as std_1, ocelot.StreamDecoder(st_cfg_base) as std_2:
        bar_sdc = threading.Barrier(2, timeout=2.0)
        errs_sdc = []
        scfg_1 = ocelot.StreamConfig(
            profile=ocelot.StreamProfile.PAIR3_21B,
            key_bytes=8,
            max_keys=0,
            max_cells=64,
            max_diff=16,
            session_id=_CallbackBytes16(
                b"\x5C" * 16, lambda: (bar_sdc.wait(), std_2.ingest_local_batch(k_rst[:8]))
            ),
        )
        scfg_2 = ocelot.StreamConfig(
            profile=ocelot.StreamProfile.PAIR3_21B,
            key_bytes=8,
            max_keys=0,
            max_cells=64,
            max_diff=16,
            session_id=_CallbackBytes16(
                b"\x5C" * 16, lambda: (bar_sdc.wait(), std_1.ingest_local_batch(k_rst[8:16]))
            ),
        )

        def _run_sd(dec_h, dc_cfg):
            try:
                dec_h.reset(dc_cfg, keep_keys=False)
            except Exception as ex_sd:
                errs_sdc.append(ex_sd)

        tsd1 = threading.Thread(target=_run_sd, args=(std_1, scfg_1))
        tsd2 = threading.Thread(target=_run_sd, args=(std_2, scfg_2))
        tsd1.start()
        tsd2.start()
        tsd1.join(timeout=2.0)
        tsd2.join(timeout=2.0)
        _abort_if_alive((tsd1, tsd2), "Reciprocal StreamDecoder.reset(cfg) deadlocked")
        _req_dl(not errs_sdc, f"Reciprocal StreamDecoder.reset(cfg) failed: {errs_sdc!r}")


def test_sync_r2_callback_abi_reentrancy_contiguous_ssse3_and_4lang_kats() -> None:
    if os.environ.get("OCELOT_ONLY_R5_RESET_CONV_DEADLOCK") == "1":
        _run_r5_reset_conversion_deadlock_cases()
        return

    import platform
    import struct
    import ctypes
    from pathlib import Path
    from ocelot import _ffi

    # SC1-P2-02: Restored _ffi constants, continuation header layout (16B), and C-aligned SyncConfig() defaults
    assert ctypes.sizeof(_ffi.OcelotStreamWireContHeaderC) == 16
    assert _ffi.OCELOT_SYNC_WIRE_MAJOR == 1
    assert _ffi.OCELOT_SYNC_WIRE_MINOR == 0
    assert _ffi.OCELOT_SYNC_VTC_BYTES == 16
    assert _ffi.OCELOT_SYNC_MAX_DIFF == 100000
    def_py = ocelot.SyncConfig()
    raw_c = _ffi.OcelotSyncConfigC()
    assert _ffi.lib.ocelot_sync_config_init(ctypes.byref(raw_c), ctypes.sizeof(raw_c)) == 0
    assert def_py.key_bytes == raw_c.key_bytes == 8
    assert def_py.max_keys == raw_c.max_keys == 0
    assert def_py.max_diff == raw_c.max_diff == 1024

    # SC1-P0-02: Direct ctypes THREAD_FN_TYPE callback ABI test across sync & stream MT C99 entry points
    cb_calls = []

    @_ffi.THREAD_FN_TYPE
    def _direct_pool_cb(pool_ctx, num_threads, task_fn, task_ctx):
        cb_calls.append((pool_ctx, int(num_threads), bool(task_fn), int(task_ctx or 0)))
        for tid in range(num_threads):
            task_fn(task_ctx, tid, num_threads)

    sc_raw = ocelot.SyncConfig(key_bytes=8, max_keys=0, max_diff=32, session_id=b"\x31" * 16)._to_c()
    ews, dws, emt, dmt, fb = (ctypes.c_size_t() for _ in range(5))
    assert _ffi.lib.ocelot_sync_encoder_workspace_bytes(ctypes.byref(sc_raw), ctypes.byref(ews)) == 0
    assert _ffi.lib.ocelot_sync_decoder_workspace_bytes(ctypes.byref(sc_raw), ctypes.byref(dws)) == 0
    assert _ffi.lib.ocelot_sync_encoder_mt_scratch_bytes(ctypes.byref(sc_raw), 2, ctypes.byref(emt)) == 0
    assert _ffi.lib.ocelot_sync_decoder_mt_scratch_bytes(ctypes.byref(sc_raw), 2, ctypes.byref(dmt)) == 0
    assert _ffi.lib.ocelot_sync_frame_bytes_bound(ctypes.byref(sc_raw), ctypes.byref(fb)) == 0

    ea = (ctypes.c_uint8 * (ews.value + 64))()
    da = (ctypes.c_uint8 * (dws.value + 64))()
    esa = (ctypes.c_uint8 * (emt.value + 64))()
    dsa = (ctypes.c_uint8 * (dmt.value + 64))()
    enc_p, dec_p = ctypes.c_void_p(), ctypes.c_void_p()
    assert _ffi.lib.ocelot_sync_encoder_init(ctypes.byref(sc_raw), (ctypes.addressof(ea) + 63) & ~63, ews.value, ctypes.byref(enc_p)) == 0
    assert _ffi.lib.ocelot_sync_decoder_init(ctypes.byref(sc_raw), (ctypes.addressof(da) + 63) & ~63, dws.value, ctypes.byref(dec_p)) == 0

    k_rem = (ctypes.c_uint8 * 24)(*(_pack_u64s([101, 202, 303])))
    k_loc = (ctypes.c_uint8 * 16)(*(_pack_u64s([101, 404])))
    assert _ffi.lib.ocelot_sync_encoder_ingest_batch_mt(
        enc_p, k_rem, 3, 2, _direct_pool_cb, 0xCAFE, (ctypes.addressof(esa) + 63) & ~63, emt.value
    ) == 0
    assert _ffi.lib.ocelot_sync_decoder_ingest_local_batch_mt(
        dec_p, k_loc, 2, 2, _direct_pool_cb, 0xBEEF, (ctypes.addressof(dsa) + 63) & ~63, dmt.value
    ) == 0
    f_arr = (ctypes.c_uint8 * fb.value)()
    f_len = ctypes.c_size_t()
    assert _ffi.lib.ocelot_sync_encoder_emit_frame(enc_p, f_arr, fb.value, ctypes.byref(f_len)) == 0
    assert _ffi.lib.ocelot_sync_decoder_ingest_frame(dec_p, f_arr, f_len.value) == 0
    assert _ffi.lib.ocelot_sync_decoder_decode_mt(
        dec_p, None, 0, 2, _direct_pool_cb, 0x1234, (ctypes.addressof(dsa) + 63) & ~63, dmt.value
    ) == 0
    assert len(cb_calls) >= 2 and all(nt == 2 and tf and tctx > 0xFFFF for _, nt, tf, tctx in cb_calls)

    # SC1-P1-04: Non-contiguous strided views MUST raise BufferError (zero native malloc+copy fallback!)
    raw_contig = bytearray(_pack_u64s(list(range(1, 33))))
    strided_ro = memoryview(raw_contig)[::2]
    assert not strided_ro.c_contiguous
    cfg_b = ocelot.SyncConfig(
        key_bytes=8,
        max_keys=64,
        max_diff=32,
        flags=ocelot.OCELOT_SYNC_FLAG_BORROW_SORTED,
        session_id=b"\x52" * 16,
    )
    with ocelot.SyncEncoder(cfg_b) as eb, ocelot.SyncDecoder(cfg_b) as db:
        with pytest.raises(BufferError):
            eb.ingest_batch(strided_ro)
        with pytest.raises(BufferError):
            eb.ingest_batch_mt(strided_ro, 2)
        with pytest.raises(BufferError):
            db.ingest_local_batch(strided_ro)
        with pytest.raises(BufferError):
            db.ingest_local_batch_mt(strided_ro, 2)
        eb.ingest_batch(raw_contig[:64])
        db.ingest_local_batch(raw_contig[:64])
        frm = eb.emit_frame()
        with pytest.raises(BufferError):
            db.ingest_frame(memoryview(frm)[::2])
        db.ingest_frame(frm)
        with pytest.raises(BufferError):
            db.decode(strided_ro)
        with pytest.raises(BufferError):
            db.decode_mt(2, strided_ro)

    # SC1-P1-02: Buffer exporter __buffer__ and __release_buffer__ reentrancy guards (works under -O too!)
    if sys.version_info >= (3, 12):
        class _ReentrantExporter:
            def __init__(self, payload: bytearray, on_get=None, on_rel=None):
                self._buf = payload
                self._on_get = on_get
                self._on_rel = on_rel
                self.get_err = None
                self.rel_err = None

            def __buffer__(self, flags: int) -> memoryview:
                if self._on_get is not None:
                    try:
                        self._on_get()
                    except BaseException as exc:
                        self.get_err = exc
                return memoryview(self._buf)

            def __release_buffer__(self, view: memoryview) -> None:
                if self._on_rel is not None:
                    try:
                        self._on_rel()
                    except BaseException as exc:
                        self.rel_err = exc

        with ocelot.SyncEncoder(cfg_b) as re_enc, ocelot.SyncDecoder(cfg_b) as re_dec:
            k64 = bytearray(raw_contig[:64])
            re_enc.ingest_batch(k64)
            re_dec.ingest_local_batch(k64)

            # Nested emit_frame during outer emit_frame_into (__buffer__ & __release_buffer__) MUST fail closed with BAD_STATE
            f_out = bytearray(cfg_b.frame_bytes_bound())
            exp_emit = _ReentrantExporter(
                f_out,
                on_get=lambda: re_enc.emit_frame(),
                on_rel=lambda: re_enc.reset(None),
            )
            n_emitted = re_enc.emit_frame_into(exp_emit)
            assert n_emitted > 0
            assert isinstance(exp_emit.get_err, ocelot.OcelotError) and exp_emit.get_err.code == _ffi.OCELOT_BAD_STATE
            assert isinstance(exp_emit.rel_err, ocelot.OcelotError) and exp_emit.rel_err.code == _ffi.OCELOT_BAD_STATE

            # Decoder reset from __release_buffer__ during decode() MUST fail closed and leave SOLVED state intact!
            re_dec.ingest_frame(memoryview(f_out)[:n_emitted])
            exp_dec = _ReentrantExporter(
                k64,
                on_get=lambda: re_dec.diff_counts(),
                on_rel=lambda: re_dec.reset(None),
            )
            assert re_dec.decode(exp_dec) == ocelot.DecodeProgress.SOLVED
            assert isinstance(exp_dec.get_err, ocelot.OcelotError) and exp_dec.get_err.code == _ffi.OCELOT_BAD_STATE
            assert isinstance(exp_dec.rel_err, ocelot.OcelotError) and exp_dec.rel_err.code == _ffi.OCELOT_BAD_STATE
            assert re_dec.diff_counts() == (0, 0)

        # R2-SC1-P1-02: Reentrant close() in BOTH __buffer__ and __release_buffer__ on SyncEncoder and SyncDecoder
        def _req(cond: bool, msg: str) -> None:
            if not cond:
                raise AssertionError(msg)

        with ocelot.SyncEncoder(cfg_b) as ce_enc, ocelot.SyncDecoder(cfg_b) as ce_dec:
            k64c = bytearray(raw_contig[:64])
            ce_enc.ingest_batch(k64c)
            ce_dec.ingest_local_batch(k64c)

            f_buf_c = bytearray(cfg_b.frame_bytes_bound())
            exp_enc_cls = _ReentrantExporter(
                f_buf_c,
                on_get=lambda: ce_enc.close(),
                on_rel=lambda: ce_enc.close(),
            )
            n_c = ce_enc.emit_frame_into(exp_enc_cls)
            _req(n_c == cfg_b.frame_bytes_bound(), f"unexpected emitted bytes: {n_c}")
            _req(
                isinstance(exp_enc_cls.get_err, ocelot.OcelotError)
                and exp_enc_cls.get_err.code == _ffi.OCELOT_BAD_STATE,
                f"encoder __buffer__ close() not rejected: {exp_enc_cls.get_err!r}",
            )
            _req(
                isinstance(exp_enc_cls.rel_err, ocelot.OcelotError)
                and exp_enc_cls.rel_err.code == _ffi.OCELOT_BAD_STATE,
                f"encoder __release_buffer__ close() not rejected: {exp_enc_cls.rel_err!r}",
            )
            _req(not ce_enc._native.is_closed, "encoder unexpectedly closed during active operation")
            f2_c = ce_enc.emit_frame()
            _req(len(f2_c) == cfg_b.frame_bytes_bound(), "encoder unusable after rejected reentrant close()")

            ce_dec.ingest_frame(memoryview(f_buf_c)[:n_c])
            exp_dec_cls = _ReentrantExporter(
                k64c,
                on_get=lambda: ce_dec.close(),
                on_rel=lambda: ce_dec.close(),
            )
            prog_c = ce_dec.decode(exp_dec_cls)
            _req(prog_c == ocelot.DecodeProgress.SOLVED, f"unexpected decode status: {prog_c!r}")
            _req(
                isinstance(exp_dec_cls.get_err, ocelot.OcelotError)
                and exp_dec_cls.get_err.code == _ffi.OCELOT_BAD_STATE,
                f"decoder __buffer__ close() not rejected: {exp_dec_cls.get_err!r}",
            )
            _req(
                isinstance(exp_dec_cls.rel_err, ocelot.OcelotError)
                and exp_dec_cls.rel_err.code == _ffi.OCELOT_BAD_STATE,
                f"decoder __release_buffer__ close() not rejected: {exp_dec_cls.rel_err!r}",
            )
            _req(not ce_dec._native.is_closed, "decoder unexpectedly closed during active operation")
            _req(ce_dec.diff_counts() == (0, 0), "immediate diff_counts() failed after rejected reentrant close()")

        # R2-SC1-P1-01 (a): Reciprocal merge_partial() across two concurrent __buffer__ callbacks MUST never deadlock
        with ocelot.SyncEncoder(cfg_b) as m_enc1, ocelot.SyncEncoder(cfg_b) as m_enc2, ocelot.SyncDecoder(cfg_b) as m_dec:
            bar = threading.Barrier(2, timeout=2.0)
            k_left = bytearray(raw_contig[:32])
            k_right = bytearray(raw_contig[32:64])
            m_errs = [None, None]
            t_errs = []

            def _mk_recip_on_get(idx: int, me_enc: ocelot.SyncEncoder, peer_enc: ocelot.SyncEncoder):
                def _cb():
                    bar.wait()
                    try:
                        me_enc.merge_partial(peer_enc)
                    except BaseException as exc:
                        m_errs[idx] = exc
                return _cb

            exp_m1 = _ReentrantExporter(k_left, on_get=_mk_recip_on_get(0, m_enc1, m_enc2))
            exp_m2 = _ReentrantExporter(k_right, on_get=_mk_recip_on_get(1, m_enc2, m_enc1))

            def _run_ing(enc_obj, exp_obj):
                try:
                    enc_obj.ingest_batch(exp_obj)
                except BaseException as exc:
                    t_errs.append(exc)

            th1 = threading.Thread(target=_run_ing, args=(m_enc1, exp_m1))
            th2 = threading.Thread(target=_run_ing, args=(m_enc2, exp_m2))
            th1.start()
            th2.start()
            th1.join(timeout=2.0)
            th2.join(timeout=2.0)
            _req(not th1.is_alive() and not th2.is_alive(), "reciprocal merge_partial deadlocked across __buffer__")
            _req(t_errs == [], f"unexpected outer ingest errors: {t_errs!r}")
            _req(exp_m1.get_err is None and exp_m2.get_err is None, "unexpected barrier failure in reciprocal __buffer__")
            for idx_e, me_e in enumerate(m_errs):
                _req(
                    isinstance(me_e, ocelot.OcelotError) and me_e.code == _ffi.OCELOT_BAD_STATE,
                    f"reciprocal merge_partial[{idx_e}] expected BAD_STATE, got {me_e!r}",
                )
            # Non-conflicting merge_partial outside callbacks succeeds and produces exact 8-key union
            m_enc1.merge_partial(m_enc2)
            m_dec.ingest_local_batch(b"")
            m_dec.ingest_frame(m_enc1.emit_frame())
            _req(m_dec.decode(b"") == ocelot.DecodeProgress.SOLVED, "merged encoder did not solve")
            _req(m_dec.diff_counts() == (8, 0), f"unexpected merged diff counts: {m_dec.diff_counts()!r}")

        # R2-SC1-P1-01 (b): Bounded cross-thread peer operations during BOTH __buffer__ and __release_buffer__
        with ocelot.SyncEncoder(cfg_b) as p_enc, ocelot.SyncEncoder(cfg_b) as p_aux, ocelot.SyncDecoder(cfg_b) as p_dec:
            k64p = bytearray(raw_contig[:64])

            def _spawn_peer_checks(phase_out: list, ops):
                done_ev = threading.Event()
                captured = []

                def _peer():
                    try:
                        for fn in ops:
                            try:
                                fn()
                                captured.append(None)
                            except BaseException as exc:
                                captured.append(exc)
                    finally:
                        done_ev.set()

                pth = threading.Thread(target=_peer)
                pth.start()
                ok_wait = done_ev.wait(timeout=2.0)
                pth.join(timeout=2.0)
                _req(ok_wait and not pth.is_alive(), "peer sync operation blocked during active buffer callback")
                phase_out.extend(captured)

            enc_get_res, enc_rel_res = [], []
            enc_peer_ops = [
                lambda: p_enc.ingest_batch(b""),
                lambda: p_enc.emit_frame(),
                lambda: p_enc.reset(None),
                lambda: p_enc.merge_partial(p_aux),
                lambda: p_aux.merge_partial(p_enc),
                lambda: p_enc.close(),
            ]
            exp_peer_ing = _ReentrantExporter(
                k64p,
                on_get=lambda: _spawn_peer_checks(enc_get_res, enc_peer_ops),
                on_rel=lambda: _spawn_peer_checks(enc_rel_res, enc_peer_ops),
            )
            # Cold ingest_batch_mt exercises callback protection across probe + warm execution!
            p_enc.ingest_batch_mt(exp_peer_ing, num_threads=2)
            _req(exp_peer_ing.get_err is None and exp_peer_ing.rel_err is None, "peer check failed inside encoder callbacks")
            _req(len(enc_get_res) >= len(enc_peer_ops) and len(enc_rel_res) >= len(enc_peer_ops), "missing peer checks")
            for exc_item in enc_get_res + enc_rel_res:
                _req(
                    isinstance(exc_item, ocelot.OcelotError) and exc_item.code == _ffi.OCELOT_BAD_STATE,
                    f"expected peer BAD_STATE during encoder callback, got {exc_item!r}",
                )

            p_dec.ingest_local_batch(k64p)
            p_dec.ingest_frame(p_enc.emit_frame())
            dec_get_res, dec_rel_res = [], []
            dec_peer_ops = [
                lambda: p_dec.diff_counts(),
                lambda: p_dec.extract_diff(),
                lambda: p_dec.reset(None),
                lambda: p_dec.close(),
            ]
            exp_peer_dec = _ReentrantExporter(
                k64p,
                on_get=lambda: _spawn_peer_checks(dec_get_res, dec_peer_ops),
                on_rel=lambda: _spawn_peer_checks(dec_rel_res, dec_peer_ops),
            )
            _req(p_dec.decode(exp_peer_dec) == ocelot.DecodeProgress.SOLVED, "decoder peer-callback decode failed")
            _req(exp_peer_dec.get_err is None and exp_peer_dec.rel_err is None, "peer check failed inside decoder callbacks")
            for exc_item in dec_get_res + dec_rel_res:
                _req(
                    isinstance(exc_item, ocelot.OcelotError) and exc_item.code == _ffi.OCELOT_BAD_STATE,
                    f"expected peer BAD_STATE during decoder callback, got {exc_item!r}",
                )
            _req(p_dec.diff_counts() == (0, 0), "decoder unusable after peer-callback rejections")

        # R3-SC-P1-01: Reciprocal cross-thread close() during __buffer__ and __release_buffer__ must reject immediately (never deadlock!)
        for close_in_rel in (False, True):
            with ocelot.SyncEncoder(cfg_b) as rc_e1, ocelot.SyncEncoder(cfg_b) as rc_e2:
                bar_rc = threading.Barrier(2, timeout=2.0)
                bar_rc_done = threading.Barrier(2, timeout=2.0)
                rc_errs = [None, None]
                thread_errs = []

                def _make_recip_close_cb(idx, peer_handle):
                    def _cb():
                        bar_rc.wait()
                        try:
                            peer_handle.close()
                            rc_errs[idx] = "UNEXPECTED_OK"
                        except BaseException as exc_rc:
                            rc_errs[idx] = exc_rc
                        finally:
                            bar_rc_done.wait()
                    return _cb

                cb1 = _make_recip_close_cb(0, rc_e2)
                cb2 = _make_recip_close_cb(1, rc_e1)
                exp_rc1 = _ReentrantExporter(b"\x31" * 64, on_get=None if close_in_rel else cb1, on_rel=cb1 if close_in_rel else None)
                exp_rc2 = _ReentrantExporter(b"\x32" * 64, on_get=None if close_in_rel else cb2, on_rel=cb2 if close_in_rel else None)

                def _run_rc(enc_h, exp_h):
                    try:
                        enc_h.ingest_batch(exp_h)
                    except BaseException as exc_t:
                        thread_errs.append(exc_t)

                t1 = threading.Thread(target=_run_rc, args=(rc_e1, exp_rc1))
                t2 = threading.Thread(target=_run_rc, args=(rc_e2, exp_rc2))
                t1.start()
                t2.start()
                t1.join(timeout=2.0)
                t2.join(timeout=2.0)
                _req(not t1.is_alive() and not t2.is_alive(), f"reciprocal close() deadlocked (close_in_rel={close_in_rel})")
                _req(not thread_errs, f"unexpected ingest failure during reciprocal close: {thread_errs!r}")
                _req(exp_rc1.get_err is None and exp_rc1.rel_err is None, "exp_rc1 callback crashed")
                _req(exp_rc2.get_err is None and exp_rc2.rel_err is None, "exp_rc2 callback crashed")
                for got_rc in rc_errs:
                    _req(
                        isinstance(got_rc, ocelot.OcelotError) and got_rc.code == _ffi.OCELOT_BAD_STATE,
                        f"expected BAD_STATE on reciprocal close(), got {got_rc!r}",
                    )
                _req(len(rc_e1.emit_frame()) == rc_e1.frame_bytes_bound, "rc_e1 closed/damaged after rejected reciprocal close")
                _req(len(rc_e2.emit_frame()) == rc_e2.frame_bytes_bound, "rc_e2 closed/damaged after rejected reciprocal close")

        # R3-SC-P1-02: Concurrent reset() publication must serialize cleanly with encoder ingest, merge_partial, and decoder ingest (0 spurious BAD_STATE!)
        cfg_rst = ocelot.SyncConfig(key_bytes=8, max_keys=128, max_diff=32, mtu_bytes=192, session_id=b"\x7A" * 16)
        k_rst = b"".join(struct.pack("<Q", 0xABC000 + i) for i in range(8))
        if hasattr(_py_mt, "_arm_test_pause"):
            with ocelot.SyncEncoder(cfg_rst) as pe, ocelot.SyncEncoder(cfg_rst) as paux, ocelot.SyncDecoder(cfg_rst) as pd:
                paux.ingest_batch(k_rst[:16])
                for target_kind in ("enc", "dec"):
                    op_errs = []
                    rst_errs = []
                    _py_mt._arm_test_pause(11)
                    try:
                        def _do_rst():
                            try:
                                if target_kind == "enc":
                                    pe.reset(cfg_rst)
                                else:
                                    pd.reset(cfg_rst)
                            except BaseException as exc_r:
                                rst_errs.append(exc_r)

                        tr = threading.Thread(target=_do_rst)
                        tr.start()
                        _req(_py_mt._wait_test_pause_hit(2000), f"PY_MT_PAUSE_EXEC_RESET not hit for {target_kind}")

                        def _wrap_w(w_fn):
                            def _run():
                                try:
                                    w_fn()
                                except BaseException as exc_w:
                                    op_errs.append(exc_w)
                            return _run

                        if target_kind == "enc":
                            w_threads = [
                                threading.Thread(target=_wrap_w(lambda: pe.ingest_batch(k_rst[:16]))),
                                threading.Thread(target=_wrap_w(lambda: pe.merge_partial(paux))),
                            ]
                        else:
                            w_threads = [
                                threading.Thread(target=_wrap_w(lambda: pd.ingest_local_batch(k_rst[:16]))),
                            ]
                        for wt in w_threads:
                            wt.start()
                        time.sleep(0.02)
                        _py_mt._release_test_pause()
                        tr.join(timeout=2.0)
                        for wt in w_threads:
                            wt.join(timeout=2.0)
                        _req(not tr.is_alive() and all(not wt.is_alive() for wt in w_threads), "paused reset/workers hung")
                        _req(not rst_errs and not op_errs, f"concurrent operation during paused {target_kind}.reset() failed: rst={rst_errs!r} op={op_errs!r}")
                    finally:
                        _py_mt._release_test_pause()

        cfg_rst_spin = ocelot.SyncConfig(key_bytes=8, max_keys=0, max_diff=32, mtu_bytes=192, session_id=b"\x7A" * 16)
        with ocelot.SyncEncoder(cfg_rst_spin) as se_r, ocelot.SyncEncoder(cfg_rst_spin) as sa_r, ocelot.SyncDecoder(cfg_rst_spin) as sd_r:
            sa_r.ingest_batch(k_rst[:8])
            stress_errs = []
            stop_ev = threading.Event()

            def _rst_loop():
                try:
                    for _ in range(64):
                        se_r.reset(cfg_rst_spin)
                        sd_r.reset(cfg_rst_spin)
                except BaseException as exc_rl:
                    stress_errs.append(("reset", exc_rl))
                finally:
                    stop_ev.set()

            def _enc_ing_loop():
                try:
                    while not stop_ev.is_set():
                        se_r.ingest_batch(k_rst[:8])
                except BaseException as exc_ei:
                    stress_errs.append(("enc_ingest", exc_ei))

            def _enc_mrg_loop():
                try:
                    while not stop_ev.is_set():
                        se_r.merge_partial(sa_r)
                except BaseException as exc_em:
                    stress_errs.append(("enc_merge", exc_em))

            def _dec_ing_loop():
                try:
                    while not stop_ev.is_set():
                        sd_r.ingest_local_batch(k_rst[:8])
                except BaseException as exc_di:
                    stress_errs.append(("dec_ingest", exc_di))

            st_threads = [
                threading.Thread(target=_rst_loop),
                threading.Thread(target=_enc_ing_loop),
                threading.Thread(target=_enc_mrg_loop),
                threading.Thread(target=_dec_ing_loop),
            ]
            for st_t in st_threads:
                st_t.start()
            for st_t in st_threads:
                st_t.join(timeout=5.0)
            _req(all(not st_t.is_alive() for st_t in st_threads), "concurrent reset stress threads hung")
            _req(not stress_errs, f"spurious errors during concurrent valid reset stress: {stress_errs!r}")

    # R4-S2A-P1-01 / R5-S2A-P2-01: Run explicit reset(cfg) conversion callback deadlock regressions
    # inside a timeout-bounded subprocess (matching test_ocelot.py:3526-3546) so a lock-order
    # regression cannot hang CI during context-manager cleanup or interpreter thread shutdown.
    active_ocelot_file = Path(ocelot.__file__).resolve()
    active_pkg_root = str(active_ocelot_file.parents[1])
    dl_env = os.environ.copy()
    dl_env["OCELOT_ONLY_R5_RESET_CONV_DEADLOCK"] = "1"
    dl_env["PYTHONPATH"] = active_pkg_root + (
        os.pathsep + dl_env["PYTHONPATH"] if dl_env.get("PYTHONPATH") else ""
    )
    dl_boot = "\n".join([
        "import pathlib, sys",
        "sys.path.insert(0, sys.argv[1])",
        "import ocelot",
        "if pathlib.Path(ocelot.__file__).resolve() != pathlib.Path(sys.argv[2]).resolve():",
        "    raise RuntimeError(f'subprocess resolved wrong ocelot: {ocelot.__file__} != {sys.argv[2]}')",
        "import pytest",
        "raise SystemExit(pytest.main(['-q', '-o', 'addopts=', '-o', 'pythonpath=', sys.argv[3]]))",
    ])
    dl_opt = ["-O"] if not __debug__ else []
    dl_cmd = [
        sys.executable,
        *dl_opt,
        "-B",
        "-c",
        dl_boot,
        active_pkg_root,
        str(active_ocelot_file),
        f"{Path(__file__).resolve()}::test_sync_r2_callback_abi_reentrancy_contiguous_ssse3_and_4lang_kats",
    ]
    try:
        dl_res = subprocess.run(dl_cmd, env=dl_env, capture_output=True, text=True, timeout=30)
    except subprocess.TimeoutExpired as exc_dl_to:
        raise AssertionError(
            f"reset(cfg) conversion deadlock subprocess timed out after {exc_dl_to.timeout}s:\n"
            f"STDOUT:\n{exc_dl_to.stdout}\nSTDERR:\n{exc_dl_to.stderr}"
        ) from exc_dl_to
    if dl_res.returncode != 0:
        raise AssertionError(
            f"reset(cfg) conversion deadlock subprocess failed (rc={dl_res.returncode}):\n"
            f"STDOUT:\n{dl_res.stdout}\nSTDERR:\n{dl_res.stderr}"
        )

    # SC1-P0-01 + R2-SC1-P2-02: Forced SSSE3 sync round-trip when runtime SSSE3 is present, UNSUPPORTED_ISA otherwise
    cfg_s = ocelot.SyncConfig(
        key_bytes=16,
        max_keys=128,
        max_diff=32,
        mtu_bytes=192,
        isa_override=ocelot.Isa.SSSE3,
        session_id=b"\x42" * 16,
    )
    if _py_mt.cpu_has_ssse3():
        with ocelot.SyncEncoder(cfg_s) as es, ocelot.SyncDecoder(cfg_s) as ds:
            rem_s = b"".join(struct.pack("<QQ", 0x1000 + i, 0xAAAABBBBCCCCDDDD) for i in range(20))
            loc_s = rem_s + b"".join(struct.pack("<QQ", 0x9000 + i, 0x5555666677778888) for i in range(5))
            rem_s += b"".join(struct.pack("<QQ", 0x5000 + i, 0x1111222233334444) for i in range(7))
            es.ingest_batch(rem_s)
            ds.ingest_local_batch(loc_s)
            solved_s = False
            for _ in range(16):
                ds.ingest_frame(es.emit_frame())
                if ds.decode() == ocelot.DecodeProgress.SOLVED:
                    solved_s = True
                    break
            assert solved_s and ds.diff_counts() == (7, 5)
    else:
        with pytest.raises(ocelot.OcelotError) as exc_es:
            ocelot.SyncEncoder(cfg_s)
        assert exc_es.value.code == _ffi.OCELOT_UNSUPPORTED_ISA
        with pytest.raises(ocelot.OcelotError) as exc_ds:
            ocelot.SyncDecoder(cfg_s)
        assert exc_ds.value.code == _ffi.OCELOT_UNSUPPORTED_ISA

    # SC1-P1-06: Shared 4-language C99 KAT corpus verification
    kat_path = Path(__file__).resolve().parents[3] / "tests" / "vectors" / "ocsy_4lang_kats.txt"
    pos_cnt = neg_hdr_cnt = neg_dec_cnt = 0
    for raw_line in kat_path.read_text().splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        cols = line.split("\t")
        if cols[0] == "POS":
            kb, mode, g24, max_keys, max_diff, mtu = (int(x) for x in cols[2:8])
            sid = bytes.fromhex(cols[8])
            exp = None if cols[9] == "-" else bytes.fromhex(cols[9])
            rem_k = b"" if cols[10] == "-" else bytes.fromhex(cols[10])
            loc_k = b"" if cols[11] == "-" else bytes.fromhex(cols[11])
            frames_exp = [bytes.fromhex(fh) for fh in cols[12].split(",")]
            exp_rem = b"" if cols[13] == "-" else bytes.fromhex(cols[13])
            exp_loc = b"" if cols[14] == "-" else bytes.fromhex(cols[14])

            fl = (ocelot.OCELOT_SYNC_FLAG_G24 if g24 else 0) | (ocelot.OCELOT_SYNC_FLAG_BORROW_SORTED if mode == 1 else 0)
            cfg_k = ocelot.SyncConfig(
                key_bytes=kb,
                max_keys=max_keys,
                max_diff=max_diff,
                mtu_bytes=mtu,
                flags=fl,
                session_id=sid,
                channel_exporter=exp,
            )
            with ocelot.SyncEncoder(cfg_k) as ek, ocelot.SyncDecoder(cfg_k) as dk:
                ek.ingest_batch(rem_k)
                dk.ingest_local_batch(loc_k)
                prog = ocelot.DecodeProgress.NEED_MORE
                for fi, exp_f in enumerate(frames_exp):
                    got_f = ek.emit_frame()
                    assert got_f == exp_f, f"Python frame {fi} mismatch on {cols[1]}"
                    dk.ingest_frame(exp_f)
                    prog = dk.decode(loc_k if mode == 1 else None)
                    if fi + 1 < len(frames_exp):
                        assert prog == ocelot.DecodeProgress.NEED_MORE
                assert prog == ocelot.DecodeProgress.SOLVED
                diff_res = dk.extract_diff()
                got_r, got_l = diff_res.only_remote, diff_res.only_local
                assert got_r == exp_rem and got_l == exp_loc
            pos_cnt += 1
        elif cols[0] == "NEG_HDR":
            with pytest.raises(ocelot.OcelotError):
                ocelot.SyncWireHeader.decode(bytes.fromhex(cols[2]))
            neg_hdr_cnt += 1
        elif cols[0] == "NEG_DEC":
            kb, mode, g24, max_keys, max_diff, mtu = (int(x) for x in cols[2:8])
            fl = (ocelot.OCELOT_SYNC_FLAG_G24 if g24 else 0) | (ocelot.OCELOT_SYNC_FLAG_BORROW_SORTED if mode == 1 else 0)
            cfg_n = ocelot.SyncConfig(
                key_bytes=kb,
                max_keys=max_keys,
                max_diff=max_diff,
                mtu_bytes=mtu,
                flags=fl,
                session_id=bytes.fromhex(cols[8]),
            )
            raw_f = bytes.fromhex(cols[10])
            with ocelot.SyncDecoder(cfg_n) as dn:
                if cols[9] == "ingest":
                    with pytest.raises(ocelot.OcelotError):
                        dn.ingest_frame(raw_f)
                elif cols[9] == "decode":
                    dn.ingest_frame(raw_f)
                    with pytest.raises(ocelot.OcelotError):
                        dn.decode()
                else:
                    dn.ingest_frame(raw_f)
                    assert dn.decode() != ocelot.DecodeProgress.SOLVED
                    with pytest.raises(ocelot.OcelotError):
                        dn.diff_counts()
            neg_dec_cnt += 1
    assert (pos_cnt, neg_hdr_cnt, neg_dec_cnt) == (18, 6, 4)



@pytest.mark.skipif(
    sys.version_info < (3, 12),
    reason="PEP 688 Python-level __buffer__ protocol requires Python >= 3.12",
)
def test_r5_shared_gil_subinterpreter_ocelot_error_isolation(tmp_path) -> None:
    """R4-S2A-P2-01 / R5-S2A-P1-01 / R5-S2A-P2-02: Verify genuine child subinterpreter import of the
    exact active installed/in-place ocelot package artifact, distinct child OcelotError identity/code,
    and main-interpreter OcelotError identity before and after child destruction."""
    import json
    from pathlib import Path
    from ocelot import _ffi

    if sys.version_info < (3, 12):
        pytest.skip("PEP 688 Python-level __buffer__ protocol requires Python >= 3.12")

    sub_mod = None
    for mod_name in ("_xxsubinterpreters", "_interpreters"):
        try:
            cand = __import__(mod_name)
        except ModuleNotFoundError as exc_mod:
            if exc_mod.name == mod_name:
                continue
            raise
        if hasattr(cand, "create") and hasattr(cand, "run_string") and hasattr(cand, "destroy"):
            sub_mod = cand
            break
    if sub_mod is None:
        pytest.skip("CPython subinterpreter C module (_xxsubinterpreters/_interpreters) unavailable")

    def _is_unsupported_shared_gil_error(exc: Exception) -> bool:
        msg_l = str(exc).lower()
        return any(
            tok in msg_l
            for tok in ("isolated", "legacy", "shared", "not supported", "unsupported")
        )

    def _is_unsupported_subinterp_ctypes_msg(type_hint: str, msg: str) -> bool:
        msg_l = msg.lower()
        is_imp = ("importerror" in type_hint.lower()) or ("importerror" in msg_l)
        return is_imp and any(
            tok in msg_l
            for tok in (
                "does not support loading in subinterpreters",
                "single-phase initialization",
                "multi-phase init",
                "subinterpreter",
            )
        )

    run_failed_types = tuple(
        cls
        for name in ("RunFailedError", "ExecutionFailed")
        for cls in (getattr(sub_mod, name, None),)
        if isinstance(cls, type) and issubclass(cls, Exception)
    )

    sid = None
    try:
        try:
            sid = sub_mod.create(isolated=False)
        except TypeError:
            try:
                sid = sub_mod.create("legacy")
            except TypeError:
                pytest.skip(
                    "CPython subinterpreter API lacks shared-GIL create(isolated=False)/create('legacy')"
                )
            except (ValueError, RuntimeError) as exc_cr:
                if _is_unsupported_shared_gil_error(exc_cr):
                    pytest.skip(f"shared-GIL subinterpreters unsupported by this runtime: {exc_cr}")
                raise
        except (ValueError, RuntimeError) as exc_cr0:
            if _is_unsupported_shared_gil_error(exc_cr0):
                pytest.skip(f"shared-GIL subinterpreters unsupported by this runtime: {exc_cr0}")
            raise

        # Narrowly probe whether stdlib _ctypes supports loading in this subinterpreter configuration;
        # propagate all unexpected interpreter errors!
        try:
            ct_res = sub_mod.run_string(sid, "import _ctypes")
        except run_failed_types as exc_ct:
            if _is_unsupported_subinterp_ctypes_msg(type(exc_ct).__name__, str(exc_ct)):
                pytest.skip(f"stdlib _ctypes unsupported in subinterpreter on this runtime: {exc_ct}")
            raise
        if ct_res is not None:
            ct_type = getattr(getattr(ct_res, "type", None), "__name__", "")
            ct_msg = str(getattr(ct_res, "msg", ct_res))
            if _is_unsupported_subinterp_ctypes_msg(ct_type, ct_msg):
                pytest.skip(f"stdlib _ctypes unsupported in subinterpreter on this runtime: {ct_msg}")
            raise RuntimeError(f"unexpected _ctypes subinterpreter probe failure: {ct_res!r}")

        receipt_file = tmp_path / "subinterp_ocelot_receipt.json"
        parent_ocelot_file = Path(ocelot.__file__).resolve()
        pkg_root = str(parent_ocelot_file.parents[1])
        child_code = f"""
import json
from pathlib import Path
import struct
import sys

if sys.version_info < (3, 12):
    raise RuntimeError("PEP 688 __buffer__ subinterpreter check requires Python >= 3.12")

sys.path.insert(0, {pkg_root!r})
import ocelot as child_ocelot
from ocelot import _ffi

child_ocelot_file = Path(child_ocelot.__file__).resolve()
expected_ocelot_file = Path({str(parent_ocelot_file)!r}).resolve()
if child_ocelot_file != expected_ocelot_file:
    raise RuntimeError(
        f"child resolved wrong ocelot package artifact: {{child_ocelot_file}} != {{expected_ocelot_file}}"
    )

class _ChildExp:
    def __init__(self, raw, cb):
        self._mv = memoryview(raw)
        self._cb = cb
    def __buffer__(self, flags):
        self._cb()
        return self._mv.__buffer__(flags)

cfg = child_ocelot.SyncConfig(key_bytes=8, max_keys=64, max_diff=16, mtu_bytes=192, session_id=b"\\x33" * 16)
keys = b"".join(struct.pack("<Q", 0x900 + i) for i in range(4))
caught = []
with child_ocelot.SyncEncoder(cfg) as enc:
    def _reent():
        try:
            enc.close()
        except Exception as e:
            caught.append((type(e) is child_ocelot.OcelotError, id(type(e)), getattr(e, "code", -999)))
    enc.ingest_batch(_ChildExp(keys, _reent))
if (
    len(caught) != 1
    or not caught[0][0]
    or caught[0][1] != id(child_ocelot.OcelotError)
    or caught[0][2] != _ffi.OCELOT_BAD_STATE
):
    raise RuntimeError(f"child OcelotError mismatch: {{caught!r}}")
with open({str(receipt_file)!r}, "w", encoding="utf-8") as fp:
    json.dump(
        {{
            "err_id": id(child_ocelot.OcelotError),
            "err_code": int(caught[0][2]),
            "ocelot_file": str(child_ocelot_file),
        }},
        fp,
    )
"""
        # Must succeed WITHOUT swallowing exceptions!
        child_res = sub_mod.run_string(sid, child_code)
        if child_res is not None:
            raise AssertionError(f"child subinterpreter execution failed: {child_res!r}")
        if not receipt_file.is_file():
            raise AssertionError("child subinterpreter did not write verification receipt")
        receipt = json.loads(receipt_file.read_text(encoding="utf-8"))
        if Path(receipt["ocelot_file"]).resolve() != parent_ocelot_file:
            raise AssertionError(
                f"parent/child package artifact mismatch: {receipt['ocelot_file']!r} != {str(parent_ocelot_file)!r}"
            )
        child_err_id = int(receipt["err_id"])
        child_err_code = int(receipt["err_code"])
        if child_err_code != _ffi.OCELOT_BAD_STATE:
            raise AssertionError(f"unexpected child error code: {child_err_code}")
        if child_err_id == id(ocelot.OcelotError):
            raise AssertionError("expected distinct OcelotError class object in child subinterpreter")

        # Verify main interpreter while child subinterpreter is STILL alive!
        cfg_m = ocelot.SyncConfig(key_bytes=8, max_keys=64, max_diff=16, mtu_bytes=192, session_id=b"\x44" * 16)
        k_m = b"".join(struct.pack("<Q", 0xA00 + i) for i in range(4))

        class _MainExp:
            def __init__(self, raw, cb):
                self._mv = memoryview(raw)
                self._cb = cb

            def __buffer__(self, flags):
                self._cb()
                return self._mv.__buffer__(flags)

        with ocelot.SyncEncoder(cfg_m) as me1:
            got_live = []

            def _try1():
                try:
                    me1.close()
                except Exception as em:
                    got_live.append((type(em) is ocelot.OcelotError, id(type(em)), getattr(em, "code", -999)))

            me1.ingest_batch(_MainExp(k_m, _try1))
            if got_live != [(True, id(ocelot.OcelotError), _ffi.OCELOT_BAD_STATE)]:
                raise AssertionError(f"main OcelotError corrupted while child alive: {got_live!r}")
    finally:
        if sid is not None:
            sub_mod.destroy(sid)

    # Verify main interpreter AFTER child subinterpreter destruction!
    cfg_m2 = ocelot.SyncConfig(key_bytes=8, max_keys=64, max_diff=16, mtu_bytes=192, session_id=b"\x55" * 16)
    k_m2 = b"".join(struct.pack("<Q", 0xB00 + i) for i in range(4))

    class _MainExp2:
        def __init__(self, raw, cb):
            self._mv = memoryview(raw)
            self._cb = cb

        def __buffer__(self, flags):
            self._cb()
            return self._mv.__buffer__(flags)

    with ocelot.SyncEncoder(cfg_m2) as me2:
        got_after = []

        def _try2():
            try:
                me2.close()
            except Exception as em2:
                got_after.append((type(em2) is ocelot.OcelotError, id(type(em2)), getattr(em2, "code", -999)))

        me2.ingest_batch(_MainExp2(k_m2, _try2))
        if got_after != [(True, id(ocelot.OcelotError), _ffi.OCELOT_BAD_STATE)]:
            raise AssertionError(f"main OcelotError corrupted after child destroy: {got_after!r}")
