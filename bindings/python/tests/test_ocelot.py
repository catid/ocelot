import copy
import gc
import struct
import subprocess
import threading
import tracemalloc
import weakref
import pytest

import ocelot
from ocelot import _py_mt


def _pack_u64s(vals):
    return b"".join(struct.pack("<Q", v) for v in vals)


def test_exact_30_ocelot_1_0_exports_in_shared_library():
    """P1-27: Assert exact 30 @@OCELOT_1.0 versioned exports (never strip version tags)."""
    out = subprocess.check_output(
        ["nm", "-D", "--defined-only", str(ocelot.LIB_PATH)], text=True
    )
    exported = set()
    for line in out.splitlines():
        parts = line.split()
        if len(parts) >= 3 and parts[1] == "T":
            exported.add(parts[2])
    expected = {f"{sym}@@OCELOT_1.0" for sym in ocelot.EXPORTS_30}
    assert exported == expected, f"mismatch: {exported ^ expected}"
    assert len(exported) == 30


def test_diagnostics_defaults_and_wire_header():
    assert ocelot.api_version() == ocelot.OCELOT_API_VERSION
    assert ocelot.workspace_alignment() == 64
    assert ocelot.active_isa(ocelot.Isa.SCALAR) == ocelot.Isa.SCALAR
    assert ocelot.status_string(0) == "OCELOT_OK"
    assert ocelot.recommended_max_diff(10000, 8, ocelot.Profile.PAIR3_21B) > 0

    # P1-25: Default flags must match C ocelot_config_init (OCELOT_FLAG_S3_ESCAPE)
    cfg_default = ocelot.Config(
        profile=ocelot.Profile.PAIR3_21B,
        key_bytes=8,
        max_keys=512,
        max_cells=256,
        max_diff=128,
    )
    assert cfg_default.flags == ocelot.OCELOT_FLAG_S3_ESCAPE

    cfg = ocelot.Config(
        profile=ocelot.Profile.PAIR3_21B,
        key_bytes=8,
        max_keys=512,
        max_cells=256,
        max_diff=128,
        flags=ocelot.OCELOT_FLAG_PINSKETCH_D32,
        session_id=b"\xAB" * 16,
    )
    ew, dw = cfg.pinsketch_workspace_bytes()
    assert ew > 0 and dw > 0

    hdr = ocelot.WireHeader(
        magic=ocelot.OCELOT_WIRE_MAGIC_ANCHOR,
        version_major=1,
        version_minor=0,
        profile=int(ocelot.Profile.PAIR3_21B),
        flags=ocelot.OCELOT_FLAG_PINSKETCH_D32,
        cell_start=0,
        cell_count=16,
        session_id=b"\x11" * 16,
        vtc_sum128=b"\x22" * 16,
    )
    raw = hdr.encode()
    assert len(raw) == 48
    decoded, consumed = ocelot.WireHeader.decode(memoryview(raw))
    assert consumed == 48
    assert decoded == hdr


def test_packet0_mt_scratch_merge_live_ops_and_reset():
    shared = [(0x1000000000000000 + i * 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF for i in range(600)]
    only_a = [0xAAAA000000000001 + i for i in range(6)]
    only_b = [0xBBBB000000000001 + i for i in range(4)]

    a_bytes = bytearray(_pack_u64s(shared + only_a))
    b_bytes = _pack_u64s(shared + only_b)

    cfg = ocelot.Config(
        profile=ocelot.Profile.PAIR3_21B,
        key_bytes=8,
        max_keys=2048,
        max_cells=512,
        max_diff=512,
        flags=ocelot.OCELOT_FLAG_PINSKETCH_D32 | ocelot.OCELOT_FLAG_PRF_AES128_MMO,
        session_id=b"\x42" * 16,
    )

    with ocelot.Encoder(cfg) as e1, ocelot.Encoder(cfg) as e4, ocelot.Decoder(cfg) as dec, ocelot.MtScratch(cfg, 4) as scratch:
        e1.ingest_batch(a_bytes)
        # P1-24 regression: bytearray MUST be immediately resizable (no retained ctypes.cast export cycle)
        orig_len = len(a_bytes)
        a_bytes.extend(b"\x00" * 8)
        del a_bytes[orig_len:]

        # P0-11: caller-owned reusable MtScratch zero-alloc hot path
        e4.ingest_batch_mt_with_scratch(a_bytes, num_threads=4, scratch=scratch)
        tmp = struct.pack("<Q", 0xDEADBEEFCAFEBABE)
        e1.add_key(tmp)
        e1.remove_key(tmp)

        pkt0_1 = e1.emit_packet0()
        pkt0_4 = e4.emit_packet0()
        assert pkt0_1 == pkt0_4

        # Partial merge parity
        half = (len(shared + only_a) // 2) * 8
        with ocelot.Encoder(cfg) as em0, ocelot.Encoder(cfg) as em1:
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
        cfg2 = ocelot.Config(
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
    cfg = ocelot.Config(
        profile=ocelot.Profile.PAIR3_21B,
        key_bytes=8,
        max_keys=64,
        max_cells=64,
        max_diff=32,
        session_id=b"\x71" * 16,
    )
    remote_keys = _pack_u64s([0x101, 0x202, 0x303, 0x404])

    orig_create = _py_mt.pool_create
    monkeypatch.setattr(_py_mt, "pool_create", lambda n, _fa=-1: orig_create(n, 0))

    with ocelot.Encoder(cfg) as enc, ocelot.Decoder(cfg) as dec:
        enc.ingest_batch_mt(remote_keys, num_threads=4)
        assert enc._mt_scratch is not None
        assert _py_mt.pool_stats(enc._mt_scratch._state.pool_addr) == (0, 0, True)
        frame = enc.emit_cells(0, 32)
        dec.ingest_local_batch(b"")
        dec.ingest_remote_frame(frame)
        assert dec.peel_all() == ocelot.DecodeProgress.SOLVED
        diff = dec.extract_diff()
        assert diff.remote_keys() == [struct.pack("<Q", x) for x in [0x101, 0x202, 0x303, 0x404]]
        assert diff.local_keys() == []


def test_p0_8_mutable_caller_config_cannot_corrupt_handles():
    """P0-8 regression: mutating caller Config after init must not affect Encoder or Decoder."""
    cfg = ocelot.Config(
        profile=ocelot.Profile.PAIR3_21B,
        key_bytes=8,
        max_keys=64,
        max_cells=64,
        max_diff=32,
        session_id=b"\x81" * 16,
    )
    with ocelot.Encoder(cfg) as enc, ocelot.Decoder(cfg) as dec:
        # Mutate caller's Config aggressively after init
        cfg.key_bytes = 16
        cfg.profile = ocelot.Profile.KEY256_PAIR3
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
    cfg = ocelot.Config(
        profile=ocelot.Profile.PAIR3_21B,
        key_bytes=8,
        max_keys=64,
        max_cells=64,
        max_diff=32,
    )
    # P0-10: Reject copy/deepcopy/pickle + safe concurrent close()
    with ocelot.Encoder(cfg) as enc, ocelot.Decoder(cfg) as dec, ocelot.MtScratch(cfg, 2) as scratch:
        for obj in (enc, dec, scratch):
            with pytest.raises(TypeError):
                copy.copy(obj)
            with pytest.raises(TypeError):
                copy.deepcopy(obj)
        with pytest.raises(ocelot.OcelotError):
            enc.merge_partial(enc)

    # Concurrent close race test
    enc2 = ocelot.Encoder(cfg)
    threads = [threading.Thread(target=enc2.close) for _ in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()

    # P1-22: Reject uint32 narrowing wrap (2^32 + 8 must NOT wrap to 8!)
    bad_cfg = ocelot.Config(
        profile=ocelot.Profile.PAIR3_21B,
        key_bytes=(1 << 32) + 8,
        max_keys=64,
        max_cells=64,
        max_diff=32,
    )
    with pytest.raises(OverflowError):
        ocelot.Encoder(bad_cfg)
    with pytest.raises(OverflowError):
        ocelot.frame_bytes_bound(ocelot.Profile.PAIR3_21B, 0, 0, (1 << 32) + 1)
    with pytest.raises(OverflowError):
        ocelot.recommended_max_diff(100, (1 << 32) + 8, ocelot.Profile.PAIR3_21B)

    # P2-10: Early constructor failure must not trigger AttributeError in __del__
    with pytest.raises(ValueError):
        ocelot.Encoder(
            ocelot.Config(
                profile=ocelot.Profile.PAIR3_21B,
                key_bytes=8,
                max_keys=64,
                max_cells=64,
                max_diff=32,
                session_id=b"short",
            )
        )
    gc.collect()


def test_singleton_s3_escape_and_errors():
    cfg = ocelot.Config(
        profile=ocelot.Profile.SINGLETON_13B,
        key_bytes=8,
        max_keys=256,
        max_cells=128,
        max_diff=64,
        flags=ocelot.OCELOT_FLAG_S3_ESCAPE,
        session_id=b"\x19" * 16,
    )
    with ocelot.Encoder(cfg) as enc, ocelot.Decoder(cfg) as dec:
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
    """R2/R3 P0-7 regression:
    1) Partial pthread_create failures (fail_after=0,1,2) cleanly join started workers, switch to
       sync fallback with 0 live leaked workers, and reconcile exact parity across consecutive batches.
    2) 2 keys with 4 requested threads (eff_threads = 2) succeeds cleanly without poisoning encoder.
    """
    cfg = ocelot.Config(
        profile=ocelot.Profile.PAIR3_21B,
        key_bytes=8,
        max_keys=64,
        max_cells=64,
        max_diff=32,
        session_id=b"\x72" * 16,
    )
    batch1 = _pack_u64s([0x101, 0x202, 0x303, 0x404])
    batch2 = _pack_u64s([0x505, 0x606, 0x707, 0x808])
    orig_create = _py_mt.pool_create

    for fail_after in (0, 1, 2):
        with ocelot.Encoder(cfg) as enc, ocelot.Decoder(cfg) as dec:
            monkeypatch.setattr(_py_mt, "pool_create", lambda n, _fa=-1, fa=fail_after: orig_create(n, fa))
            enc.ingest_batch_mt(batch1, num_threads=4)
            assert enc._mt_scratch is not None
            w_cnt, spawn_cnt, sync_only = _py_mt.pool_stats(enc._mt_scratch._state.pool_addr)
            assert w_cnt == 0 and spawn_cnt == fail_after and sync_only is True

            # Restore normal pool_create and verify 10 consecutive batches stay exact with 0 lingering tasks
            monkeypatch.setattr(_py_mt, "pool_create", orig_create)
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
    with ocelot.Encoder(cfg) as enc2, ocelot.Decoder(cfg) as dec2, ocelot.MtScratch(cfg, 4) as scratch:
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
    cfg64 = ocelot.Config(
        profile=ocelot.Profile.PAIR3_21B,
        key_bytes=8,
        max_keys=128,
        max_cells=64,
        max_diff=32,
        session_id=b"\x64" * 16,
    )
    cfg32 = ocelot.Config(
        profile=ocelot.Profile.PAIR3_21B,
        key_bytes=8,
        max_keys=128,
        max_cells=32,
        max_diff=16,
        session_id=b"\x32" * 16,
    )
    keys = _pack_u64s([1, 2, 3, 4, 5, 6, 7, 8])
    with ocelot.Encoder(cfg64) as enc, ocelot.Decoder(cfg32) as dec:
        enc.reset(cfg32, keep_keys=False)
        enc.ingest_batch_mt(keys, num_threads=4)
        frame = enc.emit_cells(0, 32)
        with ocelot.MtScratch(cfg32, 4) as scratch32:
            enc.reset(cfg32, keep_keys=False)
            enc.ingest_batch_mt_with_scratch(keys, num_threads=4, scratch=scratch32)
            assert enc.emit_cells(0, 32) == frame
        dec.ingest_local_batch(b"")
        dec.ingest_remote_frame(frame)
        assert dec.peel_all() == ocelot.DecodeProgress.SOLVED
        assert len(dec.extract_diff().remote_keys()) == 8


def test_r3_p0_7a_sigint_barrier_immunity_and_p0_7b_exception_gc():
    """R3 P0-7a & P0-7b regression:
    1) SIGINT arriving mid-dispatch cannot abort the C epoch barrier; all 4 workers complete
       before KeyboardInterrupt is delivered to Python, and the pool stays reusable.
    2) Exceptions (OcelotError / KeyboardInterrupt) never retain Encoder/MtScratch/workers across gc.collect().
    """
    cfg = ocelot.Config(
        profile=ocelot.Profile.PAIR3_21B,
        key_bytes=8,
        max_keys=128,
        max_cells=64,
        max_diff=32,
        session_id=b"\x7a" * 16,
    )
    keys = _pack_u64s(list(range(1, 33)))

    with ocelot.Encoder(cfg) as enc, ocelot.Decoder(cfg) as dec, ocelot.MtScratch(cfg, 4) as scratch:
        assert _py_mt.pool_stats(scratch._state.pool_addr) == (3, 3, False)
        with pytest.raises(KeyboardInterrupt):
            _py_mt.test_barrier_sigint(scratch._state.pool_addr, 4, 20)
        # All 4 native workers completed writing stack slots BEFORE dispatch returned
        assert _py_mt.last_barrier_probe_counts() == (4, 4)
        # Same persistent pool stays completely healthy with 0 extra threads spawned
        assert _py_mt.pool_stats(scratch._state.pool_addr) == (3, 3, False)

        enc.ingest_batch_mt_with_scratch(keys, num_threads=4, scratch=scratch)
        frame = enc.emit_cells(0, 64)
        dec.ingest_local_batch(b"")
        dec.ingest_remote_frame(frame)
        assert dec.peel_all() == ocelot.DecodeProgress.SOLVED
        assert len(dec.extract_diff().remote_keys()) == 32

    # P0-7b: Exceptional paths + missing close() must reclaim Encoder & MtScratch on gc.collect()
    enc_gc = ocelot.Encoder(cfg)
    scratch_gc = ocelot.MtScratch(cfg, 4)
    small_scratch = ocelot.MtScratch(cfg, 2)
    enc_ref = weakref.ref(enc_gc)
    scratch_ref = weakref.ref(scratch_gc)
    small_ref = weakref.ref(small_scratch)

    with pytest.raises(ocelot.OcelotError):
        enc_gc.ingest_batch_mt_with_scratch(b"12345", num_threads=4, scratch=scratch_gc)
    with pytest.raises(ocelot.OcelotError):
        enc_gc.ingest_batch_mt_with_scratch(keys, num_threads=4, scratch=small_scratch)
    with pytest.raises(KeyboardInterrupt):
        _py_mt.test_barrier_sigint(scratch_gc._state.pool_addr, 4, 5)

    del enc_gc, scratch_gc, small_scratch
    gc.collect()
    assert enc_ref() is None
    assert scratch_ref() is None
    assert small_ref() is None


def test_r3_p0_11_zero_alloc_tracemalloc_and_256kib_readonly_memoryview(monkeypatch):
    """R3 P0-11 regression:
    1) 0-key, 1-key, and 1-thread ingest_batch_mt allocate 0 B MT scratch & 0 B tracemalloc.
    2) Warmed 4T default & explicit MtScratch ingest over a contiguous 256 KiB read-only
       memoryview allocates strictly 0 B in tracemalloc (zero mv.tobytes copy, zero Condition lock
       allocs, zero OS thread spawns) and reconciles bit-exact.
    3) Non-contiguous strided memoryview still works cleanly via cold fallback, and writable
       bytearray remains immediately resizable after both success and error paths.
    """
    cfg = ocelot.Config(
        profile=ocelot.Profile.PAIR3_21B,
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

    # Closed MtScratch must still be rejected even on <= 1 key fast-path
    closed_scratch = ocelot.MtScratch(cfg, 4)
    closed_scratch.close()
    with ocelot.Encoder(cfg) as enc_c:
        with pytest.raises(ocelot.OcelotError) as exc:
            enc_c.ingest_batch_mt_with_scratch(_pack_u64s([7]), num_threads=4, scratch=closed_scratch)
        assert exc.value.code == ocelot._ffi.OCELOT_BAD_STATE

    # Warm CPython bytecode specialization (PEP 659) once before tracemalloc measurement
    with ocelot.Encoder(cfg) as warm_e, ocelot.Decoder(cfg) as warm_d, ocelot.MtScratch(cfg, 4) as warm_s:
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

    alloc_calls = []
    orig_alloc = ocelot._ffi.alloc_aligned

    def spy_alloc(size, align=64):
        alloc_calls.append(size)
        return orig_alloc(size, align)

    # 1. 0-key, 1-key, and 1T over 256 KiB RO memoryview: 0 B native scratch AND 0 B tracemalloc!
    with ocelot.Encoder(cfg) as enc:
        monkeypatch.setattr(ocelot._ffi, "alloc_aligned", spy_alloc)
        for keys_arg, thr in ((b"", 4), (one_key, 4), (ro_mv_256k, 1)):
            enc.reset(cfg, keep_keys=False)
            gc.collect()
            tracemalloc.start()
            enc.ingest_batch_mt(keys_arg, thr)
            cur, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()
            assert cur == 0, f"leaked {cur} B for thr={thr}"
            assert peak == 0, f"unexpected peak {peak} B for thr={thr}"
        assert alloc_calls == []
        assert enc._mt_scratch is None

    # 2. Warmed 4T default & explicit MtScratch + 1T ingest over 256 KiB RO memoryview:
    #    literally 0 B tracemalloc current & peak, 0 alloc_aligned, 0 extra pthread spawns!
    monkeypatch.setattr(ocelot._ffi, "alloc_aligned", orig_alloc)
    with ocelot.Encoder(cfg) as enc_def, ocelot.Encoder(cfg) as enc_exp, ocelot.Decoder(cfg) as dec, ocelot.MtScratch(cfg, 4) as scratch:
        enc_def.ingest_batch_mt(ro_mv_256k, 4)
        enc_exp.ingest_batch_mt_with_scratch(ro_mv_256k, 4, scratch)
        assert enc_def._mt_scratch is not None
        assert _py_mt.pool_stats(enc_def._mt_scratch._state.pool_addr) == (3, 3, False)
        assert _py_mt.pool_stats(scratch._state.pool_addr) == (3, 3, False)

        monkeypatch.setattr(ocelot._ffi, "alloc_aligned", spy_alloc)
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

        # Re-ingest 4T explicit for bit-exact parity check below
        enc_exp.reset(cfg, keep_keys=False)
        enc_exp.ingest_batch_mt_with_scratch(ro_mv_256k, 4, scratch)

        assert alloc_calls == [], f"unexpected native allocs: {alloc_calls}"
        assert _py_mt.pool_stats(enc_def._mt_scratch._state.pool_addr) == (3, 3, False)
        assert _py_mt.pool_stats(scratch._state.pool_addr) == (3, 3, False)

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
    """R4 P0-15 regression: Decoder.close() and Encoder.close() must clear _handle_addr == 0
    and reject every subsequent operation with OCELOT_BAD_STATE (zero native UAF).
    """
    cfg = ocelot.Config(
        profile=ocelot.Profile.PAIR3_21B,
        key_bytes=8,
        max_keys=64,
        max_cells=64,
        max_diff=32,
        session_id=b"\x15" * 16,
    )
    keys = _pack_u64s([1, 2, 3, 4])
    with ocelot.Encoder(cfg) as src_enc:
        src_enc.ingest_batch(keys)
        valid_frame = src_enc.emit_cells(0, 32)

    enc = ocelot.Encoder(cfg)
    dec = ocelot.Decoder(cfg)
    enc.close()
    enc.close()  # idempotent double close
    dec.close()
    dec.close()  # idempotent double close

    assert enc._arena is None and enc._handle is None and enc._handle_addr == 0
    assert dec._arena is None and dec._handle is None and dec._handle_addr == 0

    with ocelot.MtScratch(cfg, 2) as scratch:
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
    """R4 P0-16 regression: _py_mt extension must contain 0 SSE/SSE2/AVX/XMM/YMM/ZMM instructions."""
    import re

    out = subprocess.check_output(["objdump", "-d", _py_mt.__file__], text=True)
    # Match any XMM/YMM/ZMM/MM register or SIMD/BMI mnemonic in disassembled instructions
    simd_hits = []
    for line in out.splitlines():
        if "\t" not in line:
            continue
        if re.search(
            r"\b(xmm|ymm|zmm|mm[0-7]|vpclmul|pclmul|vaes|aesenc|aesdec|vgf2|gf2p8|popcnt|lzcnt|tzcnt|blsr|shlx|shrx|sarx|rorx)\b",
            line,
        ):
            simd_hits.append(line.strip())
    assert simd_hits == [], f"baseline SIMD leak in _py_mt.so ({len(simd_hits)} hits): {simd_hits[:5]}"


def test_r4_p0_7b_interrupted_construct_and_close_leak_zero_workers(monkeypatch):
    """R4 P0-7b regression:
    1) KeyboardInterrupt arriving right after pool_create (before weakref.finalize registration)
       destroys the PyCapsule-owned pthread pool and frees the aligned arena (0 leaked workers).
    2) KeyboardInterrupt arriving during MtScratch.close() leaves the finalizer armed so both
       explicit retry and GC reclamation destroy 100% of workers and arena.
    """
    cfg = ocelot.Config(
        profile=ocelot.Profile.PAIR3_21B,
        key_bytes=8,
        max_keys=64,
        max_cells=64,
        max_diff=32,
        session_id=b"\x7b" * 16,
    )
    gc.collect()
    baseline_workers = _py_mt.live_worker_count()

    # Case 1a: Interrupt between pool_create() and pool_addr() inside _MtPoolState.__init__
    orig_pool_addr = _py_mt.pool_addr
    freed_arenas = []
    orig_free = ocelot._ffi.free_aligned

    def spy_free(ptr):
        freed_arenas.append(int(ptr.value) if ptr and ptr.value else 0)
        return orig_free(ptr)

    monkeypatch.setattr(ocelot._ffi, "free_aligned", spy_free)
    monkeypatch.setattr(_py_mt, "pool_addr", lambda _cap: (_ for _ in ()).throw(KeyboardInterrupt("ctor mid-state")))
    with pytest.raises(KeyboardInterrupt):
        ocelot.MtScratch(cfg, 4)
    gc.collect()
    assert _py_mt.live_worker_count() == baseline_workers
    assert len(freed_arenas) == 1

    # Case 1b: Interrupt right before weakref.finalize inside MtScratch.__init__
    monkeypatch.setattr(_py_mt, "pool_addr", orig_pool_addr)
    orig_finalize = ocelot.weakref.finalize
    monkeypatch.setattr(
        ocelot.weakref, "finalize", lambda *a, **kw: (_ for _ in ()).throw(KeyboardInterrupt("ctor pre-finalize"))
    )
    with pytest.raises(KeyboardInterrupt):
        ocelot.MtScratch(cfg, 4)
    gc.collect()
    assert _py_mt.live_worker_count() == baseline_workers
    assert len(freed_arenas) == 2

    # Restore normal construction
    monkeypatch.setattr(ocelot.weakref, "finalize", orig_finalize)
    monkeypatch.setattr(ocelot._ffi, "free_aligned", orig_free)

    # Case 2a: KeyboardInterrupt during MtScratch.close() leaves finalizer armed; retry cleans 100%
    scratch_retry = ocelot.MtScratch(cfg, 4)
    assert _py_mt.live_worker_count() == baseline_workers + 3
    orig_acquire = scratch_retry._state.acquire

    def fail_acquire_once():
        scratch_retry._state.acquire = orig_acquire
        raise KeyboardInterrupt("close interrupted before lock")

    scratch_retry._state.acquire = fail_acquire_once
    with pytest.raises(KeyboardInterrupt):
        scratch_retry.close()
    assert scratch_retry._finalizer.alive is True
    assert _py_mt.live_worker_count() == baseline_workers + 3

    # Retry close() succeeds cleanly and joins all 3 workers
    scratch_retry.close()
    assert scratch_retry._finalizer.alive is False
    assert scratch_retry.byte_len == 0
    assert _py_mt.live_worker_count() == baseline_workers

    # Case 2b: KeyboardInterrupt during MtScratch.close() without retry; GC still reclaims 100%
    scratch_gc = ocelot.MtScratch(cfg, 4)
    scratch_ref = weakref.ref(scratch_gc)
    assert _py_mt.live_worker_count() == baseline_workers + 3
    orig_acq2 = scratch_gc._state.acquire

    def fail_acq2():
        scratch_gc._state.acquire = orig_acq2
        raise KeyboardInterrupt("close interrupted before lock (gc path)")

    scratch_gc._state.acquire = fail_acq2
    with pytest.raises(KeyboardInterrupt):
        scratch_gc.close()
    assert scratch_gc._finalizer.alive is True

    del scratch_gc
    gc.collect()
    assert scratch_ref() is None
    assert _py_mt.live_worker_count() == baseline_workers
