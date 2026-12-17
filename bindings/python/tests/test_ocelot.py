import copy
import gc
import struct
import subprocess
import threading
import pytest

import ocelot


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
    """P0-7 regression: simulated Thread.start() failure must still reconcile exact keys (never (0, 0))."""
    cfg = ocelot.Config(
        profile=ocelot.Profile.PAIR3_21B,
        key_bytes=8,
        max_keys=64,
        max_cells=64,
        max_diff=32,
        session_id=b"\x71" * 16,
    )
    remote_keys = _pack_u64s([0x101, 0x202, 0x303, 0x404])

    def fail_start(self):
        raise RuntimeError("simulated OS thread exhaustion")

    monkeypatch.setattr(threading.Thread, "start", fail_start)

    with ocelot.Encoder(cfg) as enc, ocelot.Decoder(cfg) as dec:
        enc.ingest_batch_mt(remote_keys, num_threads=4)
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
    """R2 P0-7 regression:
    1) After simulated Thread.start failure on batch 1, batch 2 must NOT re-execute batch 1's partition!
    2) 2 keys with 4 requested threads (eff_threads = 2) must succeed cleanly without poisoning encoder!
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

    orig_start = threading.Thread.start
    calls = {"n": 0}

    def fail_on_second_thread(self):
        calls["n"] += 1
        if calls["n"] >= 2:
            raise RuntimeError("simulated partial OS thread exhaustion")
        return orig_start(self)

    monkeypatch.setattr(threading.Thread, "start", fail_on_second_thread)

    with ocelot.Encoder(cfg) as enc, ocelot.Decoder(cfg) as dec:
        # Batch 1: partial thread spawn failure tears down cleanly & runs synchronously
        enc.ingest_batch_mt(batch1, num_threads=4)
        # Restore Thread.start before batch 2 and verify ZERO lingering tasks from batch 1
        monkeypatch.setattr(threading.Thread, "start", orig_start)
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
    """R2 Python P1 regression: reset(max_cells 64 -> 32) then default ingest_batch_mt must succeed."""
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
        # External MtScratch sized for the shrunk cfg32 must also succeed after reset
        with ocelot.MtScratch(cfg32, 4) as scratch32:
            enc.reset(cfg32, keep_keys=False)
            enc.ingest_batch_mt_with_scratch(keys, num_threads=4, scratch=scratch32)
            assert enc.emit_cells(0, 32) == frame
        dec.ingest_local_batch(b"")
        dec.ingest_remote_frame(frame)
        assert dec.peel_all() == ocelot.DecodeProgress.SOLVED
        assert len(dec.extract_diff().remote_keys()) == 8


def test_r2_p0_11_zero_and_single_key_allocate_zero_mt_scratch_and_reuse_workers(monkeypatch):
    """R2 P0-11 regression:
    1) 0-key and 1-key ingest_batch_mt allocate 0 B of MT scratch (never 65 MiB!).
    2) Repeated steady-state ingest_batch_mt_with_scratch spawns 0 threads and calls alloc_aligned 0 times.
    """
    cfg = ocelot.Config(
        profile=ocelot.Profile.PAIR3_21B,
        key_bytes=8,
        max_keys=64,
        max_cells=64,
        max_diff=32,
        session_id=b"\x11" * 16,
    )
    alloc_calls = []
    orig_alloc = ocelot._ffi.alloc_aligned

    def spy_alloc(size, align=64):
        alloc_calls.append(size)
        return orig_alloc(size, align)

    with ocelot.Encoder(cfg) as enc:
        monkeypatch.setattr(ocelot._ffi, "alloc_aligned", spy_alloc)
        # 0 keys -> 0 allocations, no MtScratch created
        enc.ingest_batch_mt(b"", num_threads=4)
        assert alloc_calls == []
        assert enc._mt_scratch is None

        # 1 key -> 0 allocations, no MtScratch created
        enc.ingest_batch_mt(_pack_u64s([42]), num_threads=4)
        assert alloc_calls == []
        assert enc._mt_scratch is None

        # Multi-key with num_threads=1 -> 0 allocations, no MtScratch created
        enc.ingest_batch_mt(_pack_u64s([43, 44, 45, 46]), num_threads=1)
        assert alloc_calls == []
        assert enc._mt_scratch is None

    # Closed MtScratch must still be rejected even on <= 1 key fast-path
    monkeypatch.setattr(ocelot._ffi, "alloc_aligned", orig_alloc)
    closed_scratch = ocelot.MtScratch(cfg, 4)
    closed_scratch.close()
    with ocelot.Encoder(cfg) as enc_c:
        with pytest.raises(ocelot.OcelotError) as exc:
            enc_c.ingest_batch_mt_with_scratch(_pack_u64s([7]), num_threads=4, scratch=closed_scratch)
        assert exc.value.code == ocelot._ffi.OCELOT_BAD_STATE

    # Dropping MtScratch without close() must immediately stop workers via weakref.finalize (no ref cycle)
    import gc
    scratch_gc = ocelot.MtScratch(cfg, 4)
    workers_ref = list(scratch_gc._state.workers)
    assert len(workers_ref) == 3 and all(t.is_alive() for t in workers_ref)
    del scratch_gc
    gc.collect()
    assert all(not t.is_alive() for t in workers_ref)

    # Steady-state MtScratch reuse: 0 alloc_aligned calls and 0 Thread.start calls across 10 batches
    monkeypatch.setattr(ocelot._ffi, "alloc_aligned", orig_alloc)
    batch = _pack_u64s(list(range(100, 132)))
    with ocelot.Encoder(cfg) as enc, ocelot.MtScratch(cfg, 4) as scratch:
        monkeypatch.setattr(ocelot._ffi, "alloc_aligned", spy_alloc)
        spawn_calls = []
        orig_start = threading.Thread.start

        def spy_start(self):
            spawn_calls.append(self.name)
            return orig_start(self)

        monkeypatch.setattr(threading.Thread, "start", spy_start)
        for _ in range(10):
            enc.reset(cfg, keep_keys=False)
            enc.ingest_batch_mt_with_scratch(batch, num_threads=4, scratch=scratch)
        assert alloc_calls == [], f"unexpected hot-path allocs: {alloc_calls}"
        assert spawn_calls == [], f"unexpected hot-path thread spawns: {spawn_calls}"
