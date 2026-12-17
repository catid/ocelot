"""Safe Python bindings for catid/ocelot (OCELOT_1.0, all 30 C99 exports)."""
from contextlib import contextmanager
import ctypes
from dataclasses import dataclass
from enum import IntEnum
import sys
import threading
from typing import Iterator, List, Optional, Tuple
import weakref

from . import _ffi
from ._ffi import (
    EXPORTS_30,
    LIB_PATH,
    OCELOT_API_VERSION,
    OCELOT_FLAG_PINSKETCH_D32,
    OCELOT_FLAG_PRF_AES128_MMO,
    OCELOT_FLAG_S3_ESCAPE,
    OCELOT_PACKET0_CELLS,
    OCELOT_PINSKETCH_BYTES,
    OCELOT_PINSKETCH_D32_CAPACITY,
    OCELOT_SCHED_AUTO,
    OCELOT_SCHED_BETA_120,
    OCELOT_SCHED_BETA_162,
    OCELOT_SCHED_HARMONIC,
    OCELOT_WIRE_CONT_HEADER_BYTES,
    OCELOT_WIRE_HEADER_BYTES,
    OCELOT_WIRE_MAGIC_ANCHOR,
    OCELOT_WIRE_MAGIC_CONT,
    OCELOT_WORKSPACE_ALIGNMENT,
)


class Profile(IntEnum):
    PAIR3_21B = 0x01
    PAIR3_20B = 0x02
    PAIR3_24B = 0x03
    SINGLETON_13B = 0x04
    SINGLETON_16B = 0x05
    KEY128_24B = 0x11
    KEY128_PAIR3 = 0x12
    KEY256_40B = 0x21
    KEY256_PAIR3 = 0x22


class Isa(IntEnum):
    AUTO = 0
    SCALAR = 1
    SSSE3 = 2
    AVX2 = 3
    AVX2_GFNI = 4
    AVX512 = 5
    AVX512_GFNI_VAES = 6
    NEON_V80 = 7
    NEON_PMULL = 8
    WASM_SIMD128 = 9


class DecodeProgress(IntEnum):
    SOLVED = 0
    NEED_MORE = 1
    MORE_WORK = 2
    STALLED = 3


class OcelotError(RuntimeError):
    def __init__(self, code: int) -> None:
        self.code = int(code)
        super().__init__(f"{status_string(self.code)} ({self.code})")


def _check(st: int) -> None:
    if st != _ffi.OCELOT_OK:
        raise OcelotError(st)


def _u8(v: int, name: str) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or v < 0 or v > 0xFF:
        raise OverflowError(f"{name} out of uint8 range [0, 255]: {v!r}")
    return int(v)


def _u32(v: int, name: str) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or v < 0 or v > 0xFFFFFFFF:
        raise OverflowError(f"{name} out of uint32 range [0, 2^32-1]: {v!r}")
    return int(v)


def _i32(v: int, name: str) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or v < -0x80000000 or v > 0x7FFFFFFF:
        raise OverflowError(f"{name} out of int32 range: {v!r}")
    return int(v)


def _size_mul(a: int, b: int, name: str) -> int:
    prod = a * b
    if prod < 0 or prod > sys.maxsize:
        raise OverflowError(f"{name} exceeds size_t/ssize_t limit: {a} * {b}")
    return prod


@contextmanager
def _borrowed_buffer(data) -> Iterator[Tuple[ctypes.c_void_p, int]]:
    """Borrow a contiguous byte pointer with deterministic release (zero ctypes.cast cycle)."""
    mv = memoryview(data)
    arr = None
    tmp_bytes = None
    try:
        if not mv.c_contiguous:
            tmp_bytes = mv.tobytes()
            n = len(tmp_bytes)
            if n == 0:
                yield ctypes.c_void_p(0), 0
            else:
                buf = ctypes.c_char_p(tmp_bytes)
                yield ctypes.cast(buf, ctypes.c_void_p), n
                del buf
            return
        n = mv.nbytes
        if n == 0:
            yield ctypes.c_void_p(0), 0
            return
        if not mv.readonly:
            arr = (ctypes.c_uint8 * n).from_buffer(mv)
            addr = ctypes.addressof(arr)
            yield ctypes.c_void_p(addr), n
            return
        if isinstance(data, bytes):
            buf = ctypes.c_char_p(data)
            yield ctypes.cast(buf, ctypes.c_void_p), n
            del buf
            return
        tmp_bytes = mv.tobytes()
        buf = ctypes.c_char_p(tmp_bytes)
        yield ctypes.cast(buf, ctypes.c_void_p), n
        del buf
    finally:
        arr = None
        tmp_bytes = None
        mv.release()


def api_version() -> int:
    return int(_ffi.lib.ocelot_api_version())


def status_string(code: int) -> str:
    raw = _ffi.lib.ocelot_status_string(_i32(code, "status"))
    return raw.decode("ascii") if raw else "OCELOT_UNKNOWN"


def active_isa(override: Isa = Isa.AUTO) -> Isa:
    out = ctypes.c_uint32(0)
    _check(_ffi.lib.ocelot_active_isa(_u32(int(override), "override"), ctypes.byref(out)))
    return Isa(out.value)


def recommended_max_diff(set_cardinality: int, key_bytes: int, profile: Profile) -> int:
    return int(
        _ffi.lib.ocelot_recommended_max_diff(
            _u32(set_cardinality, "set_cardinality"),
            _u32(key_bytes, "key_bytes"),
            _u32(int(profile), "profile"),
        )
    )


def workspace_alignment() -> int:
    return int(_ffi.lib.ocelot_workspace_alignment())


def frame_bytes_bound(profile: Profile, flags: int, cell_start: int, cell_count: int) -> int:
    out = ctypes.c_size_t(0)
    _check(
        _ffi.lib.ocelot_frame_bytes_bound(
            _u32(int(profile), "profile"),
            _u32(flags, "flags"),
            _u32(cell_start, "cell_start"),
            _u32(cell_count, "cell_count"),
            ctypes.byref(out),
        )
    )
    return int(out.value)


@dataclass(frozen=True)
class _FrozenConfig:
    profile: Profile
    key_bytes: int
    max_keys: int
    max_cells: int
    max_diff: int
    flags: int
    isa_override: Isa
    session_id: bytes
    channel_exporter: Optional[bytes]
    remote_commitment: Optional[bytes]

    def to_c(self) -> _ffi.OcelotConfigC:
        raw = _ffi.OcelotConfigC()
        _check(_ffi.lib.ocelot_config_init(ctypes.byref(raw), ctypes.sizeof(raw)))
        raw.profile = _u32(int(self.profile), "profile")
        raw.flags = _u32(self.flags, "flags")
        raw.isa_override = _u32(int(self.isa_override), "isa_override")
        raw.key_bytes = _u32(self.key_bytes, "key_bytes")
        raw.max_keys = _u32(self.max_keys, "max_keys")
        raw.max_cells = _u32(self.max_cells, "max_cells")
        raw.max_diff = _u32(self.max_diff, "max_diff")
        if len(self.session_id) != 16:
            raise ValueError("session_id must be 16 bytes")
        ctypes.memmove(raw.session_id, self.session_id, 16)
        if self.channel_exporter is not None:
            if len(self.channel_exporter) != 32:
                raise ValueError("channel_exporter must be 32 bytes")
            raw.exporter_bytes = 32
            ctypes.memmove(raw.channel_exporter, self.channel_exporter, 32)
        if self.remote_commitment is not None:
            if len(self.remote_commitment) != 32:
                raise ValueError("remote_commitment must be 32 bytes")
            raw.commitment_bytes = 32
            ctypes.memmove(raw.remote_commitment, self.remote_commitment, 32)
        return raw


@dataclass
class Config:
    """Session configuration mirroring the 128-byte `ocelot_config_t`.

    Defaults match C's `ocelot_config_init` (including `flags = OCELOT_FLAG_S3_ESCAPE`).
    Handles snapshot an immutable copy at `init`/`reset` so mutating a caller's `Config`
    afterward cannot affect active encoders or decoders.
    """

    profile: Profile
    key_bytes: int
    max_keys: int
    max_cells: int
    max_diff: int
    flags: int = OCELOT_FLAG_S3_ESCAPE
    isa_override: Isa = Isa.AUTO
    session_id: bytes = b"\x00" * 16
    channel_exporter: Optional[bytes] = None
    remote_commitment: Optional[bytes] = None

    def _freeze(self) -> _FrozenConfig:
        sid = bytes(self.session_id)
        if len(sid) != 16:
            raise ValueError("session_id must be 16 bytes")
        exp = None if self.channel_exporter is None else bytes(self.channel_exporter)
        if exp is not None and len(exp) != 32:
            raise ValueError("channel_exporter must be 32 bytes")
        comm = None if self.remote_commitment is None else bytes(self.remote_commitment)
        if comm is not None and len(comm) != 32:
            raise ValueError("remote_commitment must be 32 bytes")
        return _FrozenConfig(
            profile=Profile(_u32(int(self.profile), "profile")),
            key_bytes=_u32(self.key_bytes, "key_bytes"),
            max_keys=_u32(self.max_keys, "max_keys"),
            max_cells=_u32(self.max_cells, "max_cells"),
            max_diff=_u32(self.max_diff, "max_diff"),
            flags=_u32(self.flags, "flags"),
            isa_override=Isa(_u32(int(self.isa_override), "isa_override")),
            session_id=sid,
            channel_exporter=exp,
            remote_commitment=comm,
        )

    def _to_c(self) -> _ffi.OcelotConfigC:
        return self._freeze().to_c()

    def encoder_workspace_bytes(self) -> int:
        raw = self._to_c()
        out = ctypes.c_size_t(0)
        _check(_ffi.lib.ocelot_encoder_workspace_bytes(ctypes.byref(raw), ctypes.byref(out)))
        return int(out.value)

    def decoder_workspace_bytes(self) -> int:
        raw = self._to_c()
        out = ctypes.c_size_t(0)
        _check(_ffi.lib.ocelot_decoder_workspace_bytes(ctypes.byref(raw), ctypes.byref(out)))
        return int(out.value)

    def pinsketch_workspace_bytes(self) -> Tuple[int, int]:
        raw = self._to_c()
        enc = ctypes.c_size_t(0)
        dec = ctypes.c_size_t(0)
        _check(_ffi.lib.ocelot_pinsketch_workspace_bytes(ctypes.byref(raw), ctypes.byref(enc), ctypes.byref(dec)))
        return int(enc.value), int(dec.value)


@dataclass
class WireHeader:
    magic: int
    version_major: int
    version_minor: int
    profile: int
    flags: int
    cell_start: int
    cell_count: int
    session_id: bytes
    vtc_sum128: bytes

    def encode(self) -> bytes:
        raw = _ffi.OcelotWireHeaderC()
        raw.magic = _u32(self.magic, "magic")
        raw.version_major = _u8(self.version_major, "version_major")
        raw.version_minor = _u8(self.version_minor, "version_minor")
        raw.profile = _u8(self.profile, "profile")
        raw.flags = _u8(self.flags, "flags")
        raw.cell_start = _u32(self.cell_start, "cell_start")
        raw.cell_count = _u32(self.cell_count, "cell_count")
        sid = bytes(self.session_id)
        vtc = bytes(self.vtc_sum128)
        if len(sid) != 16 or len(vtc) != 16:
            raise ValueError("session_id and vtc_sum128 must be 16 bytes")
        ctypes.memmove(raw.session_id, sid, 16)
        ctypes.memmove(raw.vtc_sum128, vtc, 16)
        dst = (ctypes.c_uint8 * 64)()
        written = ctypes.c_size_t(0)
        _check(_ffi.lib.ocelot_wire_header_encode(ctypes.byref(raw), dst, 64, ctypes.byref(written)))
        return bytes(dst[: written.value])

    @classmethod
    def decode(cls, data) -> Tuple["WireHeader", int]:
        raw = _ffi.OcelotWireHeaderC()
        consumed = ctypes.c_size_t(0)
        with _borrowed_buffer(data) as (ptr, n):
            _check(_ffi.lib.ocelot_wire_header_decode(ptr, n, ctypes.byref(raw), ctypes.byref(consumed)))
        return (
            cls(
                magic=int(raw.magic),
                version_major=int(raw.version_major),
                version_minor=int(raw.version_minor),
                profile=int(raw.profile),
                flags=int(raw.flags),
                cell_start=int(raw.cell_start),
                cell_count=int(raw.cell_count),
                session_id=bytes(raw.session_id),
                vtc_sum128=bytes(raw.vtc_sum128),
            ),
            int(consumed.value),
        )


@dataclass
class ReconcileDiff:
    only_remote: bytes
    only_local: bytes
    key_bytes: int

    def remote_keys(self):
        return [self.only_remote[i : i + self.key_bytes] for i in range(0, len(self.only_remote), self.key_bytes)]

    def local_keys(self):
        return [self.only_local[i : i + self.key_bytes] for i in range(0, len(self.only_local), self.key_bytes)]


class _MtPoolState:
    """Internal ref-cycle-free worker pool + aligned arena state for `MtScratch`.

    Worker threads and the `ctypes` callback reference ONLY `_MtPoolState`, never
    `MtScratch`, so dropping `MtScratch` without calling `close()` immediately
    triggers `weakref.finalize` to stop/join all workers and free native memory.
    """

    def __init__(self, total_bytes: int, n_thr: int) -> None:
        self.lock = threading.RLock()
        self.cond = threading.Condition(threading.Lock())
        self.arena: Optional[ctypes.c_void_p] = _ffi.alloc_aligned(total_bytes, workspace_alignment())
        self.arena_bytes: int = total_bytes
        self.max_threads: int = n_thr
        self.workers: List[threading.Thread] = []
        self.stop: bool = False
        self.sync_only: bool = False
        self.gen: int = 0
        self.pending: int = 0
        self.active_task_fn = None
        self.active_task_ctx = None
        self.active_n_threads: int = 0
        self.completed: List[bool] = [False] * n_thr
        self.worker_error: Optional[BaseException] = None
        self.invoked: bool = False
        self.actual_count: int = 0

        # Pre-spawn persistent workers for tid = 1 .. n_thr - 1 (caller runs tid = 0).
        if n_thr > 1:
            started: List[threading.Thread] = []
            try:
                for tid in range(1, n_thr):
                    t = threading.Thread(
                        target=self._worker_loop,
                        args=(tid,),
                        name=f"ocelot-mt-{tid}",
                        daemon=True,
                    )
                    t.start()
                    started.append(t)
                self.workers = started
            except (RuntimeError, OSError):
                # OS thread creation failure: tear down started workers cleanly and run sync
                self.sync_only = True
                with self.cond:
                    self.stop = True
                    self.cond.notify_all()
                for t in started:
                    t.join()
                with self.cond:
                    self.stop = False
                self.workers = []
            except BaseException:
                with self.cond:
                    self.stop = True
                    self.cond.notify_all()
                for t in started:
                    t.join()
                self.workers = []
                if self.arena and self.arena.value:
                    _ffi.free_aligned(self.arena)
                self.arena = None
                self.arena_bytes = 0
                self.max_threads = 0
                raise

    def _worker_loop(self, tid: int) -> None:
        seen_gen = 0
        cond = self.cond
        while True:
            with cond:
                while not self.stop and self.gen == seen_gen:
                    cond.wait()
                if self.stop:
                    return
                seen_gen = self.gen
                n = self.active_n_threads
                task_fn = self.active_task_fn
                task_ctx = self.active_task_ctx

            if tid < n and task_fn is not None:
                try:
                    task_fn(task_ctx, tid, n)
                    self.completed[tid] = True
                except BaseException as exc:
                    with cond:
                        if self.worker_error is None:
                            self.worker_error = exc

            with cond:
                self.pending -= 1
                if self.pending == 0:
                    cond.notify_all()

    def dispatch_cb(self, _pool_ctx, count_threads, task_fn, task_ctx) -> None:
        n = int(count_threads)
        self.invoked = True
        self.actual_count = n
        self.worker_error = None
        if n <= 0:
            return
        completed = self.completed
        for i in range(n):
            completed[i] = False

        # Synchronous path for n <= 1 or when pre-spawn fell back to sync_only
        if n == 1 or self.sync_only or len(self.workers) < n - 1:
            for tid in range(n):
                try:
                    task_fn(task_ctx, tid, n)
                    completed[tid] = True
                except BaseException as exc:
                    if self.worker_error is None:
                        self.worker_error = exc
            return

        cond = self.cond
        worker_count = len(self.workers)
        with cond:
            self.active_task_fn = task_fn
            self.active_task_ctx = task_ctx
            self.active_n_threads = n
            self.pending = worker_count
            self.gen += 1
            cond.notify_all()

        # Calling thread runs partition 0 concurrently with persistent workers 1..n-1
        try:
            task_fn(task_ctx, 0, n)
            completed[0] = True
        except BaseException as exc:
            with cond:
                if self.worker_error is None:
                    self.worker_error = exc

        # Hard epoch barrier: no worker can touch native task_ctx after this returns
        with cond:
            while self.pending > 0:
                cond.wait()
            self.active_task_fn = None
            self.active_task_ctx = None
            self.active_n_threads = 0

    def shutdown(self) -> None:
        with self.lock:
            workers = self.workers
            if workers:
                with self.cond:
                    self.stop = True
                    self.cond.notify_all()
                cur = threading.current_thread()
                for t in workers:
                    if t is not cur:
                        t.join()
                self.workers = []
            arena = self.arena
            if arena and arena.value:
                _ffi.free_aligned(arena)
            self.arena = None
            self.arena_bytes = 0
            self.max_threads = 0


class MtScratch:
    """Reusable 64-byte-aligned MT scratch buffer + persistent epoch-barrier worker pool.

    Pre-spawns `max_threads - 1` persistent daemon threads and pre-allocates the native
    scratch arena, completion slots, and `ctypes` callback once at construction time so
    steady-state MT ingestion spawns zero threads, queues zero lingering futures, and
    never allows any worker task to outlive the native `ocelot_encoder_ingest_batch_mt` call.
    """

    def __init__(self, config: Config, max_threads: int) -> None:
        n_thr = _u32(max_threads, "max_threads")
        if n_thr < 1:
            raise OcelotError(_ffi.OCELOT_INVALID_SIZE)
        ws = config.encoder_workspace_bytes()
        total = _size_mul(ws, n_thr, "mt_scratch_bytes")
        state = _MtPoolState(total, n_thr)
        self._state = state
        # Pre-allocate single ctypes callback bound to `_state` (no cycle back to `self`)
        self._c_runner = _ffi.THREAD_FN_TYPE(state.dispatch_cb)
        self._finalizer = weakref.finalize(self, state.shutdown)

    @property
    def max_threads(self) -> int:
        st = self._state
        with st.lock:
            return st.max_threads

    @property
    def byte_len(self) -> int:
        st = self._state
        with st.lock:
            return st.arena_bytes

    def close(self) -> None:
        fin = getattr(self, "_finalizer", None)
        if fin is not None:
            fin()
        self._c_runner = None

    def __enter__(self) -> "MtScratch":
        return self

    def __exit__(self, _exc_type, _exc, _tb) -> None:
        self.close()

    def __copy__(self):
        raise TypeError("MtScratch cannot be copied")

    def __deepcopy__(self, _memo):
        raise TypeError("MtScratch cannot be deep-copied")

    def __reduce__(self):
        raise TypeError("MtScratch cannot be pickled")

    def __reduce_ex__(self, _protocol):
        raise TypeError("MtScratch cannot be pickled")

class Encoder:
    def __init__(self, config: Config) -> None:
        self._lock = threading.RLock()
        self._arena: Optional[ctypes.c_void_p] = None
        self._handle: Optional[ctypes.c_void_p] = None
        self._mt_scratch: Optional[MtScratch] = None
        self._poisoned: bool = False
        self._ws_bytes: int = 0
        self._cfg: Optional[_FrozenConfig] = None

        frozen = config._freeze()
        raw = frozen.to_c()
        ws = ctypes.c_size_t(0)
        _check(_ffi.lib.ocelot_encoder_workspace_bytes(ctypes.byref(raw), ctypes.byref(ws)))
        self._ws_bytes = int(ws.value)
        self._arena = _ffi.alloc_aligned(self._ws_bytes, workspace_alignment())
        handle = ctypes.c_void_p(0)
        try:
            _check(_ffi.lib.ocelot_encoder_init(ctypes.byref(raw), self._arena, self._ws_bytes, ctypes.byref(handle)))
        except Exception:
            self.close()
            raise
        self._handle = handle
        self._cfg = frozen

    def close(self) -> None:
        lock = getattr(self, "_lock", None)
        if lock is None:
            return
        with lock:
            ms = getattr(self, "_mt_scratch", None)
            if ms is not None:
                ms.close()
                self._mt_scratch = None
            arena = getattr(self, "_arena", None)
            if arena and arena.value:
                _ffi.free_aligned(arena)
            self._arena = None
            self._handle = None
            self._poisoned = False

    def __enter__(self) -> "Encoder":
        return self

    def __exit__(self, *_args) -> None:
        self.close()

    def __del__(self) -> None:
        self.close()

    def __copy__(self):
        raise TypeError("Encoder cannot be copied")

    def __deepcopy__(self, _memo):
        raise TypeError("Encoder cannot be deep-copied")

    def __reduce__(self):
        raise TypeError("Encoder cannot be pickled")

    def __reduce_ex__(self, _protocol):
        raise TypeError("Encoder cannot be pickled")

    def _ensure_open_locked(self) -> _FrozenConfig:
        if self._poisoned or not self._handle or not self._handle.value or self._cfg is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        return self._cfg

    def reserve_mt_scratch(self, max_threads: int) -> None:
        n_thr = _u32(max_threads, "max_threads")
        if n_thr < 1:
            raise OcelotError(_ffi.OCELOT_INVALID_SIZE)
        with self._lock:
            cfg = self._ensure_open_locked()
            need = _size_mul(self._ws_bytes, n_thr, "mt_scratch_bytes")
            if (
                self._mt_scratch is not None
                and self._mt_scratch._state.arena is not None
                and self._mt_scratch._state.arena_bytes >= need
                and self._mt_scratch._state.max_threads >= n_thr
            ):
                return
            if self._mt_scratch is not None:
                self._mt_scratch.close()
                self._mt_scratch = None
            tmp_cfg = Config(
                profile=cfg.profile,
                key_bytes=cfg.key_bytes,
                max_keys=cfg.max_keys,
                max_cells=cfg.max_cells,
                max_diff=cfg.max_diff,
                flags=cfg.flags,
                isa_override=cfg.isa_override,
                session_id=cfg.session_id,
                channel_exporter=cfg.channel_exporter,
                remote_commitment=cfg.remote_commitment,
            )
            self._mt_scratch = MtScratch(tmp_cfg, n_thr)

    def reset(self, config: Config, keep_keys: bool = False) -> None:
        with self._lock:
            if not self._handle or not self._handle.value:
                raise OcelotError(_ffi.OCELOT_BAD_STATE)
            if self._poisoned and keep_keys:
                raise OcelotError(_ffi.OCELOT_BAD_STATE)
            frozen = config._freeze()
            raw = frozen.to_c()
            ws = ctypes.c_size_t(0)
            _check(_ffi.lib.ocelot_encoder_workspace_bytes(ctypes.byref(raw), ctypes.byref(ws)))
            _check(_ffi.lib.ocelot_encoder_reset(self._handle, ctypes.byref(raw), 1 if keep_keys else 0))
            self._cfg = frozen
            # Keep active workspace size synchronized with reset config (P1 fix: 64 -> 32 cells)
            self._ws_bytes = int(ws.value)
            if not keep_keys:
                self._poisoned = False

    def ingest_batch(self, keys) -> None:
        with self._lock:
            cfg = self._ensure_open_locked()
            kb = cfg.key_bytes
            with _borrowed_buffer(keys) as (ptr, nbytes):
                if kb == 0 or nbytes % kb != 0:
                    raise OcelotError(_ffi.OCELOT_INVALID_SIZE)
                _check(_ffi.lib.ocelot_encoder_ingest_batch(self._handle, ptr, nbytes // kb))

    def _run_mt_locked(self, ptr: ctypes.c_void_p, key_count: int, n_thr: int, scratch: MtScratch) -> None:
        eff_threads = min(n_thr, key_count)
        need = _size_mul(self._ws_bytes, eff_threads, "mt_scratch_bytes")
        state = scratch._state
        with state.lock:
            runner = scratch._c_runner
            if state.arena is None or not state.arena.value or runner is None:
                raise OcelotError(_ffi.OCELOT_BAD_STATE)
            if state.arena_bytes < need or state.max_threads < eff_threads:
                raise OcelotError(_ffi.OCELOT_BUFFER_TOO_SMALL)

            state.invoked = False
            state.actual_count = 0
            state.worker_error = None

            st = _ffi.lib.ocelot_encoder_ingest_batch_mt(
                self._handle,
                ptr,
                key_count,
                eff_threads,
                runner,
                None,
                state.arena,
                state.arena_bytes,
            )

            if state.invoked:
                actual = state.actual_count
                completed = state.completed
                all_done = 0 < actual <= len(completed)
                if all_done:
                    for i in range(actual):
                        if not completed[i]:
                            all_done = False
                            break
                if not all_done:
                    self._poisoned = True
                    if state.worker_error is not None:
                        raise state.worker_error
                    raise RuntimeError("ocelot MT worker partition failed to complete")
            if state.worker_error is not None:
                self._poisoned = True
                raise state.worker_error
            _check(st)

    def ingest_batch_mt_with_scratch(self, keys, num_threads: int, scratch: MtScratch) -> None:
        if not isinstance(scratch, MtScratch):
            raise TypeError("scratch must be an MtScratch instance")
        n_thr = _u32(num_threads, "num_threads")
        if n_thr < 1:
            raise OcelotError(_ffi.OCELOT_INVALID_SIZE)
        with self._lock:
            cfg = self._ensure_open_locked()
            kb = cfg.key_bytes
            with _borrowed_buffer(keys) as (ptr, nbytes):
                if kb == 0 or nbytes % kb != 0:
                    raise OcelotError(_ffi.OCELOT_INVALID_SIZE)
                key_count = nbytes // kb
                # P0-11: short-circuit <= 1 key or 1 thread directly without waking workers
                if key_count <= 1 or n_thr == 1:
                    state = scratch._state
                    with state.lock:
                        if state.arena is None or not state.arena.value or scratch._c_runner is None:
                            raise OcelotError(_ffi.OCELOT_BAD_STATE)
                    if key_count == 1 or (key_count > 1 and n_thr == 1):
                        _check(_ffi.lib.ocelot_encoder_ingest_batch(self._handle, ptr, key_count))
                    return
                self._run_mt_locked(ptr, key_count, n_thr, scratch)

    def ingest_batch_mt(self, keys, num_threads: int = 4) -> None:
        n_thr = _u32(num_threads, "num_threads")
        if n_thr < 1:
            raise OcelotError(_ffi.OCELOT_INVALID_SIZE)
        with self._lock:
            cfg = self._ensure_open_locked()
            kb = cfg.key_bytes
            with _borrowed_buffer(keys) as (ptr, nbytes):
                if kb == 0 or nbytes % kb != 0:
                    raise OcelotError(_ffi.OCELOT_INVALID_SIZE)
                key_count = nbytes // kb
                # P0-11: short-circuit <= 1 key or 1 thread BEFORE reserving MT scratch (0 B allocated!)
                if key_count == 0:
                    return
                if key_count == 1 or n_thr == 1:
                    _check(_ffi.lib.ocelot_encoder_ingest_batch(self._handle, ptr, key_count))
                    return
                eff_threads = min(n_thr, key_count)
                self.reserve_mt_scratch(eff_threads)
                scratch = self._mt_scratch
                if scratch is None:
                    raise OcelotError(_ffi.OCELOT_BAD_STATE)
                self._run_mt_locked(ptr, key_count, eff_threads, scratch)

    def add_key(self, key) -> None:
        with self._lock:
            cfg = self._ensure_open_locked()
            with _borrowed_buffer(key) as (ptr, nbytes):
                if nbytes != cfg.key_bytes:
                    raise OcelotError(_ffi.OCELOT_INVALID_SIZE)
                _check(_ffi.lib.ocelot_encoder_add_key(self._handle, ptr))

    def remove_key(self, key) -> None:
        with self._lock:
            cfg = self._ensure_open_locked()
            with _borrowed_buffer(key) as (ptr, nbytes):
                if nbytes != cfg.key_bytes:
                    raise OcelotError(_ffi.OCELOT_INVALID_SIZE)
                _check(_ffi.lib.ocelot_encoder_remove_key(self._handle, ptr))

    def merge_partial(self, src: "Encoder") -> None:
        if not isinstance(src, Encoder):
            raise TypeError("src must be an Encoder instance")
        if src is self:
            raise OcelotError(_ffi.OCELOT_INVALID_INPUT)
        first, second = (self, src) if id(self) < id(src) else (src, self)
        with first._lock, second._lock:
            self._ensure_open_locked()
            src._ensure_open_locked()
            _check(_ffi.lib.ocelot_encoder_merge_partial(self._handle, src._handle))

    def emit_cells(self, cell_start: int, cell_count: int) -> bytes:
        cs = _u32(cell_start, "cell_start")
        cc = _u32(cell_count, "cell_count")
        with self._lock:
            cfg = self._ensure_open_locked()
            cap = frame_bytes_bound(cfg.profile, cfg.flags, cs, cc)
            dst = (ctypes.c_uint8 * cap)()
            written = ctypes.c_size_t(0)
            _check(_ffi.lib.ocelot_encoder_emit_cells(self._handle, cs, cc, dst, cap, ctypes.byref(written)))
            return bytes(dst[: written.value])

    def emit_packet0(self) -> bytes:
        with self._lock:
            cfg = self._ensure_open_locked()
            cap = frame_bytes_bound(cfg.profile, cfg.flags, 0, OCELOT_PACKET0_CELLS)
            dst = (ctypes.c_uint8 * cap)()
            written = ctypes.c_size_t(0)
            _check(_ffi.lib.ocelot_encoder_emit_packet0(self._handle, dst, cap, ctypes.byref(written)))
            return bytes(dst[: written.value])


class Decoder:
    def __init__(self, config: Config) -> None:
        self._lock = threading.RLock()
        self._arena: Optional[ctypes.c_void_p] = None
        self._handle: Optional[ctypes.c_void_p] = None
        self._ws_bytes: int = 0
        self._cfg: Optional[_FrozenConfig] = None

        frozen = config._freeze()
        raw = frozen.to_c()
        ws = ctypes.c_size_t(0)
        _check(_ffi.lib.ocelot_decoder_workspace_bytes(ctypes.byref(raw), ctypes.byref(ws)))
        self._ws_bytes = int(ws.value)
        self._arena = _ffi.alloc_aligned(self._ws_bytes, workspace_alignment())
        handle = ctypes.c_void_p(0)
        try:
            _check(_ffi.lib.ocelot_decoder_init(ctypes.byref(raw), self._arena, self._ws_bytes, ctypes.byref(handle)))
        except Exception:
            self.close()
            raise
        self._handle = handle
        self._cfg = frozen

    def close(self) -> None:
        lock = getattr(self, "_lock", None)
        if lock is None:
            return
        with lock:
            arena = getattr(self, "_arena", None)
            if arena and arena.value:
                _ffi.free_aligned(arena)
            self._arena = None
            self._handle = None

    def __enter__(self) -> "Decoder":
        return self

    def __exit__(self, *_args) -> None:
        self.close()

    def __del__(self) -> None:
        self.close()

    def __copy__(self):
        raise TypeError("Decoder cannot be copied")

    def __deepcopy__(self, _memo):
        raise TypeError("Decoder cannot be deep-copied")

    def __reduce__(self):
        raise TypeError("Decoder cannot be pickled")

    def __reduce_ex__(self, _protocol):
        raise TypeError("Decoder cannot be pickled")

    def _ensure_open_locked(self) -> _FrozenConfig:
        if not self._handle or not self._handle.value or self._cfg is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        return self._cfg

    def reset(self, config: Config, keep_keys: bool = False) -> None:
        with self._lock:
            self._ensure_open_locked()
            frozen = config._freeze()
            raw = frozen.to_c()
            ws = ctypes.c_size_t(0)
            _check(_ffi.lib.ocelot_decoder_workspace_bytes(ctypes.byref(raw), ctypes.byref(ws)))
            _check(_ffi.lib.ocelot_decoder_reset(self._handle, ctypes.byref(raw), 1 if keep_keys else 0))
            self._cfg = frozen
            self._ws_bytes = int(ws.value)

    def ingest_local_batch(self, keys) -> None:
        with self._lock:
            cfg = self._ensure_open_locked()
            kb = cfg.key_bytes
            with _borrowed_buffer(keys) as (ptr, nbytes):
                if kb == 0 or nbytes % kb != 0:
                    raise OcelotError(_ffi.OCELOT_INVALID_SIZE)
                _check(_ffi.lib.ocelot_decoder_ingest_local_batch(self._handle, ptr, nbytes // kb))

    def ingest_remote_frame(self, frame) -> None:
        with self._lock:
            self._ensure_open_locked()
            with _borrowed_buffer(frame) as (ptr, nbytes):
                _check(_ffi.lib.ocelot_decoder_ingest_remote_frame(self._handle, ptr, nbytes))

    def try_packet0(self) -> DecodeProgress:
        with self._lock:
            self._ensure_open_locked()
            st = _ffi.lib.ocelot_decoder_try_packet0(self._handle)
            if st == _ffi.OCELOT_OK:
                return DecodeProgress.SOLVED
            if st in (_ffi.OCELOT_NEED_MORE, _ffi.OCELOT_INCOMPLETE):
                return DecodeProgress.NEED_MORE
            raise OcelotError(st)

    def step_peel(self, pop_budget: int = 0xFFFFFFFF) -> DecodeProgress:
        budget = _u32(pop_budget, "pop_budget")
        with self._lock:
            self._ensure_open_locked()
            st = _ffi.lib.ocelot_decoder_step_peel(self._handle, budget)
            if st == _ffi.OCELOT_OK:
                return DecodeProgress.SOLVED
            if st in (_ffi.OCELOT_NEED_MORE, _ffi.OCELOT_INCOMPLETE):
                return DecodeProgress.NEED_MORE
            if st == _ffi.OCELOT_MORE_WORK:
                return DecodeProgress.MORE_WORK
            if st == _ffi.OCELOT_STALLED:
                return DecodeProgress.STALLED
            raise OcelotError(st)

    def peel_all(self) -> DecodeProgress:
        return self.step_peel(0xFFFFFFFF)

    def try_s3_escape(self) -> DecodeProgress:
        with self._lock:
            self._ensure_open_locked()
            st = _ffi.lib.ocelot_decoder_try_s3_escape(self._handle)
            if st == _ffi.OCELOT_OK:
                return DecodeProgress.SOLVED
            if st in (_ffi.OCELOT_NEED_MORE, _ffi.OCELOT_INCOMPLETE):
                return DecodeProgress.NEED_MORE
            if st == _ffi.OCELOT_STALLED:
                return DecodeProgress.STALLED
            raise OcelotError(st)

    def diff_counts(self) -> Tuple[int, int]:
        with self._lock:
            self._ensure_open_locked()
            nr = ctypes.c_size_t(0)
            nl = ctypes.c_size_t(0)
            _check(_ffi.lib.ocelot_decoder_diff_counts(self._handle, ctypes.byref(nr), ctypes.byref(nl)))
            return int(nr.value), int(nl.value)

    def extract_diff(self) -> ReconcileDiff:
        with self._lock:
            cfg = self._ensure_open_locked()
            nr_c = ctypes.c_size_t(0)
            nl_c = ctypes.c_size_t(0)
            _check(_ffi.lib.ocelot_decoder_diff_counts(self._handle, ctypes.byref(nr_c), ctypes.byref(nl_c)))
            nr, nl = int(nr_c.value), int(nl_c.value)
            kb = cfg.key_bytes
            r_bytes = _size_mul(nr, kb, "only_remote_bytes")
            l_bytes = _size_mul(nl, kb, "only_local_bytes")
            r_buf = (ctypes.c_uint8 * r_bytes)() if nr > 0 else None
            l_buf = (ctypes.c_uint8 * l_bytes)() if nl > 0 else None
            _check(_ffi.lib.ocelot_decoder_extract_diff(self._handle, r_buf, nr, l_buf, nl))
            return ReconcileDiff(
                only_remote=bytes(r_buf) if r_buf is not None else b"",
                only_local=bytes(l_buf) if l_buf is not None else b"",
                key_bytes=kb,
            )


__all__ = [
    "Config",
    "DecodeProgress",
    "Decoder",
    "EXPORTS_30",
    "Encoder",
    "Isa",
    "LIB_PATH",
    "MtScratch",
    "OCELOT_API_VERSION",
    "OCELOT_FLAG_PINSKETCH_D32",
    "OCELOT_FLAG_PRF_AES128_MMO",
    "OCELOT_FLAG_S3_ESCAPE",
    "OCELOT_PACKET0_CELLS",
    "OCELOT_PINSKETCH_BYTES",
    "OCELOT_PINSKETCH_D32_CAPACITY",
    "OCELOT_SCHED_AUTO",
    "OCELOT_SCHED_BETA_120",
    "OCELOT_SCHED_BETA_162",
    "OCELOT_SCHED_HARMONIC",
    "OCELOT_WIRE_CONT_HEADER_BYTES",
    "OCELOT_WIRE_HEADER_BYTES",
    "OCELOT_WIRE_MAGIC_ANCHOR",
    "OCELOT_WIRE_MAGIC_CONT",
    "OCELOT_WORKSPACE_ALIGNMENT",
    "OcelotError",
    "Profile",
    "ReconcileDiff",
    "WireHeader",
    "active_isa",
    "api_version",
    "frame_bytes_bound",
    "recommended_max_diff",
    "status_string",
    "workspace_alignment",
]
