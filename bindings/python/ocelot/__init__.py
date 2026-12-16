"""Safe Python bindings for catid/ocelot (OCELOT_1.0, all 30 C99 exports)."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
import ctypes
from dataclasses import dataclass
from enum import IntEnum
import sys
import threading
from typing import Iterator, Optional, Tuple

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
            # Extract raw address without ctypes.cast to avoid retaining a cycle on writable bytearray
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


class MtScratch:
    """Reusable 64-byte-aligned MT scratch buffer + worker pool for zero-alloc MT ingestion."""

    def __init__(self, config: Config, max_threads: int) -> None:
        self._lock = threading.RLock()
        self._arena: Optional[ctypes.c_void_p] = None
        self._arena_bytes: int = 0
        self._max_threads: int = 0
        self._executor: Optional[ThreadPoolExecutor] = None

        n_thr = _u32(max_threads, "max_threads")
        if n_thr < 1:
            raise OcelotError(_ffi.OCELOT_INVALID_SIZE)
        ws = config.encoder_workspace_bytes()
        total = _size_mul(ws, n_thr, "mt_scratch_bytes")
        self._arena = _ffi.alloc_aligned(total, workspace_alignment())
        self._arena_bytes = total
        self._max_threads = n_thr

    def _get_executor(self) -> ThreadPoolExecutor:
        if self._executor is None and self._max_threads > 1:
            self._executor = ThreadPoolExecutor(max_workers=self._max_threads)
        return self._executor  # type: ignore[return-value]

    @property
    def max_threads(self) -> int:
        with self._lock:
            return self._max_threads

    def close(self) -> None:
        lock = getattr(self, "_lock", None)
        if lock is None:
            return
        with lock:
            ex = getattr(self, "_executor", None)
            if ex is not None:
                ex.shutdown(wait=True)
                self._executor = None
            arena = getattr(self, "_arena", None)
            if arena and arena.value:
                _ffi.free_aligned(arena)
            self._arena = None
            self._arena_bytes = 0
            self._max_threads = 0

    def __enter__(self) -> "MtScratch":
        return self

    def __exit__(self, *_args) -> None:
        self.close()

    def __del__(self) -> None:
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
                and self._mt_scratch._arena is not None
                and self._mt_scratch._arena_bytes >= need
                and self._mt_scratch._max_threads >= n_thr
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
            _check(_ffi.lib.ocelot_encoder_reset(self._handle, ctypes.byref(raw), 1 if keep_keys else 0))
            self._cfg = frozen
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

    def _run_mt_locked(self, keys, num_threads: int, scratch: MtScratch) -> None:
        cfg = self._ensure_open_locked()
        n_thr = _u32(num_threads, "num_threads")
        if n_thr < 1:
            raise OcelotError(_ffi.OCELOT_INVALID_SIZE)
        need = _size_mul(self._ws_bytes, n_thr, "mt_scratch_bytes")
        with scratch._lock:
            if scratch._arena is None or not scratch._arena.value:
                raise OcelotError(_ffi.OCELOT_BAD_STATE)
            if scratch._arena_bytes < need or scratch._max_threads < n_thr:
                raise OcelotError(_ffi.OCELOT_BUFFER_TOO_SMALL)

            kb = cfg.key_bytes
            completed = [False] * n_thr
            worker_error: list = [None]
            invoked = [False]

            @_ffi.THREAD_FN_TYPE
            def _runner(_pool_ctx, count_threads, task_fn, task_ctx):
                invoked[0] = True
                n = int(count_threads)
                if n <= 0:
                    return
                if n == 1:
                    try:
                        task_fn(task_ctx, 0, 1)
                        completed[0] = True
                    except BaseException as exc:
                        worker_error[0] = exc
                    return

                futs = []
                started = [False] * n
                try:
                    ex = scratch._get_executor()
                    for tid in range(n):
                        def _run_part(t=tid):
                            task_fn(task_ctx, t, n)
                            completed[t] = True

                        fut = ex.submit(_run_part)
                        started[tid] = True
                        futs.append((tid, fut))
                except BaseException:
                    # Thread creation / submission failed: execute unstarted partitions
                    # synchronously on calling thread so every partition runs exactly once.
                    pass

                for tid in range(n):
                    if not started[tid]:
                        try:
                            task_fn(task_ctx, tid, n)
                            completed[tid] = True
                        except BaseException as exc:
                            if worker_error[0] is None:
                                worker_error[0] = exc

                for tid, fut in futs:
                    try:
                        fut.result()
                    except BaseException as exc:
                        if not completed[tid]:
                            try:
                                task_fn(task_ctx, tid, n)
                                completed[tid] = True
                            except BaseException as fallback_exc:
                                if worker_error[0] is None:
                                    worker_error[0] = fallback_exc
                        elif worker_error[0] is None:
                            worker_error[0] = exc

            with _borrowed_buffer(keys) as (ptr, nbytes):
                if kb == 0 or nbytes % kb != 0:
                    raise OcelotError(_ffi.OCELOT_INVALID_SIZE)
                st = _ffi.lib.ocelot_encoder_ingest_batch_mt(
                    self._handle,
                    ptr,
                    nbytes // kb,
                    n_thr,
                    _runner,
                    None,
                    scratch._arena,
                    scratch._arena_bytes,
                )

            if invoked[0] and not all(completed):
                # Never allow partial / untouched worker scratch to commit a corrupt sketch.
                self._poisoned = True
                if worker_error[0] is not None:
                    raise worker_error[0]
                raise RuntimeError("ocelot MT worker partition failed to complete")
            if worker_error[0] is not None:
                self._poisoned = True
                raise worker_error[0]
            _check(st)

    def ingest_batch_mt_with_scratch(self, keys, num_threads: int, scratch: MtScratch) -> None:
        if not isinstance(scratch, MtScratch):
            raise TypeError("scratch must be an MtScratch instance")
        with self._lock:
            self._run_mt_locked(keys, num_threads, scratch)

    def ingest_batch_mt(self, keys, num_threads: int = 4) -> None:
        with self._lock:
            self.reserve_mt_scratch(num_threads)
            assert self._mt_scratch is not None
            self._run_mt_locked(keys, num_threads, self._mt_scratch)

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
            _check(_ffi.lib.ocelot_decoder_reset(self._handle, ctypes.byref(raw), 1 if keep_keys else 0))
            self._cfg = frozen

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
