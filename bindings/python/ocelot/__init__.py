"""Safe Python bindings for catid/ocelot (OCELOT_1.0, all 61 C99 exports)."""
import ctypes
from dataclasses import dataclass
from enum import IntEnum
import sys
from typing import Callable, Optional, Sequence, Tuple

from . import _ffi
try:
    from . import _py_mt
except ImportError as _exc:
    raise RuntimeError(
        "ocelot._py_mt extension not found; build bindings/python with "
        "`python3 setup.py build_ext --inplace`"
    ) from _exc
from ._ffi import (
    OCELOT_API_VERSION,
    LIB_PATH,
    OCELOT_STREAM_FLAG_PINSKETCH_D32,
    OCELOT_STREAM_FLAG_PRF_AES128_MMO,
    OCELOT_STREAM_FLAG_S3_ESCAPE,
    OCELOT_STREAM_PACKET0_CELLS,
    OCELOT_STREAM_PINSKETCH_BYTES,
    OCELOT_STREAM_PINSKETCH_D32_CAPACITY,
    OCELOT_STREAM_SCHED_AUTO,
    OCELOT_STREAM_SCHED_BETA_120,
    OCELOT_STREAM_SCHED_BETA_162,
    OCELOT_STREAM_SCHED_HARMONIC,
    OCELOT_STREAM_WIRE_CONT_HEADER_BYTES,
    OCELOT_STREAM_WIRE_HEADER_BYTES,
    OCELOT_STREAM_WIRE_MAGIC_ANCHOR,
    OCELOT_STREAM_WIRE_MAGIC_CONT,
    OCELOT_WORKSPACE_ALIGNMENT,
)


class StreamProfile(IntEnum):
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


_py_mt.set_error_type(OcelotError)


def _check(st: int) -> None:
    if st != _ffi.OCELOT_OK:
        raise OcelotError(st)


def _u8(v: int, name: str) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or v < 0 or v > 0xFF:
        raise OverflowError(f"{name} out of uint8 range [0, 255]: {v!r}")
    return int(v)


def _u32(v: int, name: str) -> int:
    if type(v) is int:
        if 0 <= v <= 0xFFFFFFFF:
            return v
        raise OverflowError(f"{name} out of uint32 range [0, 2^32-1]: {v!r}")
    if isinstance(v, bool) or not isinstance(v, int) or v < 0 or v > 0xFFFFFFFF:
        raise OverflowError(f"{name} out of uint32 range [0, 2^32-1]: {v!r}")
    return int(v)


def _i32(v: int, name: str) -> int:
    if isinstance(v, bool) or not isinstance(v, int) or v < -0x80000000 or v > 0x7FFFFFFF:
        raise OverflowError(f"{name} out of int32 range: {v!r}")
    return int(v)


def _slice_c_u8_array(buf, n: int) -> bytes:
    if n <= 0:
        return b""
    if n > len(buf):
        raise OcelotError(_ffi.OCELOT_CORRUPT)
    return ctypes.string_at(buf, n) if n <= 0x7FFFFFFF else memoryview(buf).cast("B")[:n].tobytes()


def _size_mul(a: int, b: int, name: str) -> int:
    prod = a * b
    if prod < 0 or prod > sys.maxsize:
        raise OverflowError(f"{name} exceeds size_t/ssize_t limit: {a} * {b}")
    return prod


def _fn_addr(fn) -> int:
    addr = ctypes.cast(fn, ctypes.c_void_p).value
    if not addr:
        raise RuntimeError(f"failed to resolve native symbol address for {fn!r}")
    return int(addr)


_FN_ENC_INIT: int = _fn_addr(_ffi.lib.ocelot_stream_encoder_init)
_FN_ENC_RESET: int = _fn_addr(_ffi.lib.ocelot_stream_encoder_reset)
_FN_DEC_INIT: int = _fn_addr(_ffi.lib.ocelot_stream_decoder_init)
_FN_DEC_RESET: int = _fn_addr(_ffi.lib.ocelot_stream_decoder_reset)
_FN_ENC_INGEST_ST: int = _fn_addr(_ffi.lib.ocelot_stream_encoder_ingest_batch)
_FN_ENC_INGEST_MT: int = _fn_addr(_ffi.lib.ocelot_stream_encoder_ingest_batch_mt)
_FN_ENC_ADD_KEY: int = _fn_addr(_ffi.lib.ocelot_stream_encoder_add_key)
_FN_ENC_REMOVE_KEY: int = _fn_addr(_ffi.lib.ocelot_stream_encoder_remove_key)
_FN_DEC_INGEST_LOCAL: int = _fn_addr(_ffi.lib.ocelot_stream_decoder_ingest_local_batch)
_FN_DEC_INGEST_LOCAL_MT: int = _fn_addr(_ffi.lib.ocelot_stream_decoder_ingest_local_batch_mt)
_FN_DEC_INGEST_FRAME: int = _fn_addr(_ffi.lib.ocelot_stream_decoder_ingest_remote_frame)
_FN_WIRE_HDR_DECODE: int = _fn_addr(_ffi.lib.ocelot_stream_wire_header_decode)

def api_version() -> int:
    return int(_ffi.lib.ocelot_api_version())


def status_string(code: int) -> str:
    raw = _ffi.lib.ocelot_status_string(_i32(code, "status"))
    return raw.decode("ascii") if raw else "OCELOT_UNKNOWN"


def active_isa(override: Isa = Isa.AUTO) -> Isa:
    out = ctypes.c_uint32(0)
    _check(_ffi.lib.ocelot_active_isa(_u32(int(override), "override"), ctypes.byref(out)))
    return Isa(out.value)


def stream_recommended_max_diff(set_cardinality: int, key_bytes: int, profile: StreamProfile) -> int:
    return int(
        _ffi.lib.ocelot_stream_recommended_max_diff(
            _u32(set_cardinality, "set_cardinality"),
            _u32(key_bytes, "key_bytes"),
            _u32(int(profile), "profile"),
        )
    )


def workspace_alignment() -> int:
    return int(_ffi.lib.ocelot_workspace_alignment())


def stream_burst_interleave32_frame(slot_idx: int) -> int:
    return int(_ffi.lib.ocelot_stream_burst_interleave32_frame(_u32(slot_idx, 'slot_idx')))


def stream_schedule_tx_frame(tx_slot: int, anchor_dup_slot: int, use_interleave32: bool = False) -> int:
    return int(
        _ffi.lib.ocelot_stream_schedule_tx_frame(
            _u32(tx_slot, 'tx_slot'),
            _u32(anchor_dup_slot, 'anchor_dup_slot'),
            1 if use_interleave32 else 0,
        )
    )


def stream_frame_bytes_bound(profile: StreamProfile, flags: int, cell_start: int, cell_count: int) -> int:
    out = ctypes.c_size_t(0)
    _check(
        _ffi.lib.ocelot_stream_frame_bytes_bound(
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
    profile: StreamProfile
    key_bytes: int
    max_keys: int
    max_cells: int
    max_diff: int
    flags: int
    isa_override: Isa
    session_id: bytes
    channel_exporter: Optional[bytes]
    remote_commitment: Optional[bytes]

    def to_c(self) -> _ffi.OcelotStreamConfigC:
        raw = _ffi.OcelotStreamConfigC()
        _check(_ffi.lib.ocelot_stream_config_init(ctypes.byref(raw), ctypes.sizeof(raw)))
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
class StreamConfig:
    """Session configuration mirroring the 128-byte `ocelot_stream_config_t`.

    Defaults match C's `ocelot_stream_config_init` (including `flags = OCELOT_STREAM_FLAG_S3_ESCAPE`).
    Handles snapshot an immutable copy at `init`/`reset` so mutating a caller's `StreamConfig`
    afterward cannot affect active encoders or decoders.
    """

    profile: StreamProfile
    key_bytes: int
    max_keys: int
    max_cells: int
    max_diff: int
    flags: int = OCELOT_STREAM_FLAG_S3_ESCAPE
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
            profile=StreamProfile(_u32(int(self.profile), "profile")),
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

    def _to_c(self) -> _ffi.OcelotStreamConfigC:
        return self._freeze().to_c()

    def encoder_workspace_bytes(self) -> int:
        raw = self._to_c()
        out = ctypes.c_size_t(0)
        _check(_ffi.lib.ocelot_stream_encoder_workspace_bytes(ctypes.byref(raw), ctypes.byref(out)))
        return int(out.value)

    def encoder_mt_scratch_bytes(self, num_threads: int) -> int:
        n_thr = _u32(num_threads, "num_threads")
        raw = self._to_c()
        out = ctypes.c_size_t(0)
        _check(_ffi.lib.ocelot_stream_encoder_mt_scratch_bytes(ctypes.byref(raw), n_thr, ctypes.byref(out)))
        return int(out.value)

    def decoder_mt_scratch_bytes(self, num_threads: int) -> int:
        n_thr = _u32(num_threads, 'num_threads')
        raw = self._to_c()
        out = ctypes.c_size_t(0)
        _check(_ffi.lib.ocelot_stream_decoder_mt_scratch_bytes(ctypes.byref(raw), n_thr, ctypes.byref(out)))
        return int(out.value)

    def decoder_workspace_bytes(self) -> int:
        raw = self._to_c()
        out = ctypes.c_size_t(0)
        _check(_ffi.lib.ocelot_stream_decoder_workspace_bytes(ctypes.byref(raw), ctypes.byref(out)))
        return int(out.value)

    def pinsketch_workspace_bytes(self) -> Tuple[int, int]:
        raw = self._to_c()
        enc = ctypes.c_size_t(0)
        dec = ctypes.c_size_t(0)
        _check(_ffi.lib.ocelot_stream_pinsketch_workspace_bytes(ctypes.byref(raw), ctypes.byref(enc), ctypes.byref(dec)))
        return int(enc.value), int(dec.value)


@dataclass
class StreamWireHeader:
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
        raw = _ffi.OcelotStreamWireHeaderC()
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
        _check(_ffi.lib.ocelot_stream_wire_header_encode(ctypes.byref(raw), dst, 64, ctypes.byref(written)))
        n = int(written.value)
        return _slice_c_u8_array(dst, n)

    @classmethod
    def decode(cls, data) -> Tuple["StreamWireHeader", int]:
        raw = _ffi.OcelotStreamWireHeaderC()
        st, consumed = _py_mt.wire_header_decode_fast(_FN_WIRE_HDR_DECODE, data, ctypes.addressof(raw))
        _check(st)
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
            int(consumed),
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


class StreamMtScratch:
    """Reusable 64-byte-aligned MT scratch buffer + C-owned persistent pthread pool.

    Both the aligned scratch arena and the persistent `max_threads - 1` native pthreads
    are owned atomically by `_py_mt.NativeScratch`. Locking, dispatch barriers, and
    teardown execute strictly in C (`0 B` `tracemalloc` overhead, `0` thread spawns on
    steady-state calls, and `0` leaked workers or arena bytes under real `SIGINT`).
    """

    def __init__(self, config: StreamConfig, max_threads: int, *, _fail_after: int = -1) -> None:
        n_thr = _u32(max_threads, "max_threads")
        if n_thr < 1:
            raise OcelotError(_ffi.OCELOT_INVALID_SIZE)
        total = config.encoder_mt_scratch_bytes(n_thr)
        self._native = _py_mt.NativeScratch(total, workspace_alignment(), n_thr, _fail_after)

    @classmethod
    def for_decoder(cls, config: StreamConfig, max_threads: int) -> 'StreamMtScratch':
        n_thr = _u32(max_threads, 'max_threads')
        if n_thr < 1:
            raise OcelotError(_ffi.OCELOT_INVALID_SIZE)
        total = config.decoder_mt_scratch_bytes(n_thr)
        obj = cls.__new__(cls)
        obj._native = _py_mt.NativeScratch(total, workspace_alignment(), n_thr, -1)
        return obj

    @property
    def max_threads(self) -> int:
        return int(self._native.max_threads)

    @property
    def byte_len(self) -> int:
        return int(self._native.byte_len)

    def close(self) -> None:
        native = getattr(self, "_native", None)
        if native is not None:
            native.close()

    def __del__(self) -> None:
        native = getattr(self, "_native", None)
        if native is not None:
            native.finalize()

    def __enter__(self) -> "StreamMtScratch":
        return self

    def __exit__(self, _exc_type, _exc, _tb) -> None:
        self.close()

    def __copy__(self):
        raise TypeError("StreamMtScratch cannot be copied")

    def __deepcopy__(self, _memo):
        raise TypeError("StreamMtScratch cannot be deep-copied")

    def __reduce__(self):
        raise TypeError("StreamMtScratch cannot be pickled")

    def __reduce_ex__(self, _protocol):
        raise TypeError("StreamMtScratch cannot be pickled")


class StreamEncoder:
    def __init__(self, config: StreamConfig) -> None:
        self._native = None
        self._arena: Optional[ctypes.c_void_p] = None
        self._handle: Optional[ctypes.c_void_p] = None
        self._handle_addr: int = 0
        self._mt_scratch: Optional[StreamMtScratch] = None
        self._ws_bytes: int = 0
        self._mt_unit_bytes: int = 0
        self._cfg: Optional[_FrozenConfig] = None

        frozen = config._freeze()
        raw = frozen.to_c()
        ws = ctypes.c_size_t(0)
        mt_unit = ctypes.c_size_t(0)
        _check(_ffi.lib.ocelot_stream_encoder_workspace_bytes(ctypes.byref(raw), ctypes.byref(ws)))
        _check(_ffi.lib.ocelot_stream_encoder_mt_scratch_bytes(ctypes.byref(raw), 2, ctypes.byref(mt_unit)))
        self._ws_bytes = int(ws.value)
        self._mt_unit_bytes = int(mt_unit.value)
        native = _py_mt.NativeArena(self._ws_bytes, workspace_alignment())
        self._native = native
        arena_ptr = ctypes.c_void_p(native.addr)
        self._arena = arena_ptr
        handle = ctypes.c_void_p(0)
        try:
            _check(_ffi.lib.ocelot_stream_encoder_init(ctypes.byref(raw), arena_ptr, self._ws_bytes, ctypes.byref(handle)))
            handle_addr = int(handle.value)
            native.set_state(handle_addr, frozen.key_bytes, self._mt_unit_bytes)
            self._handle = handle
            self._handle_addr = handle_addr
            self._cfg = frozen
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        native = getattr(self, "_native", None)
        if native is None:
            return
        try:
            native.close()
        finally:
            if native.is_closed:
                ms = getattr(self, "_mt_scratch", None)
                self._mt_scratch = None
                try:
                    if ms is not None:
                        ms.close()
                finally:
                    self._arena = None
                    self._handle = None
                    self._handle_addr = 0

    def __enter__(self) -> "StreamEncoder":
        return self

    def __exit__(self, *_args) -> None:
        self.close()

    def __del__(self) -> None:
        ms = getattr(self, "_mt_scratch", None)
        self._mt_scratch = None
        if ms is not None:
            ms_nat = getattr(ms, "_native", None)
            if ms_nat is not None:
                ms_nat.finalize()
        native = getattr(self, "_native", None)
        if native is not None:
            native.finalize()
        self._arena = None
        self._handle = None
        self._handle_addr = 0

    def __copy__(self):
        raise TypeError("StreamEncoder cannot be copied")

    def __deepcopy__(self, _memo):
        raise TypeError("StreamEncoder cannot be deep-copied")

    def __reduce__(self):
        raise TypeError("StreamEncoder cannot be pickled")

    def __reduce_ex__(self, _protocol):
        raise TypeError("StreamEncoder cannot be pickled")

    def _ensure_open_locked(self) -> _FrozenConfig:
        if (
            self._native is None
            or not self._native.is_open
            or self._handle is None
            or self._handle_addr == 0
            or self._cfg is None
        ):
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        return self._cfg

    def reserve_mt_scratch(self, max_threads: int) -> None:
        n_thr = _u32(max_threads, "max_threads")
        if n_thr < 1:
            raise OcelotError(_ffi.OCELOT_INVALID_SIZE)
        native = self._native
        if native is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        with native:
            cfg = self._ensure_open_locked()
            if not native.begin_mutation():
                raise OcelotError(_ffi.OCELOT_BAD_STATE)
            new_ms = None
            published = False
            try:
                need = 0 if n_thr <= 1 else _size_mul(self._mt_unit_bytes, n_thr - 1, "mt_scratch_bytes")
                ms = self._mt_scratch
                if ms is not None and ms.byte_len >= need and ms.max_threads >= n_thr:
                    return
                tmp_cfg = StreamConfig(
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
                new_ms = StreamMtScratch(tmp_cfg, n_thr)
                if self._ensure_open_locked() is not cfg:
                    raise OcelotError(_ffi.OCELOT_BAD_STATE)
                cur_ms = self._mt_scratch
                if cur_ms is not None and cur_ms.byte_len >= need and cur_ms.max_threads >= n_thr:
                    return
                if self._ensure_open_locked() is not cfg:
                    raise OcelotError(_ffi.OCELOT_BAD_STATE)
                self._mt_scratch = new_ms
                published = True
                if cur_ms is not None:
                    cur_ms.close()
            finally:
                if not published and new_ms is not None:
                    new_ms.close()
                native.end_mutation()

    def reset(self, config: StreamConfig, keep_keys: bool = False) -> None:
        native = self._native
        if native is None or native.is_closed:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        keep_b = bool(keep_keys)
        frozen = config._freeze()
        raw = frozen.to_c()
        ws = ctypes.c_size_t(0)
        mt_unit = ctypes.c_size_t(0)
        _check(_ffi.lib.ocelot_stream_encoder_workspace_bytes(ctypes.byref(raw), ctypes.byref(ws)))
        _check(_ffi.lib.ocelot_stream_encoder_mt_scratch_bytes(ctypes.byref(raw), 2, ctypes.byref(mt_unit)))
        new_ws = int(ws.value)
        new_mt_unit = int(mt_unit.value)
        raw_mv = memoryview(raw).cast("B")
        with native:
            rst_epoch = 0
            committed = False
            try:
                rst_epoch = native.begin_reset()
                if rst_epoch == 0:
                    raise OcelotError(_ffi.OCELOT_BAD_STATE)
                fork_inv = native.is_fork_invalidated
                poisoned = native.is_poisoned
                if (fork_inv or poisoned) and keep_b:
                    raise OcelotError(_ffi.OCELOT_BAD_STATE)
                if (not fork_inv and not poisoned and not native.is_open) or self._handle is None or self._handle_addr == 0:
                    raise OcelotError(_ffi.OCELOT_BAD_STATE)
                reinit = bool(fork_inv)
                if reinit:
                    raw_addr = native.raw_addr
                    if raw_addr == 0 or new_ws > self._ws_bytes:
                        raise OcelotError(_ffi.OCELOT_BUFFER_TOO_SMALL if new_ws > self._ws_bytes else _ffi.OCELOT_BAD_STATE)
                else:
                    raw_addr = 0
                st, new_handle_addr, exec_epoch = native.exec_reset(
                    False,
                    reinit,
                    _FN_ENC_INIT if reinit else _FN_ENC_RESET,
                    raw_mv,
                    1 if keep_b else 0,
                    frozen.key_bytes,
                    new_mt_unit,
                )
                if exec_epoch != 0:
                    rst_epoch = exec_epoch
                if st != _ffi.OCELOT_OK:
                    raise OcelotError(st)
                if reinit:
                    self._arena = ctypes.c_void_p(raw_addr)
                    self._handle = ctypes.c_void_p(new_handle_addr)
                    self._handle_addr = int(new_handle_addr)
                self._cfg = frozen
                self._mt_unit_bytes = new_mt_unit
                if not native.commit_reset(rst_epoch):
                    raise OcelotError(_ffi.OCELOT_BAD_STATE)
                committed = True
            finally:
                if not committed and rst_epoch != 0:
                    try:
                        if native.abort_reset(rst_epoch):
                            self._cfg = None
                    finally:
                        native.release_reset(rst_epoch)

    def ingest_batch(self, keys) -> None:
        st = _py_mt.enc_ingest_batch_fast(_FN_ENC_INGEST_ST, self._native, keys)
        if st != 0:
            raise OcelotError(st)

    def ingest_batch_mt_with_scratch(self, keys, num_threads: int, scratch: StreamMtScratch) -> None:
        if not isinstance(scratch, StreamMtScratch):
            raise TypeError("scratch must be an StreamMtScratch instance")
        n_thr = _u32(num_threads, "num_threads")
        if n_thr < 1:
            raise OcelotError(_ffi.OCELOT_INVALID_SIZE)
        st = _py_mt.enc_ingest_batch_mt_fast(
            _FN_ENC_INGEST_ST,
            _FN_ENC_INGEST_MT,
            self._native,
            keys,
            n_thr,
            scratch._native,
            0,
        )
        if st != 0:
            raise OcelotError(st)

    def ingest_batch_mt(self, keys, num_threads: int = 4) -> None:
        n_thr = _u32(num_threads, "num_threads")
        if n_thr < 1:
            raise OcelotError(_ffi.OCELOT_INVALID_SIZE)
        retries = 0
        while True:
            scratch = self._mt_scratch
            st = _py_mt.enc_ingest_batch_mt_fast(
                _FN_ENC_INGEST_ST,
                _FN_ENC_INGEST_MT,
                self._native,
                keys,
                n_thr,
                scratch._native if scratch is not None else None,
                1,
            )
            if st >= 0:
                if st != 0:
                    raise OcelotError(st)
                return
            if retries >= 4:
                raise OcelotError(_ffi.OCELOT_BUFFER_TOO_SMALL)
            retries += 1
            # Reserve/grow scratch under self._native, then retry OUTSIDE self._native
            # so custom __buffer__ exporters awaiting another thread never deadlock.
            self.reserve_mt_scratch(-st)

    def add_key(self, key) -> None:
        st = _py_mt.enc_key_op_fast(_FN_ENC_ADD_KEY, self._native, key)
        if st != 0:
            raise OcelotError(st)

    def remove_key(self, key) -> None:
        st = _py_mt.enc_key_op_fast(_FN_ENC_REMOVE_KEY, self._native, key)
        if st != 0:
            raise OcelotError(st)

    def merge_partial(self, src: "StreamEncoder") -> None:
        if not isinstance(src, StreamEncoder):
            raise TypeError("src must be an StreamEncoder instance")
        if src is self:
            raise OcelotError(_ffi.OCELOT_INVALID_INPUT)
        if self._native is None or src._native is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        first, second = (self, src) if id(self) < id(src) else (src, self)
        with first._native, second._native:
            self._ensure_open_locked()
            src._ensure_open_locked()
            if not self._native.begin_mutation():
                raise OcelotError(_ffi.OCELOT_BAD_STATE)
            try:
                _check(_ffi.lib.ocelot_stream_encoder_merge_partial(self._handle, src._handle))
            finally:
                self._native.end_mutation()

    def emit_cells(self, cell_start: int, cell_count: int) -> bytes:
        cs = _u32(cell_start, "cell_start")
        cc = _u32(cell_count, "cell_count")
        native = self._native
        if native is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        with native:
            cfg = self._ensure_open_locked()
            cap = stream_frame_bytes_bound(cfg.profile, cfg.flags, cs, cc)
            dst = (ctypes.c_uint8 * cap)()
            written = ctypes.c_size_t(0)
            _check(_ffi.lib.ocelot_stream_encoder_emit_cells(self._handle, cs, cc, dst, cap, ctypes.byref(written)))
            n = int(written.value)
            return _slice_c_u8_array(dst, n)

    def emit_packet0(self) -> bytes:
        native = self._native
        if native is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        with native:
            cfg = self._ensure_open_locked()
            cap = stream_frame_bytes_bound(cfg.profile, cfg.flags, 0, OCELOT_STREAM_PACKET0_CELLS)
            dst = (ctypes.c_uint8 * cap)()
            written = ctypes.c_size_t(0)
            _check(_ffi.lib.ocelot_stream_encoder_emit_packet0(self._handle, dst, cap, ctypes.byref(written)))
            n = int(written.value)
            return _slice_c_u8_array(dst, n)


class StreamDecoder:
    def __init__(self, config: StreamConfig) -> None:
        self._native = None
        self._arena: Optional[ctypes.c_void_p] = None
        self._handle: Optional[ctypes.c_void_p] = None
        self._handle_addr: int = 0
        self._dec_mt_scratch: Optional[StreamMtScratch] = None
        self._ws_bytes: int = 0
        self._mt_unit_bytes: int = 0
        self._cfg: Optional[_FrozenConfig] = None

        frozen = config._freeze()
        raw = frozen.to_c()
        ws = ctypes.c_size_t(0)
        _check(_ffi.lib.ocelot_stream_decoder_workspace_bytes(ctypes.byref(raw), ctypes.byref(ws)))
        mt_unit = ctypes.c_size_t(0)
        if frozen.max_keys == 0:
            _check(_ffi.lib.ocelot_stream_decoder_mt_scratch_bytes(ctypes.byref(raw), 2, ctypes.byref(mt_unit)))
        self._ws_bytes = int(ws.value)
        self._mt_unit_bytes = int(mt_unit.value)
        native = _py_mt.NativeArena(self._ws_bytes, workspace_alignment())
        self._native = native
        arena_ptr = ctypes.c_void_p(native.addr)
        self._arena = arena_ptr
        handle = ctypes.c_void_p(0)
        try:
            _check(_ffi.lib.ocelot_stream_decoder_init(ctypes.byref(raw), arena_ptr, self._ws_bytes, ctypes.byref(handle)))
            handle_addr = int(handle.value)
            native.set_state(handle_addr, frozen.key_bytes, self._mt_unit_bytes)
            self._handle = handle
            self._handle_addr = handle_addr
            self._cfg = frozen
        except BaseException:
            self.close()
            raise

    def close(self) -> None:
        native = getattr(self, "_native", None)
        if native is None:
            return
        try:
            native.close()
        finally:
            if native.is_closed:
                dms = getattr(self, '_dec_mt_scratch', None)
                self._dec_mt_scratch = None
                if dms is not None:
                    dms.close()
                self._arena = None
                self._handle = None
                self._handle_addr = 0

    def __enter__(self) -> "StreamDecoder":
        return self

    def __exit__(self, *_args) -> None:
        self.close()

    def __del__(self) -> None:
        dms = getattr(self, "_dec_mt_scratch", None)
        self._dec_mt_scratch = None
        if dms is not None:
            dms_nat = getattr(dms, "_native", None)
            if dms_nat is not None:
                dms_nat.finalize()
        native = getattr(self, "_native", None)
        if native is not None:
            native.finalize()
        self._arena = None
        self._handle = None
        self._handle_addr = 0

    def __copy__(self):
        raise TypeError("StreamDecoder cannot be copied")

    def __deepcopy__(self, _memo):
        raise TypeError("StreamDecoder cannot be deep-copied")

    def __reduce__(self):
        raise TypeError("StreamDecoder cannot be pickled")

    def __reduce_ex__(self, _protocol):
        raise TypeError("StreamDecoder cannot be pickled")

    def _ensure_open_locked(self) -> _FrozenConfig:
        if (
            self._native is None
            or not self._native.is_open
            or self._handle is None
            or self._handle_addr == 0
            or self._cfg is None
        ):
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        return self._cfg

    def reset(self, config: StreamConfig, keep_keys: bool = False) -> None:
        native = self._native
        if native is None or native.is_closed:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        keep_b = bool(keep_keys)
        frozen = config._freeze()
        raw = frozen.to_c()
        ws = ctypes.c_size_t(0)
        _check(_ffi.lib.ocelot_stream_decoder_workspace_bytes(ctypes.byref(raw), ctypes.byref(ws)))
        mt_u = ctypes.c_size_t(0)
        if frozen.max_keys == 0:
            _check(_ffi.lib.ocelot_stream_decoder_mt_scratch_bytes(ctypes.byref(raw), 2, ctypes.byref(mt_u)))
        new_ws = int(ws.value)
        new_mt_unit = int(mt_u.value)
        raw_mv = memoryview(raw).cast("B")
        with native:
            rst_epoch = 0
            committed = False
            try:
                rst_epoch = native.begin_reset()
                if rst_epoch == 0:
                    raise OcelotError(_ffi.OCELOT_BAD_STATE)
                fork_inv = native.is_fork_invalidated
                poisoned = native.is_poisoned
                if (fork_inv or poisoned) and keep_b:
                    raise OcelotError(_ffi.OCELOT_BAD_STATE)
                if (not fork_inv and not poisoned and not native.is_open) or self._handle is None or self._handle_addr == 0:
                    raise OcelotError(_ffi.OCELOT_BAD_STATE)
                reinit = bool(fork_inv)
                if reinit:
                    raw_addr = native.raw_addr
                    if raw_addr == 0 or new_ws > self._ws_bytes:
                        raise OcelotError(_ffi.OCELOT_BUFFER_TOO_SMALL if new_ws > self._ws_bytes else _ffi.OCELOT_BAD_STATE)
                else:
                    raw_addr = 0
                st, new_handle_addr, exec_epoch = native.exec_reset(
                    True,
                    reinit,
                    _FN_DEC_INIT if reinit else _FN_DEC_RESET,
                    raw_mv,
                    1 if keep_b else 0,
                    frozen.key_bytes,
                    new_mt_unit,
                )
                if exec_epoch != 0:
                    rst_epoch = exec_epoch
                if st != _ffi.OCELOT_OK:
                    raise OcelotError(st)
                if reinit:
                    self._arena = ctypes.c_void_p(raw_addr)
                    self._handle = ctypes.c_void_p(new_handle_addr)
                    self._handle_addr = int(new_handle_addr)
                self._cfg = frozen
                self._mt_unit_bytes = new_mt_unit
                if not native.commit_reset(rst_epoch):
                    raise OcelotError(_ffi.OCELOT_BAD_STATE)
                committed = True
            finally:
                if not committed and rst_epoch != 0:
                    try:
                        if native.abort_reset(rst_epoch):
                            self._cfg = None
                    finally:
                        native.release_reset(rst_epoch)

    def ingest_local_batch(self, keys) -> None:
        st = _py_mt.dec_ingest_local_batch_fast(_FN_DEC_INGEST_LOCAL, self._native, keys)
        if st != 0:
            raise OcelotError(st)

    def ingest_remote_frame(self, frame) -> None:
        st = _py_mt.dec_ingest_remote_frame_fast(_FN_DEC_INGEST_FRAME, self._native, frame)
        if st != 0:
            raise OcelotError(st)

    def try_packet0(self) -> DecodeProgress:
        native = self._native
        if native is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        with native:
            self._ensure_open_locked()
            if not native.begin_mutation():
                raise OcelotError(_ffi.OCELOT_BAD_STATE)
            try:
                st = _ffi.lib.ocelot_stream_decoder_try_packet0(self._handle)
            finally:
                native.end_mutation()
            if st == _ffi.OCELOT_OK:
                return DecodeProgress.SOLVED
            if st == _ffi.OCELOT_STALLED:
                return DecodeProgress.STALLED
            if st in (_ffi.OCELOT_NEED_MORE, _ffi.OCELOT_INCOMPLETE):
                return DecodeProgress.NEED_MORE
            raise OcelotError(st)

    def step_peel(self, pop_budget: int = 0xFFFFFFFF) -> DecodeProgress:
        budget = _u32(pop_budget, "pop_budget")
        native = self._native
        if native is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        with native:
            self._ensure_open_locked()
            if not native.begin_mutation():
                raise OcelotError(_ffi.OCELOT_BAD_STATE)
            try:
                st = _ffi.lib.ocelot_stream_decoder_step_peel(self._handle, budget)
            finally:
                native.end_mutation()
            if st == _ffi.OCELOT_OK:
                return DecodeProgress.SOLVED
            if st == _ffi.OCELOT_MORE_WORK:
                return DecodeProgress.MORE_WORK
            if st == _ffi.OCELOT_STALLED:
                return DecodeProgress.STALLED
            if st in (_ffi.OCELOT_NEED_MORE, _ffi.OCELOT_INCOMPLETE):
                return DecodeProgress.NEED_MORE
            raise OcelotError(st)

    def peel_all(self) -> DecodeProgress:
        while True:
            prog = self.step_peel(0xFFFFFFFF)
            if prog != DecodeProgress.MORE_WORK:
                return prog

    def try_s3_escape(self) -> DecodeProgress:
        native = self._native
        if native is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        with native:
            self._ensure_open_locked()
            if not native.begin_mutation():
                raise OcelotError(_ffi.OCELOT_BAD_STATE)
            try:
                st = _ffi.lib.ocelot_stream_decoder_try_s3_escape(self._handle)
            finally:
                native.end_mutation()
            if st == _ffi.OCELOT_OK:
                return DecodeProgress.SOLVED
            if st == _ffi.OCELOT_STALLED:
                return DecodeProgress.STALLED
            if st in (_ffi.OCELOT_NEED_MORE, _ffi.OCELOT_INCOMPLETE):
                return DecodeProgress.NEED_MORE
            raise OcelotError(st)

    def diff_counts(self) -> Tuple[int, int]:
        native = self._native
        if native is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        with native:
            self._ensure_open_locked()
            n_rem = ctypes.c_size_t(0)
            n_loc = ctypes.c_size_t(0)
            _check(_ffi.lib.ocelot_stream_decoder_diff_counts(self._handle, ctypes.byref(n_rem), ctypes.byref(n_loc)))
            return int(n_rem.value), int(n_loc.value)

    def extract_diff(self) -> ReconcileDiff:
        native = self._native
        if native is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        with native:
            cfg = self._ensure_open_locked()
            n_rem = ctypes.c_size_t(0)
            n_loc = ctypes.c_size_t(0)
            _check(_ffi.lib.ocelot_stream_decoder_diff_counts(self._handle, ctypes.byref(n_rem), ctypes.byref(n_loc)))
            kb = cfg.key_bytes
            rem_count = int(n_rem.value)
            loc_count = int(n_loc.value)
            rem_bytes = _size_mul(rem_count, kb, "only_remote_bytes")
            loc_bytes = _size_mul(loc_count, kb, "only_local_bytes")
            rem_buf = (ctypes.c_uint8 * max(rem_bytes, 1))()
            loc_buf = (ctypes.c_uint8 * max(loc_bytes, 1))()
            _check(
                _ffi.lib.ocelot_stream_decoder_extract_diff(
                    self._handle,
                    rem_buf if rem_bytes else None,
                    rem_count,
                    loc_buf if loc_bytes else None,
                    loc_count,
                )
            )
            return ReconcileDiff(
                only_remote=_slice_c_u8_array(rem_buf, rem_bytes),
                only_local=_slice_c_u8_array(loc_buf, loc_bytes),
                key_bytes=kb,
            )

    def has_anchor(self) -> bool:
        native = self._native
        if native is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        with native:
            self._ensure_open_locked()
            return bool(_ffi.lib.ocelot_stream_decoder_has_anchor(self._handle) != 0)

    def contiguous_prefix_cells(self) -> int:
        native = self._native
        if native is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        with native:
            self._ensure_open_locked()
            return int(_ffi.lib.ocelot_stream_decoder_contiguous_prefix_cells(self._handle))

    def reserve_mt_scratch(self, max_threads: int) -> None:
        n_thr = _u32(max_threads, "max_threads")
        if n_thr < 1:
            raise OcelotError(_ffi.OCELOT_INVALID_SIZE)
        native = self._native
        if native is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        with native:
            cfg = self._ensure_open_locked()
            if cfg.max_keys != 0 or self._mt_unit_bytes == 0:
                raise OcelotError(_ffi.OCELOT_INVALID_INPUT)
            if not native.begin_mutation():
                raise OcelotError(_ffi.OCELOT_BAD_STATE)
            new_ms = None
            published = False
            try:
                need = 0 if n_thr <= 1 else _size_mul(self._mt_unit_bytes, n_thr - 1, "decoder_mt_scratch_bytes")
                ms = self._dec_mt_scratch
                if ms is not None and ms.byte_len >= need and ms.max_threads >= n_thr:
                    return
                tmp_cfg = StreamConfig(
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
                new_ms = StreamMtScratch.for_decoder(tmp_cfg, n_thr)
                if self._ensure_open_locked() is not cfg:
                    raise OcelotError(_ffi.OCELOT_BAD_STATE)
                cur_ms = self._dec_mt_scratch
                if cur_ms is not None and cur_ms.byte_len >= need and cur_ms.max_threads >= n_thr:
                    return
                if self._ensure_open_locked() is not cfg:
                    raise OcelotError(_ffi.OCELOT_BAD_STATE)
                self._dec_mt_scratch = new_ms
                published = True
                if cur_ms is not None:
                    cur_ms.close()
            finally:
                if not published and new_ms is not None:
                    new_ms.close()
                native.end_mutation()

    def ingest_local_batch_mt_with_scratch(self, keys, num_threads: int, scratch: StreamMtScratch) -> None:
        if not isinstance(scratch, StreamMtScratch):
            raise TypeError("scratch must be an StreamMtScratch instance")
        n_thr = _u32(num_threads, "num_threads")
        st = _py_mt.dec_ingest_local_batch_mt_fast(
            _FN_DEC_INGEST_LOCAL,
            _FN_DEC_INGEST_LOCAL_MT,
            self._native,
            keys,
            n_thr,
            scratch._native,
            0,
        )
        if st != 0:
            raise OcelotError(st)

    def ingest_local_batch_mt(self, keys, num_threads: int = 4) -> None:
        n_thr = _u32(num_threads, "num_threads")
        retries = 0
        while True:
            scratch = self._dec_mt_scratch
            st = _py_mt.dec_ingest_local_batch_mt_fast(
                _FN_DEC_INGEST_LOCAL,
                _FN_DEC_INGEST_LOCAL_MT,
                self._native,
                keys,
                n_thr,
                scratch._native if scratch is not None else None,
                1,
            )
            if st >= 0:
                if st != 0:
                    raise OcelotError(st)
                return
            if retries >= 4:
                raise OcelotError(_ffi.OCELOT_BUFFER_TOO_SMALL)
            retries += 1
            self.reserve_mt_scratch(-st)

    def set_peel_gate(self, threshold_x100: int) -> None:
        thr = _u32(threshold_x100, "threshold_x100")
        native = self._native
        if native is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        with native:
            self._ensure_open_locked()
            if not native.begin_mutation():
                raise OcelotError(_ffi.OCELOT_BAD_STATE)
            try:
                _check(_ffi.lib.ocelot_stream_decoder_set_peel_gate(self._handle, thr))
            finally:
                native.end_mutation()

    def step_peel_gated(self, pop_budget: int = 0xFFFFFFFF, force_final_peel: bool = False) -> DecodeProgress:
        budget = _u32(pop_budget, "pop_budget")
        ff = 1 if force_final_peel else 0
        native = self._native
        if native is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        with native:
            self._ensure_open_locked()
            if not native.begin_mutation():
                raise OcelotError(_ffi.OCELOT_BAD_STATE)
            try:
                st = _ffi.lib.ocelot_stream_decoder_step_peel_gated(self._handle, budget, ff)
            finally:
                native.end_mutation()
            if st == _ffi.OCELOT_OK:
                return DecodeProgress.SOLVED
            if st == _ffi.OCELOT_MORE_WORK:
                return DecodeProgress.MORE_WORK
            if st == _ffi.OCELOT_STALLED:
                return DecodeProgress.STALLED
            if st in (_ffi.OCELOT_NEED_MORE, _ffi.OCELOT_INCOMPLETE):
                return DecodeProgress.NEED_MORE
            raise OcelotError(st)




OCELOT_SYNC_WIRE_MAGIC = _ffi.OCELOT_SYNC_WIRE_MAGIC
OCELOT_SYNC_WIRE_MAJOR = _ffi.OCELOT_SYNC_WIRE_MAJOR
OCELOT_SYNC_WIRE_MINOR = _ffi.OCELOT_SYNC_WIRE_MINOR
OCELOT_SYNC_VTC_BYTES = _ffi.OCELOT_SYNC_VTC_BYTES
OCELOT_SYNC_MAX_DIFF = _ffi.OCELOT_SYNC_MAX_DIFF
OCELOT_SYNC_DEFAULT_MTU = _ffi.OCELOT_SYNC_DEFAULT_MTU
OCELOT_SYNC_MIN_MTU = _ffi.OCELOT_SYNC_MIN_MTU
OCELOT_SYNC_MAX_MTU = _ffi.OCELOT_SYNC_MAX_MTU
OCELOT_SYNC_WIRE_HEADER_BYTES = _ffi.OCELOT_SYNC_WIRE_HEADER_BYTES
OCELOT_SYNC_DEFAULT_MTU_BYTES = _ffi.OCELOT_SYNC_DEFAULT_MTU_BYTES
OCELOT_SYNC_MIN_MTU_BYTES = _ffi.OCELOT_SYNC_MIN_MTU_BYTES
OCELOT_SYNC_MAX_MTU_BYTES = _ffi.OCELOT_SYNC_MAX_MTU_BYTES
OCELOT_SYNC_MAX_THREADS = _ffi.OCELOT_SYNC_MAX_THREADS
OCELOT_SYNC_PROFILE_GOLD = _ffi.OCELOT_SYNC_PROFILE_GOLD
OCELOT_SYNC_FLAG_G24 = _ffi.OCELOT_SYNC_FLAG_G24
OCELOT_SYNC_FLAG_BORROW_SORTED = _ffi.OCELOT_SYNC_FLAG_BORROW_SORTED
OCELOT_SYNC_WIRE_STATELESS = _ffi.OCELOT_SYNC_WIRE_STATELESS
OCELOT_SYNC_WIRE_G24 = _ffi.OCELOT_SYNC_WIRE_G24
EXPORTS_61 = _ffi.EXPORTS_61

_FN_SYNC_ENC_INIT: int = _fn_addr(_ffi.lib.ocelot_sync_encoder_init)
_FN_SYNC_ENC_RESET: int = _fn_addr(_ffi.lib.ocelot_sync_encoder_reset)
_FN_SYNC_ENC_MT_BYTES: int = _fn_addr(_ffi.lib.ocelot_sync_encoder_mt_scratch_bytes)
_FN_SYNC_ENC_INGEST_ST: int = _fn_addr(_ffi.lib.ocelot_sync_encoder_ingest_batch)
_FN_SYNC_ENC_INGEST_MT: int = _fn_addr(_ffi.lib.ocelot_sync_encoder_ingest_batch_mt)
_FN_SYNC_ENC_MERGE: int = _fn_addr(_ffi.lib.ocelot_sync_encoder_merge_partial)
_FN_SYNC_ENC_EMIT: int = _fn_addr(_ffi.lib.ocelot_sync_encoder_emit_frame)

_FN_SYNC_DEC_INIT: int = _fn_addr(_ffi.lib.ocelot_sync_decoder_init)
_FN_SYNC_DEC_RESET: int = _fn_addr(_ffi.lib.ocelot_sync_decoder_reset)
_FN_SYNC_DEC_MT_BYTES: int = _fn_addr(_ffi.lib.ocelot_sync_decoder_mt_scratch_bytes)
_FN_SYNC_DEC_INGEST_LOCAL_ST: int = _fn_addr(_ffi.lib.ocelot_sync_decoder_ingest_local_batch)
_FN_SYNC_DEC_INGEST_LOCAL_MT: int = _fn_addr(_ffi.lib.ocelot_sync_decoder_ingest_local_batch_mt)
_FN_SYNC_DEC_INGEST_FRAME: int = _fn_addr(_ffi.lib.ocelot_sync_decoder_ingest_frame)
_FN_SYNC_DEC_DECODE_ST: int = _fn_addr(_ffi.lib.ocelot_sync_decoder_decode)
_FN_SYNC_DEC_DECODE_MT: int = _fn_addr(_ffi.lib.ocelot_sync_decoder_decode_mt)
_FN_SYNC_DEC_DIFF_COUNTS: int = _fn_addr(_ffi.lib.ocelot_sync_decoder_diff_counts)
_FN_SYNC_DEC_EXTRACT_DIFF: int = _fn_addr(_ffi.lib.ocelot_sync_decoder_extract_diff)


class SyncProfile(IntEnum):
    GOLD = 0x01


@dataclass(frozen=True)
class _FrozenSyncConfig:
    profile: SyncProfile
    key_bytes: int
    max_keys: int
    max_diff: int
    mtu_bytes: int
    flags: int
    isa_override: Isa
    session_id: bytes
    channel_exporter: Optional[bytes]

    def to_c(self) -> _ffi.OcelotSyncConfigC:
        raw = _ffi.OcelotSyncConfigC()
        _check(_ffi.lib.ocelot_sync_config_init(ctypes.byref(raw), ctypes.sizeof(raw)))
        raw.profile = _u32(int(self.profile), "profile")
        raw.flags = _u32(self.flags, "flags")
        raw.isa_override = _u32(int(self.isa_override), "isa_override")
        raw.key_bytes = _u32(self.key_bytes, "key_bytes")
        raw.max_keys = _u32(self.max_keys, "max_keys")
        raw.max_diff = _u32(self.max_diff, "max_diff")
        raw.mtu_bytes = _u32(self.mtu_bytes, "mtu_bytes")
        if len(self.session_id) != 16:
            raise ValueError("session_id must be 16 bytes")
        ctypes.memmove(raw.session_id, self.session_id, 16)
        if self.channel_exporter is not None:
            if len(self.channel_exporter) != 32:
                raise ValueError("channel_exporter must be 32 bytes")
            raw.exporter_bytes = 32
            ctypes.memmove(raw.channel_exporter, self.channel_exporter, 32)
        return raw

    def to_sync_config(self) -> "SyncConfig":
        return SyncConfig(
            profile=self.profile,
            key_bytes=self.key_bytes,
            max_keys=self.max_keys,
            max_diff=self.max_diff,
            mtu_bytes=self.mtu_bytes,
            flags=self.flags,
            isa_override=self.isa_override,
            session_id=self.session_id,
            channel_exporter=self.channel_exporter,
        )


@dataclass
class SyncConfig:
    """One-way rateless reconciliation (`OCSY` 1.0) session configuration mirroring `ocelot_sync_config_t`."""

    key_bytes: int = 8
    max_keys: int = 0
    max_diff: int = 1024
    mtu_bytes: int = OCELOT_SYNC_DEFAULT_MTU_BYTES
    profile: SyncProfile = SyncProfile.GOLD
    flags: int = 0
    isa_override: Isa = Isa.AUTO
    session_id: bytes = b"\x00" * 16
    channel_exporter: Optional[bytes] = None

    def _freeze(self) -> _FrozenSyncConfig:
        sid = bytes(self.session_id)
        if len(sid) != 16:
            raise ValueError("session_id must be 16 bytes")
        exp = None if self.channel_exporter is None else bytes(self.channel_exporter)
        if exp is not None and len(exp) != 32:
            raise ValueError("channel_exporter must be 32 bytes")
        mtu_raw = _u32(self.mtu_bytes, "mtu_bytes")
        eff_mtu = OCELOT_SYNC_DEFAULT_MTU_BYTES if mtu_raw == 0 else mtu_raw
        return _FrozenSyncConfig(
            profile=SyncProfile(_u32(int(self.profile), "profile")),
            key_bytes=_u32(self.key_bytes, "key_bytes"),
            max_keys=_u32(self.max_keys, "max_keys"),
            max_diff=_u32(self.max_diff, "max_diff"),
            mtu_bytes=eff_mtu,
            flags=_u32(self.flags, "flags"),
            isa_override=Isa(_u32(int(self.isa_override), "isa_override")),
            session_id=sid,
            channel_exporter=exp,
        )

    def _to_c(self) -> _ffi.OcelotSyncConfigC:
        return self._freeze().to_c()

    def encoder_workspace_bytes(self) -> int:
        raw = self._to_c()
        out = ctypes.c_size_t(0)
        _check(_ffi.lib.ocelot_sync_encoder_workspace_bytes(ctypes.byref(raw), ctypes.byref(out)))
        return int(out.value)

    def encoder_mt_scratch_bytes(self, num_threads: int) -> int:
        n_thr = _u32(num_threads, "num_threads")
        raw = self._to_c()
        out = ctypes.c_size_t(0)
        _check(_ffi.lib.ocelot_sync_encoder_mt_scratch_bytes(ctypes.byref(raw), n_thr, ctypes.byref(out)))
        return int(out.value)

    def decoder_workspace_bytes(self) -> int:
        raw = self._to_c()
        out = ctypes.c_size_t(0)
        _check(_ffi.lib.ocelot_sync_decoder_workspace_bytes(ctypes.byref(raw), ctypes.byref(out)))
        return int(out.value)

    def decoder_mt_scratch_bytes(self, num_threads: int) -> int:
        n_thr = _u32(num_threads, "num_threads")
        raw = self._to_c()
        out = ctypes.c_size_t(0)
        _check(_ffi.lib.ocelot_sync_decoder_mt_scratch_bytes(ctypes.byref(raw), n_thr, ctypes.byref(out)))
        return int(out.value)

    def frame_bytes_bound(self) -> int:
        raw = self._to_c()
        out = ctypes.c_size_t(0)
        _check(_ffi.lib.ocelot_sync_frame_bytes_bound(ctypes.byref(raw), ctypes.byref(out)))
        return int(out.value)


@dataclass(frozen=True)
class SyncWireHeader:
    magic: int
    version_major: int
    version_minor: int
    key_bytes: int
    flags: int
    session_tag32: int
    frame_seq: int
    bit_len: int

    @classmethod
    def decode(cls, frame) -> "SyncWireHeader":
        mv = memoryview(frame)
        if not mv.c_contiguous:
            data = mv.tobytes()
        else:
            data = mv.cast("B").tobytes() if mv.ndim != 1 or mv.itemsize != 1 else bytes(mv)
        raw = _ffi.OcelotSyncWireHeaderC()
        buf = (ctypes.c_uint8 * max(len(data), 1)).from_buffer_copy(data or b"\x00")
        _check(_ffi.lib.ocelot_sync_wire_header_decode(buf, len(data), ctypes.byref(raw)))
        return cls(
            magic=int(raw.magic),
            version_major=int(raw.version_major),
            version_minor=int(raw.version_minor),
            key_bytes=int(raw.key_bytes),
            flags=int(raw.flags),
            session_tag32=int(raw.session_tag32),
            frame_seq=int(raw.frame_seq),
            bit_len=int(raw.bit_len),
        )


class SyncMtScratch:
    """Reusable 64-byte-aligned MT scratch buffer + persistent C pthread pool for `SyncEncoder` / `SyncDecoder`."""

    def __init__(self, config: SyncConfig, max_threads: int, *, _total_override: Optional[int] = None) -> None:
        n_thr = _u32(max_threads, "max_threads")
        if n_thr < 1 or n_thr > OCELOT_SYNC_MAX_THREADS:
            raise OcelotError(_ffi.OCELOT_INVALID_INPUT)
        total = config.encoder_mt_scratch_bytes(n_thr) if _total_override is None else int(_total_override)
        self._native = _py_mt.NativeScratch(total, workspace_alignment(), n_thr, -1)

    @classmethod
    def for_encoder(cls, config: SyncConfig, max_threads: int) -> "SyncMtScratch":
        return cls(config, max_threads)

    @classmethod
    def for_decoder(cls, config: SyncConfig, max_threads: int) -> "SyncMtScratch":
        n_thr = _u32(max_threads, "max_threads")
        if n_thr < 1 or n_thr > OCELOT_SYNC_MAX_THREADS:
            raise OcelotError(_ffi.OCELOT_INVALID_INPUT)
        total = config.decoder_mt_scratch_bytes(n_thr)
        return cls(config, n_thr, _total_override=total)

    @classmethod
    def for_bidirectional(cls, config: SyncConfig, max_threads: int) -> "SyncMtScratch":
        n_thr = _u32(max_threads, "max_threads")
        if n_thr < 1 or n_thr > OCELOT_SYNC_MAX_THREADS:
            raise OcelotError(_ffi.OCELOT_INVALID_INPUT)
        e_total = config.encoder_mt_scratch_bytes(n_thr)
        d_total = config.decoder_mt_scratch_bytes(n_thr)
        return cls(config, n_thr, _total_override=max(e_total, d_total))

    @property
    def max_threads(self) -> int:
        if self._native.is_fork_inherited:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        return int(self._native.max_threads)

    @property
    def byte_len(self) -> int:
        if self._native.is_fork_inherited:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        return int(self._native.byte_len)

    def close(self) -> None:
        native = getattr(self, "_native", None)
        if native is not None:
            native.close()

    def __del__(self) -> None:
        native = getattr(self, "_native", None)
        if native is not None:
            native.finalize()

    def __enter__(self) -> "SyncMtScratch":
        return self

    def __exit__(self, *_args) -> None:
        self.close()

    def __copy__(self):
        raise TypeError("SyncMtScratch cannot be copied")

    def __deepcopy__(self, _memo):
        raise TypeError("SyncMtScratch cannot be deep-copied")

    def __reduce__(self):
        raise TypeError("SyncMtScratch cannot be pickled")

    def __reduce_ex__(self, _protocol):
        raise TypeError("SyncMtScratch cannot be pickled")


class SyncEncoder:
    """One-way rateless sender (`OCSY` 1.0) owning a 64-byte-aligned native workspace."""

    def __init__(self, config: SyncConfig) -> None:
        self._native = None
        self._arena = None
        self._handle = None
        self._handle_addr = 0
        self._cfg: Optional[_FrozenSyncConfig] = None
        self._mt_scratch: Optional[SyncMtScratch] = None
        self._ws_bytes = 0
        self._frame_bound = 0
        self._mt_unit_bytes = 0

        frozen = config._freeze()
        raw = frozen.to_c()
        ws = ctypes.c_size_t(0)
        fb = ctypes.c_size_t(0)
        mt_u = ctypes.c_size_t(0)
        _check(_ffi.lib.ocelot_sync_encoder_workspace_bytes(ctypes.byref(raw), ctypes.byref(ws)))
        _check(_ffi.lib.ocelot_sync_frame_bytes_bound(ctypes.byref(raw), ctypes.byref(fb)))
        _check(_ffi.lib.ocelot_sync_encoder_mt_scratch_bytes(ctypes.byref(raw), 2, ctypes.byref(mt_u)))

        self._ws_bytes = int(ws.value)
        self._frame_bound = int(fb.value)
        self._mt_unit_bytes = int(mt_u.value)

        native = _py_mt.NativeArena(self._ws_bytes, workspace_alignment())
        self._native = native
        arena_ptr = ctypes.c_void_p(int(native.raw_addr))
        self._arena = arena_ptr
        handle = ctypes.c_void_p(0)
        try:
            _check(_ffi.lib.ocelot_sync_encoder_init(ctypes.byref(raw), arena_ptr, self._ws_bytes, ctypes.byref(handle)))
            handle_addr = int(handle.value)
            native.set_state(handle_addr, frozen.key_bytes, self._mt_unit_bytes)
            native.set_sync_config(memoryview(raw).cast("B"))
            self._handle = handle
            self._handle_addr = handle_addr
            self._cfg = frozen
        except BaseException:
            self.close()
            raise

    @property
    def frame_bytes_bound(self) -> int:
        return int(self._frame_bound)

    def __copy__(self):
        raise TypeError("SyncEncoder cannot be copied")

    def __deepcopy__(self, _memo):
        raise TypeError("SyncEncoder cannot be deep-copied")

    def __reduce__(self):
        raise TypeError("SyncEncoder cannot be pickled")

    def __reduce_ex__(self, _protocol):
        raise TypeError("SyncEncoder cannot be pickled")

    def close(self) -> None:
        native = getattr(self, "_native", None)
        if native is None:
            return
        try:
            native.close()
        finally:
            if native.is_closed:
                ms = getattr(self, "_mt_scratch", None)
                self._mt_scratch = None
                try:
                    if ms is not None:
                        ms.close()
                finally:
                    self._arena = None
                    self._handle = None
                    self._handle_addr = 0

    def __enter__(self) -> "SyncEncoder":
        return self

    def __exit__(self, *_args) -> None:
        self.close()

    def __del__(self) -> None:
        ms = getattr(self, "_mt_scratch", None)
        self._mt_scratch = None
        if ms is not None:
            ms_nat = getattr(ms, "_native", None)
            if ms_nat is not None:
                ms_nat.finalize()
        native = getattr(self, "_native", None)
        if native is not None:
            native.finalize()
        self._arena = None
        self._handle = None
        self._handle_addr = 0

    def _ensure_open_locked(self) -> _FrozenSyncConfig:
        if (
            self._native is None
            or not self._native.is_open
            or self._native.is_fork_inherited
            or self._handle is None
            or self._handle_addr == 0
            or self._cfg is None
        ):
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        return self._cfg

    def _exact_mt_scratch_bytes_locked(self, cfg: _FrozenSyncConfig, n_thr: int) -> int:
        raw = cfg.to_c()
        out = ctypes.c_size_t(0)
        _check(_ffi.lib.ocelot_sync_encoder_mt_scratch_bytes(ctypes.byref(raw), n_thr, ctypes.byref(out)))
        return int(out.value)

    def reserve_mt_scratch(self, max_threads: int) -> None:
        n_thr = _u32(max_threads, "max_threads")
        if n_thr < 1 or n_thr > OCELOT_SYNC_MAX_THREADS:
            raise OcelotError(_ffi.OCELOT_INVALID_INPUT)
        native = self._native
        if native is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        with native:
            cfg = self._ensure_open_locked()
            if not native.begin_mutation():
                raise OcelotError(_ffi.OCELOT_BAD_STATE)
            new_ms = None
            published = False
            try:
                need = self._exact_mt_scratch_bytes_locked(cfg, n_thr)
                ms = self._mt_scratch
                if ms is not None and ms.byte_len >= need and ms.max_threads >= n_thr:
                    return
                new_ms = SyncMtScratch.for_encoder(cfg.to_sync_config(), n_thr)
                if self._ensure_open_locked() is not cfg:
                    raise OcelotError(_ffi.OCELOT_BAD_STATE)
                cur_ms = self._mt_scratch
                if cur_ms is not None and cur_ms.byte_len >= need and cur_ms.max_threads >= n_thr:
                    return
                self._mt_scratch = new_ms
                published = True
                if cur_ms is not None:
                    cur_ms.close()
            finally:
                if not published and new_ms is not None:
                    new_ms.close()
                native.end_mutation()

    def reset(self, config: Optional[SyncConfig] = None) -> None:
        native = self._native
        if native is None or native.is_closed:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        if config is not None:
            pre_frozen = config._freeze()
            pre_raw = pre_frozen.to_c()
            pre_ws = ctypes.c_size_t(0)
            pre_fb = ctypes.c_size_t(0)
            pre_mt_u = ctypes.c_size_t(0)
            _check(_ffi.lib.ocelot_sync_encoder_workspace_bytes(ctypes.byref(pre_raw), ctypes.byref(pre_ws)))
            _check(_ffi.lib.ocelot_sync_frame_bytes_bound(ctypes.byref(pre_raw), ctypes.byref(pre_fb)))
            _check(_ffi.lib.ocelot_sync_encoder_mt_scratch_bytes(ctypes.byref(pre_raw), 2, ctypes.byref(pre_mt_u)))
            pre_ws_val = int(pre_ws.value)
            pre_fb_val = int(pre_fb.value)
            pre_mt_u_val = int(pre_mt_u.value)
            pre_raw_arg = memoryview(pre_raw).cast("B")
        else:
            pre_frozen = None
            pre_ws_val = 0
            pre_fb_val = 0
            pre_mt_u_val = 0
            pre_raw_arg = None
        with native:
            rst_epoch = 0
            committed = False
            try:
                rst_epoch = native.begin_reset()
                if rst_epoch == 0:
                    raise OcelotError(_ffi.OCELOT_BAD_STATE)
                fork_inv = native.is_fork_invalidated
                poisoned = native.is_poisoned
                if (fork_inv or poisoned) and config is None:
                    raise OcelotError(_ffi.OCELOT_BAD_STATE)
                if (not fork_inv and not poisoned and (not native.is_open or self._cfg is None)) or self._handle is None or self._handle_addr == 0:
                    raise OcelotError(_ffi.OCELOT_BAD_STATE)
                reinit = bool(fork_inv)
                if config is None:
                    raw_arg = None
                    frozen = self._cfg
                    new_fb = self._frame_bound
                    new_mt_u = self._mt_unit_bytes
                    raw_addr = 0
                else:
                    frozen = pre_frozen
                    if reinit:
                        raw_addr = native.raw_addr
                        if raw_addr == 0 or pre_ws_val > self._ws_bytes:
                            raise OcelotError(_ffi.OCELOT_BUFFER_TOO_SMALL if pre_ws_val > self._ws_bytes else _ffi.OCELOT_BAD_STATE)
                    else:
                        raw_addr = 0
                    new_fb = pre_fb_val
                    new_mt_u = pre_mt_u_val
                    raw_arg = pre_raw_arg

                st, new_handle_addr, exec_epoch = native.exec_sync_reset(
                    False,
                    reinit,
                    _FN_SYNC_ENC_INIT if reinit else _FN_SYNC_ENC_RESET,
                    raw_arg,
                    frozen.key_bytes if frozen is not None else 0,
                    new_mt_u,
                )
                if exec_epoch != 0:
                    rst_epoch = exec_epoch
                if st != _ffi.OCELOT_OK:
                    raise OcelotError(st)
                if reinit:
                    self._arena = ctypes.c_void_p(raw_addr)
                    self._handle = ctypes.c_void_p(new_handle_addr)
                    self._handle_addr = int(new_handle_addr)
                self._cfg = frozen
                self._frame_bound = new_fb
                self._mt_unit_bytes = new_mt_u
                if not native.commit_reset(rst_epoch):
                    raise OcelotError(_ffi.OCELOT_BAD_STATE)
                committed = True
            finally:
                if not committed and rst_epoch != 0:
                    try:
                        if native.abort_reset(rst_epoch):
                            self._cfg = None
                    finally:
                        native.release_reset(rst_epoch)

    def ingest_batch(self, keys) -> None:
        native = self._native
        if native is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        st = _py_mt.sync_enc_ingest_batch_fast(_FN_SYNC_ENC_INGEST_ST, native, keys)
        if st != 0:
            raise OcelotError(st)

    def ingest_batch_mt_with_scratch(self, keys, num_threads: int, scratch: SyncMtScratch) -> None:
        if not isinstance(scratch, SyncMtScratch):
            raise TypeError("scratch must be a SyncMtScratch instance")
        n_thr = _u32(num_threads, "num_threads")
        if n_thr < 1 or n_thr > OCELOT_SYNC_MAX_THREADS:
            raise OcelotError(_ffi.OCELOT_INVALID_INPUT)
        native = self._native
        if native is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        st = _py_mt.sync_enc_ingest_batch_mt_fast(
            _FN_SYNC_ENC_INGEST_ST,
            _FN_SYNC_ENC_INGEST_MT,
            _FN_SYNC_ENC_MT_BYTES,
            native,
            keys,
            n_thr,
            scratch._native,
            0,
        )
        if st != 0:
            raise OcelotError(st)

    def ingest_batch_mt(self, keys, num_threads: int) -> None:
        n_thr = _u32(num_threads, "num_threads")
        if n_thr < 1 or n_thr > OCELOT_SYNC_MAX_THREADS:
            raise OcelotError(_ffi.OCELOT_INVALID_INPUT)
        native = self._native
        if native is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        ms = self._mt_scratch
        st = _py_mt.sync_enc_ingest_batch_mt_fast(
            _FN_SYNC_ENC_INGEST_ST,
            _FN_SYNC_ENC_INGEST_MT,
            _FN_SYNC_ENC_MT_BYTES,
            native,
            keys,
            n_thr,
            None if ms is None else ms._native,
            1,
        )
        if st == 0:
            return
        if st > 0:
            raise OcelotError(st)
        need_thr = int(-st)
        self.reserve_mt_scratch(max(n_thr, need_thr))
        ms2 = self._mt_scratch
        st2 = _py_mt.sync_enc_ingest_batch_mt_fast(
            _FN_SYNC_ENC_INGEST_ST,
            _FN_SYNC_ENC_INGEST_MT,
            _FN_SYNC_ENC_MT_BYTES,
            native,
            keys,
            n_thr,
            None if ms2 is None else ms2._native,
            0,
        )
        if st2 != 0:
            raise OcelotError(st2)

    def merge_partial(self, other: "SyncEncoder") -> None:
        if not isinstance(other, SyncEncoder):
            raise TypeError("other must be a SyncEncoder instance")
        if self is other:
            raise OcelotError(_ffi.OCELOT_INVALID_INPUT)
        dst_nat = self._native
        src_nat = other._native
        if dst_nat is None or src_nat is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        st = _py_mt.sync_enc_merge_partial_fast(_FN_SYNC_ENC_MERGE, dst_nat, src_nat)
        if st != 0:
            raise OcelotError(st)

    def emit_frame_into(self, frame_buffer) -> int:
        native = self._native
        if native is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        res = _py_mt.sync_enc_emit_frame_into_fast(_FN_SYNC_ENC_EMIT, native, frame_buffer)
        if res < 0:
            raise OcelotError(-int(res))
        return int(res)

    def emit_frame(self) -> bytes:
        native = self._native
        if native is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        with native:
            self._ensure_open_locked()
            cap = max(self._frame_bound, OCELOT_SYNC_WIRE_HEADER_BYTES)
            buf = bytearray(cap)
            n = self.emit_frame_into(buf)
            return bytes(memoryview(buf)[:n])


class SyncDecoder:
    """One-way rateless receiver (`OCSY` 1.0) owning a 64-byte-aligned native workspace."""

    def __init__(self, config: SyncConfig) -> None:
        self._native = None
        self._arena = None
        self._handle = None
        self._handle_addr = 0
        self._cfg: Optional[_FrozenSyncConfig] = None
        self._mt_scratch: Optional[SyncMtScratch] = None
        self._ws_bytes = 0
        self._mt_unit_bytes = 0

        frozen = config._freeze()
        raw = frozen.to_c()
        ws = ctypes.c_size_t(0)
        mt_u = ctypes.c_size_t(0)
        _check(_ffi.lib.ocelot_sync_decoder_workspace_bytes(ctypes.byref(raw), ctypes.byref(ws)))
        _check(_ffi.lib.ocelot_sync_decoder_mt_scratch_bytes(ctypes.byref(raw), 2, ctypes.byref(mt_u)))

        self._ws_bytes = int(ws.value)
        self._mt_unit_bytes = int(mt_u.value)

        native = _py_mt.NativeArena(self._ws_bytes, workspace_alignment())
        self._native = native
        arena_ptr = ctypes.c_void_p(int(native.raw_addr))
        self._arena = arena_ptr
        handle = ctypes.c_void_p(0)
        try:
            _check(_ffi.lib.ocelot_sync_decoder_init(ctypes.byref(raw), arena_ptr, self._ws_bytes, ctypes.byref(handle)))
            handle_addr = int(handle.value)
            native.set_state(handle_addr, frozen.key_bytes, self._mt_unit_bytes)
            native.set_sync_config(memoryview(raw).cast("B"))
            self._handle = handle
            self._handle_addr = handle_addr
            self._cfg = frozen
        except BaseException:
            self.close()
            raise

    def __copy__(self):
        raise TypeError("SyncDecoder cannot be copied")

    def __deepcopy__(self, _memo):
        raise TypeError("SyncDecoder cannot be deep-copied")

    def __reduce__(self):
        raise TypeError("SyncDecoder cannot be pickled")

    def __reduce_ex__(self, _protocol):
        raise TypeError("SyncDecoder cannot be pickled")

    def close(self) -> None:
        native = getattr(self, "_native", None)
        if native is None:
            return
        try:
            native.close()
        finally:
            if native.is_closed:
                ms = getattr(self, "_mt_scratch", None)
                self._mt_scratch = None
                try:
                    if ms is not None:
                        ms.close()
                finally:
                    self._arena = None
                    self._handle = None
                    self._handle_addr = 0

    def __enter__(self) -> "SyncDecoder":
        return self

    def __exit__(self, *_args) -> None:
        self.close()

    def __del__(self) -> None:
        ms = getattr(self, "_mt_scratch", None)
        self._mt_scratch = None
        if ms is not None:
            ms_nat = getattr(ms, "_native", None)
            if ms_nat is not None:
                ms_nat.finalize()
        native = getattr(self, "_native", None)
        if native is not None:
            native.finalize()
        self._arena = None
        self._handle = None
        self._handle_addr = 0

    def _ensure_open_locked(self) -> _FrozenSyncConfig:
        if (
            self._native is None
            or not self._native.is_open
            or self._native.is_fork_inherited
            or self._handle is None
            or self._handle_addr == 0
            or self._cfg is None
        ):
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        return self._cfg

    def _exact_mt_scratch_bytes_locked(self, cfg: _FrozenSyncConfig, n_thr: int) -> int:
        raw = cfg.to_c()
        out = ctypes.c_size_t(0)
        _check(_ffi.lib.ocelot_sync_decoder_mt_scratch_bytes(ctypes.byref(raw), n_thr, ctypes.byref(out)))
        return int(out.value)

    def reserve_mt_scratch(self, max_threads: int) -> None:
        n_thr = _u32(max_threads, "max_threads")
        if n_thr < 1 or n_thr > OCELOT_SYNC_MAX_THREADS:
            raise OcelotError(_ffi.OCELOT_INVALID_INPUT)
        native = self._native
        if native is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        with native:
            cfg = self._ensure_open_locked()
            if not native.begin_mutation():
                raise OcelotError(_ffi.OCELOT_BAD_STATE)
            new_ms = None
            published = False
            try:
                need = self._exact_mt_scratch_bytes_locked(cfg, n_thr)
                ms = self._mt_scratch
                if ms is not None and ms.byte_len >= need and ms.max_threads >= n_thr:
                    return
                new_ms = SyncMtScratch.for_decoder(cfg.to_sync_config(), n_thr)
                if self._ensure_open_locked() is not cfg:
                    raise OcelotError(_ffi.OCELOT_BAD_STATE)
                cur_ms = self._mt_scratch
                if cur_ms is not None and cur_ms.byte_len >= need and cur_ms.max_threads >= n_thr:
                    return
                self._mt_scratch = new_ms
                published = True
                if cur_ms is not None:
                    cur_ms.close()
            finally:
                if not published and new_ms is not None:
                    new_ms.close()
                native.end_mutation()

    def reset(self, config: Optional[SyncConfig] = None) -> None:
        native = self._native
        if native is None or native.is_closed:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        if config is not None:
            pre_frozen = config._freeze()
            pre_raw = pre_frozen.to_c()
            pre_ws = ctypes.c_size_t(0)
            pre_mt_u = ctypes.c_size_t(0)
            _check(_ffi.lib.ocelot_sync_decoder_workspace_bytes(ctypes.byref(pre_raw), ctypes.byref(pre_ws)))
            _check(_ffi.lib.ocelot_sync_decoder_mt_scratch_bytes(ctypes.byref(pre_raw), 2, ctypes.byref(pre_mt_u)))
            pre_ws_val = int(pre_ws.value)
            pre_mt_u_val = int(pre_mt_u.value)
            pre_raw_arg = memoryview(pre_raw).cast("B")
        else:
            pre_frozen = None
            pre_ws_val = 0
            pre_mt_u_val = 0
            pre_raw_arg = None
        with native:
            rst_epoch = 0
            committed = False
            try:
                rst_epoch = native.begin_reset()
                if rst_epoch == 0:
                    raise OcelotError(_ffi.OCELOT_BAD_STATE)
                fork_inv = native.is_fork_invalidated
                poisoned = native.is_poisoned
                if (fork_inv or poisoned) and config is None:
                    raise OcelotError(_ffi.OCELOT_BAD_STATE)
                if (not fork_inv and not poisoned and (not native.is_open or self._cfg is None)) or self._handle is None or self._handle_addr == 0:
                    raise OcelotError(_ffi.OCELOT_BAD_STATE)
                reinit = bool(fork_inv)
                if config is None:
                    raw_arg = None
                    frozen = self._cfg
                    new_mt_u = self._mt_unit_bytes
                    raw_addr = 0
                else:
                    frozen = pre_frozen
                    if reinit:
                        raw_addr = native.raw_addr
                        if raw_addr == 0 or pre_ws_val > self._ws_bytes:
                            raise OcelotError(_ffi.OCELOT_BUFFER_TOO_SMALL if pre_ws_val > self._ws_bytes else _ffi.OCELOT_BAD_STATE)
                    else:
                        raw_addr = 0
                    new_mt_u = pre_mt_u_val
                    raw_arg = pre_raw_arg

                st, new_handle_addr, exec_epoch = native.exec_sync_reset(
                    True,
                    reinit,
                    _FN_SYNC_DEC_INIT if reinit else _FN_SYNC_DEC_RESET,
                    raw_arg,
                    frozen.key_bytes if frozen is not None else 0,
                    new_mt_u,
                )
                if exec_epoch != 0:
                    rst_epoch = exec_epoch
                if st != _ffi.OCELOT_OK:
                    raise OcelotError(st)
                if reinit:
                    self._arena = ctypes.c_void_p(raw_addr)
                    self._handle = ctypes.c_void_p(new_handle_addr)
                    self._handle_addr = int(new_handle_addr)
                self._cfg = frozen
                self._mt_unit_bytes = new_mt_u
                if not native.commit_reset(rst_epoch):
                    raise OcelotError(_ffi.OCELOT_BAD_STATE)
                committed = True
            finally:
                if not committed and rst_epoch != 0:
                    try:
                        if native.abort_reset(rst_epoch):
                            self._cfg = None
                    finally:
                        native.release_reset(rst_epoch)

    def ingest_local_batch(self, keys) -> None:
        native = self._native
        if native is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        st = _py_mt.sync_dec_ingest_local_batch_fast(_FN_SYNC_DEC_INGEST_LOCAL_ST, native, keys)
        if st != 0:
            raise OcelotError(st)

    def ingest_local_batch_mt_with_scratch(self, keys, num_threads: int, scratch: SyncMtScratch) -> None:
        if not isinstance(scratch, SyncMtScratch):
            raise TypeError("scratch must be a SyncMtScratch instance")
        n_thr = _u32(num_threads, "num_threads")
        if n_thr < 1 or n_thr > OCELOT_SYNC_MAX_THREADS:
            raise OcelotError(_ffi.OCELOT_INVALID_INPUT)
        native = self._native
        if native is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        st = _py_mt.sync_dec_ingest_local_batch_mt_fast(
            _FN_SYNC_DEC_INGEST_LOCAL_ST,
            _FN_SYNC_DEC_INGEST_LOCAL_MT,
            _FN_SYNC_DEC_MT_BYTES,
            native,
            keys,
            n_thr,
            scratch._native,
            0,
        )
        if st != 0:
            raise OcelotError(st)

    def ingest_local_batch_mt(self, keys, num_threads: int) -> None:
        n_thr = _u32(num_threads, "num_threads")
        if n_thr < 1 or n_thr > OCELOT_SYNC_MAX_THREADS:
            raise OcelotError(_ffi.OCELOT_INVALID_INPUT)
        native = self._native
        if native is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        ms = self._mt_scratch
        st = _py_mt.sync_dec_ingest_local_batch_mt_fast(
            _FN_SYNC_DEC_INGEST_LOCAL_ST,
            _FN_SYNC_DEC_INGEST_LOCAL_MT,
            _FN_SYNC_DEC_MT_BYTES,
            native,
            keys,
            n_thr,
            None if ms is None else ms._native,
            1,
        )
        if st == 0:
            return
        if st > 0:
            raise OcelotError(st)
        need_thr = int(-st)
        self.reserve_mt_scratch(max(n_thr, need_thr))
        ms2 = self._mt_scratch
        st2 = _py_mt.sync_dec_ingest_local_batch_mt_fast(
            _FN_SYNC_DEC_INGEST_LOCAL_ST,
            _FN_SYNC_DEC_INGEST_LOCAL_MT,
            _FN_SYNC_DEC_MT_BYTES,
            native,
            keys,
            n_thr,
            None if ms2 is None else ms2._native,
            0,
        )
        if st2 != 0:
            raise OcelotError(st2)

    def ingest_frame(self, frame) -> None:
        native = self._native
        if native is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        st = _py_mt.sync_dec_ingest_frame_fast(_FN_SYNC_DEC_INGEST_FRAME, native, frame)
        if st != 0:
            raise OcelotError(st)

    @staticmethod
    def _translate_decode_status(st: int) -> DecodeProgress:
        if st == _ffi.OCELOT_OK:
            return DecodeProgress.SOLVED
        if st == _ffi.OCELOT_NEED_MORE:
            return DecodeProgress.NEED_MORE
        raise OcelotError(st)

    def decode(self, sorted_local=None) -> DecodeProgress:
        native = self._native
        if native is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        st = _py_mt.sync_dec_decode_fast(_FN_SYNC_DEC_DECODE_ST, native, sorted_local)
        return self._translate_decode_status(int(st))

    def decode_mt_with_scratch(
        self,
        num_threads: int,
        scratch: SyncMtScratch,
        sorted_local=None,
    ) -> DecodeProgress:
        if not isinstance(scratch, SyncMtScratch):
            raise TypeError("scratch must be a SyncMtScratch instance")
        n_thr = _u32(num_threads, "num_threads")
        if n_thr < 1 or n_thr > OCELOT_SYNC_MAX_THREADS:
            raise OcelotError(_ffi.OCELOT_INVALID_INPUT)
        native = self._native
        if native is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        st = _py_mt.sync_dec_decode_mt_fast(
            _FN_SYNC_DEC_DECODE_ST,
            _FN_SYNC_DEC_DECODE_MT,
            _FN_SYNC_DEC_MT_BYTES,
            native,
            sorted_local,
            n_thr,
            scratch._native,
            0,
        )
        return self._translate_decode_status(int(st))

    def decode_mt(self, num_threads: int, sorted_local=None) -> DecodeProgress:
        n_thr = _u32(num_threads, "num_threads")
        if n_thr < 1 or n_thr > OCELOT_SYNC_MAX_THREADS:
            raise OcelotError(_ffi.OCELOT_INVALID_INPUT)
        native = self._native
        if native is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        ms = self._mt_scratch
        st = _py_mt.sync_dec_decode_mt_fast(
            _FN_SYNC_DEC_DECODE_ST,
            _FN_SYNC_DEC_DECODE_MT,
            _FN_SYNC_DEC_MT_BYTES,
            native,
            sorted_local,
            n_thr,
            None if ms is None else ms._native,
            1,
        )
        if st >= 0:
            return self._translate_decode_status(int(st))
        need_thr = int(-st - 1000)
        self.reserve_mt_scratch(max(n_thr, need_thr))
        ms2 = self._mt_scratch
        st2 = _py_mt.sync_dec_decode_mt_fast(
            _FN_SYNC_DEC_DECODE_ST,
            _FN_SYNC_DEC_DECODE_MT,
            _FN_SYNC_DEC_MT_BYTES,
            native,
            sorted_local,
            n_thr,
            None if ms2 is None else ms2._native,
            0,
        )
        return self._translate_decode_status(int(st2))

    def diff_counts(self) -> tuple[int, int]:
        native = self._native
        if native is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        st, rem, loc = _py_mt.sync_dec_diff_counts_fast(_FN_SYNC_DEC_DIFF_COUNTS, native)
        if st != 0:
            raise OcelotError(int(st))
        return int(rem), int(loc)

    def extract_diff_into(self, remote_buffer, local_buffer) -> None:
        native = self._native
        if native is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        st = _py_mt.sync_dec_extract_diff_into_fast(
            _FN_SYNC_DEC_DIFF_COUNTS,
            _FN_SYNC_DEC_EXTRACT_DIFF,
            native,
            remote_buffer,
            local_buffer,
        )
        if st != 0:
            raise OcelotError(int(st))

    def extract_diff(self) -> ReconcileDiff:
        native = self._native
        if native is None:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)
        with native:
            cfg = self._ensure_open_locked()
            rem_n, loc_n = self.diff_counts()
            kb = cfg.key_bytes
            rem_buf = bytearray(rem_n * kb)
            loc_buf = bytearray(loc_n * kb)
            self.extract_diff_into(rem_buf, loc_buf)
            return ReconcileDiff(
                key_bytes=kb,
                only_remote=bytes(rem_buf),
                only_local=bytes(loc_buf),
            )


__all__ = [
    "OCELOT_API_VERSION",
    "OCELOT_SYNC_WIRE_MAGIC",
    "OCELOT_SYNC_WIRE_HEADER_BYTES",
    "OCELOT_SYNC_DEFAULT_MTU_BYTES",
    "OCELOT_SYNC_MIN_MTU_BYTES",
    "OCELOT_SYNC_MAX_MTU_BYTES",
    "OCELOT_SYNC_MAX_THREADS",
    "OCELOT_SYNC_PROFILE_GOLD",
    "OCELOT_SYNC_FLAG_G24",
    "OCELOT_SYNC_FLAG_BORROW_SORTED",
    "OCELOT_SYNC_WIRE_STATELESS",
    "OCELOT_SYNC_WIRE_G24",
    "EXPORTS_61",
    "SyncProfile",
    "SyncConfig",
    "SyncWireHeader",
    "SyncMtScratch",
    "SyncEncoder",
    "SyncDecoder",
    "OCELOT_STREAM_WIRE_MAGIC_ANCHOR",
    "OCELOT_STREAM_WIRE_MAGIC_CONT",
    "OCELOT_STREAM_WIRE_HEADER_BYTES",
    "OCELOT_STREAM_WIRE_CONT_HEADER_BYTES",
    "OCELOT_WORKSPACE_ALIGNMENT",
    "OCELOT_STREAM_PACKET0_CELLS",
    "OCELOT_STREAM_PINSKETCH_D32_CAPACITY",
    "OCELOT_STREAM_PINSKETCH_BYTES",
    "OCELOT_STREAM_FLAG_S3_ESCAPE",
    "OCELOT_STREAM_FLAG_PINSKETCH_D32",
    "OCELOT_STREAM_FLAG_PRF_AES128_MMO",
    "OCELOT_STREAM_SCHED_AUTO",
    "OCELOT_STREAM_SCHED_BETA_120",
    "OCELOT_STREAM_SCHED_BETA_162",
    "OCELOT_STREAM_SCHED_HARMONIC",
    "LIB_PATH",
    "StreamProfile",
    "Isa",
    "DecodeProgress",
    "OcelotError",
    "StreamConfig",
    "StreamWireHeader",
    "ReconcileDiff",
    "StreamMtScratch",
    "StreamEncoder",
    "StreamDecoder",
    "api_version",
    "status_string",
    "active_isa",
    "stream_recommended_max_diff",
    "workspace_alignment",
    "stream_frame_bytes_bound",
    "stream_burst_interleave32_frame",
    "stream_schedule_tx_frame",
]
