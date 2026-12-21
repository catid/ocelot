"""Zero-allocation, fork-safe Python bindings for catid/ocelot (OCELOT_1.0, 50 exports)."""
from __future__ import annotations

import ctypes
from dataclasses import dataclass
from enum import IntEnum
from typing import Optional, Tuple

from . import _ffi, _py_mt

OCELOT_API_VERSION = _ffi.OCELOT_API_VERSION
OCELOT_WORKSPACE_ALIGNMENT = _ffi.OCELOT_WORKSPACE_ALIGNMENT
OCELOT_STREAM_WIRE_MAGIC_ANCHOR = _ffi.OCELOT_STREAM_WIRE_MAGIC_ANCHOR
OCELOT_STREAM_WIRE_MAGIC_CONT = _ffi.OCELOT_STREAM_WIRE_MAGIC_CONT
OCELOT_STREAM_WIRE_MAJOR = _ffi.OCELOT_STREAM_WIRE_MAJOR
OCELOT_STREAM_WIRE_MINOR = _ffi.OCELOT_STREAM_WIRE_MINOR
OCELOT_STREAM_WIRE_HEADER_BYTES = _ffi.OCELOT_STREAM_WIRE_HEADER_BYTES
OCELOT_STREAM_WIRE_CONT_HEADER_BYTES = _ffi.OCELOT_STREAM_WIRE_CONT_HEADER_BYTES
OCELOT_STREAM_PACKET0_CELLS = _ffi.OCELOT_STREAM_PACKET0_CELLS
OCELOT_STREAM_PINSKETCH_D32_CAPACITY = _ffi.OCELOT_STREAM_PINSKETCH_D32_CAPACITY
OCELOT_STREAM_PINSKETCH_BYTES = _ffi.OCELOT_STREAM_PINSKETCH_BYTES

OCELOT_SYNC_WIRE_MAGIC = _ffi.OCELOT_SYNC_WIRE_MAGIC
OCELOT_SYNC_WIRE_MAJOR = _ffi.OCELOT_SYNC_WIRE_MAJOR
OCELOT_SYNC_WIRE_MINOR = _ffi.OCELOT_SYNC_WIRE_MINOR
OCELOT_SYNC_WIRE_HEADER_BYTES = _ffi.OCELOT_SYNC_WIRE_HEADER_BYTES
OCELOT_SYNC_VTC_BYTES = _ffi.OCELOT_SYNC_VTC_BYTES
OCELOT_SYNC_MAX_DIFF = _ffi.OCELOT_SYNC_MAX_DIFF
OCELOT_SYNC_DEFAULT_MTU = _ffi.OCELOT_SYNC_DEFAULT_MTU
OCELOT_SYNC_MIN_MTU = _ffi.OCELOT_SYNC_MIN_MTU
OCELOT_SYNC_MAX_MTU = _ffi.OCELOT_SYNC_MAX_MTU
OCELOT_SYNC_MAX_THREADS = _ffi.OCELOT_SYNC_MAX_THREADS


class Status(IntEnum):
    OK = 0
    NEED_MORE = 1
    INVALID_INPUT = 2
    INVALID_SIZE = 3
    UNSUPPORTED_VERSION = 4
    UNSUPPORTED_PROFILE = 5
    RESERVED_NONZERO = 6
    BUFFER_TOO_SMALL = 7
    UNALIGNED_ARENA = 8
    CAPACITY = 9
    DUPLICATE_KEY = 10
    MISSING_KEY = 11
    BAD_STATE = 12
    UNSUPPORTED_ISA = 13
    UNSUPPORTED_FLAGS = 14
    INCOMPLETE = 15
    CORRUPT = 16
    OUT_OF_ORDER = 17
    SESSION_MISMATCH = 18
    EXHAUSTED = 19
    MORE_WORK = 20
    STALLED = 21


class ISA(IntEnum):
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


class ProgressKind(IntEnum):
    NEED_INPUT = 0
    MORE_WORK = 1
    VERIFIED = 2


class CellKind(IntEnum):
    PAIR3 = 0
    SINGLETON = 1


class CountWidth(IntEnum):
    PACKED8 = 0
    ALIGNED32 = 1
    PACKED8_TAG24 = 2


class Schedule(IntEnum):
    AUTO = 0
    BETA_120 = 1
    BETA_162 = 2
    HARMONIC = 3


class Prf(IntEnum):
    AES128_MMO = 0
    SIPHASH24 = 1


class Orientation(IntEnum):
    MEMBER_INDEX = 0
    MOD4 = 1


class Storage(IntEnum):
    NONE = 0
    OWNED_INDEX = 1
    SORTED_VIEW = 2


class OcelotError(RuntimeError):
    """Exception wrapping a non-OK ocelot_status_t code."""

    def __init__(self, code: int, message: Optional[str] = None) -> None:
        self.code = int(code)
        if message is None:
            message = f"ocelot error {self.code} ({status_string(self.code)})"
        super().__init__(message)


_py_mt.set_error_type(OcelotError)

# Cached function addresses for zero-alloc _py_mt dispatch
_FN_STREAM_ENC_INIT = _ffi.fn_addr(_ffi.lib.ocelot_stream_encoder_init)
_FN_STREAM_ENC_RESET = _ffi.fn_addr(_ffi.lib.ocelot_stream_encoder_reset)
_FN_STREAM_ENC_INGEST = _ffi.fn_addr(_ffi.lib.ocelot_stream_encoder_ingest_batch)
_FN_STREAM_ENC_ADD = _ffi.fn_addr(_ffi.lib.ocelot_stream_encoder_add_key)
_FN_STREAM_ENC_REM = _ffi.fn_addr(_ffi.lib.ocelot_stream_encoder_remove_key)
_FN_STREAM_ENC_MERGE = _ffi.fn_addr(_ffi.lib.ocelot_stream_encoder_merge_partial)
_FN_STREAM_ENC_EMIT = _ffi.fn_addr(_ffi.lib.ocelot_stream_encoder_emit_cells)
_FN_STREAM_DEC_INIT = _ffi.fn_addr(_ffi.lib.ocelot_stream_decoder_init)
_FN_STREAM_DEC_RESET = _ffi.fn_addr(_ffi.lib.ocelot_stream_decoder_reset)
_FN_STREAM_DEC_INGEST_LOCAL = _ffi.fn_addr(_ffi.lib.ocelot_stream_decoder_ingest_local_batch)
_FN_STREAM_DEC_INGEST_FRAME = _ffi.fn_addr(_ffi.lib.ocelot_stream_decoder_ingest_frame)
_FN_STREAM_DEC_POLL = _ffi.fn_addr(_ffi.lib.ocelot_stream_decoder_poll)
_FN_STREAM_DEC_DIFF_VIEW = _ffi.fn_addr(_ffi.lib.ocelot_stream_decoder_diff_view)
_FN_STREAM_DEC_EXTRACT = _ffi.fn_addr(_ffi.lib.ocelot_stream_decoder_extract_diff)
_FN_STREAM_HDR_DECODE = _ffi.fn_addr(_ffi.lib.ocelot_stream_wire_header_decode)

_FN_SYNC_HDR_DECODE = _ffi.fn_addr(_ffi.lib.ocelot_sync_wire_header_decode)
_FN_SYNC_ENC_INIT = _ffi.fn_addr(_ffi.lib.ocelot_sync_encoder_init)
_FN_SYNC_ENC_RESET = _ffi.fn_addr(_ffi.lib.ocelot_sync_encoder_reset)
_FN_SYNC_ENC_INGEST = _ffi.fn_addr(_ffi.lib.ocelot_sync_encoder_ingest_batch)
_FN_SYNC_ENC_MERGE = _ffi.fn_addr(_ffi.lib.ocelot_sync_encoder_merge_partial)
_FN_SYNC_ENC_EMIT = _ffi.fn_addr(_ffi.lib.ocelot_sync_encoder_emit_frame)
_FN_SYNC_DEC_INIT = _ffi.fn_addr(_ffi.lib.ocelot_sync_decoder_init)
_FN_SYNC_DEC_RESET = _ffi.fn_addr(_ffi.lib.ocelot_sync_decoder_reset)
_FN_SYNC_DEC_INGEST_LOCAL = _ffi.fn_addr(_ffi.lib.ocelot_sync_decoder_ingest_local_batch)
_FN_SYNC_DEC_SET_SORTED = _ffi.fn_addr(_ffi.lib.ocelot_sync_decoder_set_sorted_local)
_FN_SYNC_DEC_INGEST_FRAME = _ffi.fn_addr(_ffi.lib.ocelot_sync_decoder_ingest_frame)
_FN_SYNC_DEC_POLL = _ffi.fn_addr(_ffi.lib.ocelot_sync_decoder_poll)
_FN_SYNC_DEC_DIFF_VIEW = _ffi.fn_addr(_ffi.lib.ocelot_sync_decoder_diff_view)
_FN_SYNC_DEC_EXTRACT = _ffi.fn_addr(_ffi.lib.ocelot_sync_decoder_extract_diff)


def _check(code: int) -> None:
    if code != Status.OK:
        raise OcelotError(code)


def _check_bool(val: object, name: str) -> bool:
    if not isinstance(val, bool):
        raise TypeError(f"{name} must be a bool, got {type(val).__name__}")
    return val


def _check_uint(val: object, bits: int, name: str, *, allow_enum: bool = False) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise TypeError(f"{name} must be an int, got {type(val).__name__}")
    iv = int(val)
    if iv < 0 or iv >= (1 << bits):
        raise OcelotError(Status.INVALID_INPUT, f"{name} out of uint{bits} range: {iv}")
    return iv


def _check_exact_bytes(
    val: object,
    expected_len: int,
    name: str,
    err_status: Status = Status.INVALID_SIZE,
) -> bytes:
    if not isinstance(val, (bytes, bytearray, memoryview)):
        raise TypeError(f"{name} must be bytes-like (bytes/bytearray/memoryview), got {type(val).__name__}")
    b = bytes(val)
    if len(b) != expected_len:
        raise OcelotError(err_status, f"{name} must be exactly {expected_len} bytes, got {len(b)}")
    return b


# ---------------------------------------------------------------------------
# 1. Global Diagnostics & Alignment
# ---------------------------------------------------------------------------
def api_version() -> int:
    return int(_ffi.lib.ocelot_api_version())


def status_string(code: int) -> str:
    raw = _ffi.lib.ocelot_status_string(int(code))
    return raw.decode("ascii", errors="replace") if raw else "UNKNOWN"


def active_isa(override: ISA = ISA.AUTO) -> ISA:
    out = ctypes.c_int32(0)
    _check(int(_ffi.lib.ocelot_active_isa(int(override), ctypes.byref(out))))
    return ISA(out.value)


def workspace_alignment() -> int:
    return int(_ffi.lib.ocelot_workspace_alignment())


def stream_estimated_wire_crossover(set_cardinality: int, key_bytes: int, cell_kind: CellKind = CellKind.PAIR3) -> int:
    return int(_ffi.lib.ocelot_stream_estimated_wire_crossover(int(set_cardinality), int(key_bytes), int(cell_kind)))


def stream_burst_interleave32_frame(slot_idx: int) -> int:
    return int(_ffi.lib.ocelot_stream_burst_interleave32_frame(int(slot_idx)))


def stream_schedule_tx_frame(tx_slot: int, anchor_dup_slot: int, use_interleave32: bool = True) -> int:
    return int(_ffi.lib.ocelot_stream_schedule_tx_frame(int(tx_slot), int(anchor_dup_slot), 1 if use_interleave32 else 0))


@dataclass(frozen=True)
class Progress:
    kind: ProgressKind
    remote_count: int
    local_count: int

    @property
    def is_verified(self) -> bool:
        return self.kind == ProgressKind.VERIFIED


@dataclass(frozen=True)
class DiffView:
    """Lock-safe immutable bytes snapshots of verified diff keys copied under the native monitor."""

    remote_only: bytes
    local_only: bytes
    remote_count: int
    local_count: int
    key_bytes: int


# ---------------------------------------------------------------------------
# Reusable 64B-Aligned MT Scratch & Persistent Fork-Safe Worker Pool
# ---------------------------------------------------------------------------
class MtScratch:
    """Reusable 64-byte-aligned MT scratch + fork-safe persistent worker pool."""

    def __init__(self, scratch_bytes: int, max_threads: int, *, _fail_after: int = -1) -> None:
        nt = int(max_threads)
        if nt < 1 or nt > OCELOT_SYNC_MAX_THREADS:
            raise OcelotError(Status.INVALID_SIZE)
        sb = int(scratch_bytes)
        if sb < 0:
            raise OcelotError(Status.INVALID_SIZE)
        alloc_b = max(sb, OCELOT_WORKSPACE_ALIGNMENT)
        try:
            self._native = _py_mt.NativeScratch(alloc_b, OCELOT_WORKSPACE_ALIGNMENT, nt, int(_fail_after))
        except OSError as exc:
            raise OcelotError(Status.CAPACITY, str(exc)) from exc
        self._max_threads = nt
        self._scratch_bytes = alloc_b

    @classmethod
    def for_stream_encoder(cls, config: "StreamConfig", max_threads: int) -> "MtScratch":
        plan = config.plan(max_threads)
        return cls(plan.encoder_scratch_bytes, max_threads)

    @classmethod
    def for_stream_decoder(cls, config: "StreamConfig", max_threads: int) -> "MtScratch":
        plan = config.plan(max_threads)
        return cls(plan.decoder_scratch_bytes, max_threads)

    @classmethod
    def for_sync_encoder(cls, config: "SyncConfig", max_threads: int) -> "MtScratch":
        plan = config.plan(max_threads)
        return cls(plan.encoder_scratch_bytes, max_threads)

    @classmethod
    def for_sync_decoder(cls, config: "SyncConfig", max_threads: int) -> "MtScratch":
        plan = config.plan(max_threads)
        return cls(plan.decoder_scratch_bytes, max_threads)

    @property
    def max_threads(self) -> int:
        return self._max_threads

    @property
    def byte_len(self) -> int:
        return self._scratch_bytes

    def close(self) -> None:
        if getattr(self, "_native", None) is not None:
            self._native.close()

    def __enter__(self) -> "MtScratch":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def __copy__(self) -> "MtScratch":
        raise TypeError("MtScratch cannot be copied")

    def __deepcopy__(self, memo) -> "MtScratch":
        raise TypeError("MtScratch cannot be copied")

    def __del__(self) -> None:
        nat = getattr(self, "_native", None)
        if nat is not None:
            nat.finalize()


# ---------------------------------------------------------------------------
# 2. Algebraic Coded-Cell Streaming Engine
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class StreamPlan:
    encoder_workspace_bytes: int
    decoder_workspace_bytes: int
    encoder_scratch_bytes: int
    decoder_scratch_bytes: int
    alignment: int
    packet0_frame_bytes: int
    wire_cell_bytes: int
    wire_profile: int
    wire_flags: int
    resolved_isa: ISA
    _raw: _ffi.OcelotStreamPlanC

    def frame_bytes(self, cell_start: int, cell_count: int) -> int:
        out = ctypes.c_size_t(0)
        _check(
            int(
                _ffi.lib.ocelot_stream_frame_bytes(
                    ctypes.byref(self._raw), int(cell_start), int(cell_count), ctypes.byref(out)
                )
            )
        )
        return int(out.value)


@dataclass(frozen=True)
class StreamConfig:
    key_bytes: int = 8
    cell_kind: CellKind = CellKind.PAIR3
    count_width: CountWidth = CountWidth.PACKED8
    schedule: Schedule = Schedule.AUTO
    prf: Prf = Prf.AES128_MMO
    isa: ISA = ISA.AUTO
    no_s3_escape: bool = False
    pinsketch_d32: bool = False
    max_keys: int = 0
    max_cells: int = 256
    max_diff: int = 64
    peel_gate_x100: int = 0
    session_id: bytes = b"\x00" * 16
    exporter: Optional[bytes] = None
    remote_commitment: Optional[bytes] = None

    def effective_key_bytes(self) -> int:
        kb = _check_uint(self.key_bytes, 8, "key_bytes")
        return 8 if kb == 0 else kb

    def _to_c(self) -> Tuple[_ffi.OcelotStreamConfigC, Optional[ctypes.Array], Optional[ctypes.Array]]:
        sid = _check_exact_bytes(self.session_id, 16, "session_id", Status.INVALID_SIZE)
        kb = _check_uint(self.key_bytes, 8, "key_bytes")
        ck = _check_uint(self.cell_kind, 8, "cell_kind", allow_enum=True)
        cw = _check_uint(self.count_width, 8, "count_width", allow_enum=True)
        sch = _check_uint(self.schedule, 8, "schedule", allow_enum=True)
        prf = _check_uint(self.prf, 8, "prf", allow_enum=True)
        isa = _check_uint(self.isa, 8, "isa", allow_enum=True)
        no_s3 = _check_bool(self.no_s3_escape, "no_s3_escape")
        ps32 = _check_bool(self.pinsketch_d32, "pinsketch_d32")
        mk = _check_uint(self.max_keys, 32, "max_keys")
        mc = _check_uint(self.max_cells, 32, "max_cells")
        md = _check_uint(self.max_diff, 32, "max_diff")
        pg = _check_uint(self.peel_gate_x100, 32, "peel_gate_x100")
        raw = _ffi.OcelotStreamConfigC()
        raw.key_bytes = kb
        raw.cell_kind = ck
        raw.count_width = cw
        raw.schedule = sch
        raw.prf = prf
        raw.isa = isa
        flags = 0
        if no_s3:
            flags |= _ffi.OCELOT_STREAM_FLAG_NO_S3_ESCAPE
        if ps32:
            flags |= _ffi.OCELOT_STREAM_FLAG_PINSKETCH_D32
        raw.flags = flags
        raw.max_keys = mk
        raw.max_cells = mc
        raw.max_diff = md
        raw.peel_gate_x100 = pg
        ctypes.memmove(raw.session_id, sid, 16)
        exp_buf = None
        if self.exporter is not None:
            eb = _check_exact_bytes(self.exporter, 32, "exporter", Status.INVALID_SIZE)
            exp_buf = (ctypes.c_uint8 * 32).from_buffer_copy(eb)
            raw.exporter_32 = ctypes.addressof(exp_buf)
        cmt_buf = None
        if self.remote_commitment is not None:
            cb = _check_exact_bytes(self.remote_commitment, 32, "remote_commitment", Status.INVALID_SIZE)
            cmt_buf = (ctypes.c_uint8 * 32).from_buffer_copy(cb)
            raw.remote_commitment_32 = ctypes.addressof(cmt_buf)
        return raw, exp_buf, cmt_buf

    def plan(self, max_threads: int = 1) -> StreamPlan:
        raw_cfg, _e, _c = self._to_c()
        raw_plan = _ffi.OcelotStreamPlanC()
        _check(int(_ffi.lib.ocelot_stream_plan(ctypes.byref(raw_cfg), int(max_threads), ctypes.byref(raw_plan))))
        return StreamPlan(
            encoder_workspace_bytes=int(raw_plan.encoder_workspace_bytes),
            decoder_workspace_bytes=int(raw_plan.decoder_workspace_bytes),
            encoder_scratch_bytes=int(raw_plan.encoder_scratch_bytes),
            decoder_scratch_bytes=int(raw_plan.decoder_scratch_bytes),
            alignment=int(raw_plan.alignment),
            packet0_frame_bytes=int(raw_plan.packet0_frame_bytes),
            wire_cell_bytes=int(raw_plan.wire_cell_bytes),
            wire_profile=int(raw_plan.wire_profile),
            wire_flags=int(raw_plan.wire_flags),
            resolved_isa=ISA(int(raw_plan.resolved_isa)),
            _raw=raw_plan,
        )


@dataclass(frozen=True)
class StreamWireHeader:
    magic: int
    version_major: int
    version_minor: int
    profile: int
    flags: int
    cell_start: int
    cell_count: int
    session_id: bytes
    vtc_sum128: bytes = b"\x00" * 16

    def encode(self) -> bytes:
        sid = _check_exact_bytes(self.session_id, 16, "session_id", Status.INVALID_SIZE)
        vtc = _check_exact_bytes(self.vtc_sum128, 16, "vtc_sum128", Status.INVALID_SIZE)
        raw = _ffi.OcelotStreamWireHeaderC()
        raw.magic = _check_uint(self.magic, 32, "magic")
        raw.version_major = _check_uint(self.version_major, 8, "version_major")
        raw.version_minor = _check_uint(self.version_minor, 8, "version_minor")
        raw.profile = _check_uint(self.profile, 8, "profile")
        raw.flags = _check_uint(self.flags, 8, "flags")
        raw.cell_start = _check_uint(self.cell_start, 32, "cell_start")
        raw.cell_count = _check_uint(self.cell_count, 32, "cell_count")
        ctypes.memmove(raw.session_id, sid, 16)
        ctypes.memmove(raw.vtc_sum128, vtc, 16)
        out = (ctypes.c_uint8 * OCELOT_STREAM_WIRE_HEADER_BYTES)()
        written = ctypes.c_size_t(0)
        _check(
            int(
                _ffi.lib.ocelot_stream_wire_header_encode(
                    ctypes.byref(raw), ctypes.addressof(out), OCELOT_STREAM_WIRE_HEADER_BYTES, ctypes.byref(written)
                )
            )
        )
        return bytes(out[: int(written.value)])

    @classmethod
    def decode(cls, frame: bytes | bytearray | memoryview) -> Tuple["StreamWireHeader", int]:
        raw = _ffi.OcelotStreamWireHeaderC()
        st, hdr_bytes = _py_mt.wire_header_decode_fast(_FN_STREAM_HDR_DECODE, frame, ctypes.addressof(raw))
        _check(int(st))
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
            int(hdr_bytes),
        )


class StreamEncoder:
    """Zero-allocation, fork-safe algebraic coded-cell streaming encoder."""

    def __init__(
        self,
        config: StreamConfig,
        *,
        num_threads: int = 1,
        scratch: Optional[MtScratch] = None,
    ) -> None:
        nt = int(num_threads)
        if nt < 1 or nt > OCELOT_SYNC_MAX_THREADS:
            raise OcelotError(Status.INVALID_SIZE)
        plan = config.plan(nt)
        owns_scratch = False
        if nt > 1 and scratch is None:
            scratch = MtScratch(plan.encoder_scratch_bytes, nt)
            owns_scratch = True
        elif nt > 1 and scratch is not None:
            if scratch.max_threads < nt or scratch.byte_len < plan.encoder_scratch_bytes:
                raise OcelotError(Status.BUFFER_TOO_SMALL)

        self._config = config
        self._plan = plan
        self._num_threads = nt
        self._scratch = scratch
        self._owns_scratch = owns_scratch
        self._arena = _py_mt.NativeArena(plan.encoder_workspace_bytes, OCELOT_WORKSPACE_ALIGNMENT)
        raw_cfg, _e, _c = config._to_c()
        sc_nat = scratch._native if (nt > 1 and scratch is not None) else None
        st, _handle, epoch = self._arena.exec_reset(
            False,
            True,
            _FN_STREAM_ENC_INIT,
            memoryview(raw_cfg).cast("B"),
            0,
            config.effective_key_bytes(),
            plan.encoder_workspace_bytes,
            sc_nat,
            nt,
        )
        if int(st) != Status.OK:
            self._arena.close()
            if owns_scratch and scratch is not None:
                scratch.close()
            raise OcelotError(int(st))
        if not self._arena.commit_reset(epoch):
            self._arena.abort_reset(epoch)
            self._arena.release_reset(epoch)
            self._arena.close()
            if owns_scratch and scratch is not None:
                scratch.close()
            raise OcelotError(Status.BAD_STATE, "init commit rejected")

    @property
    def plan(self) -> StreamPlan:
        return self._plan

    @property
    def config(self) -> StreamConfig:
        return self._config

    def close(self) -> None:
        if getattr(self, "_arena", None) is not None:
            self._arena.close()
        if getattr(self, "_owns_scratch", False) and getattr(self, "_scratch", None) is not None:
            self._scratch.close()

    def __enter__(self) -> "StreamEncoder":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def __copy__(self) -> "StreamEncoder":
        raise TypeError("StreamEncoder cannot be copied")

    def __deepcopy__(self, memo) -> "StreamEncoder":
        raise TypeError("StreamEncoder cannot be copied")

    def __del__(self) -> None:
        a = getattr(self, "_arena", None)
        if a is not None:
            a.finalize()
        if getattr(self, "_owns_scratch", False):
            sc = getattr(self, "_scratch", None)
            if sc is not None and getattr(sc, "_native", None) is not None:
                sc._native.finalize()

    def reset(self, config: Optional[StreamConfig] = None, *, keep_keys: bool = False) -> None:
        keep_keys_b = _check_bool(keep_keys, "keep_keys")
        next_cfg = self._config if config is None else config
        next_plan = next_cfg.plan(self._num_threads)
        if self._num_threads > 1 and self._scratch is not None:
            if self._scratch.byte_len < next_plan.encoder_scratch_bytes:
                raise OcelotError(Status.BUFFER_TOO_SMALL)
        raw_cfg, _e, _c = next_cfg._to_c()
        sc_nat = self._scratch._native if (self._num_threads > 1 and self._scratch is not None) else None
        reinit = bool(self._arena.is_fork_invalidated or self._arena.is_poisoned)
        fn = _FN_STREAM_ENC_INIT if reinit else _FN_STREAM_ENC_RESET
        epoch = int(self._arena.begin_reset())
        if epoch == 0:
            raise OcelotError(Status.BAD_STATE, "reset claim rejected")
        committed = False
        try:
            st, _handle, _ep = self._arena.exec_reset(
                False,
                reinit,
                fn,
                memoryview(raw_cfg).cast("B"),
                1 if keep_keys_b else 0,
                next_cfg.effective_key_bytes(),
                next_plan.encoder_workspace_bytes,
                sc_nat,
                self._num_threads,
            )
            _check(int(st))
            self._config = next_cfg
            self._plan = next_plan
            if not self._arena.commit_reset(epoch):
                raise OcelotError(Status.BAD_STATE, "reset commit rejected")
            committed = True
        finally:
            if epoch and not committed:
                try:
                    self._arena.abort_reset(epoch)
                finally:
                    self._arena.release_reset(epoch)

    def ingest_batch(self, keys: bytes | bytearray | memoryview) -> None:
        sc_nat = self._scratch._native if (self._num_threads > 1 and self._scratch is not None) else None
        st = _py_mt.enc_ingest_batch_fast(_FN_STREAM_ENC_INGEST, self._arena, keys, sc_nat)
        _check(int(st))

    def add_key(self, key: bytes | bytearray | memoryview) -> None:
        st = _py_mt.enc_key_op_fast(_FN_STREAM_ENC_ADD, self._arena, key)
        _check(int(st))

    def remove_key(self, key: bytes | bytearray | memoryview) -> None:
        st = _py_mt.enc_key_op_fast(_FN_STREAM_ENC_REM, self._arena, key)
        _check(int(st))

    def merge_partial(self, src: "StreamEncoder") -> None:
        if not isinstance(src, StreamEncoder):
            raise TypeError("src must be a StreamEncoder")
        st = _py_mt.enc_merge_partial_fast(_FN_STREAM_ENC_MERGE, self._arena, src._arena)
        _check(int(st))

    def emit_cells_into(self, cell_start: int, cell_count: int, dst: bytearray | memoryview) -> int:
        st, written = _py_mt.enc_emit_cells_into_fast(
            _FN_STREAM_ENC_EMIT, self._arena, int(cell_start), int(cell_count), dst
        )
        _check(int(st))
        return int(written)

    def emit_cells(self, cell_start: int, cell_count: int) -> bytes:
        need = self._plan.frame_bytes(cell_start, cell_count)
        buf = bytearray(need)
        n = self.emit_cells_into(cell_start, cell_count, buf)
        return bytes(buf[:n])


class StreamDecoder:
    """Zero-allocation, fork-safe algebraic coded-cell streaming decoder."""

    def __init__(
        self,
        config: StreamConfig,
        *,
        num_threads: int = 1,
        scratch: Optional[MtScratch] = None,
    ) -> None:
        nt = int(num_threads)
        if nt < 1 or nt > OCELOT_SYNC_MAX_THREADS:
            raise OcelotError(Status.INVALID_SIZE)
        plan = config.plan(nt)
        owns_scratch = False
        if nt > 1 and scratch is None:
            scratch = MtScratch(plan.decoder_scratch_bytes, nt)
            owns_scratch = True
        elif nt > 1 and scratch is not None:
            if scratch.max_threads < nt or scratch.byte_len < plan.decoder_scratch_bytes:
                raise OcelotError(Status.BUFFER_TOO_SMALL)

        self._config = config
        self._plan = plan
        self._num_threads = nt
        self._scratch = scratch
        self._owns_scratch = owns_scratch
        self._arena = _py_mt.NativeArena(plan.decoder_workspace_bytes, OCELOT_WORKSPACE_ALIGNMENT)
        raw_cfg, _e, _c = config._to_c()
        sc_nat = scratch._native if (nt > 1 and scratch is not None) else None
        st, _handle, epoch = self._arena.exec_reset(
            True,
            True,
            _FN_STREAM_DEC_INIT,
            memoryview(raw_cfg).cast("B"),
            0,
            config.effective_key_bytes(),
            plan.decoder_workspace_bytes,
            sc_nat,
            nt,
        )
        if int(st) != Status.OK:
            self._arena.close()
            if owns_scratch and scratch is not None:
                scratch.close()
            raise OcelotError(int(st))
        if not self._arena.commit_reset(epoch):
            self._arena.abort_reset(epoch)
            self._arena.release_reset(epoch)
            self._arena.close()
            if owns_scratch and scratch is not None:
                scratch.close()
            raise OcelotError(Status.BAD_STATE, "init commit rejected")

    @property
    def plan(self) -> StreamPlan:
        return self._plan

    @property
    def config(self) -> StreamConfig:
        return self._config

    def close(self) -> None:
        if getattr(self, "_arena", None) is not None:
            self._arena.close()
        if getattr(self, "_owns_scratch", False) and getattr(self, "_scratch", None) is not None:
            self._scratch.close()

    def __enter__(self) -> "StreamDecoder":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def __copy__(self) -> "StreamDecoder":
        raise TypeError("StreamDecoder cannot be copied")

    def __deepcopy__(self, memo) -> "StreamDecoder":
        raise TypeError("StreamDecoder cannot be copied")

    def __del__(self) -> None:
        a = getattr(self, "_arena", None)
        if a is not None:
            a.finalize()
        if getattr(self, "_owns_scratch", False):
            sc = getattr(self, "_scratch", None)
            if sc is not None and getattr(sc, "_native", None) is not None:
                sc._native.finalize()

    def reset(self, config: Optional[StreamConfig] = None, *, keep_keys: bool = False) -> None:
        keep_keys_b = _check_bool(keep_keys, "keep_keys")
        next_cfg = self._config if config is None else config
        next_plan = next_cfg.plan(self._num_threads)
        if self._num_threads > 1 and self._scratch is not None:
            if self._scratch.byte_len < next_plan.decoder_scratch_bytes:
                raise OcelotError(Status.BUFFER_TOO_SMALL)
        raw_cfg, _e, _c = next_cfg._to_c()
        sc_nat = self._scratch._native if (self._num_threads > 1 and self._scratch is not None) else None
        reinit = bool(self._arena.is_fork_invalidated or self._arena.is_poisoned)
        fn = _FN_STREAM_DEC_INIT if reinit else _FN_STREAM_DEC_RESET
        epoch = int(self._arena.begin_reset())
        if epoch == 0:
            raise OcelotError(Status.BAD_STATE, "reset claim rejected")
        committed = False
        try:
            st, _handle, _ep = self._arena.exec_reset(
                True,
                reinit,
                fn,
                memoryview(raw_cfg).cast("B"),
                1 if keep_keys_b else 0,
                next_cfg.effective_key_bytes(),
                next_plan.decoder_workspace_bytes,
                sc_nat,
                self._num_threads,
            )
            _check(int(st))
            self._config = next_cfg
            self._plan = next_plan
            if not self._arena.commit_reset(epoch):
                raise OcelotError(Status.BAD_STATE, "reset commit rejected")
            committed = True
        finally:
            if epoch and not committed:
                try:
                    self._arena.abort_reset(epoch)
                finally:
                    self._arena.release_reset(epoch)

    def ingest_local_batch(self, keys: bytes | bytearray | memoryview) -> None:
        sc_nat = self._scratch._native if (self._num_threads > 1 and self._scratch is not None) else None
        st = _py_mt.dec_ingest_local_batch_fast(_FN_STREAM_DEC_INGEST_LOCAL, self._arena, keys, sc_nat)
        _check(int(st))

    def ingest_frame(self, frame: bytes | bytearray | memoryview) -> None:
        st = _py_mt.dec_ingest_frame_fast(_FN_STREAM_DEC_INGEST_FRAME, self._arena, frame)
        _check(int(st))

    def has_anchor(self) -> bool:
        with self._arena:
            addr = self._arena.addr
            if not addr:
                raise OcelotError(Status.BAD_STATE)
            return bool(_ffi.lib.ocelot_stream_decoder_has_anchor(addr))

    def contiguous_prefix_cells(self) -> int:
        with self._arena:
            addr = self._arena.addr
            if not addr:
                raise OcelotError(Status.BAD_STATE)
            return int(_ffi.lib.ocelot_stream_decoder_contiguous_prefix_cells(addr))

    def poll(self, work_budget: int = 0xFFFFFFFF, force_attempt: bool = False) -> Progress:
        st, kind, rc, lc = _py_mt.dec_poll_fast(
            _FN_STREAM_DEC_POLL, self._arena, int(work_budget), 1 if force_attempt else 0
        )
        _check(int(st))
        return Progress(ProgressKind(int(kind)), int(rc), int(lc))

    def diff_view(self) -> DiffView:
        st, rem, loc, r_cnt, l_cnt, kb = _py_mt.dec_diff_view_fast(_FN_STREAM_DEC_DIFF_VIEW, self._arena)
        _check(int(st))
        return DiffView(rem, loc, int(r_cnt), int(l_cnt), int(kb))

    def extract_diff_into(self, remote_buf: bytearray | memoryview, local_buf: bytearray | memoryview) -> Tuple[int, int]:
        st, rc, lc = _py_mt.dec_extract_diff_into_fast(_FN_STREAM_DEC_EXTRACT, self._arena, remote_buf, local_buf)
        _check(int(st))
        return int(rc), int(lc)

    def extract_diff(self) -> Tuple[bytes, bytes]:
        v = self.diff_view()
        return v.remote_only, v.local_only


# ---------------------------------------------------------------------------
# 3. One-Way Rateless Coupled Haar & Grouped Sync Engine (OCSY 1.0)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class SyncPlan:
    encoder_workspace_bytes: int
    decoder_workspace_bytes: int
    encoder_scratch_bytes: int
    decoder_scratch_bytes: int
    alignment: int
    max_frame_bytes: int
    canonical_max_diff: int
    resolved_isa: ISA


@dataclass(frozen=True)
class SyncConfig:
    key_bytes: int = 8
    orientation: Orientation = Orientation.MEMBER_INDEX
    storage: Storage = Storage.NONE
    head_moments: int = 12
    isa: ISA = ISA.AUTO
    public_session: bool = False
    mtu_bytes: int = OCELOT_SYNC_DEFAULT_MTU
    max_keys: int = 0
    max_diff: int = 1024
    session_id: bytes = b""
    exporter: Optional[bytes] = None

    @classmethod
    def authenticated(
        cls,
        *,
        key_bytes: int = 8,
        orientation: Orientation = Orientation.MEMBER_INDEX,
        storage: Storage = Storage.NONE,
        max_keys: int = 0,
        max_diff: int = 1024,
        session_id: bytes,
        exporter: bytes,
        head_moments: int = 12,
        mtu_bytes: int = OCELOT_SYNC_DEFAULT_MTU,
        isa: ISA = ISA.AUTO,
    ) -> "SyncConfig":
        return cls(
            key_bytes=key_bytes,
            orientation=orientation,
            storage=storage,
            head_moments=head_moments,
            isa=isa,
            public_session=False,
            mtu_bytes=mtu_bytes,
            max_keys=max_keys,
            max_diff=max_diff,
            session_id=session_id,
            exporter=exporter,
        )

    @classmethod
    def public(
        cls,
        *,
        key_bytes: int = 8,
        orientation: Orientation = Orientation.MEMBER_INDEX,
        storage: Storage = Storage.NONE,
        max_keys: int = 0,
        max_diff: int = 1024,
        session_id: bytes,
        head_moments: int = 12,
        mtu_bytes: int = OCELOT_SYNC_DEFAULT_MTU,
        isa: ISA = ISA.AUTO,
    ) -> "SyncConfig":
        return cls(
            key_bytes=key_bytes,
            orientation=orientation,
            storage=storage,
            head_moments=head_moments,
            isa=isa,
            public_session=True,
            mtu_bytes=mtu_bytes,
            max_keys=max_keys,
            max_diff=max_diff,
            session_id=session_id,
            exporter=None,
        )

    def effective_key_bytes(self) -> int:
        kb = _check_uint(self.key_bytes, 8, "key_bytes")
        return 8 if kb == 0 else kb

    def effective_mtu_bytes(self) -> int:
        mtu = _check_uint(self.mtu_bytes, 16, "mtu_bytes")
        return OCELOT_SYNC_DEFAULT_MTU if mtu == 0 else mtu

    def _to_c(self) -> Tuple[_ffi.OcelotSyncConfigC, Optional[ctypes.Array]]:
        sid = _check_exact_bytes(self.session_id, 16, "session_id", Status.INVALID_INPUT)
        kb = _check_uint(self.key_bytes, 8, "key_bytes")
        orient = _check_uint(self.orientation, 8, "orientation", allow_enum=True)
        stor = _check_uint(self.storage, 8, "storage", allow_enum=True)
        hm = _check_uint(self.head_moments, 8, "head_moments")
        isa = _check_uint(self.isa, 8, "isa", allow_enum=True)
        pub = _check_bool(self.public_session, "public_session")
        mtu = self.effective_mtu_bytes()
        mk = _check_uint(self.max_keys, 32, "max_keys")
        md = _check_uint(self.max_diff, 32, "max_diff")
        raw = _ffi.OcelotSyncConfigC()
        raw.key_bytes = kb
        raw.orientation = orient
        raw.storage = stor
        raw.head_moments = hm
        raw.isa = isa
        raw.flags = _ffi.OCELOT_SYNC_FLAG_PUBLIC_SESSION if pub else 0
        raw.mtu_bytes = mtu
        raw.max_keys = mk
        raw.max_diff = md
        ctypes.memmove(raw.session_id, sid, 16)
        exp_buf = None
        if self.exporter is not None:
            eb = _check_exact_bytes(self.exporter, 32, "exporter", Status.INVALID_SIZE)
            exp_buf = (ctypes.c_uint8 * 32).from_buffer_copy(eb)
            raw.exporter_32 = ctypes.addressof(exp_buf)
        return raw, exp_buf

    def plan(self, max_threads: int = 1) -> SyncPlan:
        raw_cfg, _e = self._to_c()
        raw_plan = _ffi.OcelotSyncPlanC()
        _check(int(_ffi.lib.ocelot_sync_plan(ctypes.byref(raw_cfg), int(max_threads), ctypes.byref(raw_plan))))
        return SyncPlan(
            encoder_workspace_bytes=int(raw_plan.encoder_workspace_bytes),
            decoder_workspace_bytes=int(raw_plan.decoder_workspace_bytes),
            encoder_scratch_bytes=int(raw_plan.encoder_scratch_bytes),
            decoder_scratch_bytes=int(raw_plan.decoder_scratch_bytes),
            alignment=int(raw_plan.alignment),
            max_frame_bytes=int(raw_plan.max_frame_bytes),
            canonical_max_diff=int(raw_plan.canonical_max_diff),
            resolved_isa=ISA(int(raw_plan.resolved_isa)),
        )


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
    def decode(cls, frame: bytes | bytearray | memoryview) -> "SyncWireHeader":
        """Zero-copy OCSY 1.0 header decode via _py_mt capped at 8192 B (O-10)."""
        raw = _ffi.OcelotSyncWireHeaderC()
        st = _py_mt.sync_wire_header_decode_fast(_FN_SYNC_HDR_DECODE, frame, ctypes.addressof(raw))
        _check(int(st))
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


class SyncEncoder:
    """Zero-allocation, fork-safe one-way rateless OCSY 1.0 encoder."""

    def __init__(
        self,
        config: SyncConfig,
        *,
        num_threads: int = 1,
        scratch: Optional[MtScratch] = None,
    ) -> None:
        nt = int(num_threads)
        if nt < 1 or nt > OCELOT_SYNC_MAX_THREADS:
            raise OcelotError(Status.INVALID_SIZE)
        plan = config.plan(nt)
        owns_scratch = False
        if nt > 1 and scratch is None:
            scratch = MtScratch(plan.encoder_scratch_bytes, nt)
            owns_scratch = True
        elif nt > 1 and scratch is not None:
            if scratch.max_threads < nt or scratch.byte_len < plan.encoder_scratch_bytes:
                raise OcelotError(Status.BUFFER_TOO_SMALL)

        self._config = config
        self._plan = plan
        self._num_threads = nt
        self._scratch = scratch
        self._owns_scratch = owns_scratch
        self._arena = _py_mt.NativeArena(plan.encoder_workspace_bytes, OCELOT_WORKSPACE_ALIGNMENT)
        raw_cfg, _e = config._to_c()
        sc_nat = scratch._native if (nt > 1 and scratch is not None) else None
        st, _handle, epoch = self._arena.exec_sync_reset(
            False,
            True,
            _FN_SYNC_ENC_INIT,
            memoryview(raw_cfg).cast("B"),
            config.effective_key_bytes(),
            plan.encoder_workspace_bytes,
            sc_nat,
            nt,
        )
        if int(st) != Status.OK:
            self._arena.close()
            if owns_scratch and scratch is not None:
                scratch.close()
            raise OcelotError(int(st))
        if not self._arena.commit_reset(epoch):
            self._arena.abort_reset(epoch)
            self._arena.release_reset(epoch)
            self._arena.close()
            if owns_scratch and scratch is not None:
                scratch.close()
            raise OcelotError(Status.BAD_STATE, "init commit rejected")

    @property
    def plan(self) -> SyncPlan:
        return self._plan

    @property
    def config(self) -> SyncConfig:
        return self._config

    def close(self) -> None:
        if getattr(self, "_arena", None) is not None:
            self._arena.close()
        if getattr(self, "_owns_scratch", False) and getattr(self, "_scratch", None) is not None:
            self._scratch.close()

    def __enter__(self) -> "SyncEncoder":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def __copy__(self) -> "SyncEncoder":
        raise TypeError("SyncEncoder cannot be copied")

    def __deepcopy__(self, memo) -> "SyncEncoder":
        raise TypeError("SyncEncoder cannot be copied")

    def __del__(self) -> None:
        a = getattr(self, "_arena", None)
        if a is not None:
            a.finalize()
        if getattr(self, "_owns_scratch", False):
            sc = getattr(self, "_scratch", None)
            if sc is not None and getattr(sc, "_native", None) is not None:
                sc._native.finalize()

    def reset(self, config: Optional[SyncConfig] = None) -> None:
        next_cfg = self._config if config is None else config
        next_plan = next_cfg.plan(self._num_threads)
        if self._num_threads > 1 and self._scratch is not None:
            if self._scratch.byte_len < next_plan.encoder_scratch_bytes:
                raise OcelotError(Status.BUFFER_TOO_SMALL)
        raw_cfg, _e = next_cfg._to_c()
        sc_nat = self._scratch._native if (self._num_threads > 1 and self._scratch is not None) else None
        reinit = bool(self._arena.is_fork_invalidated or self._arena.is_poisoned or self._arena.is_fork_inherited)
        fn = _FN_SYNC_ENC_INIT if reinit else _FN_SYNC_ENC_RESET
        epoch = int(self._arena.begin_reset())
        if epoch == 0:
            raise OcelotError(Status.BAD_STATE, "reset claim rejected")
        committed = False
        try:
            st, _handle, _ep = self._arena.exec_sync_reset(
                False,
                reinit,
                fn,
                memoryview(raw_cfg).cast("B"),
                next_cfg.effective_key_bytes(),
                next_plan.encoder_workspace_bytes,
                sc_nat,
                self._num_threads,
            )
            _check(int(st))
            self._config = next_cfg
            self._plan = next_plan
            if not self._arena.commit_reset(epoch):
                raise OcelotError(Status.BAD_STATE, "reset commit rejected")
            committed = True
        finally:
            if epoch and not committed:
                try:
                    self._arena.abort_reset(epoch)
                finally:
                    self._arena.release_reset(epoch)

    def ingest_batch(self, keys: bytes | bytearray | memoryview) -> None:
        sc_nat = self._scratch._native if (self._num_threads > 1 and self._scratch is not None) else None
        st = _py_mt.sync_enc_ingest_batch_fast(_FN_SYNC_ENC_INGEST, self._arena, keys, sc_nat)
        _check(int(st))

    def merge_partial(self, src: "SyncEncoder") -> None:
        if not isinstance(src, SyncEncoder):
            raise TypeError("src must be a SyncEncoder")
        st = _py_mt.sync_enc_merge_partial_fast(_FN_SYNC_ENC_MERGE, self._arena, src._arena)
        _check(int(st))

    def emit_frame_into(self, dst: bytearray | memoryview) -> int:
        sc_nat = self._scratch._native if (self._num_threads > 1 and self._scratch is not None) else None
        st, written = _py_mt.sync_enc_emit_frame_into_fast(_FN_SYNC_ENC_EMIT, self._arena, dst, sc_nat)
        _check(int(st))
        return int(written)

    def emit_frame(self) -> bytes:
        buf = bytearray(self._plan.max_frame_bytes)
        n = self.emit_frame_into(buf)
        return bytes(buf[:n])


class SyncDecoder:
    """Zero-allocation, fork-safe one-way rateless OCSY 1.0 decoder."""

    def __init__(
        self,
        config: SyncConfig,
        *,
        num_threads: int = 1,
        scratch: Optional[MtScratch] = None,
    ) -> None:
        nt = int(num_threads)
        if nt < 1 or nt > OCELOT_SYNC_MAX_THREADS:
            raise OcelotError(Status.INVALID_SIZE)
        plan = config.plan(nt)
        owns_scratch = False
        if nt > 1 and scratch is None:
            scratch = MtScratch(plan.decoder_scratch_bytes, nt)
            owns_scratch = True
        elif nt > 1 and scratch is not None:
            if scratch.max_threads < nt or scratch.byte_len < plan.decoder_scratch_bytes:
                raise OcelotError(Status.BUFFER_TOO_SMALL)

        self._config = config
        self._plan = plan
        self._num_threads = nt
        self._scratch = scratch
        self._owns_scratch = owns_scratch
        self._arena = _py_mt.NativeArena(plan.decoder_workspace_bytes, OCELOT_WORKSPACE_ALIGNMENT)
        raw_cfg, _e = config._to_c()
        sc_nat = scratch._native if (nt > 1 and scratch is not None) else None
        st, _handle, epoch = self._arena.exec_sync_reset(
            True,
            True,
            _FN_SYNC_DEC_INIT,
            memoryview(raw_cfg).cast("B"),
            config.effective_key_bytes(),
            plan.decoder_workspace_bytes,
            sc_nat,
            nt,
        )
        if int(st) != Status.OK:
            self._arena.close()
            if owns_scratch and scratch is not None:
                scratch.close()
            raise OcelotError(int(st))
        if not self._arena.commit_reset(epoch):
            self._arena.abort_reset(epoch)
            self._arena.release_reset(epoch)
            self._arena.close()
            if owns_scratch and scratch is not None:
                scratch.close()
            raise OcelotError(Status.BAD_STATE, "init commit rejected")

    @property
    def plan(self) -> SyncPlan:
        return self._plan

    @property
    def config(self) -> SyncConfig:
        return self._config

    def close(self) -> None:
        if getattr(self, "_arena", None) is not None:
            self._arena.close()
        if getattr(self, "_owns_scratch", False) and getattr(self, "_scratch", None) is not None:
            self._scratch.close()

    def __enter__(self) -> "SyncDecoder":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def __copy__(self) -> "SyncDecoder":
        raise TypeError("SyncDecoder cannot be copied")

    def __deepcopy__(self, memo) -> "SyncDecoder":
        raise TypeError("SyncDecoder cannot be copied")

    def __del__(self) -> None:
        a = getattr(self, "_arena", None)
        if a is not None:
            a.finalize()
        if getattr(self, "_owns_scratch", False):
            sc = getattr(self, "_scratch", None)
            if sc is not None and getattr(sc, "_native", None) is not None:
                sc._native.finalize()

    def reset(self, config: Optional[SyncConfig] = None) -> None:
        next_cfg = self._config if config is None else config
        next_plan = next_cfg.plan(self._num_threads)
        if self._num_threads > 1 and self._scratch is not None:
            if self._scratch.byte_len < next_plan.decoder_scratch_bytes:
                raise OcelotError(Status.BUFFER_TOO_SMALL)
        raw_cfg, _e = next_cfg._to_c()
        sc_nat = self._scratch._native if (self._num_threads > 1 and self._scratch is not None) else None
        reinit = bool(self._arena.is_fork_invalidated or self._arena.is_poisoned or self._arena.is_fork_inherited)
        fn = _FN_SYNC_DEC_INIT if reinit else _FN_SYNC_DEC_RESET
        epoch = int(self._arena.begin_reset())
        if epoch == 0:
            raise OcelotError(Status.BAD_STATE, "reset claim rejected")
        committed = False
        try:
            st, _handle, _ep = self._arena.exec_sync_reset(
                True,
                reinit,
                fn,
                memoryview(raw_cfg).cast("B"),
                next_cfg.effective_key_bytes(),
                next_plan.decoder_workspace_bytes,
                sc_nat,
                self._num_threads,
            )
            _check(int(st))
            self._config = next_cfg
            self._plan = next_plan
            if not self._arena.commit_reset(epoch):
                raise OcelotError(Status.BAD_STATE, "reset commit rejected")
            committed = True
        finally:
            if epoch and not committed:
                try:
                    self._arena.abort_reset(epoch)
                finally:
                    self._arena.release_reset(epoch)

    def ingest_local_batch(self, keys: bytes | bytearray | memoryview) -> None:
        sc_nat = self._scratch._native if (self._num_threads > 1 and self._scratch is not None) else None
        st = _py_mt.sync_dec_ingest_local_batch_fast(_FN_SYNC_DEC_INGEST_LOCAL, self._arena, keys, sc_nat)
        _check(int(st))

    def set_sorted_local(self, sorted_keys: bytes) -> None:
        """Bind an immutable bytes ascending unsigned bytewise (memcmp) sorted key buffer (PEP 3118 pinned)."""
        sc_nat = self._scratch._native if (self._num_threads > 1 and self._scratch is not None) else None
        st = _py_mt.sync_dec_set_sorted_local_fast(_FN_SYNC_DEC_SET_SORTED, self._arena, sorted_keys, sc_nat)
        _check(int(st))

    def ingest_frame(self, frame: bytes | bytearray | memoryview) -> None:
        sc_nat = self._scratch._native if (self._num_threads > 1 and self._scratch is not None) else None
        st = _py_mt.sync_dec_ingest_frame_fast(_FN_SYNC_DEC_INGEST_FRAME, self._arena, frame, sc_nat)
        _check(int(st))

    def poll(self) -> Progress:
        sc_nat = self._scratch._native if (self._num_threads > 1 and self._scratch is not None) else None
        st, kind, rc, lc = _py_mt.sync_dec_poll_fast(_FN_SYNC_DEC_POLL, self._arena, sc_nat)
        _check(int(st))
        return Progress(ProgressKind(int(kind)), int(rc), int(lc))

    def diff_view(self) -> DiffView:
        st, rem, loc, r_cnt, l_cnt, kb = _py_mt.sync_dec_diff_view_fast(_FN_SYNC_DEC_DIFF_VIEW, self._arena)
        _check(int(st))
        return DiffView(rem, loc, int(r_cnt), int(l_cnt), int(kb))

    def extract_diff_into(self, remote_buf: bytearray | memoryview, local_buf: bytearray | memoryview) -> Tuple[int, int]:
        st, rc, lc = _py_mt.sync_dec_extract_diff_into_fast(_FN_SYNC_DEC_EXTRACT, self._arena, remote_buf, local_buf)
        _check(int(st))
        return int(rc), int(lc)

    def extract_diff(self) -> Tuple[bytes, bytes]:
        v = self.diff_view()
        return v.remote_only, v.local_only


__all__ = [
    "OCELOT_API_VERSION",
    "OCELOT_WORKSPACE_ALIGNMENT",
    "OCELOT_STREAM_WIRE_MAGIC_ANCHOR",
    "OCELOT_STREAM_WIRE_MAGIC_CONT",
    "OCELOT_STREAM_WIRE_MAJOR",
    "OCELOT_STREAM_WIRE_MINOR",
    "OCELOT_STREAM_WIRE_HEADER_BYTES",
    "OCELOT_STREAM_WIRE_CONT_HEADER_BYTES",
    "OCELOT_STREAM_PACKET0_CELLS",
    "OCELOT_STREAM_PINSKETCH_D32_CAPACITY",
    "OCELOT_STREAM_PINSKETCH_BYTES",
    "OCELOT_SYNC_WIRE_MAGIC",
    "OCELOT_SYNC_WIRE_MAJOR",
    "OCELOT_SYNC_WIRE_MINOR",
    "OCELOT_SYNC_WIRE_HEADER_BYTES",
    "OCELOT_SYNC_VTC_BYTES",
    "OCELOT_SYNC_MAX_DIFF",
    "OCELOT_SYNC_DEFAULT_MTU",
    "OCELOT_SYNC_MIN_MTU",
    "OCELOT_SYNC_MAX_MTU",
    "OCELOT_SYNC_MAX_THREADS",
    "Status",
    "ISA",
    "ProgressKind",
    "Progress",
    "DiffView",
    "CellKind",
    "CountWidth",
    "Schedule",
    "Prf",
    "Orientation",
    "Storage",
    "OcelotError",
    "MtScratch",
    "StreamConfig",
    "StreamPlan",
    "StreamWireHeader",
    "StreamEncoder",
    "StreamDecoder",
    "SyncConfig",
    "SyncPlan",
    "SyncWireHeader",
    "SyncEncoder",
    "SyncDecoder",
    "api_version",
    "status_string",
    "active_isa",
    "workspace_alignment",
    "stream_estimated_wire_crossover",
    "stream_burst_interleave32_frame",
    "stream_schedule_tx_frame",
]
