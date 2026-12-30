"""Zero-allocation, fork-safe Python bindings for catid/ocelot (OCELOT_2.0 / OCELOT_2.1, 80 exports)."""
from __future__ import annotations

import ctypes
from dataclasses import dataclass
from enum import IntEnum
from typing import Optional, Tuple

from . import _ffi, _py_mt

OCELOT_VERSION_MAJOR = _ffi.OCELOT_VERSION_MAJOR
OCELOT_VERSION_MINOR = _ffi.OCELOT_VERSION_MINOR
OCELOT_VERSION_PATCH = _ffi.OCELOT_VERSION_PATCH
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
OCELOT_STREAM_FLAG_PINSKETCH_D32 = _ffi.OCELOT_STREAM_FLAG_PINSKETCH_D32
OCELOT_STREAM_FLAG_COMMITMENT = _ffi.OCELOT_STREAM_FLAG_COMMITMENT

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
OCELOT_SYNC_FLAG_PUBLIC_SESSION = _ffi.OCELOT_SYNC_FLAG_PUBLIC_SESSION
OCELOT_SYNC_WIRE_STATELESS = _ffi.OCELOT_SYNC_WIRE_STATELESS
OCELOT_SYNC_WIRE_G24 = _ffi.OCELOT_SYNC_WIRE_G24
OCELOT_SYNC_WIRE_MODE_MASK = _ffi.OCELOT_SYNC_WIRE_MODE_MASK
OCELOT_SYNC_WIRE_TIER_SHIFT = _ffi.OCELOT_SYNC_WIRE_TIER_SHIFT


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


def _check_int32(val: object, name: str) -> int:
    if isinstance(val, bool) or not isinstance(val, int):
        raise TypeError(f"{name} must be an int, got {type(val).__name__}")
    iv = int(val)
    if iv < -2147483648 or iv > 2147483647:
        raise OcelotError(Status.INVALID_INPUT, f"{name} out of int32 range: {iv}")
    return iv


def _as_bytes(val: object, name: str) -> bytes:
    if not isinstance(val, (bytes, bytearray, memoryview)):
        raise TypeError(f"{name} must be bytes-like (bytes/bytearray/memoryview), got {type(val).__name__}")
    return bytes(val)


def _check_exact_bytes(
    val: object,
    expected_len: int,
    name: str,
    err_status: Status = Status.INVALID_SIZE,
) -> bytes:
    b = _as_bytes(val, name)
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


def stream_estimated_wire_crossover(set_cardinality: int, key_bytes: int) -> int:
    sc = _check_uint(set_cardinality, 32, "set_cardinality")
    kb = _check_uint(key_bytes, 32, "key_bytes")
    return int(_ffi.lib.ocelot_stream_estimated_wire_crossover(sc, kb))


def stream_burst_interleave32_frame(slot_idx: int) -> int:
    si = _check_uint(slot_idx, 32, "slot_idx")
    return int(_ffi.lib.ocelot_stream_burst_interleave32_frame(si))


def stream_schedule_tx_frame(tx_slot: int, anchor_dup_slot: int, use_interleave32: bool = True) -> int:
    ts = _check_uint(tx_slot, 32, "tx_slot")
    ad = _check_uint(anchor_dup_slot, 32, "anchor_dup_slot")
    ui = _check_bool(use_interleave32, "use_interleave32")
    return int(_ffi.lib.ocelot_stream_schedule_tx_frame(ts, ad, 1 if ui else 0))


def stream_auto_max_cells(max_diff: int, schedule: Schedule = Schedule.AUTO) -> int:
    md = _check_uint(max_diff, 32, "max_diff")
    sch = _check_uint(schedule, 8, "schedule", allow_enum=True)
    if sch not in (int(Schedule.AUTO), int(Schedule.BETA_120), int(Schedule.BETA_162), int(Schedule.HARMONIC)):
        raise OcelotError(Status.INVALID_INPUT, f"invalid schedule: {sch}")
    eff_d = md if md > 0 else 64
    if sch == int(Schedule.BETA_120):
        cells = (eff_d * 35 + 19) // 20 + 128
    else:
        cells = (eff_d * 27 + 19) // 20 + 64
    return 16777216 if cells > 16777216 else int(cells)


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
        cs = _check_uint(cell_start, 32, "cell_start")
        cc = _check_uint(cell_count, 32, "cell_count")
        out = ctypes.c_size_t(0)
        _check(
            int(
                _ffi.lib.ocelot_stream_frame_bytes(
                    ctypes.byref(self._raw), cs, cc, ctypes.byref(out)
                )
            )
        )
        return int(out.value)


@dataclass(frozen=True)
class StreamConfig:
    key_bytes: int = 8
    count_width: CountWidth = CountWidth.PACKED8
    schedule: Schedule = Schedule.AUTO
    prf: Prf = Prf.AES128_MMO
    isa: ISA = ISA.AUTO
    pinsketch_d32: bool = False
    max_keys: int = 0
    max_cells: int = 256
    max_diff: int = 64
    peel_gate_x100: int = 0
    session_id: bytes = b"\x00" * 16
    exporter: Optional[bytes] = None
    remote_commitment: Optional[bytes] = None
    track_commitment: bool = False

    def effective_key_bytes(self) -> int:
        kb = _check_uint(self.key_bytes, 8, "key_bytes")
        return 8 if kb == 0 else kb

    def _to_c(self) -> Tuple[_ffi.OcelotStreamConfigC, Optional[ctypes.Array], Optional[ctypes.Array]]:
        sid = _check_exact_bytes(self.session_id, 16, "session_id", Status.INVALID_SIZE)
        kb = _check_uint(self.key_bytes, 8, "key_bytes")
        cw = _check_uint(self.count_width, 8, "count_width", allow_enum=True)
        sch = _check_uint(self.schedule, 8, "schedule", allow_enum=True)
        prf = _check_uint(self.prf, 8, "prf", allow_enum=True)
        isa = _check_uint(self.isa, 8, "isa", allow_enum=True)
        ps32 = _check_bool(self.pinsketch_d32, "pinsketch_d32")
        tcmt = _check_bool(self.track_commitment, "track_commitment")
        mk = _check_uint(self.max_keys, 32, "max_keys")
        mc = _check_uint(self.max_cells, 32, "max_cells")
        md = _check_uint(self.max_diff, 32, "max_diff")
        pg = _check_uint(self.peel_gate_x100, 32, "peel_gate_x100")
        raw = _ffi.OcelotStreamConfigC()
        raw.key_bytes = kb
        raw.count_width = cw
        raw.schedule = sch
        raw.prf = prf
        raw.isa = isa
        flags = 0
        if ps32:
            flags |= _ffi.OCELOT_STREAM_FLAG_PINSKETCH_D32
        if tcmt:
            flags |= _ffi.OCELOT_STREAM_FLAG_COMMITMENT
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
        _check(int(_ffi.lib.ocelot_stream_plan(ctypes.byref(raw_cfg), _check_uint(max_threads, 32, 'max_threads'), ctypes.byref(raw_plan))))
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
        self._bound_scratch_native = sc_nat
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
        epoch = 0
        committed = False
        try:
            epoch = int(self._arena.begin_reset())
            if epoch == 0:
                raise OcelotError(Status.BAD_STATE, "reset claim rejected")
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
                epoch,
            )
            _check(int(st))
            self._config = next_cfg
            self._plan = next_plan
            self._bound_scratch_native = sc_nat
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
        st = _py_mt.enc_ingest_batch_fast(_FN_STREAM_ENC_INGEST, self._arena, keys, self._bound_scratch_native)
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

    def commitment(self) -> bytes:
        out = (ctypes.c_uint8 * 32)()
        with self._arena:
            addr = self._arena.addr
            if not addr:
                raise OcelotError(Status.BAD_STATE)
            st = int(_ffi.lib.ocelot_stream_encoder_commitment(addr, ctypes.addressof(out)))
        _check(st)
        return bytes(out)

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
        self._bound_scratch_native = sc_nat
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
        epoch = 0
        committed = False
        try:
            epoch = int(self._arena.begin_reset())
            if epoch == 0:
                raise OcelotError(Status.BAD_STATE, "reset claim rejected")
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
                epoch,
            )
            _check(int(st))
            self._config = next_cfg
            self._plan = next_plan
            self._bound_scratch_native = sc_nat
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
        st = _py_mt.dec_ingest_local_batch_fast(_FN_STREAM_DEC_INGEST_LOCAL, self._arena, keys, self._bound_scratch_native)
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
        _check(int(_ffi.lib.ocelot_sync_plan(ctypes.byref(raw_cfg), _check_uint(max_threads, 32, 'max_threads'), ctypes.byref(raw_plan))))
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
        self._bound_scratch_native = sc_nat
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
        epoch = 0
        committed = False
        try:
            epoch = int(self._arena.begin_reset())
            if epoch == 0:
                raise OcelotError(Status.BAD_STATE, "reset claim rejected")
            st, _handle, _ep = self._arena.exec_sync_reset(
                False,
                reinit,
                fn,
                memoryview(raw_cfg).cast("B"),
                next_cfg.effective_key_bytes(),
                next_plan.encoder_workspace_bytes,
                sc_nat,
                self._num_threads,
                epoch,
            )
            _check(int(st))
            self._config = next_cfg
            self._plan = next_plan
            self._bound_scratch_native = sc_nat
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
        st = _py_mt.sync_enc_ingest_batch_fast(_FN_SYNC_ENC_INGEST, self._arena, keys, self._bound_scratch_native)
        _check(int(st))

    def merge_partial(self, src: "SyncEncoder") -> None:
        if not isinstance(src, SyncEncoder):
            raise TypeError("src must be a SyncEncoder")
        st = _py_mt.sync_enc_merge_partial_fast(_FN_SYNC_ENC_MERGE, self._arena, src._arena)
        _check(int(st))

    def emit_frame_into(self, dst: bytearray | memoryview) -> int:
        st, written = _py_mt.sync_enc_emit_frame_into_fast(_FN_SYNC_ENC_EMIT, self._arena, dst, self._bound_scratch_native)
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
        self._bound_scratch_native = sc_nat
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
        epoch = 0
        committed = False
        try:
            epoch = int(self._arena.begin_reset())
            if epoch == 0:
                raise OcelotError(Status.BAD_STATE, "reset claim rejected")
            st, _handle, _ep = self._arena.exec_sync_reset(
                True,
                reinit,
                fn,
                memoryview(raw_cfg).cast("B"),
                next_cfg.effective_key_bytes(),
                next_plan.decoder_workspace_bytes,
                sc_nat,
                self._num_threads,
                epoch,
            )
            _check(int(st))
            self._config = next_cfg
            self._plan = next_plan
            self._bound_scratch_native = sc_nat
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
        st = _py_mt.sync_dec_ingest_local_batch_fast(_FN_SYNC_DEC_INGEST_LOCAL, self._arena, keys, self._bound_scratch_native)
        _check(int(st))

    def set_sorted_local(self, sorted_keys: bytes) -> None:
        """Bind an immutable bytes ascending unsigned bytewise (memcmp) sorted key buffer (PEP 3118 pinned)."""
        st = _py_mt.sync_dec_set_sorted_local_fast(_FN_SYNC_DEC_SET_SORTED, self._arena, sorted_keys, self._bound_scratch_native)
        _check(int(st))

    def ingest_frame(self, frame: bytes | bytearray | memoryview) -> None:
        st = _py_mt.sync_dec_ingest_frame_fast(_FN_SYNC_DEC_INGEST_FRAME, self._arena, frame, self._bound_scratch_native)
        _check(int(st))

    def poll(self) -> Progress:
        st, kind, rc, lc = _py_mt.sync_dec_poll_fast(_FN_SYNC_DEC_POLL, self._arena, self._bound_scratch_native)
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



# ---------------------------------------------------------------------------
# 4. Key-Value Map & Arbitrary-Multiplicity Multiset Engine (`ocelot_kv_*`)
# ---------------------------------------------------------------------------
import threading as _threading

OCELOT_KV_WIRE_MAGIC_ANCHOR = _ffi.OCELOT_KV_WIRE_MAGIC_ANCHOR
OCELOT_KV_WIRE_MAGIC_CONT = _ffi.OCELOT_KV_WIRE_MAGIC_CONT
OCELOT_KV_WIRE_MAJOR = _ffi.OCELOT_KV_WIRE_MAJOR
OCELOT_KV_WIRE_MINOR = _ffi.OCELOT_KV_WIRE_MINOR
OCELOT_KV_WIRE_HEADER_BYTES = _ffi.OCELOT_KV_WIRE_HEADER_BYTES
OCELOT_KV_WIRE_CONT_HEADER_BYTES = _ffi.OCELOT_KV_WIRE_CONT_HEADER_BYTES
OCELOT_KV_PACKET0_CELLS = _ffi.OCELOT_KV_PACKET0_CELLS
OCELOT_KV_MAX_INLINE_BYTES = _ffi.OCELOT_KV_MAX_INLINE_BYTES
OCELOT_KV_DEFAULT_INLINE = _ffi.OCELOT_KV_DEFAULT_INLINE
OCELOT_KV_MAX_DIFF = _ffi.OCELOT_KV_MAX_DIFF
OCELOT_KV_FLAG_NONE = _ffi.OCELOT_KV_FLAG_NONE
OCELOT_KV_FLAG_PINSKETCH_D32 = _ffi.OCELOT_KV_FLAG_PINSKETCH_D32
OCELOT_KV_FLAG_PUBLIC_SESSION = _ffi.OCELOT_KV_FLAG_PUBLIC_SESSION
OCELOT_KV_FLAG_COMMITMENT = _ffi.OCELOT_KV_FLAG_COMMITMENT

OCELOT_PAGE_WIRE_MAGIC_SKETCH = _ffi.OCELOT_PAGE_WIRE_MAGIC_SKETCH
OCELOT_PAGE_WIRE_MAGIC_PATCH = _ffi.OCELOT_PAGE_WIRE_MAGIC_PATCH
OCELOT_PAGE_WIRE_MAJOR = _ffi.OCELOT_PAGE_WIRE_MAJOR
OCELOT_PAGE_WIRE_MINOR = _ffi.OCELOT_PAGE_WIRE_MINOR
OCELOT_PAGE_SUBBLOCKS = _ffi.OCELOT_PAGE_SUBBLOCKS
OCELOT_PAGE_TAGS_BYTES = _ffi.OCELOT_PAGE_TAGS_BYTES
OCELOT_PAGE_MAX_DIRTY_PAGES = _ffi.OCELOT_PAGE_MAX_DIRTY_PAGES
OCELOT_PAGE_FLAG_NONE = _ffi.OCELOT_PAGE_FLAG_NONE
OCELOT_PAGE_FLAG_PUBLIC_SESSION = _ffi.OCELOT_PAGE_FLAG_PUBLIC_SESSION
OCELOT_PAGE_FLAG_DIGEST_ONLY = _ffi.OCELOT_PAGE_FLAG_DIGEST_ONLY


class KvMode(IntEnum):
    MAP = 0
    MULTISET = 1


class KvValueKind(IntEnum):
    FIXED = 0
    VARLEN = 1


class KvDiffOp(IntEnum):
    INSERT = 0
    DELETE = 1
    MUTATE = 2
    INSERT_OVERSIZE = 3
    MUTATE_OVERSIZE = 4
    MULTISET_DELTA = 5


class PageMode(IntEnum):
    PATCH_1RTT = 0
    ONEWAY_0RTT = 1


class PageActionOp(IntEnum):
    HEALED = 0
    DELETE = 1
    NEEDS_FULL_FETCH = 2


def _alloc_aligned_ctypes_buf(byte_len: int, align: int = 64):
    cap = max(align, int(byte_len))
    raw = (ctypes.c_uint8 * (cap + align))()
    base = ctypes.addressof(raw)
    aligned = (base + (align - 1)) & ~(align - 1)
    return raw, aligned, cap


@dataclass(frozen=True)
class KvPlan:
    alignment: int
    encoder_arena_bytes: int
    decoder_arena_bytes: int
    mt_worker_scratch_bytes: int
    anchor_frame_bytes: int
    wire_cell_bytes: int
    resolved_max_cells: int
    resolved_key_bytes: int
    resolved_value_slot_bytes: int
    active_isa: ISA
    _raw: _ffi.OcelotKvPlanC

    def frame_bytes(self, cell_start: int, cell_count: int, use_pinsketch_d32: bool = False) -> int:
        cs = _check_uint(cell_start, 32, "cell_start")
        cc = _check_uint(cell_count, 32, "cell_count")
        up = 1 if _check_bool(use_pinsketch_d32, "use_pinsketch_d32") else 0
        out = ctypes.c_size_t(0)
        _check(int(_ffi.lib.ocelot_kv_frame_bytes(ctypes.byref(self._raw), up, cs, cc, ctypes.byref(out))))
        return int(out.value)


@dataclass(frozen=True)
class KvConfig:
    key_bytes: int = 8
    mode: KvMode = KvMode.MAP
    value_kind: KvValueKind = KvValueKind.FIXED
    schedule: Schedule = Schedule.AUTO
    prf: Prf = Prf.AES128_MMO
    isa: ISA = ISA.AUTO
    value_slot_bytes: int = 0
    flags: int = 0
    max_records: int = 0
    max_cells: int = 0
    max_diff: int = 64
    session_id: bytes = b"\x01" * 16
    exporter: Optional[bytes] = None
    remote_commitment: Optional[bytes] = None

    def _to_c(self):
        raw = _ffi.OcelotKvConfigC()
        raw.key_bytes = _check_uint(self.key_bytes, 8, "key_bytes")
        raw.mode = _check_uint(int(self.mode), 8, "mode")
        raw.value_kind = _check_uint(int(self.value_kind), 8, "value_kind")
        raw.schedule = _check_uint(int(self.schedule), 8, "schedule")
        raw.prf = _check_uint(int(self.prf), 8, "prf")
        raw.isa = _check_uint(int(self.isa), 8, "isa")
        raw.value_slot_bytes = _check_uint(self.value_slot_bytes, 16, "value_slot_bytes")
        raw.flags = _check_uint(self.flags, 16, "flags")
        raw.reserved_u16 = 0
        raw.max_records = _check_uint(self.max_records, 32, "max_records")
        raw.max_cells = _check_uint(self.max_cells, 32, "max_cells")
        raw.max_diff = _check_uint(self.max_diff, 32, "max_diff")
        sid = _check_exact_bytes(self.session_id, 16, "session_id", Status.INVALID_SIZE)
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

    def plan(self, max_threads: int = 1) -> KvPlan:
        nt = _check_uint(max_threads, 32, "max_threads")
        raw_cfg, _e, _c = self._to_c()
        raw_plan = _ffi.OcelotKvPlanC()
        _check(int(_ffi.lib.ocelot_kv_plan(ctypes.byref(raw_cfg), nt, ctypes.byref(raw_plan))))
        return KvPlan(
            alignment=int(raw_plan.alignment),
            encoder_arena_bytes=int(raw_plan.encoder_arena_bytes),
            decoder_arena_bytes=int(raw_plan.decoder_arena_bytes),
            mt_worker_scratch_bytes=int(raw_plan.mt_worker_scratch_bytes),
            anchor_frame_bytes=int(raw_plan.anchor_frame_bytes),
            wire_cell_bytes=int(raw_plan.wire_cell_bytes),
            resolved_max_cells=int(raw_plan.resolved_max_cells),
            resolved_key_bytes=int(raw_plan.resolved_key_bytes),
            resolved_value_slot_bytes=int(raw_plan.resolved_value_slot_bytes),
            active_isa=ISA(int(raw_plan.active_isa)),
            _raw=raw_plan,
        )


@dataclass(frozen=True)
class KvWireHeader:
    magic: int
    version_major: int
    version_minor: int
    key_bytes: int
    mode_flags: int
    value_slot_bytes: int
    cell_start: int
    cell_count: int
    session_id: bytes
    vtc_sum128: bytes

    @classmethod
    def decode(cls, frame: bytes | bytearray | memoryview) -> Tuple["KvWireHeader", int]:
        if not isinstance(frame, (bytes, bytearray, memoryview)):
            raise TypeError(f"frame must be bytes-like, got {type(frame).__name__}")
        fb = bytes(frame)
        f_buf = (ctypes.c_uint8 * max(1, len(fb))).from_buffer_copy(fb or b"\x00")
        raw = _ffi.OcelotKvWireHeaderC()
        hdr_bytes = ctypes.c_size_t(0)
        st = int(
            _ffi.lib.ocelot_kv_wire_header_decode(
                ctypes.addressof(f_buf) if len(fb) > 0 else None,
                len(fb),
                ctypes.byref(raw),
                ctypes.byref(hdr_bytes),
            )
        )
        _check(st)
        return (
            cls(
                magic=int(raw.magic),
                version_major=int(raw.version_major),
                version_minor=int(raw.version_minor),
                key_bytes=int(raw.key_bytes),
                mode_flags=int(raw.mode_flags),
                value_slot_bytes=int(raw.value_slot_bytes),
                cell_start=int(raw.cell_start),
                cell_count=int(raw.cell_count),
                session_id=bytes(raw.session_id),
                vtc_sum128=bytes(raw.vtc_sum128),
            ),
            int(hdr_bytes.value),
        )


def decode_kv_wire_header(frame: bytes | bytearray | memoryview) -> Tuple[KvWireHeader, int]:
    return KvWireHeader.decode(frame)


@dataclass(frozen=True)
class KvDiffEntry:
    op: KvDiffOp
    key: bytes
    value: bytes
    value_bytes: int
    delta_multiplicity: int
    local_index: int
    remote_digest128: bytes


def _build_kv_batch_c(
    keys,
    count: int,
    kb: int,
    vsb: int,
    vkind: KvValueKind,
    values=None,
    value_offsets=None,
    value_lengths=None,
    multiplicities=None,
    value_stride: int = 0,
):
    if isinstance(count, bool) or not isinstance(count, int):
        raise TypeError(f"count must be an int, got {type(count).__name__}")
    if count < 0 or count > 0xFFFFFFFF:
        raise OcelotError(Status.INVALID_SIZE, "count out of range")
    if isinstance(value_stride, bool) or not isinstance(value_stride, int):
        raise TypeError(f"value_stride must be an int, got {type(value_stride).__name__}")
    if value_stride < 0 or value_stride > 0xFFFFFFFFFFFFFFFF:
        raise OcelotError(Status.INVALID_SIZE, "value_stride out of range")
    k_bytes = _as_bytes(keys, "keys")
    if len(k_bytes) < count * kb:
        raise OcelotError(Status.INVALID_SIZE, "keys buffer too short")
    k_buf = (ctypes.c_uint8 * max(1, len(k_bytes))).from_buffer_copy(k_bytes or b"\x00")
    v_buf = None
    v_ptr = None
    vb = b""
    if values is not None:
        vb = _as_bytes(values, "values")
        v_buf = (ctypes.c_uint8 * max(1, len(vb))).from_buffer_copy(vb or b"\x00")
        v_ptr = ctypes.addressof(v_buf)

    off_arr = None
    if value_offsets is not None:
        if len(value_offsets) < count:
            raise OcelotError(Status.INVALID_SIZE, "value_offsets too short")
        off_arr = (ctypes.c_uint32 * max(1, count))(*[_check_uint(x, 32, "value_offset") for x in value_offsets[:count]])

    if value_lengths is not None and vkind != KvValueKind.VARLEN:
        raise OcelotError(Status.INVALID_INPUT, "value_lengths is only valid for KvValueKind.VARLEN")
    if vkind == KvValueKind.VARLEN and count > 0 and value_lengths is None:
        raise OcelotError(Status.INVALID_INPUT, "VARLEN requires value_lengths")

    len_arr = None
    if value_lengths is not None:
        if len(value_lengths) < count:
            raise OcelotError(Status.INVALID_SIZE, "value_lengths too short")
        len_arr = (ctypes.c_uint32 * max(1, count))(*[_check_uint(x, 32, "value_length") for x in value_lengths[:count]])

    mult_arr = None
    if multiplicities is not None:
        if len(multiplicities) < count:
            raise OcelotError(Status.INVALID_SIZE, "multiplicities too short")
        mult_arr = (ctypes.c_int32 * max(1, count))(*[_check_int32(x, "multiplicity") for x in multiplicities[:count]])

    if values is not None and count > 0:
        vb_len = len(vb)
        eff_stride = value_stride if value_stride > 0 else vsb
        if value_offsets is not None:
            for i in range(count):
                o = int(value_offsets[i])
                ln = int(value_lengths[i]) if value_lengths is not None else vsb
                if o + ln > vb_len:
                    raise OcelotError(Status.INVALID_SIZE, "value offset+length exceeds values buffer")
        elif vkind == KvValueKind.VARLEN:
            if value_lengths is None:
                raise OcelotError(Status.INVALID_INPUT, "VARLEN requires value_lengths")
            for i in range(count):
                if i * eff_stride + int(value_lengths[i]) > vb_len:
                    raise OcelotError(Status.INVALID_SIZE, "value stride+length exceeds values buffer")
        elif vsb > 0 and (count - 1) * eff_stride + vsb > vb_len:
            raise OcelotError(Status.INVALID_SIZE, "values buffer smaller than count * stride")

    b = _ffi.OcelotKvBatchC()
    b.keys = ctypes.addressof(k_buf) if count > 0 else None
    b.values = v_ptr
    b.value_offsets = ctypes.cast(off_arr, ctypes.POINTER(ctypes.c_uint32)) if off_arr is not None else None
    b.value_lengths = ctypes.cast(len_arr, ctypes.POINTER(ctypes.c_uint32)) if len_arr is not None else None
    b.multiplicities = ctypes.cast(mult_arr, ctypes.POINTER(ctypes.c_int32)) if mult_arr is not None else None
    b.count = count
    b.value_stride = _check_uint(value_stride, 32, "value_stride")
    keep = (k_buf, v_buf, off_arr, len_arr, mult_arr)
    return b, keep


class KvEncoder:
    def __init__(self, config: KvConfig) -> None:
        self._lock = _threading.RLock()
        self._config = config
        self._plan = config.plan(1)
        self._raw_buf, self._arena_addr, self._arena_cap = _alloc_aligned_ctypes_buf(
            self._plan.encoder_arena_bytes, self._plan.alignment
        )
        raw_cfg, _e, _c = config._to_c()
        h = ctypes.c_void_p(0)
        _check(int(_ffi.lib.ocelot_kv_encoder_init(ctypes.byref(raw_cfg), self._arena_addr, self._arena_cap, None, ctypes.byref(h))))
        self._handle = h

    @property
    def plan(self) -> KvPlan:
        return self._plan

    @property
    def config(self) -> KvConfig:
        return self._config

    def close(self) -> None:
        with self._lock:
            self._handle = ctypes.c_void_p(0)
            self._raw_buf = None

    def __enter__(self) -> "KvEncoder":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def _ensure_open(self) -> ctypes.c_void_p:
        if not self._handle or not self._handle.value:
            raise OcelotError(Status.BAD_STATE, "KvEncoder closed")
        return self._handle

    def ingest_batch(
        self,
        keys: bytes | bytearray | memoryview,
        *,
        count: Optional[int] = None,
        values: Optional[bytes | bytearray | memoryview] = None,
        value_offsets=None,
        value_lengths=None,
        multiplicities=None,
        value_stride: int = 0,
    ) -> None:
        with self._lock:
            h = self._ensure_open()
            kb = self._plan.resolved_key_bytes
            kb_bytes = _as_bytes(keys, "keys")
            if count is None:
                if len(kb_bytes) % kb != 0:
                    raise OcelotError(Status.INVALID_SIZE, "keys length not a multiple of key_bytes")
                count = len(kb_bytes) // kb
            b, _keep = _build_kv_batch_c(
                kb_bytes,
                count,
                kb,
                self._plan.resolved_value_slot_bytes,
                self._config.value_kind,
                values=values,
                value_offsets=value_offsets,
                value_lengths=value_lengths,
                multiplicities=multiplicities,
                value_stride=value_stride,
            )
            _check(int(_ffi.lib.ocelot_kv_encoder_ingest_batch(h, ctypes.byref(b))))

    def upsert(self, key: bytes | bytearray | memoryview, value: Optional[bytes | bytearray | memoryview] = None, multiplicity: int = 1) -> None:
        with self._lock:
            h = self._ensure_open()
            kb = _check_exact_bytes(key, self._plan.resolved_key_bytes, "key")
            k_buf = (ctypes.c_uint8 * len(kb)).from_buffer_copy(kb)
            v_buf = None
            v_ptr = None
            v_len = 0
            if value is not None:
                vb = _as_bytes(value, "value")
                v_len = _check_uint(len(vb), 32, "len(value)")
                v_buf = (ctypes.c_uint8 * max(1, len(vb))).from_buffer_copy(vb or b"\x00")
                v_ptr = ctypes.addressof(v_buf)
            m_val = _check_int32(multiplicity, "multiplicity")
            _check(int(_ffi.lib.ocelot_kv_encoder_upsert(h, ctypes.addressof(k_buf), v_ptr, v_len, m_val)))

    def reset(self, config: Optional[KvConfig] = None, *, keep_records: bool = False) -> None:
        keep_b = _check_bool(keep_records, "keep_records")
        with self._lock:
            h = self._ensure_open()
            if config is None:
                _check(int(_ffi.lib.ocelot_kv_encoder_reset(h, None, None, 1 if keep_b else 0)))
                return
            next_plan = config.plan(1)
            raw_cfg, _e, _c = config._to_c()
            if not keep_b and next_plan.encoder_arena_bytes > self._arena_cap:
                new_buf, new_addr, new_cap = _alloc_aligned_ctypes_buf(
                    next_plan.encoder_arena_bytes, next_plan.alignment
                )
                new_h = ctypes.c_void_p(0)
                _check(int(_ffi.lib.ocelot_kv_encoder_init(ctypes.byref(raw_cfg), new_addr, new_cap, None, ctypes.byref(new_h))))
                self._raw_buf, self._arena_addr, self._arena_cap, self._handle = new_buf, new_addr, new_cap, new_h
            else:
                _check(int(_ffi.lib.ocelot_kv_encoder_reset(h, ctypes.byref(raw_cfg), None, 1 if keep_b else 0)))
            self._config = config
            self._plan = next_plan

    def merge_partial(self, src: "KvEncoder") -> None:
        if not isinstance(src, KvEncoder):
            raise TypeError("src must be a KvEncoder")
        first, second = (self, src) if id(self) <= id(src) else (src, self)
        with first._lock:
            with second._lock:
                h_dst = self._ensure_open()
                h_src = src._ensure_open()
                _check(int(_ffi.lib.ocelot_kv_encoder_merge_partial(h_dst, h_src)))

    def commitment(self) -> bytes:
        with self._lock:
            h = self._ensure_open()
            out = (ctypes.c_uint8 * 32)()
            _check(int(_ffi.lib.ocelot_kv_encoder_commitment(h, ctypes.addressof(out))))
            return bytes(out)

    def emit_cells(self, cell_start: int, cell_count: int) -> bytes:
        with self._lock:
            h = self._ensure_open()
            cs = _check_uint(cell_start, 32, "cell_start")
            cc = _check_uint(cell_count, 32, "cell_count")
            use_pin = (self._config.flags & OCELOT_KV_FLAG_PINSKETCH_D32) != 0
            cap = self._plan.frame_bytes(cs, cc, use_pin)
            out_buf = (ctypes.c_uint8 * max(1, cap))()
            written = ctypes.c_size_t(0)
            _check(int(_ffi.lib.ocelot_kv_encoder_emit_cells(h, cs, cc, ctypes.addressof(out_buf), cap, ctypes.byref(written))))
            return bytes(out_buf[: int(written.value)])


class KvDecoder:
    def __init__(self, config: KvConfig) -> None:
        self._lock = _threading.RLock()
        self._config = config
        self._plan = config.plan(1)
        self._raw_buf, self._arena_addr, self._arena_cap = _alloc_aligned_ctypes_buf(
            self._plan.decoder_arena_bytes, self._plan.alignment
        )
        raw_cfg, _e, _c = config._to_c()
        h = ctypes.c_void_p(0)
        _check(int(_ffi.lib.ocelot_kv_decoder_init(ctypes.byref(raw_cfg), self._arena_addr, self._arena_cap, None, ctypes.byref(h))))
        self._handle = h

    @property
    def plan(self) -> KvPlan:
        return self._plan

    @property
    def config(self) -> KvConfig:
        return self._config

    def close(self) -> None:
        with self._lock:
            self._handle = ctypes.c_void_p(0)
            self._raw_buf = None

    def __enter__(self) -> "KvDecoder":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def _ensure_open(self) -> ctypes.c_void_p:
        if not self._handle or not self._handle.value:
            raise OcelotError(Status.BAD_STATE, "KvDecoder closed")
        return self._handle

    def reset(self, config: Optional[KvConfig] = None, *, keep_records: bool = False) -> None:
        keep_b = _check_bool(keep_records, "keep_records")
        with self._lock:
            h = self._ensure_open()
            if config is None:
                _check(int(_ffi.lib.ocelot_kv_decoder_reset(h, None, None, 1 if keep_b else 0)))
                return
            next_plan = config.plan(1)
            raw_cfg, _e, _c = config._to_c()
            if not keep_b and next_plan.decoder_arena_bytes > self._arena_cap:
                new_buf, new_addr, new_cap = _alloc_aligned_ctypes_buf(
                    next_plan.decoder_arena_bytes, next_plan.alignment
                )
                new_h = ctypes.c_void_p(0)
                _check(int(_ffi.lib.ocelot_kv_decoder_init(ctypes.byref(raw_cfg), new_addr, new_cap, None, ctypes.byref(new_h))))
                self._raw_buf, self._arena_addr, self._arena_cap, self._handle = new_buf, new_addr, new_cap, new_h
            else:
                _check(int(_ffi.lib.ocelot_kv_decoder_reset(h, ctypes.byref(raw_cfg), None, 1 if keep_b else 0)))
            self._config = config
            self._plan = next_plan

    def ingest_local_batch(
        self,
        keys: bytes | bytearray | memoryview,
        *,
        count: Optional[int] = None,
        values: Optional[bytes | bytearray | memoryview] = None,
        value_offsets=None,
        value_lengths=None,
        multiplicities=None,
        value_stride: int = 0,
    ) -> None:
        with self._lock:
            h = self._ensure_open()
            kb = self._plan.resolved_key_bytes
            kb_bytes = _as_bytes(keys, "keys")
            if count is None:
                if len(kb_bytes) % kb != 0:
                    raise OcelotError(Status.INVALID_SIZE, "keys length not a multiple of key_bytes")
                count = len(kb_bytes) // kb
            b, _keep = _build_kv_batch_c(
                kb_bytes,
                count,
                kb,
                self._plan.resolved_value_slot_bytes,
                self._config.value_kind,
                values=values,
                value_offsets=value_offsets,
                value_lengths=value_lengths,
                multiplicities=multiplicities,
                value_stride=value_stride,
            )
            _check(int(_ffi.lib.ocelot_kv_decoder_ingest_local_batch(h, ctypes.byref(b))))

    def ingest_frame(self, frame: bytes | bytearray | memoryview) -> None:
        with self._lock:
            h = self._ensure_open()
            fb = _as_bytes(frame, "frame")
            f_buf = (ctypes.c_uint8 * max(1, len(fb))).from_buffer_copy(fb or b"\x00")
            _check(int(_ffi.lib.ocelot_kv_decoder_ingest_frame(h, ctypes.addressof(f_buf), len(fb))))

    def poll(self, work_budget: int = 0xFFFFFFFF) -> Progress:
        with self._lock:
            h = self._ensure_open()
            wb = _check_uint(work_budget, 32, "work_budget")
            prog = _ffi.OcelotProgressC()
            _check(int(_ffi.lib.ocelot_kv_decoder_poll(h, wb, ctypes.byref(prog))))
            return Progress(ProgressKind(int(prog.kind)), int(prog.remote_count), int(prog.local_count))

    def entries(self) -> list[KvDiffEntry]:
        with self._lock:
            h = self._ensure_open()
            view = _ffi.OcelotKvDiffViewC()
            _check(int(_ffi.lib.ocelot_kv_decoder_diff_view(h, ctypes.byref(view))))
            cnt = int(view.count)
            if cnt == 0:
                return []
            ks = int(view.key_stride)
            k_base = ctypes.cast(view.key_arena, ctypes.c_void_p).value or 0
            v_base = ctypes.cast(view.value_arena, ctypes.c_void_p).value or 0
            out: list[KvDiffEntry] = []
            for i in range(cnt):
                e = view.entries[i]
                op = KvDiffOp(int(e.op))
                k_bytes = ctypes.string_at(k_base + int(e.key_offset), ks)
                vb = int(e.value_bytes)
                if op in (KvDiffOp.INSERT, KvDiffOp.MUTATE) and vb > 0 and v_base != 0:
                    val_bytes = ctypes.string_at(v_base + int(e.value_offset), vb)
                else:
                    val_bytes = b""
                out.append(
                    KvDiffEntry(
                        op=op,
                        key=k_bytes,
                        value=val_bytes,
                        value_bytes=vb,
                        delta_multiplicity=int(e.delta_multiplicity),
                        local_index=int(e.local_index),
                        remote_digest128=bytes(e.remote_digest128),
                    )
                )
            return out


# ---------------------------------------------------------------------------
# 5. 4/8/16 KiB SQLite & B-Tree Page Delta-Sync Engine (`ocelot_page_*`)
# ---------------------------------------------------------------------------
@dataclass(frozen=True)
class PagePlan:
    alignment: int
    workspace_bytes: int
    mt_worker_scratch_bytes: int
    sketch_cell_bytes: int
    anchor_sketch_bytes: int
    max_patch_bytes: int
    resolved_page_bytes: int
    resolved_subblock_bytes: int
    resolved_correct_t: int
    resolved_max_cells: int
    active_isa: ISA


@dataclass(frozen=True)
class PageConfig:
    page_bytes: int = 4096
    mode: PageMode = PageMode.PATCH_1RTT
    subpage_correct_t: int = 0
    schedule: Schedule = Schedule.AUTO
    prf: Prf = Prf.AES128_MMO
    isa: ISA = ISA.AUTO
    flags: int = 0
    max_pages: int = 0
    max_dirty_pages: int = 16
    max_cells: int = 0
    session_id: bytes = b"\x01" * 16
    exporter: Optional[bytes] = None

    def _to_c(self):
        raw = _ffi.OcelotPageConfigC()
        raw.page_bytes = _check_uint(self.page_bytes, 16, "page_bytes")
        raw.mode = _check_uint(int(self.mode), 8, "mode")
        raw.subpage_correct_t = _check_uint(self.subpage_correct_t, 8, "subpage_correct_t")
        raw.schedule = _check_uint(int(self.schedule), 8, "schedule")
        raw.prf = _check_uint(int(self.prf), 8, "prf")
        raw.isa = _check_uint(int(self.isa), 8, "isa")
        raw.flags = _check_uint(self.flags, 8, "flags")
        raw.max_pages = _check_uint(self.max_pages, 32, "max_pages")
        raw.max_dirty_pages = _check_uint(self.max_dirty_pages, 32, "max_dirty_pages")
        raw.max_cells = _check_uint(self.max_cells, 32, "max_cells")
        raw.reserved_u32 = 0
        sid = _check_exact_bytes(self.session_id, 16, "session_id", Status.INVALID_SIZE)
        ctypes.memmove(raw.session_id, sid, 16)
        exp_buf = None
        if self.exporter is not None:
            eb = _check_exact_bytes(self.exporter, 32, "exporter", Status.INVALID_SIZE)
            exp_buf = (ctypes.c_uint8 * 32).from_buffer_copy(eb)
            raw.exporter_32 = ctypes.addressof(exp_buf)
        return raw, exp_buf

    def plan(self, max_threads: int = 1) -> PagePlan:
        nt = _check_uint(max_threads, 32, "max_threads")
        raw_cfg, _e = self._to_c()
        raw_plan = _ffi.OcelotPagePlanC()
        _check(int(_ffi.lib.ocelot_page_plan(ctypes.byref(raw_cfg), nt, ctypes.byref(raw_plan))))
        return PagePlan(
            alignment=int(raw_plan.alignment),
            workspace_bytes=int(raw_plan.workspace_bytes),
            mt_worker_scratch_bytes=int(raw_plan.mt_worker_scratch_bytes),
            sketch_cell_bytes=int(raw_plan.sketch_cell_bytes),
            anchor_sketch_bytes=int(raw_plan.anchor_sketch_bytes),
            max_patch_bytes=int(raw_plan.max_patch_bytes),
            resolved_page_bytes=int(raw_plan.resolved_page_bytes),
            resolved_subblock_bytes=int(raw_plan.resolved_subblock_bytes),
            resolved_correct_t=int(raw_plan.resolved_correct_t),
            resolved_max_cells=int(raw_plan.resolved_max_cells),
            active_isa=ISA(int(raw_plan.active_isa)),
        )


@dataclass(frozen=True)
class PageAction:
    page_no: int
    op: PageActionOp
    dirty_subblocks: int
    collision_healed: int
    healed_page: Optional[bytes]
    target_digest128: bytes


@dataclass(frozen=True)
class PageResult:
    actions: list[PageAction]
    healed_count: int
    deleted_count: int
    needs_full_fetch: list[PageAction]


class PageSync:
    def __init__(self, config: PageConfig) -> None:
        self._lock = _threading.RLock()
        self._config = config
        self._plan = config.plan(1)
        self._raw_buf, self._arena_addr, self._arena_cap = _alloc_aligned_ctypes_buf(
            self._plan.workspace_bytes, self._plan.alignment
        )
        raw_cfg, _e = config._to_c()
        h = ctypes.c_void_p(0)
        _check(int(_ffi.lib.ocelot_page_sync_init(ctypes.byref(raw_cfg), self._arena_addr, self._arena_cap, None, ctypes.byref(h))))
        self._handle = h

    @property
    def plan(self) -> PagePlan:
        return self._plan

    @property
    def config(self) -> PageConfig:
        return self._config

    def close(self) -> None:
        with self._lock:
            self._handle = ctypes.c_void_p(0)
            self._raw_buf = None

    def __enter__(self) -> "PageSync":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()

    def _ensure_open(self) -> ctypes.c_void_p:
        if not self._handle or not self._handle.value:
            raise OcelotError(Status.BAD_STATE, "PageSync closed")
        return self._handle

    def reset(self, config: Optional[PageConfig] = None, *, keep_pages: bool = False) -> None:
        keep_b = _check_bool(keep_pages, "keep_pages")
        with self._lock:
            h = self._ensure_open()
            if config is None:
                _check(int(_ffi.lib.ocelot_page_sync_reset(h, None, None, 1 if keep_b else 0)))
                return
            next_plan = config.plan(1)
            raw_cfg, _e = config._to_c()
            if not keep_b and next_plan.workspace_bytes > self._arena_cap:
                new_buf, new_addr, new_cap = _alloc_aligned_ctypes_buf(
                    next_plan.workspace_bytes, next_plan.alignment
                )
                new_h = ctypes.c_void_p(0)
                _check(int(_ffi.lib.ocelot_page_sync_init(ctypes.byref(raw_cfg), new_addr, new_cap, None, ctypes.byref(new_h))))
                self._raw_buf, self._arena_addr, self._arena_cap, self._handle = new_buf, new_addr, new_cap, new_h
            else:
                _check(int(_ffi.lib.ocelot_page_sync_reset(h, ctypes.byref(raw_cfg), None, 1 if keep_b else 0)))
            self._config = config
            self._plan = next_plan

    def ingest_pages(self, page_nos, pages: bytes | bytearray | memoryview, page_stride: int = 0) -> None:
        with self._lock:
            h = self._ensure_open()
            pg_bytes = _as_bytes(pages, "pages")
            pnos = [_check_uint(p, 32, "page_no") for p in page_nos]
            pb = self._plan.resolved_page_bytes
            stride = pb if page_stride == 0 else _check_uint(page_stride, 32, "page_stride")
            if not pnos:
                null_cb = _ffi.PAGE_LOOKUP_FN_TYPE()
                _check(int(_ffi.lib.ocelot_page_sync_ingest_pages(h, None, None, 0, null_cb, None, 0)))
                return
            if stride < pb or len(pg_bytes) < (len(pnos) - 1) * stride + pb:
                raise OcelotError(Status.INVALID_SIZE, "pages buffer too small")
            pno_arr = (ctypes.c_uint32 * len(pnos))(*pnos)
            pg_buf = (ctypes.c_uint8 * len(pg_bytes)).from_buffer_copy(pg_bytes)
            null_cb = _ffi.PAGE_LOOKUP_FN_TYPE()
            _check(
                int(
                    _ffi.lib.ocelot_page_sync_ingest_pages(
                        h,
                        pno_arr,
                        ctypes.addressof(pg_buf),
                        stride,
                        null_cb,
                        None,
                        len(pnos),
                    )
                )
            )

    def emit_sketch(self, cell_start: int, cell_count: int) -> bytes:
        with self._lock:
            h = self._ensure_open()
            cs = _check_uint(cell_start, 32, "cell_start")
            cc = _check_uint(cell_count, 32, "cell_count")
            if cc == 0 or (cs + cc > self._plan.resolved_max_cells):
                cap = 1
            else:
                hdr = 48 if cs == 0 else 20
                cap = hdr + cc * self._plan.sketch_cell_bytes
            out_buf = (ctypes.c_uint8 * max(1, cap))()
            written = ctypes.c_size_t(0)
            _check(int(_ffi.lib.ocelot_page_sync_emit_sketch(h, cs, cc, ctypes.addressof(out_buf), cap, ctypes.byref(written))))
            return bytes(out_buf[: int(written.value)])

    def _make_lookup_cb(self, page_map: dict[int, bytes]):
        if not isinstance(page_map, dict):
            raise TypeError(f"page_map must be a dict, got {type(page_map).__name__}")
        pb = self._plan.resolved_page_bytes
        pinned: dict[int, ctypes.Array] = {}
        for pno, data in page_map.items():
            pno_u32 = _check_uint(pno, 32, "page_no")
            b = _check_exact_bytes(data, pb, f"page[{pno_u32}]")
            pinned[pno_u32] = (ctypes.c_uint8 * pb).from_buffer_copy(b)

        @_ffi.PAGE_LOOKUP_FN_TYPE
        def _cb(_ctx, pno, out_ptr):
            buf = pinned.get(int(pno))
            if buf is None:
                out_ptr[0] = None
                return int(Status.MISSING_KEY)
            out_ptr[0] = ctypes.addressof(buf)
            return int(Status.OK)

        return _cb, pinned

    def build_patch(self, sketch_frames: list[bytes], primary_pages: dict[int, bytes]) -> bytes:
        with self._lock:
            h = self._ensure_open()
            if isinstance(sketch_frames, (bytes, bytearray, memoryview)):
                raise TypeError("sketch_frames must be a sequence of bytes-like frames, not a single bytes-like object")
            frames_list = [_as_bytes(f, "sketch_frame") for f in sketch_frames]
            concat = b"".join(frames_list)
            sk_buf = (ctypes.c_uint8 * max(1, len(concat))).from_buffer_copy(concat or b"\x00")
            lens_arr = (ctypes.c_size_t * max(1, len(frames_list)))(*[len(f) for f in frames_list])
            cb, _pinned = self._make_lookup_cb(primary_pages)
            cap = self._plan.max_patch_bytes
            out_buf = (ctypes.c_uint8 * max(1, cap))()
            written = ctypes.c_size_t(0)
            _check(
                int(
                    _ffi.lib.ocelot_page_sync_build_patch(
                        h,
                        ctypes.addressof(sk_buf) if frames_list else None,
                        lens_arr if frames_list else None,
                        len(frames_list),
                        cb,
                        None,
                        ctypes.addressof(out_buf),
                        cap,
                        ctypes.byref(written),
                    )
                )
            )
            return bytes(out_buf[: int(written.value)])

    def apply(self, wire_data: bytes | bytearray | memoryview, replica_pages: Optional[dict[int, bytes]] = None) -> PageResult:
        with self._lock:
            h = self._ensure_open()
            wb = _as_bytes(wire_data, "wire_data")
            w_buf = (ctypes.c_uint8 * max(1, len(wb))).from_buffer_copy(wb or b"\x00")
            cb, _pinned = self._make_lookup_cb({} if replica_pages is None else replica_pages)
            res = _ffi.OcelotPageResultC()
            _check(int(_ffi.lib.ocelot_page_sync_apply(h, ctypes.addressof(w_buf), len(wb), cb, None, ctypes.byref(res))))
            pb = self._plan.resolved_page_bytes
            h_base = ctypes.cast(res.healed_pages, ctypes.c_void_p).value or 0

            def _decode(arr_ptr, n: int) -> list[PageAction]:
                out: list[PageAction] = []
                for i in range(n):
                    a = arr_ptr[i]
                    op = PageActionOp(int(a.op))
                    hoff = int(a.healed_offset)
                    healed = (
                        ctypes.string_at(h_base + hoff, pb)
                        if (op == PageActionOp.HEALED and hoff != 0xFFFFFFFF and h_base != 0)
                        else None
                    )
                    out.append(
                        PageAction(
                            page_no=int(a.page_no),
                            op=op,
                            dirty_subblocks=int(a.dirty_subblocks),
                            collision_healed=int(a.collision_healed),
                            healed_page=healed,
                            target_digest128=bytes(a.target_digest128),
                        )
                    )
                return out

            return PageResult(
                actions=_decode(res.actions, int(res.action_count)),
                healed_count=int(res.healed_count),
                deleted_count=int(res.deleted_count),
                needs_full_fetch=_decode(res.needs_full_fetch, int(res.needs_full_fetch_count)),
            )

__all__ = [
    "OCELOT_VERSION_MAJOR",
    "OCELOT_VERSION_MINOR",
    "OCELOT_VERSION_PATCH",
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
    "OCELOT_STREAM_FLAG_PINSKETCH_D32",
    "OCELOT_STREAM_FLAG_COMMITMENT",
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
    "OCELOT_SYNC_FLAG_PUBLIC_SESSION",
    "OCELOT_SYNC_WIRE_STATELESS",
    "OCELOT_SYNC_WIRE_G24",
    "OCELOT_SYNC_WIRE_MODE_MASK",
    "OCELOT_SYNC_WIRE_TIER_SHIFT",
    "OCELOT_KV_WIRE_MAGIC_ANCHOR",
    "OCELOT_KV_WIRE_MAGIC_CONT",
    "OCELOT_KV_WIRE_MAJOR",
    "OCELOT_KV_WIRE_MINOR",
    "OCELOT_KV_WIRE_HEADER_BYTES",
    "OCELOT_KV_WIRE_CONT_HEADER_BYTES",
    "OCELOT_KV_PACKET0_CELLS",
    "OCELOT_KV_MAX_INLINE_BYTES",
    "OCELOT_KV_DEFAULT_INLINE",
    "OCELOT_KV_MAX_DIFF",
    "OCELOT_KV_FLAG_NONE",
    "OCELOT_KV_FLAG_PINSKETCH_D32",
    "OCELOT_KV_FLAG_PUBLIC_SESSION",
    "OCELOT_KV_FLAG_COMMITMENT",
    "OCELOT_PAGE_WIRE_MAGIC_SKETCH",
    "OCELOT_PAGE_WIRE_MAGIC_PATCH",
    "OCELOT_PAGE_WIRE_MAJOR",
    "OCELOT_PAGE_WIRE_MINOR",
    "OCELOT_PAGE_SUBBLOCKS",
    "OCELOT_PAGE_TAGS_BYTES",
    "OCELOT_PAGE_MAX_DIRTY_PAGES",
    "OCELOT_PAGE_FLAG_NONE",
    "OCELOT_PAGE_FLAG_PUBLIC_SESSION",
    "OCELOT_PAGE_FLAG_DIGEST_ONLY",
    "Status",
    "ISA",
    "ProgressKind",
    "Progress",
    "DiffView",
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
    "KvMode",
    "KvValueKind",
    "KvDiffOp",
    "KvConfig",
    "KvPlan",
    "KvWireHeader",
    "KvDiffEntry",
    "KvEncoder",
    "KvDecoder",
    "PageMode",
    "PageActionOp",
    "PageConfig",
    "PagePlan",
    "PageAction",
    "PageResult",
    "PageSync",
    "api_version",
    "status_string",
    "active_isa",
    "workspace_alignment",
    "stream_estimated_wire_crossover",
    "stream_burst_interleave32_frame",
    "stream_schedule_tx_frame",
    "stream_auto_max_cells",
    "decode_kv_wire_header",
]
