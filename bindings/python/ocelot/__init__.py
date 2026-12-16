"""Safe Python bindings for catid/ocelot (OCELOT_1.0, all 30 C99 exports)."""
from concurrent.futures import ThreadPoolExecutor
import ctypes
from dataclasses import dataclass
from enum import IntEnum
from typing import Optional, Tuple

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


def _ro_ptr(data) -> Tuple[ctypes.c_void_p, int, object]:
    mv = memoryview(data)
    if not mv.c_contiguous:
        data = bytes(mv)
        mv = memoryview(data)
    n = mv.nbytes
    if n == 0:
        return ctypes.c_void_p(0), 0, mv
    if not mv.readonly:
        arr = (ctypes.c_uint8 * n).from_buffer(mv)
        return ctypes.cast(arr, ctypes.c_void_p), n, (mv, arr)
    if isinstance(data, (bytes, bytearray)):
        buf = ctypes.c_char_p(bytes(data)) if isinstance(data, bytearray) else ctypes.c_char_p(data)
        return ctypes.cast(buf, ctypes.c_void_p), n, buf
    b = mv.tobytes()
    buf = ctypes.c_char_p(b)
    return ctypes.cast(buf, ctypes.c_void_p), n, (b, buf)


def api_version() -> int:
    return int(_ffi.lib.ocelot_api_version())


def status_string(code: int) -> str:
    raw = _ffi.lib.ocelot_status_string(int(code))
    return raw.decode("ascii") if raw else "OCELOT_UNKNOWN"


def active_isa(override: Isa = Isa.AUTO) -> Isa:
    out = ctypes.c_uint32(0)
    _check(_ffi.lib.ocelot_active_isa(int(override), ctypes.byref(out)))
    return Isa(out.value)


def recommended_max_diff(set_cardinality: int, key_bytes: int, profile: Profile) -> int:
    return int(_ffi.lib.ocelot_recommended_max_diff(int(set_cardinality), int(key_bytes), int(profile)))


def workspace_alignment() -> int:
    return int(_ffi.lib.ocelot_workspace_alignment())


def frame_bytes_bound(profile: Profile, flags: int, cell_start: int, cell_count: int) -> int:
    out = ctypes.c_size_t(0)
    _check(_ffi.lib.ocelot_frame_bytes_bound(int(profile), int(flags), int(cell_start), int(cell_count), ctypes.byref(out)))
    return int(out.value)


@dataclass
class Config:
    profile: Profile
    key_bytes: int
    max_keys: int
    max_cells: int
    max_diff: int
    flags: int = 0
    isa_override: Isa = Isa.AUTO
    session_id: bytes = b"\x00" * 16
    channel_exporter: Optional[bytes] = None
    remote_commitment: Optional[bytes] = None

    def _to_c(self) -> _ffi.OcelotConfigC:
        raw = _ffi.OcelotConfigC()
        _check(_ffi.lib.ocelot_config_init(ctypes.byref(raw), ctypes.sizeof(raw)))
        raw.profile = int(self.profile)
        raw.flags = int(self.flags)
        raw.isa_override = int(self.isa_override)
        raw.key_bytes = int(self.key_bytes)
        raw.max_keys = int(self.max_keys)
        raw.max_cells = int(self.max_cells)
        raw.max_diff = int(self.max_diff)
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
        raw.magic = self.magic
        raw.version_major = self.version_major
        raw.version_minor = self.version_minor
        raw.profile = self.profile
        raw.flags = self.flags
        raw.cell_start = self.cell_start
        raw.cell_count = self.cell_count
        if len(self.session_id) != 16 or len(self.vtc_sum128) != 16:
            raise ValueError("session_id and vtc_sum128 must be 16 bytes")
        ctypes.memmove(raw.session_id, self.session_id, 16)
        ctypes.memmove(raw.vtc_sum128, self.vtc_sum128, 16)
        dst = (ctypes.c_uint8 * 64)()
        written = ctypes.c_size_t(0)
        _check(_ffi.lib.ocelot_wire_header_encode(ctypes.byref(raw), dst, 64, ctypes.byref(written)))
        return bytes(dst[: written.value])

    @classmethod
    def decode(cls, data) -> Tuple["WireHeader", int]:
        ptr, n, keep = _ro_ptr(data)
        raw = _ffi.OcelotWireHeaderC()
        consumed = ctypes.c_size_t(0)
        _check(_ffi.lib.ocelot_wire_header_decode(ptr, n, ctypes.byref(raw), ctypes.byref(consumed)))
        del keep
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


class Encoder:
    def __init__(self, config: Config) -> None:
        self._config = config
        self._arena = ctypes.c_void_p(0)
        self._handle = ctypes.c_void_p(0)
        self._ws_bytes = config.encoder_workspace_bytes()
        raw = config._to_c()
        self._arena = _ffi.alloc_aligned(self._ws_bytes, workspace_alignment())
        try:
            _check(_ffi.lib.ocelot_encoder_init(ctypes.byref(raw), self._arena, self._ws_bytes, ctypes.byref(self._handle)))
        except Exception:
            self.close()
            raise

    def close(self) -> None:
        if self._arena and self._arena.value:
            _ffi.free_aligned(self._arena)
            self._arena = ctypes.c_void_p(0)
            self._handle = ctypes.c_void_p(0)

    def __enter__(self) -> "Encoder":
        return self

    def __exit__(self, *_args) -> None:
        self.close()

    def __del__(self) -> None:
        self.close()

    def _ensure_open(self) -> None:
        if not self._handle or not self._handle.value:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)

    def reset(self, config: Config, keep_keys: bool = False) -> None:
        self._ensure_open()
        raw = config._to_c()
        _check(_ffi.lib.ocelot_encoder_reset(self._handle, ctypes.byref(raw), 1 if keep_keys else 0))
        self._config = config

    def ingest_batch(self, keys) -> None:
        self._ensure_open()
        ptr, nbytes, keep = _ro_ptr(keys)
        kb = self._config.key_bytes
        if kb == 0 or nbytes % kb != 0:
            raise OcelotError(_ffi.OCELOT_INVALID_SIZE)
        _check(_ffi.lib.ocelot_encoder_ingest_batch(self._handle, ptr, nbytes // kb))
        del keep

    def ingest_batch_mt(self, keys, num_threads: int = 4) -> None:
        self._ensure_open()
        ptr, nbytes, keep = _ro_ptr(keys)
        kb = self._config.key_bytes
        if kb == 0 or nbytes % kb != 0 or num_threads < 1:
            raise OcelotError(_ffi.OCELOT_INVALID_SIZE)
        scratch_bytes = self._ws_bytes * int(num_threads)
        scratch = _ffi.alloc_aligned(scratch_bytes, workspace_alignment())
        try:
            @_ffi.THREAD_FN_TYPE
            def _runner(_pool_ctx, n_thr, task_fn, task_ctx):
                if n_thr <= 1:
                    task_fn(task_ctx, 0, 1)
                    return
                with ThreadPoolExecutor(max_workers=int(n_thr)) as ex:
                    futs = [ex.submit(task_fn, task_ctx, tid, n_thr) for tid in range(int(n_thr))]
                    for f in futs:
                        f.result()

            _check(
                _ffi.lib.ocelot_encoder_ingest_batch_mt(
                    self._handle, ptr, nbytes // kb, int(num_threads), _runner, None, scratch, scratch_bytes
                )
            )
        finally:
            _ffi.free_aligned(scratch)
            del keep

    def add_key(self, key) -> None:
        self._ensure_open()
        ptr, nbytes, keep = _ro_ptr(key)
        if nbytes != self._config.key_bytes:
            raise OcelotError(_ffi.OCELOT_INVALID_SIZE)
        _check(_ffi.lib.ocelot_encoder_add_key(self._handle, ptr))
        del keep

    def remove_key(self, key) -> None:
        self._ensure_open()
        ptr, nbytes, keep = _ro_ptr(key)
        if nbytes != self._config.key_bytes:
            raise OcelotError(_ffi.OCELOT_INVALID_SIZE)
        _check(_ffi.lib.ocelot_encoder_remove_key(self._handle, ptr))
        del keep

    def merge_partial(self, src: "Encoder") -> None:
        self._ensure_open()
        src._ensure_open()
        _check(_ffi.lib.ocelot_encoder_merge_partial(self._handle, src._handle))

    def emit_cells(self, cell_start: int, cell_count: int) -> bytes:
        self._ensure_open()
        cap = frame_bytes_bound(self._config.profile, self._config.flags, cell_start, cell_count)
        dst = (ctypes.c_uint8 * cap)()
        written = ctypes.c_size_t(0)
        _check(
            _ffi.lib.ocelot_encoder_emit_cells(
                self._handle, int(cell_start), int(cell_count), dst, cap, ctypes.byref(written)
            )
        )
        return bytes(dst[: written.value])

    def emit_packet0(self) -> bytes:
        self._ensure_open()
        cap = frame_bytes_bound(self._config.profile, self._config.flags, 0, OCELOT_PACKET0_CELLS)
        dst = (ctypes.c_uint8 * cap)()
        written = ctypes.c_size_t(0)
        _check(_ffi.lib.ocelot_encoder_emit_packet0(self._handle, dst, cap, ctypes.byref(written)))
        return bytes(dst[: written.value])


class Decoder:
    def __init__(self, config: Config) -> None:
        self._config = config
        self._arena = ctypes.c_void_p(0)
        self._handle = ctypes.c_void_p(0)
        self._ws_bytes = config.decoder_workspace_bytes()
        raw = config._to_c()
        self._arena = _ffi.alloc_aligned(self._ws_bytes, workspace_alignment())
        try:
            _check(_ffi.lib.ocelot_decoder_init(ctypes.byref(raw), self._arena, self._ws_bytes, ctypes.byref(self._handle)))
        except Exception:
            self.close()
            raise

    def close(self) -> None:
        if self._arena and self._arena.value:
            _ffi.free_aligned(self._arena)
            self._arena = ctypes.c_void_p(0)
            self._handle = ctypes.c_void_p(0)

    def __enter__(self) -> "Decoder":
        return self

    def __exit__(self, *_args) -> None:
        self.close()

    def __del__(self) -> None:
        self.close()

    def _ensure_open(self) -> None:
        if not self._handle or not self._handle.value:
            raise OcelotError(_ffi.OCELOT_BAD_STATE)

    def reset(self, config: Config, keep_keys: bool = False) -> None:
        self._ensure_open()
        raw = config._to_c()
        _check(_ffi.lib.ocelot_decoder_reset(self._handle, ctypes.byref(raw), 1 if keep_keys else 0))
        self._config = config

    def ingest_local_batch(self, keys) -> None:
        self._ensure_open()
        ptr, nbytes, keep = _ro_ptr(keys)
        kb = self._config.key_bytes
        if kb == 0 or nbytes % kb != 0:
            raise OcelotError(_ffi.OCELOT_INVALID_SIZE)
        _check(_ffi.lib.ocelot_decoder_ingest_local_batch(self._handle, ptr, nbytes // kb))
        del keep

    def ingest_remote_frame(self, frame) -> None:
        self._ensure_open()
        ptr, nbytes, keep = _ro_ptr(frame)
        _check(_ffi.lib.ocelot_decoder_ingest_remote_frame(self._handle, ptr, nbytes))
        del keep

    def try_packet0(self) -> DecodeProgress:
        self._ensure_open()
        st = _ffi.lib.ocelot_decoder_try_packet0(self._handle)
        if st == _ffi.OCELOT_OK:
            return DecodeProgress.SOLVED
        if st in (_ffi.OCELOT_NEED_MORE, _ffi.OCELOT_INCOMPLETE):
            return DecodeProgress.NEED_MORE
        raise OcelotError(st)

    def step_peel(self, pop_budget: int = 0xFFFFFFFF) -> DecodeProgress:
        self._ensure_open()
        st = _ffi.lib.ocelot_decoder_step_peel(self._handle, int(pop_budget))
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
        self._ensure_open()
        st = _ffi.lib.ocelot_decoder_try_s3_escape(self._handle)
        if st == _ffi.OCELOT_OK:
            return DecodeProgress.SOLVED
        if st in (_ffi.OCELOT_NEED_MORE, _ffi.OCELOT_INCOMPLETE):
            return DecodeProgress.NEED_MORE
        if st == _ffi.OCELOT_STALLED:
            return DecodeProgress.STALLED
        raise OcelotError(st)

    def diff_counts(self) -> Tuple[int, int]:
        self._ensure_open()
        nr = ctypes.c_size_t(0)
        nl = ctypes.c_size_t(0)
        _check(_ffi.lib.ocelot_decoder_diff_counts(self._handle, ctypes.byref(nr), ctypes.byref(nl)))
        return int(nr.value), int(nl.value)

    def extract_diff(self) -> ReconcileDiff:
        nr, nl = self.diff_counts()
        kb = self._config.key_bytes
        r_buf = (ctypes.c_uint8 * (nr * kb))() if nr > 0 else None
        l_buf = (ctypes.c_uint8 * (nl * kb))() if nl > 0 else None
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
