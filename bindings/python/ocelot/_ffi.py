"""Low-level ctypes bindings for all 61 OCELOT_1.0 C99 exports."""
import ctypes
import ctypes.util
import os
import pathlib
import sys
import sysconfig

OCELOT_API_VERSION = 1
OCELOT_STREAM_WIRE_MAGIC_ANCHOR = 0x314C434F
OCELOT_STREAM_WIRE_MAGIC_CONT = 0x434C434F
OCELOT_STREAM_WIRE_HEADER_BYTES = 48
OCELOT_STREAM_WIRE_CONT_HEADER_BYTES = 16
OCELOT_WORKSPACE_ALIGNMENT = 64
OCELOT_STREAM_PACKET0_CELLS = 16
OCELOT_STREAM_PINSKETCH_D32_CAPACITY = 32
OCELOT_STREAM_PINSKETCH_BYTES = 256

# Status codes
OCELOT_OK = 0
OCELOT_NEED_MORE = 1
OCELOT_INVALID_INPUT = 2
OCELOT_INVALID_SIZE = 3
OCELOT_UNSUPPORTED_VERSION = 4
OCELOT_UNSUPPORTED_PROFILE = 5
OCELOT_RESERVED_NONZERO = 6
OCELOT_BUFFER_TOO_SMALL = 7
OCELOT_UNALIGNED_ARENA = 8
OCELOT_CAPACITY = 9
OCELOT_DUPLICATE_KEY = 10
OCELOT_MISSING_KEY = 11
OCELOT_BAD_STATE = 12
OCELOT_UNSUPPORTED_ISA = 13
OCELOT_UNSUPPORTED_FLAGS = 14
OCELOT_INCOMPLETE = 15
OCELOT_CORRUPT = 16
OCELOT_OUT_OF_ORDER = 17
OCELOT_SESSION_MISMATCH = 18
OCELOT_EXHAUSTED = 19
OCELOT_MORE_WORK = 20
OCELOT_STALLED = 21

# Stream flags & schedules
OCELOT_STREAM_FLAG_S3_ESCAPE = 0x01
OCELOT_STREAM_FLAG_PINSKETCH_D32 = 0x02
OCELOT_STREAM_FLAG_PRF_AES128_MMO = 0x04
OCELOT_STREAM_SCHED_AUTO = 0x00
OCELOT_STREAM_SCHED_BETA_120 = 0x10
OCELOT_STREAM_SCHED_BETA_162 = 0x20
OCELOT_STREAM_SCHED_HARMONIC = 0x30

# One-way rateless sync (`OCSY` 1.0) constants
OCELOT_SYNC_WIRE_MAGIC = 0x5953434F
OCELOT_SYNC_WIRE_MAJOR = 1
OCELOT_SYNC_WIRE_MINOR = 0
OCELOT_SYNC_WIRE_HEADER_BYTES = 16
OCELOT_SYNC_VTC_BYTES = 16
OCELOT_SYNC_MAX_DIFF = 100000
OCELOT_SYNC_DEFAULT_MTU = 1408
OCELOT_SYNC_MIN_MTU = 96
OCELOT_SYNC_MAX_MTU = 8192
OCELOT_SYNC_DEFAULT_MTU_BYTES = OCELOT_SYNC_DEFAULT_MTU
OCELOT_SYNC_MIN_MTU_BYTES = OCELOT_SYNC_MIN_MTU
OCELOT_SYNC_MAX_MTU_BYTES = OCELOT_SYNC_MAX_MTU
OCELOT_SYNC_MAX_THREADS = 8

OCELOT_SYNC_PROFILE_GOLD = 1

OCELOT_SYNC_FLAG_G24 = 0x0002
OCELOT_SYNC_FLAG_BORROW_SORTED = 0x0100

OCELOT_SYNC_WIRE_STATELESS = 0x01
OCELOT_SYNC_WIRE_G24 = 0x02


class OcelotStreamConfigC(ctypes.Structure):
    _fields_ = [
        ("struct_bytes", ctypes.c_uint32),
        ("api_version", ctypes.c_uint32),
        ("profile", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
        ("isa_override", ctypes.c_uint32),
        ("key_bytes", ctypes.c_uint32),
        ("max_keys", ctypes.c_uint32),
        ("max_cells", ctypes.c_uint32),
        ("max_diff", ctypes.c_uint32),
        ("exporter_bytes", ctypes.c_uint32),
        ("commitment_bytes", ctypes.c_uint32),
        ("reserved", ctypes.c_uint32),
        ("session_id", ctypes.c_uint8 * 16),
        ("channel_exporter", ctypes.c_uint8 * 32),
        ("remote_commitment", ctypes.c_uint8 * 32),
    ]


class OcelotStreamWireHeaderC(ctypes.Structure):
    _fields_ = [
        ("magic", ctypes.c_uint32),
        ("version_major", ctypes.c_uint8),
        ("version_minor", ctypes.c_uint8),
        ("profile", ctypes.c_uint8),
        ("flags", ctypes.c_uint8),
        ("cell_start", ctypes.c_uint32),
        ("cell_count", ctypes.c_uint32),
        ("session_id", ctypes.c_uint8 * 16),
        ("vtc_sum128", ctypes.c_uint8 * 16),
    ]


class OcelotStreamWireContHeaderC(ctypes.Structure):
    _fields_ = [
        ("magic", ctypes.c_uint32),
        ("profile", ctypes.c_uint8),
        ("flags", ctypes.c_uint8),
        ("cell_count", ctypes.c_uint16),
        ("session_tag32", ctypes.c_uint32),
        ("cell_start", ctypes.c_uint32),
    ]


class OcelotSyncConfigC(ctypes.Structure):
    _fields_ = [
        ("struct_bytes", ctypes.c_uint32),
        ("api_version", ctypes.c_uint32),
        ("profile", ctypes.c_uint32),
        ("flags", ctypes.c_uint32),
        ("isa_override", ctypes.c_uint32),
        ("key_bytes", ctypes.c_uint32),
        ("max_keys", ctypes.c_uint32),
        ("max_diff", ctypes.c_uint32),
        ("exporter_bytes", ctypes.c_uint32),
        ("mtu_bytes", ctypes.c_uint32),
        ("session_id", ctypes.c_uint8 * 16),
        ("channel_exporter", ctypes.c_uint8 * 32),
        ("reserved", ctypes.c_uint8 * 40),
    ]


class OcelotSyncWireHeaderC(ctypes.Structure):
    _fields_ = [
        ("magic", ctypes.c_uint32),
        ("version_major", ctypes.c_uint8),
        ("version_minor", ctypes.c_uint8),
        ("key_bytes", ctypes.c_uint8),
        ("flags", ctypes.c_uint8),
        ("session_tag32", ctypes.c_uint32),
        ("frame_seq", ctypes.c_uint16),
        ("bit_len", ctypes.c_uint16),
    ]


if ctypes.sizeof(OcelotStreamConfigC) != 128:
    raise RuntimeError(f"OcelotStreamConfigC size mismatch: {ctypes.sizeof(OcelotStreamConfigC)} != 128")
if ctypes.sizeof(OcelotStreamWireHeaderC) != 48:
    raise RuntimeError(f"OcelotStreamWireHeaderC size mismatch: {ctypes.sizeof(OcelotStreamWireHeaderC)} != 48")
if ctypes.sizeof(OcelotStreamWireContHeaderC) != 16:
    raise RuntimeError(f"OcelotStreamWireContHeaderC size mismatch: {ctypes.sizeof(OcelotStreamWireContHeaderC)} != 16")
if ctypes.sizeof(OcelotSyncConfigC) != 128:
    raise RuntimeError(f"OcelotSyncConfigC size mismatch: {ctypes.sizeof(OcelotSyncConfigC)} != 128")
if OcelotSyncConfigC.session_id.offset != 40:
    raise RuntimeError(f"OcelotSyncConfigC.session_id offset mismatch: {OcelotSyncConfigC.session_id.offset} != 40")
if ctypes.sizeof(OcelotSyncWireHeaderC) != 16:
    raise RuntimeError(f"OcelotSyncWireHeaderC size mismatch: {ctypes.sizeof(OcelotSyncWireHeaderC)} != 16")
if OcelotSyncWireHeaderC.bit_len.offset != 14:
    raise RuntimeError(f"OcelotSyncWireHeaderC.bit_len offset mismatch: {OcelotSyncWireHeaderC.bit_len.offset} != 14")

WORKER_FN_TYPE = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32)
THREAD_FN_TYPE = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint32, WORKER_FN_TYPE, ctypes.c_void_p)
NULL_THREAD_FN = THREAD_FN_TYPE(0)

EXPORTS_61 = (
    "ocelot_active_isa",
    "ocelot_api_version",
    "ocelot_status_string",
    "ocelot_stream_burst_interleave32_frame",
    "ocelot_stream_config_init",
    "ocelot_stream_decoder_contiguous_prefix_cells",
    "ocelot_stream_decoder_diff_counts",
    "ocelot_stream_decoder_extract_diff",
    "ocelot_stream_decoder_has_anchor",
    "ocelot_stream_decoder_ingest_local_batch",
    "ocelot_stream_decoder_ingest_local_batch_mt",
    "ocelot_stream_decoder_ingest_remote_frame",
    "ocelot_stream_decoder_init",
    "ocelot_stream_decoder_mt_scratch_bytes",
    "ocelot_stream_decoder_reset",
    "ocelot_stream_decoder_set_peel_gate",
    "ocelot_stream_decoder_step_peel",
    "ocelot_stream_decoder_step_peel_gated",
    "ocelot_stream_decoder_try_packet0",
    "ocelot_stream_decoder_try_s3_escape",
    "ocelot_stream_decoder_workspace_bytes",
    "ocelot_stream_encoder_add_key",
    "ocelot_stream_encoder_emit_cells",
    "ocelot_stream_encoder_emit_packet0",
    "ocelot_stream_encoder_ingest_batch",
    "ocelot_stream_encoder_ingest_batch_mt",
    "ocelot_stream_encoder_init",
    "ocelot_stream_encoder_merge_partial",
    "ocelot_stream_encoder_mt_scratch_bytes",
    "ocelot_stream_encoder_remove_key",
    "ocelot_stream_encoder_reset",
    "ocelot_stream_encoder_workspace_bytes",
    "ocelot_stream_frame_bytes_bound",
    "ocelot_stream_pinsketch_workspace_bytes",
    "ocelot_stream_recommended_max_diff",
    "ocelot_stream_schedule_tx_frame",
    "ocelot_stream_wire_header_decode",
    "ocelot_stream_wire_header_encode",
    "ocelot_sync_config_init",
    "ocelot_sync_decoder_decode",
    "ocelot_sync_decoder_decode_mt",
    "ocelot_sync_decoder_diff_counts",
    "ocelot_sync_decoder_extract_diff",
    "ocelot_sync_decoder_ingest_frame",
    "ocelot_sync_decoder_ingest_local_batch",
    "ocelot_sync_decoder_ingest_local_batch_mt",
    "ocelot_sync_decoder_init",
    "ocelot_sync_decoder_mt_scratch_bytes",
    "ocelot_sync_decoder_reset",
    "ocelot_sync_decoder_workspace_bytes",
    "ocelot_sync_encoder_emit_frame",
    "ocelot_sync_encoder_ingest_batch",
    "ocelot_sync_encoder_ingest_batch_mt",
    "ocelot_sync_encoder_init",
    "ocelot_sync_encoder_merge_partial",
    "ocelot_sync_encoder_mt_scratch_bytes",
    "ocelot_sync_encoder_reset",
    "ocelot_sync_encoder_workspace_bytes",
    "ocelot_sync_frame_bytes_bound",
    "ocelot_sync_wire_header_decode",
    "ocelot_workspace_alignment",
)

if len(EXPORTS_61) != 61 or len(set(EXPORTS_61)) != 61:
    raise RuntimeError(f"EXPORTS_61 cardinality mismatch: {len(EXPORTS_61)}")


def _load_library() -> tuple[ctypes.CDLL, pathlib.Path]:
    pkg_dir = pathlib.Path(__file__).resolve().parent
    override = os.environ.get("OCELOT_LIB_PATH")
    candidates: list[pathlib.Path] = []
    if override:
        candidates.append(pathlib.Path(override))
    ext_suffix = sysconfig.get_config_var("EXT_SUFFIX") or ""
    if ext_suffix:
        candidates.append(pkg_dir / f"_libocelot{ext_suffix}")
    for pat in ("_libocelot*.so", "_libocelot*.pyd", "_libocelot*.dylib"):
        for match in sorted(pkg_dir.glob(pat)):
            if match not in candidates:
                candidates.append(match)
    repo_root = pkg_dir.parents[2]
    for bdir in ("build", "build-release", "build_gcc13_o3"):
        for libname in ("libocelot.so", "libocelot.dylib", "ocelot.dll"):
            cand = repo_root / bdir / libname
            if cand.is_file():
                candidates.append(cand)
    for cand in candidates:
        if cand.is_file():
            return ctypes.CDLL(str(cand)), cand.resolve()
    raise OSError(
        "Unable to locate compiled _libocelot shared library; run "
        "`python3 setup.py build_ext --inplace` in bindings/python or set OCELOT_LIB_PATH."
    )


_lib, LIB_PATH = _load_library()

for _sym in EXPORTS_61:
    getattr(_lib, _sym)

# Common & Stream signatures (39 exports)
_lib.ocelot_api_version.argtypes = []
_lib.ocelot_api_version.restype = ctypes.c_uint32

_lib.ocelot_status_string.argtypes = [ctypes.c_int32]
_lib.ocelot_status_string.restype = ctypes.c_char_p

_lib.ocelot_active_isa.argtypes = [ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]
_lib.ocelot_active_isa.restype = ctypes.c_int32

_lib.ocelot_stream_config_init.argtypes = [ctypes.POINTER(OcelotStreamConfigC), ctypes.c_size_t]
_lib.ocelot_stream_config_init.restype = ctypes.c_int32

_lib.ocelot_stream_recommended_max_diff.argtypes = [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32]
_lib.ocelot_stream_recommended_max_diff.restype = ctypes.c_uint32

_lib.ocelot_workspace_alignment.argtypes = []
_lib.ocelot_workspace_alignment.restype = ctypes.c_size_t

_lib.ocelot_stream_encoder_workspace_bytes.argtypes = [ctypes.POINTER(OcelotStreamConfigC), ctypes.POINTER(ctypes.c_size_t)]
_lib.ocelot_stream_encoder_workspace_bytes.restype = ctypes.c_int32

_lib.ocelot_stream_encoder_mt_scratch_bytes.argtypes = [
    ctypes.POINTER(OcelotStreamConfigC),
    ctypes.c_uint32,
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_stream_encoder_mt_scratch_bytes.restype = ctypes.c_int32

_lib.ocelot_stream_decoder_workspace_bytes.argtypes = [ctypes.POINTER(OcelotStreamConfigC), ctypes.POINTER(ctypes.c_size_t)]
_lib.ocelot_stream_decoder_workspace_bytes.restype = ctypes.c_int32

_lib.ocelot_stream_pinsketch_workspace_bytes.argtypes = [
    ctypes.POINTER(OcelotStreamConfigC),
    ctypes.POINTER(ctypes.c_size_t),
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_stream_pinsketch_workspace_bytes.restype = ctypes.c_int32

_lib.ocelot_stream_encoder_init.argtypes = [
    ctypes.POINTER(OcelotStreamConfigC),
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_void_p),
]
_lib.ocelot_stream_encoder_init.restype = ctypes.c_int32

_lib.ocelot_stream_encoder_reset.argtypes = [ctypes.c_void_p, ctypes.POINTER(OcelotStreamConfigC), ctypes.c_uint32]
_lib.ocelot_stream_encoder_reset.restype = ctypes.c_int32

_lib.ocelot_stream_encoder_ingest_batch.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
_lib.ocelot_stream_encoder_ingest_batch.restype = ctypes.c_int32

_lib.ocelot_stream_encoder_ingest_batch_mt.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.c_uint32,
    THREAD_FN_TYPE,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
]
_lib.ocelot_stream_encoder_ingest_batch_mt.restype = ctypes.c_int32

_lib.ocelot_stream_encoder_add_key.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
_lib.ocelot_stream_encoder_add_key.restype = ctypes.c_int32

_lib.ocelot_stream_encoder_remove_key.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
_lib.ocelot_stream_encoder_remove_key.restype = ctypes.c_int32

_lib.ocelot_stream_encoder_merge_partial.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
_lib.ocelot_stream_encoder_merge_partial.restype = ctypes.c_int32

_lib.ocelot_stream_encoder_emit_cells.argtypes = [
    ctypes.c_void_p,
    ctypes.c_uint32,
    ctypes.c_uint32,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_stream_encoder_emit_cells.restype = ctypes.c_int32

_lib.ocelot_stream_encoder_emit_packet0.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_stream_encoder_emit_packet0.restype = ctypes.c_int32

_lib.ocelot_stream_decoder_init.argtypes = [
    ctypes.POINTER(OcelotStreamConfigC),
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_void_p),
]
_lib.ocelot_stream_decoder_init.restype = ctypes.c_int32

_lib.ocelot_stream_decoder_reset.argtypes = [ctypes.c_void_p, ctypes.POINTER(OcelotStreamConfigC), ctypes.c_uint32]
_lib.ocelot_stream_decoder_reset.restype = ctypes.c_int32

_lib.ocelot_stream_decoder_ingest_local_batch.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
_lib.ocelot_stream_decoder_ingest_local_batch.restype = ctypes.c_int32

_lib.ocelot_stream_decoder_ingest_remote_frame.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
_lib.ocelot_stream_decoder_ingest_remote_frame.restype = ctypes.c_int32

_lib.ocelot_stream_decoder_try_packet0.argtypes = [ctypes.c_void_p]
_lib.ocelot_stream_decoder_try_packet0.restype = ctypes.c_int32

_lib.ocelot_stream_decoder_step_peel.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
_lib.ocelot_stream_decoder_step_peel.restype = ctypes.c_int32

_lib.ocelot_stream_decoder_try_s3_escape.argtypes = [ctypes.c_void_p]
_lib.ocelot_stream_decoder_try_s3_escape.restype = ctypes.c_int32

_lib.ocelot_stream_decoder_diff_counts.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(ctypes.c_size_t),
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_stream_decoder_diff_counts.restype = ctypes.c_int32

_lib.ocelot_stream_decoder_extract_diff.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.c_void_p,
    ctypes.c_size_t,
]
_lib.ocelot_stream_decoder_extract_diff.restype = ctypes.c_int32

_lib.ocelot_stream_wire_header_encode.argtypes = [
    ctypes.POINTER(OcelotStreamWireHeaderC),
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_stream_wire_header_encode.restype = ctypes.c_int32

_lib.ocelot_stream_wire_header_decode.argtypes = [
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(OcelotStreamWireHeaderC),
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_stream_wire_header_decode.restype = ctypes.c_int32

_lib.ocelot_stream_frame_bytes_bound.argtypes = [
    ctypes.c_uint32,
    ctypes.c_uint32,
    ctypes.c_uint32,
    ctypes.c_uint32,
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_stream_frame_bytes_bound.restype = ctypes.c_int32

_lib.ocelot_stream_burst_interleave32_frame.argtypes = [ctypes.c_uint32]
_lib.ocelot_stream_burst_interleave32_frame.restype = ctypes.c_uint32

_lib.ocelot_stream_schedule_tx_frame.argtypes = [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32]
_lib.ocelot_stream_schedule_tx_frame.restype = ctypes.c_uint32

_lib.ocelot_stream_decoder_has_anchor.argtypes = [ctypes.c_void_p]
_lib.ocelot_stream_decoder_has_anchor.restype = ctypes.c_uint32

_lib.ocelot_stream_decoder_contiguous_prefix_cells.argtypes = [ctypes.c_void_p]
_lib.ocelot_stream_decoder_contiguous_prefix_cells.restype = ctypes.c_uint32

_lib.ocelot_stream_decoder_mt_scratch_bytes.argtypes = [
    ctypes.POINTER(OcelotStreamConfigC),
    ctypes.c_uint32,
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_stream_decoder_mt_scratch_bytes.restype = ctypes.c_int32

_lib.ocelot_stream_decoder_ingest_local_batch_mt.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.c_uint32,
    THREAD_FN_TYPE,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
]
_lib.ocelot_stream_decoder_ingest_local_batch_mt.restype = ctypes.c_int32

_lib.ocelot_stream_decoder_set_peel_gate.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
_lib.ocelot_stream_decoder_set_peel_gate.restype = ctypes.c_int32

_lib.ocelot_stream_decoder_step_peel_gated.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32]
_lib.ocelot_stream_decoder_step_peel_gated.restype = ctypes.c_int32

# One-way rateless sync (`OCSY` 1.0) signatures (22 exports)
_lib.ocelot_sync_config_init.argtypes = [ctypes.POINTER(OcelotSyncConfigC), ctypes.c_size_t]
_lib.ocelot_sync_config_init.restype = ctypes.c_int32

_lib.ocelot_sync_encoder_workspace_bytes.argtypes = [
    ctypes.POINTER(OcelotSyncConfigC),
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_sync_encoder_workspace_bytes.restype = ctypes.c_int32

_lib.ocelot_sync_encoder_mt_scratch_bytes.argtypes = [
    ctypes.POINTER(OcelotSyncConfigC),
    ctypes.c_uint32,
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_sync_encoder_mt_scratch_bytes.restype = ctypes.c_int32

_lib.ocelot_sync_decoder_workspace_bytes.argtypes = [
    ctypes.POINTER(OcelotSyncConfigC),
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_sync_decoder_workspace_bytes.restype = ctypes.c_int32

_lib.ocelot_sync_decoder_mt_scratch_bytes.argtypes = [
    ctypes.POINTER(OcelotSyncConfigC),
    ctypes.c_uint32,
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_sync_decoder_mt_scratch_bytes.restype = ctypes.c_int32

_lib.ocelot_sync_frame_bytes_bound.argtypes = [
    ctypes.POINTER(OcelotSyncConfigC),
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_sync_frame_bytes_bound.restype = ctypes.c_int32

_lib.ocelot_sync_encoder_init.argtypes = [
    ctypes.POINTER(OcelotSyncConfigC),
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_void_p),
]
_lib.ocelot_sync_encoder_init.restype = ctypes.c_int32

_lib.ocelot_sync_encoder_reset.argtypes = [ctypes.c_void_p, ctypes.POINTER(OcelotSyncConfigC)]
_lib.ocelot_sync_encoder_reset.restype = ctypes.c_int32

_lib.ocelot_sync_encoder_ingest_batch.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
_lib.ocelot_sync_encoder_ingest_batch.restype = ctypes.c_int32

_lib.ocelot_sync_encoder_ingest_batch_mt.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.c_uint32,
    THREAD_FN_TYPE,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
]
_lib.ocelot_sync_encoder_ingest_batch_mt.restype = ctypes.c_int32

_lib.ocelot_sync_encoder_merge_partial.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
_lib.ocelot_sync_encoder_merge_partial.restype = ctypes.c_int32

_lib.ocelot_sync_encoder_emit_frame.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_sync_encoder_emit_frame.restype = ctypes.c_int32

_lib.ocelot_sync_decoder_init.argtypes = [
    ctypes.POINTER(OcelotSyncConfigC),
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_void_p),
]
_lib.ocelot_sync_decoder_init.restype = ctypes.c_int32

_lib.ocelot_sync_decoder_reset.argtypes = [ctypes.c_void_p, ctypes.POINTER(OcelotSyncConfigC)]
_lib.ocelot_sync_decoder_reset.restype = ctypes.c_int32

_lib.ocelot_sync_decoder_ingest_local_batch.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
_lib.ocelot_sync_decoder_ingest_local_batch.restype = ctypes.c_int32

_lib.ocelot_sync_decoder_ingest_local_batch_mt.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.c_uint32,
    THREAD_FN_TYPE,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
]
_lib.ocelot_sync_decoder_ingest_local_batch_mt.restype = ctypes.c_int32

_lib.ocelot_sync_decoder_ingest_frame.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
_lib.ocelot_sync_decoder_ingest_frame.restype = ctypes.c_int32

_lib.ocelot_sync_decoder_decode.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
_lib.ocelot_sync_decoder_decode.restype = ctypes.c_int32

_lib.ocelot_sync_decoder_decode_mt.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.c_uint32,
    THREAD_FN_TYPE,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
]
_lib.ocelot_sync_decoder_decode_mt.restype = ctypes.c_int32

_lib.ocelot_sync_decoder_diff_counts.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(ctypes.c_size_t),
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_sync_decoder_diff_counts.restype = ctypes.c_int32

_lib.ocelot_sync_decoder_extract_diff.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.c_void_p,
    ctypes.c_size_t,
]
_lib.ocelot_sync_decoder_extract_diff.restype = ctypes.c_int32

_lib.ocelot_sync_wire_header_decode.argtypes = [
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(OcelotSyncWireHeaderC),
]
_lib.ocelot_sync_wire_header_decode.restype = ctypes.c_int32

lib = _lib
