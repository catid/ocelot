"""Low-level ctypes bindings for all 31 OCELOT_1.0 C99 exports."""
import ctypes
import ctypes.util
import os
import pathlib
import sys

OCELOT_API_VERSION = 1
OCELOT_WIRE_MAGIC_ANCHOR = 0x314C434F
OCELOT_WIRE_MAGIC_CONT = 0x434C434F
OCELOT_WIRE_HEADER_BYTES = 48
OCELOT_WIRE_CONT_HEADER_BYTES = 16
OCELOT_WORKSPACE_ALIGNMENT = 64
OCELOT_PACKET0_CELLS = 16
OCELOT_PINSKETCH_D32_CAPACITY = 32
OCELOT_PINSKETCH_BYTES = 256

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

# Flags & schedules
OCELOT_FLAG_S3_ESCAPE = 0x01
OCELOT_FLAG_PINSKETCH_D32 = 0x02
OCELOT_FLAG_PRF_AES128_MMO = 0x04
OCELOT_SCHED_AUTO = 0x00
OCELOT_SCHED_BETA_120 = 0x10
OCELOT_SCHED_BETA_162 = 0x20
OCELOT_SCHED_HARMONIC = 0x30


class OcelotConfigC(ctypes.Structure):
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


class OcelotWireHeaderC(ctypes.Structure):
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


class OcelotWireContHeaderC(ctypes.Structure):
    _fields_ = [
        ("magic", ctypes.c_uint32),
        ("profile", ctypes.c_uint8),
        ("flags", ctypes.c_uint8),
        ("cell_count", ctypes.c_uint16),
        ("session_tag32", ctypes.c_uint32),
        ("cell_start", ctypes.c_uint32),
    ]


assert ctypes.sizeof(OcelotConfigC) == 128
assert ctypes.sizeof(OcelotWireHeaderC) == 48
assert ctypes.sizeof(OcelotWireContHeaderC) == 16

TASK_FN_TYPE = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32)
THREAD_FN_TYPE = ctypes.CFUNCTYPE(
    None, ctypes.c_void_p, ctypes.c_uint32, TASK_FN_TYPE, ctypes.c_void_p
)


def _find_library() -> pathlib.Path:
    env_path = os.environ.get("OCELOT_LIB_PATH")
    if env_path:
        p = pathlib.Path(env_path)
        if p.is_file():
            return p
    pkg_dir = pathlib.Path(__file__).resolve().parent
    candidates = [
        pkg_dir / "_libocelot.so",
        pkg_dir / "_libocelot.dylib",
        pkg_dir / "_libocelot.pyd",
        pkg_dir / "_libocelot.dll",
        *sorted(pkg_dir.glob("_libocelot*.so")),
        *sorted(pkg_dir.glob("_libocelot*.dylib")),
        *sorted(pkg_dir.glob("_libocelot*.pyd")),
        *sorted(pkg_dir.glob("_libocelot*.dll")),
    ]
    for c in candidates:
        if c.is_file():
            return c
    raise RuntimeError(
        "libocelot shared library not found; build bindings/python with `python3 setup.py build_ext --inplace`"
    )


LIB_PATH = _find_library()
_lib = ctypes.CDLL(str(LIB_PATH))

# Platform-aware 64-byte-aligned workspace allocator [R2-P2-08]
_POSIX_MEMALIGN = None
_POSIX_FREE = None
_WIN_ALIGNED_MALLOC = None
_WIN_ALIGNED_FREE = None
_FALLBACK_ALIGNED_BUFFERS = {}

if os.name == "nt":
    try:
        _msvcrt = ctypes.cdll.msvcrt
        _WIN_ALIGNED_MALLOC = _msvcrt._aligned_malloc
        _WIN_ALIGNED_MALLOC.argtypes = [ctypes.c_size_t, ctypes.c_size_t]
        _WIN_ALIGNED_MALLOC.restype = ctypes.c_void_p
        _WIN_ALIGNED_FREE = _msvcrt._aligned_free
        _WIN_ALIGNED_FREE.argtypes = [ctypes.c_void_p]
        _WIN_ALIGNED_FREE.restype = None
    except (AttributeError, OSError):
        _WIN_ALIGNED_MALLOC = None
        _WIN_ALIGNED_FREE = None
else:
    try:
        _libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6")
        if hasattr(_libc, "posix_memalign") and hasattr(_libc, "free"):
            _POSIX_MEMALIGN = _libc.posix_memalign
            _POSIX_MEMALIGN.argtypes = [ctypes.POINTER(ctypes.c_void_p), ctypes.c_size_t, ctypes.c_size_t]
            _POSIX_MEMALIGN.restype = ctypes.c_int
            _POSIX_FREE = _libc.free
            _POSIX_FREE.argtypes = [ctypes.c_void_p]
            _POSIX_FREE.restype = None
    except OSError:
        _POSIX_MEMALIGN = None
        _POSIX_FREE = None


def alloc_aligned(size: int, align: int = 64) -> ctypes.c_void_p:
    if isinstance(size, bool) or not isinstance(size, int) or size < 0 or size > sys.maxsize:
        raise OverflowError(f"invalid aligned allocation size: {size!r}")
    if isinstance(align, bool) or not isinstance(align, int) or align <= 0 or (align & (align - 1)) != 0:
        raise ValueError(f"invalid alignment: {align!r}")
    sz = max(size, align)
    if _POSIX_MEMALIGN is not None:
        ptr = ctypes.c_void_p(0)
        rc = _POSIX_MEMALIGN(ctypes.byref(ptr), align, sz)
        if rc != 0 or not ptr.value:
            raise MemoryError(f"posix_memalign({align}, {sz}) failed with {rc}")
        ctypes.memset(ptr, 0, sz)
        return ptr
    if _WIN_ALIGNED_MALLOC is not None:
        addr = _WIN_ALIGNED_MALLOC(sz, align)
        if not addr:
            raise MemoryError(f"_aligned_malloc({sz}, {align}) failed")
        ptr = ctypes.c_void_p(addr)
        ctypes.memset(ptr, 0, sz)
        return ptr
    raw = (ctypes.c_uint8 * (sz + align))()
    base = ctypes.addressof(raw)
    aligned = (base + align - 1) & ~(align - 1)
    _FALLBACK_ALIGNED_BUFFERS[aligned] = raw
    return ctypes.c_void_p(aligned)


def free_aligned(ptr: ctypes.c_void_p) -> None:
    if not ptr or not ptr.value:
        return
    addr = int(ptr.value)
    if addr in _FALLBACK_ALIGNED_BUFFERS:
        _FALLBACK_ALIGNED_BUFFERS.pop(addr, None)
    elif _POSIX_FREE is not None:
        _POSIX_FREE(ptr)
    elif _WIN_ALIGNED_FREE is not None:
        _WIN_ALIGNED_FREE(ptr)


# Exact 31 OCELOT_1.0 C99 ABI function signatures
EXPORTS_31 = [
    # 1. Version, Diagnostics & Configuration (5)
    "ocelot_api_version",
    "ocelot_status_string",
    "ocelot_active_isa",
    "ocelot_config_init",
    "ocelot_recommended_max_diff",
    # 2. Checked Workspace Requirements (5)
    "ocelot_workspace_alignment",
    "ocelot_encoder_workspace_bytes",
    "ocelot_encoder_mt_scratch_bytes",
    "ocelot_decoder_workspace_bytes",
    "ocelot_pinsketch_workspace_bytes",
    # 3. Encoder Construction, Live Maintenance & Frame Emission (9)
    "ocelot_encoder_init",
    "ocelot_encoder_reset",
    "ocelot_encoder_ingest_batch",
    "ocelot_encoder_ingest_batch_mt",
    "ocelot_encoder_add_key",
    "ocelot_encoder_remove_key",
    "ocelot_encoder_merge_partial",
    "ocelot_encoder_emit_cells",
    "ocelot_encoder_emit_packet0",
    # 4. Streaming Resumable Decoder & Verified Directional Extraction (9)
    "ocelot_decoder_init",
    "ocelot_decoder_reset",
    "ocelot_decoder_ingest_local_batch",
    "ocelot_decoder_ingest_remote_frame",
    "ocelot_decoder_try_packet0",
    "ocelot_decoder_step_peel",
    "ocelot_decoder_try_s3_escape",
    "ocelot_decoder_diff_counts",
    "ocelot_decoder_extract_diff",
    # 5. Wire Header Serialization & Frame Sizing (3)
    "ocelot_wire_header_encode",
    "ocelot_wire_header_decode",
    "ocelot_frame_bytes_bound",
]
assert len(EXPORTS_31) == 31
EXPORTS_30 = EXPORTS_31

# Bind all 31 functions
_lib.ocelot_api_version.argtypes = []
_lib.ocelot_api_version.restype = ctypes.c_uint32

_lib.ocelot_status_string.argtypes = [ctypes.c_int32]
_lib.ocelot_status_string.restype = ctypes.c_char_p

_lib.ocelot_active_isa.argtypes = [ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)]
_lib.ocelot_active_isa.restype = ctypes.c_int32

_lib.ocelot_config_init.argtypes = [ctypes.POINTER(OcelotConfigC), ctypes.c_size_t]
_lib.ocelot_config_init.restype = ctypes.c_int32

_lib.ocelot_recommended_max_diff.argtypes = [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32]
_lib.ocelot_recommended_max_diff.restype = ctypes.c_uint32

_lib.ocelot_workspace_alignment.argtypes = []
_lib.ocelot_workspace_alignment.restype = ctypes.c_size_t

_lib.ocelot_encoder_workspace_bytes.argtypes = [ctypes.POINTER(OcelotConfigC), ctypes.POINTER(ctypes.c_size_t)]
_lib.ocelot_encoder_workspace_bytes.restype = ctypes.c_int32

_lib.ocelot_encoder_mt_scratch_bytes.argtypes = [
    ctypes.POINTER(OcelotConfigC),
    ctypes.c_uint32,
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_encoder_mt_scratch_bytes.restype = ctypes.c_int32

_lib.ocelot_decoder_workspace_bytes.argtypes = [ctypes.POINTER(OcelotConfigC), ctypes.POINTER(ctypes.c_size_t)]
_lib.ocelot_decoder_workspace_bytes.restype = ctypes.c_int32

_lib.ocelot_pinsketch_workspace_bytes.argtypes = [
    ctypes.POINTER(OcelotConfigC),
    ctypes.POINTER(ctypes.c_size_t),
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_pinsketch_workspace_bytes.restype = ctypes.c_int32

_lib.ocelot_encoder_init.argtypes = [
    ctypes.POINTER(OcelotConfigC),
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_void_p),
]
_lib.ocelot_encoder_init.restype = ctypes.c_int32

_lib.ocelot_encoder_reset.argtypes = [ctypes.c_void_p, ctypes.POINTER(OcelotConfigC), ctypes.c_uint32]
_lib.ocelot_encoder_reset.restype = ctypes.c_int32

_lib.ocelot_encoder_ingest_batch.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
_lib.ocelot_encoder_ingest_batch.restype = ctypes.c_int32

_lib.ocelot_encoder_ingest_batch_mt.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.c_uint32,
    THREAD_FN_TYPE,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
]
_lib.ocelot_encoder_ingest_batch_mt.restype = ctypes.c_int32

_lib.ocelot_encoder_add_key.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
_lib.ocelot_encoder_add_key.restype = ctypes.c_int32

_lib.ocelot_encoder_remove_key.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
_lib.ocelot_encoder_remove_key.restype = ctypes.c_int32

_lib.ocelot_encoder_merge_partial.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
_lib.ocelot_encoder_merge_partial.restype = ctypes.c_int32

_lib.ocelot_encoder_emit_cells.argtypes = [
    ctypes.c_void_p,
    ctypes.c_uint32,
    ctypes.c_uint32,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_encoder_emit_cells.restype = ctypes.c_int32

_lib.ocelot_encoder_emit_packet0.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_encoder_emit_packet0.restype = ctypes.c_int32

_lib.ocelot_decoder_init.argtypes = [
    ctypes.POINTER(OcelotConfigC),
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_void_p),
]
_lib.ocelot_decoder_init.restype = ctypes.c_int32

_lib.ocelot_decoder_reset.argtypes = [ctypes.c_void_p, ctypes.POINTER(OcelotConfigC), ctypes.c_uint32]
_lib.ocelot_decoder_reset.restype = ctypes.c_int32

_lib.ocelot_decoder_ingest_local_batch.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
_lib.ocelot_decoder_ingest_local_batch.restype = ctypes.c_int32

_lib.ocelot_decoder_ingest_remote_frame.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
_lib.ocelot_decoder_ingest_remote_frame.restype = ctypes.c_int32

_lib.ocelot_decoder_try_packet0.argtypes = [ctypes.c_void_p]
_lib.ocelot_decoder_try_packet0.restype = ctypes.c_int32

_lib.ocelot_decoder_step_peel.argtypes = [ctypes.c_void_p, ctypes.c_uint32]
_lib.ocelot_decoder_step_peel.restype = ctypes.c_int32

_lib.ocelot_decoder_try_s3_escape.argtypes = [ctypes.c_void_p]
_lib.ocelot_decoder_try_s3_escape.restype = ctypes.c_int32

_lib.ocelot_decoder_diff_counts.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(ctypes.c_size_t),
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_decoder_diff_counts.restype = ctypes.c_int32

_lib.ocelot_decoder_extract_diff.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.c_void_p,
    ctypes.c_size_t,
]
_lib.ocelot_decoder_extract_diff.restype = ctypes.c_int32

_lib.ocelot_wire_header_encode.argtypes = [
    ctypes.POINTER(OcelotWireHeaderC),
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_wire_header_encode.restype = ctypes.c_int32

_lib.ocelot_wire_header_decode.argtypes = [
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(OcelotWireHeaderC),
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_wire_header_decode.restype = ctypes.c_int32

_lib.ocelot_frame_bytes_bound.argtypes = [
    ctypes.c_uint32,
    ctypes.c_uint32,
    ctypes.c_uint32,
    ctypes.c_uint32,
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_frame_bytes_bound.restype = ctypes.c_int32

lib = _lib
