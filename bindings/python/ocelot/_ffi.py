"""Low-level ctypes ABI declarations for libocelot (OCELOT_2.0 / OCELOT_2.1, exact 80 exports)."""
from __future__ import annotations

import ctypes
import glob
import os
import pathlib
import sys


def _find_library() -> str:
    env_path = os.environ.get("OCELOT_LIB_PATH")
    if env_path and os.path.isfile(env_path):
        return env_path

    pkg_dir = pathlib.Path(__file__).resolve().parent
    patterns = (
        "_libocelot*.so*",
        "_libocelot*.pyd",
        "_libocelot*.dylib",
        "libocelot.so*",
        "libocelot.dylib",
        "ocelot.dll",
    )
    for pat in patterns:
        hits = sorted(glob.glob(str(pkg_dir / pat)))
        if hits:
            return hits[0]

    raise OSError(
        f"Could not locate bundled _libocelot shared library in {pkg_dir}. "
        "Install the wheel (`pip install .`) or set OCELOT_LIB_PATH."
    )


_LIB_PATH = _find_library()
_lib = ctypes.CDLL(_LIB_PATH)

# ---------------------------------------------------------------------------
# Constants matching include/ocelot.h (OCELOT_2.0)
# ---------------------------------------------------------------------------
OCELOT_VERSION_MAJOR = 2
OCELOT_VERSION_MINOR = 1
OCELOT_VERSION_PATCH = 0
OCELOT_API_VERSION = 2
OCELOT_WORKSPACE_ALIGNMENT = 64

OCELOT_STREAM_WIRE_MAGIC_ANCHOR = 0x314C434F
OCELOT_STREAM_WIRE_MAGIC_CONT = 0x434C434F
OCELOT_STREAM_WIRE_MAJOR = 1
OCELOT_STREAM_WIRE_MINOR = 0
OCELOT_STREAM_WIRE_HEADER_BYTES = 48
OCELOT_STREAM_WIRE_CONT_HEADER_BYTES = 20
OCELOT_STREAM_PACKET0_CELLS = 16
OCELOT_STREAM_PINSKETCH_D32_CAPACITY = 32
OCELOT_STREAM_PINSKETCH_BYTES = 256

OCELOT_SYNC_WIRE_MAGIC = 0x5953434F
OCELOT_SYNC_WIRE_MAJOR = 1
OCELOT_SYNC_WIRE_MINOR = 0
OCELOT_SYNC_WIRE_HEADER_BYTES = 16
OCELOT_SYNC_VTC_BYTES = 16
OCELOT_SYNC_MAX_DIFF = 100000
OCELOT_SYNC_DEFAULT_MTU = 1408
OCELOT_SYNC_MIN_MTU = 96
OCELOT_SYNC_MAX_MTU = 8192
OCELOT_SYNC_MAX_THREADS = 64

OCELOT_STREAM_FLAG_PINSKETCH_D32 = 0x0002
OCELOT_STREAM_FLAG_COMMITMENT = 0x0004

OCELOT_SYNC_FLAG_PUBLIC_SESSION = 0x01
OCELOT_SYNC_WIRE_STATELESS = 0x01
OCELOT_SYNC_WIRE_G24 = 0x02
OCELOT_SYNC_WIRE_MODE_MASK = 0x03
OCELOT_SYNC_WIRE_TIER_SHIFT = 2

# ---------------------------------------------------------------------------
# C99 Structs matching include/ocelot.h byte-for-byte
# ---------------------------------------------------------------------------
TASK_FN_TYPE = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32)
THREAD_FN_TYPE = ctypes.CFUNCTYPE(None, ctypes.c_void_p, ctypes.c_uint32, TASK_FN_TYPE, ctypes.c_void_p)


class OcelotProgressC(ctypes.Structure):
    _fields_ = [
        ("kind", ctypes.c_int32),
        ("remote_count", ctypes.c_size_t),
        ("local_count", ctypes.c_size_t),
    ]


class OcelotExecC(ctypes.Structure):
    _fields_ = [
        ("num_threads", ctypes.c_uint32),
        ("thread_fn", ctypes.c_void_p),
        ("pool_ctx", ctypes.c_void_p),
        ("scratch", ctypes.c_void_p),
        ("scratch_bytes", ctypes.c_size_t),
    ]


class OcelotAllocatorC(ctypes.Structure):
    _fields_ = [
        ("alloc", ctypes.c_void_p),
        ("free", ctypes.c_void_p),
        ("ctx", ctypes.c_void_p),
    ]


class OcelotKeysViewC(ctypes.Structure):
    _fields_ = [
        ("data", ctypes.c_void_p),
        ("count", ctypes.c_size_t),
        ("key_bytes", ctypes.c_uint32),
    ]


class OcelotDiffViewC(ctypes.Structure):
    _fields_ = [
        ("remote_only", OcelotKeysViewC),
        ("local_only", OcelotKeysViewC),
    ]


class OcelotStreamConfigC(ctypes.Structure):
    _fields_ = [
        ("key_bytes", ctypes.c_uint8),
        ("count_width", ctypes.c_uint8),
        ("schedule", ctypes.c_uint8),
        ("prf", ctypes.c_uint8),
        ("isa", ctypes.c_uint8),
        ("flags", ctypes.c_uint16),
        ("max_keys", ctypes.c_uint32),
        ("max_cells", ctypes.c_uint32),
        ("max_diff", ctypes.c_uint32),
        ("peel_gate_x100", ctypes.c_uint32),
        ("session_id", ctypes.c_uint8 * 16),
        ("exporter_32", ctypes.c_void_p),
        ("remote_commitment_32", ctypes.c_void_p),
    ]


class OcelotStreamPlanC(ctypes.Structure):
    _fields_ = [
        ("encoder_workspace_bytes", ctypes.c_size_t),
        ("decoder_workspace_bytes", ctypes.c_size_t),
        ("encoder_scratch_bytes", ctypes.c_size_t),
        ("decoder_scratch_bytes", ctypes.c_size_t),
        ("alignment", ctypes.c_size_t),
        ("packet0_frame_bytes", ctypes.c_size_t),
        ("wire_cell_bytes", ctypes.c_uint32),
        ("wire_profile", ctypes.c_uint8),
        ("wire_flags", ctypes.c_uint8),
        ("reserved_pad", ctypes.c_uint16),
        ("resolved_isa", ctypes.c_int32),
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
        ("cell_start", ctypes.c_uint32),
        ("session_tag", ctypes.c_uint8 * 8),
    ]


class OcelotSyncConfigC(ctypes.Structure):
    _fields_ = [
        ("key_bytes", ctypes.c_uint8),
        ("orientation", ctypes.c_uint8),
        ("storage", ctypes.c_uint8),
        ("head_moments", ctypes.c_uint8),
        ("isa", ctypes.c_uint8),
        ("flags", ctypes.c_uint8),
        ("mtu_bytes", ctypes.c_uint16),
        ("max_keys", ctypes.c_uint32),
        ("max_diff", ctypes.c_uint32),
        ("session_id", ctypes.c_uint8 * 16),
        ("exporter_32", ctypes.c_void_p),
    ]


class OcelotSyncPlanC(ctypes.Structure):
    _fields_ = [
        ("encoder_workspace_bytes", ctypes.c_size_t),
        ("decoder_workspace_bytes", ctypes.c_size_t),
        ("encoder_scratch_bytes", ctypes.c_size_t),
        ("decoder_scratch_bytes", ctypes.c_size_t),
        ("alignment", ctypes.c_size_t),
        ("max_frame_bytes", ctypes.c_size_t),
        ("canonical_max_diff", ctypes.c_uint32),
        ("resolved_isa", ctypes.c_int32),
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


# Runtime-invariant ABI size checks (enforced even under python -O!)
if ctypes.sizeof(OcelotStreamWireHeaderC) != 48:
    raise RuntimeError("OcelotStreamWireHeaderC ABI size mismatch")
if ctypes.sizeof(OcelotStreamWireContHeaderC) != 20:
    raise RuntimeError("OcelotStreamWireContHeaderC ABI size mismatch")
if ctypes.sizeof(OcelotSyncWireHeaderC) != 16:
    raise RuntimeError("OcelotSyncWireHeaderC ABI size mismatch")
if OcelotSyncWireHeaderC.session_tag32.offset != 8 or OcelotSyncWireHeaderC.frame_seq.offset != 12:
    raise RuntimeError("OcelotSyncWireHeaderC ABI offset mismatch")

# ---------------------------------------------------------------------------
# 1. Global Diagnostics & Alignment (4 exports)
# ---------------------------------------------------------------------------
_lib.ocelot_api_version.argtypes = []
_lib.ocelot_api_version.restype = ctypes.c_uint32

_lib.ocelot_status_string.argtypes = [ctypes.c_int32]
_lib.ocelot_status_string.restype = ctypes.c_char_p

_lib.ocelot_active_isa.argtypes = [ctypes.c_int32, ctypes.POINTER(ctypes.c_int32)]
_lib.ocelot_active_isa.restype = ctypes.c_int32

_lib.ocelot_workspace_alignment.argtypes = []
_lib.ocelot_workspace_alignment.restype = ctypes.c_size_t

# ---------------------------------------------------------------------------
# 2. Algebraic Coded-Cell Streaming Engine (28 exports)
# ---------------------------------------------------------------------------
_lib.ocelot_stream_plan.argtypes = [
    ctypes.POINTER(OcelotStreamConfigC),
    ctypes.c_uint32,
    ctypes.POINTER(OcelotStreamPlanC),
]
_lib.ocelot_stream_plan.restype = ctypes.c_int32

_lib.ocelot_stream_frame_bytes.argtypes = [
    ctypes.POINTER(OcelotStreamPlanC),
    ctypes.c_uint32,
    ctypes.c_uint32,
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_stream_frame_bytes.restype = ctypes.c_int32

_lib.ocelot_stream_estimated_wire_crossover.argtypes = [ctypes.c_uint32, ctypes.c_uint32]
_lib.ocelot_stream_estimated_wire_crossover.restype = ctypes.c_uint32

_lib.ocelot_stream_burst_interleave32_frame.argtypes = [ctypes.c_uint32]
_lib.ocelot_stream_burst_interleave32_frame.restype = ctypes.c_uint32

_lib.ocelot_stream_schedule_tx_frame.argtypes = [ctypes.c_uint32, ctypes.c_uint32, ctypes.c_uint32]
_lib.ocelot_stream_schedule_tx_frame.restype = ctypes.c_uint32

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

_lib.ocelot_stream_encoder_init.argtypes = [
    ctypes.POINTER(OcelotStreamConfigC),
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(OcelotExecC),
    ctypes.POINTER(ctypes.c_void_p),
]
_lib.ocelot_stream_encoder_init.restype = ctypes.c_int32

_lib.ocelot_stream_encoder_create.argtypes = [
    ctypes.POINTER(OcelotStreamConfigC),
    ctypes.POINTER(OcelotAllocatorC),
    ctypes.POINTER(OcelotExecC),
    ctypes.POINTER(ctypes.c_void_p),
]
_lib.ocelot_stream_encoder_create.restype = ctypes.c_int32

_lib.ocelot_stream_encoder_destroy.argtypes = [ctypes.c_void_p]
_lib.ocelot_stream_encoder_destroy.restype = None

_lib.ocelot_stream_encoder_reset.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(OcelotStreamConfigC),
    ctypes.POINTER(OcelotExecC),
    ctypes.c_uint32,
]
_lib.ocelot_stream_encoder_reset.restype = ctypes.c_int32

_lib.ocelot_stream_encoder_ingest_batch.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
_lib.ocelot_stream_encoder_ingest_batch.restype = ctypes.c_int32

_lib.ocelot_stream_encoder_add_key.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
_lib.ocelot_stream_encoder_add_key.restype = ctypes.c_int32

_lib.ocelot_stream_encoder_remove_key.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
_lib.ocelot_stream_encoder_remove_key.restype = ctypes.c_int32

_lib.ocelot_stream_encoder_merge_partial.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
_lib.ocelot_stream_encoder_merge_partial.restype = ctypes.c_int32

_lib.ocelot_stream_encoder_commitment.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
_lib.ocelot_stream_encoder_commitment.restype = ctypes.c_int32

_lib.ocelot_stream_encoder_emit_cells.argtypes = [
    ctypes.c_void_p,
    ctypes.c_uint32,
    ctypes.c_uint32,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_stream_encoder_emit_cells.restype = ctypes.c_int32

_lib.ocelot_stream_decoder_init.argtypes = [
    ctypes.POINTER(OcelotStreamConfigC),
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(OcelotExecC),
    ctypes.POINTER(ctypes.c_void_p),
]
_lib.ocelot_stream_decoder_init.restype = ctypes.c_int32

_lib.ocelot_stream_decoder_create.argtypes = [
    ctypes.POINTER(OcelotStreamConfigC),
    ctypes.POINTER(OcelotAllocatorC),
    ctypes.POINTER(OcelotExecC),
    ctypes.POINTER(ctypes.c_void_p),
]
_lib.ocelot_stream_decoder_create.restype = ctypes.c_int32

_lib.ocelot_stream_decoder_destroy.argtypes = [ctypes.c_void_p]
_lib.ocelot_stream_decoder_destroy.restype = None

_lib.ocelot_stream_decoder_reset.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(OcelotStreamConfigC),
    ctypes.POINTER(OcelotExecC),
    ctypes.c_uint32,
]
_lib.ocelot_stream_decoder_reset.restype = ctypes.c_int32

_lib.ocelot_stream_decoder_ingest_local_batch.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
_lib.ocelot_stream_decoder_ingest_local_batch.restype = ctypes.c_int32

_lib.ocelot_stream_decoder_ingest_frame.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
_lib.ocelot_stream_decoder_ingest_frame.restype = ctypes.c_int32

_lib.ocelot_stream_decoder_has_anchor.argtypes = [ctypes.c_void_p]
_lib.ocelot_stream_decoder_has_anchor.restype = ctypes.c_uint32

_lib.ocelot_stream_decoder_contiguous_prefix_cells.argtypes = [ctypes.c_void_p]
_lib.ocelot_stream_decoder_contiguous_prefix_cells.restype = ctypes.c_uint32

_lib.ocelot_stream_decoder_poll.argtypes = [
    ctypes.c_void_p,
    ctypes.c_uint32,
    ctypes.c_uint32,
    ctypes.POINTER(OcelotProgressC),
]
_lib.ocelot_stream_decoder_poll.restype = ctypes.c_int32

_lib.ocelot_stream_decoder_diff_view.argtypes = [ctypes.c_void_p, ctypes.POINTER(OcelotDiffViewC)]
_lib.ocelot_stream_decoder_diff_view.restype = ctypes.c_int32

_lib.ocelot_stream_decoder_extract_diff.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_stream_decoder_extract_diff.restype = ctypes.c_int32

# ---------------------------------------------------------------------------
# 3. One-Way Rateless Coupled Haar & Grouped Sync Engine (19 exports)
# ---------------------------------------------------------------------------
_lib.ocelot_sync_plan.argtypes = [
    ctypes.POINTER(OcelotSyncConfigC),
    ctypes.c_uint32,
    ctypes.POINTER(OcelotSyncPlanC),
]
_lib.ocelot_sync_plan.restype = ctypes.c_int32

_lib.ocelot_sync_wire_header_decode.argtypes = [
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(OcelotSyncWireHeaderC),
]
_lib.ocelot_sync_wire_header_decode.restype = ctypes.c_int32

_lib.ocelot_sync_encoder_init.argtypes = [
    ctypes.POINTER(OcelotSyncConfigC),
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(OcelotExecC),
    ctypes.POINTER(ctypes.c_void_p),
]
_lib.ocelot_sync_encoder_init.restype = ctypes.c_int32

_lib.ocelot_sync_encoder_create.argtypes = [
    ctypes.POINTER(OcelotSyncConfigC),
    ctypes.POINTER(OcelotAllocatorC),
    ctypes.POINTER(OcelotExecC),
    ctypes.POINTER(ctypes.c_void_p),
]
_lib.ocelot_sync_encoder_create.restype = ctypes.c_int32

_lib.ocelot_sync_encoder_destroy.argtypes = [ctypes.c_void_p]
_lib.ocelot_sync_encoder_destroy.restype = None

_lib.ocelot_sync_encoder_reset.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(OcelotSyncConfigC),
    ctypes.POINTER(OcelotExecC),
]
_lib.ocelot_sync_encoder_reset.restype = ctypes.c_int32

_lib.ocelot_sync_encoder_ingest_batch.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
_lib.ocelot_sync_encoder_ingest_batch.restype = ctypes.c_int32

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
    ctypes.POINTER(OcelotExecC),
    ctypes.POINTER(ctypes.c_void_p),
]
_lib.ocelot_sync_decoder_init.restype = ctypes.c_int32

_lib.ocelot_sync_decoder_create.argtypes = [
    ctypes.POINTER(OcelotSyncConfigC),
    ctypes.POINTER(OcelotAllocatorC),
    ctypes.POINTER(OcelotExecC),
    ctypes.POINTER(ctypes.c_void_p),
]
_lib.ocelot_sync_decoder_create.restype = ctypes.c_int32

_lib.ocelot_sync_decoder_destroy.argtypes = [ctypes.c_void_p]
_lib.ocelot_sync_decoder_destroy.restype = None

_lib.ocelot_sync_decoder_reset.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(OcelotSyncConfigC),
    ctypes.POINTER(OcelotExecC),
]
_lib.ocelot_sync_decoder_reset.restype = ctypes.c_int32

_lib.ocelot_sync_decoder_ingest_local_batch.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
_lib.ocelot_sync_decoder_ingest_local_batch.restype = ctypes.c_int32

_lib.ocelot_sync_decoder_set_sorted_local.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
_lib.ocelot_sync_decoder_set_sorted_local.restype = ctypes.c_int32

_lib.ocelot_sync_decoder_ingest_frame.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
_lib.ocelot_sync_decoder_ingest_frame.restype = ctypes.c_int32

_lib.ocelot_sync_decoder_poll.argtypes = [ctypes.c_void_p, ctypes.POINTER(OcelotProgressC)]
_lib.ocelot_sync_decoder_poll.restype = ctypes.c_int32

_lib.ocelot_sync_decoder_diff_view.argtypes = [ctypes.c_void_p, ctypes.POINTER(OcelotDiffViewC)]
_lib.ocelot_sync_decoder_diff_view.restype = ctypes.c_int32

_lib.ocelot_sync_decoder_extract_diff.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_sync_decoder_extract_diff.restype = ctypes.c_int32


# ---------------------------------------------------------------------------
# 4 & 5. Ocelot v2.0 Key-Value / Multiset (`ocelot_kv_*`) & Page (`ocelot_page_*`)
# ---------------------------------------------------------------------------
OCELOT_KV_WIRE_MAGIC_ANCHOR = 0x564B434F
OCELOT_KV_WIRE_MAGIC_CONT = 0x434B434F
OCELOT_KV_WIRE_MAJOR = 2
OCELOT_KV_WIRE_MINOR = 0
OCELOT_KV_WIRE_HEADER_BYTES = 48
OCELOT_KV_WIRE_CONT_HEADER_BYTES = 20
OCELOT_KV_PACKET0_CELLS = 16
OCELOT_KV_MAX_INLINE_BYTES = 512
OCELOT_KV_DEFAULT_INLINE = 64
OCELOT_KV_MAX_DIFF = 1000000

OCELOT_KV_FLAG_NONE = 0x0000
OCELOT_KV_FLAG_PINSKETCH_D32 = 0x0002
OCELOT_KV_FLAG_PUBLIC_SESSION = 0x0004
OCELOT_KV_FLAG_COMMITMENT = 0x0008

OCELOT_PAGE_WIRE_MAGIC_SKETCH = 0x4750434F
OCELOT_PAGE_WIRE_MAGIC_PATCH = 0x4450434F
OCELOT_PAGE_WIRE_MAJOR = 2
OCELOT_PAGE_WIRE_MINOR = 0
OCELOT_PAGE_SUBBLOCKS = 64
OCELOT_PAGE_TAGS_BYTES = 96
OCELOT_PAGE_MAX_DIRTY_PAGES = 262144

OCELOT_PAGE_FLAG_NONE = 0x00
OCELOT_PAGE_FLAG_PUBLIC_SESSION = 0x04
OCELOT_PAGE_FLAG_DIGEST_ONLY = 0x08

PAGE_LOOKUP_FN_TYPE = ctypes.CFUNCTYPE(
    ctypes.c_int32,
    ctypes.c_void_p,
    ctypes.c_uint32,
    ctypes.POINTER(ctypes.c_void_p),
)


class OcelotKvConfigC(ctypes.Structure):
    _fields_ = [
        ("key_bytes", ctypes.c_uint8),
        ("mode", ctypes.c_uint8),
        ("value_kind", ctypes.c_uint8),
        ("schedule", ctypes.c_uint8),
        ("prf", ctypes.c_uint8),
        ("isa", ctypes.c_uint8),
        ("value_slot_bytes", ctypes.c_uint16),
        ("flags", ctypes.c_uint16),
        ("reserved_u16", ctypes.c_uint16),
        ("max_records", ctypes.c_uint32),
        ("max_cells", ctypes.c_uint32),
        ("max_diff", ctypes.c_uint32),
        ("session_id", ctypes.c_uint8 * 16),
        ("exporter_32", ctypes.c_void_p),
        ("remote_commitment_32", ctypes.c_void_p),
    ]


class OcelotKvPlanC(ctypes.Structure):
    _fields_ = [
        ("alignment", ctypes.c_size_t),
        ("encoder_arena_bytes", ctypes.c_size_t),
        ("decoder_arena_bytes", ctypes.c_size_t),
        ("mt_worker_scratch_bytes", ctypes.c_size_t),
        ("anchor_frame_bytes", ctypes.c_size_t),
        ("wire_cell_bytes", ctypes.c_size_t),
        ("resolved_max_cells", ctypes.c_uint32),
        ("resolved_key_bytes", ctypes.c_uint32),
        ("resolved_value_slot_bytes", ctypes.c_uint32),
        ("active_isa", ctypes.c_int32),
    ]


class OcelotKvWireHeaderC(ctypes.Structure):
    _fields_ = [
        ("magic", ctypes.c_uint32),
        ("version_major", ctypes.c_uint8),
        ("version_minor", ctypes.c_uint8),
        ("key_bytes", ctypes.c_uint8),
        ("mode_flags", ctypes.c_uint8),
        ("value_slot_bytes", ctypes.c_uint16),
        ("reserved_u16", ctypes.c_uint16),
        ("cell_start", ctypes.c_uint32),
        ("cell_count", ctypes.c_uint32),
        ("session_id", ctypes.c_uint8 * 16),
        ("vtc_sum128", ctypes.c_uint8 * 16),
    ]


class OcelotKvBatchC(ctypes.Structure):
    _fields_ = [
        ("keys", ctypes.c_void_p),
        ("values", ctypes.c_void_p),
        ("value_offsets", ctypes.POINTER(ctypes.c_uint32)),
        ("value_lengths", ctypes.POINTER(ctypes.c_uint32)),
        ("multiplicities", ctypes.POINTER(ctypes.c_int32)),
        ("count", ctypes.c_size_t),
        ("value_stride", ctypes.c_size_t),
    ]


class OcelotKvDiffEntryC(ctypes.Structure):
    _fields_ = [
        ("key_offset", ctypes.c_uint32),
        ("value_offset", ctypes.c_uint32),
        ("value_bytes", ctypes.c_uint32),
        ("delta_multiplicity", ctypes.c_int32),
        ("local_index", ctypes.c_uint32),
        ("op", ctypes.c_uint8),
        ("reserved", ctypes.c_uint8 * 3),
        ("remote_digest128", ctypes.c_uint8 * 16),
    ]


class OcelotKvDiffViewC(ctypes.Structure):
    _fields_ = [
        ("entries", ctypes.POINTER(OcelotKvDiffEntryC)),
        ("count", ctypes.c_size_t),
        ("key_arena", ctypes.POINTER(ctypes.c_uint8)),
        ("key_stride", ctypes.c_size_t),
        ("value_arena", ctypes.POINTER(ctypes.c_uint8)),
        ("value_arena_bytes", ctypes.c_size_t),
    ]


class OcelotPageConfigC(ctypes.Structure):
    _fields_ = [
        ("page_bytes", ctypes.c_uint16),
        ("mode", ctypes.c_uint8),
        ("subpage_correct_t", ctypes.c_uint8),
        ("schedule", ctypes.c_uint8),
        ("prf", ctypes.c_uint8),
        ("isa", ctypes.c_uint8),
        ("flags", ctypes.c_uint8),
        ("max_pages", ctypes.c_uint32),
        ("max_dirty_pages", ctypes.c_uint32),
        ("max_cells", ctypes.c_uint32),
        ("session_id", ctypes.c_uint8 * 16),
        ("reserved_u32", ctypes.c_uint32),
        ("exporter_32", ctypes.c_void_p),
    ]


class OcelotPagePlanC(ctypes.Structure):
    _fields_ = [
        ("alignment", ctypes.c_size_t),
        ("workspace_bytes", ctypes.c_size_t),
        ("mt_worker_scratch_bytes", ctypes.c_size_t),
        ("sketch_cell_bytes", ctypes.c_size_t),
        ("anchor_sketch_bytes", ctypes.c_size_t),
        ("max_patch_bytes", ctypes.c_size_t),
        ("resolved_page_bytes", ctypes.c_uint32),
        ("resolved_subblock_bytes", ctypes.c_uint32),
        ("resolved_correct_t", ctypes.c_uint32),
        ("resolved_max_cells", ctypes.c_uint32),
        ("active_isa", ctypes.c_int32),
    ]


class OcelotPageActionC(ctypes.Structure):
    _fields_ = [
        ("page_no", ctypes.c_uint32),
        ("healed_offset", ctypes.c_uint32),
        ("op", ctypes.c_uint8),
        ("dirty_subblocks", ctypes.c_uint8),
        ("collision_healed", ctypes.c_uint8),
        ("reserved0", ctypes.c_uint8),
        ("target_digest128", ctypes.c_uint8 * 16),
    ]


class OcelotPageResultC(ctypes.Structure):
    _fields_ = [
        ("actions", ctypes.POINTER(OcelotPageActionC)),
        ("action_count", ctypes.c_size_t),
        ("healed_pages", ctypes.POINTER(ctypes.c_uint8)),
        ("healed_count", ctypes.c_size_t),
        ("deleted_count", ctypes.c_size_t),
        ("needs_full_fetch", ctypes.POINTER(OcelotPageActionC)),
        ("needs_full_fetch_count", ctypes.c_size_t),
    ]


# 20 ocelot_kv_* exports
if ctypes.sizeof(OcelotKvWireHeaderC) != 52:
    raise RuntimeError("OcelotKvWireHeaderC ABI size mismatch")
_lib.ocelot_kv_plan.argtypes = [ctypes.POINTER(OcelotKvConfigC), ctypes.c_uint32, ctypes.POINTER(OcelotKvPlanC)]
_lib.ocelot_kv_plan.restype = ctypes.c_int32

_lib.ocelot_kv_frame_bytes.argtypes = [
    ctypes.POINTER(OcelotKvPlanC),
    ctypes.c_uint32,
    ctypes.c_uint32,
    ctypes.c_uint32,
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_kv_frame_bytes.restype = ctypes.c_int32

_lib.ocelot_kv_wire_header_decode.argtypes = [
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(OcelotKvWireHeaderC),
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_kv_wire_header_decode.restype = ctypes.c_int32

_lib.ocelot_kv_encoder_init.argtypes = [
    ctypes.POINTER(OcelotKvConfigC),
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(OcelotExecC),
    ctypes.POINTER(ctypes.c_void_p),
]
_lib.ocelot_kv_encoder_init.restype = ctypes.c_int32

_lib.ocelot_kv_encoder_create.argtypes = [
    ctypes.POINTER(OcelotKvConfigC),
    ctypes.POINTER(OcelotAllocatorC),
    ctypes.POINTER(OcelotExecC),
    ctypes.POINTER(ctypes.c_void_p),
]
_lib.ocelot_kv_encoder_create.restype = ctypes.c_int32

_lib.ocelot_kv_encoder_destroy.argtypes = [ctypes.c_void_p]
_lib.ocelot_kv_encoder_destroy.restype = None

_lib.ocelot_kv_encoder_reset.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(OcelotKvConfigC),
    ctypes.POINTER(OcelotExecC),
    ctypes.c_uint32,
]
_lib.ocelot_kv_encoder_reset.restype = ctypes.c_int32

_lib.ocelot_kv_encoder_ingest_batch.argtypes = [ctypes.c_void_p, ctypes.POINTER(OcelotKvBatchC)]
_lib.ocelot_kv_encoder_ingest_batch.restype = ctypes.c_int32

_lib.ocelot_kv_encoder_upsert.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_uint32,
    ctypes.c_int32,
]
_lib.ocelot_kv_encoder_upsert.restype = ctypes.c_int32

_lib.ocelot_kv_encoder_merge_partial.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
_lib.ocelot_kv_encoder_merge_partial.restype = ctypes.c_int32

_lib.ocelot_kv_encoder_commitment.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
_lib.ocelot_kv_encoder_commitment.restype = ctypes.c_int32

_lib.ocelot_kv_encoder_emit_cells.argtypes = [
    ctypes.c_void_p,
    ctypes.c_uint32,
    ctypes.c_uint32,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_kv_encoder_emit_cells.restype = ctypes.c_int32

_lib.ocelot_kv_decoder_init.argtypes = [
    ctypes.POINTER(OcelotKvConfigC),
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(OcelotExecC),
    ctypes.POINTER(ctypes.c_void_p),
]
_lib.ocelot_kv_decoder_init.restype = ctypes.c_int32

_lib.ocelot_kv_decoder_create.argtypes = [
    ctypes.POINTER(OcelotKvConfigC),
    ctypes.POINTER(OcelotAllocatorC),
    ctypes.POINTER(OcelotExecC),
    ctypes.POINTER(ctypes.c_void_p),
]
_lib.ocelot_kv_decoder_create.restype = ctypes.c_int32

_lib.ocelot_kv_decoder_destroy.argtypes = [ctypes.c_void_p]
_lib.ocelot_kv_decoder_destroy.restype = None

_lib.ocelot_kv_decoder_reset.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(OcelotKvConfigC),
    ctypes.POINTER(OcelotExecC),
    ctypes.c_uint32,
]
_lib.ocelot_kv_decoder_reset.restype = ctypes.c_int32

_lib.ocelot_kv_decoder_ingest_local_batch.argtypes = [ctypes.c_void_p, ctypes.POINTER(OcelotKvBatchC)]
_lib.ocelot_kv_decoder_ingest_local_batch.restype = ctypes.c_int32

_lib.ocelot_kv_decoder_ingest_frame.argtypes = [ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t]
_lib.ocelot_kv_decoder_ingest_frame.restype = ctypes.c_int32

_lib.ocelot_kv_decoder_poll.argtypes = [ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(OcelotProgressC)]
_lib.ocelot_kv_decoder_poll.restype = ctypes.c_int32

_lib.ocelot_kv_decoder_diff_view.argtypes = [ctypes.c_void_p, ctypes.POINTER(OcelotKvDiffViewC)]
_lib.ocelot_kv_decoder_diff_view.restype = ctypes.c_int32

# 9 ocelot_page_* exports
_lib.ocelot_page_plan.argtypes = [ctypes.POINTER(OcelotPageConfigC), ctypes.c_uint32, ctypes.POINTER(OcelotPagePlanC)]
_lib.ocelot_page_plan.restype = ctypes.c_int32

_lib.ocelot_page_sync_init.argtypes = [
    ctypes.POINTER(OcelotPageConfigC),
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(OcelotExecC),
    ctypes.POINTER(ctypes.c_void_p),
]
_lib.ocelot_page_sync_init.restype = ctypes.c_int32

_lib.ocelot_page_sync_create.argtypes = [
    ctypes.POINTER(OcelotPageConfigC),
    ctypes.POINTER(OcelotAllocatorC),
    ctypes.POINTER(OcelotExecC),
    ctypes.POINTER(ctypes.c_void_p),
]
_lib.ocelot_page_sync_create.restype = ctypes.c_int32

_lib.ocelot_page_sync_destroy.argtypes = [ctypes.c_void_p]
_lib.ocelot_page_sync_destroy.restype = None

_lib.ocelot_page_sync_reset.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(OcelotPageConfigC),
    ctypes.POINTER(OcelotExecC),
    ctypes.c_uint32,
]
_lib.ocelot_page_sync_reset.restype = ctypes.c_int32

_lib.ocelot_page_sync_ingest_pages.argtypes = [
    ctypes.c_void_p,
    ctypes.POINTER(ctypes.c_uint32),
    ctypes.c_void_p,
    ctypes.c_size_t,
    PAGE_LOOKUP_FN_TYPE,
    ctypes.c_void_p,
    ctypes.c_size_t,
]
_lib.ocelot_page_sync_ingest_pages.restype = ctypes.c_int32

_lib.ocelot_page_sync_emit_sketch.argtypes = [
    ctypes.c_void_p,
    ctypes.c_uint32,
    ctypes.c_uint32,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_page_sync_emit_sketch.restype = ctypes.c_int32

_lib.ocelot_page_sync_build_patch.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.POINTER(ctypes.c_size_t),
    ctypes.c_size_t,
    PAGE_LOOKUP_FN_TYPE,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
_lib.ocelot_page_sync_build_patch.restype = ctypes.c_int32

_lib.ocelot_page_sync_apply.argtypes = [
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    PAGE_LOOKUP_FN_TYPE,
    ctypes.c_void_p,
    ctypes.POINTER(OcelotPageResultC),
]
_lib.ocelot_page_sync_apply.restype = ctypes.c_int32

def fn_addr(fn_obj) -> int:
    addr = ctypes.cast(fn_obj, ctypes.c_void_p).value
    if not addr:
        raise RuntimeError(f"Null symbol address for {fn_obj}")
    return int(addr)


lib = _lib
lib_path = _LIB_PATH
