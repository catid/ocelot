//! Raw C99 FFI bindings to `libocelot` (`OCELOT_2.0` / `OCELOT_2.1`, exact 80 exports).

#![allow(non_camel_case_types, non_upper_case_globals)]

use core::ffi::{c_char, c_void};
use core::mem::{align_of, offset_of, size_of};

pub const OCELOT_VERSION_MAJOR: u32 = 2;
pub const OCELOT_VERSION_MINOR: u32 = 1;
pub const OCELOT_VERSION_PATCH: u32 = 0;
pub const OCELOT_API_VERSION: u32 = 2;

pub const OCELOT_WORKSPACE_ALIGNMENT: usize = 64;

pub const OCELOT_STREAM_WIRE_MAGIC_ANCHOR: u32 = 0x314C_434F; // "OCL1" LE
pub const OCELOT_STREAM_WIRE_MAGIC_CONT: u32 = 0x434C_434F; // "OCLC" LE
pub const OCELOT_STREAM_WIRE_MAJOR: u8 = 1;
pub const OCELOT_STREAM_WIRE_MINOR: u8 = 0;
pub const OCELOT_STREAM_WIRE_HEADER_BYTES: usize = 48;
pub const OCELOT_STREAM_WIRE_CONT_HEADER_BYTES: usize = 20;
pub const OCELOT_STREAM_PACKET0_CELLS: u32 = 16;
pub const OCELOT_STREAM_PINSKETCH_D32_CAPACITY: u32 = 32;
pub const OCELOT_STREAM_PINSKETCH_BYTES: usize = 256;
pub const OCELOT_CELL_END: u32 = 0xFFFF_FFFF;
pub const OCELOT_MAX_CELL: u32 = 0xFFFF_FFFE;

pub const OCELOT_SYNC_WIRE_MAGIC: u32 = 0x5953_434F; // "OCSY" LE
pub const OCELOT_SYNC_WIRE_MAJOR: u8 = 1;
pub const OCELOT_SYNC_WIRE_MINOR: u8 = 0;
pub const OCELOT_SYNC_WIRE_HEADER_BYTES: usize = 16;
pub const OCELOT_SYNC_VTC_BYTES: usize = 16;
pub const OCELOT_SYNC_MAX_DIFF: u32 = 100_000;
pub const OCELOT_SYNC_DEFAULT_MTU: u16 = 1408;
pub const OCELOT_SYNC_MIN_MTU: u16 = 96;
pub const OCELOT_SYNC_MAX_MTU: u16 = 8192;
pub const OCELOT_SYNC_MAX_THREADS: u32 = 64;

// Status codes (4-byte fixed width)
pub type ocelot_status_t = i32;
pub const OCELOT_OK: ocelot_status_t = 0;
pub const OCELOT_NEED_MORE: ocelot_status_t = 1;
pub const OCELOT_INVALID_INPUT: ocelot_status_t = 2;
pub const OCELOT_INVALID_SIZE: ocelot_status_t = 3;
pub const OCELOT_UNSUPPORTED_VERSION: ocelot_status_t = 4;
pub const OCELOT_UNSUPPORTED_PROFILE: ocelot_status_t = 5;
pub const OCELOT_RESERVED_NONZERO: ocelot_status_t = 6;
pub const OCELOT_BUFFER_TOO_SMALL: ocelot_status_t = 7;
pub const OCELOT_UNALIGNED_ARENA: ocelot_status_t = 8;
pub const OCELOT_CAPACITY: ocelot_status_t = 9;
pub const OCELOT_DUPLICATE_KEY: ocelot_status_t = 10;
pub const OCELOT_MISSING_KEY: ocelot_status_t = 11;
pub const OCELOT_BAD_STATE: ocelot_status_t = 12;
pub const OCELOT_UNSUPPORTED_ISA: ocelot_status_t = 13;
pub const OCELOT_UNSUPPORTED_FLAGS: ocelot_status_t = 14;
pub const OCELOT_INCOMPLETE: ocelot_status_t = 15;
pub const OCELOT_CORRUPT: ocelot_status_t = 16;
pub const OCELOT_OUT_OF_ORDER: ocelot_status_t = 17;
pub const OCELOT_SESSION_MISMATCH: ocelot_status_t = 18;
pub const OCELOT_EXHAUSTED: ocelot_status_t = 19;
pub const OCELOT_MORE_WORK: ocelot_status_t = 20;
pub const OCELOT_STALLED: ocelot_status_t = 21;

// Progress kinds (4-byte fixed width)
pub type ocelot_progress_kind_t = i32;
pub const OCELOT_PROGRESS_NEED_INPUT: ocelot_progress_kind_t = 0;
pub const OCELOT_PROGRESS_MORE_WORK: ocelot_progress_kind_t = 1;
pub const OCELOT_PROGRESS_VERIFIED: ocelot_progress_kind_t = 2;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ocelot_progress_t {
    pub kind: ocelot_progress_kind_t,
    pub remote_count: usize,
    pub local_count: usize,
}

// ISA selector (4-byte fixed width)
pub type ocelot_isa_t = i32;
pub const OCELOT_ISA_AUTO: ocelot_isa_t = 0;
pub const OCELOT_ISA_SCALAR: ocelot_isa_t = 1;
pub const OCELOT_ISA_SSSE3: ocelot_isa_t = 2;
pub const OCELOT_ISA_AVX2: ocelot_isa_t = 3;
pub const OCELOT_ISA_AVX2_GFNI: ocelot_isa_t = 4;
pub const OCELOT_ISA_AVX512: ocelot_isa_t = 5;
pub const OCELOT_ISA_AVX512_GFNI_VAES: ocelot_isa_t = 6;
pub const OCELOT_ISA_NEON_V80: ocelot_isa_t = 7;
pub const OCELOT_ISA_NEON_PMULL: ocelot_isa_t = 8;
pub const OCELOT_ISA_WASM_SIMD128: ocelot_isa_t = 9;

pub type ocelot_task_fn_t =
    Option<unsafe extern "C" fn(task_ctx: *mut c_void, thread_idx: u32, num_threads: u32)>;
pub type ocelot_thread_fn_t = Option<
    unsafe extern "C" fn(
        pool_ctx: *mut c_void,
        num_threads: u32,
        task_fn: ocelot_task_fn_t,
        task_ctx: *mut c_void,
    ),
>;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ocelot_exec_t {
    pub num_threads: u32,
    pub thread_fn: ocelot_thread_fn_t,
    pub pool_ctx: *mut c_void,
    pub scratch: *mut c_void,
    pub scratch_bytes: usize,
}

pub type ocelot_alloc_fn_t =
    Option<unsafe extern "C" fn(ctx: *mut c_void, size: usize, align: usize) -> *mut c_void>;
pub type ocelot_free_fn_t = Option<unsafe extern "C" fn(ctx: *mut c_void, ptr: *mut c_void)>;

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ocelot_allocator_t {
    pub alloc: ocelot_alloc_fn_t,
    pub free: ocelot_free_fn_t,
    pub ctx: *mut c_void,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ocelot_keys_view_t {
    pub data: *const c_void,
    pub count: usize,
    pub key_bytes: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ocelot_diff_view_t {
    pub remote_only: ocelot_keys_view_t,
    pub local_only: ocelot_keys_view_t,
}

// Stream typed choices
pub type ocelot_count_width_t = i32;
pub const OCELOT_COUNT_PACKED8: ocelot_count_width_t = 0;
pub const OCELOT_COUNT_ALIGNED32: ocelot_count_width_t = 1;
pub const OCELOT_COUNT_PACKED8_TAG24: ocelot_count_width_t = 2;

pub type ocelot_schedule_t = i32;
pub const OCELOT_SCHED_AUTO: ocelot_schedule_t = 0;
pub const OCELOT_SCHED_BETA_120: ocelot_schedule_t = 1;
pub const OCELOT_SCHED_BETA_162: ocelot_schedule_t = 2;
pub const OCELOT_SCHED_HARMONIC: ocelot_schedule_t = 3;

pub type ocelot_prf_t = i32;
pub const OCELOT_PRF_AES128_MMO: ocelot_prf_t = 0;
pub const OCELOT_PRF_SIPHASH24: ocelot_prf_t = 1;

pub const OCELOT_STREAM_FLAG_PINSKETCH_D32: u16 = 0x0002;
pub const OCELOT_STREAM_FLAG_COMMITMENT: u16 = 0x0004;

pub const fn ocelot_stream_auto_max_cells(max_diff: u32, schedule: ocelot_schedule_t) -> u32 {
    let eff_d: u64 = if max_diff > 0 { max_diff as u64 } else { 64 };
    let raw: u64 = if schedule == OCELOT_SCHED_BETA_120 {
        (eff_d * 7).div_ceil(4) + 128
    } else {
        (eff_d * 27).div_ceil(20) + 64
    };
    if raw > 16_777_216 {
        16_777_216
    } else {
        raw as u32
    }
}

pub const OCELOT_STREAM_WIRE_FLAG_PINSKETCH_D32: u8 = 0x02;
pub const OCELOT_STREAM_WIRE_FLAG_PRF_AES128_MMO: u8 = 0x04;
pub const OCELOT_STREAM_WIRE_FLAG_SCHED_SHIFT: u8 = 4;
pub const OCELOT_STREAM_WIRE_FLAGS_VALID_MASK: u8 = 0x36;

#[repr(C)]
pub struct ocelot_stream_encoder_t {
    _private: [u8; 0],
}

#[repr(C)]
pub struct ocelot_stream_decoder_t {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ocelot_stream_config_t {
    pub key_bytes: u8,
    pub count_width: u8,
    pub schedule: u8,
    pub prf: u8,
    pub isa: u8,
    pub flags: u16,
    pub max_keys: u32,
    pub max_cells: u32,
    pub max_diff: u32,
    pub peel_gate_x100: u32,
    pub session_id: [u8; 16],
    pub exporter_32: *const u8,
    pub remote_commitment_32: *const u8,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ocelot_stream_plan_t {
    pub encoder_workspace_bytes: usize,
    pub decoder_workspace_bytes: usize,
    pub encoder_scratch_bytes: usize,
    pub decoder_scratch_bytes: usize,
    pub alignment: usize,
    pub packet0_frame_bytes: usize,
    pub wire_cell_bytes: u32,
    pub wire_profile: u8,
    pub wire_flags: u8,
    pub reserved_pad: u16,
    pub resolved_isa: ocelot_isa_t,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ocelot_stream_wire_header_t {
    pub magic: u32,
    pub version_major: u8,
    pub version_minor: u8,
    pub profile: u8,
    pub flags: u8,
    pub cell_start: u32,
    pub cell_count: u32,
    pub session_id: [u8; 16],
    pub vtc_sum128: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ocelot_stream_wire_cont_header_t {
    pub magic: u32,
    pub profile: u8,
    pub flags: u8,
    pub cell_count: u16,
    pub cell_start: u32,
    pub session_tag: [u8; 8],
}

// Sync typed choices
pub type ocelot_orientation_t = i32;
pub const OCELOT_ORIENT_MEMBER_INDEX: ocelot_orientation_t = 0;
pub const OCELOT_ORIENT_MOD4: ocelot_orientation_t = 1;

pub type ocelot_storage_t = i32;
pub const OCELOT_STORAGE_NONE: ocelot_storage_t = 0;
pub const OCELOT_STORAGE_OWNED_INDEX: ocelot_storage_t = 1;
pub const OCELOT_STORAGE_SORTED_VIEW: ocelot_storage_t = 2;

pub const OCELOT_SYNC_FLAG_PUBLIC_SESSION: u8 = 0x01;
pub const OCELOT_SYNC_WIRE_STATELESS: u8 = 0x01;
pub const OCELOT_SYNC_WIRE_G24: u8 = 0x02;
pub const OCELOT_SYNC_WIRE_MODE_MASK: u8 = 0x03;
pub const OCELOT_SYNC_WIRE_TIER_SHIFT: u8 = 2;

#[repr(C)]
pub struct ocelot_sync_encoder_t {
    _private: [u8; 0],
}

#[repr(C)]
pub struct ocelot_sync_decoder_t {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ocelot_sync_config_t {
    pub key_bytes: u8,
    pub orientation: u8,
    pub storage: u8,
    pub head_moments: u8,
    pub isa: u8,
    pub flags: u8,
    pub mtu_bytes: u16,
    pub max_keys: u32,
    pub max_diff: u32,
    pub session_id: [u8; 16],
    pub exporter_32: *const u8,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ocelot_sync_plan_t {
    pub encoder_workspace_bytes: usize,
    pub decoder_workspace_bytes: usize,
    pub encoder_scratch_bytes: usize,
    pub decoder_scratch_bytes: usize,
    pub alignment: usize,
    pub max_frame_bytes: usize,
    pub canonical_max_diff: u32,
    pub resolved_isa: ocelot_isa_t,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ocelot_sync_wire_header_t {
    pub magic: u32,
    pub version_major: u8,
    pub version_minor: u8,
    pub key_bytes: u8,
    pub flags: u8,
    pub session_tag32: u32,
    pub frame_seq: u16,
    pub bit_len: u16,
}

const _: () = {
    assert!(size_of::<ocelot_stream_wire_header_t>() == 48);
    assert!(size_of::<ocelot_stream_wire_cont_header_t>() == 20);
    assert!(size_of::<ocelot_sync_wire_header_t>() == 16);
    assert!(offset_of!(ocelot_sync_wire_header_t, session_tag32) == 8);
    assert!(offset_of!(ocelot_sync_wire_header_t, frame_seq) == 12);
    assert!(offset_of!(ocelot_sync_wire_header_t, bit_len) == 14);
    assert!(offset_of!(ocelot_stream_config_t, session_id) == 24);
    assert!(offset_of!(ocelot_stream_config_t, exporter_32) == 40);
    assert!(offset_of!(ocelot_sync_config_t, session_id) == 16);
    assert!(offset_of!(ocelot_sync_config_t, exporter_32) == 32);
    assert!(offset_of!(ocelot_stream_plan_t, packet0_frame_bytes) == 5 * size_of::<usize>());
    assert!(offset_of!(ocelot_stream_plan_t, wire_cell_bytes) == 6 * size_of::<usize>());
    assert!(offset_of!(ocelot_stream_plan_t, resolved_isa) == 6 * size_of::<usize>() + 8);
    assert!(
        size_of::<ocelot_stream_plan_t>()
            == (6 * size_of::<usize>() + 12).div_ceil(align_of::<usize>()) * align_of::<usize>()
    );
    assert!(size_of::<ocelot_sync_plan_t>() == 6 * size_of::<usize>() + 8);
};


// 4. Key-Value Map & Arbitrary-Multiplicity Multiset Engine (19 exports)
pub const OCELOT_KV_WIRE_MAGIC_ANCHOR: u32 = 0x564B_434F; // "OCKV" LE
pub const OCELOT_KV_WIRE_MAGIC_CONT: u32 = 0x434B_434F; // "OCKC" LE
pub const OCELOT_KV_WIRE_MAJOR: u8 = 2;
pub const OCELOT_KV_WIRE_MINOR: u8 = 0;
pub const OCELOT_KV_WIRE_HEADER_BYTES: usize = 48;
pub const OCELOT_KV_WIRE_CONT_HEADER_BYTES: usize = 20;
pub const OCELOT_KV_PACKET0_CELLS: u32 = 16;
pub const OCELOT_KV_MAX_INLINE_BYTES: u16 = 512;
pub const OCELOT_KV_DEFAULT_INLINE: u16 = 64;
pub const OCELOT_KV_MAX_DIFF: u32 = 1_000_000;

pub const OCELOT_KV_FLAG_NONE: u16 = 0x0000;
pub const OCELOT_KV_FLAG_PINSKETCH_D32: u16 = 0x0002;
pub const OCELOT_KV_FLAG_PUBLIC_SESSION: u16 = 0x0004;
pub const OCELOT_KV_FLAG_COMMITMENT: u16 = 0x0008;

pub type ocelot_kv_mode_t = i32;
pub const OCELOT_KV_MODE_MAP: ocelot_kv_mode_t = 0;
pub const OCELOT_KV_MODE_MULTISET: ocelot_kv_mode_t = 1;

pub type ocelot_kv_value_kind_t = i32;
pub const OCELOT_KV_VALUE_FIXED: ocelot_kv_value_kind_t = 0;
pub const OCELOT_KV_VALUE_VARLEN: ocelot_kv_value_kind_t = 1;

pub type ocelot_kv_diff_op_t = i32;
pub const OCELOT_KV_OP_INSERT: ocelot_kv_diff_op_t = 0;
pub const OCELOT_KV_OP_DELETE: ocelot_kv_diff_op_t = 1;
pub const OCELOT_KV_OP_MUTATE: ocelot_kv_diff_op_t = 2;
pub const OCELOT_KV_OP_INSERT_OVERSIZE: ocelot_kv_diff_op_t = 3;
pub const OCELOT_KV_OP_MUTATE_OVERSIZE: ocelot_kv_diff_op_t = 4;
pub const OCELOT_KV_OP_MULTISET_DELTA: ocelot_kv_diff_op_t = 5;

#[repr(C)]
pub struct ocelot_kv_encoder_t {
    _private: [u8; 0],
}

#[repr(C)]
pub struct ocelot_kv_decoder_t {
    _private: [u8; 0],
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ocelot_kv_config_t {
    pub key_bytes: u8,
    pub mode: u8,
    pub value_kind: u8,
    pub schedule: u8,
    pub prf: u8,
    pub isa: u8,
    pub value_slot_bytes: u16,
    pub flags: u16,
    pub reserved_u16: u16,
    pub max_records: u32,
    pub max_cells: u32,
    pub max_diff: u32,
    pub session_id: [u8; 16],
    pub exporter_32: *const u8,
    pub remote_commitment_32: *const u8,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ocelot_kv_plan_t {
    pub alignment: usize,
    pub encoder_arena_bytes: usize,
    pub decoder_arena_bytes: usize,
    pub mt_worker_scratch_bytes: usize,
    pub anchor_frame_bytes: usize,
    pub wire_cell_bytes: usize,
    pub resolved_max_cells: u32,
    pub resolved_key_bytes: u32,
    pub resolved_value_slot_bytes: u32,
    pub active_isa: ocelot_isa_t,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ocelot_kv_wire_header_t {
    pub magic: u32,
    pub version_major: u8,
    pub version_minor: u8,
    pub key_bytes: u8,
    pub mode_flags: u8,
    pub value_slot_bytes: u16,
    pub reserved_u16: u16,
    pub cell_start: u32,
    pub cell_count: u32,
    pub session_id: [u8; 16],
    pub vtc_sum128: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ocelot_kv_batch_t {
    pub keys: *const c_void,
    pub values: *const c_void,
    pub value_offsets: *const u32,
    pub value_lengths: *const u32,
    pub multiplicities: *const i32,
    pub count: usize,
    pub value_stride: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ocelot_kv_diff_entry_t {
    pub key_offset: u32,
    pub value_offset: u32,
    pub value_bytes: u32,
    pub delta_multiplicity: i32,
    pub local_index: u32,
    pub op: u8,
    pub reserved: [u8; 3],
    pub remote_digest128: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ocelot_kv_diff_view_t {
    pub entries: *const ocelot_kv_diff_entry_t,
    pub count: usize,
    pub key_arena: *const u8,
    pub key_stride: usize,
    pub value_arena: *const u8,
    pub value_arena_bytes: usize,
}

// 5. 4/8/16 KiB SQLite & B-Tree Page Delta-Sync Engine (9 exports)
pub const OCELOT_PAGE_WIRE_MAGIC_SKETCH: u32 = 0x4750_434F; // "OCPG" LE
pub const OCELOT_PAGE_WIRE_MAGIC_PATCH: u32 = 0x4450_434F; // "OCPD" LE
pub const OCELOT_PAGE_WIRE_MAJOR: u8 = 2;
pub const OCELOT_PAGE_WIRE_MINOR: u8 = 0;
pub const OCELOT_PAGE_SUBBLOCKS: u32 = 64;
pub const OCELOT_PAGE_TAGS_BYTES: usize = 96;
pub const OCELOT_PAGE_MAX_DIRTY_PAGES: u32 = 262_144;

pub const OCELOT_PAGE_FLAG_NONE: u8 = 0x00;
pub const OCELOT_PAGE_FLAG_PUBLIC_SESSION: u8 = 0x04;
pub const OCELOT_PAGE_FLAG_DIGEST_ONLY: u8 = 0x08;

pub type ocelot_page_mode_t = i32;
pub const OCELOT_PAGE_MODE_PATCH_1RTT: ocelot_page_mode_t = 0;
pub const OCELOT_PAGE_MODE_ONEWAY_0RTT: ocelot_page_mode_t = 1;

pub type ocelot_page_action_op_t = i32;
pub const OCELOT_PAGE_OP_HEALED: ocelot_page_action_op_t = 0;
pub const OCELOT_PAGE_OP_DELETE: ocelot_page_action_op_t = 1;
pub const OCELOT_PAGE_OP_NEEDS_FULL_FETCH: ocelot_page_action_op_t = 2;

#[repr(C)]
pub struct ocelot_page_sync_t {
    _private: [u8; 0],
}

pub type ocelot_page_lookup_fn_t = Option<
    unsafe extern "C" fn(
        ctx: *mut c_void,
        page_no: u32,
        page_ptr_out: *mut *const c_void,
    ) -> ocelot_status_t,
>;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ocelot_page_config_t {
    pub page_bytes: u16,
    pub mode: u8,
    pub subpage_correct_t: u8,
    pub schedule: u8,
    pub prf: u8,
    pub isa: u8,
    pub flags: u8,
    pub max_pages: u32,
    pub max_dirty_pages: u32,
    pub max_cells: u32,
    pub session_id: [u8; 16],
    pub reserved_u32: u32,
    pub exporter_32: *const u8,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ocelot_page_plan_t {
    pub alignment: usize,
    pub workspace_bytes: usize,
    pub mt_worker_scratch_bytes: usize,
    pub sketch_cell_bytes: usize,
    pub anchor_sketch_bytes: usize,
    pub max_patch_bytes: usize,
    pub resolved_page_bytes: u32,
    pub resolved_subblock_bytes: u32,
    pub resolved_correct_t: u32,
    pub resolved_max_cells: u32,
    pub active_isa: ocelot_isa_t,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ocelot_page_action_t {
    pub page_no: u32,
    pub healed_offset: u32,
    pub op: u8,
    pub dirty_subblocks: u8,
    pub collision_healed: u8,
    pub reserved0: u8,
    pub target_digest128: [u8; 16],
}

#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct ocelot_page_result_t {
    pub actions: *const ocelot_page_action_t,
    pub action_count: usize,
    pub healed_pages: *const u8,
    pub healed_count: usize,
    pub deleted_count: usize,
    pub needs_full_fetch: *const ocelot_page_action_t,
    pub needs_full_fetch_count: usize,
}

const _: () = {
    assert!(size_of::<ocelot_kv_config_t>() == 40 + 2 * size_of::<*const u8>());
    assert!(size_of::<ocelot_kv_wire_header_t>() == 52);
    assert!(size_of::<ocelot_kv_batch_t>() == 5 * size_of::<*const c_void>() + 2 * size_of::<usize>());
    assert!(size_of::<ocelot_kv_diff_entry_t>() == 40);
    assert!(size_of::<ocelot_kv_diff_view_t>() == 6 * size_of::<usize>());
    assert!(size_of::<ocelot_page_config_t>() == 40 + size_of::<*const u8>());
    assert!(size_of::<ocelot_page_action_t>() == 28);
    assert!(size_of::<ocelot_page_result_t>() == 7 * size_of::<usize>());
};

extern "C" {
    // 1. Global Diagnostics & Alignment (4 exports)
    pub fn ocelot_api_version() -> u32;
    pub fn ocelot_status_string(status: ocelot_status_t) -> *const c_char;
    pub fn ocelot_active_isa(
        isa_override: ocelot_isa_t,
        isa_out: *mut ocelot_isa_t,
    ) -> ocelot_status_t;
    pub fn ocelot_workspace_alignment() -> usize;

    // 2. Algebraic Coded-Cell Streaming Engine (28 exports)
    pub fn ocelot_stream_plan(
        config: *const ocelot_stream_config_t,
        max_threads: u32,
        plan_out: *mut ocelot_stream_plan_t,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_frame_bytes(
        plan: *const ocelot_stream_plan_t,
        cell_start: u32,
        cell_count: u32,
        bytes_out: *mut usize,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_estimated_wire_crossover(
        set_cardinality: u32,
        key_bytes: u32,
    ) -> u32;
    pub fn ocelot_stream_wire_header_encode(
        header: *const ocelot_stream_wire_header_t,
        dst: *mut c_void,
        dst_bytes: usize,
        written_out: *mut usize,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_wire_header_decode(
        src: *const c_void,
        src_bytes: usize,
        header_out: *mut ocelot_stream_wire_header_t,
        header_bytes_out: *mut usize,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_burst_interleave32_frame(slot_idx: u32) -> u32;
    pub fn ocelot_stream_schedule_tx_frame(
        tx_slot: u32,
        anchor_dup_slot: u32,
        use_interleave32: u32,
    ) -> u32;

    pub fn ocelot_stream_encoder_init(
        config: *const ocelot_stream_config_t,
        workspace: *mut c_void,
        workspace_bytes: usize,
        exec: *const ocelot_exec_t,
        encoder_out: *mut *mut ocelot_stream_encoder_t,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_encoder_create(
        config: *const ocelot_stream_config_t,
        alloc: *const ocelot_allocator_t,
        exec: *const ocelot_exec_t,
        encoder_out: *mut *mut ocelot_stream_encoder_t,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_encoder_destroy(encoder: *mut ocelot_stream_encoder_t);
    pub fn ocelot_stream_encoder_reset(
        encoder: *mut ocelot_stream_encoder_t,
        config: *const ocelot_stream_config_t,
        exec: *const ocelot_exec_t,
        keep_keys: u32,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_encoder_ingest_batch(
        encoder: *mut ocelot_stream_encoder_t,
        keys: *const c_void,
        key_count: usize,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_encoder_add_key(
        encoder: *mut ocelot_stream_encoder_t,
        key: *const c_void,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_encoder_remove_key(
        encoder: *mut ocelot_stream_encoder_t,
        key: *const c_void,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_encoder_merge_partial(
        dst: *mut ocelot_stream_encoder_t,
        src: *const ocelot_stream_encoder_t,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_encoder_commitment(
        encoder: *const ocelot_stream_encoder_t,
        commitment_out: *mut u8,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_encoder_emit_cells(
        encoder: *mut ocelot_stream_encoder_t,
        cell_start: u32,
        cell_count: u32,
        dst: *mut c_void,
        dst_capacity: usize,
        written_out: *mut usize,
    ) -> ocelot_status_t;

    pub fn ocelot_stream_decoder_init(
        config: *const ocelot_stream_config_t,
        workspace: *mut c_void,
        workspace_bytes: usize,
        exec: *const ocelot_exec_t,
        decoder_out: *mut *mut ocelot_stream_decoder_t,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_decoder_create(
        config: *const ocelot_stream_config_t,
        alloc: *const ocelot_allocator_t,
        exec: *const ocelot_exec_t,
        decoder_out: *mut *mut ocelot_stream_decoder_t,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_decoder_destroy(decoder: *mut ocelot_stream_decoder_t);
    pub fn ocelot_stream_decoder_reset(
        decoder: *mut ocelot_stream_decoder_t,
        config: *const ocelot_stream_config_t,
        exec: *const ocelot_exec_t,
        keep_keys: u32,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_decoder_ingest_local_batch(
        decoder: *mut ocelot_stream_decoder_t,
        keys: *const c_void,
        key_count: usize,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_decoder_ingest_frame(
        decoder: *mut ocelot_stream_decoder_t,
        frame: *const c_void,
        frame_bytes: usize,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_decoder_has_anchor(decoder: *const ocelot_stream_decoder_t) -> u32;
    pub fn ocelot_stream_decoder_contiguous_prefix_cells(
        decoder: *const ocelot_stream_decoder_t,
    ) -> u32;
    pub fn ocelot_stream_decoder_poll(
        decoder: *mut ocelot_stream_decoder_t,
        work_budget: u32,
        force_attempt: u32,
        progress_out: *mut ocelot_progress_t,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_decoder_diff_view(
        decoder: *const ocelot_stream_decoder_t,
        view_out: *mut ocelot_diff_view_t,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_decoder_extract_diff(
        decoder: *const ocelot_stream_decoder_t,
        remote_only: *mut c_void,
        remote_capacity: usize,
        local_only: *mut c_void,
        local_capacity: usize,
        remote_count_out: *mut usize,
        local_count_out: *mut usize,
    ) -> ocelot_status_t;

    // 3. One-Way Rateless Coupled Haar & Grouped Sync Engine (19 exports)
    pub fn ocelot_sync_plan(
        config: *const ocelot_sync_config_t,
        max_threads: u32,
        plan_out: *mut ocelot_sync_plan_t,
    ) -> ocelot_status_t;
    pub fn ocelot_sync_wire_header_decode(
        frame: *const c_void,
        frame_bytes: usize,
        header_out: *mut ocelot_sync_wire_header_t,
    ) -> ocelot_status_t;

    pub fn ocelot_sync_encoder_init(
        config: *const ocelot_sync_config_t,
        workspace: *mut c_void,
        workspace_bytes: usize,
        exec: *const ocelot_exec_t,
        encoder_out: *mut *mut ocelot_sync_encoder_t,
    ) -> ocelot_status_t;
    pub fn ocelot_sync_encoder_create(
        config: *const ocelot_sync_config_t,
        alloc: *const ocelot_allocator_t,
        exec: *const ocelot_exec_t,
        encoder_out: *mut *mut ocelot_sync_encoder_t,
    ) -> ocelot_status_t;
    pub fn ocelot_sync_encoder_destroy(encoder: *mut ocelot_sync_encoder_t);
    pub fn ocelot_sync_encoder_reset(
        encoder: *mut ocelot_sync_encoder_t,
        config: *const ocelot_sync_config_t,
        exec: *const ocelot_exec_t,
    ) -> ocelot_status_t;
    pub fn ocelot_sync_encoder_ingest_batch(
        encoder: *mut ocelot_sync_encoder_t,
        keys: *const c_void,
        key_count: usize,
    ) -> ocelot_status_t;
    pub fn ocelot_sync_encoder_merge_partial(
        dst: *mut ocelot_sync_encoder_t,
        src: *const ocelot_sync_encoder_t,
    ) -> ocelot_status_t;
    pub fn ocelot_sync_encoder_emit_frame(
        encoder: *mut ocelot_sync_encoder_t,
        frame_out: *mut c_void,
        frame_capacity: usize,
        frame_bytes_out: *mut usize,
    ) -> ocelot_status_t;

    pub fn ocelot_sync_decoder_init(
        config: *const ocelot_sync_config_t,
        workspace: *mut c_void,
        workspace_bytes: usize,
        exec: *const ocelot_exec_t,
        decoder_out: *mut *mut ocelot_sync_decoder_t,
    ) -> ocelot_status_t;
    pub fn ocelot_sync_decoder_create(
        config: *const ocelot_sync_config_t,
        alloc: *const ocelot_allocator_t,
        exec: *const ocelot_exec_t,
        decoder_out: *mut *mut ocelot_sync_decoder_t,
    ) -> ocelot_status_t;
    pub fn ocelot_sync_decoder_destroy(decoder: *mut ocelot_sync_decoder_t);
    pub fn ocelot_sync_decoder_reset(
        decoder: *mut ocelot_sync_decoder_t,
        config: *const ocelot_sync_config_t,
        exec: *const ocelot_exec_t,
    ) -> ocelot_status_t;
    pub fn ocelot_sync_decoder_ingest_local_batch(
        decoder: *mut ocelot_sync_decoder_t,
        keys: *const c_void,
        key_count: usize,
    ) -> ocelot_status_t;
    pub fn ocelot_sync_decoder_set_sorted_local(
        decoder: *mut ocelot_sync_decoder_t,
        sorted_keys: *const c_void,
        key_count: usize,
    ) -> ocelot_status_t;
    pub fn ocelot_sync_decoder_ingest_frame(
        decoder: *mut ocelot_sync_decoder_t,
        frame: *const c_void,
        frame_bytes: usize,
    ) -> ocelot_status_t;
    pub fn ocelot_sync_decoder_poll(
        decoder: *mut ocelot_sync_decoder_t,
        progress_out: *mut ocelot_progress_t,
    ) -> ocelot_status_t;
    pub fn ocelot_sync_decoder_diff_view(
        decoder: *const ocelot_sync_decoder_t,
        view_out: *mut ocelot_diff_view_t,
    ) -> ocelot_status_t;
    pub fn ocelot_sync_decoder_extract_diff(
        decoder: *const ocelot_sync_decoder_t,
        remote_only: *mut c_void,
        remote_capacity: usize,
        local_only: *mut c_void,
        local_capacity: usize,
        remote_count_out: *mut usize,
        local_count_out: *mut usize,
    ) -> ocelot_status_t;

    // 4. Key-Value Map & Arbitrary-Multiplicity Multiset Engine (20 exports)
    pub fn ocelot_kv_plan(
        config: *const ocelot_kv_config_t,
        max_threads: u32,
        plan_out: *mut ocelot_kv_plan_t,
    ) -> ocelot_status_t;
    pub fn ocelot_kv_frame_bytes(
        plan: *const ocelot_kv_plan_t,
        use_pinsketch_d32: u32,
        cell_start: u32,
        cell_count: u32,
        bytes_out: *mut usize,
    ) -> ocelot_status_t;
    pub fn ocelot_kv_wire_header_decode(
        src: *const c_void,
        src_bytes: usize,
        header_out: *mut ocelot_kv_wire_header_t,
        header_bytes_out: *mut usize,
    ) -> ocelot_status_t;
    pub fn ocelot_kv_encoder_init(
        config: *const ocelot_kv_config_t,
        arena: *mut c_void,
        arena_bytes: usize,
        exec: *const ocelot_exec_t,
        encoder_out: *mut *mut ocelot_kv_encoder_t,
    ) -> ocelot_status_t;
    pub fn ocelot_kv_encoder_create(
        config: *const ocelot_kv_config_t,
        alloc: *const ocelot_allocator_t,
        exec: *const ocelot_exec_t,
        encoder_out: *mut *mut ocelot_kv_encoder_t,
    ) -> ocelot_status_t;
    pub fn ocelot_kv_encoder_destroy(encoder: *mut ocelot_kv_encoder_t);
    pub fn ocelot_kv_encoder_reset(
        encoder: *mut ocelot_kv_encoder_t,
        config: *const ocelot_kv_config_t,
        exec: *const ocelot_exec_t,
        keep_records: u32,
    ) -> ocelot_status_t;
    pub fn ocelot_kv_encoder_ingest_batch(
        encoder: *mut ocelot_kv_encoder_t,
        batch: *const ocelot_kv_batch_t,
    ) -> ocelot_status_t;
    pub fn ocelot_kv_encoder_upsert(
        encoder: *mut ocelot_kv_encoder_t,
        key: *const c_void,
        value: *const c_void,
        value_bytes: u32,
        multiplicity: i32,
    ) -> ocelot_status_t;
    pub fn ocelot_kv_encoder_merge_partial(
        dst: *mut ocelot_kv_encoder_t,
        src: *const ocelot_kv_encoder_t,
    ) -> ocelot_status_t;
    pub fn ocelot_kv_encoder_commitment(
        encoder: *const ocelot_kv_encoder_t,
        commitment_out: *mut u8,
    ) -> ocelot_status_t;
    pub fn ocelot_kv_encoder_emit_cells(
        encoder: *mut ocelot_kv_encoder_t,
        cell_start: u32,
        cell_count: u32,
        dst: *mut c_void,
        dst_bytes: usize,
        written_out: *mut usize,
    ) -> ocelot_status_t;
    pub fn ocelot_kv_decoder_init(
        config: *const ocelot_kv_config_t,
        arena: *mut c_void,
        arena_bytes: usize,
        exec: *const ocelot_exec_t,
        decoder_out: *mut *mut ocelot_kv_decoder_t,
    ) -> ocelot_status_t;
    pub fn ocelot_kv_decoder_create(
        config: *const ocelot_kv_config_t,
        alloc: *const ocelot_allocator_t,
        exec: *const ocelot_exec_t,
        decoder_out: *mut *mut ocelot_kv_decoder_t,
    ) -> ocelot_status_t;
    pub fn ocelot_kv_decoder_destroy(decoder: *mut ocelot_kv_decoder_t);
    pub fn ocelot_kv_decoder_reset(
        decoder: *mut ocelot_kv_decoder_t,
        config: *const ocelot_kv_config_t,
        exec: *const ocelot_exec_t,
        keep_records: u32,
    ) -> ocelot_status_t;
    pub fn ocelot_kv_decoder_ingest_local_batch(
        decoder: *mut ocelot_kv_decoder_t,
        batch: *const ocelot_kv_batch_t,
    ) -> ocelot_status_t;
    pub fn ocelot_kv_decoder_ingest_frame(
        decoder: *mut ocelot_kv_decoder_t,
        frame: *const c_void,
        frame_bytes: usize,
    ) -> ocelot_status_t;
    pub fn ocelot_kv_decoder_poll(
        decoder: *mut ocelot_kv_decoder_t,
        work_budget: u32,
        progress_out: *mut ocelot_progress_t,
    ) -> ocelot_status_t;
    pub fn ocelot_kv_decoder_diff_view(
        decoder: *const ocelot_kv_decoder_t,
        view_out: *mut ocelot_kv_diff_view_t,
    ) -> ocelot_status_t;

    // 5. 4/8/16 KiB SQLite & B-Tree Page Delta-Sync Engine (9 exports)
    pub fn ocelot_page_plan(
        config: *const ocelot_page_config_t,
        max_threads: u32,
        plan_out: *mut ocelot_page_plan_t,
    ) -> ocelot_status_t;
    pub fn ocelot_page_sync_init(
        config: *const ocelot_page_config_t,
        workspace: *mut c_void,
        workspace_bytes: usize,
        exec: *const ocelot_exec_t,
        sync_out: *mut *mut ocelot_page_sync_t,
    ) -> ocelot_status_t;
    pub fn ocelot_page_sync_create(
        config: *const ocelot_page_config_t,
        alloc: *const ocelot_allocator_t,
        exec: *const ocelot_exec_t,
        sync_out: *mut *mut ocelot_page_sync_t,
    ) -> ocelot_status_t;
    pub fn ocelot_page_sync_destroy(sync: *mut ocelot_page_sync_t);
    pub fn ocelot_page_sync_reset(
        sync: *mut ocelot_page_sync_t,
        config: *const ocelot_page_config_t,
        exec: *const ocelot_exec_t,
        keep_pages: u32,
    ) -> ocelot_status_t;
    pub fn ocelot_page_sync_ingest_pages(
        sync: *mut ocelot_page_sync_t,
        page_nos: *const u32,
        pages_contiguous: *const c_void,
        page_stride: usize,
        lookup_fn: ocelot_page_lookup_fn_t,
        lookup_ctx: *mut c_void,
        count: usize,
    ) -> ocelot_status_t;
    pub fn ocelot_page_sync_emit_sketch(
        sync: *mut ocelot_page_sync_t,
        cell_start: u32,
        cell_count: u32,
        dst: *mut c_void,
        dst_bytes: usize,
        written_out: *mut usize,
    ) -> ocelot_status_t;
    pub fn ocelot_page_sync_build_patch(
        primary_sync: *mut ocelot_page_sync_t,
        sketch_frames: *const c_void,
        frame_lengths: *const usize,
        frame_count: usize,
        primary_lookup_fn: ocelot_page_lookup_fn_t,
        primary_lookup_ctx: *mut c_void,
        patch_dst: *mut c_void,
        patch_dst_bytes: usize,
        patch_written_out: *mut usize,
    ) -> ocelot_status_t;
    pub fn ocelot_page_sync_apply(
        replica_sync: *mut ocelot_page_sync_t,
        wire_data: *const c_void,
        wire_bytes: usize,
        replica_lookup_fn: ocelot_page_lookup_fn_t,
        replica_lookup_ctx: *mut c_void,
        result_out: *mut ocelot_page_result_t,
    ) -> ocelot_status_t;
}
