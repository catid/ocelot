//! Raw C99 FFI bindings to `libocelot` (`OCELOT_1.0`, exact 50 exports).

#![allow(non_camel_case_types, non_upper_case_globals)]

use core::ffi::{c_char, c_void};
use core::mem::{align_of, offset_of, size_of};

pub const OCELOT_VERSION_MAJOR: u32 = 1;
pub const OCELOT_VERSION_MINOR: u32 = 0;
pub const OCELOT_VERSION_PATCH: u32 = 0;
pub const OCELOT_API_VERSION: u32 = 1;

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
pub type ocelot_cell_kind_t = i32;
pub const OCELOT_CELL_PAIR3: ocelot_cell_kind_t = 0;
pub const OCELOT_CELL_SINGLETON: ocelot_cell_kind_t = 1;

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

pub const OCELOT_STREAM_FLAG_NO_S3_ESCAPE: u16 = 0x0001;
pub const OCELOT_STREAM_FLAG_PINSKETCH_D32: u16 = 0x0002;

pub const OCELOT_STREAM_WIRE_FLAG_S3_ESCAPE: u8 = 0x01;
pub const OCELOT_STREAM_WIRE_FLAG_PINSKETCH_D32: u8 = 0x02;
pub const OCELOT_STREAM_WIRE_FLAG_PRF_AES128_MMO: u8 = 0x04;
pub const OCELOT_STREAM_WIRE_FLAG_SCHED_SHIFT: u8 = 4;
pub const OCELOT_STREAM_WIRE_FLAGS_VALID_MASK: u8 = 0x37;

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
    pub cell_kind: u8,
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

extern "C" {
    // 1. Global Diagnostics & Alignment (4 exports)
    pub fn ocelot_api_version() -> u32;
    pub fn ocelot_status_string(status: ocelot_status_t) -> *const c_char;
    pub fn ocelot_active_isa(
        isa_override: ocelot_isa_t,
        isa_out: *mut ocelot_isa_t,
    ) -> ocelot_status_t;
    pub fn ocelot_workspace_alignment() -> usize;

    // 2. Algebraic Coded-Cell Streaming Engine (27 exports)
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
        cell_kind: ocelot_cell_kind_t,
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
}
