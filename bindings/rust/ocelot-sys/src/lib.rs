//! Raw C99 FFI bindings to `libocelot` (`OCELOT_1.0` + `OCELOT_1.0`, exact 61 exports).

#![allow(non_camel_case_types, non_upper_case_globals)]

use core::ffi::{c_char, c_void};

pub const OCELOT_VERSION_MAJOR: u32 = 1;
pub const OCELOT_VERSION_MINOR: u32 = 0;
pub const OCELOT_VERSION_PATCH: u32 = 0;
pub const OCELOT_API_VERSION: u32 = 1;

pub const OCELOT_STREAM_WIRE_MAGIC_ANCHOR: u32 = 0x314C_434F; // "OCL1" LE
pub const OCELOT_STREAM_WIRE_MAGIC_CONT: u32 = 0x434C_434F; // "OCLC" LE
pub const OCELOT_STREAM_WIRE_MAJOR: u8 = 1;
pub const OCELOT_STREAM_WIRE_MINOR: u8 = 0;
pub const OCELOT_STREAM_WIRE_HEADER_BYTES: usize = 48;
pub const OCELOT_STREAM_WIRE_CONT_HEADER_BYTES: usize = 16;
pub const OCELOT_WORKSPACE_ALIGNMENT: usize = 64;
pub const OCELOT_STREAM_PACKET0_CELLS: u32 = 16;
pub const OCELOT_STREAM_PINSKETCH_D32_CAPACITY: u32 = 32;
pub const OCELOT_STREAM_PINSKETCH_BYTES: usize = 256;
pub const OCELOT_CELL_END: u32 = 0xFFFF_FFFF;
pub const OCELOT_MAX_CELL: u32 = 0xFFFF_FFFE;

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

// Profiles (4-byte fixed width)
pub type ocelot_stream_profile_t = u32;
pub const OCELOT_STREAM_PROFILE_PAIR3_21B: ocelot_stream_profile_t = 0x01;
pub const OCELOT_STREAM_PROFILE_PAIR3_20B: ocelot_stream_profile_t = 0x02;
pub const OCELOT_STREAM_PROFILE_PAIR3_24B: ocelot_stream_profile_t = 0x03;
pub const OCELOT_STREAM_PROFILE_SINGLETON_13B: ocelot_stream_profile_t = 0x04;
pub const OCELOT_STREAM_PROFILE_SINGLETON_16B: ocelot_stream_profile_t = 0x05;
pub const OCELOT_STREAM_PROFILE_KEY128_24B: ocelot_stream_profile_t = 0x11;
pub const OCELOT_STREAM_PROFILE_KEY128_PAIR3: ocelot_stream_profile_t = 0x12;
pub const OCELOT_STREAM_PROFILE_KEY256_40B: ocelot_stream_profile_t = 0x21;
pub const OCELOT_STREAM_PROFILE_KEY256_PAIR3: ocelot_stream_profile_t = 0x22;

// Wire feature & schedule flags
pub const OCELOT_STREAM_FLAG_S3_ESCAPE: u32 = 0x01;
pub const OCELOT_STREAM_FLAG_PINSKETCH_D32: u32 = 0x02;
pub const OCELOT_STREAM_FLAG_PRF_AES128_MMO: u32 = 0x04;
pub const OCELOT_STREAM_FLAG_SCHED_SHIFT: u32 = 4;
pub const OCELOT_STREAM_FLAG_SCHED_MASK: u32 = 0x30;
pub const OCELOT_STREAM_SCHED_AUTO: u32 = 0x00;
pub const OCELOT_STREAM_SCHED_BETA_120: u32 = 0x10;
pub const OCELOT_STREAM_SCHED_BETA_162: u32 = 0x20;
pub const OCELOT_STREAM_SCHED_HARMONIC: u32 = 0x30;
pub const OCELOT_STREAM_WIRE_FLAGS_VALID_MASK: u32 = 0x37;

// ISA selector (4-byte fixed width)
pub type ocelot_isa_t = u32;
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

#[repr(C)]
pub struct ocelot_stream_encoder_t {
    _private: [u8; 0],
}

#[repr(C)]
pub struct ocelot_stream_decoder_t {
    _private: [u8; 0],
}

pub type ocelot_task_fn_t = Option<
    unsafe extern "C" fn(task_ctx: *mut c_void, thread_idx: u32, thread_count: u32),
>;

pub type ocelot_thread_fn_t = Option<
    unsafe extern "C" fn(
        pool_ctx: *mut c_void,
        num_threads: u32,
        task_fn: ocelot_task_fn_t,
        task_ctx: *mut c_void,
    ),
>;

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ocelot_stream_config_t {
    pub struct_bytes: u32,
    pub api_version: u32,
    pub profile: u32,
    pub flags: u32,
    pub isa_override: u32,
    pub key_bytes: u32,
    pub max_keys: u32,
    pub max_cells: u32,
    pub max_diff: u32,
    pub exporter_bytes: u32,
    pub commitment_bytes: u32,
    pub reserved: u32,
    pub session_id: [u8; 16],
    pub channel_exporter: [u8; 32],
    pub remote_commitment: [u8; 32],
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
    pub session_tag32: u32,
    pub cell_start: u32,
}

const _: () = {
    assert!(core::mem::size_of::<ocelot_status_t>() == 4);
    assert!(core::mem::size_of::<ocelot_stream_profile_t>() == 4);
    assert!(core::mem::size_of::<ocelot_isa_t>() == 4);
    assert!(core::mem::size_of::<ocelot_stream_config_t>() == 128);
    assert!(core::mem::size_of::<ocelot_stream_wire_header_t>() == 48);
    assert!(core::mem::size_of::<ocelot_stream_wire_cont_header_t>() == 16);
};

extern "C" {
    // 1. Version, Diagnostics & Configuration (5 exports)
    pub fn ocelot_api_version() -> u32;
    pub fn ocelot_status_string(status: ocelot_status_t) -> *const c_char;
    pub fn ocelot_active_isa(
        isa_override: ocelot_isa_t,
        isa_out: *mut ocelot_isa_t,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_config_init(
        config_out: *mut ocelot_stream_config_t,
        config_bytes: usize,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_recommended_max_diff(
        set_cardinality: u32,
        key_bytes: u32,
        profile: ocelot_stream_profile_t,
    ) -> u32;

    // 2. Checked Workspace Requirements (5 exports)
    pub fn ocelot_workspace_alignment() -> usize;
    pub fn ocelot_stream_encoder_workspace_bytes(
        config: *const ocelot_stream_config_t,
        bytes_out: *mut usize,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_encoder_mt_scratch_bytes(
        config: *const ocelot_stream_config_t,
        num_threads: u32,
        bytes_out: *mut usize,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_decoder_workspace_bytes(
        config: *const ocelot_stream_config_t,
        bytes_out: *mut usize,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_pinsketch_workspace_bytes(
        config: *const ocelot_stream_config_t,
        encoder_bytes_out: *mut usize,
        decoder_bytes_out: *mut usize,
    ) -> ocelot_status_t;

    // 3. StreamEncoder Construction, Live Maintenance & Frame Emission (9 exports)
    pub fn ocelot_stream_encoder_init(
        config: *const ocelot_stream_config_t,
        arena: *mut c_void,
        arena_bytes: usize,
        encoder_out: *mut *mut ocelot_stream_encoder_t,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_encoder_reset(
        encoder: *mut ocelot_stream_encoder_t,
        config: *const ocelot_stream_config_t,
        keep_keys: u32,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_encoder_ingest_batch(
        encoder: *mut ocelot_stream_encoder_t,
        keys: *const c_void,
        key_count: usize,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_encoder_ingest_batch_mt(
        encoder: *mut ocelot_stream_encoder_t,
        keys: *const c_void,
        key_count: usize,
        num_threads: u32,
        thread_fn: ocelot_thread_fn_t,
        pool_ctx: *mut c_void,
        mt_scratch: *mut c_void,
        mt_scratch_bytes: usize,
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
        dst_bytes: usize,
        written_out: *mut usize,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_encoder_emit_packet0(
        encoder: *mut ocelot_stream_encoder_t,
        dst: *mut c_void,
        dst_bytes: usize,
        written_out: *mut usize,
    ) -> ocelot_status_t;

    // 4. Streaming Resumable StreamDecoder & Verified Directional Extraction (9 exports)
    pub fn ocelot_stream_decoder_init(
        config: *const ocelot_stream_config_t,
        arena: *mut c_void,
        arena_bytes: usize,
        decoder_out: *mut *mut ocelot_stream_decoder_t,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_decoder_reset(
        decoder: *mut ocelot_stream_decoder_t,
        config: *const ocelot_stream_config_t,
        keep_keys: u32,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_decoder_ingest_local_batch(
        decoder: *mut ocelot_stream_decoder_t,
        keys: *const c_void,
        key_count: usize,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_decoder_ingest_remote_frame(
        decoder: *mut ocelot_stream_decoder_t,
        frame: *const c_void,
        frame_bytes: usize,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_decoder_try_packet0(decoder: *mut ocelot_stream_decoder_t) -> ocelot_status_t;
    pub fn ocelot_stream_decoder_step_peel(
        decoder: *mut ocelot_stream_decoder_t,
        pop_budget: u32,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_decoder_try_s3_escape(decoder: *mut ocelot_stream_decoder_t) -> ocelot_status_t;
    pub fn ocelot_stream_decoder_diff_counts(
        decoder: *const ocelot_stream_decoder_t,
        only_remote_count_out: *mut usize,
        only_local_count_out: *mut usize,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_decoder_extract_diff(
        decoder: *const ocelot_stream_decoder_t,
        only_remote: *mut c_void,
        remote_capacity: usize,
        only_local: *mut c_void,
        local_capacity: usize,
    ) -> ocelot_status_t;

    // 5. Wire Header Serialization & Frame Sizing (3 exports)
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
    pub fn ocelot_stream_frame_bytes_bound(
        profile: ocelot_stream_profile_t,
        flags: u32,
        cell_start: u32,
        cell_count: u32,
        bytes_out: *mut usize,
    ) -> ocelot_status_t;
}


// =========================================================================
// One-Way Rateless Coupled Haar & Grouped Sync (`ocelot_sync_*`, `OCSY` 1.0)
// =========================================================================

pub const OCELOT_SYNC_WIRE_MAGIC: u32 = 0x5953_434F; // "OCSY" LE
pub const OCELOT_SYNC_WIRE_MAJOR: u8 = 1;
pub const OCELOT_SYNC_WIRE_MINOR: u8 = 0;
pub const OCELOT_SYNC_WIRE_HEADER_BYTES: usize = 16;
pub const OCELOT_SYNC_VTC_BYTES: usize = 16;

pub const OCELOT_SYNC_MAX_DIFF: u32 = 100_000;
pub const OCELOT_SYNC_DEFAULT_MTU: u32 = 1408;
pub const OCELOT_SYNC_MIN_MTU: u32 = 96;
pub const OCELOT_SYNC_MAX_MTU: u32 = 8192;
pub const OCELOT_SYNC_MAX_THREADS: u32 = 8;

pub type ocelot_sync_profile_t = u32;
pub const OCELOT_SYNC_PROFILE_GOLD: ocelot_sync_profile_t = 1;

pub const OCELOT_SYNC_FLAG_G24: u32 = 0x0000_0002;
pub const OCELOT_SYNC_FLAG_BORROW_SORTED: u32 = 0x0000_0100;

pub const OCELOT_SYNC_WIRE_STATELESS: u8 = 0x01;
pub const OCELOT_SYNC_WIRE_G24: u8 = 0x02;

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
    pub struct_bytes: u32,
    pub api_version: u32,
    pub profile: u32,
    pub flags: u32,
    pub isa_override: u32,
    pub key_bytes: u32,
    pub max_keys: u32,
    pub max_diff: u32,
    pub exporter_bytes: u32,
    pub mtu_bytes: u32,
    pub session_id: [u8; 16],
    pub channel_exporter: [u8; 32],
    pub reserved: [u8; 40],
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
    assert!(core::mem::size_of::<ocelot_sync_config_t>() == 128);
    assert!(core::mem::size_of::<ocelot_sync_wire_header_t>() == 16);
    assert!(core::mem::offset_of!(ocelot_sync_config_t, struct_bytes) == 0);
    assert!(core::mem::offset_of!(ocelot_sync_config_t, api_version) == 4);
    assert!(core::mem::offset_of!(ocelot_sync_config_t, profile) == 8);
    assert!(core::mem::offset_of!(ocelot_sync_config_t, flags) == 12);
    assert!(core::mem::offset_of!(ocelot_sync_config_t, isa_override) == 16);
    assert!(core::mem::offset_of!(ocelot_sync_config_t, key_bytes) == 20);
    assert!(core::mem::offset_of!(ocelot_sync_config_t, max_keys) == 24);
    assert!(core::mem::offset_of!(ocelot_sync_config_t, max_diff) == 28);
    assert!(core::mem::offset_of!(ocelot_sync_config_t, exporter_bytes) == 32);
    assert!(core::mem::offset_of!(ocelot_sync_config_t, mtu_bytes) == 36);
    assert!(core::mem::offset_of!(ocelot_sync_config_t, session_id) == 40);
    assert!(core::mem::offset_of!(ocelot_sync_config_t, channel_exporter) == 56);
    assert!(core::mem::offset_of!(ocelot_sync_config_t, reserved) == 88);
    assert!(core::mem::offset_of!(ocelot_sync_wire_header_t, magic) == 0);
    assert!(core::mem::offset_of!(ocelot_sync_wire_header_t, version_major) == 4);
    assert!(core::mem::offset_of!(ocelot_sync_wire_header_t, version_minor) == 5);
    assert!(core::mem::offset_of!(ocelot_sync_wire_header_t, key_bytes) == 6);
    assert!(core::mem::offset_of!(ocelot_sync_wire_header_t, flags) == 7);
    assert!(core::mem::offset_of!(ocelot_sync_wire_header_t, session_tag32) == 8);
    assert!(core::mem::offset_of!(ocelot_sync_wire_header_t, frame_seq) == 12);
    assert!(core::mem::offset_of!(ocelot_sync_wire_header_t, bit_len) == 14);
};

extern "C" {
    // 22 Wave 2 ocelot_sync_* exports
    pub fn ocelot_sync_config_init(
        config_out: *mut ocelot_sync_config_t,
        config_bytes: usize,
    ) -> ocelot_status_t;
    pub fn ocelot_sync_encoder_workspace_bytes(
        config: *const ocelot_sync_config_t,
        bytes_out: *mut usize,
    ) -> ocelot_status_t;
    pub fn ocelot_sync_encoder_mt_scratch_bytes(
        config: *const ocelot_sync_config_t,
        num_threads: u32,
        bytes_out: *mut usize,
    ) -> ocelot_status_t;
    pub fn ocelot_sync_decoder_workspace_bytes(
        config: *const ocelot_sync_config_t,
        bytes_out: *mut usize,
    ) -> ocelot_status_t;
    pub fn ocelot_sync_decoder_mt_scratch_bytes(
        config: *const ocelot_sync_config_t,
        num_threads: u32,
        bytes_out: *mut usize,
    ) -> ocelot_status_t;
    pub fn ocelot_sync_frame_bytes_bound(
        config: *const ocelot_sync_config_t,
        bytes_out: *mut usize,
    ) -> ocelot_status_t;

    pub fn ocelot_sync_encoder_init(
        config: *const ocelot_sync_config_t,
        workspace: *mut c_void,
        workspace_bytes: usize,
        encoder_out: *mut *mut ocelot_sync_encoder_t,
    ) -> ocelot_status_t;
    pub fn ocelot_sync_encoder_reset(
        encoder: *mut ocelot_sync_encoder_t,
        config: *const ocelot_sync_config_t,
    ) -> ocelot_status_t;
    pub fn ocelot_sync_encoder_ingest_batch(
        encoder: *mut ocelot_sync_encoder_t,
        keys: *const c_void,
        key_count: usize,
    ) -> ocelot_status_t;
    pub fn ocelot_sync_encoder_ingest_batch_mt(
        encoder: *mut ocelot_sync_encoder_t,
        keys: *const c_void,
        key_count: usize,
        num_threads: u32,
        thread_fn: ocelot_thread_fn_t,
        pool_ctx: *mut c_void,
        scratch: *mut c_void,
        scratch_bytes: usize,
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
        decoder_out: *mut *mut ocelot_sync_decoder_t,
    ) -> ocelot_status_t;
    pub fn ocelot_sync_decoder_reset(
        decoder: *mut ocelot_sync_decoder_t,
        config: *const ocelot_sync_config_t,
    ) -> ocelot_status_t;
    pub fn ocelot_sync_decoder_ingest_local_batch(
        decoder: *mut ocelot_sync_decoder_t,
        keys: *const c_void,
        key_count: usize,
    ) -> ocelot_status_t;
    pub fn ocelot_sync_decoder_ingest_local_batch_mt(
        decoder: *mut ocelot_sync_decoder_t,
        keys: *const c_void,
        key_count: usize,
        num_threads: u32,
        thread_fn: ocelot_thread_fn_t,
        pool_ctx: *mut c_void,
        scratch: *mut c_void,
        scratch_bytes: usize,
    ) -> ocelot_status_t;
    pub fn ocelot_sync_decoder_ingest_frame(
        decoder: *mut ocelot_sync_decoder_t,
        frame: *const c_void,
        frame_bytes: usize,
    ) -> ocelot_status_t;
    pub fn ocelot_sync_decoder_decode(
        decoder: *mut ocelot_sync_decoder_t,
        sorted_local_keys: *const c_void,
        sorted_local_count: usize,
    ) -> ocelot_status_t;
    pub fn ocelot_sync_decoder_decode_mt(
        decoder: *mut ocelot_sync_decoder_t,
        sorted_local_keys: *const c_void,
        sorted_local_count: usize,
        num_threads: u32,
        thread_fn: ocelot_thread_fn_t,
        pool_ctx: *mut c_void,
        scratch: *mut c_void,
        scratch_bytes: usize,
    ) -> ocelot_status_t;
    pub fn ocelot_sync_decoder_diff_counts(
        decoder: *const ocelot_sync_decoder_t,
        remote_only_count: *mut usize,
        local_only_count: *mut usize,
    ) -> ocelot_status_t;
    pub fn ocelot_sync_decoder_extract_diff(
        decoder: *const ocelot_sync_decoder_t,
        remote_only_keys: *mut c_void,
        remote_only_capacity: usize,
        local_only_keys: *mut c_void,
        local_only_capacity: usize,
    ) -> ocelot_status_t;

    pub fn ocelot_sync_wire_header_decode(
        frame: *const c_void,
        frame_bytes: usize,
        header_out: *mut ocelot_sync_wire_header_t,
    ) -> ocelot_status_t;

    // Additive OCELOT_1.0 streaming transport, stateless MT receiver & peel-gate exports (8)
    pub fn ocelot_stream_burst_interleave32_frame(slot_idx: u32) -> u32;
    pub fn ocelot_stream_schedule_tx_frame(
        tx_slot: u32,
        anchor_dup_slot: u32,
        use_interleave32: u32,
    ) -> u32;
    pub fn ocelot_stream_decoder_has_anchor(decoder: *const ocelot_stream_decoder_t) -> u32;
    pub fn ocelot_stream_decoder_contiguous_prefix_cells(decoder: *const ocelot_stream_decoder_t) -> u32;
    pub fn ocelot_stream_decoder_mt_scratch_bytes(
        config: *const ocelot_stream_config_t,
        num_threads: u32,
        bytes_out: *mut usize,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_decoder_ingest_local_batch_mt(
        decoder: *mut ocelot_stream_decoder_t,
        keys: *const c_void,
        key_count: usize,
        num_threads: u32,
        thread_fn: ocelot_thread_fn_t,
        pool_ctx: *mut c_void,
        mt_scratch: *mut c_void,
        mt_scratch_bytes: usize,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_decoder_set_peel_gate(
        decoder: *mut ocelot_stream_decoder_t,
        threshold_x100: u32,
    ) -> ocelot_status_t;
    pub fn ocelot_stream_decoder_step_peel_gated(
        decoder: *mut ocelot_stream_decoder_t,
        pop_budget: u32,
        force_final_peel: u32,
    ) -> ocelot_status_t;
}
