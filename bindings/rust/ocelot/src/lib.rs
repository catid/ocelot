//! Safe, idiomatic Rust bindings for `catid/ocelot` (`OCELOT_2.0` / `OCELOT_2.1`, exact 80 exports).
//!
//! All workspaces are 64-byte aligned, owned by RAII [`StreamEncoder`], [`StreamDecoder`],
//! [`SyncEncoder`], [`SyncDecoder`], and [`MtScratch`] handles, and freed deterministically
//! on [`Drop`]. Handle types implement [`Send`] and intentionally do **not** implement [`Sync`]
//! because encoding and decoding mutate internal state.

#![deny(missing_docs)]

use core::ffi::{c_void, CStr};
use core::fmt;
use core::marker::PhantomData;
use core::ptr::NonNull;
use purrfec_ocelot_sys as sys;
use std::alloc::{alloc_zeroed, dealloc, Layout};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;

pub use sys::{
    OCELOT_API_VERSION, OCELOT_KV_DEFAULT_INLINE, OCELOT_KV_FLAG_COMMITMENT,
    OCELOT_KV_FLAG_NONE, OCELOT_KV_FLAG_PINSKETCH_D32, OCELOT_KV_FLAG_PUBLIC_SESSION,
    OCELOT_KV_MAX_DIFF, OCELOT_KV_MAX_INLINE_BYTES, OCELOT_KV_PACKET0_CELLS,
    OCELOT_KV_WIRE_CONT_HEADER_BYTES, OCELOT_KV_WIRE_HEADER_BYTES,
    OCELOT_KV_WIRE_MAGIC_ANCHOR, OCELOT_KV_WIRE_MAGIC_CONT, OCELOT_KV_WIRE_MAJOR,
    OCELOT_KV_WIRE_MINOR, OCELOT_PAGE_FLAG_DIGEST_ONLY, OCELOT_PAGE_FLAG_NONE,
    OCELOT_PAGE_FLAG_PUBLIC_SESSION, OCELOT_PAGE_MAX_DIRTY_PAGES, OCELOT_PAGE_SUBBLOCKS,
    OCELOT_PAGE_TAGS_BYTES, OCELOT_PAGE_WIRE_MAGIC_PATCH, OCELOT_PAGE_WIRE_MAGIC_SKETCH,
    OCELOT_PAGE_WIRE_MAJOR, OCELOT_PAGE_WIRE_MINOR, OCELOT_STREAM_FLAG_COMMITMENT,
    OCELOT_STREAM_FLAG_PINSKETCH_D32, OCELOT_STREAM_PACKET0_CELLS,
    OCELOT_STREAM_PINSKETCH_BYTES, OCELOT_STREAM_PINSKETCH_D32_CAPACITY,
    OCELOT_STREAM_WIRE_CONT_HEADER_BYTES, OCELOT_STREAM_WIRE_FLAG_PINSKETCH_D32,
    OCELOT_STREAM_WIRE_FLAG_PRF_AES128_MMO, OCELOT_STREAM_WIRE_HEADER_BYTES,
    OCELOT_STREAM_WIRE_MAGIC_ANCHOR, OCELOT_STREAM_WIRE_MAGIC_CONT, OCELOT_SYNC_DEFAULT_MTU,
    OCELOT_SYNC_FLAG_PUBLIC_SESSION, OCELOT_SYNC_MAX_DIFF, OCELOT_SYNC_MAX_MTU,
    OCELOT_SYNC_MAX_THREADS, OCELOT_SYNC_MIN_MTU, OCELOT_SYNC_VTC_BYTES, OCELOT_SYNC_WIRE_G24,
    OCELOT_SYNC_WIRE_HEADER_BYTES, OCELOT_SYNC_WIRE_MAGIC, OCELOT_SYNC_WIRE_MAJOR,
    OCELOT_SYNC_WIRE_MINOR, OCELOT_SYNC_WIRE_MODE_MASK, OCELOT_SYNC_WIRE_STATELESS,
    OCELOT_SYNC_WIRE_TIER_SHIFT, OCELOT_VERSION_MAJOR, OCELOT_VERSION_MINOR,
    OCELOT_VERSION_PATCH, OCELOT_WORKSPACE_ALIGNMENT,
};

/// Schedule-aware default coded-cell capacity resolved when `StreamConfig.max_cells == 0`.
pub const fn stream_auto_max_cells(max_diff: u32, schedule: Schedule) -> u32 {
    sys::ocelot_stream_auto_max_cells(max_diff, schedule as sys::ocelot_schedule_t)
}

/// Runtime ISA dispatch backend selector.
#[repr(i32)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Isa {
    /// Automatic CPUID / HWCAP feature-detection dispatch.
    #[default]
    Auto = sys::OCELOT_ISA_AUTO,
    /// Pure scalar baseline kernel.
    Scalar = sys::OCELOT_ISA_SCALAR,
    /// x86-64 SSSE3 (+ runtime PCLMULQDQ dispatch).
    Ssse3 = sys::OCELOT_ISA_SSSE3,
    /// x86-64 AVX2 + PCLMULQDQ + AES-NI.
    Avx2 = sys::OCELOT_ISA_AVX2,
    /// x86-64 AVX2 + GFNI + VPCLMULQDQ + VAES.
    Avx2Gfni = sys::OCELOT_ISA_AVX2_GFNI,
    /// x86-64 AVX-512F/BW/VL/DQ + VPCLMULQDQ.
    Avx512 = sys::OCELOT_ISA_AVX512,
    /// x86-64 AVX-512 + GFNI + VAES + VPCLMULQDQ.
    Avx512GfniVaes = sys::OCELOT_ISA_AVX512_GFNI_VAES,
    /// Baseline ARMv8.0-A AdvSIMD NEON (`+simd+nocrypto`).
    NeonV80 = sys::OCELOT_ISA_NEON_V80,
    /// ARMv8 Crypto (`FEAT_PMULL + FEAT_AES`).
    NeonPmull = sys::OCELOT_ISA_NEON_PMULL,
    /// WebAssembly SIMD128.
    WasmSimd128 = sys::OCELOT_ISA_WASM_SIMD128,
}

impl Isa {
    fn from_raw(raw: sys::ocelot_isa_t) -> Self {
        match raw {
            sys::OCELOT_ISA_SCALAR => Self::Scalar,
            sys::OCELOT_ISA_SSSE3 => Self::Ssse3,
            sys::OCELOT_ISA_AVX2 => Self::Avx2,
            sys::OCELOT_ISA_AVX2_GFNI => Self::Avx2Gfni,
            sys::OCELOT_ISA_AVX512 => Self::Avx512,
            sys::OCELOT_ISA_AVX512_GFNI_VAES => Self::Avx512GfniVaes,
            sys::OCELOT_ISA_NEON_V80 => Self::NeonV80,
            sys::OCELOT_ISA_NEON_PMULL => Self::NeonPmull,
            sys::OCELOT_ISA_WASM_SIMD128 => Self::WasmSimd128,
            _ => Self::Auto,
        }
    }
}

/// Streaming wire cell count/tag packing width.
#[repr(i32)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CountWidth {
    /// Compact 8-bit signed count (`21B` on 4B/8B, `37B` on 16B, `69B` on 32B `PAIR3` cells).
    #[default]
    Packed8 = sys::OCELOT_COUNT_PACKED8,
    /// 32-bit aligned signed count (`24B` `PAIR3` wire cell on 4B/8B keys).
    Aligned32 = sys::OCELOT_COUNT_ALIGNED32,
    /// Compact 20 B `PAIR3` wire cell with 24-bit tag and 8-bit count (`4B`/`8B` keys).
    Packed8Tag24 = sys::OCELOT_COUNT_PACKED8_TAG24,
}

/// Streaming skip-sampler degree schedule.
#[repr(i32)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Schedule {
    /// Automatic default (`Beta = 1.50` for `Pair3`, `Beta = 1.62` for `Singleton`).
    #[default]
    Auto = sys::OCELOT_SCHED_AUTO,
    /// Asymptotic `PAIR3` `Beta = 1.20` Q24 schedule.
    Beta120 = sys::OCELOT_SCHED_BETA_120,
    /// Finite-stabilized `Beta = 1.62` Q24 schedule.
    Beta162 = sys::OCELOT_SCHED_BETA_162,
    /// Exact 128-bit integer `isqrt` harmonic `rho(k) = 2/(k+2)` schedule.
    Harmonic = sys::OCELOT_SCHED_HARMONIC,
}

/// Streaming keyed PRF family.
#[repr(i32)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Prf {
    /// 10-round FIPS-197 AES-128-MMO (default).
    #[default]
    Aes128Mmo = sys::OCELOT_PRF_AES128_MMO,
    /// Universal SipHash-2-4-128.
    SipHash24 = sys::OCELOT_PRF_SIPHASH24,
}

/// One-way rateless sync wire orientation mode.
#[repr(i32)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Orientation {
    /// Stateful receiver membership lookup (`Storage::OwnedIndex` or `Storage::SortedView`).
    #[default]
    MemberIndex = sys::OCELOT_ORIENT_MEMBER_INDEX,
    /// Wire carries 1-bit mod-4 counts (supports stateless `Storage::None` receivers).
    Mod4 = sys::OCELOT_ORIENT_MOD4,
}

/// One-way rateless sync local key-index storage mode.
#[repr(i32)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum Storage {
    /// No local key index (encoders and `Orientation::Mod4` stateless decoders).
    #[default]
    None = sys::OCELOT_STORAGE_NONE,
    /// Salted 32-shard SipHash-1-3 arena hash table (`max_keys > 0` required).
    OwnedIndex = sys::OCELOT_STORAGE_OWNED_INDEX,
    /// Immutable caller-owned sorted key slice bound once via [`SyncDecoder::set_sorted_local`].
    SortedView = sys::OCELOT_STORAGE_SORTED_VIEW,
}

/// Typed status / error code returned by `libocelot`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Error {
    code: sys::ocelot_status_t,
}

impl Error {
    /// Construct an [`Error`] from a raw `ocelot_status_t` code.
    pub const fn from_raw(code: sys::ocelot_status_t) -> Self {
        Self { code }
    }

    /// Raw C status code.
    pub const fn code(self) -> i32 {
        self.code
    }

    /// Returns `true` if more wire bytes or frames are required to finish decoding.
    pub const fn is_need_more(self) -> bool {
        self.code == sys::OCELOT_NEED_MORE || self.code == sys::OCELOT_INCOMPLETE
    }

    /// Human-readable static string from `ocelot_status_string`.
    pub fn as_str(self) -> &'static str {
        let ptr = unsafe { sys::ocelot_status_string(self.code) };
        if ptr.is_null() {
            return "OCELOT_UNKNOWN";
        }
        unsafe { CStr::from_ptr(ptr) }
            .to_str()
            .unwrap_or("OCELOT_UNKNOWN")
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({})", self.as_str(), self.code)
    }
}

impl std::error::Error for Error {}

/// Result type for Ocelot operations.
pub type Result<T> = core::result::Result<T, Error>;

#[inline]
fn check(st: sys::ocelot_status_t) -> Result<()> {
    if st == sys::OCELOT_OK {
        Ok(())
    } else {
        Err(Error { code: st })
    }
}

/// Unified incremental decoding progress shared across `StreamDecoder` and `SyncDecoder`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Progress {
    /// More coded cells or `OCSY` frames are required from the remote sender.
    NeedInput,
    ///Bounded work budget reached; call `poll` again to continue decoding.
    MoreWork,
    /// Reconciliation completed and cryptographically/VTC verified.
    Verified {
        /// Number of keys present only on the remote sender (`|A \ B|`).
        remote_count: usize,
        /// Number of keys present only on the local receiver (`|B \ A|`).
        local_count: usize,
    },
}

impl Progress {
    /// Returns `true` when reconciliation has completed and verified.
    pub const fn is_verified(self) -> bool {
        matches!(self, Self::Verified { .. })
    }

    fn from_raw(raw: sys::ocelot_progress_t) -> Self {
        match raw.kind {
            sys::OCELOT_PROGRESS_VERIFIED => Self::Verified {
                remote_count: raw.remote_count,
                local_count: raw.local_count,
            },
            sys::OCELOT_PROGRESS_MORE_WORK => Self::MoreWork,
            _ => Self::NeedInput,
        }
    }
}

/// Directional key counts `(remote_count, local_count)` returned by `extract_diff_into`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct DiffCounts {
    /// Number of keys present only on the remote peer (`|A \ B|`).
    pub remote_count: usize,
    /// Number of keys present only on the local peer (`|B \ A|`).
    pub local_count: usize,
}

/// Zero-copy view of sorted fixed-width keys inside a verified decoder arena.
#[derive(Clone, Copy, Debug)]
pub struct KeysView<'a> {
    bytes: &'a [u8],
    key_bytes: usize,
}

impl<'a> KeysView<'a> {
    /// Raw contiguous sorted key bytes (`count * key_bytes`).
    pub const fn as_bytes(&self) -> &'a [u8] {
        self.bytes
    }

    /// Fixed width of each key in bytes.
    pub const fn key_bytes(&self) -> usize {
        self.key_bytes
    }

    /// Number of keys in this directional slice.
    pub const fn count(&self) -> usize {
        if self.key_bytes == 0 {
            0
        } else {
            self.bytes.len() / self.key_bytes
        }
    }

    /// Returns `true` when `count() == 0`.
    pub const fn is_empty(&self) -> bool {
        self.bytes.is_empty()
    }

    /// Exact-size iterator yielding fixed-width `&'a [u8]` key slices in ascending unsigned bytewise order.
    pub fn iter(&self) -> core::slice::ChunksExact<'a, u8> {
        self.bytes.chunks_exact(self.key_bytes.max(1))
    }
}

/// Zero-copy directional reconciliation result borrowed directly from a verified decoder arena.
#[derive(Clone, Copy, Debug)]
pub struct DiffView<'a> {
    /// Ascending unsigned bytewise keys present only on the remote peer (`A \ B`).
    pub remote_only: KeysView<'a>,
    /// Ascending unsigned bytewise keys present only on the local peer (`B \ A`).
    pub local_only: KeysView<'a>,
}

impl<'a> DiffView<'a> {
    unsafe fn from_raw(raw: sys::ocelot_diff_view_t) -> Result<Self> {
        let r_kb = raw.remote_only.key_bytes as usize;
        let l_kb = raw.local_only.key_bytes as usize;
        let r_len = raw
            .remote_only
            .count
            .checked_mul(r_kb)
            .ok_or(Error::from_raw(sys::OCELOT_INVALID_SIZE))?;
        let l_len = raw
            .local_only
            .count
            .checked_mul(l_kb)
            .ok_or(Error::from_raw(sys::OCELOT_INVALID_SIZE))?;
        let r_slice = if r_len == 0 || raw.remote_only.data.is_null() {
            &[]
        } else {
            unsafe { core::slice::from_raw_parts(raw.remote_only.data.cast::<u8>(), r_len) }
        };
        let l_slice = if l_len == 0 || raw.local_only.data.is_null() {
            &[]
        } else {
            unsafe { core::slice::from_raw_parts(raw.local_only.data.cast::<u8>(), l_len) }
        };
        Ok(Self {
            remote_only: KeysView {
                bytes: r_slice,
                key_bytes: r_kb,
            },
            local_only: KeysView {
                bytes: l_slice,
                key_bytes: l_kb,
            },
        })
    }
}

/// Owned directional reconciliation difference `(A \ B, B \ A)` shared by both engines.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedDiff {
    /// Contiguous sorted keys present only on the remote peer (`A \ B`).
    pub only_remote: Vec<u8>,
    /// Contiguous sorted keys present only on the local peer (`B \ A`).
    pub only_local: Vec<u8>,
    key_bytes: usize,
}

impl VerifiedDiff {
    /// Fixed key width in bytes (`4`, `8`, `16`, or `32`).
    pub const fn key_bytes(&self) -> usize {
        self.key_bytes
    }

    /// Directional counts `(remote_count, local_count)`.
    pub fn counts(&self) -> DiffCounts {
        let kb = self.key_bytes.max(1);
        DiffCounts {
            remote_count: self.only_remote.len() / kb,
            local_count: self.only_local.len() / kb,
        }
    }

    /// Exact-size iterator over remote-only (`A \ B`) fixed-width key slices.
    pub fn remote_keys(&self) -> core::slice::ChunksExact<'_, u8> {
        self.only_remote.chunks_exact(self.key_bytes.max(1))
    }

    /// Exact-size iterator over local-only (`B \ A`) fixed-width key slices.
    pub fn local_keys(&self) -> core::slice::ChunksExact<'_, u8> {
        self.only_local.chunks_exact(self.key_bytes.max(1))
    }
}

/// Returns the compiled `OCELOT_API_VERSION` (`2`).
pub fn api_version() -> u32 {
    unsafe { sys::ocelot_api_version() }
}

/// Returns the required workspace alignment in bytes (`64`).
pub fn workspace_alignment() -> usize {
    unsafe { sys::ocelot_workspace_alignment() }
}

/// Resolves the active runtime ISA (or validates an explicit override).
pub fn active_isa(override_isa: Isa) -> Result<Isa> {
    let mut out: sys::ocelot_isa_t = 0;
    check(unsafe { sys::ocelot_active_isa(override_isa as sys::ocelot_isa_t, &mut out) })?;
    Ok(Isa::from_raw(out))
}

/// Analytic wire-vs-raw-transfer crossover difference threshold for `(set_cardinality, key_bytes)`.
pub fn stream_estimated_wire_crossover(
    set_cardinality: u32,
    key_bytes: u32,
) -> u32 {
    unsafe {
        sys::ocelot_stream_estimated_wire_crossover(
            set_cardinality,
            key_bytes,
        )
    }
}

/// 4x8 burst-aware frame bijection on slots `1..=32`.
pub fn stream_burst_interleave32_frame(slot_idx: u32) -> u32 {
    unsafe { sys::ocelot_stream_burst_interleave32_frame(slot_idx) }
}

/// Maps transmission slot `tx_slot` to a logical 16-cell frame index with optional spaced anchor retry.
pub fn stream_schedule_tx_frame(
    tx_slot: u32,
    anchor_dup_slot: u32,
    use_interleave32: bool,
) -> u32 {
    unsafe {
        sys::ocelot_stream_schedule_tx_frame(tx_slot, anchor_dup_slot, u32::from(use_interleave32))
    }
}

// =========================================================================
// 64-Byte Aligned Buffer & Persistent Per-Worker Condvar ThreadPool
// =========================================================================

/// Owned 64-byte-aligned zero-initialized buffer freed on `Drop`.
pub struct AlignedBuf {
    ptr: NonNull<u8>,
    layout: Layout,
    len: usize,
}

unsafe impl Send for AlignedBuf {}
unsafe impl Sync for AlignedBuf {}

impl AlignedBuf {
    /// Allocates a zero-initialized 64-byte-aligned buffer of `len` bytes.
    pub fn new_zeroed(len: usize) -> Result<Self> {
        let align = workspace_alignment();
        let cap = len.max(align);
        let layout = Layout::from_size_align(cap, align)
            .map_err(|_| Error::from_raw(sys::OCELOT_INVALID_SIZE))?;
        let raw = unsafe { alloc_zeroed(layout) };
        let ptr =
            NonNull::new(raw).ok_or_else(|| Error::from_raw(sys::OCELOT_BUFFER_TOO_SMALL))?;
        Ok(Self { ptr, layout, len })
    }

    /// Logical length in bytes.
    pub const fn len(&self) -> usize {
        self.len
    }

    /// Returns `true` when `len() == 0`.
    pub const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Allocated capacity in bytes (`>= 64`).
    pub const fn capacity(&self) -> usize {
        self.layout.size()
    }

    /// Zero-initialized shared byte slice `&[u8]`.
    pub fn as_slice(&self) -> &[u8] {
        if self.len == 0 {
            &[]
        } else {
            unsafe { core::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
        }
    }

    /// Zero-initialized mutable byte slice `&mut [u8]`.
    pub fn as_mut_slice(&mut self) -> &mut [u8] {
        if self.len == 0 {
            &mut []
        } else {
            unsafe { core::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
        }
    }

    /// Resizes the logical view, zero-initializing any newly exposed bytes.
    pub fn resize_zeroed(&mut self, new_len: usize) -> Result<()> {
        if new_len <= self.layout.size() {
            if new_len > self.len {
                unsafe {
                    core::ptr::write_bytes(self.ptr.as_ptr().add(self.len), 0, new_len - self.len);
                }
            }
            self.len = new_len;
            return Ok(());
        }
        let mut next = Self::new_zeroed(new_len)?;
        if self.len > 0 {
            next.as_mut_slice()[..self.len].copy_from_slice(self.as_slice());
        }
        *self = next;
        Ok(())
    }

    fn as_mut_void(&mut self) -> *mut c_void {
        self.ptr.as_ptr().cast::<c_void>()
    }
}

impl Drop for AlignedBuf {
    fn drop(&mut self) {
        unsafe { dealloc(self.ptr.as_ptr(), self.layout) };
    }
}

static TOTAL_MT_DISPATCHES: AtomicU64 = AtomicU64::new(0);
static TOTAL_WORKER_WAKEUPS: AtomicU64 = AtomicU64::new(0);

/// Diagnostic counter: total multi-worker dispatches executed across [`ThreadPool`] instances.
#[doc(hidden)]
pub fn total_mt_dispatches() -> u64 {
    TOTAL_MT_DISPATCHES.load(Ordering::Relaxed)
}

/// Diagnostic counter: total auxiliary worker condvar wakeups across [`ThreadPool`] instances.
#[doc(hidden)]
pub fn total_worker_wakeups() -> u64 {
    TOTAL_WORKER_WAKEUPS.load(Ordering::Relaxed)
}

struct PoolState {
    worker_gens: Box<[u64]>,
    stop: bool,
    task_fn: sys::ocelot_task_fn_t,
    task_ctx: usize,
    active_threads: u32,
    pending: usize,
}

static EMPTY_FRAME_SENTINEL: [u8; 1] = [0u8];

struct PoolShared {
    submit_mu: Mutex<()>,
    mu: Mutex<PoolState>,
    worker_cvs: Box<[Condvar]>,
    done_cv: Condvar,
    worker_wakeups: AtomicU64,
    dispatches: AtomicU64,
}

struct PoolInner {
    owner_pid: u32,
    max_threads: u32,
    shared: Arc<PoolShared>,
    workers: Vec<JoinHandle<()>>,
}

impl PoolInner {
    fn new_impl(max_threads: u32, fail_at_tid: Option<u32>) -> Result<Self> {
        if max_threads == 0 || max_threads > sys::OCELOT_SYNC_MAX_THREADS {
            return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
        }
        let aux = (max_threads - 1) as usize;
        let worker_cvs: Box<[Condvar]> = (0..aux).map(|_| Condvar::new()).collect();
        let shared = Arc::new(PoolShared {
            submit_mu: Mutex::new(()),
            mu: Mutex::new(PoolState {
                worker_gens: vec![0u64; aux].into_boxed_slice(),
                stop: false,
                task_fn: None,
                task_ctx: 0,
                active_threads: 0,
                pending: 0,
            }),
            worker_cvs,
            done_cv: Condvar::new(),
            worker_wakeups: AtomicU64::new(0),
            dispatches: AtomicU64::new(0),
        });
        let mut workers = Vec::with_capacity(aux);
        for tid in 1..max_threads {
            let widx = (tid - 1) as usize;
            if fail_at_tid == Some(tid) {
                Self::teardown_partial(&shared, &mut workers);
                return Err(Error::from_raw(sys::OCELOT_CAPACITY));
            }
            let s = Arc::clone(&shared);
            let res = std::thread::Builder::new().spawn(move || {
                let mut seen_gen = 0u64;
                loop {
                    let (task_fn, task_ctx, n_thr) = {
                        let mut st = match s.mu.lock() {
                            Ok(g) => g,
                            Err(e) => e.into_inner(),
                        };
                        while !st.stop && st.worker_gens[widx] == seen_gen {
                            st = match s.worker_cvs[widx].wait(st) {
                                Ok(g) => g,
                                Err(e) => e.into_inner(),
                            };
                        }
                        if st.stop {
                            return;
                        }
                        seen_gen = st.worker_gens[widx];
                        TOTAL_WORKER_WAKEUPS.fetch_add(1, Ordering::Relaxed);
                        s.worker_wakeups.fetch_add(1, Ordering::Relaxed);
                        (st.task_fn, st.task_ctx, st.active_threads)
                    };

                    if let Some(f) = task_fn {
                        let _ = catch_unwind(AssertUnwindSafe(|| {
                            unsafe { f(task_ctx as *mut c_void, tid, n_thr) };
                        }));
                    }

                    let mut st = match s.mu.lock() {
                        Ok(g) => g,
                        Err(e) => e.into_inner(),
                    };
                    st.pending = st.pending.saturating_sub(1);
                    if st.pending == 0 {
                        s.done_cv.notify_one();
                    }
                }
            });
            match res {
                Ok(h) => workers.push(h),
                Err(_) => {
                    Self::teardown_partial(&shared, &mut workers);
                    return Err(Error::from_raw(sys::OCELOT_CAPACITY));
                }
            }
        }
        Ok(Self {
            owner_pid: std::process::id(),
            max_threads,
            shared,
            workers,
        })
    }

    fn teardown_partial(shared: &Arc<PoolShared>, workers: &mut Vec<JoinHandle<()>>) {
        {
            let mut st = match shared.mu.lock() {
                Ok(g) => g,
                Err(e) => e.into_inner(),
            };
            st.stop = true;
            for cv in shared.worker_cvs.iter() {
                cv.notify_one();
            }
        }
        for h in workers.drain(..) {
            let _ = h.join();
        }
    }

    fn dispatch(&self, n_threads: u32, task_fn: sys::ocelot_task_fn_t, task_ctx: *mut c_void) {
        let Some(f) = task_fn else {
            return;
        };
        if n_threads <= 1
            || self.owner_pid != std::process::id()
            || self.workers.len() < (n_threads - 1) as usize
        {
            for tid in 0..n_threads {
                let _ = catch_unwind(AssertUnwindSafe(|| {
                    unsafe { f(task_ctx, tid, n_threads) };
                }));
            }
            return;
        }

        let _submit_guard = match self.shared.submit_mu.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        let active_aux = (n_threads - 1) as usize;
        {
            let mut st = match self.shared.mu.lock() {
                Ok(g) => g,
                Err(e) => e.into_inner(),
            };
            st.task_fn = Some(f);
            st.task_ctx = task_ctx as usize;
            st.active_threads = n_threads;
            st.pending = active_aux;
            for w in 0..active_aux {
                st.worker_gens[w] = st.worker_gens[w].wrapping_add(1);
            }
            TOTAL_MT_DISPATCHES.fetch_add(1, Ordering::Relaxed);
        self.shared.dispatches.fetch_add(1, Ordering::Relaxed);
            // Wake strictly the `n_threads - 1` active auxiliary workers (never idle workers >= active_aux)
            for w in 0..active_aux {
                self.shared.worker_cvs[w].notify_one();
            }
        }

        let _ = catch_unwind(AssertUnwindSafe(|| {
            unsafe { f(task_ctx, 0, n_threads) };
        }));

        let mut st = match self.shared.mu.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        while st.pending > 0 {
            st = match self.shared.done_cv.wait(st) {
                Ok(g) => g,
                Err(e) => e.into_inner(),
            };
        }
        st.task_fn = None;
        st.task_ctx = 0;
        st.active_threads = 0;
    }
}

impl Drop for PoolInner {
    fn drop(&mut self) {
        if self.workers.is_empty() {
            return;
        }
        if self.owner_pid != std::process::id() {
            core::mem::forget(core::mem::take(&mut self.workers));
            return;
        }
        PoolInner::teardown_partial(&self.shared, &mut self.workers);
    }
}

unsafe extern "C" fn pool_runner_trampoline(
    pool_ctx: *mut c_void,
    n_threads: u32,
    task_fn: sys::ocelot_task_fn_t,
    task_ctx: *mut c_void,
) {
    let _ = catch_unwind(AssertUnwindSafe(|| {
        if pool_ctx.is_null() {
            if let Some(f) = task_fn {
                for tid in 0..n_threads {
                    unsafe { f(task_ctx, tid, n_threads) };
                }
            }
            return;
        }
        let pool = unsafe { &*(pool_ctx as *const PoolInner) };
        pool.dispatch(n_threads, task_fn, task_ctx);
    }));
}

/// Pre-spawned persistent worker thread pool failing closed with `OCELOT_CAPACITY` on spawn failure
/// and waking strictly `n_threads - 1` worker slots per parallel job.
#[derive(Clone)]
pub struct ThreadPool {
    inner: Arc<PoolInner>,
}

impl ThreadPool {
    /// Spawns `max_threads - 1` persistent auxiliary workers (`max_threads` in `1..=64`).
    pub fn new(max_threads: u32) -> Result<Self> {
        Ok(Self {
            inner: Arc::new(PoolInner::new_impl(max_threads, None)?),
        })
    }

    /// Deterministic failure-injection constructor for verifying fail-closed `OCELOT_CAPACITY` teardown.
    #[doc(hidden)]
    pub fn __new_with_fail_at(max_threads: u32, fail_tid: u32) -> Result<Self> {
        Ok(Self {
            inner: Arc::new(PoolInner::new_impl(max_threads, Some(fail_tid))?),
        })
    }

    /// Maximum thread count (`1..=64`) supported by this pool.
    pub fn max_threads(&self) -> u32 {
        self.inner.max_threads
    }

    /// Diagnostic counter: auxiliary worker condvar wakeups executed on this pool.
    #[doc(hidden)]
    pub fn worker_wakeups(&self) -> u64 {
        self.inner.shared.worker_wakeups.load(Ordering::Relaxed)
    }

    /// Diagnostic counter: multi-worker dispatches executed on this pool.
    #[doc(hidden)]
    pub fn dispatches(&self) -> u64 {
        self.inner.shared.dispatches.load(Ordering::Relaxed)
    }
}

/// Reusable 64-byte-aligned multi-threaded scratch arena paired with a [`ThreadPool`].
pub struct MtScratch {
    arena: AlignedBuf,
    pool: ThreadPool,
}

impl MtScratch {
    /// Allocates MT scratch and a persistent worker pool for `StreamEncoder`.
    pub fn new_stream_encoder(config: &StreamConfig, max_threads: u32) -> Result<Self> {
        if max_threads == 0 || max_threads > sys::OCELOT_SYNC_MAX_THREADS {
            return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
        }
        let plan = config.plan(max_threads)?;
        Self::from_bytes(plan.encoder_scratch_bytes(), max_threads)
    }

    /// Allocates MT scratch and a persistent worker pool for `StreamDecoder`.
    pub fn new_stream_decoder(config: &StreamConfig, max_threads: u32) -> Result<Self> {
        if max_threads == 0 || max_threads > sys::OCELOT_SYNC_MAX_THREADS {
            return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
        }
        let plan = config.plan(max_threads)?;
        Self::from_bytes(plan.decoder_scratch_bytes(), max_threads)
    }

    /// Allocates MT scratch and a persistent worker pool for `SyncEncoder`.
    pub fn new_sync_encoder(config: &SyncConfig, max_threads: u32) -> Result<Self> {
        if max_threads == 0 || max_threads > sys::OCELOT_SYNC_MAX_THREADS {
            return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
        }
        let plan = config.plan(max_threads)?;
        Self::from_bytes(plan.encoder_scratch_bytes(), max_threads)
    }

    /// Allocates MT scratch and a persistent worker pool for `SyncDecoder`.
    pub fn new_sync_decoder(config: &SyncConfig, max_threads: u32) -> Result<Self> {
        if max_threads == 0 || max_threads > sys::OCELOT_SYNC_MAX_THREADS {
            return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
        }
        let plan = config.plan(max_threads)?;
        Self::from_bytes(plan.decoder_scratch_bytes(), max_threads)
    }

    /// Pairs an existing [`ThreadPool`] with a 64-byte-aligned scratch arena of `scratch_bytes`.
    pub fn with_pool(pool: ThreadPool, scratch_bytes: usize) -> Result<Self> {
        let arena = AlignedBuf::new_zeroed(scratch_bytes)?;
        Ok(Self { arena, pool })
    }

    fn from_bytes(scratch_bytes: usize, max_threads: u32) -> Result<Self> {
        let pool = ThreadPool::new(max_threads)?;
        Self::with_pool(pool, scratch_bytes)
    }

    /// Maximum worker thread count (`1..=64`).
    pub fn max_threads(&self) -> u32 {
        self.pool.max_threads()
    }

    /// Allocated scratch capacity in bytes.
    pub const fn byte_len(&self) -> usize {
        self.arena.capacity()
    }

    fn make_raw_exec(&mut self, num_threads: u32, required_bytes: usize) -> Result<sys::ocelot_exec_t> {
        if num_threads == 0 || num_threads > sys::OCELOT_SYNC_MAX_THREADS {
            return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
        }
        if num_threads > self.pool.max_threads() || self.arena.capacity() < required_bytes {
            return Err(Error::from_raw(sys::OCELOT_BUFFER_TOO_SMALL));
        }
        if num_threads == 1 {
            return Ok(sys::ocelot_exec_t {
                num_threads: 1,
                thread_fn: None,
                pool_ctx: core::ptr::null_mut(),
                scratch: core::ptr::null_mut(),
                scratch_bytes: 0,
            });
        }
        let pool_ptr = Arc::as_ptr(&self.pool.inner).cast_mut().cast::<c_void>();
        Ok(sys::ocelot_exec_t {
            num_threads,
            thread_fn: Some(pool_runner_trampoline),
            pool_ctx: pool_ptr,
            scratch: self.arena.as_mut_void(),
            scratch_bytes: self.arena.capacity(),
        })
    }
}

// =========================================================================
// 2. Algebraic Coded-Cell Streaming Engine (`StreamConfig`, `StreamEncoder`, `StreamDecoder`)
// =========================================================================

/// Orthogonal streaming reconciliation configuration (`OCL1` / `OCLC`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamConfig {
    /// Key width in bytes (`4`, `8`, `16`, or `32`).
    pub key_bytes: u8,
    /// Wire cell count/tag packing width.
    pub count_width: CountWidth,
    /// Skip-sampler degree schedule.
    pub schedule: Schedule,
    /// Keyed PRF family.
    pub prf: Prf,
    /// Runtime ISA override (`Isa::Auto` by default).
    pub isa: Isa,
    /// Include 256 B Packet-0 `PinSketch` (`d <= 32`, `4B`/`8B` keys).
    pub pinsketch_d32: bool,
    /// Maintain incremental 32-byte set commitment on stateless (`max_keys == 0`) encoders.
    pub track_commitment: bool,
    /// Provisioned local key-index capacity (`0` = stateless O(m) emission/subtraction).
    pub max_keys: u32,
    /// Maximum coded cells per session (`0` = auto-sized via [`stream_auto_max_cells`]; `1 ..= 16_777_216` explicit).
    pub max_cells: u32,
    /// Maximum symmetric difference `|A Δ B|` (`0 ..= 2^30 - 1`).
    pub max_diff: u32,
    /// Contiguous-prefix adjacent-count peel-gate threshold × 100 (`0` = disabled).
    pub peel_gate_x100: u32,
    /// 128-bit session identifier nonce.
    pub session_id: [u8; 16],
    /// Optional 256-bit authenticated channel exporter secret.
    pub exporter: Option<[u8; 32]>,
    /// Optional 32-byte whole-set consistency commitment produced by [`StreamEncoder::commitment`].
    pub remote_commitment: Option<[u8; 32]>,
}

impl StreamConfig {
    /// Constructs a validated streaming session configuration with default `Packed8`, `Schedule::Auto`, and `Prf::Aes128Mmo`.
    pub fn new(
        key_bytes: u8,
        max_keys: u32,
        max_cells: u32,
        max_diff: u32,
    ) -> Result<Self> {
        let cfg = Self {
            key_bytes: if key_bytes == 0 { 8 } else { key_bytes },
            count_width: CountWidth::Packed8,
            schedule: Schedule::Auto,
            prf: Prf::Aes128Mmo,
            isa: Isa::Auto,
            pinsketch_d32: false,
            track_commitment: false,
            max_keys,
            max_cells,
            max_diff,
            peel_gate_x100: 0,
            session_id: [0u8; 16],
            exporter: None,
            remote_commitment: None,
        };
        let _ = cfg.plan(1)?;
        Ok(cfg)
    }

    /// Builder: sets wire count/tag packing width.
    pub const fn with_count_width(mut self, count_width: CountWidth) -> Self {
        self.count_width = count_width;
        self
    }

    /// Builder: sets skip-sampler degree schedule.
    pub const fn with_schedule(mut self, schedule: Schedule) -> Self {
        self.schedule = schedule;
        self
    }

    /// Builder: sets keyed PRF family.
    pub const fn with_prf(mut self, prf: Prf) -> Self {
        self.prf = prf;
        self
    }

    /// Builder: sets runtime ISA override.
    pub const fn with_isa(mut self, isa: Isa) -> Self {
        self.isa = isa;
        self
    }

    /// Builder: enables 256 B Packet-0 `PinSketch` (`d <= 32`, `4B`/`8B` keys).
    pub const fn with_pinsketch_d32(mut self, enabled: bool) -> Self {
        self.pinsketch_d32 = enabled;
        self
    }

    /// Builder: enables incremental 32-byte commitment tracking on stateless (`max_keys == 0`) encoders.
    pub const fn with_track_commitment(mut self, enabled: bool) -> Self {
        self.track_commitment = enabled;
        self
    }

    /// Builder: sets contiguous-prefix peel-gate threshold × 100 (`0` = disabled).
    pub const fn with_peel_gate_x100(mut self, peel_gate_x100: u32) -> Self {
        self.peel_gate_x100 = peel_gate_x100;
        self
    }

    /// Builder: sets 16-byte session identifier.
    pub const fn with_session_id(mut self, session_id: [u8; 16]) -> Self {
        self.session_id = session_id;
        self
    }

    /// Builder: sets 32-byte authenticated channel exporter secret.
    pub const fn with_exporter(mut self, exporter: [u8; 32]) -> Self {
        self.exporter = Some(exporter);
        self
    }

    /// Builder: sets reserved optional 32-byte unauthenticated whole-set consistency commitment.
    pub const fn with_remote_commitment(mut self, commitment: [u8; 32]) -> Self {
        self.remote_commitment = Some(commitment);
        self
    }

    /// Effective key width in bytes (`4`, `8`, `16`, or `32`).
    pub const fn key_bytes_usize(&self) -> usize {
        if self.key_bytes == 0 {
            8
        } else {
            self.key_bytes as usize
        }
    }

    fn with_raw<T>(&self, f: impl FnOnce(&sys::ocelot_stream_config_t) -> T) -> T {
        let mut flags = 0u16;
        if self.pinsketch_d32 {
            flags |= sys::OCELOT_STREAM_FLAG_PINSKETCH_D32;
        }
        if self.track_commitment {
            flags |= sys::OCELOT_STREAM_FLAG_COMMITMENT;
        }
        let raw = sys::ocelot_stream_config_t {
            key_bytes: self.key_bytes,
            count_width: self.count_width as u8,
            schedule: self.schedule as u8,
            prf: self.prf as u8,
            isa: self.isa as u8,
            flags,
            max_keys: self.max_keys,
            max_cells: self.max_cells,
            max_diff: self.max_diff,
            peel_gate_x100: self.peel_gate_x100,
            session_id: self.session_id,
            exporter_32: self
                .exporter
                .as_ref()
                .map_or(core::ptr::null(), |b| b.as_ptr()),
            remote_commitment_32: self
                .remote_commitment
                .as_ref()
                .map_or(core::ptr::null(), |b| b.as_ptr()),
        };
        f(&raw)
    }

    /// Computes workspace/scratch sizes and resolved wire parameters for `max_threads` (`0` -> `1`).
    pub fn plan(&self, max_threads: u32) -> Result<StreamPlan> {
        let mut raw_plan = sys::ocelot_stream_plan_t {
            encoder_workspace_bytes: 0,
            decoder_workspace_bytes: 0,
            encoder_scratch_bytes: 0,
            decoder_scratch_bytes: 0,
            alignment: 0,
            packet0_frame_bytes: 0,
            wire_cell_bytes: 0,
            wire_profile: 0,
            wire_flags: 0,
            reserved_pad: 0,
            resolved_isa: 0,
        };
        self.with_raw(|raw| {
            check(unsafe { sys::ocelot_stream_plan(raw, max_threads, &mut raw_plan) })
        })?;
        Ok(StreamPlan { raw: raw_plan })
    }
}

/// Resolved workspace, scratch, and wire framing geometry for a [`StreamConfig`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamPlan {
    raw: sys::ocelot_stream_plan_t,
}

impl StreamPlan {
    /// Required 64-byte-aligned encoder workspace size in bytes.
    pub const fn encoder_workspace_bytes(&self) -> usize {
        self.raw.encoder_workspace_bytes
    }

    /// Required 64-byte-aligned decoder workspace size in bytes.
    pub const fn decoder_workspace_bytes(&self) -> usize {
        self.raw.decoder_workspace_bytes
    }

    /// Required 64-byte-aligned encoder MT scratch size in bytes (`0` for 1T).
    pub const fn encoder_scratch_bytes(&self) -> usize {
        self.raw.encoder_scratch_bytes
    }

    /// Required 64-byte-aligned decoder MT scratch size in bytes (`0` for 1T).
    pub const fn decoder_scratch_bytes(&self) -> usize {
        self.raw.decoder_scratch_bytes
    }

    /// Required workspace alignment in bytes (`64`).
    pub const fn alignment(&self) -> usize {
        self.raw.alignment
    }

    /// Exact byte length of Packet-0 anchor frame (`cell_start = 0`, up to 16 cells).
    pub const fn packet0_frame_bytes(&self) -> usize {
        self.raw.packet0_frame_bytes
    }

    /// Serialized wire cell width in bytes.
    pub const fn wire_cell_bytes(&self) -> u32 {
        self.raw.wire_cell_bytes
    }

    /// Serialized wire profile byte.
    pub const fn wire_profile(&self) -> u8 {
        self.raw.wire_profile
    }

    /// Serialized wire flags byte.
    pub const fn wire_flags(&self) -> u8 {
        self.raw.wire_flags
    }

    /// Resolved runtime ISA backend.
    pub fn resolved_isa(&self) -> Isa {
        Isa::from_raw(self.raw.resolved_isa)
    }

    /// Exact wire frame byte length for `[cell_start .. cell_start + cell_count)`.
    pub fn frame_bytes(&self, cell_start: u32, cell_count: u32) -> Result<usize> {
        let mut out = 0usize;
        check(unsafe {
            sys::ocelot_stream_frame_bytes(&self.raw, cell_start, cell_count, &mut out)
        })?;
        Ok(out)
    }
}

/// Decoded streaming wire frame header (`48 B` `OCL1` anchor or `20 B` `OCLC` continuation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamWireHeader {
    /// `OCELOT_STREAM_WIRE_MAGIC_ANCHOR` (`0x314C434F`) or `OCELOT_STREAM_WIRE_MAGIC_CONT` (`0x434C434F`).
    pub magic: u32,
    /// Wire major version (`2`).
    pub version_major: u8,
    /// Wire minor version (`0`).
    pub version_minor: u8,
    /// Serialized wire profile identifier.
    pub profile: u8,
    /// Serialized `OCELOT_STREAM_WIRE_FLAG_*` byte.
    pub flags: u8,
    /// First coded-cell index in this frame.
    pub cell_start: u32,
    /// Number of coded cells carried in this frame (`1..=65535`).
    pub cell_count: u32,
    /// Session identifier (`16 B` on anchor frames; low `8 B` tag + `8` zero bytes on continuation frames).
    pub session_id: [u8; 16],
    /// 128-bit `Z/2^128Z` remote VTC checksum (present on anchor frames).
    pub vtc_sum128: [u8; 16],
}

impl StreamWireHeader {
    /// Encodes this header into `dst`, returning bytes written (`48` for anchor, `20` for continuation).
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize> {
        let raw = sys::ocelot_stream_wire_header_t {
            magic: self.magic,
            version_major: self.version_major,
            version_minor: self.version_minor,
            profile: self.profile,
            flags: self.flags,
            cell_start: self.cell_start,
            cell_count: self.cell_count,
            session_id: self.session_id,
            vtc_sum128: self.vtc_sum128,
        };
        let ptr = if dst.is_empty() {
            core::ptr::null_mut()
        } else {
            dst.as_mut_ptr().cast::<c_void>()
        };
        let mut written = 0usize;
        check(unsafe {
            sys::ocelot_stream_wire_header_encode(&raw, ptr, dst.len(), &mut written)
        })?;
        Ok(written)
    }

    /// Decodes a streaming wire header from `src`, returning `(header, bytes_consumed)`.
    pub fn decode(src: &[u8]) -> Result<(Self, usize)> {
        let mut raw = sys::ocelot_stream_wire_header_t {
            magic: 0,
            version_major: 0,
            version_minor: 0,
            profile: 0,
            flags: 0,
            cell_start: 0,
            cell_count: 0,
            session_id: [0; 16],
            vtc_sum128: [0; 16],
        };
        let ptr = if src.is_empty() {
            EMPTY_FRAME_SENTINEL.as_ptr().cast::<c_void>()
        } else {
            src.as_ptr().cast::<c_void>()
        };
        let mut consumed = 0usize;
        check(unsafe {
            sys::ocelot_stream_wire_header_decode(ptr, src.len(), &mut raw, &mut consumed)
        })?;
        Ok((
            Self {
                magic: raw.magic,
                version_major: raw.version_major,
                version_minor: raw.version_minor,
                profile: raw.profile,
                flags: raw.flags,
                cell_start: raw.cell_start,
                cell_count: raw.cell_count,
                session_id: raw.session_id,
                vtc_sum128: raw.vtc_sum128,
            },
            consumed,
        ))
    }
}

/// Owned, 64-byte-aligned streaming encoder session (`Send`, `!Sync`).
pub struct StreamEncoder<'s> {
    handle: NonNull<sys::ocelot_stream_encoder_t>,
    _arena: AlignedBuf,
    _owned_scratch: Option<MtScratch>,
    bound_exec: Option<sys::ocelot_exec_t>,
    config: StreamConfig,
    plan: StreamPlan,
    _marker: PhantomData<&'s mut MtScratch>,
}

unsafe impl<'s> Send for StreamEncoder<'s> {}

impl StreamEncoder<'static> {
    /// Allocates a 64-byte-aligned workspace and initializes a single-threaded `StreamEncoder`.
    pub fn new(config: StreamConfig) -> Result<Self> {
        let plan = config.plan(1)?;
        let mut arena = AlignedBuf::new_zeroed(plan.encoder_workspace_bytes())?;
        let mut raw_ptr: *mut sys::ocelot_stream_encoder_t = core::ptr::null_mut();
        config.with_raw(|raw| {
            check(unsafe {
                sys::ocelot_stream_encoder_init(
                    raw,
                    arena.as_mut_void(),
                    arena.capacity(),
                    core::ptr::null(),
                    &mut raw_ptr,
                )
            })
        })?;
        let handle = NonNull::new(raw_ptr).ok_or_else(|| Error::from_raw(sys::OCELOT_BAD_STATE))?;
        Ok(Self {
            handle,
            _arena: arena,
            _owned_scratch: None,
            bound_exec: None,
            config,
            plan,
            _marker: PhantomData,
        })
    }

    /// Allocates a 64-byte-aligned workspace plus owned persistent `num_threads` worker pool & scratch.
    pub fn with_threads(config: StreamConfig, num_threads: u32) -> Result<Self> {
        if num_threads == 0 || num_threads > sys::OCELOT_SYNC_MAX_THREADS {
            return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
        }
        if num_threads == 1 {
            return Self::new(config);
        }
        let plan = config.plan(num_threads)?;
        let mut arena = AlignedBuf::new_zeroed(plan.encoder_workspace_bytes())?;
        let mut scratch = MtScratch::new_stream_encoder(&config, num_threads)?;
        let exec = scratch.make_raw_exec(num_threads, plan.encoder_scratch_bytes())?;
        let mut raw_ptr: *mut sys::ocelot_stream_encoder_t = core::ptr::null_mut();
        config.with_raw(|raw| {
            check(unsafe {
                sys::ocelot_stream_encoder_init(
                    raw,
                    arena.as_mut_void(),
                    arena.capacity(),
                    &exec,
                    &mut raw_ptr,
                )
            })
        })?;
        let handle = NonNull::new(raw_ptr).ok_or_else(|| Error::from_raw(sys::OCELOT_BAD_STATE))?;
        Ok(Self {
            handle,
            _arena: arena,
            _owned_scratch: Some(scratch),
            bound_exec: Some(exec),
            config,
            plan,
            _marker: PhantomData,
        })
    }
}

impl<'s> StreamEncoder<'s> {
    /// Initializes a `StreamEncoder` bound to a caller-owned reusable [`MtScratch`] (`0` thread spawns on reuse).
    pub fn with_scratch(
        config: StreamConfig,
        num_threads: u32,
        scratch: &'s mut MtScratch,
    ) -> Result<Self> {
        if num_threads == 0 || num_threads > sys::OCELOT_SYNC_MAX_THREADS {
            return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
        }
        let plan = config.plan(num_threads)?;
        let exec = scratch.make_raw_exec(num_threads, plan.encoder_scratch_bytes())?;
        let mut arena = AlignedBuf::new_zeroed(plan.encoder_workspace_bytes())?;
        let mut raw_ptr: *mut sys::ocelot_stream_encoder_t = core::ptr::null_mut();
        let exec_ptr = if num_threads == 1 {
            core::ptr::null()
        } else {
            &exec as *const sys::ocelot_exec_t
        };
        config.with_raw(|raw| {
            check(unsafe {
                sys::ocelot_stream_encoder_init(
                    raw,
                    arena.as_mut_void(),
                    arena.capacity(),
                    exec_ptr,
                    &mut raw_ptr,
                )
            })
        })?;
        let handle = NonNull::new(raw_ptr).ok_or_else(|| Error::from_raw(sys::OCELOT_BAD_STATE))?;
        Ok(Self {
            handle,
            _arena: arena,
            _owned_scratch: None,
            bound_exec: if num_threads == 1 { None } else { Some(exec) },
            config,
            plan,
            _marker: PhantomData,
        })
    }

    /// Active session configuration.
    pub const fn config(&self) -> &StreamConfig {
        &self.config
    }

    /// Active resolved plan.
    pub const fn plan(&self) -> &StreamPlan {
        &self.plan
    }

    /// Resets the encoder (`None` reuses current config), keeping bound MT executor and optionally retaining keys.
    pub fn reset(&mut self, config: Option<StreamConfig>, keep_keys: bool) -> Result<()> {
        let next_cfg = config.unwrap_or(self.config);
        let nt = self.bound_exec.map_or(1, |e| e.num_threads);
        let next_plan = next_cfg.plan(nt)?;
        if let Some(exec) = &self.bound_exec {
            if exec.scratch_bytes < next_plan.encoder_scratch_bytes() {
                return Err(Error::from_raw(sys::OCELOT_BUFFER_TOO_SMALL));
            }
        }
        let exec_ptr = self
            .bound_exec
            .as_ref()
            .map_or(core::ptr::null(), |e| e as *const sys::ocelot_exec_t);
        next_cfg.with_raw(|raw| {
            check(unsafe {
                sys::ocelot_stream_encoder_reset(
                    self.handle.as_ptr(),
                    raw,
                    exec_ptr,
                    u32::from(keep_keys),
                )
            })
        })?;
        self.config = next_cfg;
        self.plan = next_plan;
        Ok(())
    }

    /// Ingests a contiguous slice of fixed-width keys (`0` allocations; uses bound [`ThreadPool`] when MT).
    pub fn ingest_batch(&mut self, keys: &[u8]) -> Result<()> {
        let kb = self.config.key_bytes_usize();
        if keys.len().checked_rem(kb) != Some(0) {
            return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
        }
        let count = keys.len() / kb;
        let ptr = if count == 0 {
            core::ptr::null()
        } else {
            keys.as_ptr().cast::<c_void>()
        };
        check(unsafe { sys::ocelot_stream_encoder_ingest_batch(self.handle.as_ptr(), ptr, count) })
    }

    /// Incrementally inserts a single key of width `key_bytes`.
    pub fn add_key(&mut self, key: &[u8]) -> Result<()> {
        let kb = self.config.key_bytes_usize();
        if key.len() != kb {
            return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
        }
        check(unsafe {
            sys::ocelot_stream_encoder_add_key(self.handle.as_ptr(), key.as_ptr().cast::<c_void>())
        })
    }

    /// Incrementally removes a previously inserted key of width `key_bytes`.
    pub fn remove_key(&mut self, key: &[u8]) -> Result<()> {
        let kb = self.config.key_bytes_usize();
        if key.len() != kb {
            return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
        }
        check(unsafe {
            sys::ocelot_stream_encoder_remove_key(
                self.handle.as_ptr(),
                key.as_ptr().cast::<c_void>(),
            )
        })
    }

    /// Homomorphically merges an independently ingested shard `src` into `self`.
    pub fn merge_partial(&mut self, src: &StreamEncoder<'_>) -> Result<()> {
        check(unsafe {
            sys::ocelot_stream_encoder_merge_partial(self.handle.as_ptr(), src.handle.as_ptr())
        })
    }

    /// Exports the 32-byte order-independent remote set commitment (`remote_commitment_32`).
    pub fn commitment(&self) -> Result<[u8; 32]> {
        let mut out = [0u8; 32];
        check(unsafe {
            sys::ocelot_stream_encoder_commitment(self.handle.as_ptr(), out.as_mut_ptr())
        })?;
        Ok(out)
    }

    /// Emits coded cells `[cell_start .. cell_start + cell_count)` into `dst`, returning bytes written.
    pub fn emit_cells(
        &mut self,
        cell_start: u32,
        cell_count: u32,
        dst: &mut [u8],
    ) -> Result<usize> {
        let ptr = if dst.is_empty() {
            core::ptr::null_mut()
        } else {
            dst.as_mut_ptr().cast::<c_void>()
        };
        let mut written = 0usize;
        check(unsafe {
            sys::ocelot_stream_encoder_emit_cells(
                self.handle.as_ptr(),
                cell_start,
                cell_count,
                ptr,
                dst.len(),
                &mut written,
            )
        })?;
        Ok(written)
    }
}

/// Owned, 64-byte-aligned streaming decoder session (`Send`, `!Sync`).
pub struct StreamDecoder<'s> {
    handle: NonNull<sys::ocelot_stream_decoder_t>,
    _arena: AlignedBuf,
    _owned_scratch: Option<MtScratch>,
    bound_exec: Option<sys::ocelot_exec_t>,
    config: StreamConfig,
    plan: StreamPlan,
    _marker: PhantomData<&'s mut MtScratch>,
}

unsafe impl<'s> Send for StreamDecoder<'s> {}

impl StreamDecoder<'static> {
    /// Allocates a 64-byte-aligned workspace and initializes a single-threaded `StreamDecoder`.
    pub fn new(config: StreamConfig) -> Result<Self> {
        let plan = config.plan(1)?;
        let mut arena = AlignedBuf::new_zeroed(plan.decoder_workspace_bytes())?;
        let mut raw_ptr: *mut sys::ocelot_stream_decoder_t = core::ptr::null_mut();
        config.with_raw(|raw| {
            check(unsafe {
                sys::ocelot_stream_decoder_init(
                    raw,
                    arena.as_mut_void(),
                    arena.capacity(),
                    core::ptr::null(),
                    &mut raw_ptr,
                )
            })
        })?;
        let handle = NonNull::new(raw_ptr).ok_or_else(|| Error::from_raw(sys::OCELOT_BAD_STATE))?;
        Ok(Self {
            handle,
            _arena: arena,
            _owned_scratch: None,
            bound_exec: None,
            config,
            plan,
            _marker: PhantomData,
        })
    }

    /// Allocates a 64-byte-aligned workspace plus owned persistent `num_threads` worker pool & scratch.
    pub fn with_threads(config: StreamConfig, num_threads: u32) -> Result<Self> {
        if num_threads == 0 || num_threads > sys::OCELOT_SYNC_MAX_THREADS {
            return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
        }
        if num_threads == 1 {
            return Self::new(config);
        }
        let plan = config.plan(num_threads)?;
        let mut arena = AlignedBuf::new_zeroed(plan.decoder_workspace_bytes())?;
        let mut scratch = MtScratch::new_stream_decoder(&config, num_threads)?;
        let exec = scratch.make_raw_exec(num_threads, plan.decoder_scratch_bytes())?;
        let mut raw_ptr: *mut sys::ocelot_stream_decoder_t = core::ptr::null_mut();
        config.with_raw(|raw| {
            check(unsafe {
                sys::ocelot_stream_decoder_init(
                    raw,
                    arena.as_mut_void(),
                    arena.capacity(),
                    &exec,
                    &mut raw_ptr,
                )
            })
        })?;
        let handle = NonNull::new(raw_ptr).ok_or_else(|| Error::from_raw(sys::OCELOT_BAD_STATE))?;
        Ok(Self {
            handle,
            _arena: arena,
            _owned_scratch: Some(scratch),
            bound_exec: Some(exec),
            config,
            plan,
            _marker: PhantomData,
        })
    }
}

impl<'s> StreamDecoder<'s> {
    /// Initializes a `StreamDecoder` bound to a caller-owned reusable [`MtScratch`].
    pub fn with_scratch(
        config: StreamConfig,
        num_threads: u32,
        scratch: &'s mut MtScratch,
    ) -> Result<Self> {
        if num_threads == 0 || num_threads > sys::OCELOT_SYNC_MAX_THREADS {
            return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
        }
        let plan = config.plan(num_threads)?;
        let exec = scratch.make_raw_exec(num_threads, plan.decoder_scratch_bytes())?;
        let mut arena = AlignedBuf::new_zeroed(plan.decoder_workspace_bytes())?;
        let mut raw_ptr: *mut sys::ocelot_stream_decoder_t = core::ptr::null_mut();
        let exec_ptr = if num_threads == 1 {
            core::ptr::null()
        } else {
            &exec as *const sys::ocelot_exec_t
        };
        config.with_raw(|raw| {
            check(unsafe {
                sys::ocelot_stream_decoder_init(
                    raw,
                    arena.as_mut_void(),
                    arena.capacity(),
                    exec_ptr,
                    &mut raw_ptr,
                )
            })
        })?;
        let handle = NonNull::new(raw_ptr).ok_or_else(|| Error::from_raw(sys::OCELOT_BAD_STATE))?;
        Ok(Self {
            handle,
            _arena: arena,
            _owned_scratch: None,
            bound_exec: if num_threads == 1 { None } else { Some(exec) },
            config,
            plan,
            _marker: PhantomData,
        })
    }

    /// Active session configuration.
    pub const fn config(&self) -> &StreamConfig {
        &self.config
    }

    /// Active resolved plan.
    pub const fn plan(&self) -> &StreamPlan {
        &self.plan
    }

    /// Resets the decoder (`None` reuses current config), keeping bound MT executor and optionally retaining local keys.
    pub fn reset(&mut self, config: Option<StreamConfig>, keep_keys: bool) -> Result<()> {
        let next_cfg = config.unwrap_or(self.config);
        let nt = self.bound_exec.map_or(1, |e| e.num_threads);
        let next_plan = next_cfg.plan(nt)?;
        if let Some(exec) = &self.bound_exec {
            if exec.scratch_bytes < next_plan.decoder_scratch_bytes() {
                return Err(Error::from_raw(sys::OCELOT_BUFFER_TOO_SMALL));
            }
        }
        let exec_ptr = self
            .bound_exec
            .as_ref()
            .map_or(core::ptr::null(), |e| e as *const sys::ocelot_exec_t);
        next_cfg.with_raw(|raw| {
            check(unsafe {
                sys::ocelot_stream_decoder_reset(
                    self.handle.as_ptr(),
                    raw,
                    exec_ptr,
                    u32::from(keep_keys),
                )
            })
        })?;
        self.config = next_cfg;
        self.plan = next_plan;
        Ok(())
    }

    /// Ingests local contiguous fixed-width keys (`0` allocations; parallelized across 32 shards when MT).
    pub fn ingest_local_batch(&mut self, keys: &[u8]) -> Result<()> {
        let kb = self.config.key_bytes_usize();
        if keys.len().checked_rem(kb) != Some(0) {
            return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
        }
        let count = keys.len() / kb;
        let ptr = if count == 0 {
            core::ptr::null()
        } else {
            keys.as_ptr().cast::<c_void>()
        };
        check(unsafe {
            sys::ocelot_stream_decoder_ingest_local_batch(self.handle.as_ptr(), ptr, count)
        })
    }

    /// Ingests a remote wire frame (`OCL1` anchor or `OCLC` continuation; exact duplicates are benign no-ops).
    pub fn ingest_frame(&mut self, frame: &[u8]) -> Result<()> {
        let ptr = if frame.is_empty() {
            EMPTY_FRAME_SENTINEL.as_ptr().cast::<c_void>()
        } else {
            frame.as_ptr().cast::<c_void>()
        };
        check(unsafe {
            sys::ocelot_stream_decoder_ingest_frame(self.handle.as_ptr(), ptr, frame.len())
        })
    }

    /// Returns `true` once the Frame-0 `OCL1` session anchor has been received.
    pub fn has_anchor(&self) -> bool {
        unsafe { sys::ocelot_stream_decoder_has_anchor(self.handle.as_ptr()) != 0 }
    }

    /// Gap-free contiguous received prefix length `[0, n)` in coded cells.
    pub fn contiguous_prefix_cells(&self) -> u32 {
        unsafe { sys::ocelot_stream_decoder_contiguous_prefix_cells(self.handle.as_ptr()) }
    }

    /// Advances unified decoding (Packet-0 PinSketch, gated/ungated peeling, and `S3` escape) by up to `work_budget`.
    pub fn poll(&mut self, work_budget: u32, force_attempt: bool) -> Result<Progress> {
        let mut raw = sys::ocelot_progress_t {
            kind: sys::OCELOT_PROGRESS_NEED_INPUT,
            remote_count: 0,
            local_count: 0,
        };
        check(unsafe {
            sys::ocelot_stream_decoder_poll(
                self.handle.as_ptr(),
                work_budget,
                u32::from(force_attempt),
                &mut raw,
            )
        })?;
        Ok(Progress::from_raw(raw))
    }

    /// Zero-copy view into the verified arena's sorted `(A \ B, B \ A)` slices (`0` allocations).
    pub fn diff_view(&self) -> Result<DiffView<'_>> {
        let mut raw = sys::ocelot_diff_view_t {
            remote_only: sys::ocelot_keys_view_t {
                data: core::ptr::null(),
                count: 0,
                key_bytes: 0,
            },
            local_only: sys::ocelot_keys_view_t {
                data: core::ptr::null(),
                count: 0,
                key_bytes: 0,
            },
        };
        check(unsafe { sys::ocelot_stream_decoder_diff_view(self.handle.as_ptr(), &mut raw) })?;
        unsafe { DiffView::from_raw(raw) }
    }

    /// Copies verified sorted differences into caller buffers (`0` allocations) and returns [`DiffCounts`].
    pub fn extract_diff_into(&self, remote: &mut [u8], local: &mut [u8]) -> Result<DiffCounts> {
        let kb = self.config.key_bytes_usize();
        if remote.len().checked_rem(kb) != Some(0) || local.len().checked_rem(kb) != Some(0) {
            return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
        }
        let rem_cap = remote.len() / kb;
        let loc_cap = local.len() / kb;
        let r_ptr = if rem_cap == 0 {
            core::ptr::null_mut()
        } else {
            remote.as_mut_ptr().cast::<c_void>()
        };
        let l_ptr = if loc_cap == 0 {
            core::ptr::null_mut()
        } else {
            local.as_mut_ptr().cast::<c_void>()
        };
        let mut r_out = 0usize;
        let mut l_out = 0usize;
        check(unsafe {
            sys::ocelot_stream_decoder_extract_diff(
                self.handle.as_ptr(),
                r_ptr,
                rem_cap,
                l_ptr,
                loc_cap,
                &mut r_out,
                &mut l_out,
            )
        })?;
        Ok(DiffCounts {
            remote_count: r_out,
            local_count: l_out,
        })
    }

    /// Allocates and returns an owned [`VerifiedDiff`].
    pub fn extract_diff(&self) -> Result<VerifiedDiff> {
        let view = self.diff_view()?;
        Ok(VerifiedDiff {
            only_remote: view.remote_only.as_bytes().to_vec(),
            only_local: view.local_only.as_bytes().to_vec(),
            key_bytes: self.config.key_bytes_usize(),
        })
    }
}

// =========================================================================
// 3. One-Way Rateless Coupled Haar & Grouped Sync Engine (`OCSY`)
// =========================================================================

/// Orthogonal one-way rateless synchronization configuration (`OCSY`).
///
/// Requires a non-zero `session_id` and either an authenticated 32-byte `exporter`
/// or explicit `public_session = true` opt-in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncConfig {
    /// Key width in bytes (`8`, `16`, or `32`).
    pub key_bytes: u8,
    /// Wire orientation mode (`MemberIndex` or `Mod4`).
    pub orientation: Orientation,
    /// Local key storage mode (`None`, `OwnedIndex`, or `SortedView`).
    pub storage: Storage,
    /// Plane-1 global head BCH moment radius (`12` for G12 or `24` for G24).
    pub head_moments: u8,
    /// Runtime ISA override (`Isa::Auto` by default).
    pub isa: Isa,
    /// Explicit opt-in required when `exporter == None` (public Feistel/DualVtc128 keys).
    pub public_session: bool,
    /// Maximum wire frame MTU in `[96, 8192]` (`0` normalizes to `1408`).
    pub mtu_bytes: u16,
    /// Provisioned local key-index capacity (required `> 0` for `Storage::OwnedIndex`).
    pub max_keys: u32,
    /// Provisioned symmetric difference ceiling in `[1, 100_000]`.
    pub max_diff: u32,
    /// Mandatory non-zero 128-bit session nonce.
    pub session_id: [u8; 16],
    /// Optional 32-byte authenticated channel exporter secret.
    pub exporter: Option<[u8; 32]>,
}

impl SyncConfig {
    /// Constructs a validated `SyncConfig` with an explicit 32-byte channel exporter secret.
    pub fn authenticated(
        key_bytes: u8,
        orientation: Orientation,
        storage: Storage,
        max_keys: u32,
        max_diff: u32,
        session_id: [u8; 16],
        exporter: [u8; 32],
    ) -> Result<Self> {
        let cfg = Self {
            key_bytes: if key_bytes == 0 { 8 } else { key_bytes },
            orientation,
            storage,
            head_moments: 12,
            isa: Isa::Auto,
            public_session: false,
            mtu_bytes: sys::OCELOT_SYNC_DEFAULT_MTU,
            max_keys,
            max_diff,
            session_id,
            exporter: Some(exporter),
        };
        let _ = cfg.plan(1)?;
        Ok(cfg)
    }

    /// Constructs a validated `SyncConfig` opting into unauthenticated public-session keys (`exporter == None`).
    pub fn public_session(
        key_bytes: u8,
        orientation: Orientation,
        storage: Storage,
        max_keys: u32,
        max_diff: u32,
        session_id: [u8; 16],
    ) -> Result<Self> {
        let cfg = Self {
            key_bytes: if key_bytes == 0 { 8 } else { key_bytes },
            orientation,
            storage,
            head_moments: 12,
            isa: Isa::Auto,
            public_session: true,
            mtu_bytes: sys::OCELOT_SYNC_DEFAULT_MTU,
            max_keys,
            max_diff,
            session_id,
            exporter: None,
        };
        let _ = cfg.plan(1)?;
        Ok(cfg)
    }

    /// Builder: sets Plane-1 head BCH moment radius (`12` or `24`).
    pub const fn with_head_moments(mut self, head_moments: u8) -> Self {
        self.head_moments = head_moments;
        self
    }

    /// Builder: sets runtime ISA override.
    pub const fn with_isa(mut self, isa: Isa) -> Self {
        self.isa = isa;
        self
    }

    /// Builder: sets maximum wire frame MTU (`0` normalizes to `1408`).
    pub const fn with_mtu_bytes(mut self, mtu_bytes: u16) -> Self {
        self.mtu_bytes = if mtu_bytes == 0 {
            sys::OCELOT_SYNC_DEFAULT_MTU
        } else {
            mtu_bytes
        };
        self
    }

    /// Builder: changes `storage` and `max_keys` (e.g. adapting an encoder config for a decoder).
    pub const fn with_storage(mut self, storage: Storage, max_keys: u32) -> Self {
        self.storage = storage;
        self.max_keys = max_keys;
        self
    }

    /// Builder: changes provisioned `max_diff` (`1 ..= 100_000`).
    pub const fn with_max_diff(mut self, max_diff: u32) -> Self {
        self.max_diff = max_diff;
        self
    }

    /// Effective key width in bytes (`8`, `16`, or `32`).
    pub const fn key_bytes_usize(&self) -> usize {
        if self.key_bytes == 0 {
            8
        } else {
            self.key_bytes as usize
        }
    }

    /// Normalized MTU in bytes (`0` -> `1408`).
    pub const fn effective_mtu_bytes(&self) -> u16 {
        if self.mtu_bytes == 0 {
            sys::OCELOT_SYNC_DEFAULT_MTU
        } else {
            self.mtu_bytes
        }
    }

    fn with_raw<T>(&self, f: impl FnOnce(&sys::ocelot_sync_config_t) -> T) -> T {
        let flags = if self.public_session {
            sys::OCELOT_SYNC_FLAG_PUBLIC_SESSION
        } else {
            0
        };
        let raw = sys::ocelot_sync_config_t {
            key_bytes: self.key_bytes,
            orientation: self.orientation as u8,
            storage: self.storage as u8,
            head_moments: self.head_moments,
            isa: self.isa as u8,
            flags,
            mtu_bytes: self.effective_mtu_bytes(),
            max_keys: self.max_keys,
            max_diff: self.max_diff,
            session_id: self.session_id,
            exporter_32: self
                .exporter
                .as_ref()
                .map_or(core::ptr::null(), |b| b.as_ptr()),
        };
        f(&raw)
    }

    /// Computes workspace/scratch sizes and canonical `D` tier for `max_threads` (`0` -> `1`).
    pub fn plan(&self, max_threads: u32) -> Result<SyncPlan> {
        let mut raw_plan = sys::ocelot_sync_plan_t {
            encoder_workspace_bytes: 0,
            decoder_workspace_bytes: 0,
            encoder_scratch_bytes: 0,
            decoder_scratch_bytes: 0,
            alignment: 0,
            max_frame_bytes: 0,
            canonical_max_diff: 0,
            resolved_isa: 0,
        };
        self.with_raw(|raw| {
            check(unsafe { sys::ocelot_sync_plan(raw, max_threads, &mut raw_plan) })
        })?;
        Ok(SyncPlan { raw: raw_plan })
    }
}

/// Resolved workspace, scratch, and canonical `D` tier geometry for a [`SyncConfig`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncPlan {
    raw: sys::ocelot_sync_plan_t,
}

impl SyncPlan {
    /// Required 64-byte-aligned encoder workspace size in bytes.
    pub const fn encoder_workspace_bytes(&self) -> usize {
        self.raw.encoder_workspace_bytes
    }

    /// Required 64-byte-aligned decoder workspace size in bytes.
    pub const fn decoder_workspace_bytes(&self) -> usize {
        self.raw.decoder_workspace_bytes
    }

    /// Required 64-byte-aligned encoder MT scratch size in bytes (`0` for 1T).
    pub const fn encoder_scratch_bytes(&self) -> usize {
        self.raw.encoder_scratch_bytes
    }

    /// Required 64-byte-aligned decoder MT scratch size in bytes (`0` for 1T).
    pub const fn decoder_scratch_bytes(&self) -> usize {
        self.raw.decoder_scratch_bytes
    }

    /// Required workspace alignment in bytes (`64`).
    pub const fn alignment(&self) -> usize {
        self.raw.alignment
    }

    /// Maximum emitted `OCSY` wire frame size in bytes (`<= mtu_bytes`).
    pub const fn max_frame_bytes(&self) -> usize {
        self.raw.max_frame_bytes
    }

    /// Canonical provisioned difference tier `D` (`1,024 ..= 100,000`).
    pub const fn canonical_max_diff(&self) -> u32 {
        self.raw.canonical_max_diff
    }

    /// Resolved runtime ISA backend.
    pub fn resolved_isa(&self) -> Isa {
        Isa::from_raw(self.raw.resolved_isa)
    }
}

/// Decoded 16-byte `OCSY` wire frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncWireHeader {
    /// `OCELOT_SYNC_WIRE_MAGIC` (`0x5953434F`, `"OCSY"` LE).
    pub magic: u32,
    /// Wire major version (`2`).
    pub version_major: u8,
    /// Wire minor version (`0`).
    pub version_minor: u8,
    /// Key width in bytes (`8`, `16`, or `32`).
    pub key_bytes: u8,
    /// `OCELOT_SYNC_WIRE_*` mode bits (`0..1`) | `(sender_tier << 2)` (`0..59`).
    pub flags: u8,
    /// 32-bit HKDF session binding tag (LE).
    pub session_tag32: u32,
    /// 0-based monotonic frame sequence number.
    pub frame_seq: u16,
    /// Valid bitstream bits carried in this frame.
    pub bit_len: u16,
}

impl SyncWireHeader {
    /// Validates and decodes a 16-byte `OCSY` wire frame header.
    pub fn decode(frame: &[u8]) -> Result<Self> {
        let mut raw = sys::ocelot_sync_wire_header_t {
            magic: 0,
            version_major: 0,
            version_minor: 0,
            key_bytes: 0,
            flags: 0,
            session_tag32: 0,
            frame_seq: 0,
            bit_len: 0,
        };
        let ptr = if frame.is_empty() {
            EMPTY_FRAME_SENTINEL.as_ptr().cast::<c_void>()
        } else {
            frame.as_ptr().cast::<c_void>()
        };
        check(unsafe { sys::ocelot_sync_wire_header_decode(ptr, frame.len(), &mut raw) })?;
        Ok(Self {
            magic: raw.magic,
            version_major: raw.version_major,
            version_minor: raw.version_minor,
            key_bytes: raw.key_bytes,
            flags: raw.flags,
            session_tag32: raw.session_tag32,
            frame_seq: raw.frame_seq,
            bit_len: raw.bit_len,
        })
    }

    /// Sender canonical `D` tier (`0..=59`) encoded in `flags >> 2`.
    pub const fn sender_tier(&self) -> u8 {
        self.flags >> sys::OCELOT_SYNC_WIRE_TIER_SHIFT
    }
}

/// Owned, 64-byte-aligned rateless `OCSY` encoder session (`Send`, `!Sync`).
pub struct SyncEncoder<'s> {
    handle: NonNull<sys::ocelot_sync_encoder_t>,
    _arena: AlignedBuf,
    _owned_scratch: Option<MtScratch>,
    bound_exec: Option<sys::ocelot_exec_t>,
    config: SyncConfig,
    plan: SyncPlan,
    _marker: PhantomData<&'s mut MtScratch>,
}

unsafe impl<'s> Send for SyncEncoder<'s> {}

impl SyncEncoder<'static> {
    /// Allocates a 64-byte-aligned workspace and initializes a single-threaded `SyncEncoder`.
    pub fn new(config: SyncConfig) -> Result<Self> {
        let plan = config.plan(1)?;
        let mut arena = AlignedBuf::new_zeroed(plan.encoder_workspace_bytes())?;
        let mut raw_ptr: *mut sys::ocelot_sync_encoder_t = core::ptr::null_mut();
        config.with_raw(|raw| {
            check(unsafe {
                sys::ocelot_sync_encoder_init(
                    raw,
                    arena.as_mut_void(),
                    arena.capacity(),
                    core::ptr::null(),
                    &mut raw_ptr,
                )
            })
        })?;
        let handle = NonNull::new(raw_ptr).ok_or_else(|| Error::from_raw(sys::OCELOT_BAD_STATE))?;
        Ok(Self {
            handle,
            _arena: arena,
            _owned_scratch: None,
            bound_exec: None,
            config,
            plan,
            _marker: PhantomData,
        })
    }

    /// Allocates a 64-byte-aligned workspace plus owned persistent `num_threads` worker pool & scratch.
    pub fn with_threads(config: SyncConfig, num_threads: u32) -> Result<Self> {
        if num_threads == 0 || num_threads > sys::OCELOT_SYNC_MAX_THREADS {
            return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
        }
        if num_threads == 1 {
            return Self::new(config);
        }
        let plan = config.plan(num_threads)?;
        let mut arena = AlignedBuf::new_zeroed(plan.encoder_workspace_bytes())?;
        let mut scratch = MtScratch::new_sync_encoder(&config, num_threads)?;
        let exec = scratch.make_raw_exec(num_threads, plan.encoder_scratch_bytes())?;
        let mut raw_ptr: *mut sys::ocelot_sync_encoder_t = core::ptr::null_mut();
        config.with_raw(|raw| {
            check(unsafe {
                sys::ocelot_sync_encoder_init(
                    raw,
                    arena.as_mut_void(),
                    arena.capacity(),
                    &exec,
                    &mut raw_ptr,
                )
            })
        })?;
        let handle = NonNull::new(raw_ptr).ok_or_else(|| Error::from_raw(sys::OCELOT_BAD_STATE))?;
        Ok(Self {
            handle,
            _arena: arena,
            _owned_scratch: Some(scratch),
            bound_exec: Some(exec),
            config,
            plan,
            _marker: PhantomData,
        })
    }
}

impl<'s> SyncEncoder<'s> {
    /// Initializes a `SyncEncoder` bound to a caller-owned reusable [`MtScratch`].
    pub fn with_scratch(
        config: SyncConfig,
        num_threads: u32,
        scratch: &'s mut MtScratch,
    ) -> Result<Self> {
        if num_threads == 0 || num_threads > sys::OCELOT_SYNC_MAX_THREADS {
            return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
        }
        let plan = config.plan(num_threads)?;
        let exec = scratch.make_raw_exec(num_threads, plan.encoder_scratch_bytes())?;
        let mut arena = AlignedBuf::new_zeroed(plan.encoder_workspace_bytes())?;
        let mut raw_ptr: *mut sys::ocelot_sync_encoder_t = core::ptr::null_mut();
        let exec_ptr = if num_threads == 1 {
            core::ptr::null()
        } else {
            &exec as *const sys::ocelot_exec_t
        };
        config.with_raw(|raw| {
            check(unsafe {
                sys::ocelot_sync_encoder_init(
                    raw,
                    arena.as_mut_void(),
                    arena.capacity(),
                    exec_ptr,
                    &mut raw_ptr,
                )
            })
        })?;
        let handle = NonNull::new(raw_ptr).ok_or_else(|| Error::from_raw(sys::OCELOT_BAD_STATE))?;
        Ok(Self {
            handle,
            _arena: arena,
            _owned_scratch: None,
            bound_exec: if num_threads == 1 { None } else { Some(exec) },
            config,
            plan,
            _marker: PhantomData,
        })
    }

    /// Active session configuration.
    pub const fn config(&self) -> &SyncConfig {
        &self.config
    }

    /// Active resolved plan.
    pub const fn plan(&self) -> &SyncPlan {
        &self.plan
    }

    /// Maximum emitted frame size in bytes (`<= mtu_bytes`).
    pub const fn max_frame_bytes(&self) -> usize {
        self.plan.max_frame_bytes()
    }

    /// Resets the encoder (`None` reuses current config), keeping the bound MT executor.
    pub fn reset(&mut self, config: Option<SyncConfig>) -> Result<()> {
        let next_cfg = config.unwrap_or(self.config);
        let nt = self.bound_exec.map_or(1, |e| e.num_threads);
        let next_plan = next_cfg.plan(nt)?;
        if let Some(exec) = &self.bound_exec {
            if exec.scratch_bytes < next_plan.encoder_scratch_bytes() {
                return Err(Error::from_raw(sys::OCELOT_BUFFER_TOO_SMALL));
            }
        }
        let exec_ptr = self
            .bound_exec
            .as_ref()
            .map_or(core::ptr::null(), |e| e as *const sys::ocelot_exec_t);
        next_cfg.with_raw(|raw| {
            check(unsafe {
                sys::ocelot_sync_encoder_reset(self.handle.as_ptr(), raw, exec_ptr)
            })
        })?;
        self.config = next_cfg;
        self.plan = next_plan;
        Ok(())
    }

    /// Ingests a contiguous slice of fixed-width keys (`0` allocations).
    pub fn ingest_batch(&mut self, keys: &[u8]) -> Result<()> {
        let kb = self.config.key_bytes_usize();
        if keys.len().checked_rem(kb) != Some(0) {
            return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
        }
        let count = keys.len() / kb;
        let ptr = if count == 0 {
            core::ptr::null()
        } else {
            keys.as_ptr().cast::<c_void>()
        };
        check(unsafe { sys::ocelot_sync_encoder_ingest_batch(self.handle.as_ptr(), ptr, count) })
    }

    /// Homomorphically merges an independently ingested shard `src` into `self` (`0` allocations).
    pub fn merge_partial(&mut self, src: &SyncEncoder<'_>) -> Result<()> {
        check(unsafe {
            sys::ocelot_sync_encoder_merge_partial(self.handle.as_ptr(), src.handle.as_ptr())
        })
    }

    /// Emits the next rateless `OCSY` wire frame directly into `dst` (`0` allocations).
    pub fn emit_frame_into(&mut self, dst: &mut [u8]) -> Result<usize> {
        let ptr = if dst.is_empty() {
            core::ptr::null_mut()
        } else {
            dst.as_mut_ptr().cast::<c_void>()
        };
        let mut written = 0usize;
        check(unsafe {
            sys::ocelot_sync_encoder_emit_frame(
                self.handle.as_ptr(),
                ptr,
                dst.len(),
                &mut written,
            )
        })?;
        Ok(written)
    }

    /// Allocates and returns the next rateless `OCSY` wire frame.
    pub fn emit_frame(&mut self) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; self.plan.max_frame_bytes()];
        let n = self.emit_frame_into(&mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }
}

/// Owned, 64-byte-aligned rateless `OCSY` decoder session (`Send`, `!Sync`).
///
/// Lifetime `'a` statically binds any immutable sorted local key slice passed to
/// [`SyncDecoder::set_sorted_local`] (`Storage::SortedView`) as well as any borrowed [`MtScratch`].
pub struct SyncDecoder<'a> {
    handle: NonNull<sys::ocelot_sync_decoder_t>,
    _arena: AlignedBuf,
    _owned_scratch: Option<MtScratch>,
    bound_exec: Option<sys::ocelot_exec_t>,
    config: SyncConfig,
    plan: SyncPlan,
    _marker: PhantomData<(&'a [u8], &'a mut MtScratch)>,
}

unsafe impl<'a> Send for SyncDecoder<'a> {}

impl<'a> SyncDecoder<'a> {
    /// Allocates a 64-byte-aligned workspace and initializes a single-threaded `SyncDecoder`.
    pub fn new(config: SyncConfig) -> Result<Self> {
        let plan = config.plan(1)?;
        let mut arena = AlignedBuf::new_zeroed(plan.decoder_workspace_bytes())?;
        let mut raw_ptr: *mut sys::ocelot_sync_decoder_t = core::ptr::null_mut();
        config.with_raw(|raw| {
            check(unsafe {
                sys::ocelot_sync_decoder_init(
                    raw,
                    arena.as_mut_void(),
                    arena.capacity(),
                    core::ptr::null(),
                    &mut raw_ptr,
                )
            })
        })?;
        let handle = NonNull::new(raw_ptr).ok_or_else(|| Error::from_raw(sys::OCELOT_BAD_STATE))?;
        Ok(Self {
            handle,
            _arena: arena,
            _owned_scratch: None,
            bound_exec: None,
            config,
            plan,
            _marker: PhantomData,
        })
    }

    /// Allocates a 64-byte-aligned workspace plus owned persistent `num_threads` worker pool & scratch.
    pub fn with_threads(config: SyncConfig, num_threads: u32) -> Result<Self> {
        if num_threads == 0 || num_threads > sys::OCELOT_SYNC_MAX_THREADS {
            return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
        }
        if num_threads == 1 {
            return Self::new(config);
        }
        let plan = config.plan(num_threads)?;
        let mut arena = AlignedBuf::new_zeroed(plan.decoder_workspace_bytes())?;
        let mut scratch = MtScratch::new_sync_decoder(&config, num_threads)?;
        let exec = scratch.make_raw_exec(num_threads, plan.decoder_scratch_bytes())?;
        let mut raw_ptr: *mut sys::ocelot_sync_decoder_t = core::ptr::null_mut();
        config.with_raw(|raw| {
            check(unsafe {
                sys::ocelot_sync_decoder_init(
                    raw,
                    arena.as_mut_void(),
                    arena.capacity(),
                    &exec,
                    &mut raw_ptr,
                )
            })
        })?;
        let handle = NonNull::new(raw_ptr).ok_or_else(|| Error::from_raw(sys::OCELOT_BAD_STATE))?;
        Ok(Self {
            handle,
            _arena: arena,
            _owned_scratch: Some(scratch),
            bound_exec: Some(exec),
            config,
            plan,
            _marker: PhantomData,
        })
    }

    /// Initializes a `SyncDecoder` bound to a caller-owned reusable [`MtScratch`].
    pub fn with_scratch(
        config: SyncConfig,
        num_threads: u32,
        scratch: &'a mut MtScratch,
    ) -> Result<Self> {
        if num_threads == 0 || num_threads > sys::OCELOT_SYNC_MAX_THREADS {
            return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
        }
        let plan = config.plan(num_threads)?;
        let exec = scratch.make_raw_exec(num_threads, plan.decoder_scratch_bytes())?;
        let mut arena = AlignedBuf::new_zeroed(plan.decoder_workspace_bytes())?;
        let mut raw_ptr: *mut sys::ocelot_sync_decoder_t = core::ptr::null_mut();
        let exec_ptr = if num_threads == 1 {
            core::ptr::null()
        } else {
            &exec as *const sys::ocelot_exec_t
        };
        config.with_raw(|raw| {
            check(unsafe {
                sys::ocelot_sync_decoder_init(
                    raw,
                    arena.as_mut_void(),
                    arena.capacity(),
                    exec_ptr,
                    &mut raw_ptr,
                )
            })
        })?;
        let handle = NonNull::new(raw_ptr).ok_or_else(|| Error::from_raw(sys::OCELOT_BAD_STATE))?;
        Ok(Self {
            handle,
            _arena: arena,
            _owned_scratch: None,
            bound_exec: if num_threads == 1 { None } else { Some(exec) },
            config,
            plan,
            _marker: PhantomData,
        })
    }

    /// Active session configuration.
    pub const fn config(&self) -> &SyncConfig {
        &self.config
    }

    /// Active resolved plan.
    pub const fn plan(&self) -> &SyncPlan {
        &self.plan
    }

    /// Resets the decoder (`None` reuses current config), keeping the bound MT executor.
    pub fn reset(&mut self, config: Option<SyncConfig>) -> Result<()> {
        let next_cfg = config.unwrap_or(self.config);
        let nt = self.bound_exec.map_or(1, |e| e.num_threads);
        let next_plan = next_cfg.plan(nt)?;
        if let Some(exec) = &self.bound_exec {
            if exec.scratch_bytes < next_plan.decoder_scratch_bytes() {
                return Err(Error::from_raw(sys::OCELOT_BUFFER_TOO_SMALL));
            }
        }
        let exec_ptr = self
            .bound_exec
            .as_ref()
            .map_or(core::ptr::null(), |e| e as *const sys::ocelot_exec_t);
        next_cfg.with_raw(|raw| {
            check(unsafe {
                sys::ocelot_sync_decoder_reset(self.handle.as_ptr(), raw, exec_ptr)
            })
        })?;
        self.config = next_cfg;
        self.plan = next_plan;
        Ok(())
    }

    /// Ingests local contiguous fixed-width keys (`Storage::None` or `Storage::OwnedIndex`; `0` allocations).
    pub fn ingest_local_batch(&mut self, keys: &[u8]) -> Result<()> {
        let kb = self.config.key_bytes_usize();
        if keys.len().checked_rem(kb) != Some(0) {
            return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
        }
        let count = keys.len() / kb;
        let ptr = if count == 0 {
            core::ptr::null()
        } else {
            keys.as_ptr().cast::<c_void>()
        };
        check(unsafe {
            sys::ocelot_sync_decoder_ingest_local_batch(self.handle.as_ptr(), ptr, count)
        })
    }

    /// Binds an immutable, strictly ascending unsigned bytewise (`memcmp`) sorted local key slice
    /// for `Storage::SortedView`, validating sorted order once and ingesting into the local sketch.
    ///
    /// Rust's borrow checker guarantees `sorted_keys` remains alive and immutable for `'a`.
    pub fn set_sorted_local(&mut self, sorted_keys: &'a [u8]) -> Result<()> {
        let kb = self.config.key_bytes_usize();
        if sorted_keys.len().checked_rem(kb) != Some(0) {
            return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
        }
        let count = sorted_keys.len() / kb;
        let ptr = if count == 0 {
            core::ptr::null()
        } else {
            sorted_keys.as_ptr().cast::<c_void>()
        };
        check(unsafe {
            sys::ocelot_sync_decoder_set_sorted_local(self.handle.as_ptr(), ptr, count)
        })
    }

    /// Ingests the next sequential `OCSY` wire frame (`0` allocations).
    pub fn ingest_frame(&mut self, frame: &[u8]) -> Result<()> {
        let ptr = if frame.is_empty() {
            EMPTY_FRAME_SENTINEL.as_ptr().cast::<c_void>()
        } else {
            frame.as_ptr().cast::<c_void>()
        };
        check(unsafe {
            sys::ocelot_sync_decoder_ingest_frame(self.handle.as_ptr(), ptr, frame.len())
        })
    }

    /// Attempts reconciliation using the rank-deficit-gated Coupled Haar + M4RI solver (`0` allocations).
    pub fn poll(&mut self) -> Result<Progress> {
        let mut raw = sys::ocelot_progress_t {
            kind: sys::OCELOT_PROGRESS_NEED_INPUT,
            remote_count: 0,
            local_count: 0,
        };
        check(unsafe { sys::ocelot_sync_decoder_poll(self.handle.as_ptr(), &mut raw) })?;
        Ok(Progress::from_raw(raw))
    }

    /// Zero-copy view into the verified arena's sorted `(A \ B, B \ A)` slices (`0` allocations).
    pub fn diff_view(&self) -> Result<DiffView<'_>> {
        let mut raw = sys::ocelot_diff_view_t {
            remote_only: sys::ocelot_keys_view_t {
                data: core::ptr::null(),
                count: 0,
                key_bytes: 0,
            },
            local_only: sys::ocelot_keys_view_t {
                data: core::ptr::null(),
                count: 0,
                key_bytes: 0,
            },
        };
        check(unsafe { sys::ocelot_sync_decoder_diff_view(self.handle.as_ptr(), &mut raw) })?;
        unsafe { DiffView::from_raw(raw) }
    }

    /// Copies verified sorted differences into caller buffers (`0` allocations) and returns [`DiffCounts`].
    pub fn extract_diff_into(&self, remote: &mut [u8], local: &mut [u8]) -> Result<DiffCounts> {
        let kb = self.config.key_bytes_usize();
        if remote.len().checked_rem(kb) != Some(0) || local.len().checked_rem(kb) != Some(0) {
            return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
        }
        let rem_cap = remote.len() / kb;
        let loc_cap = local.len() / kb;
        let r_ptr = if rem_cap == 0 {
            core::ptr::null_mut()
        } else {
            remote.as_mut_ptr().cast::<c_void>()
        };
        let l_ptr = if loc_cap == 0 {
            core::ptr::null_mut()
        } else {
            local.as_mut_ptr().cast::<c_void>()
        };
        let mut r_out = 0usize;
        let mut l_out = 0usize;
        check(unsafe {
            sys::ocelot_sync_decoder_extract_diff(
                self.handle.as_ptr(),
                r_ptr,
                rem_cap,
                l_ptr,
                loc_cap,
                &mut r_out,
                &mut l_out,
            )
        })?;
        Ok(DiffCounts {
            remote_count: r_out,
            local_count: l_out,
        })
    }

    /// Allocates and returns an owned [`VerifiedDiff`].
    pub fn extract_diff(&self) -> Result<VerifiedDiff> {
        let view = self.diff_view()?;
        Ok(VerifiedDiff {
            only_remote: view.remote_only.as_bytes().to_vec(),
            only_local: view.local_only.as_bytes().to_vec(),
            key_bytes: self.config.key_bytes_usize(),
        })
    }
}


// =========================================================================
// 4. Safe Key-Value Map & Arbitrary-Multiplicity Multiset Wrappers
// =========================================================================

/// Key-value / multiset reconciliation mode.
#[repr(i32)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum KvMode {
    /// Unique primary-key map (`GF(2^64)` `0x1B` Cauchy-Schwarz + inline `v_A ^ v_B`).
    #[default]
    Map = sys::OCELOT_KV_MODE_MAP,
    /// Arbitrary signed `i32` multiplicity multiset (`F_{2^61-1}` moments).
    Multiset = sys::OCELOT_KV_MODE_MULTISET,
}

/// Value width mode for [`KvConfig`].
#[repr(i32)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum KvValueKind {
    /// Every value is exact `value_slot_bytes` (`0..=512`; `0` = key-only/multiset).
    #[default]
    Fixed = sys::OCELOT_KV_VALUE_FIXED,
    /// Variable `0..=value_slot_bytes` inline; `> value_slot_bytes` peels via 128-bit digest.
    Varlen = sys::OCELOT_KV_VALUE_VARLEN,
}

/// Classified key-value or multiset diff operation.
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KvDiffOp {
    /// Present on remote A, absent on local B (inline value recovered).
    Insert = sys::OCELOT_KV_OP_INSERT,
    /// Absent on remote A, present on local B.
    Delete = sys::OCELOT_KV_OP_DELETE,
    /// Present on both with `v_A != v_B` (inline `v_A` recovered in 0.5 RTT).
    Mutate = sys::OCELOT_KV_OP_MUTATE,
    /// Insert with `len(v_A) > value_slot_bytes` (`remote_digest128` valid).
    InsertOversize = sys::OCELOT_KV_OP_INSERT_OVERSIZE,
    /// Mutate with `len(v_A) > value_slot_bytes` (`remote_digest128` & `value_bytes` valid).
    MutateOversize = sys::OCELOT_KV_OP_MUTATE_OVERSIZE,
    /// Multiset mode non-zero `delta_multiplicity = mu_A(k) - mu_B(k)`.
    MultisetDelta = sys::OCELOT_KV_OP_MULTISET_DELTA,
}

impl KvDiffOp {
    fn from_u8(v: u8) -> Self {
        match v as i32 {
            sys::OCELOT_KV_OP_DELETE => Self::Delete,
            sys::OCELOT_KV_OP_MUTATE => Self::Mutate,
            sys::OCELOT_KV_OP_INSERT_OVERSIZE => Self::InsertOversize,
            sys::OCELOT_KV_OP_MUTATE_OVERSIZE => Self::MutateOversize,
            sys::OCELOT_KV_OP_MULTISET_DELTA => Self::MultisetDelta,
            _ => Self::Insert,
        }
    }
}

/// Validated configuration for [`KvEncoder`] and [`KvDecoder`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KvConfig {
    /// Key width in bytes (`4`, `8`, `16`, or `32`; `0` resolves to `8`).
    pub key_bytes: u8,
    /// Map or Multiset reconciliation mode.
    pub mode: KvMode,
    /// Fixed or variable-length value encoding.
    pub value_kind: KvValueKind,
    /// Coded-cell skip schedule.
    pub schedule: Schedule,
    /// Keyed PRF family.
    pub prf: Prf,
    /// Runtime ISA selector.
    pub isa: Isa,
    /// Inline value slot capacity in `[0, 512]` (`0` in `Varlen` defaults to `64`).
    pub value_slot_bytes: u16,
    /// Raw `OCELOT_KV_FLAG_*` bitmask.
    pub flags: u16,
    /// Local / maintained hash index capacity (`> 0` required for `Mutate` / `upsert`).
    pub max_records: u32,
    /// Coded-cell bound (`0` = auto-sized from `max_diff`).
    pub max_cells: u32,
    /// Provisioned changed-key bound.
    pub max_diff: u32,
    /// Mandatory non-zero 128-bit session identifier.
    pub session_id: [u8; 16],
    /// Optional 32-byte authenticated channel exporter secret.
    pub exporter: Option<[u8; 32]>,
    /// Optional 32-byte whole-store consistency commitment produced by [`KvEncoder::commitment`].
    pub remote_commitment: Option<[u8; 32]>,
}

impl KvConfig {
    /// Creates a new authenticated [`KvConfig`] with defaults.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        key_bytes: u8,
        mode: KvMode,
        value_kind: KvValueKind,
        value_slot_bytes: u16,
        max_records: u32,
        max_diff: u32,
        session_id: [u8; 16],
        exporter: [u8; 32],
    ) -> Self {
        Self {
            key_bytes,
            mode,
            value_kind,
            schedule: Schedule::Auto,
            prf: Prf::Aes128Mmo,
            isa: Isa::Auto,
            value_slot_bytes,
            flags: sys::OCELOT_KV_FLAG_NONE,
            max_records,
            max_cells: 0,
            max_diff,
            session_id,
            exporter: Some(exporter),
            remote_commitment: None,
        }
    }

    fn with_raw<T>(&self, f: impl FnOnce(&sys::ocelot_kv_config_t) -> T) -> T {
        let exp_ptr = self
            .exporter
            .as_ref()
            .map_or(core::ptr::null(), |b| b.as_ptr());
        let cmt_ptr = self
            .remote_commitment
            .as_ref()
            .map_or(core::ptr::null(), |b| b.as_ptr());
        let raw = sys::ocelot_kv_config_t {
            key_bytes: self.key_bytes,
            mode: self.mode as u8,
            value_kind: self.value_kind as u8,
            schedule: self.schedule as u8,
            prf: self.prf as u8,
            isa: self.isa as u8,
            value_slot_bytes: self.value_slot_bytes,
            flags: self.flags,
            reserved_u16: 0,
            max_records: self.max_records,
            max_cells: self.max_cells,
            max_diff: self.max_diff,
            session_id: self.session_id,
            exporter_32: exp_ptr,
            remote_commitment_32: cmt_ptr,
        };
        f(&raw)
    }

    /// Computes workspace sizes and resolved geometry for `max_threads`.
    pub fn plan(&self, max_threads: u32) -> Result<KvPlan> {
        let mut raw = sys::ocelot_kv_plan_t {
            alignment: 0,
            encoder_arena_bytes: 0,
            decoder_arena_bytes: 0,
            mt_worker_scratch_bytes: 0,
            anchor_frame_bytes: 0,
            wire_cell_bytes: 0,
            resolved_max_cells: 0,
            resolved_key_bytes: 0,
            resolved_value_slot_bytes: 0,
            active_isa: 0,
        };
        self.with_raw(|cfg| check(unsafe { sys::ocelot_kv_plan(cfg, max_threads, &mut raw) }))?;
        Ok(KvPlan { raw })
    }
}

/// Precomputed arena sizes and wire geometry for [`KvConfig`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KvPlan {
    raw: sys::ocelot_kv_plan_t,
}

impl KvPlan {
    /// Required arena byte size for [`KvEncoder`].
    pub const fn encoder_arena_bytes(&self) -> usize {
        self.raw.encoder_arena_bytes
    }

    /// Required arena byte size for [`KvDecoder`].
    pub const fn decoder_arena_bytes(&self) -> usize {
        self.raw.decoder_arena_bytes
    }

    /// Resolved key width in bytes.
    pub const fn resolved_key_bytes(&self) -> usize {
        self.raw.resolved_key_bytes as usize
    }

    /// Resolved inline value slot capacity in bytes.
    pub const fn resolved_value_slot_bytes(&self) -> usize {
        self.raw.resolved_value_slot_bytes as usize
    }

    /// Resolved maximum coded cells.
    pub const fn resolved_max_cells(&self) -> u32 {
        self.raw.resolved_max_cells
    }

    /// Computes exact wire frame byte length for `(cell_start, cell_count)`.
    pub fn frame_bytes(&self, use_pinsketch_d32: bool, cell_start: u32, cell_count: u32) -> Result<usize> {
        let mut out = 0usize;
        check(unsafe {
            sys::ocelot_kv_frame_bytes(
                &self.raw,
                u32::from(use_pinsketch_d32),
                cell_start,
                cell_count,
                &mut out,
            )
        })?;
        Ok(out)
    }
}

/// Decoded `OCKV` (`48 B` wire anchor) or `OCKC` (`20 B` wire continuation) header.
///
/// Note: The C representation `ocelot_kv_wire_header_t` is `52 B` (including 4 bytes of struct alignment),
/// whereas serialized `OCKV` wire anchor headers are `48 B` (`OCELOT_KV_WIRE_HEADER_BYTES`) and `OCKC`
/// continuation headers are `20 B` (`OCELOT_KV_WIRE_CONT_HEADER_BYTES`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KvWireHeader {
    /// `OCELOT_KV_WIRE_MAGIC_ANCHOR` (`0x564B434F`) or `OCELOT_KV_WIRE_MAGIC_CONT` (`0x434B434F`).
    pub magic: u32,
    /// Wire major version (`OCELOT_KV_WIRE_MAJOR == 2` on anchor frames; `0` on continuation frames).
    pub version_major: u8,
    /// Wire minor version (`OCELOT_KV_WIRE_MINOR == 0`).
    pub version_minor: u8,
    /// Key width in bytes (`4`, `8`, `16`, or `32`).
    pub key_bytes: u8,
    /// Packed `OCKV` / `OCKC` wire selector byte (`bit0=MULTISET, bit1=VARLEN, bit2=PINSKETCH_D32, bit3=AES128_MMO, bits4..5=schedule`).
    pub mode_flags: u8,
    /// Resolved inline value slot capacity in `[0, 512]` (present on anchor frames; `0` on continuation frames).
    pub value_slot_bytes: u16,
    /// First coded-cell index carried by this frame.
    pub cell_start: u32,
    /// Number of coded cells carried by this frame (`1..=65535` on continuation frames).
    pub cell_count: u32,
    /// `16 B` session ID on anchor frames; low `8 B` session tag + `8` zero bytes on continuation frames.
    pub session_id: [u8; 16],
    /// 128-bit remote VTC checksum on anchor frames (`[0; 16]` on continuation frames).
    pub vtc_sum128: [u8; 16],
}

impl KvWireHeader {
    /// Decodes an `OCKV` (`48 B`) or `OCKC` (`20 B`) wire header from `src`, returning `(header, bytes_consumed)`.
    pub fn decode(src: &[u8]) -> Result<(Self, usize)> {
        let mut raw = sys::ocelot_kv_wire_header_t {
            magic: 0,
            version_major: 0,
            version_minor: 0,
            key_bytes: 0,
            mode_flags: 0,
            value_slot_bytes: 0,
            reserved_u16: 0,
            cell_start: 0,
            cell_count: 0,
            session_id: [0u8; 16],
            vtc_sum128: [0u8; 16],
        };
        let ptr = if src.is_empty() {
            EMPTY_FRAME_SENTINEL.as_ptr().cast::<c_void>()
        } else {
            src.as_ptr().cast::<c_void>()
        };
        let mut consumed = 0usize;
        check(unsafe {
            sys::ocelot_kv_wire_header_decode(ptr, src.len(), &mut raw, &mut consumed)
        })?;
        Ok((
            Self {
                magic: raw.magic,
                version_major: raw.version_major,
                version_minor: raw.version_minor,
                key_bytes: raw.key_bytes,
                mode_flags: raw.mode_flags,
                value_slot_bytes: raw.value_slot_bytes,
                cell_start: raw.cell_start,
                cell_count: raw.cell_count,
                session_id: raw.session_id,
                vtc_sum128: raw.vtc_sum128,
            },
            consumed,
        ))
    }
}

/// Decodes an `OCKV` (`48 B` anchor) or `OCKC` (`20 B` continuation) wire frame header.
pub fn decode_kv_wire_header(src: &[u8]) -> Result<(KvWireHeader, usize)> {
    KvWireHeader::decode(src)
}

/// Borrowed batch descriptor for [`KvEncoder::ingest_batch`] and [`KvDecoder::ingest_local_batch`].
#[derive(Clone, Copy, Debug)]
pub struct KvBatch<'a> {
    /// Contiguous `count * key_bytes` key slice.
    pub keys: &'a [u8],
    /// Optional contiguous or packed value slice.
    pub values: Option<&'a [u8]>,
    /// Optional byte offsets into `values` for [`KvValueKind::Varlen`].
    pub value_offsets: Option<&'a [u32]>,
    /// Optional byte lengths for [`KvValueKind::Varlen`].
    pub value_lengths: Option<&'a [u32]>,
    /// Optional signed multiplicities (`None` = `+1` per record).
    pub multiplicities: Option<&'a [i32]>,
    /// Number of records in the batch.
    pub count: usize,
    /// Fixed byte stride in `values` when `value_offsets` is `None` (`0` = `value_slot_bytes`).
    pub value_stride: usize,
}

impl<'a> KvBatch<'a> {
    fn validate_and_to_raw(&self, kb: usize, vsb: usize, vkind: KvValueKind) -> Result<sys::ocelot_kv_batch_t> {
        let need_k = self
            .count
            .checked_mul(kb)
            .ok_or(Error::from_raw(sys::OCELOT_INVALID_SIZE))?;
        if self.keys.len() < need_k {
            return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
        }
        if let Some(offs) = self.value_offsets {
            if offs.len() < self.count {
                return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
            }
        }
        if vkind != KvValueKind::Varlen && self.value_lengths.is_some() {
            return Err(Error::from_raw(sys::OCELOT_INVALID_INPUT));
        }
        if vkind == KvValueKind::Varlen && self.count > 0 && self.value_lengths.is_none() {
            return Err(Error::from_raw(sys::OCELOT_INVALID_INPUT));
        }
        if let Some(lens) = self.value_lengths {
            if lens.len() < self.count {
                return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
            }
        }
        if let Some(mults) = self.multiplicities {
            if mults.len() < self.count {
                return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
            }
        }
        if let Some(vals) = self.values {
            let stride = if self.value_stride == 0 { vsb } else { self.value_stride };
            if self.count > 0 {
                if let Some(offs) = self.value_offsets {
                    for i in 0..self.count {
                        let o = offs[i] as usize;
                        let l = self.value_lengths.map_or(vsb, |ls| ls[i] as usize);
                        let end = o.checked_add(l).ok_or(Error::from_raw(sys::OCELOT_INVALID_SIZE))?;
                        if end > vals.len() {
                            return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
                        }
                    }
                } else if vkind == KvValueKind::Varlen {
                    let lens = self.value_lengths.ok_or(Error::from_raw(sys::OCELOT_INVALID_INPUT))?;
                    for (i, &len_u32) in lens.iter().take(self.count).enumerate() {
                        let o = i.checked_mul(stride).ok_or(Error::from_raw(sys::OCELOT_INVALID_SIZE))?;
                        let end = o
                            .checked_add(len_u32 as usize)
                            .ok_or(Error::from_raw(sys::OCELOT_INVALID_SIZE))?;
                        if end > vals.len() {
                            return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
                        }
                    }
                } else if vsb > 0 {
                    let last = (self.count - 1)
                        .checked_mul(stride)
                        .and_then(|x| x.checked_add(vsb))
                        .ok_or(Error::from_raw(sys::OCELOT_INVALID_SIZE))?;
                    if last > vals.len() {
                        return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
                    }
                }
            }
        }
        Ok(sys::ocelot_kv_batch_t {
            keys: if self.count == 0 {
                core::ptr::null()
            } else {
                self.keys.as_ptr().cast::<c_void>()
            },
            values: self.values.map_or(core::ptr::null(), |v| {
                if v.is_empty() {
                    EMPTY_FRAME_SENTINEL.as_ptr().cast::<c_void>()
                } else {
                    v.as_ptr().cast::<c_void>()
                }
            }),
            value_offsets: self.value_offsets.map_or(core::ptr::null(), |o| {
                if self.count == 0 || o.is_empty() {
                    core::ptr::null()
                } else {
                    o.as_ptr()
                }
            }),
            value_lengths: self.value_lengths.map_or(core::ptr::null(), |l| {
                if self.count == 0 || l.is_empty() {
                    core::ptr::null()
                } else {
                    l.as_ptr()
                }
            }),
            multiplicities: self.multiplicities.map_or(core::ptr::null(), |m| {
                if self.count == 0 || m.is_empty() {
                    core::ptr::null()
                } else {
                    m.as_ptr()
                }
            }),
            count: self.count,
            value_stride: self.value_stride,
        })
    }
}

/// Owned verified key-value / multiset diff entry recovered by [`KvDecoder`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KvDiffEntry {
    /// Classified operation (`Insert`, `Delete`, `Mutate`, `InsertOversize`, `MutateOversize`, `MultisetDelta`).
    pub op: KvDiffOp,
    /// Fixed-width primary key bytes.
    pub key: Vec<u8>,
    /// Recovered inline remote value bytes (empty for `Delete`, `*_Oversize`, and `MultisetDelta`).
    pub value: Vec<u8>,
    /// Exact remote value byte length (valid even for `InsertOversize` and `MutateOversize`).
    pub value_bytes: u32,
    /// Signed multiplicity delta (`mu_A(k) - mu_B(k)`).
    pub delta_multiplicity: i32,
    /// Local ingested record index (`u32::MAX` if absent locally).
    pub local_index: u32,
    /// Verified 128-bit digest of remote value `v_A` (`[0; 16]` on `Delete` / `MultisetDelta`).
    pub remote_digest128: [u8; 16],
}

/// RAII arena-backed Key-Value & Multiset encoder (`ocelot_kv_encoder_t`).
pub struct KvEncoder {
    handle: NonNull<sys::ocelot_kv_encoder_t>,
    _arena: AlignedBuf,
    cfg: KvConfig,
    plan: KvPlan,
}

unsafe impl Send for KvEncoder {}

impl KvEncoder {
    /// Allocates a 64-byte-aligned workspace and initializes a [`KvEncoder`].
    pub fn new(cfg: &KvConfig) -> Result<Self> {
        let plan = cfg.plan(1)?;
        let mut arena = AlignedBuf::new_zeroed(plan.encoder_arena_bytes())?;
        let mut raw_ptr: *mut sys::ocelot_kv_encoder_t = core::ptr::null_mut();
        cfg.with_raw(|raw_cfg| {
            check(unsafe {
                sys::ocelot_kv_encoder_init(
                    raw_cfg,
                    arena.as_mut_void(),
                    arena.capacity(),
                    core::ptr::null(),
                    &mut raw_ptr,
                )
            })
        })?;
        let handle = NonNull::new(raw_ptr).ok_or(Error::from_raw(sys::OCELOT_INVALID_INPUT))?;
        Ok(Self {
            handle,
            _arena: arena,
            cfg: *cfg,
            plan,
        })
    }

    /// Precomputed [`KvPlan`] for this encoder.
    pub const fn plan(&self) -> &KvPlan {
        &self.plan
    }

    /// Ingests a batch of key-value or multiset records.
    pub fn ingest_batch(&mut self, batch: &KvBatch<'_>) -> Result<()> {
        let raw = batch.validate_and_to_raw(
            self.plan.resolved_key_bytes(),
            self.plan.resolved_value_slot_bytes(),
            self.cfg.value_kind,
        )?;
        check(unsafe { sys::ocelot_kv_encoder_ingest_batch(self.handle.as_ptr(), &raw) })
    }

    /// Inserts, mutates, or deletes (`multiplicity == 0` in `Map`) a single record.
    pub fn upsert(&mut self, key: &[u8], value: Option<&[u8]>, multiplicity: i32) -> Result<()> {
        if key.len() != self.plan.resolved_key_bytes() {
            return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
        }
        let (v_ptr, v_len) = match value {
            Some(v) => {
                let len_u32 = u32::try_from(v.len()).map_err(|_| Error::from_raw(sys::OCELOT_INVALID_SIZE))?;
                let ptr = if v.is_empty() {
                    EMPTY_FRAME_SENTINEL.as_ptr().cast::<c_void>()
                } else {
                    v.as_ptr().cast::<c_void>()
                };
                (ptr, len_u32)
            }
            None => (core::ptr::null(), 0u32),
        };
        check(unsafe {
            sys::ocelot_kv_encoder_upsert(
                self.handle.as_ptr(),
                key.as_ptr().cast::<c_void>(),
                v_ptr,
                v_len,
                multiplicity,
            )
        })
    }

    /// Homomorphically merges an independently ingested stateless (`max_records == 0`) shard `src` into `self`.
    pub fn merge_partial(&mut self, src: &Self) -> Result<()> {
        check(unsafe {
            sys::ocelot_kv_encoder_merge_partial(self.handle.as_ptr(), src.handle.as_ptr())
        })
    }

    /// Exports the 32-byte session-keyed whole-store consistency commitment (`remote_commitment_32`).
    pub fn commitment(&self) -> Result<[u8; 32]> {
        let mut out = [0u8; 32];
        check(unsafe {
            sys::ocelot_kv_encoder_commitment(self.handle.as_ptr(), out.as_mut_ptr())
        })?;
        Ok(out)
    }

    /// Emits `cell_count` coded cells starting at `cell_start` into a freshly allocated `Vec<u8>`.
    pub fn emit_cells(&mut self, cell_start: u32, cell_count: u32) -> Result<Vec<u8>> {
        let use_pin = (self.cfg.flags & sys::OCELOT_KV_FLAG_PINSKETCH_D32) != 0;
        let cap = self.plan.frame_bytes(use_pin, cell_start, cell_count)?;
        let mut out = vec![0u8; cap];
        let mut written = 0usize;
        check(unsafe {
            sys::ocelot_kv_encoder_emit_cells(
                self.handle.as_ptr(),
                cell_start,
                cell_count,
                out.as_mut_ptr().cast::<c_void>(),
                out.len(),
                &mut written,
            )
        })?;
        out.truncate(written);
        Ok(out)
    }

    /// Resets the encoder (optionally retaining ingested records under a new `session_id`).
    pub fn reset(&mut self, next_cfg: Option<&KvConfig>, keep_records: bool) -> Result<()> {
        match next_cfg {
            Some(nc) => {
                let next_plan = nc.plan(1)?;
                nc.with_raw(|raw_cfg| {
                    check(unsafe {
                        sys::ocelot_kv_encoder_reset(
                            self.handle.as_ptr(),
                            raw_cfg,
                            core::ptr::null(),
                            u32::from(keep_records),
                        )
                    })
                })?;
                self.cfg = *nc;
                self.plan = next_plan;
            }
            None => {
                check(unsafe {
                    sys::ocelot_kv_encoder_reset(
                        self.handle.as_ptr(),
                        core::ptr::null(),
                        core::ptr::null(),
                        u32::from(keep_records),
                    )
                })?;
            }
        }
        Ok(())
    }
}

/// RAII arena-backed Key-Value & Multiset decoder (`ocelot_kv_decoder_t`).
pub struct KvDecoder {
    handle: NonNull<sys::ocelot_kv_decoder_t>,
    _arena: AlignedBuf,
    cfg: KvConfig,
    plan: KvPlan,
}

unsafe impl Send for KvDecoder {}

impl KvDecoder {
    /// Allocates a 64-byte-aligned workspace and initializes a [`KvDecoder`].
    pub fn new(cfg: &KvConfig) -> Result<Self> {
        let plan = cfg.plan(1)?;
        let mut arena = AlignedBuf::new_zeroed(plan.decoder_arena_bytes())?;
        let mut raw_ptr: *mut sys::ocelot_kv_decoder_t = core::ptr::null_mut();
        cfg.with_raw(|raw_cfg| {
            check(unsafe {
                sys::ocelot_kv_decoder_init(
                    raw_cfg,
                    arena.as_mut_void(),
                    arena.capacity(),
                    core::ptr::null(),
                    &mut raw_ptr,
                )
            })
        })?;
        let handle = NonNull::new(raw_ptr).ok_or(Error::from_raw(sys::OCELOT_INVALID_INPUT))?;
        Ok(Self {
            handle,
            _arena: arena,
            cfg: *cfg,
            plan,
        })
    }

    /// Precomputed [`KvPlan`] for this decoder.
    pub const fn plan(&self) -> &KvPlan {
        &self.plan
    }

    /// Resets the decoder (optionally retaining ingested local records under a new `session_id`).
    pub fn reset(&mut self, next_cfg: Option<&KvConfig>, keep_records: bool) -> Result<()> {
        match next_cfg {
            Some(nc) => {
                let next_plan = nc.plan(1)?;
                nc.with_raw(|raw_cfg| {
                    check(unsafe {
                        sys::ocelot_kv_decoder_reset(
                            self.handle.as_ptr(),
                            raw_cfg,
                            core::ptr::null(),
                            u32::from(keep_records),
                        )
                    })
                })?;
                self.cfg = *nc;
                self.plan = next_plan;
            }
            None => {
                check(unsafe {
                    sys::ocelot_kv_decoder_reset(
                        self.handle.as_ptr(),
                        core::ptr::null(),
                        core::ptr::null(),
                        u32::from(keep_records),
                    )
                })?;
            }
        }
        Ok(())
    }

    /// Ingests local key-value or multiset records.
    pub fn ingest_local_batch(&mut self, batch: &KvBatch<'_>) -> Result<()> {
        let raw = batch.validate_and_to_raw(
            self.plan.resolved_key_bytes(),
            self.plan.resolved_value_slot_bytes(),
            self.cfg.value_kind,
        )?;
        check(unsafe { sys::ocelot_kv_decoder_ingest_local_batch(self.handle.as_ptr(), &raw) })
    }

    /// Ingests a received `OCKV` / `OCKC` coded wire frame.
    pub fn ingest_frame(&mut self, frame: &[u8]) -> Result<()> {
        let ptr = if frame.is_empty() {
            EMPTY_FRAME_SENTINEL.as_ptr().cast::<c_void>()
        } else {
            frame.as_ptr().cast::<c_void>()
        };
        check(unsafe { sys::ocelot_kv_decoder_ingest_frame(self.handle.as_ptr(), ptr, frame.len()) })
    }

    /// Runs up to `work_budget` peeling steps and returns incremental [`Progress`].
    pub fn poll(&mut self, work_budget: u32) -> Result<Progress> {
        let mut raw = sys::ocelot_progress_t {
            kind: sys::OCELOT_PROGRESS_NEED_INPUT,
            remote_count: 0,
            local_count: 0,
        };
        check(unsafe { sys::ocelot_kv_decoder_poll(self.handle.as_ptr(), work_budget, &mut raw) })?;
        Ok(Progress::from_raw(raw))
    }

    /// Returns verified sorted [`KvDiffEntry`] items after `poll` reaches [`Progress::Verified`].
    pub fn entries(&self) -> Result<Vec<KvDiffEntry>> {
        let mut view = sys::ocelot_kv_diff_view_t {
            entries: core::ptr::null(),
            count: 0,
            key_arena: core::ptr::null(),
            key_stride: 0,
            value_arena: core::ptr::null(),
            value_arena_bytes: 0,
        };
        check(unsafe { sys::ocelot_kv_decoder_diff_view(self.handle.as_ptr(), &mut view) })?;
        if view.count == 0 {
            return Ok(Vec::new());
        }
        let raw_entries = unsafe { core::slice::from_raw_parts(view.entries, view.count) };
        let mut out = Vec::with_capacity(view.count);
        for e in raw_entries {
            let op = KvDiffOp::from_u8(e.op);
            let k_slice = unsafe {
                core::slice::from_raw_parts(view.key_arena.add(e.key_offset as usize), view.key_stride)
            };
            let has_inline = matches!(op, KvDiffOp::Insert | KvDiffOp::Mutate)
                && e.value_bytes > 0
                && !view.value_arena.is_null();
            let v_vec = if has_inline {
                unsafe {
                    core::slice::from_raw_parts(
                        view.value_arena.add(e.value_offset as usize),
                        e.value_bytes as usize,
                    )
                }
                .to_vec()
            } else {
                Vec::new()
            };
            out.push(KvDiffEntry {
                op,
                key: k_slice.to_vec(),
                value: v_vec,
                value_bytes: e.value_bytes,
                delta_multiplicity: e.delta_multiplicity,
                local_index: e.local_index,
                remote_digest128: e.remote_digest128,
            });
        }
        Ok(out)
    }
}

// =========================================================================
// 5. Safe 4/8/16 KiB SQLite & B-Tree Page Delta-Sync Wrappers
// =========================================================================

/// Page synchronization protocol mode (`1.0 RTT` patch vs `0.5 RTT` one-way push).
#[repr(i32)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum PageMode {
    /// `1.0 RTT` replica `tag12` sketch -> primary sparse sub-blocks + `0x11D` Cauchy rescue.
    #[default]
    Patch1Rtt = sys::OCELOT_PAGE_MODE_PATCH_1RTT,
    /// `0.5 RTT` primary inline `2t`-row `GF(256)` (`0x11D`) sub-page syndromes.
    Oneway0Rtt = sys::OCELOT_PAGE_MODE_ONEWAY_0RTT,
}

/// Action reported per changed page by [`PageSync::apply`].
#[repr(i32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PageActionOp {
    /// Page reconstructed and verified against 128-bit target digest.
    Healed = sys::OCELOT_PAGE_OP_HEALED,
    /// Page present on replica B and absent on primary A.
    Delete = sys::OCELOT_PAGE_OP_DELETE,
    /// Heavy split (`> t` dirty sub-blocks in `0.5 RTT`) peeled with zero cascade stall.
    NeedsFullFetch = sys::OCELOT_PAGE_OP_NEEDS_FULL_FETCH,
}

impl PageActionOp {
    fn from_u8(v: u8) -> Self {
        match v as i32 {
            sys::OCELOT_PAGE_OP_DELETE => Self::Delete,
            sys::OCELOT_PAGE_OP_NEEDS_FULL_FETCH => Self::NeedsFullFetch,
            _ => Self::Healed,
        }
    }
}

/// Configuration for [`PageSync`] (`4,096`, `8,192`, or `16,384 B` pages).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageConfig {
    /// Page byte size (`4096`, `8192`, or `16384`; `0` defaults to `4096`).
    pub page_bytes: u16,
    /// `1.0 RTT` patch or `0.5 RTT` one-way mode.
    pub mode: PageMode,
    /// Sub-page correction budget `t` (`{1, 2}` in `Patch1Rtt`, `{1, 2, 4, 8}` in `Oneway0Rtt`).
    pub subpage_correct_t: u8,
    /// Coded-cell skip schedule.
    pub schedule: Schedule,
    /// Keyed PRF family.
    pub prf: Prf,
    /// Runtime ISA selector.
    pub isa: Isa,
    /// Raw `OCELOT_PAGE_FLAG_*` bitmask.
    pub flags: u8,
    /// Provisioned local/primary page index capacity (`0` = `max_dirty_pages`).
    pub max_pages: u32,
    /// Provisioned changed-page ceiling in `[1, 262_144]`.
    pub max_dirty_pages: u32,
    /// Coded-cell bound (`0` = auto-sized from `max_dirty_pages`).
    pub max_cells: u32,
    /// Mandatory non-zero 128-bit session identifier.
    pub session_id: [u8; 16],
    /// Optional 32-byte authenticated channel exporter secret.
    pub exporter: Option<[u8; 32]>,
}

impl PageConfig {
    /// Creates an authenticated [`PageConfig`].
    pub fn new(
        page_bytes: u16,
        mode: PageMode,
        subpage_correct_t: u8,
        max_pages: u32,
        max_dirty_pages: u32,
        session_id: [u8; 16],
        exporter: [u8; 32],
    ) -> Self {
        Self {
            page_bytes,
            mode,
            subpage_correct_t,
            schedule: Schedule::Auto,
            prf: Prf::Aes128Mmo,
            isa: Isa::Auto,
            flags: sys::OCELOT_PAGE_FLAG_NONE,
            max_pages,
            max_dirty_pages,
            max_cells: 0,
            session_id,
            exporter: Some(exporter),
        }
    }

    fn with_raw<T>(&self, f: impl FnOnce(&sys::ocelot_page_config_t) -> T) -> T {
        let exp_ptr = self
            .exporter
            .as_ref()
            .map_or(core::ptr::null(), |b| b.as_ptr());
        let raw = sys::ocelot_page_config_t {
            page_bytes: self.page_bytes,
            mode: self.mode as u8,
            subpage_correct_t: self.subpage_correct_t,
            schedule: self.schedule as u8,
            prf: self.prf as u8,
            isa: self.isa as u8,
            flags: self.flags,
            max_pages: self.max_pages,
            max_dirty_pages: self.max_dirty_pages,
            max_cells: self.max_cells,
            session_id: self.session_id,
            reserved_u32: 0,
            exporter_32: exp_ptr,
        };
        f(&raw)
    }

    /// Computes workspace sizes and resolved sub-page geometry for `max_threads`.
    pub fn plan(&self, max_threads: u32) -> Result<PagePlan> {
        let mut raw = sys::ocelot_page_plan_t {
            alignment: 0,
            workspace_bytes: 0,
            mt_worker_scratch_bytes: 0,
            sketch_cell_bytes: 0,
            anchor_sketch_bytes: 0,
            max_patch_bytes: 0,
            resolved_page_bytes: 0,
            resolved_subblock_bytes: 0,
            resolved_correct_t: 0,
            resolved_max_cells: 0,
            active_isa: 0,
        };
        self.with_raw(|cfg| check(unsafe { sys::ocelot_page_plan(cfg, max_threads, &mut raw) }))?;
        Ok(PagePlan { raw })
    }
}

/// Precomputed workspace and wire geometry for [`PageConfig`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PagePlan {
    raw: sys::ocelot_page_plan_t,
}

impl PagePlan {
    /// Required workspace byte size for [`PageSync`].
    pub const fn workspace_bytes(&self) -> usize {
        self.raw.workspace_bytes
    }

    /// Wire byte width of one coded page-sketch cell.
    pub const fn sketch_cell_bytes(&self) -> usize {
        self.raw.sketch_cell_bytes
    }

    /// Upper bound on serialized `OCPD` patch bytes.
    pub const fn max_patch_bytes(&self) -> usize {
        self.raw.max_patch_bytes
    }

    /// Resolved page byte size (`4096`, `8192`, or `16384`).
    pub const fn resolved_page_bytes(&self) -> usize {
        self.raw.resolved_page_bytes as usize
    }

    /// Resolved maximum coded cells.
    pub const fn resolved_max_cells(&self) -> u32 {
        self.raw.resolved_max_cells
    }
}

/// Verified per-page action produced by [`PageSync::apply`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PageAction {
    /// Logical 32-bit page number.
    pub page_no: u32,
    /// Action kind (`Healed`, `Delete`, or `NeedsFullFetch`).
    pub op: PageActionOp,
    /// Number of changed sub-blocks (`0..=64`).
    pub dirty_subblocks: u8,
    /// Non-zero when `0x11D` Cauchy rescue healed a 12-bit sub-block tag collision.
    pub collision_healed: u8,
    /// Reconstructed verified page image (`Some(Vec<u8>)` when `op == PageActionOp::Healed`).
    pub healed_page: Option<Vec<u8>>,
    /// Verified 128-bit target primary page digest (`[0; 16]` on `Delete`).
    pub target_digest128: [u8; 16],
}

/// Summary result returned by [`PageSync::apply`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PageResult {
    /// Sorted per-page actions.
    pub actions: Vec<PageAction>,
    /// Number of healed pages.
    pub healed_count: usize,
    /// Number of deleted pages.
    pub deleted_count: usize,
    /// Subset of actions requiring out-of-band full-page fetch (`0.5 RTT` heavy splits `> t`).
    pub needs_full_fetch: Vec<PageAction>,
}

struct ContiguousPageTable<'a> {
    page_nos: &'a [u32],
    pages: &'a [u8],
    stride: usize,
    page_bytes: usize,
    is_sorted: bool,
}

impl<'a> ContiguousPageTable<'a> {
    fn new(page_nos: &'a [u32], pages: &'a [u8], stride: usize, page_bytes: usize) -> Self {
        let is_sorted = page_nos.windows(2).all(|w| w[0] < w[1]);
        Self {
            page_nos,
            pages,
            stride,
            page_bytes,
            is_sorted,
        }
    }
}

unsafe extern "C" fn rust_page_table_lookup(
    raw_ctx: *mut c_void,
    page_no: u32,
    page_ptr_out: *mut *const c_void,
) -> sys::ocelot_status_t {
    if raw_ctx.is_null() || page_ptr_out.is_null() {
        return sys::OCELOT_INVALID_INPUT;
    }
    let tbl = unsafe { &*(raw_ctx as *const ContiguousPageTable<'_>) };
    let found_idx = if tbl.is_sorted {
        tbl.page_nos.binary_search(&page_no).ok()
    } else {
        tbl.page_nos.iter().position(|&p| p == page_no)
    };
    if let Some(idx) = found_idx {
        let Some(off) = idx.checked_mul(tbl.stride) else {
            return sys::OCELOT_INVALID_SIZE;
        };
        let Some(end) = off.checked_add(tbl.page_bytes) else {
            return sys::OCELOT_INVALID_SIZE;
        };
        if end > tbl.pages.len() {
            return sys::OCELOT_INVALID_SIZE;
        }
        unsafe {
            *page_ptr_out = tbl.pages.as_ptr().add(off).cast::<c_void>();
        }
        return sys::OCELOT_OK;
    }
    unsafe {
        *page_ptr_out = core::ptr::null();
    }
    sys::OCELOT_MISSING_KEY
}

/// RAII arena-backed SQLite & B-Tree Page Delta-Sync engine (`ocelot_page_sync_t`).
pub struct PageSync {
    handle: NonNull<sys::ocelot_page_sync_t>,
    _arena: AlignedBuf,
    plan: PagePlan,
}

unsafe impl Send for PageSync {}

impl PageSync {
    /// Allocates a 64-byte-aligned workspace and initializes a [`PageSync`] instance.
    pub fn new(cfg: &PageConfig) -> Result<Self> {
        let plan = cfg.plan(1)?;
        let mut arena = AlignedBuf::new_zeroed(plan.workspace_bytes())?;
        let mut raw_ptr: *mut sys::ocelot_page_sync_t = core::ptr::null_mut();
        cfg.with_raw(|raw_cfg| {
            check(unsafe {
                sys::ocelot_page_sync_init(
                    raw_cfg,
                    arena.as_mut_void(),
                    arena.capacity(),
                    core::ptr::null(),
                    &mut raw_ptr,
                )
            })
        })?;
        let handle = NonNull::new(raw_ptr).ok_or(Error::from_raw(sys::OCELOT_INVALID_INPUT))?;
        Ok(Self {
            handle,
            _arena: arena,
            plan,
        })
    }

    /// Precomputed [`PagePlan`] for this handle.
    pub const fn plan(&self) -> &PagePlan {
        &self.plan
    }

    /// Resets the page sync engine (optionally retaining ingested pages across session rotation).
    pub fn reset(&mut self, next_cfg: Option<&PageConfig>, keep_pages: bool) -> Result<()> {
        match next_cfg {
            Some(nc) => {
                let next_plan = nc.plan(1)?;
                nc.with_raw(|raw_cfg| {
                    check(unsafe {
                        sys::ocelot_page_sync_reset(
                            self.handle.as_ptr(),
                            raw_cfg,
                            core::ptr::null(),
                            u32::from(keep_pages),
                        )
                    })
                })?;
                self.plan = next_plan;
            }
            None => {
                check(unsafe {
                    sys::ocelot_page_sync_reset(
                        self.handle.as_ptr(),
                        core::ptr::null(),
                        core::ptr::null(),
                        u32::from(keep_pages),
                    )
                })?;
            }
        }
        Ok(())
    }

    /// Ingests contiguous pages (`page_nos.len()` pages with byte stride `page_stride`, `0` = `page_bytes`).
    pub fn ingest_contiguous_pages(
        &mut self,
        page_nos: &[u32],
        pages: &[u8],
        page_stride: usize,
    ) -> Result<()> {
        if page_nos.is_empty() {
            return Ok(());
        }
        let pb = self.plan.resolved_page_bytes();
        let stride = if page_stride == 0 { pb } else { page_stride };
        if stride < pb {
            return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
        }
        let needed = (page_nos.len() - 1)
            .checked_mul(stride)
            .and_then(|x| x.checked_add(pb))
            .ok_or(Error::from_raw(sys::OCELOT_INVALID_SIZE))?;
        if pages.len() < needed {
            return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
        }
        check(unsafe {
            sys::ocelot_page_sync_ingest_pages(
                self.handle.as_ptr(),
                page_nos.as_ptr(),
                pages.as_ptr().cast::<c_void>(),
                stride,
                None,
                core::ptr::null_mut(),
                page_nos.len(),
            )
        })
    }

    /// Emits `cell_count` coded page-sketch cells starting at `cell_start`.
    pub fn emit_sketch(&mut self, cell_start: u32, cell_count: u32) -> Result<Vec<u8>> {
        if cell_count == 0
            || u64::from(cell_start) + u64::from(cell_count)
                > u64::from(self.plan.resolved_max_cells())
        {
            let mut dummy = [0u8; 1];
            let mut written = 0usize;
            check(unsafe {
                sys::ocelot_page_sync_emit_sketch(
                    self.handle.as_ptr(),
                    cell_start,
                    cell_count,
                    dummy.as_mut_ptr().cast::<c_void>(),
                    dummy.len(),
                    &mut written,
                )
            })?;
            return Err(Error::from_raw(sys::OCELOT_INVALID_SIZE));
        }
        let hdr = if cell_start == 0 { 48usize } else { 20usize };
        let payload = (cell_count as usize)
            .checked_mul(self.plan.sketch_cell_bytes())
            .ok_or(Error::from_raw(sys::OCELOT_INVALID_SIZE))?;
        let cap = hdr
            .checked_add(payload)
            .ok_or(Error::from_raw(sys::OCELOT_INVALID_SIZE))?;
        let mut out = vec![0u8; cap];
        let mut written = 0usize;
        check(unsafe {
            sys::ocelot_page_sync_emit_sketch(
                self.handle.as_ptr(),
                cell_start,
                cell_count,
                out.as_mut_ptr().cast::<c_void>(),
                out.len(),
                &mut written,
            )
        })?;
        out.truncate(written);
        Ok(out)
    }

    /// Builds a compact `1.0 RTT` `OCPD` delta patch on the primary from replica `OCPG` sketch frames.
    pub fn build_patch(
        &mut self,
        sketch_frames: &[&[u8]],
        primary_page_nos: &[u32],
        primary_pages: &[u8],
    ) -> Result<Vec<u8>> {
        let pb = self.plan.resolved_page_bytes();
        let mut concat = Vec::new();
        let mut lens = Vec::with_capacity(sketch_frames.len());
        for f in sketch_frames {
            concat.extend_from_slice(f);
            lens.push(f.len());
        }
        let mut tbl = ContiguousPageTable::new(primary_page_nos, primary_pages, pb, pb);
        let mut out = vec![0u8; self.plan.max_patch_bytes()];
        let mut written = 0usize;
        check(unsafe {
            sys::ocelot_page_sync_build_patch(
                self.handle.as_ptr(),
                if concat.is_empty() {
                    core::ptr::null()
                } else {
                    concat.as_ptr().cast::<c_void>()
                },
                if lens.is_empty() {
                    core::ptr::null()
                } else {
                    lens.as_ptr()
                },
                lens.len(),
                Some(rust_page_table_lookup),
                (&mut tbl as *mut ContiguousPageTable<'_>).cast::<c_void>(),
                out.as_mut_ptr().cast::<c_void>(),
                out.len(),
                &mut written,
            )
        })?;
        out.truncate(written);
        Ok(out)
    }

    /// Applies an `OCPD` (`1.0 RTT`) patch or `OCPG` (`0.5 RTT`) one-way sketch on the replica.
    pub fn apply(
        &mut self,
        wire_data: &[u8],
        replica_page_nos: &[u32],
        replica_pages: &[u8],
    ) -> Result<PageResult> {
        let pb = self.plan.resolved_page_bytes();
        let mut tbl = ContiguousPageTable::new(replica_page_nos, replica_pages, pb, pb);
        let mut res = sys::ocelot_page_result_t {
            actions: core::ptr::null(),
            action_count: 0,
            healed_pages: core::ptr::null(),
            healed_count: 0,
            deleted_count: 0,
            needs_full_fetch: core::ptr::null(),
            needs_full_fetch_count: 0,
        };
        check(unsafe {
            sys::ocelot_page_sync_apply(
                self.handle.as_ptr(),
                if wire_data.is_empty() {
                    EMPTY_FRAME_SENTINEL.as_ptr().cast::<c_void>()
                } else {
                    wire_data.as_ptr().cast::<c_void>()
                },
                wire_data.len(),
                Some(rust_page_table_lookup),
                (&mut tbl as *mut ContiguousPageTable<'_>).cast::<c_void>(),
                &mut res,
            )
        })?;

        let decode_slice = |ptr: *const sys::ocelot_page_action_t, cnt: usize| -> Vec<PageAction> {
            if cnt == 0 || ptr.is_null() {
                return Vec::new();
            }
            let raw = unsafe { core::slice::from_raw_parts(ptr, cnt) };
            let mut v = Vec::with_capacity(cnt);
            for a in raw {
                let op = PageActionOp::from_u8(a.op);
                let healed = if op == PageActionOp::Healed
                    && a.healed_offset != u32::MAX
                    && !res.healed_pages.is_null()
                {
                    Some(
                        unsafe {
                            core::slice::from_raw_parts(
                                res.healed_pages.add(a.healed_offset as usize),
                                pb,
                            )
                        }
                        .to_vec(),
                    )
                } else {
                    None
                };
                v.push(PageAction {
                    page_no: a.page_no,
                    op,
                    dirty_subblocks: a.dirty_subblocks,
                    collision_healed: a.collision_healed,
                    healed_page: healed,
                    target_digest128: a.target_digest128,
                });
            }
            v
        };

        Ok(PageResult {
            actions: decode_slice(res.actions, res.action_count),
            healed_count: res.healed_count,
            deleted_count: res.deleted_count,
            needs_full_fetch: decode_slice(res.needs_full_fetch, res.needs_full_fetch_count),
        })
    }
}
