//! Safe, idiomatic Rust bindings for `catid/ocelot` (`OCELOT_1.0`, exact 50 exports).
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
use ocelot_sys as sys;
use std::alloc::{alloc_zeroed, dealloc, Layout};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;

pub use sys::{
    OCELOT_API_VERSION, OCELOT_STREAM_FLAG_NO_S3_ESCAPE, OCELOT_STREAM_FLAG_PINSKETCH_D32,
    OCELOT_STREAM_PACKET0_CELLS, OCELOT_STREAM_PINSKETCH_BYTES,
    OCELOT_STREAM_PINSKETCH_D32_CAPACITY, OCELOT_STREAM_WIRE_CONT_HEADER_BYTES,
    OCELOT_STREAM_WIRE_FLAG_PINSKETCH_D32, OCELOT_STREAM_WIRE_FLAG_PRF_AES128_MMO,
    OCELOT_STREAM_WIRE_FLAG_S3_ESCAPE, OCELOT_STREAM_WIRE_HEADER_BYTES,
    OCELOT_STREAM_WIRE_MAGIC_ANCHOR, OCELOT_STREAM_WIRE_MAGIC_CONT, OCELOT_SYNC_DEFAULT_MTU,
    OCELOT_SYNC_FLAG_PUBLIC_SESSION, OCELOT_SYNC_MAX_DIFF, OCELOT_SYNC_MAX_MTU,
    OCELOT_SYNC_MAX_THREADS, OCELOT_SYNC_MIN_MTU, OCELOT_SYNC_VTC_BYTES, OCELOT_SYNC_WIRE_G24,
    OCELOT_SYNC_WIRE_HEADER_BYTES, OCELOT_SYNC_WIRE_MAGIC, OCELOT_SYNC_WIRE_MAJOR,
    OCELOT_SYNC_WIRE_MINOR, OCELOT_SYNC_WIRE_MODE_MASK, OCELOT_SYNC_WIRE_STATELESS,
    OCELOT_SYNC_WIRE_TIER_SHIFT, OCELOT_WORKSPACE_ALIGNMENT,
};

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

/// Streaming coded-cell algebraic degree kind.
#[repr(i32)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CellKind {
    /// Degree-2 `GF(2^64)` `PAIR3` algebraic cell (default).
    #[default]
    Pair3 = sys::OCELOT_CELL_PAIR3,
    /// Degree-1 singleton peeling cell (`S3` escape enabled by default).
    Singleton = sys::OCELOT_CELL_SINGLETON,
}

/// Streaming wire cell count/tag packing width.
#[repr(i32)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum CountWidth {
    /// Compact 8-bit signed count (`21B`/`13B`/`37B`/`69B`; `24B`/`40B` on 16B/32B singleton).
    #[default]
    Packed8 = sys::OCELOT_COUNT_PACKED8,
    /// 32-bit aligned signed count (`24B` `PAIR3` / `16B` `Singleton` on 4B/8B keys).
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

/// Returns the compiled `OCELOT_API_VERSION` (`1`).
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

/// Analytic wire-vs-raw-transfer crossover difference threshold for `(set_cardinality, key_bytes, cell_kind)`.
pub fn stream_estimated_wire_crossover(
    set_cardinality: u32,
    key_bytes: u32,
    cell_kind: CellKind,
) -> u32 {
    unsafe {
        sys::ocelot_stream_estimated_wire_crossover(
            set_cardinality,
            key_bytes,
            cell_kind as sys::ocelot_cell_kind_t,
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
    /// Coded cell degree kind (`Pair3` or `Singleton`).
    pub cell_kind: CellKind,
    /// Wire cell count/tag packing width.
    pub count_width: CountWidth,
    /// Skip-sampler degree schedule.
    pub schedule: Schedule,
    /// Keyed PRF family.
    pub prf: Prf,
    /// Runtime ISA override (`Isa::Auto` by default).
    pub isa: Isa,
    /// Disable global `S3` 2-key escape trailer on `CellKind::Singleton`.
    pub no_s3_escape: bool,
    /// Include 256 B Packet-0 `PinSketch` (`d <= 32`, `4B`/`8B` keys).
    pub pinsketch_d32: bool,
    /// Provisioned local key-index capacity (`0` = stateless O(m) emission/subtraction).
    pub max_keys: u32,
    /// Maximum coded cells per session (`1 ..= 16_777_216`).
    pub max_cells: u32,
    /// Maximum symmetric difference `|A Δ B|` (`0 ..= 2^30 - 1`).
    pub max_diff: u32,
    /// Contiguous-prefix adjacent-count peel-gate threshold × 100 (`0` = disabled).
    pub peel_gate_x100: u32,
    /// 128-bit session identifier nonce.
    pub session_id: [u8; 16],
    /// Optional 256-bit authenticated channel exporter secret.
    pub exporter: Option<[u8; 32]>,
    /// Optional 256-bit authenticated remote set commitment.
    pub remote_commitment: Option<[u8; 32]>,
}

impl StreamConfig {
    /// Constructs a validated streaming session configuration with default `Packed8`, `Schedule::Auto`, and `Prf::Aes128Mmo`.
    pub fn new(
        key_bytes: u8,
        cell_kind: CellKind,
        max_keys: u32,
        max_cells: u32,
        max_diff: u32,
    ) -> Result<Self> {
        let cfg = Self {
            key_bytes: if key_bytes == 0 { 8 } else { key_bytes },
            cell_kind,
            count_width: CountWidth::Packed8,
            schedule: Schedule::Auto,
            prf: Prf::Aes128Mmo,
            isa: Isa::Auto,
            no_s3_escape: false,
            pinsketch_d32: false,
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

    /// Builder: disables global `S3` escape trailer on `CellKind::Singleton`.
    pub const fn with_no_s3_escape(mut self, no_s3_escape: bool) -> Self {
        self.no_s3_escape = no_s3_escape;
        self
    }

    /// Builder: enables 256 B Packet-0 `PinSketch` (`d <= 32`, `4B`/`8B` keys).
    pub const fn with_pinsketch_d32(mut self, enabled: bool) -> Self {
        self.pinsketch_d32 = enabled;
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

    /// Builder: sets 32-byte authenticated remote set commitment.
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
        if self.no_s3_escape {
            flags |= sys::OCELOT_STREAM_FLAG_NO_S3_ESCAPE;
        }
        if self.pinsketch_d32 {
            flags |= sys::OCELOT_STREAM_FLAG_PINSKETCH_D32;
        }
        let raw = sys::ocelot_stream_config_t {
            key_bytes: self.key_bytes,
            cell_kind: self.cell_kind as u8,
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
    /// Wire major version (`1`).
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
        if !keys.len().is_multiple_of(kb) {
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
        if !keys.len().is_multiple_of(kb) {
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
        if !remote.len().is_multiple_of(kb) || !local.len().is_multiple_of(kb) {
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
    /// Wire major version (`1`).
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
        if !keys.len().is_multiple_of(kb) {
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
        if !keys.len().is_multiple_of(kb) {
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
        if !sorted_keys.len().is_multiple_of(kb) {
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
        if !remote.len().is_multiple_of(kb) || !local.len().is_multiple_of(kb) {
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
