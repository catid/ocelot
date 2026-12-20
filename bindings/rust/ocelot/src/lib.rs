//! Safe, idiomatic Rust bindings for `catid/ocelot` (`OCELOT_1.0`, all 61 exports).
//!
//! All workspaces are 64-byte aligned, owned by RAII [`StreamEncoder`] / [`StreamDecoder`] / [`MtScratch`]
//! handles, and freed deterministically on [`Drop`]. All handle types implement [`Send`] and
//! intentionally do **not** implement [`Sync`] because encoding and decoding mutate internal state.

#![deny(missing_docs)]

use core::ffi::{c_void, CStr};
use core::fmt;
use core::ptr::NonNull;
use ocelot_sys as sys;
use std::alloc::{alloc_zeroed, dealloc, Layout};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Condvar, Mutex};
use std::thread::JoinHandle;

pub use sys::{
    OCELOT_API_VERSION, OCELOT_STREAM_FLAG_PINSKETCH_D32, OCELOT_STREAM_FLAG_PRF_AES128_MMO,
    OCELOT_STREAM_FLAG_S3_ESCAPE, OCELOT_STREAM_PACKET0_CELLS, OCELOT_STREAM_PINSKETCH_BYTES,
    OCELOT_STREAM_PINSKETCH_D32_CAPACITY, OCELOT_STREAM_SCHED_AUTO, OCELOT_STREAM_SCHED_BETA_120,
    OCELOT_STREAM_SCHED_BETA_162, OCELOT_STREAM_SCHED_HARMONIC, OCELOT_STREAM_WIRE_CONT_HEADER_BYTES,
    OCELOT_STREAM_WIRE_HEADER_BYTES, OCELOT_STREAM_WIRE_MAGIC_ANCHOR, OCELOT_STREAM_WIRE_MAGIC_CONT,
    OCELOT_WORKSPACE_ALIGNMENT,
};

/// Coded cell profile determining wire size, algebraic degree, and key width.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum StreamProfile {
    /// 4B/8B keys: 21 B packed wire 3-core degree-2 cell (`tag32 + cnt8`).
    Pair3_21B = sys::OCELOT_STREAM_PROFILE_PAIR3_21B,
    /// 4B/8B keys: 20 B packed wire 3-core degree-2 cell (`tag24 + cnt8`).
    Pair3_20B = sys::OCELOT_STREAM_PROFILE_PAIR3_20B,
    /// 4B/8B keys: 24 B aligned wire 3-core degree-2 cell (`tag32 + cnt32`).
    Pair3_24B = sys::OCELOT_STREAM_PROFILE_PAIR3_24B,
    /// 4B/8B keys: 13 B packed wire 2-core singleton cell (`tag32 + cnt8`).
    Singleton13B = sys::OCELOT_STREAM_PROFILE_SINGLETON_13B,
    /// 4B/8B keys: 16 B aligned wire 2-core singleton cell (`tag32 + cnt32`).
    Singleton16B = sys::OCELOT_STREAM_PROFILE_SINGLETON_16B,
    /// Native 16B (128-bit) key singleton cell (24 B wire).
    Key128_24B = sys::OCELOT_STREAM_PROFILE_KEY128_24B,
    /// Native 16B (128-bit) key 3-core pair cell (37 B packed wire).
    Key128Pair3 = sys::OCELOT_STREAM_PROFILE_KEY128_PAIR3,
    /// Native 32B (256-bit) key singleton cell (40 B wire).
    Key256_40B = sys::OCELOT_STREAM_PROFILE_KEY256_40B,
    /// Native 32B (256-bit) key 3-core pair cell (69 B packed wire).
    Key256Pair3 = sys::OCELOT_STREAM_PROFILE_KEY256_PAIR3,
}

/// Runtime ISA dispatch backend selector.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Isa {
    /// Automatic CPUID / feature-detection dispatch.
    Auto = sys::OCELOT_ISA_AUTO,
    /// Pure scalar baseline kernel.
    Scalar = sys::OCELOT_ISA_SCALAR,
    /// x86-64 SSSE3 + PCLMULQDQ.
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

/// Typed status / error code returned by `libocelot`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Error {
    code: sys::ocelot_status_t,
}

impl Error {
    /// Raw C status code.
    pub const fn code(self) -> i32 {
        self.code
    }

    /// Returns `true` if more coded cells are required to finish decoding.
    pub const fn is_need_more(self) -> bool {
        self.code == sys::OCELOT_NEED_MORE || self.code == sys::OCELOT_INCOMPLETE
    }

    /// Human-readable static string from `ocelot_status_string`.
    pub fn as_str(self) -> &'static str {
        // SAFETY: `ocelot_status_string` always returns a valid static NUL-terminated ASCII string.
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

/// Non-fatal progression outcome for resumable decoding steps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecodeProgress {
    /// Reconciliation completed and verified.
    Solved,
    /// More coded cells are needed from the remote peer.
    NeedMore,
    /// Peeling paused at `pop_budget`; call [`StreamDecoder::step_peel`] again to resume.
    MoreWork,
    /// Peeling stalled on a 2-key residual; try [`StreamDecoder::try_s3_escape`] or more cells.
    Stalled,
}

/// Returns the compiled `OCELOT_API_VERSION`.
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

/// Returns the library-recommended `max_diff` bound for a set cardinality and profile.
pub fn stream_recommended_max_diff(set_cardinality: u32, key_bytes: u32, profile: StreamProfile) -> u32 {
    unsafe { sys::ocelot_stream_recommended_max_diff(set_cardinality, key_bytes, profile as u32) }
}

/// Computes the exact upper bound in bytes for a wire frame starting at `cell_start`.
pub fn stream_frame_bytes_bound(
    profile: StreamProfile,
    flags: u32,
    cell_start: u32,
    cell_count: u32,
) -> Result<usize> {
    let mut out = 0usize;
    check(unsafe {
        sys::ocelot_stream_frame_bytes_bound(profile as u32, flags, cell_start, cell_count, &mut out)
    })?;
    Ok(out)
}

/// Session configuration wrapping the exact 128-byte `ocelot_stream_config_t`.
///
/// Defaults match C's `ocelot_stream_config_init` (including `flags = OCELOT_STREAM_FLAG_S3_ESCAPE`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamConfig {
    raw: sys::ocelot_stream_config_t,
}

impl StreamConfig {
    /// Initializes a valid configuration via `ocelot_stream_config_init` (inheriting C defaults
    /// such as `OCELOT_STREAM_FLAG_S3_ESCAPE`).
    pub fn new(
        profile: StreamProfile,
        key_bytes: u32,
        max_keys: u32,
        max_cells: u32,
        max_diff: u32,
    ) -> Result<Self> {
        let mut raw = sys::ocelot_stream_config_t {
            struct_bytes: 0,
            api_version: 0,
            profile: 0,
            flags: 0,
            isa_override: 0,
            key_bytes: 0,
            max_keys: 0,
            max_cells: 0,
            max_diff: 0,
            exporter_bytes: 0,
            commitment_bytes: 0,
            reserved: 0,
            session_id: [0; 16],
            channel_exporter: [0; 32],
            remote_commitment: [0; 32],
        };
        check(unsafe {
            sys::ocelot_stream_config_init(&mut raw, core::mem::size_of::<sys::ocelot_stream_config_t>())
        })?;
        raw.profile = profile as u32;
        raw.key_bytes = key_bytes;
        raw.max_keys = max_keys;
        raw.max_cells = max_cells;
        raw.max_diff = max_diff;
        Ok(Self { raw })
    }

    /// Sets wire feature and schedule flags (`OCELOT_STREAM_FLAG_*` / `OCELOT_STREAM_SCHED_*`).
    pub fn with_flags(mut self, flags: u32) -> Self {
        self.raw.flags = flags;
        self
    }

    /// Sets an explicit ISA override (default [`Isa::Auto`]).
    pub fn with_isa_override(mut self, isa: Isa) -> Self {
        self.raw.isa_override = isa as u32;
        self
    }

    /// Sets the 16-byte session ID nonce.
    pub fn with_session_id(mut self, session_id: [u8; 16]) -> Self {
        self.raw.session_id = session_id;
        self
    }

    /// Sets an optional 32-byte authenticated channel exporter key (never transmitted on wire).
    pub fn with_channel_exporter(mut self, exporter: [u8; 32]) -> Self {
        self.raw.exporter_bytes = 32;
        self.raw.channel_exporter = exporter;
        self
    }

    /// Sets an optional 32-byte authenticated remote set commitment.
    pub fn with_remote_commitment(mut self, commitment: [u8; 32]) -> Self {
        self.raw.commitment_bytes = 32;
        self.raw.remote_commitment = commitment;
        self
    }

    /// Configured key width in bytes (`4`, `8`, `16`, or `32`).
    pub const fn key_bytes(&self) -> usize {
        self.raw.key_bytes as usize
    }

    /// Configured wire flags.
    pub const fn flags(&self) -> u32 {
        self.raw.flags
    }

    /// Required 64-byte-aligned encoder workspace size in bytes.
    pub fn encoder_workspace_bytes(&self) -> Result<usize> {
        let mut out = 0usize;
        check(unsafe { sys::ocelot_stream_encoder_workspace_bytes(&self.raw, &mut out) })?;
        Ok(out)
    }

    /// Required 64-byte-aligned MT scratch bytes for `num_threads` workers (`0` for `1` thread;
    /// scales strictly with `max_cells` rather than `max_keys` on stateful encoders).
    pub fn encoder_mt_scratch_bytes(&self, num_threads: u32) -> Result<usize> {
        let mut out = 0usize;
        check(unsafe {
            sys::ocelot_stream_encoder_mt_scratch_bytes(&self.raw, num_threads, &mut out)
        })?;
        Ok(out)
    }

    /// Required 64-byte-aligned decoder workspace size in bytes.
    pub fn decoder_workspace_bytes(&self) -> Result<usize> {
        let mut out = 0usize;
        check(unsafe { sys::ocelot_stream_decoder_workspace_bytes(&self.raw, &mut out) })?;
        Ok(out)
    }

    /// Queries the required stateless decoder MT scratch size in bytes for `num_threads`.
    pub fn decoder_mt_scratch_bytes(&self, num_threads: u32) -> Result<usize> {
        let mut out = 0usize;
        check(unsafe {
            sys::ocelot_stream_decoder_mt_scratch_bytes(&self.raw, num_threads, &mut out)
        })?;
        Ok(out)
    }

    /// Required PinSketch Packet-0 workspace sizes `(encoder_bytes, decoder_bytes)`.
    pub fn pinsketch_workspace_bytes(&self) -> Result<(usize, usize)> {
        let (mut enc, mut dec) = (0usize, 0usize);
        check(unsafe { sys::ocelot_stream_pinsketch_workspace_bytes(&self.raw, &mut enc, &mut dec) })?;
        Ok((enc, dec))
    }

    /// Exposes the underlying C config struct for FFI interop.
    pub const fn as_raw(&self) -> &sys::ocelot_stream_config_t {
        &self.raw
    }
}

/// Safe wrapper around `ocelot_stream_wire_header_t` (48-byte anchor / 16-byte continuation).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StreamWireHeader {
    /// Raw C wire header struct.
    pub raw: sys::ocelot_stream_wire_header_t,
}

impl StreamWireHeader {
    /// Serializes this header into `dst`, returning bytes written (`48` or `16`).
    pub fn encode(&self, dst: &mut [u8]) -> Result<usize> {
        let mut written = 0usize;
        check(unsafe {
            sys::ocelot_stream_wire_header_encode(
                &self.raw,
                dst.as_mut_ptr().cast::<c_void>(),
                dst.len(),
                &mut written,
            )
        })?;
        Ok(written)
    }

    /// Decodes a wire header from `src`, returning `(header, bytes_consumed)`.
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
        let mut consumed = 0usize;
        check(unsafe {
            sys::ocelot_stream_wire_header_decode(
                src.as_ptr().cast::<c_void>(),
                src.len(),
                &mut raw,
                &mut consumed,
            )
        })?;
        Ok((Self { raw }, consumed))
    }
}

/// Owned 64-byte-aligned heap arena freed on `Drop`.
struct AlignedArena {
    ptr: NonNull<u8>,
    layout: Layout,
}

impl AlignedArena {
    fn new(bytes: usize, align: usize) -> Result<Self> {
        let sz = bytes.max(align);
        let layout = Layout::from_size_align(sz, align).map_err(|_| Error {
            code: sys::OCELOT_INVALID_SIZE,
        })?;
        // SAFETY: `sz >= align > 0` and `align` is a power of two (`64`).
        // Host allocator failure maps to `OCELOT_BUFFER_TOO_SMALL` to remain distinct from
        // session `max_keys` / `max_diff` / `max_cells` `OCELOT_CAPACITY` limits [Nit-14].
        let raw = unsafe { alloc_zeroed(layout) };
        let ptr = NonNull::new(raw).ok_or(Error {
            code: sys::OCELOT_BUFFER_TOO_SMALL,
        })?;
        Ok(Self { ptr, layout })
    }

    fn as_mut_ptr(&mut self) -> *mut c_void {
        self.ptr.as_ptr().cast::<c_void>()
    }

    fn len(&self) -> usize {
        self.layout.size()
    }
}

impl Drop for AlignedArena {
    fn drop(&mut self) {
        // SAFETY: `self.ptr` was allocated with `self.layout` in `AlignedArena::new`.
        unsafe { dealloc(self.ptr.as_ptr(), self.layout) };
    }
}

static TOTAL_MT_DISPATCHES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);

/// Total multi-worker parallel dispatches executed across persistent worker pools (diagnostic counter).
#[doc(hidden)]
pub fn total_mt_dispatches() -> u64 {
    TOTAL_MT_DISPATCHES.load(std::sync::atomic::Ordering::Relaxed)
}

struct PoolState {
    generation: u64,
    stop: bool,
    task_fn: sys::ocelot_task_fn_t,
    task_ctx: usize,
    active_threads: u32,
    pending: usize,
}

struct PoolShared {
    mu: Mutex<PoolState>,
    cv: Condvar,
}

/// Pre-spawned persistent worker pool with hard epoch barriers.
///
/// Steady-state dispatch performs zero heap allocations and spawns zero OS threads.
/// If OS thread creation fails during construction, started threads are torn down
/// cleanly and the pool runs partitions synchronously on the calling thread.
struct PersistentWorkerPool {
    owner_pid: u32,
    shared: Arc<PoolShared>,
    workers: Vec<JoinHandle<()>>,
}

impl PersistentWorkerPool {
    fn new(max_threads: u32) -> Self {
        let shared = Arc::new(PoolShared {
            mu: Mutex::new(PoolState {
                generation: 0,
                stop: false,
                task_fn: None,
                task_ctx: 0,
                active_threads: 0,
                pending: 0,
            }),
            cv: Condvar::new(),
        });
        let aux = max_threads.saturating_sub(1) as usize;
        let mut workers = Vec::with_capacity(aux);
        for tid in 1..max_threads {
            let s = Arc::clone(&shared);
            let res = std::thread::Builder::new().spawn(move || {
                let mut seen_gen = 0u64;
                loop {
                    let (task_fn, task_ctx, n_thr) = {
                        let mut st = match s.mu.lock() {
                            Ok(g) => g,
                            Err(e) => e.into_inner(),
                        };
                        while !st.stop && st.generation == seen_gen {
                            st = match s.cv.wait(st) {
                                Ok(g) => g,
                                Err(e) => e.into_inner(),
                            };
                        }
                        if st.stop {
                            return;
                        }
                        seen_gen = st.generation;
                        (st.task_fn, st.task_ctx, st.active_threads)
                    };

                    if tid < n_thr {
                        if let Some(f) = task_fn {
                            let _ = catch_unwind(AssertUnwindSafe(|| {
                                // SAFETY: Caller holds epoch barrier until `pending == 0`.
                                unsafe { f(task_ctx as *mut c_void, tid, n_thr) };
                            }));
                        }
                    }

                    let mut st = match s.mu.lock() {
                        Ok(g) => g,
                        Err(e) => e.into_inner(),
                    };
                    st.pending = st.pending.saturating_sub(1);
                    if st.pending == 0 {
                        s.cv.notify_all();
                    }
                }
            });
            match res {
                Ok(h) => workers.push(h),
                Err(_) => {
                    // Tear down started threads cleanly and run synchronously
                    {
                        let mut st = match shared.mu.lock() {
                            Ok(g) => g,
                            Err(e) => e.into_inner(),
                        };
                        st.stop = true;
                        shared.cv.notify_all();
                    }
                    for h in workers.drain(..) {
                        let _ = h.join();
                    }
                    {
                        let mut st = match shared.mu.lock() {
                            Ok(g) => g,
                            Err(e) => e.into_inner(),
                        };
                        st.stop = false;
                    }
                    break;
                }
            }
        }
        Self {
            owner_pid: std::process::id(),
            shared,
            workers,
        }
    }

    fn dispatch(&self, n_threads: u32, task_fn: sys::ocelot_task_fn_t, task_ctx: *mut c_void) {
        let Some(f) = task_fn else {
            return;
        };
        // If inherited across `fork()`, parent worker threads vanished; fall back synchronously [Nit-11]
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

        let worker_count = self.workers.len();
        {
            let mut st = match self.shared.mu.lock() {
                Ok(g) => g,
                Err(e) => e.into_inner(),
            };
            st.task_fn = Some(f);
            st.task_ctx = task_ctx as usize;
            st.active_threads = n_threads;
            st.pending = worker_count;
            st.generation = st.generation.wrapping_add(1);
            TOTAL_MT_DISPATCHES.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            self.shared.cv.notify_all();
        }

        // Calling thread executes partition 0 concurrently with persistent workers 1..n-1
        let _ = catch_unwind(AssertUnwindSafe(|| {
            unsafe { f(task_ctx, 0, n_threads) };
        }));

        // Hard epoch barrier: wait for every worker before returning to C++
        let mut st = match self.shared.mu.lock() {
            Ok(g) => g,
            Err(e) => e.into_inner(),
        };
        while st.pending > 0 {
            st = match self.shared.cv.wait(st) {
                Ok(g) => g,
                Err(e) => e.into_inner(),
            };
        }
        st.task_fn = None;
        st.task_ctx = 0;
        st.active_threads = 0;
    }
}

impl Drop for PersistentWorkerPool {
    fn drop(&mut self) {
        if self.workers.is_empty() {
            return;
        }
        if self.owner_pid != std::process::id() {
            // Suppress JoinHandle::drop (pthread_detach) on inherited parent thread IDs after fork() [R4-P2-05]!
            core::mem::forget(core::mem::take(&mut self.workers));
            return;
        }
        {
            let mut st = match self.shared.mu.lock() {
                Ok(g) => g,
                Err(e) => e.into_inner(),
            };
            st.stop = true;
            self.shared.cv.notify_all();
        }
        for h in self.workers.drain(..) {
            let _ = h.join();
        }
    }
}

/// Panic-safe `extern "C"` runner dispatching through a pre-spawned [`PersistentWorkerPool`].
///
/// Performs strictly zero heap allocations and zero OS thread spawns on the hot path.
unsafe extern "C" fn persistent_pool_runner(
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
        // SAFETY: `pool_ctx` points to the caller's `&PersistentWorkerPool` alive for the C call.
        let pool = unsafe { &*(pool_ctx as *const PersistentWorkerPool) };
        pool.dispatch(n_threads, task_fn, task_ctx);
    }));
}

/// Reusable 64-byte-aligned multi-threaded scratch buffer and persistent worker pool
/// for strictly zero-allocation, zero-thread-spawn MT ingestion on the hot path.
///
/// Implements [`Send`] and intentionally does **not** implement [`Sync`].
pub struct MtScratch {
    arena: AlignedArena,
    pool: PersistentWorkerPool,
    max_threads: u32,
}

// SAFETY: `MtScratch` exclusively owns its `AlignedArena` and `PersistentWorkerPool`.
unsafe impl Send for MtScratch {}

impl MtScratch {
    /// Allocates a reusable 64-byte-aligned scratch buffer and persistent worker pool
    /// sized for `config` and `max_threads`.
    pub fn new(config: StreamConfig, max_threads: u32) -> Result<Self> {
        if max_threads == 0 {
            return Err(Error {
                code: sys::OCELOT_INVALID_SIZE,
            });
        }
        let total = config.encoder_mt_scratch_bytes(max_threads)?;
        Self::from_bytes(total, max_threads)
    }

    /// Allocates reusable 64-byte-aligned MT scratch + worker pool for stateless [`StreamDecoder::ingest_local_batch_mt_with_scratch`].
    pub fn new_stream_decoder(config: StreamConfig, max_threads: u32) -> Result<Self> {
        if max_threads == 0 {
            return Err(Error {
                code: sys::OCELOT_INVALID_SIZE,
            });
        }
        let total = config.decoder_mt_scratch_bytes(max_threads)?;
        Self::from_bytes(total, max_threads)
    }

    /// Allocates reusable 64-byte-aligned MT scratch + worker pool for [`SyncEncoder::ingest_batch_mt_with_scratch`].
    pub fn new_sync(config: SyncConfig, max_threads: u32) -> Result<Self> {
        if max_threads == 0 || max_threads > sys::OCELOT_SYNC_MAX_THREADS {
            return Err(Error {
                code: sys::OCELOT_INVALID_SIZE,
            });
        }
        let total = config.encoder_mt_scratch_bytes(max_threads)?;
        Self::from_bytes(total, max_threads)
    }

    /// Allocates reusable 64-byte-aligned MT scratch + worker pool for [`SyncDecoder`] MT ingestion and decoding.
    pub fn new_sync_decoder(config: SyncConfig, max_threads: u32) -> Result<Self> {
        if max_threads == 0 || max_threads > sys::OCELOT_SYNC_MAX_THREADS {
            return Err(Error {
                code: sys::OCELOT_INVALID_SIZE,
            });
        }
        let total = config.decoder_mt_scratch_bytes(max_threads)?;
        Self::from_bytes(total, max_threads)
    }

    /// Allocates reusable 64-byte-aligned MT scratch + worker pool sized for both [`SyncEncoder`] and [`SyncDecoder`].
    pub fn new_sync_bidirectional(config: SyncConfig, max_threads: u32) -> Result<Self> {
        if max_threads == 0 || max_threads > sys::OCELOT_SYNC_MAX_THREADS {
            return Err(Error {
                code: sys::OCELOT_INVALID_SIZE,
            });
        }
        let enc_b = config.encoder_mt_scratch_bytes(max_threads)?;
        let dec_b = config.decoder_mt_scratch_bytes(max_threads)?;
        Self::from_bytes(enc_b.max(dec_b), max_threads)
    }

    fn from_bytes(total: usize, max_threads: u32) -> Result<Self> {
        let arena = AlignedArena::new(total, workspace_alignment())?;
        let pool = PersistentWorkerPool::new(max_threads);
        Ok(Self {
            arena,
            pool,
            max_threads,
        })
    }

    /// Maximum thread count this scratch buffer can serve without reallocating.
    pub const fn max_threads(&self) -> u32 {
        self.max_threads
    }

    /// Total allocated scratch size in bytes.
    pub fn byte_len(&self) -> usize {
        self.arena.len()
    }
}

/// Owned, 64-byte-aligned Ocelot encoder session.
///
/// Implements [`Send`] (safe to transfer between threads) and intentionally does **not**
/// implement [`Sync`] (all mutations require `&mut self`).
pub struct StreamEncoder {
    handle: NonNull<sys::ocelot_stream_encoder_t>,
    _arena: AlignedArena,
    config: StreamConfig,
    mt_unit_bytes: usize,
    mt_scratch: Option<MtScratch>,
}

// SAFETY: `StreamEncoder` owns both its opaque C handle and backing arenas exclusively.
// No thread-local state is stored inside `ocelot_stream_encoder_t`.
unsafe impl Send for StreamEncoder {}

impl StreamEncoder {
    /// Allocates a 64-byte-aligned workspace and initializes an encoder.
    pub fn new(config: StreamConfig) -> Result<Self> {
        let ws = config.encoder_workspace_bytes()?;
        let mt_unit = config.encoder_mt_scratch_bytes(2)?;
        let align = workspace_alignment();
        let mut arena = AlignedArena::new(ws, align)?;
        let mut raw_ptr: *mut sys::ocelot_stream_encoder_t = core::ptr::null_mut();
        check(unsafe {
            sys::ocelot_stream_encoder_init(config.as_raw(), arena.as_mut_ptr(), arena.len(), &mut raw_ptr)
        })?;
        let handle = NonNull::new(raw_ptr).ok_or(Error {
            code: sys::OCELOT_BAD_STATE,
        })?;
        Ok(Self {
            handle,
            _arena: arena,
            config,
            mt_unit_bytes: mt_unit,
            mt_scratch: None,
        })
    }

    /// Pre-allocates internal reusable MT scratch and persistent worker pool for up to
    /// `max_threads` so subsequent [`StreamEncoder::ingest_batch_mt`] calls perform zero heap
    /// allocations and spawn zero OS threads.
    pub fn reserve_mt_scratch(&mut self, max_threads: u32) -> Result<()> {
        if max_threads == 0 {
            return Err(Error {
                code: sys::OCELOT_INVALID_SIZE,
            });
        }
        let need = self
            .mt_unit_bytes
            .checked_mul((max_threads - 1) as usize)
            .ok_or(Error {
                code: sys::OCELOT_INVALID_SIZE,
            })?;
        let enough = self
            .mt_scratch
            .as_ref()
            .is_some_and(|s| s.arena.len() >= need && s.max_threads >= max_threads);
        if !enough {
            self.mt_scratch = Some(MtScratch::from_bytes(need, max_threads)?);
        }
        Ok(())
    }

    /// Resets the encoder (optionally retaining ingested keys when `keep_keys` is `true`).
    pub fn reset(&mut self, config: StreamConfig, keep_keys: bool) -> Result<()> {
        let _new_ws = config.encoder_workspace_bytes()?;
        let new_mt_unit = config.encoder_mt_scratch_bytes(2)?;
        check(unsafe {
            sys::ocelot_stream_encoder_reset(self.handle.as_ptr(), config.as_raw(), u32::from(keep_keys))
        })?;
        self.config = config;
        self.mt_unit_bytes = new_mt_unit;
        Ok(())
    }

    /// Ingests a contiguous slice of fixed-width keys (`keys.len()` must be a multiple of `key_bytes`).
    pub fn ingest_batch(&mut self, keys: &[u8]) -> Result<()> {
        let kb = self.config.key_bytes();
        if keys.len().checked_rem(kb) != Some(0) {
            return Err(Error {
                code: sys::OCELOT_INVALID_SIZE,
            });
        }
        let count = keys.len() / kb;
        let ptr = if count == 0 {
            core::ptr::null()
        } else {
            keys.as_ptr().cast::<c_void>()
        };
        check(unsafe { sys::ocelot_stream_encoder_ingest_batch(self.handle.as_ptr(), ptr, count) })
    }

    /// Lock-free multi-threaded batch ingestion using a caller-owned reusable [`MtScratch`]
    /// (strictly zero heap allocations and zero OS thread spawns on the hot path).
    pub fn ingest_batch_mt_with_scratch(
        &mut self,
        keys: &[u8],
        num_threads: u32,
        scratch: &mut MtScratch,
    ) -> Result<()> {
        let kb = self.config.key_bytes();
        if keys.len().checked_rem(kb) != Some(0) || num_threads == 0 {
            return Err(Error {
                code: sys::OCELOT_INVALID_SIZE,
            });
        }
        let count = keys.len() / kb;
        if num_threads > 1 {
            let req_threads = if count >= 2 {
                num_threads.min(u32::try_from(count).unwrap_or(u32::MAX))
            } else {
                num_threads
            };
            let need = self
                .mt_unit_bytes
                .checked_mul((req_threads - 1) as usize)
                .ok_or(Error {
                    code: sys::OCELOT_INVALID_SIZE,
                })?;
            if scratch.arena.len() < need {
                return Err(Error {
                    code: sys::OCELOT_BUFFER_TOO_SMALL,
                });
            }
        }
        // P0-11: short-circuit <= 1 key or 1 thread directly without waking workers
        if count == 0 {
            return Ok(());
        }
        if count == 1 || num_threads == 1 {
            return check(unsafe {
                sys::ocelot_stream_encoder_ingest_batch(
                    self.handle.as_ptr(),
                    keys.as_ptr().cast::<c_void>(),
                    count,
                )
            });
        }
        let eff_threads = num_threads.min(u32::try_from(count).unwrap_or(u32::MAX));
        let pool_ptr = (&scratch.pool as *const PersistentWorkerPool) as *mut c_void;
        check(unsafe {
            sys::ocelot_stream_encoder_ingest_batch_mt(
                self.handle.as_ptr(),
                keys.as_ptr().cast::<c_void>(),
                count,
                eff_threads,
                Some(persistent_pool_runner),
                pool_ptr,
                scratch.arena.as_mut_ptr(),
                scratch.arena.len(),
            )
        })
    }

    /// Lock-free multi-threaded batch ingestion reusing an internal cached scratch arena
    /// and persistent worker pool (short-circuits `<= 1` key or `1` thread with `0 B`
    /// scratch allocation; zero hot-path allocations after [`StreamEncoder::reserve_mt_scratch`]).
    pub fn ingest_batch_mt(&mut self, keys: &[u8], num_threads: u32) -> Result<()> {
        let kb = self.config.key_bytes();
        if keys.len().checked_rem(kb) != Some(0) || num_threads == 0 {
            return Err(Error {
                code: sys::OCELOT_INVALID_SIZE,
            });
        }
        let count = keys.len() / kb;
        // P0-11: short-circuit <= 1 key or 1 thread BEFORE reserving MT scratch (0 B allocated!)
        if count == 0 {
            return Ok(());
        }
        if count == 1 || num_threads == 1 {
            return check(unsafe {
                sys::ocelot_stream_encoder_ingest_batch(
                    self.handle.as_ptr(),
                    keys.as_ptr().cast::<c_void>(),
                    count,
                )
            });
        }
        let eff_threads = num_threads.min(u32::try_from(count).unwrap_or(u32::MAX));
        self.reserve_mt_scratch(eff_threads)?;
        let scratch = self.mt_scratch.as_mut().expect("reserved above");
        let pool_ptr = (&scratch.pool as *const PersistentWorkerPool) as *mut c_void;
        check(unsafe {
            sys::ocelot_stream_encoder_ingest_batch_mt(
                self.handle.as_ptr(),
                keys.as_ptr().cast::<c_void>(),
                count,
                eff_threads,
                Some(persistent_pool_runner),
                pool_ptr,
                scratch.arena.as_mut_ptr(),
                scratch.arena.len(),
            )
        })
    }

    /// Incrementally inserts a single key of width `config.key_bytes()`.
    pub fn add_key(&mut self, key: &[u8]) -> Result<()> {
        if key.len() != self.config.key_bytes() {
            return Err(Error {
                code: sys::OCELOT_INVALID_SIZE,
            });
        }
        check(unsafe {
            sys::ocelot_stream_encoder_add_key(self.handle.as_ptr(), key.as_ptr().cast::<c_void>())
        })
    }

    /// Incrementally removes a previously added key of width `config.key_bytes()`.
    pub fn remove_key(&mut self, key: &[u8]) -> Result<()> {
        if key.len() != self.config.key_bytes() {
            return Err(Error {
                code: sys::OCELOT_INVALID_SIZE,
            });
        }
        check(unsafe {
            sys::ocelot_stream_encoder_remove_key(self.handle.as_ptr(), key.as_ptr().cast::<c_void>())
        })
    }

    /// Homomorphically merges a disjoint partial encoder (`src`) into `self`.
    pub fn merge_partial(&mut self, src: &StreamEncoder) -> Result<()> {
        check(unsafe { sys::ocelot_stream_encoder_merge_partial(self.handle.as_ptr(), src.handle.as_ptr()) })
    }

    /// Emits coded cells `[cell_start .. cell_start + cell_count)` into `dst`, returning bytes written.
    pub fn emit_cells(&mut self, cell_start: u32, cell_count: u32, dst: &mut [u8]) -> Result<usize> {
        let mut written = 0usize;
        check(unsafe {
            sys::ocelot_stream_encoder_emit_cells(
                self.handle.as_ptr(),
                cell_start,
                cell_count,
                dst.as_mut_ptr().cast::<c_void>(),
                dst.len(),
                &mut written,
            )
        })?;
        Ok(written)
    }

    /// Emits Packet 0 (anchor header + PinSketch when enabled + initial coded cells) into `dst`.
    pub fn emit_packet0(&mut self, dst: &mut [u8]) -> Result<usize> {
        let mut written = 0usize;
        check(unsafe {
            sys::ocelot_stream_encoder_emit_packet0(
                self.handle.as_ptr(),
                dst.as_mut_ptr().cast::<c_void>(),
                dst.len(),
                &mut written,
            )
        })?;
        Ok(written)
    }

    /// Returns a copy of the active session configuration.
    pub const fn config(&self) -> StreamConfig {
        self.config
    }
}

/// Verified directional reconciliation difference: `(A \ B, B \ A)`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReconcileDiff {
    /// Sorted contiguous fixed-width keys present only on the remote peer (`A \ B`).
    pub only_remote: Vec<u8>,
    /// Sorted contiguous fixed-width keys present only on the local peer (`B \ A`).
    pub only_local: Vec<u8>,
    /// Width of each key in bytes.
    pub key_bytes: usize,
}

impl ReconcileDiff {
    /// Iterator over keys in `A \ B`.
    pub fn remote_keys(&self) -> impl Iterator<Item = &[u8]> {
        self.only_remote.chunks_exact(self.key_bytes)
    }

    /// Iterator over keys in `B \ A`.
    pub fn local_keys(&self) -> impl Iterator<Item = &[u8]> {
        self.only_local.chunks_exact(self.key_bytes)
    }
}

/// Owned, 64-byte-aligned Ocelot resumable streaming decoder.
///
/// Implements [`Send`] and intentionally does **not** implement [`Sync`].
/// 4x8 burst-aware frame bijection on slots `1..=32`.
pub fn stream_burst_interleave32_frame(slot_idx: u32) -> u32 {
    unsafe { sys::ocelot_stream_burst_interleave32_frame(slot_idx) }
}

/// Maps transmission slot `tx_slot` to a logical 16-cell frame index with optional spaced anchor retry.
pub fn stream_schedule_tx_frame(tx_slot: u32, anchor_dup_slot: u32, use_interleave32: bool) -> u32 {
    unsafe { sys::ocelot_stream_schedule_tx_frame(tx_slot, anchor_dup_slot, u32::from(use_interleave32)) }
}

/// Safe Ocelot 1.0 streaming Rateless-IBLT / PinSketch set-reconciliation decoder.
pub struct StreamDecoder {
    handle: NonNull<sys::ocelot_stream_decoder_t>,
    _arena: AlignedArena,
    config: StreamConfig,
    mt_scratch: Option<MtScratch>,
}

// SAFETY: `StreamDecoder` owns its opaque C handle and backing `AlignedArena` exclusively.
unsafe impl Send for StreamDecoder {}

impl StreamDecoder {
    /// Allocates a 64-byte-aligned workspace and initializes a decoder.
    pub fn new(config: StreamConfig) -> Result<Self> {
        let ws = config.decoder_workspace_bytes()?;
        let align = workspace_alignment();
        let mut arena = AlignedArena::new(ws, align)?;
        let mut raw_ptr: *mut sys::ocelot_stream_decoder_t = core::ptr::null_mut();
        check(unsafe {
            sys::ocelot_stream_decoder_init(config.as_raw(), arena.as_mut_ptr(), arena.len(), &mut raw_ptr)
        })?;
        let handle = NonNull::new(raw_ptr).ok_or(Error {
            code: sys::OCELOT_BAD_STATE,
        })?;
        Ok(Self {
            handle,
            _arena: arena,
            config,
            mt_scratch: None,
        })
    }

    /// Resets the decoder (optionally preserving local set keys when `keep_keys` is `true`).
    pub fn reset(&mut self, config: StreamConfig, keep_keys: bool) -> Result<()> {
        check(unsafe {
            sys::ocelot_stream_decoder_reset(self.handle.as_ptr(), config.as_raw(), u32::from(keep_keys))
        })?;
        self.config = config;
        Ok(())
    }

    /// Ingests the local peer's contiguous fixed-width keys (`B`).
    pub fn ingest_local_batch(&mut self, keys: &[u8]) -> Result<()> {
        let kb = self.config.key_bytes();
        if keys.len().checked_rem(kb) != Some(0) {
            return Err(Error {
                code: sys::OCELOT_INVALID_SIZE,
            });
        }
        let count = keys.len() / kb;
        let ptr = if count == 0 {
            core::ptr::null()
        } else {
            keys.as_ptr().cast::<c_void>()
        };
        check(unsafe { sys::ocelot_stream_decoder_ingest_local_batch(self.handle.as_ptr(), ptr, count) })
    }

    /// Ingests a remote wire frame (Packet 0 anchor or continuation frame).
    pub fn ingest_remote_frame(&mut self, frame: &[u8]) -> Result<()> {
        check(unsafe {
            sys::ocelot_stream_decoder_ingest_remote_frame(
                self.handle.as_ptr(),
                frame.as_ptr().cast::<c_void>(),
                frame.len(),
            )
        })
    }

    /// Attempts 1-RTT Packet-0 PinSketch algebraic recovery (`d <= 32`).
    pub fn try_packet0(&mut self) -> Result<DecodeProgress> {
        let st = unsafe { sys::ocelot_stream_decoder_try_packet0(self.handle.as_ptr()) };
        match st {
            sys::OCELOT_OK => Ok(DecodeProgress::Solved),
            sys::OCELOT_STALLED => Ok(DecodeProgress::Stalled),
            sys::OCELOT_NEED_MORE | sys::OCELOT_INCOMPLETE => Ok(DecodeProgress::NeedMore),
            _ => Err(Error { code: st }),
        }
    }

    /// Runs up to `pop_budget` peeling steps (pass `u32::MAX` or call [`StreamDecoder::peel_all`] for unbounded).
    pub fn step_peel(&mut self, pop_budget: u32) -> Result<DecodeProgress> {
        let st = unsafe { sys::ocelot_stream_decoder_step_peel(self.handle.as_ptr(), pop_budget) };
        match st {
            sys::OCELOT_OK => Ok(DecodeProgress::Solved),
            sys::OCELOT_NEED_MORE | sys::OCELOT_INCOMPLETE => Ok(DecodeProgress::NeedMore),
            sys::OCELOT_MORE_WORK => Ok(DecodeProgress::MoreWork),
            sys::OCELOT_STALLED => Ok(DecodeProgress::Stalled),
            _ => Err(Error { code: st }),
        }
    }

    /// Runs peeling to completion (unbounded `u32::MAX` budget).
    pub fn peel_all(&mut self) -> Result<DecodeProgress> {
        loop {
            let prog = self.step_peel(u32::MAX)?;
            if prog != DecodeProgress::MoreWork {
                return Ok(prog);
            }
        }
    }

    /// Attempts global `S_3` 2-key algebraic escape on a stalled singleton residual.
    pub fn try_s3_escape(&mut self) -> Result<DecodeProgress> {
        let st = unsafe { sys::ocelot_stream_decoder_try_s3_escape(self.handle.as_ptr()) };
        match st {
            sys::OCELOT_OK => Ok(DecodeProgress::Solved),
            sys::OCELOT_NEED_MORE | sys::OCELOT_INCOMPLETE => Ok(DecodeProgress::NeedMore),
            sys::OCELOT_STALLED => Ok(DecodeProgress::Stalled),
            _ => Err(Error { code: st }),
        }
    }

    /// Returns verified `(only_remote_count, only_local_count)` once solved.
    pub fn diff_counts(&self) -> Result<(usize, usize)> {
        let (mut nr, mut nl) = (0usize, 0usize);
        check(unsafe { sys::ocelot_stream_decoder_diff_counts(self.handle.as_ptr(), &mut nr, &mut nl) })?;
        Ok((nr, nl))
    }

    /// Extracts the sorted verified directional differences `(A \ B, B \ A)`.
    pub fn extract_diff(&self) -> Result<ReconcileDiff> {
        let (nr, nl) = self.diff_counts()?;
        let kb = self.config.key_bytes();
        let rem_bytes = nr.checked_mul(kb).ok_or(Error {
            code: sys::OCELOT_INVALID_SIZE,
        })?;
        let loc_bytes = nl.checked_mul(kb).ok_or(Error {
            code: sys::OCELOT_INVALID_SIZE,
        })?;
        let mut only_remote = vec![0u8; rem_bytes];
        let mut only_local = vec![0u8; loc_bytes];
        let r_ptr = if nr == 0 {
            core::ptr::null_mut()
        } else {
            only_remote.as_mut_ptr().cast::<c_void>()
        };
        let l_ptr = if nl == 0 {
            core::ptr::null_mut()
        } else {
            only_local.as_mut_ptr().cast::<c_void>()
        };
        check(unsafe {
            sys::ocelot_stream_decoder_extract_diff(self.handle.as_ptr(), r_ptr, nr, l_ptr, nl)
        })?;
        Ok(ReconcileDiff {
            only_remote,
            only_local,
            key_bytes: kb,
        })
    }

    /// Returns `true` if the Frame-0 session anchor has been ingested.
    pub fn has_anchor(&self) -> bool {
        unsafe { sys::ocelot_stream_decoder_has_anchor(self.handle.as_ptr()) != 0 }
    }

    /// Returns the exact gap-free contiguous received prefix length `[0, n)` in coded cells.
    pub fn contiguous_prefix_cells(&self) -> u32 {
        unsafe { sys::ocelot_stream_decoder_contiguous_prefix_cells(self.handle.as_ptr()) }
    }

    /// Lock-free stateless (`max_keys == 0`) multi-threaded local-key ingestion with caller-owned [`MtScratch`].
    pub fn ingest_local_batch_mt_with_scratch(
        &mut self,
        keys: &[u8],
        num_threads: u32,
        scratch: &mut MtScratch,
    ) -> Result<()> {
        let kb = self.config.key_bytes();
        if keys.len().checked_rem(kb) != Some(0) {
            return Err(Error {
                code: sys::OCELOT_INVALID_SIZE,
            });
        }
        check(unsafe { sys::ocelot_stream_decoder_ingest_local_batch(self.handle.as_ptr(), core::ptr::null(), 0) })?;
        if self.config.as_raw().max_keys != 0 {
            return Err(Error {
                code: sys::OCELOT_INVALID_INPUT,
            });
        }
        if num_threads == 0 {
            return Err(Error {
                code: sys::OCELOT_INVALID_SIZE,
            });
        }
        let count = keys.len() / kb;
        if num_threads > 1 {
            let req_threads = if count >= 2 {
                num_threads.min(u32::try_from(count).unwrap_or(u32::MAX))
            } else {
                num_threads
            };
            let need = self.config.decoder_mt_scratch_bytes(req_threads)?;
            if scratch.arena.len() < need || scratch.max_threads < req_threads {
                return Err(Error {
                    code: sys::OCELOT_BUFFER_TOO_SMALL,
                });
            }
        }
        if count == 0 || count == 1 || num_threads == 1 {
            return self.ingest_local_batch(keys);
        }
        let eff_threads = num_threads.min(u32::try_from(count).unwrap_or(u32::MAX));
        let pool_ptr = (&scratch.pool as *const PersistentWorkerPool) as *mut c_void;
        check(unsafe {
            sys::ocelot_stream_decoder_ingest_local_batch_mt(
                self.handle.as_ptr(),
                keys.as_ptr().cast::<c_void>(),
                count,
                eff_threads,
                Some(persistent_pool_runner),
                pool_ptr,
                scratch.arena.as_mut_ptr(),
                scratch.arena.len(),
            )
        })
    }

    /// Lock-free stateless (`max_keys == 0`) multi-threaded local-key ingestion using cached internal scratch.
    pub fn ingest_local_batch_mt(&mut self, keys: &[u8], num_threads: u32) -> Result<()> {
        let kb = self.config.key_bytes();
        if keys.len().checked_rem(kb) != Some(0) {
            return Err(Error {
                code: sys::OCELOT_INVALID_SIZE,
            });
        }
        check(unsafe { sys::ocelot_stream_decoder_ingest_local_batch(self.handle.as_ptr(), core::ptr::null(), 0) })?;
        if self.config.as_raw().max_keys != 0 {
            return Err(Error {
                code: sys::OCELOT_INVALID_INPUT,
            });
        }
        if num_threads == 0 {
            return Err(Error {
                code: sys::OCELOT_INVALID_SIZE,
            });
        }
        let count = keys.len() / kb;
        if num_threads == 1 || count < 131_072 {
            return self.ingest_local_batch(keys);
        }
        let eff_threads = num_threads.min(u32::try_from(count).unwrap_or(u32::MAX));
        let need = self.config.decoder_mt_scratch_bytes(eff_threads)?;
        let enough = self
            .mt_scratch
            .as_ref()
            .is_some_and(|s| s.arena.len() >= need && s.max_threads >= eff_threads);
        if !enough {
            self.mt_scratch = Some(MtScratch::from_bytes(need, eff_threads)?);
        }
        let scratch = self.mt_scratch.as_mut().unwrap();
        let pool_ptr = (&scratch.pool as *const PersistentWorkerPool) as *mut c_void;
        check(unsafe {
            sys::ocelot_stream_decoder_ingest_local_batch_mt(
                self.handle.as_ptr(),
                keys.as_ptr().cast::<c_void>(),
                count,
                eff_threads,
                Some(persistent_pool_runner),
                pool_ptr,
                scratch.arena.as_mut_ptr(),
                scratch.arena.len(),
            )
        })
    }

    /// Configures the contiguous-prefix adjacent-count peel gate (`0` = stock disabled).
    pub fn set_peel_gate(&mut self, threshold_x100: u32) -> Result<()> {
        check(unsafe { sys::ocelot_stream_decoder_set_peel_gate(self.handle.as_ptr(), threshold_x100) })
    }

    /// Executes a gated streaming peel step (bypasses suppression on any gap or `force_final_peel`).
    pub fn step_peel_gated(
        &mut self,
        pop_budget: u32,
        force_final_peel: bool,
    ) -> Result<DecodeProgress> {
        let st = unsafe {
            sys::ocelot_stream_decoder_step_peel_gated(
                self.handle.as_ptr(),
                pop_budget,
                u32::from(force_final_peel),
            )
        };
        match st {
            sys::OCELOT_OK => Ok(DecodeProgress::Solved),
            sys::OCELOT_NEED_MORE | sys::OCELOT_INCOMPLETE => Ok(DecodeProgress::NeedMore),
            sys::OCELOT_MORE_WORK => Ok(DecodeProgress::MoreWork),
            sys::OCELOT_STALLED => Ok(DecodeProgress::Stalled),
            _ => Err(Error { code: st }),
        }
    }
}


// =========================================================================
// Safe One-Way Rateless Sync (`ocelot_sync_*`, `OCSY` 1.0) Wrappers
// =========================================================================

pub use sys::{
    OCELOT_SYNC_DEFAULT_MTU, OCELOT_SYNC_FLAG_BORROW_SORTED, OCELOT_SYNC_FLAG_G24,
    OCELOT_SYNC_MAX_DIFF, OCELOT_SYNC_MAX_MTU, OCELOT_SYNC_MAX_THREADS, OCELOT_SYNC_MIN_MTU,
    OCELOT_SYNC_VTC_BYTES, OCELOT_SYNC_WIRE_G24, OCELOT_SYNC_WIRE_HEADER_BYTES,
    OCELOT_SYNC_WIRE_MAGIC, OCELOT_SYNC_WIRE_MAJOR, OCELOT_SYNC_WIRE_MINOR,
    OCELOT_SYNC_WIRE_STATELESS,
};

/// Type alias for reusable `ocelot_sync_*` multi-threaded scratch + persistent worker pool.
pub type SyncMtScratch = MtScratch;

/// One-way rateless synchronization coding profile.
#[repr(u32)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SyncProfile {
    /// Coupled Split-Haar BCH3 (`G12`, optional `G24`) + 128-group M4RI + 11-row GF(256) completion.
    Gold = sys::OCELOT_SYNC_PROFILE_GOLD,
}

/// Session configuration wrapping the exact 128-byte `ocelot_sync_config_t`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncConfig {
    raw: sys::ocelot_sync_config_t,
}

impl SyncConfig {
    /// Initializes a valid configuration via `ocelot_sync_config_init`.
    pub fn new(
        profile: SyncProfile,
        key_bytes: u32,
        max_keys: u32,
        max_diff: u32,
    ) -> Result<Self> {
        let mut raw = sys::ocelot_sync_config_t {
            struct_bytes: 0,
            api_version: 0,
            profile: 0,
            flags: 0,
            isa_override: 0,
            key_bytes: 0,
            max_keys: 0,
            max_diff: 0,
            exporter_bytes: 0,
            mtu_bytes: 0,
            session_id: [0; 16],
            channel_exporter: [0; 32],
            reserved: [0; 40],
        };
        check(unsafe {
            sys::ocelot_sync_config_init(&mut raw, core::mem::size_of::<sys::ocelot_sync_config_t>())
        })?;
        raw.profile = profile as u32;
        raw.key_bytes = key_bytes;
        raw.max_keys = max_keys;
        raw.max_diff = max_diff;
        let cfg = Self { raw };
        let _ = cfg.encoder_workspace_bytes()?;
        Ok(cfg)
    }

    /// Convenience constructor for the default `SyncProfile::Gold` profile.
    pub fn gold(key_bytes: u32, max_keys: u32, max_diff: u32) -> Result<Self> {
        Self::new(SyncProfile::Gold, key_bytes, max_keys, max_diff)
    }

    /// Sets `OCELOT_SYNC_FLAG_*` bitmask (`OCELOT_SYNC_FLAG_G24`, `OCELOT_SYNC_FLAG_BORROW_SORTED`).
    pub fn with_flags(mut self, flags: u32) -> Self {
        self.raw.flags = flags;
        self
    }

    /// Sets maximum wire frame MTU in `[96, 8192]`.
    pub fn with_mtu_bytes(mut self, mtu_bytes: u32) -> Self {
        self.raw.mtu_bytes = mtu_bytes;
        self
    }

    /// Sets explicit ISA override.
    pub fn with_isa(mut self, isa: Isa) -> Self {
        self.raw.isa_override = isa as u32;
        self
    }

    /// Sets the 128-bit session nonce / salt ID.
    pub fn with_session_id(mut self, session_id: [u8; 16]) -> Self {
        self.raw.session_id = session_id;
        self
    }

    /// Binds a 256-bit TLS / Noise / QUIC channel exporter secret.
    pub fn with_channel_exporter(mut self, exporter: [u8; 32]) -> Self {
        self.raw.exporter_bytes = 32;
        self.raw.channel_exporter = exporter;
        self
    }

    /// Key width in bytes (`8`, `16`, or `32`).
    pub const fn key_bytes(&self) -> usize {
        self.raw.key_bytes as usize
    }

    /// Configured flags bitmask.
    pub const fn flags(&self) -> u32 {
        self.raw.flags
    }

    /// Configured MTU in bytes.
    pub const fn mtu_bytes(&self) -> u32 {
        self.raw.mtu_bytes
    }

    /// Configured `max_keys` (`0` = stateless mod-4 orientation).
    pub const fn max_keys(&self) -> u32 {
        self.raw.max_keys
    }

    /// Configured `max_diff`.
    pub const fn max_diff(&self) -> u32 {
        self.raw.max_diff
    }

    /// Borrows the raw C configuration struct.
    pub const fn as_raw(&self) -> &sys::ocelot_sync_config_t {
        &self.raw
    }

    /// Queries the required 64-byte-aligned encoder workspace size in bytes.
    pub fn encoder_workspace_bytes(&self) -> Result<usize> {
        let mut out = 0usize;
        check(unsafe { sys::ocelot_sync_encoder_workspace_bytes(&self.raw, &mut out) })?;
        Ok(out)
    }

    /// Queries the required encoder MT scratch size in bytes for `num_threads`.
    pub fn encoder_mt_scratch_bytes(&self, num_threads: u32) -> Result<usize> {
        let mut out = 0usize;
        check(unsafe {
            sys::ocelot_sync_encoder_mt_scratch_bytes(&self.raw, num_threads, &mut out)
        })?;
        Ok(out)
    }

    /// Queries the required 64-byte-aligned decoder workspace size in bytes.
    pub fn decoder_workspace_bytes(&self) -> Result<usize> {
        let mut out = 0usize;
        check(unsafe { sys::ocelot_sync_decoder_workspace_bytes(&self.raw, &mut out) })?;
        Ok(out)
    }

    /// Queries the required decoder MT scratch size in bytes for `num_threads`.
    pub fn decoder_mt_scratch_bytes(&self, num_threads: u32) -> Result<usize> {
        let mut out = 0usize;
        check(unsafe {
            sys::ocelot_sync_decoder_mt_scratch_bytes(&self.raw, num_threads, &mut out)
        })?;
        Ok(out)
    }

    /// Queries the upper bound in bytes for any emitted `OCSY` frame under this configuration.
    pub fn frame_bytes_bound(&self) -> Result<usize> {
        let mut out = 0usize;
        check(unsafe { sys::ocelot_sync_frame_bytes_bound(&self.raw, &mut out) })?;
        Ok(out)
    }
}

/// Decoded 16-byte `OCSY` 1.0 wire frame header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SyncWireHeader {
    /// Underlying C 16-byte `ocelot_sync_wire_header_t` representation.
    pub raw: sys::ocelot_sync_wire_header_t,
}

impl SyncWireHeader {
    /// Validates and decodes an `OCSY` wire frame header.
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
        let dummy = [0u8; 1];
        let ptr = if frame.is_empty() {
            dummy.as_ptr().cast::<c_void>()
        } else {
            frame.as_ptr().cast::<c_void>()
        };
        check(unsafe { sys::ocelot_sync_wire_header_decode(ptr, frame.len(), &mut raw) })?;
        Ok(Self { raw })
    }
}

/// Verified directional set differences extracted from a reconciled [`SyncDecoder`].
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SyncVerifiedDiff {
    key_bytes: usize,
    /// Sorted ascending keys present on remote sender `A` and absent locally (`A \ B`).
    pub only_remote: Vec<u8>,
    /// Sorted ascending keys present locally on `B` and absent on remote sender (`B \ A`).
    pub only_local: Vec<u8>,
}

impl SyncVerifiedDiff {
    /// Key width in bytes (`8`, `16`, or `32`).
    pub const fn key_bytes(&self) -> usize {
        self.key_bytes
    }

    /// Iterator over remote-only (`A \ B`) fixed-width key slices.
    pub fn remote_keys(&self) -> impl ExactSizeIterator<Item = &[u8]> {
        self.only_remote.chunks_exact(self.key_bytes)
    }

    /// Iterator over local-only (`B \ A`) fixed-width key slices.
    pub fn local_keys(&self) -> impl ExactSizeIterator<Item = &[u8]> {
        self.only_local.chunks_exact(self.key_bytes)
    }
}

/// Owned, 64-byte-aligned rateless `OCSY` 1.0 encoder session (`Send`, `!Sync`).
pub struct SyncEncoder {
    handle: NonNull<sys::ocelot_sync_encoder_t>,
    _arena: AlignedArena,
    config: SyncConfig,
    frame_bound: usize,
    mt_scratch: Option<MtScratch>,
}

unsafe impl Send for SyncEncoder {}

impl SyncEncoder {
    /// Allocates a 64-byte-aligned workspace and initializes a `SyncEncoder`.
    pub fn new(config: SyncConfig) -> Result<Self> {
        let ws = config.encoder_workspace_bytes()?;
        let fb = config.frame_bytes_bound()?;
        let mut arena = AlignedArena::new(ws, workspace_alignment())?;
        let mut raw_ptr: *mut sys::ocelot_sync_encoder_t = core::ptr::null_mut();
        check(unsafe {
            sys::ocelot_sync_encoder_init(
                config.as_raw(),
                arena.as_mut_ptr(),
                arena.len(),
                &mut raw_ptr,
            )
        })?;
        let handle = NonNull::new(raw_ptr).ok_or(Error {
            code: sys::OCELOT_BAD_STATE,
        })?;
        Ok(Self {
            handle,
            _arena: arena,
            config,
            frame_bound: fb,
            mt_scratch: None,
        })
    }

    /// Active session configuration snapshot.
    pub const fn config(&self) -> &SyncConfig {
        &self.config
    }

    /// Maximum emitted frame size in bytes for the active configuration.
    pub const fn frame_bytes_bound(&self) -> usize {
        self.frame_bound
    }

    /// Resets the encoder (optionally reconfiguring within the existing workspace).
    pub fn reset(&mut self, config: Option<&SyncConfig>) -> Result<()> {
        match config {
            None => check(unsafe {
                sys::ocelot_sync_encoder_reset(self.handle.as_ptr(), self.config.as_raw())
            }),
            Some(cfg) => {
                let fb = cfg.frame_bytes_bound()?;
                check(unsafe {
                    sys::ocelot_sync_encoder_reset(self.handle.as_ptr(), cfg.as_raw())
                })?;
                self.config = *cfg;
                self.frame_bound = fb;
                Ok(())
            }
        }
    }

    /// Ingests a contiguous slice of fixed-width keys (`keys.len() % key_bytes == 0`).
    pub fn ingest_batch(&mut self, keys: &[u8]) -> Result<()> {
        let kb = self.config.key_bytes();
        if kb == 0 || !keys.len().is_multiple_of(kb) {
            return Err(Error {
                code: sys::OCELOT_INVALID_SIZE,
            });
        }
        let count = keys.len() / kb;
        let ptr = if count == 0 {
            core::ptr::null()
        } else {
            keys.as_ptr().cast::<c_void>()
        };
        check(unsafe { sys::ocelot_sync_encoder_ingest_batch(self.handle.as_ptr(), ptr, count) })
    }

    /// Multi-threaded batch ingestion using a caller-owned reusable [`SyncMtScratch`] (`0` allocations).
    pub fn ingest_batch_mt_with_scratch(
        &mut self,
        keys: &[u8],
        threads: u32,
        scratch: &mut SyncMtScratch,
    ) -> Result<()> {
        let kb = self.config.key_bytes();
        if kb == 0 || !keys.len().is_multiple_of(kb) {
            return Err(Error {
                code: sys::OCELOT_INVALID_SIZE,
            });
        }
        if threads == 0 || threads > sys::OCELOT_SYNC_MAX_THREADS {
            return Err(Error {
                code: sys::OCELOT_INVALID_SIZE,
            });
        }
        let count = keys.len() / kb;
        let needed = self.config.encoder_mt_scratch_bytes(threads)?;
        if scratch.arena.len() < needed || (threads > 1 && scratch.max_threads < threads) {
            return Err(Error {
                code: sys::OCELOT_BUFFER_TOO_SMALL,
            });
        }
        if count < 2048 || threads == 1 {
            return self.ingest_batch(keys);
        }
        let pool_ctx = (&scratch.pool as *const PersistentWorkerPool)
            .cast_mut()
            .cast::<c_void>();
        check(unsafe {
            sys::ocelot_sync_encoder_ingest_batch_mt(
                self.handle.as_ptr(),
                keys.as_ptr().cast::<c_void>(),
                count,
                threads,
                Some(persistent_pool_runner),
                pool_ctx,
                scratch.arena.as_mut_ptr(),
                scratch.arena.len(),
            )
        })
    }

    /// Multi-threaded batch ingestion caching an internal [`SyncMtScratch`] inside the encoder.
    pub fn ingest_batch_mt(&mut self, keys: &[u8], threads: u32) -> Result<()> {
        if threads == 0 || threads > sys::OCELOT_SYNC_MAX_THREADS {
            return Err(Error {
                code: sys::OCELOT_INVALID_SIZE,
            });
        }
        let kb = self.config.key_bytes();
        if kb == 0 || !keys.len().is_multiple_of(kb) {
            return Err(Error {
                code: sys::OCELOT_INVALID_SIZE,
            });
        }
        if keys.len() / kb < 2048 || threads == 1 {
            return self.ingest_batch(keys);
        }
        let needed = self.config.encoder_mt_scratch_bytes(threads)?;
        let rebuild = match &self.mt_scratch {
            None => true,
            Some(s) => s.max_threads < threads || s.arena.len() < needed,
        };
        if rebuild {
            self.mt_scratch = Some(MtScratch::new_sync(self.config, threads)?);
        }
        let mut scr = self.mt_scratch.take().unwrap();
        let res = self.ingest_batch_mt_with_scratch(keys, threads, &mut scr);
        self.mt_scratch = Some(scr);
        res
    }

    /// Merges an independently ingested shard `src` into `self` (`0` allocations).
    pub fn merge_partial(&mut self, src: &Self) -> Result<()> {
        check(unsafe {
            sys::ocelot_sync_encoder_merge_partial(self.handle.as_ptr(), src.handle.as_ptr())
        })
    }

    /// Emits the next rateless `OCSY` wire frame directly into caller buffer `dst` (`0` allocations).
    pub fn emit_frame_into(&mut self, dst: &mut [u8]) -> Result<usize> {
        if dst.is_empty() {
            return Err(Error {
                code: sys::OCELOT_BUFFER_TOO_SMALL,
            });
        }
        let mut written = 0usize;
        check(unsafe {
            sys::ocelot_sync_encoder_emit_frame(
                self.handle.as_ptr(),
                dst.as_mut_ptr().cast::<c_void>(),
                dst.len(),
                &mut written,
            )
        })?;
        Ok(written)
    }

    /// Convenience wrapper allocating and returning the next rateless `OCSY` wire frame.
    pub fn emit_frame(&mut self) -> Result<Vec<u8>> {
        let mut buf = vec![0u8; self.frame_bound];
        let n = self.emit_frame_into(&mut buf)?;
        buf.truncate(n);
        Ok(buf)
    }
}

/// Owned, 64-byte-aligned rateless `OCSY` 1.0 decoder session (`Send`, `!Sync`).
pub struct SyncDecoder {
    handle: NonNull<sys::ocelot_sync_decoder_t>,
    _arena: AlignedArena,
    config: SyncConfig,
    mt_scratch: Option<MtScratch>,
}

unsafe impl Send for SyncDecoder {}

impl SyncDecoder {
    /// Allocates a 64-byte-aligned workspace and initializes a `SyncDecoder`.
    pub fn new(config: SyncConfig) -> Result<Self> {
        let ws = config.decoder_workspace_bytes()?;
        let mut arena = AlignedArena::new(ws, workspace_alignment())?;
        let mut raw_ptr: *mut sys::ocelot_sync_decoder_t = core::ptr::null_mut();
        check(unsafe {
            sys::ocelot_sync_decoder_init(
                config.as_raw(),
                arena.as_mut_ptr(),
                arena.len(),
                &mut raw_ptr,
            )
        })?;
        let handle = NonNull::new(raw_ptr).ok_or(Error {
            code: sys::OCELOT_BAD_STATE,
        })?;
        Ok(Self {
            handle,
            _arena: arena,
            config,
            mt_scratch: None,
        })
    }

    /// Active session configuration snapshot.
    pub const fn config(&self) -> &SyncConfig {
        &self.config
    }

    /// Resets the decoder (optionally reconfiguring within the existing workspace).
    pub fn reset(&mut self, config: Option<&SyncConfig>) -> Result<()> {
        match config {
            None => check(unsafe {
                sys::ocelot_sync_decoder_reset(self.handle.as_ptr(), self.config.as_raw())
            }),
            Some(cfg) => {
                check(unsafe {
                    sys::ocelot_sync_decoder_reset(self.handle.as_ptr(), cfg.as_raw())
                })?;
                self.config = *cfg;
                Ok(())
            }
        }
    }

    /// Ingests local fixed-width keys (`keys.len() % key_bytes == 0`).
    pub fn ingest_local_batch(&mut self, keys: &[u8]) -> Result<()> {
        let kb = self.config.key_bytes();
        if kb == 0 || !keys.len().is_multiple_of(kb) {
            return Err(Error {
                code: sys::OCELOT_INVALID_SIZE,
            });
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

    /// Multi-threaded local key ingestion using a caller-owned reusable [`SyncMtScratch`] (`0` allocations).
    pub fn ingest_local_batch_mt_with_scratch(
        &mut self,
        keys: &[u8],
        threads: u32,
        scratch: &mut SyncMtScratch,
    ) -> Result<()> {
        let kb = self.config.key_bytes();
        if kb == 0 || !keys.len().is_multiple_of(kb) {
            return Err(Error {
                code: sys::OCELOT_INVALID_SIZE,
            });
        }
        if threads == 0 || threads > sys::OCELOT_SYNC_MAX_THREADS {
            return Err(Error {
                code: sys::OCELOT_INVALID_SIZE,
            });
        }
        let count = keys.len() / kb;
        let needed = self.config.decoder_mt_scratch_bytes(threads)?;
        if scratch.arena.len() < needed || (threads > 1 && scratch.max_threads < threads) {
            return Err(Error {
                code: sys::OCELOT_BUFFER_TOO_SMALL,
            });
        }
        if count < 2048 || threads == 1 || self.config.max_keys() > 0 {
            return self.ingest_local_batch(keys);
        }
        let pool_ctx = (&scratch.pool as *const PersistentWorkerPool)
            .cast_mut()
            .cast::<c_void>();
        check(unsafe {
            sys::ocelot_sync_decoder_ingest_local_batch_mt(
                self.handle.as_ptr(),
                keys.as_ptr().cast::<c_void>(),
                count,
                threads,
                Some(persistent_pool_runner),
                pool_ctx,
                scratch.arena.as_mut_ptr(),
                scratch.arena.len(),
            )
        })
    }

    /// Multi-threaded local key ingestion caching an internal [`SyncMtScratch`].
    pub fn ingest_local_batch_mt(&mut self, keys: &[u8], threads: u32) -> Result<()> {
        if threads == 0 || threads > sys::OCELOT_SYNC_MAX_THREADS {
            return Err(Error {
                code: sys::OCELOT_INVALID_SIZE,
            });
        }
        let kb = self.config.key_bytes();
        if kb == 0 || !keys.len().is_multiple_of(kb) {
            return Err(Error {
                code: sys::OCELOT_INVALID_SIZE,
            });
        }
        if keys.len() / kb < 2048 || threads == 1 || self.config.max_keys() > 0 {
            return self.ingest_local_batch(keys);
        }
        let needed = self.config.decoder_mt_scratch_bytes(threads)?;
        let rebuild = match &self.mt_scratch {
            None => true,
            Some(s) => s.max_threads < threads || s.arena.len() < needed,
        };
        if rebuild {
            self.mt_scratch = Some(MtScratch::new_sync_decoder(self.config, threads)?);
        }
        let mut scr = self.mt_scratch.take().unwrap();
        let res = self.ingest_local_batch_mt_with_scratch(keys, threads, &mut scr);
        self.mt_scratch = Some(scr);
        res
    }

    /// Ingests the next sequential `OCSY` wire frame (`0` allocations).
    pub fn ingest_frame(&mut self, frame: &[u8]) -> Result<()> {
        let dummy = [0u8; 1];
        let ptr = if frame.is_empty() {
            dummy.as_ptr().cast::<c_void>()
        } else {
            frame.as_ptr().cast::<c_void>()
        };
        check(unsafe {
            sys::ocelot_sync_decoder_ingest_frame(self.handle.as_ptr(), ptr, frame.len())
        })
    }

    /// Attempts single-threaded reconciliation (`sorted_local` required only for `OCELOT_SYNC_FLAG_BORROW_SORTED`).
    pub fn decode(&mut self, sorted_local: Option<&[u8]>) -> Result<DecodeProgress> {
        let kb = self.config.key_bytes();
        let (ptr, cnt) = match sorted_local {
            None => (core::ptr::null(), 0usize),
            Some(sl) => {
                if kb == 0 || !sl.len().is_multiple_of(kb) {
                    return Err(Error {
                        code: sys::OCELOT_INVALID_SIZE,
                    });
                }
                let n = sl.len() / kb;
                let p = if n == 0 {
                    [0u8; 1].as_ptr().cast::<c_void>()
                } else {
                    sl.as_ptr().cast::<c_void>()
                };
                (p, n)
            }
        };
        let st = unsafe { sys::ocelot_sync_decoder_decode(self.handle.as_ptr(), ptr, cnt) };
        match st {
            sys::OCELOT_OK => Ok(DecodeProgress::Solved),
            sys::OCELOT_NEED_MORE => Ok(DecodeProgress::NeedMore),
            _ => Err(Error { code: st }),
        }
    }

    /// Multi-threaded reconciliation using a caller-owned reusable [`SyncMtScratch`] (`0` allocations).
    pub fn decode_mt_with_scratch(
        &mut self,
        sorted_local: Option<&[u8]>,
        threads: u32,
        scratch: &mut SyncMtScratch,
    ) -> Result<DecodeProgress> {
        if threads == 0 || threads > sys::OCELOT_SYNC_MAX_THREADS {
            return Err(Error {
                code: sys::OCELOT_INVALID_SIZE,
            });
        }
        let needed = self.config.decoder_mt_scratch_bytes(threads)?;
        if scratch.arena.len() < needed || (threads > 1 && scratch.max_threads < threads) {
            return Err(Error {
                code: sys::OCELOT_BUFFER_TOO_SMALL,
            });
        }
        if threads == 1 {
            return self.decode(sorted_local);
        }
        let kb = self.config.key_bytes();
        let dummy = [0u8; 1];
        let (ptr, cnt) = match sorted_local {
            None => (core::ptr::null(), 0usize),
            Some(sl) => {
                if kb == 0 || !sl.len().is_multiple_of(kb) {
                    return Err(Error {
                        code: sys::OCELOT_INVALID_SIZE,
                    });
                }
                let n = sl.len() / kb;
                let p = if n == 0 {
                    dummy.as_ptr().cast::<c_void>()
                } else {
                    sl.as_ptr().cast::<c_void>()
                };
                (p, n)
            }
        };
        let pool_ctx = (&scratch.pool as *const PersistentWorkerPool)
            .cast_mut()
            .cast::<c_void>();
        let st = unsafe {
            sys::ocelot_sync_decoder_decode_mt(
                self.handle.as_ptr(),
                ptr,
                cnt,
                threads,
                Some(persistent_pool_runner),
                pool_ctx,
                scratch.arena.as_mut_ptr(),
                scratch.arena.len(),
            )
        };
        match st {
            sys::OCELOT_OK => Ok(DecodeProgress::Solved),
            sys::OCELOT_NEED_MORE => Ok(DecodeProgress::NeedMore),
            _ => Err(Error { code: st }),
        }
    }

    /// Multi-threaded reconciliation caching an internal [`SyncMtScratch`].
    pub fn decode_mt(
        &mut self,
        sorted_local: Option<&[u8]>,
        threads: u32,
    ) -> Result<DecodeProgress> {
        if threads == 0 || threads > sys::OCELOT_SYNC_MAX_THREADS {
            return Err(Error {
                code: sys::OCELOT_INVALID_SIZE,
            });
        }
        if threads == 1 {
            return self.decode(sorted_local);
        }
        let needed = self.config.decoder_mt_scratch_bytes(threads)?;
        let rebuild = match &self.mt_scratch {
            None => true,
            Some(s) => s.max_threads < threads || s.arena.len() < needed,
        };
        if rebuild {
            self.mt_scratch = Some(MtScratch::new_sync_decoder(self.config, threads)?);
        }
        let mut scr = self.mt_scratch.take().unwrap();
        let res = self.decode_mt_with_scratch(sorted_local, threads, &mut scr);
        self.mt_scratch = Some(scr);
        res
    }

    /// Returns `(remote_only_count, local_only_count)` once `DualVtc128`-verified (`0` allocations).
    pub fn diff_counts(&self) -> Result<(usize, usize)> {
        let mut rem_n = 0usize;
        let mut loc_n = 0usize;
        check(unsafe {
            sys::ocelot_sync_decoder_diff_counts(self.handle.as_ptr(), &mut rem_n, &mut loc_n)
        })?;
        Ok((rem_n, loc_n))
    }

    /// Copies verified sorted remote-only and local-only keys into caller slices (`0` allocations).
    pub fn extract_diff_into(&self, remote: &mut [u8], local: &mut [u8]) -> Result<(usize, usize)> {
        let kb = self.config.key_bytes();
        if kb == 0 || !remote.len().is_multiple_of(kb) || !local.len().is_multiple_of(kb) {
            return Err(Error {
                code: sys::OCELOT_INVALID_SIZE,
            });
        }
        let (rem_n, loc_n) = self.diff_counts()?;
        let rem_cap = remote.len() / kb;
        let loc_cap = local.len() / kb;
        if rem_cap < rem_n || loc_cap < loc_n {
            return Err(Error {
                code: sys::OCELOT_BUFFER_TOO_SMALL,
            });
        }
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
        check(unsafe {
            sys::ocelot_sync_decoder_extract_diff(
                self.handle.as_ptr(),
                r_ptr,
                rem_cap,
                l_ptr,
                loc_cap,
            )
        })?;
        Ok((rem_n, loc_n))
    }

    /// Convenience wrapper allocating and returning [`SyncVerifiedDiff`].
    pub fn extract_diff(&self) -> Result<SyncVerifiedDiff> {
        let kb = self.config.key_bytes();
        let (rem_n, loc_n) = self.diff_counts()?;
        let mut only_remote = vec![0u8; rem_n * kb];
        let mut only_local = vec![0u8; loc_n * kb];
        let _ = self.extract_diff_into(&mut only_remote, &mut only_local)?;
        Ok(SyncVerifiedDiff {
            key_bytes: kb,
            only_remote,
            only_local,
        })
    }
}
