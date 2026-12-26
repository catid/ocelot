// Package ocelot provides safe, zero-allocation Go bindings for catid/ocelot
// (OCELOT_2.0 / OCELOT_2.1, exact 80 C99 ABI exports across stream, sync, kv, and page).
package ocelot

/*
#cgo CFLAGS: -std=c99 -I${SRCDIR}/../../include -DOCELOT_STATIC=1
#cgo !windows LDFLAGS: ${SRCDIR}/native/libocelot.a -lpthread
#cgo windows LDFLAGS: ${SRCDIR}/native/libocelot.a -lpthread -lbcrypt

#define _POSIX_C_SOURCE 200112L
#include <ocelot.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#if defined(__x86_64__) || defined(_M_X64)
#include <cpuid.h>
#endif

#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <malloc.h>
#else
#include <unistd.h>
#endif

static int ocelot_go_cpu_has_ssse3(void) {
#if defined(__x86_64__) || defined(_M_X64)
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    if (__get_cpuid(1, &eax, &ebx, &ecx, &edx)) {
        return (int)((ecx >> 9) & 1u);
    }
    return 0;
#else
    return 0;
#endif
}

void *ocelot_go_alloc_aligned(size_t align, size_t bytes) {
    void *ptr = NULL;
    if (bytes < align) bytes = align;
#ifdef _WIN32
    ptr = _aligned_malloc(bytes, align);
    if (!ptr) return NULL;
#else
    if (posix_memalign(&ptr, align, bytes) != 0 || !ptr) return NULL;
#endif
    memset(ptr, 0, bytes);
    return ptr;
}

void ocelot_go_free_aligned(void *ptr) {
    if (!ptr) return;
#ifdef _WIN32
    _aligned_free(ptr);
#else
    free(ptr);
#endif
}

typedef struct ocelot_go_mt_pool_s ocelot_go_mt_pool_t;

typedef struct {
    ocelot_go_mt_pool_t *pool;
    uint32_t worker_idx;
} ocelot_go_worker_slot_t;

static const void *ocelot_go_empty_frame_ptr(void) { static const uint8_t z = 0u; return &z; }

struct ocelot_go_mt_pool_s {
    pthread_mutex_t submit_mu;
    pthread_mutex_t mu;
    pthread_cond_t *worker_cvs;
    uint64_t *worker_gens;
    pthread_cond_t cv_done;
    pthread_t *threads;
    ocelot_go_worker_slot_t *slots;
    uint32_t max_threads;
    uint32_t num_workers;
    uint32_t remaining;
    uint64_t total_pthreads_created;
    uint64_t total_dispatches;
    uint64_t total_worker_wakeups;
    ocelot_task_fn_t task_fn;
    void *task_ctx;
    uint32_t task_n_threads;
    int shutdown;
#ifndef _WIN32
    pid_t owner_pid;
#endif
};

static void *ocelot_go_worker_main(void *raw_slot) {
    ocelot_go_worker_slot_t *slot = (ocelot_go_worker_slot_t *)raw_slot;
    ocelot_go_mt_pool_t *p = slot->pool;
    const uint32_t widx = slot->worker_idx;
    const uint32_t tid = widx + 1u;
    uint64_t seen_gen = 0u;

    pthread_mutex_lock(&p->mu);
    for (;;) {
        while (!p->shutdown && p->worker_gens[widx] == seen_gen) {
            pthread_cond_wait(&p->worker_cvs[widx], &p->mu);
        }
        if (p->shutdown) {
            pthread_mutex_unlock(&p->mu);
            return NULL;
        }
        seen_gen = p->worker_gens[widx];
        p->total_worker_wakeups++;
        ocelot_task_fn_t fn = p->task_fn;
        void *ctx = p->task_ctx;
        uint32_t n_threads = p->task_n_threads;
        pthread_mutex_unlock(&p->mu);

        fn(ctx, tid, n_threads);

        pthread_mutex_lock(&p->mu);
        if (--p->remaining == 0u) {
            pthread_cond_signal(&p->cv_done);
        }
    }
}

static void ocelot_go_mt_pool_free(ocelot_go_mt_pool_t *p) {
    if (!p) return;
#ifndef _WIN32
    // R3-P1-4: Post-fork child MUST NOT join vanished parent workers, lock inherited mutexes,
    // or call non-async-signal-safe free() on inherited heap blocks; abandon inherited pool memory safely.
    if (getpid() != p->owner_pid) {
        return;
    }
#endif
    if (p->num_workers > 0u) {
        pthread_mutex_lock(&p->mu);
        p->shutdown = 1;
        for (uint32_t i = 0u; i < p->num_workers; ++i) {
            pthread_cond_signal(&p->worker_cvs[i]);
        }
        pthread_mutex_unlock(&p->mu);
        for (uint32_t i = 0u; i < p->num_workers; ++i) {
            pthread_join(p->threads[i], NULL);
        }
    }
    if (p->worker_cvs) {
        uint32_t want_workers = (p->max_threads > 1u) ? (p->max_threads - 1u) : 0u;
        for (uint32_t i = 0u; i < want_workers; ++i) {
            pthread_cond_destroy(&p->worker_cvs[i]);
        }
    }
    pthread_cond_destroy(&p->cv_done);
    pthread_mutex_destroy(&p->mu);
    pthread_mutex_destroy(&p->submit_mu);
    free(p->worker_cvs);
    free(p->worker_gens);
    free(p->threads);
    free(p->slots);
    free(p);
}

// Fail-closed pool creation (O-7): tears down and returns NULL if ANY requested worker fails to spawn.
static ocelot_go_mt_pool_t *ocelot_go_mt_pool_new_impl(uint32_t max_threads, uint32_t fail_at_tid) {
    if (max_threads == 0u || max_threads > OCELOT_SYNC_MAX_THREADS) return NULL;
    ocelot_go_mt_pool_t *p = (ocelot_go_mt_pool_t *)calloc(1u, sizeof(ocelot_go_mt_pool_t));
    if (!p) return NULL;
    if (pthread_mutex_init(&p->submit_mu, NULL) != 0) {
        free(p);
        return NULL;
    }
    if (pthread_mutex_init(&p->mu, NULL) != 0) {
        pthread_mutex_destroy(&p->submit_mu);
        free(p);
        return NULL;
    }
    if (pthread_cond_init(&p->cv_done, NULL) != 0) {
        pthread_mutex_destroy(&p->mu);
        pthread_mutex_destroy(&p->submit_mu);
        free(p);
        return NULL;
    }
#ifndef _WIN32
    p->owner_pid = getpid();
#endif
    p->max_threads = max_threads;
    uint32_t want_workers = (max_threads > 1u) ? (max_threads - 1u) : 0u;
    if (want_workers > 0u) {
        p->worker_cvs = (pthread_cond_t *)calloc(want_workers, sizeof(pthread_cond_t));
        p->worker_gens = (uint64_t *)calloc(want_workers, sizeof(uint64_t));
        p->threads = (pthread_t *)calloc(want_workers, sizeof(pthread_t));
        p->slots = (ocelot_go_worker_slot_t *)calloc(want_workers, sizeof(ocelot_go_worker_slot_t));
        if (!p->worker_cvs || !p->worker_gens || !p->threads || !p->slots) {
            free(p->worker_cvs);
            free(p->worker_gens);
            free(p->threads);
            free(p->slots);
            pthread_cond_destroy(&p->cv_done);
            pthread_mutex_destroy(&p->mu);
            pthread_mutex_destroy(&p->submit_mu);
            free(p);
            return NULL;
        }
        uint32_t init_cvs = 0u;
        for (uint32_t w = 0u; w < want_workers; ++w) {
            if (pthread_cond_init(&p->worker_cvs[w], NULL) != 0) {
                for (uint32_t j = 0u; j < init_cvs; ++j) pthread_cond_destroy(&p->worker_cvs[j]);
                free(p->worker_cvs);
                free(p->worker_gens);
                free(p->threads);
                free(p->slots);
                pthread_cond_destroy(&p->cv_done);
                pthread_mutex_destroy(&p->mu);
                pthread_mutex_destroy(&p->submit_mu);
                free(p);
                return NULL;
            }
            init_cvs = w + 1u;
        }
        for (uint32_t w = 0u; w < want_workers; ++w) {
            uint32_t tid = w + 1u;
            p->slots[w].pool = p;
            p->slots[w].worker_idx = w;
            if ((fail_at_tid != 0u && tid == fail_at_tid) ||
                pthread_create(&p->threads[w], NULL, ocelot_go_worker_main, &p->slots[w]) != 0) {
                ocelot_go_mt_pool_free(p);
                return NULL;
            }
            p->num_workers = w + 1u;
            p->total_pthreads_created++;
        }
    }
    return p;
}

static ocelot_go_mt_pool_t *ocelot_go_mt_pool_new(uint32_t max_threads) {
    return ocelot_go_mt_pool_new_impl(max_threads, 0u);
}

static void ocelot_go_mt_pool_stats(
    ocelot_go_mt_pool_t *p,
    uint32_t *out_num_workers,
    uint64_t *out_created,
    uint64_t *out_dispatches,
    uint64_t *out_wakeups
) {
    if (!p
#ifndef _WIN32
        || getpid() != p->owner_pid
#endif
    ) {
        if (out_num_workers) *out_num_workers = 0u;
        if (out_created) *out_created = 0u;
        if (out_dispatches) *out_dispatches = 0u;
        if (out_wakeups) *out_wakeups = 0u;
        return;
    }
    pthread_mutex_lock(&p->mu);
    if (out_num_workers) *out_num_workers = p->num_workers;
    if (out_created) *out_created = p->total_pthreads_created;
    if (out_dispatches) *out_dispatches = p->total_dispatches;
    if (out_wakeups) *out_wakeups = p->total_worker_wakeups;
    pthread_mutex_unlock(&p->mu);
}

// Wakes strictly the `num_threads - 1` active auxiliary workers (O-18).
static void ocelot_go_thread_runner(
    void *pool_ctx,
    uint32_t num_threads,
    ocelot_task_fn_t task_fn,
    void *task_ctx
) {
    if (!task_fn || num_threads == 0u) return;
    ocelot_go_mt_pool_t *p = (ocelot_go_mt_pool_t *)pool_ctx;
#ifndef _WIN32
    if (p && getpid() != p->owner_pid) {
        for (uint32_t t = 0u; t < num_threads; ++t) {
            task_fn(task_ctx, t, num_threads);
        }
        return;
    }
#endif
    if (!p || num_threads <= 1u || p->num_workers < (num_threads - 1u)) {
        for (uint32_t t = 0u; t < num_threads; ++t) {
            task_fn(task_ctx, t, num_threads);
        }
        return;
    }
    const uint32_t active_aux = num_threads - 1u;
    pthread_mutex_lock(&p->submit_mu);
    pthread_mutex_lock(&p->mu);
    p->task_fn = task_fn;
    p->task_ctx = task_ctx;
    p->task_n_threads = num_threads;
    p->remaining = active_aux;
    p->total_dispatches++;
    for (uint32_t w = 0u; w < active_aux; ++w) {
        p->worker_gens[w]++;
        pthread_cond_signal(&p->worker_cvs[w]);
    }
    pthread_mutex_unlock(&p->mu);

    task_fn(task_ctx, 0u, num_threads);

    pthread_mutex_lock(&p->mu);
    while (p->remaining > 0u) {
        pthread_cond_wait(&p->cv_done, &p->mu);
    }
    p->task_fn = NULL;
    p->task_ctx = NULL;
    p->task_n_threads = 0u;
    pthread_mutex_unlock(&p->mu);
    pthread_mutex_unlock(&p->submit_mu);
}

void ocelot_go_fill_exec(
    ocelot_exec_t *out,
    uint32_t num_threads,
    ocelot_go_mt_pool_t *pool,
    void *scratch,
    size_t scratch_bytes
) {
    memset(out, 0, sizeof(*out));
    if (num_threads <= 1u) {
        out->num_threads = 1u;
        return;
    }
    out->num_threads = num_threads;
    out->thread_fn = &ocelot_go_thread_runner;
    out->pool_ctx = pool;
    out->scratch = scratch;
    out->scratch_bytes = scratch_bytes;
}

// Single packed C scratch struct per handle (O-33: cuts CGo allocs 3 -> 1).
typedef struct {
    ocelot_stream_config_t cfg;
    uint8_t exporter[32];
    uint8_t commitment[32];
    ocelot_exec_t exec;
    ocelot_stream_plan_t plan;
    ocelot_progress_t prog;
    ocelot_diff_view_t view;
    size_t out_size;
    size_t counts[2];
} ocelot_go_stream_cscratch_t;

static ocelot_go_stream_cscratch_t *ocelot_go_stream_cscratch_new(void) {
    return (ocelot_go_stream_cscratch_t *)calloc(1u, sizeof(ocelot_go_stream_cscratch_t));
}

static void ocelot_go_stream_cscratch_free(ocelot_go_stream_cscratch_t *s) {
    free(s);
}
*/
import "C"

import (
	"fmt"
	"math"
	"runtime"
	"sync"
	"unsafe"
)

const (
	VersionMajorConst            uint32 = C.OCELOT_VERSION_MAJOR
	VersionMinorConst            uint32 = C.OCELOT_VERSION_MINOR
	VersionPatchConst            uint32 = C.OCELOT_VERSION_PATCH
	APIVersionConst              uint32 = C.OCELOT_API_VERSION
	WorkspaceAlignmentConst      int    = C.OCELOT_WORKSPACE_ALIGNMENT
	StreamWireMagicAnchor        uint32 = C.OCELOT_STREAM_WIRE_MAGIC_ANCHOR
	StreamWireMagicCont          uint32 = C.OCELOT_STREAM_WIRE_MAGIC_CONT
	StreamWireMajor              uint8  = C.OCELOT_STREAM_WIRE_MAJOR
	StreamWireMinor              uint8  = C.OCELOT_STREAM_WIRE_MINOR
	StreamWireHeaderBytes        int    = C.OCELOT_STREAM_WIRE_HEADER_BYTES
	StreamWireContHeaderBytes    int    = C.OCELOT_STREAM_WIRE_CONT_HEADER_BYTES
	StreamPacket0Cells           uint32 = C.OCELOT_STREAM_PACKET0_CELLS
	StreamPinSketchD32Capacity   uint32 = C.OCELOT_STREAM_PINSKETCH_D32_CAPACITY
	StreamPinSketchBytes         int    = C.OCELOT_STREAM_PINSKETCH_BYTES
	StreamFlagPinSketchD32       uint16 = C.OCELOT_STREAM_FLAG_PINSKETCH_D32
	StreamFlagCommitment         uint16 = C.OCELOT_STREAM_FLAG_COMMITMENT
	MaxThreadsConst              uint32 = C.OCELOT_SYNC_MAX_THREADS
)

// Status constants matching ocelot_status_t.
const (
	StatusOK                 int32 = C.OCELOT_OK
	StatusNeedMore           int32 = C.OCELOT_NEED_MORE
	StatusInvalidInput       int32 = C.OCELOT_INVALID_INPUT
	StatusInvalidSize        int32 = C.OCELOT_INVALID_SIZE
	StatusUnsupportedVersion int32 = C.OCELOT_UNSUPPORTED_VERSION
	StatusUnsupportedProfile int32 = C.OCELOT_UNSUPPORTED_PROFILE
	StatusReservedNonzero    int32 = C.OCELOT_RESERVED_NONZERO
	StatusBufferTooSmall     int32 = C.OCELOT_BUFFER_TOO_SMALL
	StatusUnalignedArena     int32 = C.OCELOT_UNALIGNED_ARENA
	StatusCapacity           int32 = C.OCELOT_CAPACITY
	StatusDuplicateKey       int32 = C.OCELOT_DUPLICATE_KEY
	StatusMissingKey         int32 = C.OCELOT_MISSING_KEY
	StatusBadState           int32 = C.OCELOT_BAD_STATE
	StatusUnsupportedISA     int32 = C.OCELOT_UNSUPPORTED_ISA
	StatusUnsupportedFlags   int32 = C.OCELOT_UNSUPPORTED_FLAGS
	StatusIncomplete         int32 = C.OCELOT_INCOMPLETE
	StatusCorrupt            int32 = C.OCELOT_CORRUPT
	StatusOutOfOrder         int32 = C.OCELOT_OUT_OF_ORDER
	StatusSessionMismatch    int32 = C.OCELOT_SESSION_MISMATCH
	StatusExhausted          int32 = C.OCELOT_EXHAUSTED
	StatusMoreWork           int32 = C.OCELOT_MORE_WORK
	StatusStalled            int32 = C.OCELOT_STALLED
)

// StatusError wraps a non-OK ocelot_status_t code.
type StatusError struct {
	Code int32
}

func (e StatusError) Error() string {
	return fmt.Sprintf("ocelot error %d (%s)", e.Code, StatusString(e.Code))
}

func checkStatus(rc C.ocelot_status_t) error {
	if rc == C.OCELOT_OK {
		return nil
	}
	return StatusError{Code: int32(rc)}
}

// checkedSizeToInt guards C.size_t -> Go int casts against wraparound on 32-bit targets (O-8).
func checkedSizeToInt(n C.size_t) (int, error) {
	if uint64(n) > uint64(math.MaxInt) {
		return 0, StatusError{Code: StatusInvalidSize}
	}
	return int(n), nil
}

func checkedMulSize(count C.size_t, elemBytes uint32) (C.size_t, error) {
	eb := uint64(elemBytes)
	c := uint64(count)
	if eb != 0 && c > math.MaxUint64/eb {
		return 0, StatusError{Code: StatusInvalidSize}
	}
	prod := c * eb
	if prod > uint64(^C.size_t(0)) {
		return 0, StatusError{Code: StatusInvalidSize}
	}
	return C.size_t(prod), nil
}

// ISA selects a runtime SIMD kernel tier.
type ISA uint32

const (
	ISAAuto             ISA = C.OCELOT_ISA_AUTO
	ISAScalar           ISA = C.OCELOT_ISA_SCALAR
	ISASSSE3            ISA = C.OCELOT_ISA_SSSE3
	ISAAVX2             ISA = C.OCELOT_ISA_AVX2
	ISAAVX2GFNI         ISA = C.OCELOT_ISA_AVX2_GFNI
	ISAAVX512           ISA = C.OCELOT_ISA_AVX512
	ISAAVX512GFNIVAES   ISA = C.OCELOT_ISA_AVX512_GFNI_VAES
	ISANEONv80          ISA = C.OCELOT_ISA_NEON_V80
	ISANEONPMULL        ISA = C.OCELOT_ISA_NEON_PMULL
	ISAWasmSIMD128      ISA = C.OCELOT_ISA_WASM_SIMD128
)

func validISA(isa ISA) bool {
	return isa <= ISAWasmSIMD128
}

func sizeFromUint64(v uint64) C.size_t {
	return C.size_t(v)
}

func emptyFramePtr() unsafe.Pointer {
	return unsafe.Pointer(C.ocelot_go_empty_frame_ptr())
}

// ProgressKind reports decoder reconciliation progress.
type ProgressKind int32

const (
	ProgressNeedInput ProgressKind = C.OCELOT_PROGRESS_NEED_INPUT
	ProgressMoreWork  ProgressKind = C.OCELOT_PROGRESS_MORE_WORK
	ProgressVerified  ProgressKind = C.OCELOT_PROGRESS_VERIFIED
)

// Progress carries the decoder poll result and verified diff cardinalities.
type Progress struct {
	Kind        ProgressKind
	RemoteCount int
	LocalCount  int
}

// IsVerified returns true when reconciliation is cryptographically verified.
func (p Progress) IsVerified() bool {
	return p.Kind == ProgressVerified
}

// DiffView provides scoped zero-copy borrowed views into the decoder's verified
// diff buffers during a WithDiffView callback. Callers MUST NOT retain or mutate
// RemoteOnly/LocalOnly slices after the callback returns (use ExtractDiff/ExtractDiffInto for owned copies).
type DiffView struct {
	RemoteOnly  []byte
	LocalOnly   []byte
	RemoteCount int
	LocalCount  int
	KeyBytes    int
}

// Global diagnostics (4 exports).
func APIVersion() uint32 {
	return uint32(C.ocelot_api_version())
}

func StatusString(code int32) string {
	s := C.ocelot_status_string(C.ocelot_status_t(code))
	if s == nil {
		return "UNKNOWN"
	}
	return C.GoString(s)
}

func ActiveISA(override ISA) (ISA, error) {
	var out C.ocelot_isa_t
	if err := checkStatus(C.ocelot_active_isa(C.ocelot_isa_t(override), &out)); err != nil {
		return ISAAuto, err
	}
	return ISA(out), nil
}

func WorkspaceAlignment() int {
	n, err := checkedSizeToInt(C.ocelot_workspace_alignment())
	if err != nil {
		return WorkspaceAlignmentConst
	}
	return n
}

func cpuHasSSSE3() bool {
	return C.ocelot_go_cpu_has_ssse3() != 0
}

// ---------------------------------------------------------------------------
// Persistent Worker ThreadPool & Reusable 64B-Aligned MtScratch
// ---------------------------------------------------------------------------

type poolState struct {
	mu         sync.Mutex
	pool       *C.ocelot_go_mt_pool_t
	maxThreads uint32
	refs       int
	closed     bool
}

func (ps *poolState) retain() (*C.ocelot_go_mt_pool_t, uint32, bool) {
	ps.mu.Lock()
	defer ps.mu.Unlock()
	if ps.closed || ps.pool == nil {
		return nil, 0, false
	}
	ps.refs++
	return ps.pool, ps.maxThreads, true
}

func (ps *poolState) release() {
	ps.mu.Lock()
	if ps.refs > 0 {
		ps.refs--
	}
	var p *C.ocelot_go_mt_pool_t
	if ps.closed && ps.refs == 0 && ps.pool != nil {
		p = ps.pool
		ps.pool = nil
	}
	ps.mu.Unlock()
	if p != nil {
		C.ocelot_go_mt_pool_free(p)
	}
}

func (ps *poolState) close() {
	ps.mu.Lock()
	if ps.closed {
		ps.mu.Unlock()
		return
	}
	ps.closed = true
	var p *C.ocelot_go_mt_pool_t
	if ps.refs == 0 && ps.pool != nil {
		p = ps.pool
		ps.pool = nil
	}
	ps.mu.Unlock()
	if p != nil {
		C.ocelot_go_mt_pool_free(p)
	}
}

func (ps *poolState) stats() (workers uint32, created, dispatches, wakeups uint64) {
	if ps == nil {
		return 0, 0, 0, 0
	}
	ps.mu.Lock()
	defer ps.mu.Unlock()
	defer runtime.KeepAlive(ps)
	if ps.pool == nil {
		return 0, 0, 0, 0
	}
	var nw C.uint32_t
	var cr, di, wk C.uint64_t
	C.ocelot_go_mt_pool_stats(ps.pool, &nw, &cr, &di, &wk)
	return uint32(nw), uint64(cr), uint64(di), uint64(wk)
}

// ThreadPool manages persistent auxiliary pthreads failing closed with OCELOT_CAPACITY on spawn errors (O-7)
// and waking strictly (numThreads - 1) auxiliary slots per job (O-18).
// Inherited ThreadPools are unsupported across POSIX fork() prior to exec: child processes fall back
// to serial execution, report zero pool stats, and abandon inherited C pool memory on Close().
type ThreadPool struct {
	state *poolState
}

func newThreadPoolImpl(maxThreads uint32, failAtTid uint32) (*ThreadPool, error) {
	if maxThreads == 0 || maxThreads > MaxThreadsConst {
		return nil, StatusError{Code: StatusInvalidSize}
	}
	p := C.ocelot_go_mt_pool_new_impl(C.uint32_t(maxThreads), C.uint32_t(failAtTid))
	if p == nil {
		return nil, StatusError{Code: StatusCapacity}
	}
	st := &poolState{pool: p, maxThreads: maxThreads}
	runtime.SetFinalizer(st, func(s *poolState) { s.close() })
	return &ThreadPool{state: st}, nil
}

// NewThreadPool spawns maxThreads-1 persistent auxiliary workers (maxThreads in [1, 64]).
func NewThreadPool(maxThreads uint32) (*ThreadPool, error) {
	return newThreadPoolImpl(maxThreads, 0)
}

func (p *ThreadPool) MaxThreads() uint32 {
	if p == nil || p.state == nil {
		return 0
	}
	return p.state.maxThreads
}

func (p *ThreadPool) Close() {
	if p == nil || p.state == nil {
		return
	}
	p.state.close()
	runtime.KeepAlive(p.state)
}

func (p *ThreadPool) stats() (workers uint32, created, dispatches, wakeups uint64) {
	if p == nil || p.state == nil {
		return 0, 0, 0, 0
	}
	return p.state.stats()
}

type mtScratchState struct {
	mu         sync.Mutex
	execMu     sync.Mutex
	arena      unsafe.Pointer
	arenaBytes C.size_t
	pool       *poolState
	rawPool    *C.ocelot_go_mt_pool_t
	ownsPool   bool
	maxThreads uint32
	refs       int
	closed     bool
}

func (s *mtScratchState) teardownIfReadyLocked() (unsafe.Pointer, *poolState, bool) {
	if !s.closed || s.refs != 0 {
		return nil, nil, false
	}
	a := s.arena
	s.arena = nil
	s.arenaBytes = 0
	p := s.pool
	owns := s.ownsPool
	s.pool = nil
	s.rawPool = nil
	s.ownsPool = false
	return a, p, owns
}

func (s *mtScratchState) close() {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return
	}
	s.closed = true
	a, p, owns := s.teardownIfReadyLocked()
	s.mu.Unlock()
	if a != nil {
		C.ocelot_go_free_aligned(a)
	}
	if p != nil {
		if owns {
			p.close()
		}
		p.release()
	}
}

func (s *mtScratchState) release() {
	s.mu.Lock()
	if s.refs > 0 {
		s.refs--
	}
	a, p, owns := s.teardownIfReadyLocked()
	s.mu.Unlock()
	if a != nil {
		C.ocelot_go_free_aligned(a)
	}
	if p != nil {
		if owns {
			p.close()
		}
		p.release()
	}
}

func (s *mtScratchState) fillRetainedExec(out *C.ocelot_exec_t, numThreads uint32, requiredBytes C.size_t) error {
	if s == nil {
		return StatusError{Code: StatusBadState}
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.arena == nil || s.rawPool == nil {
		return StatusError{Code: StatusBadState}
	}
	if numThreads > s.maxThreads || s.arenaBytes < requiredBytes {
		return StatusError{Code: StatusBufferTooSmall}
	}
	C.ocelot_go_fill_exec(out, C.uint32_t(numThreads), s.rawPool, s.arena, s.arenaBytes)
	return nil
}

// MtScratch owns a reusable 64-byte-aligned MT scratch buffer paired with a ThreadPool.
type MtScratch struct {
	state *mtScratchState
}

func newMtScratchWithPoolBytes(pool *ThreadPool, ownsPool bool, need C.size_t) (*MtScratch, error) {
	if pool == nil || pool.state == nil {
		return nil, StatusError{Code: StatusInvalidInput}
	}
	rawPool, mt, ok := pool.state.retain()
	if !ok {
		return nil, StatusError{Code: StatusBadState}
	}
	if _, err := checkedSizeToInt(need); err != nil {
		if ownsPool {
			pool.state.close()
		}
		pool.state.release()
		return nil, err
	}
	allocBytes := need
	if allocBytes < C.size_t(WorkspaceAlignmentConst) {
		allocBytes = C.size_t(WorkspaceAlignmentConst)
	}
	arena := C.ocelot_go_alloc_aligned(C.size_t(WorkspaceAlignmentConst), allocBytes)
	if arena == nil {
		if ownsPool {
			pool.state.close()
		}
		pool.state.release()
		return nil, StatusError{Code: StatusCapacity}
	}
	st := &mtScratchState{
		arena:      arena,
		arenaBytes: allocBytes,
		pool:       pool.state,
		rawPool:    rawPool,
		ownsPool:   ownsPool,
		maxThreads: mt,
	}
	runtime.SetFinalizer(st, func(x *mtScratchState) { x.close() })
	return &MtScratch{state: st}, nil
}

// NewMtScratchWithPool creates an MtScratch borrowing a caller-managed ThreadPool.
func NewMtScratchWithPool(pool *ThreadPool, scratchBytes int) (*MtScratch, error) {
	if scratchBytes < 0 {
		return nil, StatusError{Code: StatusInvalidSize}
	}
	return newMtScratchWithPoolBytes(pool, false, C.size_t(scratchBytes))
}

func newMtScratchOwned(need C.size_t, maxThreads uint32) (*MtScratch, error) {
	pool, err := NewThreadPool(maxThreads)
	if err != nil {
		return nil, err
	}
	return newMtScratchWithPoolBytes(pool, true, need)
}

// NewStreamEncoderMtScratch allocates MT scratch + persistent worker pool for StreamEncoder.
func NewStreamEncoderMtScratch(cfg StreamConfig, maxThreads uint32) (*MtScratch, error) {
	if maxThreads == 0 || maxThreads > MaxThreadsConst {
		return nil, StatusError{Code: StatusInvalidSize}
	}
	plan, err := cfg.Plan(maxThreads)
	if err != nil {
		return nil, err
	}
	return newMtScratchOwned(C.size_t(plan.EncoderScratchBytes), maxThreads)
}

// NewStreamDecoderMtScratch allocates MT scratch + persistent worker pool for StreamDecoder.
func NewStreamDecoderMtScratch(cfg StreamConfig, maxThreads uint32) (*MtScratch, error) {
	if maxThreads == 0 || maxThreads > MaxThreadsConst {
		return nil, StatusError{Code: StatusInvalidSize}
	}
	plan, err := cfg.Plan(maxThreads)
	if err != nil {
		return nil, err
	}
	return newMtScratchOwned(C.size_t(plan.DecoderScratchBytes), maxThreads)
}

func (s *MtScratch) MaxThreads() uint32 {
	if s == nil || s.state == nil {
		return 0
	}
	return s.state.maxThreads
}

func (s *MtScratch) ByteLen() int {
	if s == nil || s.state == nil {
		return 0
	}
	s.state.mu.Lock()
	defer s.state.mu.Unlock()
	if s.state.closed {
		return 0
	}
	n, err := checkedSizeToInt(s.state.arenaBytes)
	if err != nil {
		return 0
	}
	return n
}

func (s *MtScratch) Close() {
	if s == nil || s.state == nil {
		return
	}
	s.state.close()
	runtime.KeepAlive(s.state)
}

func (s *MtScratch) retainExec(out *C.ocelot_exec_t, numThreads uint32, requiredBytes C.size_t) (*mtScratchState, error) {
	if numThreads == 0 || numThreads > MaxThreadsConst {
		return nil, StatusError{Code: StatusInvalidSize}
	}
	if numThreads == 1 {
		C.ocelot_go_fill_exec(out, 1, nil, nil, 0)
		return nil, nil
	}
	if s == nil || s.state == nil {
		return nil, StatusError{Code: StatusBadState}
	}
	st := s.state
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.closed || st.arena == nil || st.pool == nil || st.rawPool == nil {
		return nil, StatusError{Code: StatusBadState}
	}
	st.pool.mu.Lock()
	poolClosed := st.pool.closed
	st.pool.mu.Unlock()
	if poolClosed {
		return nil, StatusError{Code: StatusBadState}
	}
	if numThreads > st.maxThreads || st.arenaBytes < requiredBytes {
		return nil, StatusError{Code: StatusBufferTooSmall}
	}
	st.refs++
	C.ocelot_go_fill_exec(out, C.uint32_t(numThreads), st.rawPool, st.arena, st.arenaBytes)
	return st, nil
}

// ---------------------------------------------------------------------------
// Algebraic Coded-Cell Streaming Engine (ocelot_stream_*)
// ---------------------------------------------------------------------------

type CountWidth uint8

const (
	CountPacked8      CountWidth = C.OCELOT_COUNT_PACKED8
	CountAligned32    CountWidth = C.OCELOT_COUNT_ALIGNED32
	CountPacked8Tag24 CountWidth = C.OCELOT_COUNT_PACKED8_TAG24
)

type Schedule uint8

const (
	SchedAuto     Schedule = C.OCELOT_SCHED_AUTO
	SchedBeta120  Schedule = C.OCELOT_SCHED_BETA_120
	SchedBeta162  Schedule = C.OCELOT_SCHED_BETA_162
	SchedHarmonic Schedule = C.OCELOT_SCHED_HARMONIC
)

type Prf uint8

const (
	PrfAes128Mmo Prf = C.OCELOT_PRF_AES128_MMO
	PrfSipHash24 Prf = C.OCELOT_PRF_SIPHASH24
)

// StreamConfig configures an ocelot_stream_* encoder or decoder session (O-30).
type StreamConfig struct {
	KeyBytes         uint8
	CountWidth       CountWidth
	Schedule         Schedule
	Prf              Prf
	ISA              ISA
	PinSketchD32     bool
	TrackCommitment  bool
	MaxKeys          uint32
	MaxCells         uint32
	MaxDiff          uint32
	PeelGateX100     uint32
	SessionID        [16]byte
	Exporter         *[32]byte
	RemoteCommitment *[32]byte
}

// NewStreamConfig returns a default PAIR3 StreamConfig.
func NewStreamConfig(keyBytes uint8, maxKeys, maxCells, maxDiff uint32) StreamConfig {
	return StreamConfig{
		KeyBytes: keyBytes,
		MaxKeys:  maxKeys,
		MaxCells: maxCells,
		MaxDiff:  maxDiff,
	}
}

func (c StreamConfig) effectiveKeyBytes() uint8 {
	if c.KeyBytes == 0 {
		return 8
	}
	return c.KeyBytes
}

func (c StreamConfig) populateC(cs *C.ocelot_go_stream_cscratch_t) error {
	if !validISA(c.ISA) {
		return StatusError{Code: StatusUnsupportedISA}
	}
	raw := &cs.cfg
	*raw = C.ocelot_stream_config_t{}
	raw.key_bytes = C.uint8_t(c.KeyBytes)
	raw.count_width = C.uint8_t(c.CountWidth)
	raw.schedule = C.uint8_t(c.Schedule)
	raw.prf = C.uint8_t(c.Prf)
	raw.isa = C.uint8_t(c.ISA)
	var flags C.uint16_t
	if c.PinSketchD32 {
		flags |= C.OCELOT_STREAM_FLAG_PINSKETCH_D32
	}
	if c.TrackCommitment {
		flags |= C.OCELOT_STREAM_FLAG_COMMITMENT
	}
	raw.flags = flags
	raw.max_keys = C.uint32_t(c.MaxKeys)
	raw.max_cells = C.uint32_t(c.MaxCells)
	raw.max_diff = C.uint32_t(c.MaxDiff)
	raw.peel_gate_x100 = C.uint32_t(c.PeelGateX100)
	for i := 0; i < 16; i++ {
		raw.session_id[i] = C.uint8_t(c.SessionID[i])
	}
	if c.Exporter != nil {
		for i := 0; i < 32; i++ {
			cs.exporter[i] = C.uint8_t(c.Exporter[i])
		}
		raw.exporter_32 = &cs.exporter[0]
	} else {
		raw.exporter_32 = nil
	}
	if c.RemoteCommitment != nil {
		for i := 0; i < 32; i++ {
			cs.commitment[i] = C.uint8_t(c.RemoteCommitment[i])
		}
		raw.remote_commitment_32 = &cs.commitment[0]
	} else {
		raw.remote_commitment_32 = nil
	}
	return nil
}

func (c StreamConfig) cloneValue() StreamConfig {
	out := c
	if c.Exporter != nil {
		cp := *c.Exporter
		out.Exporter = &cp
	}
	if c.RemoteCommitment != nil {
		cp := *c.RemoteCommitment
		out.RemoteCommitment = &cp
	}
	return out
}

// StreamPlan holds resolved workspace, scratch, and wire geometry for StreamConfig.
type StreamPlan struct {
	EncoderWorkspaceBytes int
	DecoderWorkspaceBytes int
	EncoderScratchBytes   int
	DecoderScratchBytes   int
	Alignment             int
	Packet0FrameBytes     int
	WireCellBytes         uint32
	WireProfile           uint8
	WireFlags             uint8
	ResolvedISA           ISA
	raw                   C.ocelot_stream_plan_t
}

// Plan resolves workspace/scratch sizes and wire parameters for maxThreads (0 -> 1).
func (c StreamConfig) Plan(maxThreads uint32) (StreamPlan, error) {
	cs := C.ocelot_go_stream_cscratch_new()
	if cs == nil {
		return StreamPlan{}, StatusError{Code: StatusCapacity}
	}
	defer C.ocelot_go_stream_cscratch_free(cs)
	if err := c.populateC(cs); err != nil {
		return StreamPlan{}, err
	}
	if err := checkStatus(C.ocelot_stream_plan(&cs.cfg, C.uint32_t(maxThreads), &cs.plan)); err != nil {
		return StreamPlan{}, err
	}
	return streamPlanFromC(cs.plan)
}

func streamPlanFromC(raw C.ocelot_stream_plan_t) (StreamPlan, error) {
	ew, err := checkedSizeToInt(raw.encoder_workspace_bytes)
	if err != nil {
		return StreamPlan{}, err
	}
	dw, err := checkedSizeToInt(raw.decoder_workspace_bytes)
	if err != nil {
		return StreamPlan{}, err
	}
	es, err := checkedSizeToInt(raw.encoder_scratch_bytes)
	if err != nil {
		return StreamPlan{}, err
	}
	ds, err := checkedSizeToInt(raw.decoder_scratch_bytes)
	if err != nil {
		return StreamPlan{}, err
	}
	al, err := checkedSizeToInt(raw.alignment)
	if err != nil {
		return StreamPlan{}, err
	}
	p0, err := checkedSizeToInt(raw.packet0_frame_bytes)
	if err != nil {
		return StreamPlan{}, err
	}
	return StreamPlan{
		EncoderWorkspaceBytes: ew,
		DecoderWorkspaceBytes: dw,
		EncoderScratchBytes:   es,
		DecoderScratchBytes:   ds,
		Alignment:             al,
		Packet0FrameBytes:     p0,
		WireCellBytes:         uint32(raw.wire_cell_bytes),
		WireProfile:           uint8(raw.wire_profile),
		WireFlags:             uint8(raw.wire_flags),
		ResolvedISA:           ISA(raw.resolved_isa),
		raw:                   raw,
	}, nil
}

// FrameBytes returns the exact serialized wire length for [cellStart .. cellStart+cellCount).
func (p StreamPlan) FrameBytes(cellStart, cellCount uint32) (int, error) {
	var rawPlan C.ocelot_stream_plan_t = p.raw
	var out C.size_t
	if err := checkStatus(C.ocelot_stream_frame_bytes(&rawPlan, C.uint32_t(cellStart), C.uint32_t(cellCount), &out)); err != nil {
		return 0, err
	}
	return checkedSizeToInt(out)
}

func StreamEstimatedWireCrossover(setCardinality, keyBytes uint32) uint32 {
	return uint32(C.ocelot_stream_estimated_wire_crossover(
		C.uint32_t(setCardinality), C.uint32_t(keyBytes)))
}

func StreamBurstInterleave32Frame(slotIdx uint32) uint32 {
	return uint32(C.ocelot_stream_burst_interleave32_frame(C.uint32_t(slotIdx)))
}

// StreamAutoMaxCells returns the schedule-aware default max_cells resolved when StreamConfig.MaxCells == 0.
func StreamAutoMaxCells(maxDiff uint32, schedule Schedule) uint32 {
	effD := uint64(64)
	if maxDiff > 0 {
		effD = uint64(maxDiff)
	}
	var raw uint64
	if schedule == SchedBeta120 {
		raw = ((effD*7 + 3) / 4) + 128
	} else {
		raw = ((effD*27 + 19) / 20) + 64
	}
	if raw > 16777216 {
		return 16777216
	}
	return uint32(raw)
}

func StreamScheduleTxFrame(txSlot, anchorDupSlot uint32, useInterleave32 bool) uint32 {
	var u C.uint32_t
	if useInterleave32 {
		u = 1
	}
	return uint32(C.ocelot_stream_schedule_tx_frame(C.uint32_t(txSlot), C.uint32_t(anchorDupSlot), u))
}

// StreamWireHeader is the decoded 48 B anchor or 20 B continuation stream frame header.
type StreamWireHeader struct {
	Magic        uint32
	VersionMajor uint8
	VersionMinor uint8
	Profile      uint8
	Flags        uint8
	CellStart    uint32
	CellCount    uint32
	SessionID    [16]byte
	VTCSum128    [16]byte
}

func (h StreamWireHeader) Encode() ([]byte, error) {
	var raw C.ocelot_stream_wire_header_t
	raw.magic = C.uint32_t(h.Magic)
	raw.version_major = C.uint8_t(h.VersionMajor)
	raw.version_minor = C.uint8_t(h.VersionMinor)
	raw.profile = C.uint8_t(h.Profile)
	raw.flags = C.uint8_t(h.Flags)
	raw.cell_start = C.uint32_t(h.CellStart)
	raw.cell_count = C.uint32_t(h.CellCount)
	for i := 0; i < 16; i++ {
		raw.session_id[i] = C.uint8_t(h.SessionID[i])
		raw.vtc_sum128[i] = C.uint8_t(h.VTCSum128[i])
	}
	buf := make([]byte, StreamWireHeaderBytes)
	var written C.size_t
	if err := checkStatus(C.ocelot_stream_wire_header_encode(&raw, unsafe.Pointer(&buf[0]), C.size_t(len(buf)), &written)); err != nil {
		return nil, err
	}
	n, err := checkedSizeToInt(written)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func DecodeStreamWireHeader(frame []byte) (StreamWireHeader, int, error) {
	var ptr unsafe.Pointer
	if len(frame) > 0 {
		ptr = unsafe.Pointer(&frame[0])
	} else {
		ptr = emptyFramePtr()
	}
	var raw C.ocelot_stream_wire_header_t
	var hdrBytes C.size_t
	rc := C.ocelot_stream_wire_header_decode(ptr, C.size_t(len(frame)), &raw, &hdrBytes)
	runtime.KeepAlive(frame)
	if err := checkStatus(rc); err != nil {
		return StreamWireHeader{}, 0, err
	}
	n, err := checkedSizeToInt(hdrBytes)
	if err != nil {
		return StreamWireHeader{}, 0, err
	}
	h := StreamWireHeader{
		Magic:        uint32(raw.magic),
		VersionMajor: uint8(raw.version_major),
		VersionMinor: uint8(raw.version_minor),
		Profile:      uint8(raw.profile),
		Flags:        uint8(raw.flags),
		CellStart:    uint32(raw.cell_start),
		CellCount:    uint32(raw.cell_count),
	}
	for i := 0; i < 16; i++ {
		h.SessionID[i] = byte(raw.session_id[i])
		h.VTCSum128[i] = byte(raw.vtc_sum128[i])
	}
	return h, n, nil
}

// ---------------------------------------------------------------------------
// StreamEncoder
// ---------------------------------------------------------------------------

type streamEncoderState struct {
	mu           sync.Mutex
	arena        unsafe.Pointer
	arenaBytes   C.size_t
	cscratch     *C.ocelot_go_stream_cscratch_t
	handle       *C.ocelot_stream_encoder_t
	cfg          StreamConfig
	plan         StreamPlan
	numThreads   uint32
	boundScratch *mtScratchState
	scratch      *MtScratch
	ownsScratch  bool
	closed       bool
}

func (st *streamEncoderState) close() {
	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		return
	}
	st.closed = true
	st.handle = nil
	a := st.arena
	st.arena = nil
	st.arenaBytes = 0
	cs := st.cscratch
	st.cscratch = nil
	bs := st.boundScratch
	st.boundScratch = nil
	scr := st.scratch
	owns := st.ownsScratch
	st.scratch = nil
	st.ownsScratch = false
	st.mu.Unlock()
	if a != nil {
		C.ocelot_go_free_aligned(a)
	}
	if cs != nil {
		C.ocelot_go_stream_cscratch_free(cs)
	}
	if bs != nil {
		bs.release()
	}
	if owns && scr != nil {
		scr.Close()
	}
}

type StreamEncoder struct {
	state *streamEncoderState
}

func newStreamEncoderImpl(cfg StreamConfig, numThreads uint32, scratch *MtScratch, ownsScratch bool) (*StreamEncoder, error) {
	if numThreads == 0 || numThreads > MaxThreadsConst {
		return nil, StatusError{Code: StatusInvalidSize}
	}
	cfgCopy := cfg.cloneValue()
	cs := C.ocelot_go_stream_cscratch_new()
	if cs == nil {
		return nil, StatusError{Code: StatusCapacity}
	}
	if err := cfgCopy.populateC(cs); err != nil {
		C.ocelot_go_stream_cscratch_free(cs)
		return nil, err
	}
	if err := checkStatus(C.ocelot_stream_plan(&cs.cfg, C.uint32_t(numThreads), &cs.plan)); err != nil {
		C.ocelot_go_stream_cscratch_free(cs)
		return nil, err
	}
	plan, err := streamPlanFromC(cs.plan)
	if err != nil {
		C.ocelot_go_stream_cscratch_free(cs)
		return nil, err
	}

	var ownScr *MtScratch
	if numThreads > 1 && scratch == nil {
		ownScr, err = newMtScratchOwned(cs.plan.encoder_scratch_bytes, numThreads)
		if err != nil {
			C.ocelot_go_stream_cscratch_free(cs)
			return nil, err
		}
		scratch = ownScr
		ownsScratch = true
	}

	var execPtr *C.ocelot_exec_t
	var boundScr *mtScratchState
	if numThreads > 1 {
		boundScr, err = scratch.retainExec(&cs.exec, numThreads, cs.plan.encoder_scratch_bytes)
		if err != nil {
			if ownScr != nil {
				ownScr.Close()
			}
			C.ocelot_go_stream_cscratch_free(cs)
			return nil, err
		}
		execPtr = &cs.exec
	}

	arena := C.ocelot_go_alloc_aligned(C.size_t(WorkspaceAlignmentConst), cs.plan.encoder_workspace_bytes)
	if arena == nil {
		if boundScr != nil {
			boundScr.release()
		}
		if ownScr != nil {
			ownScr.Close()
		}
		C.ocelot_go_stream_cscratch_free(cs)
		return nil, StatusError{Code: StatusCapacity}
	}
	var handle *C.ocelot_stream_encoder_t
	if boundScr != nil {
		boundScr.execMu.Lock()
	}
	initErr := checkStatus(C.ocelot_stream_encoder_init(&cs.cfg, arena, cs.plan.encoder_workspace_bytes, execPtr, &handle))
	if boundScr != nil {
		boundScr.execMu.Unlock()
	}
	if initErr != nil {
		C.ocelot_go_free_aligned(arena)
		if boundScr != nil {
			boundScr.release()
		}
		if ownScr != nil {
			ownScr.Close()
		}
		C.ocelot_go_stream_cscratch_free(cs)
		return nil, initErr
	}
	st := &streamEncoderState{
		arena:        arena,
		arenaBytes:   cs.plan.encoder_workspace_bytes,
		cscratch:     cs,
		handle:       handle,
		cfg:          cfgCopy,
		plan:         plan,
		numThreads:   numThreads,
		boundScratch: boundScr,
		scratch:      scratch,
		ownsScratch:  ownsScratch,
	}
	runtime.SetFinalizer(st, func(s *streamEncoderState) { s.close() })
	return &StreamEncoder{state: st}, nil
}

func NewStreamEncoder(cfg StreamConfig) (*StreamEncoder, error) {
	return newStreamEncoderImpl(cfg, 1, nil, false)
}

func NewStreamEncoderWithThreads(cfg StreamConfig, numThreads uint32) (*StreamEncoder, error) {
	return newStreamEncoderImpl(cfg, numThreads, nil, false)
}

func NewStreamEncoderWithScratch(cfg StreamConfig, numThreads uint32, scratch *MtScratch) (*StreamEncoder, error) {
	if numThreads > 1 && scratch == nil {
		return nil, StatusError{Code: StatusInvalidInput}
	}
	return newStreamEncoderImpl(cfg, numThreads, scratch, false)
}

func (e *StreamEncoder) Plan() StreamPlan {
	if e == nil || e.state == nil {
		return StreamPlan{}
	}
	e.state.mu.Lock()
	defer e.state.mu.Unlock()
	return e.state.plan
}

func (e *StreamEncoder) Close() {
	if e == nil || e.state == nil {
		return
	}
	e.state.close()
	runtime.KeepAlive(e.state)
}

func (e *StreamEncoder) Reset(cfg *StreamConfig, keepKeys bool) error {
	if e == nil || e.state == nil {
		return StatusError{Code: StatusBadState}
	}
	st := e.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if st.closed || st.handle == nil {
		return StatusError{Code: StatusBadState}
	}
	nextCfg := st.cfg
	if cfg != nil {
		nextCfg = cfg.cloneValue()
	}
	if err := nextCfg.populateC(st.cscratch); err != nil {
		return err
	}
	if err := checkStatus(C.ocelot_stream_plan(&st.cscratch.cfg, C.uint32_t(st.numThreads), &st.cscratch.plan)); err != nil {
		return err
	}
	nextPlan, err := streamPlanFromC(st.cscratch.plan)
	if err != nil {
		return err
	}
	var execPtr *C.ocelot_exec_t
	if st.numThreads > 1 {
		if err := st.boundScratch.fillRetainedExec(&st.cscratch.exec, st.numThreads, st.cscratch.plan.encoder_scratch_bytes); err != nil {
			return err
		}
		execPtr = &st.cscratch.exec
	}
	var kk C.uint32_t
	if keepKeys {
		kk = 1
	}
	if st.boundScratch != nil {
		st.boundScratch.execMu.Lock()
		defer st.boundScratch.execMu.Unlock()
	}
	if err := checkStatus(C.ocelot_stream_encoder_reset(st.handle, &st.cscratch.cfg, execPtr, kk)); err != nil {
		return err
	}
	st.cfg = nextCfg
	st.plan = nextPlan
	return nil
}

func (e *StreamEncoder) IngestBatch(keys []byte) error {
	if e == nil || e.state == nil {
		return StatusError{Code: StatusBadState}
	}
	st := e.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if st.closed || st.handle == nil {
		return StatusError{Code: StatusBadState}
	}
	kb := int(st.cfg.effectiveKeyBytes())
	if len(keys)%kb != 0 {
		return StatusError{Code: StatusInvalidSize}
	}
	cnt := len(keys) / kb
	var ptr unsafe.Pointer
	if cnt > 0 {
		ptr = unsafe.Pointer(&keys[0])
	}
	if st.boundScratch != nil {
		st.boundScratch.execMu.Lock()
		defer st.boundScratch.execMu.Unlock()
	}
	rc := C.ocelot_stream_encoder_ingest_batch(st.handle, ptr, C.size_t(cnt))
	runtime.KeepAlive(keys)
	return checkStatus(rc)
}

func (e *StreamEncoder) AddKey(key []byte) error {
	if e == nil || e.state == nil {
		return StatusError{Code: StatusBadState}
	}
	st := e.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if st.closed || st.handle == nil {
		return StatusError{Code: StatusBadState}
	}
	if len(key) != int(st.cfg.effectiveKeyBytes()) {
		return StatusError{Code: StatusInvalidSize}
	}
	rc := C.ocelot_stream_encoder_add_key(st.handle, unsafe.Pointer(&key[0]))
	runtime.KeepAlive(key)
	return checkStatus(rc)
}

func (e *StreamEncoder) RemoveKey(key []byte) error {
	if e == nil || e.state == nil {
		return StatusError{Code: StatusBadState}
	}
	st := e.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if st.closed || st.handle == nil {
		return StatusError{Code: StatusBadState}
	}
	if len(key) != int(st.cfg.effectiveKeyBytes()) {
		return StatusError{Code: StatusInvalidSize}
	}
	rc := C.ocelot_stream_encoder_remove_key(st.handle, unsafe.Pointer(&key[0]))
	runtime.KeepAlive(key)
	return checkStatus(rc)
}

func (e *StreamEncoder) MergePartial(src *StreamEncoder) error {
	if e == nil || e.state == nil || src == nil || src.state == nil {
		return StatusError{Code: StatusBadState}
	}
	if e.state == src.state {
		return StatusError{Code: StatusInvalidInput}
	}
	first, second := e.state, src.state
	if uintptr(unsafe.Pointer(first)) > uintptr(unsafe.Pointer(second)) {
		first, second = second, first
	}
	first.mu.Lock()
	defer first.mu.Unlock()
	second.mu.Lock()
	defer second.mu.Unlock()
	defer runtime.KeepAlive(e.state)
	defer runtime.KeepAlive(src.state)
	if e.state.closed || e.state.handle == nil || src.state.closed || src.state.handle == nil {
		return StatusError{Code: StatusBadState}
	}
	return checkStatus(C.ocelot_stream_encoder_merge_partial(e.state.handle, src.state.handle))
}

// Commitment exports the 32-byte order-independent remote set commitment (remote_commitment_32).
func (e *StreamEncoder) Commitment() ([32]byte, error) {
	var out [32]byte
	if e == nil || e.state == nil {
		return out, StatusError{Code: StatusBadState}
	}
	st := e.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if st.closed || st.handle == nil {
		return out, StatusError{Code: StatusBadState}
	}
	var cbuf [32]C.uint8_t
	if err := checkStatus(C.ocelot_stream_encoder_commitment(st.handle, &cbuf[0])); err != nil {
		return out, err
	}
	for i := 0; i < 32; i++ {
		out[i] = byte(cbuf[i])
	}
	return out, nil
}

func (e *StreamEncoder) EmitCellsInto(cellStart, cellCount uint32, dst []byte) (int, error) {
	if e == nil || e.state == nil {
		return 0, StatusError{Code: StatusBadState}
	}
	st := e.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if st.closed || st.handle == nil {
		return 0, StatusError{Code: StatusBadState}
	}
	var ptr unsafe.Pointer
	if len(dst) > 0 {
		ptr = unsafe.Pointer(&dst[0])
	}
	st.cscratch.out_size = 0
	rc := C.ocelot_stream_encoder_emit_cells(
		st.handle, C.uint32_t(cellStart), C.uint32_t(cellCount),
		ptr, C.size_t(len(dst)), &st.cscratch.out_size)
	runtime.KeepAlive(dst)
	if err := checkStatus(rc); err != nil {
		return 0, err
	}
	return checkedSizeToInt(st.cscratch.out_size)
}

func (e *StreamEncoder) EmitCells(cellStart, cellCount uint32) ([]byte, error) {
	if e == nil || e.state == nil {
		return nil, StatusError{Code: StatusBadState}
	}
	need, err := e.Plan().FrameBytes(cellStart, cellCount)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, need)
	n, err := e.EmitCellsInto(cellStart, cellCount, buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// ---------------------------------------------------------------------------
// StreamDecoder
// ---------------------------------------------------------------------------

type streamDecoderState struct {
	mu           sync.Mutex
	arena        unsafe.Pointer
	arenaBytes   C.size_t
	cscratch     *C.ocelot_go_stream_cscratch_t
	handle       *C.ocelot_stream_decoder_t
	cfg          StreamConfig
	plan         StreamPlan
	numThreads   uint32
	boundScratch *mtScratchState
	scratch      *MtScratch
	ownsScratch  bool
	closed       bool
}

func (st *streamDecoderState) close() {
	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		return
	}
	st.closed = true
	st.handle = nil
	a := st.arena
	st.arena = nil
	st.arenaBytes = 0
	cs := st.cscratch
	st.cscratch = nil
	bs := st.boundScratch
	st.boundScratch = nil
	scr := st.scratch
	owns := st.ownsScratch
	st.scratch = nil
	st.ownsScratch = false
	st.mu.Unlock()
	if a != nil {
		C.ocelot_go_free_aligned(a)
	}
	if cs != nil {
		C.ocelot_go_stream_cscratch_free(cs)
	}
	if bs != nil {
		bs.release()
	}
	if owns && scr != nil {
		scr.Close()
	}
}

type StreamDecoder struct {
	state *streamDecoderState
}

func newStreamDecoderImpl(cfg StreamConfig, numThreads uint32, scratch *MtScratch, ownsScratch bool) (*StreamDecoder, error) {
	if numThreads == 0 || numThreads > MaxThreadsConst {
		return nil, StatusError{Code: StatusInvalidSize}
	}
	cfgCopy := cfg.cloneValue()
	cs := C.ocelot_go_stream_cscratch_new()
	if cs == nil {
		return nil, StatusError{Code: StatusCapacity}
	}
	if err := cfgCopy.populateC(cs); err != nil {
		C.ocelot_go_stream_cscratch_free(cs)
		return nil, err
	}
	if err := checkStatus(C.ocelot_stream_plan(&cs.cfg, C.uint32_t(numThreads), &cs.plan)); err != nil {
		C.ocelot_go_stream_cscratch_free(cs)
		return nil, err
	}
	plan, err := streamPlanFromC(cs.plan)
	if err != nil {
		C.ocelot_go_stream_cscratch_free(cs)
		return nil, err
	}

	var ownScr *MtScratch
	if numThreads > 1 && scratch == nil {
		ownScr, err = newMtScratchOwned(cs.plan.decoder_scratch_bytes, numThreads)
		if err != nil {
			C.ocelot_go_stream_cscratch_free(cs)
			return nil, err
		}
		scratch = ownScr
		ownsScratch = true
	}

	var execPtr *C.ocelot_exec_t
	var boundScr *mtScratchState
	if numThreads > 1 {
		boundScr, err = scratch.retainExec(&cs.exec, numThreads, cs.plan.decoder_scratch_bytes)
		if err != nil {
			if ownScr != nil {
				ownScr.Close()
			}
			C.ocelot_go_stream_cscratch_free(cs)
			return nil, err
		}
		execPtr = &cs.exec
	}

	arena := C.ocelot_go_alloc_aligned(C.size_t(WorkspaceAlignmentConst), cs.plan.decoder_workspace_bytes)
	if arena == nil {
		if boundScr != nil {
			boundScr.release()
		}
		if ownScr != nil {
			ownScr.Close()
		}
		C.ocelot_go_stream_cscratch_free(cs)
		return nil, StatusError{Code: StatusCapacity}
	}
	var handle *C.ocelot_stream_decoder_t
	if boundScr != nil {
		boundScr.execMu.Lock()
	}
	initErr := checkStatus(C.ocelot_stream_decoder_init(&cs.cfg, arena, cs.plan.decoder_workspace_bytes, execPtr, &handle))
	if boundScr != nil {
		boundScr.execMu.Unlock()
	}
	if initErr != nil {
		C.ocelot_go_free_aligned(arena)
		if boundScr != nil {
			boundScr.release()
		}
		if ownScr != nil {
			ownScr.Close()
		}
		C.ocelot_go_stream_cscratch_free(cs)
		return nil, initErr
	}
	st := &streamDecoderState{
		arena:        arena,
		arenaBytes:   cs.plan.decoder_workspace_bytes,
		cscratch:     cs,
		handle:       handle,
		cfg:          cfgCopy,
		plan:         plan,
		numThreads:   numThreads,
		boundScratch: boundScr,
		scratch:      scratch,
		ownsScratch:  ownsScratch,
	}
	runtime.SetFinalizer(st, func(s *streamDecoderState) { s.close() })
	return &StreamDecoder{state: st}, nil
}

func NewStreamDecoder(cfg StreamConfig) (*StreamDecoder, error) {
	return newStreamDecoderImpl(cfg, 1, nil, false)
}

func NewStreamDecoderWithThreads(cfg StreamConfig, numThreads uint32) (*StreamDecoder, error) {
	return newStreamDecoderImpl(cfg, numThreads, nil, false)
}

func NewStreamDecoderWithScratch(cfg StreamConfig, numThreads uint32, scratch *MtScratch) (*StreamDecoder, error) {
	if numThreads > 1 && scratch == nil {
		return nil, StatusError{Code: StatusInvalidInput}
	}
	return newStreamDecoderImpl(cfg, numThreads, scratch, false)
}

func (d *StreamDecoder) Plan() StreamPlan {
	if d == nil || d.state == nil {
		return StreamPlan{}
	}
	d.state.mu.Lock()
	defer d.state.mu.Unlock()
	return d.state.plan
}

func (d *StreamDecoder) Close() {
	if d == nil || d.state == nil {
		return
	}
	d.state.close()
	runtime.KeepAlive(d.state)
}

func (d *StreamDecoder) Reset(cfg *StreamConfig, keepKeys bool) error {
	if d == nil || d.state == nil {
		return StatusError{Code: StatusBadState}
	}
	st := d.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if st.closed || st.handle == nil {
		return StatusError{Code: StatusBadState}
	}
	nextCfg := st.cfg
	if cfg != nil {
		nextCfg = cfg.cloneValue()
	}
	if err := nextCfg.populateC(st.cscratch); err != nil {
		return err
	}
	if err := checkStatus(C.ocelot_stream_plan(&st.cscratch.cfg, C.uint32_t(st.numThreads), &st.cscratch.plan)); err != nil {
		return err
	}
	nextPlan, err := streamPlanFromC(st.cscratch.plan)
	if err != nil {
		return err
	}
	var execPtr *C.ocelot_exec_t
	if st.numThreads > 1 {
		if err := st.boundScratch.fillRetainedExec(&st.cscratch.exec, st.numThreads, st.cscratch.plan.decoder_scratch_bytes); err != nil {
			return err
		}
		execPtr = &st.cscratch.exec
	}
	var kk C.uint32_t
	if keepKeys {
		kk = 1
	}
	if st.boundScratch != nil {
		st.boundScratch.execMu.Lock()
		defer st.boundScratch.execMu.Unlock()
	}
	if err := checkStatus(C.ocelot_stream_decoder_reset(st.handle, &st.cscratch.cfg, execPtr, kk)); err != nil {
		return err
	}
	st.cfg = nextCfg
	st.plan = nextPlan
	return nil
}

func (d *StreamDecoder) IngestLocalBatch(keys []byte) error {
	if d == nil || d.state == nil {
		return StatusError{Code: StatusBadState}
	}
	st := d.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if st.closed || st.handle == nil {
		return StatusError{Code: StatusBadState}
	}
	kb := int(st.cfg.effectiveKeyBytes())
	if len(keys)%kb != 0 {
		return StatusError{Code: StatusInvalidSize}
	}
	cnt := len(keys) / kb
	var ptr unsafe.Pointer
	if cnt > 0 {
		ptr = unsafe.Pointer(&keys[0])
	}
	if st.boundScratch != nil {
		st.boundScratch.execMu.Lock()
		defer st.boundScratch.execMu.Unlock()
	}
	rc := C.ocelot_stream_decoder_ingest_local_batch(st.handle, ptr, C.size_t(cnt))
	runtime.KeepAlive(keys)
	return checkStatus(rc)
}

func (d *StreamDecoder) IngestFrame(frame []byte) error {
	if d == nil || d.state == nil {
		return StatusError{Code: StatusBadState}
	}
	st := d.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if st.closed || st.handle == nil {
		return StatusError{Code: StatusBadState}
	}
	var ptr unsafe.Pointer
	if len(frame) > 0 {
		ptr = unsafe.Pointer(&frame[0])
	} else {
		ptr = emptyFramePtr()
	}
	rc := C.ocelot_stream_decoder_ingest_frame(st.handle, ptr, C.size_t(len(frame)))
	runtime.KeepAlive(frame)
	return checkStatus(rc)
}

func (d *StreamDecoder) HasAnchor() bool {
	if d == nil || d.state == nil {
		return false
	}
	st := d.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if st.closed || st.handle == nil {
		return false
	}
	return C.ocelot_stream_decoder_has_anchor(st.handle) != 0
}

func (d *StreamDecoder) ContiguousPrefixCells() uint32 {
	if d == nil || d.state == nil {
		return 0
	}
	st := d.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if st.closed || st.handle == nil {
		return 0
	}
	return uint32(C.ocelot_stream_decoder_contiguous_prefix_cells(st.handle))
}

func progressFromC(p C.ocelot_progress_t) (Progress, error) {
	rc, err := checkedSizeToInt(p.remote_count)
	if err != nil {
		return Progress{}, err
	}
	lc, err := checkedSizeToInt(p.local_count)
	if err != nil {
		return Progress{}, err
	}
	return Progress{
		Kind:        ProgressKind(p.kind),
		RemoteCount: rc,
		LocalCount:  lc,
	}, nil
}

func diffViewFromC(v C.ocelot_diff_view_t) (DiffView, error) {
	kb := uint32(v.remote_only.key_bytes)
	rCnt, err := checkedSizeToInt(v.remote_only.count)
	if err != nil {
		return DiffView{}, err
	}
	lCnt, err := checkedSizeToInt(v.local_only.count)
	if err != nil {
		return DiffView{}, err
	}
	rBytesC, err := checkedMulSize(v.remote_only.count, kb)
	if err != nil {
		return DiffView{}, err
	}
	lBytesC, err := checkedMulSize(v.local_only.count, kb)
	if err != nil {
		return DiffView{}, err
	}
	rBytes, err := checkedSizeToInt(rBytesC)
	if err != nil {
		return DiffView{}, err
	}
	lBytes, err := checkedSizeToInt(lBytesC)
	if err != nil {
		return DiffView{}, err
	}
	var rSlice, lSlice []byte
	if rBytes > 0 && v.remote_only.data != nil {
		rSlice = unsafe.Slice((*byte)(v.remote_only.data), rBytes)[:rBytes:rBytes]
	}
	if lBytes > 0 && v.local_only.data != nil {
		lSlice = unsafe.Slice((*byte)(v.local_only.data), lBytes)[:lBytes:lBytes]
	}
	return DiffView{
		RemoteOnly:  rSlice,
		LocalOnly:   lSlice,
		RemoteCount: rCnt,
		LocalCount:  lCnt,
		KeyBytes:    int(kb),
	}, nil
}

func (d *StreamDecoder) Poll(workBudget uint32, forceAttempt bool) (Progress, error) {
	if d == nil || d.state == nil {
		return Progress{}, StatusError{Code: StatusBadState}
	}
	st := d.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if st.closed || st.handle == nil {
		return Progress{}, StatusError{Code: StatusBadState}
	}
	var fa C.uint32_t
	if forceAttempt {
		fa = 1
	}
	if st.boundScratch != nil {
		st.boundScratch.execMu.Lock()
		defer st.boundScratch.execMu.Unlock()
	}
	if err := checkStatus(C.ocelot_stream_decoder_poll(st.handle, C.uint32_t(workBudget), fa, &st.cscratch.prog)); err != nil {
		return Progress{}, err
	}
	return progressFromC(st.cscratch.prog)
}

// WithDiffView invokes fn with scoped, read-only zero-copy borrowed diff slices while
// holding the decoder lock and retaining the native arena alive. Callers MUST NOT mutate
// the slices, let them escape fn, or reentrantly call methods on d from inside fn.
func (d *StreamDecoder) WithDiffView(fn func(DiffView) error) error {
	if fn == nil {
		return StatusError{Code: StatusInvalidInput}
	}
	if d == nil || d.state == nil {
		return StatusError{Code: StatusBadState}
	}
	st := d.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if st.closed || st.handle == nil {
		return StatusError{Code: StatusBadState}
	}
	if err := checkStatus(C.ocelot_stream_decoder_diff_view(st.handle, &st.cscratch.view)); err != nil {
		return err
	}
	v, err := diffViewFromC(st.cscratch.view)
	if err != nil {
		return err
	}
	return fn(v)
}

func (d *StreamDecoder) ExtractDiffInto(remote, local []byte) (int, int, error) {
	if d == nil || d.state == nil {
		return 0, 0, StatusError{Code: StatusBadState}
	}
	st := d.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if st.closed || st.handle == nil {
		return 0, 0, StatusError{Code: StatusBadState}
	}
	kb := int(st.cfg.effectiveKeyBytes())
	if len(remote)%kb != 0 || len(local)%kb != 0 {
		return 0, 0, StatusError{Code: StatusInvalidSize}
	}
	rCap := len(remote) / kb
	lCap := len(local) / kb
	var rPtr, lPtr unsafe.Pointer
	if rCap > 0 {
		rPtr = unsafe.Pointer(&remote[0])
	}
	if lCap > 0 {
		lPtr = unsafe.Pointer(&local[0])
	}
	rc := C.ocelot_stream_decoder_extract_diff(
		st.handle, rPtr, C.size_t(rCap), lPtr, C.size_t(lCap),
		&st.cscratch.counts[0], &st.cscratch.counts[1])
	runtime.KeepAlive(remote)
	runtime.KeepAlive(local)
	if err := checkStatus(rc); err != nil {
		return 0, 0, err
	}
	rn, err := checkedSizeToInt(st.cscratch.counts[0])
	if err != nil {
		return 0, 0, err
	}
	ln, err := checkedSizeToInt(st.cscratch.counts[1])
	if err != nil {
		return 0, 0, err
	}
	return rn, ln, nil
}

func (d *StreamDecoder) ExtractDiff() ([]byte, []byte, error) {
	if d == nil || d.state == nil {
		return nil, nil, StatusError{Code: StatusBadState}
	}
	st := d.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if st.closed || st.handle == nil {
		return nil, nil, StatusError{Code: StatusBadState}
	}
	if err := checkStatus(C.ocelot_stream_decoder_diff_view(st.handle, &st.cscratch.view)); err != nil {
		return nil, nil, err
	}
	v, err := diffViewFromC(st.cscratch.view)
	if err != nil {
		return nil, nil, err
	}
	kb := v.KeyBytes
	rem := make([]byte, v.RemoteCount*kb)
	loc := make([]byte, v.LocalCount*kb)
	var rPtr, lPtr unsafe.Pointer
	if v.RemoteCount > 0 {
		rPtr = unsafe.Pointer(&rem[0])
	}
	if v.LocalCount > 0 {
		lPtr = unsafe.Pointer(&loc[0])
	}
	rc := C.ocelot_stream_decoder_extract_diff(
		st.handle, rPtr, C.size_t(v.RemoteCount), lPtr, C.size_t(v.LocalCount),
		&st.cscratch.counts[0], &st.cscratch.counts[1])
	runtime.KeepAlive(rem)
	runtime.KeepAlive(loc)
	if err := checkStatus(rc); err != nil {
		return nil, nil, err
	}
	rn, err := checkedSizeToInt(st.cscratch.counts[0])
	if err != nil {
		return nil, nil, err
	}
	ln, err := checkedSizeToInt(st.cscratch.counts[1])
	if err != nil {
		return nil, nil, err
	}
	if rn > v.RemoteCount || ln > v.LocalCount {
		return nil, nil, StatusError{Code: StatusBadState}
	}
	return rem[:rn*kb], loc[:ln*kb], nil
}
