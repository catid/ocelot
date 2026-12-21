/* Binding-local native CPython extension for catid/ocelot Python bindings.
 *
 * Provides:
 *   1. Exact C99 ABI indirect-call wrappers verified at compile time via
 *      C11 _Static_assert(_Generic(...)) against include/ocelot.h (0 C11 UB).
 *   2. NativeArena & NativeScratch C extension types owning 64-byte-aligned
 *      memory, portable heap-allocated recursive monitors (POSIX + Windows),
 *      exact arbitrary-depth fork survivor tracking, token-specific acquisition
 *      release, mutation-owner validation, TLS/FLS abandonment cleanup,
 *      fork-coordinated physical reclamation, and persistent worker pthreads:
 *        - Fork-consistent reference & acquisition publication [R3-P0-01].
 *        - Token-specific idempotent signal rollback & __exit__ [R3-P0-02].
 *        - Owner-validated end_mutation & abandoned mutation unwind [R3-P1-07/08].
 *        - O(1) arbitrary-depth (>64 forks) continuous survivor tracking [R3-P1-09].
 *        - Unified Windows FLS execution identity (MSVC, MinGW, fibers) [R3-P1-10/11].
 *        - Checked pthread_atfork init, physical reclaim completion & fork cleanup [P2-13..20].
 *   3. Zero-copy stack Py_buffer borrowing (PyBUF_SIMPLE) + METH_FASTCALL
 *      giving strictly 0 B current / 0 B peak in tracemalloc on all contiguous
 *      bytes, bytearray, and read-only memoryview inputs.
 */
#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include "ocelot.h"
#if defined(__x86_64__) || defined(_M_X64)
#if defined(_MSC_VER)
#include <intrin.h>
#else
#include <cpuid.h>
#endif
#endif

#include <errno.h>
#include <limits.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef _WIN32
#include <pthread.h>
#include <sched.h>
#include <unistd.h>
#else
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#endif

#ifndef OCELOT_PY_ENABLE_TEST_HOOKS
#define OCELOT_PY_ENABLE_TEST_HOOKS 0
#endif

/* Exact C99 ABI function pointer typedefs matching include/ocelot.h */
typedef ocelot_status_t (*ocelot_encoder_init_fn_t)(
    const ocelot_stream_config_t *config,
    void *arena,
    size_t arena_bytes,
    ocelot_stream_encoder_t **encoder_out
);
typedef ocelot_status_t (*ocelot_encoder_reset_fn_t)(
    ocelot_stream_encoder_t *encoder,
    const ocelot_stream_config_t *config,
    uint32_t keep_keys
);
typedef ocelot_status_t (*ocelot_decoder_init_fn_t)(
    const ocelot_stream_config_t *config,
    void *arena,
    size_t arena_bytes,
    ocelot_stream_decoder_t **decoder_out
);
typedef ocelot_status_t (*ocelot_decoder_reset_fn_t)(
    ocelot_stream_decoder_t *decoder,
    const ocelot_stream_config_t *config,
    uint32_t keep_keys
);
typedef ocelot_status_t (*ocelot_encoder_ingest_batch_fn_t)(
    ocelot_stream_encoder_t *encoder,
    const void *keys,
    size_t key_count
);
typedef ocelot_status_t (*ocelot_encoder_ingest_batch_mt_fn_t)(
    ocelot_stream_encoder_t *encoder,
    const void *keys,
    size_t key_count,
    uint32_t num_threads,
    ocelot_thread_fn_t thread_fn,
    void *pool_ctx,
    void *mt_scratch,
    size_t mt_scratch_bytes
);
typedef ocelot_status_t (*ocelot_encoder_add_key_fn_t)(
    ocelot_stream_encoder_t *encoder,
    const void *key
);
typedef ocelot_status_t (*ocelot_encoder_remove_key_fn_t)(
    ocelot_stream_encoder_t *encoder,
    const void *key
);
typedef ocelot_status_t (*ocelot_decoder_ingest_local_batch_fn_t)(
    ocelot_stream_decoder_t *decoder,
    const void *keys,
    size_t key_count
);
typedef ocelot_status_t (*ocelot_decoder_ingest_remote_frame_fn_t)(
    ocelot_stream_decoder_t *decoder,
    const void *frame,
    size_t frame_bytes
);
typedef ocelot_status_t (*ocelot_wire_header_decode_fn_t)(
    const void *src,
    size_t src_bytes,
    ocelot_stream_wire_header_t *header_out,
    size_t *header_bytes_out
);

/* Compile-time C11 _Generic proof of exact ABI signature compatibility (11/11, zero link deps). */
_Static_assert(
    _Generic(&ocelot_stream_encoder_init, ocelot_encoder_init_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_stream_encoder_init"
);
_Static_assert(
    _Generic(&ocelot_stream_encoder_reset, ocelot_encoder_reset_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_stream_encoder_reset"
);
_Static_assert(
    _Generic(&ocelot_stream_decoder_init, ocelot_decoder_init_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_stream_decoder_init"
);
_Static_assert(
    _Generic(&ocelot_stream_decoder_reset, ocelot_decoder_reset_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_stream_decoder_reset"
);
_Static_assert(
    _Generic(&ocelot_stream_encoder_ingest_batch, ocelot_encoder_ingest_batch_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_stream_encoder_ingest_batch"
);
_Static_assert(
    _Generic(&ocelot_stream_encoder_ingest_batch_mt, ocelot_encoder_ingest_batch_mt_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_stream_encoder_ingest_batch_mt"
);
_Static_assert(
    _Generic(&ocelot_stream_encoder_add_key, ocelot_encoder_add_key_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_stream_encoder_add_key"
);
_Static_assert(
    _Generic(&ocelot_stream_encoder_remove_key, ocelot_encoder_remove_key_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_stream_encoder_remove_key"
);
_Static_assert(
    _Generic(&ocelot_stream_decoder_ingest_local_batch, ocelot_decoder_ingest_local_batch_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_stream_decoder_ingest_local_batch"
);
_Static_assert(
    _Generic(&ocelot_stream_decoder_ingest_remote_frame, ocelot_decoder_ingest_remote_frame_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_stream_decoder_ingest_remote_frame"
);
_Static_assert(
    _Generic(&ocelot_stream_wire_header_decode, ocelot_wire_header_decode_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_stream_wire_header_decode"
);

typedef ocelot_status_t (*ocelot_sync_encoder_ingest_batch_fn_t)(
    ocelot_sync_encoder_t *encoder,
    const void *keys,
    size_t key_count
);
typedef ocelot_status_t (*ocelot_sync_encoder_ingest_batch_mt_fn_t)(
    ocelot_sync_encoder_t *encoder,
    const void *keys,
    size_t key_count,
    uint32_t num_threads,
    ocelot_thread_fn_t thread_fn,
    void *pool_ctx,
    void *mt_scratch,
    size_t mt_scratch_bytes
);
typedef ocelot_status_t (*ocelot_sync_decoder_ingest_local_batch_fn_t)(
    ocelot_sync_decoder_t *decoder,
    const void *keys,
    size_t key_count
);

_Static_assert(
    _Generic(&ocelot_sync_encoder_ingest_batch, ocelot_sync_encoder_ingest_batch_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_sync_encoder_ingest_batch"
);
_Static_assert(
    _Generic(&ocelot_sync_encoder_ingest_batch_mt, ocelot_sync_encoder_ingest_batch_mt_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_sync_encoder_ingest_batch_mt"
);
_Static_assert(
    _Generic(&ocelot_sync_decoder_ingest_local_batch, ocelot_sync_decoder_ingest_local_batch_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_sync_decoder_ingest_local_batch"
);

typedef ocelot_status_t (*ocelot_sync_encoder_init_fn_t)(
    const ocelot_sync_config_t *config,
    void *arena,
    size_t arena_bytes,
    ocelot_sync_encoder_t **encoder_out
);
typedef ocelot_status_t (*ocelot_sync_encoder_reset_fn_t)(
    ocelot_sync_encoder_t *encoder,
    const ocelot_sync_config_t *config
);
typedef ocelot_status_t (*ocelot_sync_decoder_init_fn_t)(
    const ocelot_sync_config_t *config,
    void *arena,
    size_t arena_bytes,
    ocelot_sync_decoder_t **decoder_out
);
typedef ocelot_status_t (*ocelot_sync_decoder_reset_fn_t)(
    ocelot_sync_decoder_t *decoder,
    const ocelot_sync_config_t *config
);
typedef ocelot_status_t (*ocelot_sync_encoder_mt_scratch_bytes_fn_t)(
    const ocelot_sync_config_t *config,
    uint32_t num_threads,
    size_t *bytes_out
);
typedef ocelot_status_t (*ocelot_decoder_mt_scratch_bytes_fn_t)(
    const ocelot_stream_config_t *config,
    uint32_t num_threads,
    size_t *bytes_out
);
typedef ocelot_status_t (*ocelot_decoder_ingest_local_batch_mt_fn_t)(
    ocelot_stream_decoder_t *decoder,
    const void *keys,
    size_t key_count,
    uint32_t num_threads,
    ocelot_thread_fn_t thread_fn,
    void *pool_ctx,
    void *mt_scratch,
    size_t mt_scratch_bytes
);

_Static_assert(
    _Generic(&ocelot_sync_encoder_init, ocelot_sync_encoder_init_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_sync_encoder_init"
);
_Static_assert(
    _Generic(&ocelot_sync_encoder_reset, ocelot_sync_encoder_reset_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_sync_encoder_reset"
);
_Static_assert(
    _Generic(&ocelot_sync_decoder_init, ocelot_sync_decoder_init_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_sync_decoder_init"
);
_Static_assert(
    _Generic(&ocelot_sync_decoder_reset, ocelot_sync_decoder_reset_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_sync_decoder_reset"
);
_Static_assert(
    _Generic(&ocelot_sync_encoder_mt_scratch_bytes, ocelot_sync_encoder_mt_scratch_bytes_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_sync_encoder_mt_scratch_bytes"
);

typedef ocelot_status_t (*ocelot_sync_decoder_mt_scratch_bytes_fn_t)(
    const ocelot_sync_config_t *config,
    uint32_t num_threads,
    size_t *bytes_out
);
typedef ocelot_status_t (*ocelot_sync_decoder_ingest_local_batch_mt_fn_t)(
    ocelot_sync_decoder_t *decoder,
    const void *keys,
    size_t key_count,
    uint32_t num_threads,
    ocelot_thread_fn_t thread_fn,
    void *pool_ctx,
    void *mt_scratch,
    size_t mt_scratch_bytes
);
typedef ocelot_status_t (*ocelot_sync_encoder_merge_partial_fn_t)(
    ocelot_sync_encoder_t *dst,
    const ocelot_sync_encoder_t *src
);
typedef ocelot_status_t (*ocelot_sync_encoder_emit_frame_fn_t)(
    ocelot_sync_encoder_t *encoder,
    void *frame_out,
    size_t frame_capacity,
    size_t *frame_bytes_out
);
typedef ocelot_status_t (*ocelot_sync_decoder_ingest_frame_fn_t)(
    ocelot_sync_decoder_t *decoder,
    const void *frame,
    size_t frame_bytes
);
typedef ocelot_status_t (*ocelot_sync_decoder_decode_fn_t)(
    ocelot_sync_decoder_t *decoder,
    const void *sorted_local_keys,
    size_t sorted_local_count
);
typedef ocelot_status_t (*ocelot_sync_decoder_decode_mt_fn_t)(
    ocelot_sync_decoder_t *decoder,
    const void *sorted_local_keys,
    size_t sorted_local_count,
    uint32_t num_threads,
    ocelot_thread_fn_t thread_fn,
    void *pool_ctx,
    void *mt_scratch,
    size_t mt_scratch_bytes
);
typedef ocelot_status_t (*ocelot_sync_decoder_diff_counts_fn_t)(
    const ocelot_sync_decoder_t *decoder,
    size_t *only_remote_count_out,
    size_t *only_local_count_out
);
typedef ocelot_status_t (*ocelot_sync_decoder_extract_diff_fn_t)(
    const ocelot_sync_decoder_t *decoder,
    void *only_remote_keys_out,
    size_t remote_capacity,
    void *only_local_keys_out,
    size_t local_capacity
);

_Static_assert(
    _Generic(&ocelot_sync_decoder_mt_scratch_bytes, ocelot_sync_decoder_mt_scratch_bytes_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_sync_decoder_mt_scratch_bytes"
);
_Static_assert(
    _Generic(&ocelot_sync_decoder_ingest_local_batch_mt, ocelot_sync_decoder_ingest_local_batch_mt_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_sync_decoder_ingest_local_batch_mt"
);
_Static_assert(
    _Generic(&ocelot_sync_encoder_merge_partial, ocelot_sync_encoder_merge_partial_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_sync_encoder_merge_partial"
);
_Static_assert(
    _Generic(&ocelot_sync_encoder_emit_frame, ocelot_sync_encoder_emit_frame_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_sync_encoder_emit_frame"
);
_Static_assert(
    _Generic(&ocelot_sync_decoder_ingest_frame, ocelot_sync_decoder_ingest_frame_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_sync_decoder_ingest_frame"
);
_Static_assert(
    _Generic(&ocelot_sync_decoder_decode, ocelot_sync_decoder_decode_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_sync_decoder_decode"
);
_Static_assert(
    _Generic(&ocelot_sync_decoder_decode_mt, ocelot_sync_decoder_decode_mt_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_sync_decoder_decode_mt"
);
_Static_assert(
    _Generic(&ocelot_sync_decoder_diff_counts, ocelot_sync_decoder_diff_counts_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_sync_decoder_diff_counts"
);
_Static_assert(
    _Generic(&ocelot_sync_decoder_extract_diff, ocelot_sync_decoder_extract_diff_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_sync_decoder_extract_diff"
);
_Static_assert(
    _Generic(&ocelot_stream_decoder_mt_scratch_bytes, ocelot_decoder_mt_scratch_bytes_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_stream_decoder_mt_scratch_bytes"
);
_Static_assert(
    _Generic(&ocelot_stream_decoder_ingest_local_batch_mt, ocelot_decoder_ingest_local_batch_mt_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_stream_decoder_ingest_local_batch_mt"
);

static _Atomic uint64_t g_live_workers = 0;
static _Atomic uint64_t g_live_arena_bytes = 0;
static _Atomic uint64_t g_total_arena_allocs = 0;
static _Atomic uint64_t g_total_mt_dispatches = 0;

/* =========================================================================
 * Optional Test-Only Pause & Barrier Hooks (compiled ONLY when OCELOT_PY_ENABLE_TEST_HOOKS == 1) [P2-20, R5-Nit-04]
 *   1  = PAUSE_ARENA_TEARDOWN    (after pointer detachment, before physical free)
 *   2  = PAUSE_SCRATCH_TEARDOWN  (after workers/arena detachment, before join/free)
 *   3  = PAUSE_ARENA_REPAIR      (while holding arena repair_lock_gen)
 *   4  = PAUSE_SCRATCH_REPAIR    (while holding scratch repair_lock_gen)
 *   5  = PAUSE_IN_MUTATION       (after partition 0 mutates native memory, before workers finish)
 *   6  = PAUSE_ARENA_ENTER       (inside NativeArena.__enter__ right after publication)
 *   7  = PAUSE_SCRATCH_ENTER     (inside NativeScratch.__enter__ right after publication)
 *   8  = PAUSE_SCRATCH_POST_JOIN (after joining workers, right before physical free / clear)
 *   9  = PAUSE_CTOR_PRE_SIGNAL   (inside NativeArena_new / NativeScratch_new right before PyErr_CheckSignals)
 *   10 = PAUSE_CTOR_PRE_SPAWN           (localized generation mismatch on unpublished NativeScratch_new)
 *   11 = PAUSE_EXEC_RESET               (inside NativeArena_exec_reset while reset_active/reset_publishing held)
 *   12 = PAUSE_CTOR_PRE_SPAWN_SYNC_FAIL (localized mismatch + sync reconstruction alloc failure in NativeScratch_new)
 * ========================================================================= */
enum {
    PY_MT_PAUSE_NONE = 0,
    PY_MT_PAUSE_ARENA_TEARDOWN = 1,
    PY_MT_PAUSE_SCRATCH_TEARDOWN = 2,
    PY_MT_PAUSE_ARENA_REPAIR = 3,
    PY_MT_PAUSE_SCRATCH_REPAIR = 4,
    PY_MT_PAUSE_IN_MUTATION = 5,
    PY_MT_PAUSE_ARENA_ENTER = 6,
    PY_MT_PAUSE_SCRATCH_ENTER = 7,
    PY_MT_PAUSE_SCRATCH_POST_JOIN = 8,
    PY_MT_PAUSE_CTOR_PRE_SIGNAL = 9,
    PY_MT_PAUSE_CTOR_PRE_SPAWN = 10,
    PY_MT_PAUSE_EXEC_RESET = 11,
    PY_MT_PAUSE_CTOR_PRE_SPAWN_SYNC_FAIL = 12
};

#if OCELOT_PY_ENABLE_TEST_HOOKS
static uint32_t g_last_probe_completed = 0;
static uint32_t g_last_probe_expected = 0;
static _Atomic int g_test_pause_mode = 0;
static _Atomic int g_test_pause_hit = 0;
static _Atomic int g_test_pause_release = 0;
static _Atomic uint64_t g_test_pause_gen = 0;
static _Atomic int g_test_fail_next_sync_new = 0;
static _Atomic uint64_t g_test_close_active_wait_entered = 0;
static _Atomic uint64_t g_test_close_timedwait_entered = 0;
static _Atomic uint64_t g_test_close_timedwait_expired = 0;
static _Atomic uint64_t g_test_close_post_timedwait_active_wait = 0;
static _Thread_local int tls_test_force_null_tid = 0;
static _Thread_local uint64_t tls_test_override_exec_id = 0ULL;
static _Thread_local uint64_t tls_test_override_os_tid = 0ULL;
#endif

/* =========================================================================
 * Unified Execution Context (POSIX TLS + Windows FLS) & Arbitrary-Depth Fork Tracking
 *   - Fixes R3-P1-09: Exact O(1) continuous survivor tracking across arbitrary (>64) forks.
 *   - Fixes R3-P1-10/11 & R4-P1-04/06: On Windows (MSVC, MinGW GCC, and Fibers), both owner_id
 *     and acquisition vector live in a single FLS-allocated PyMtExecCtx (zero compiler-specific TLS),
 *     failing closed on 0ULL identity and failing fast on same-OS-thread sibling-fiber contention.
 * ========================================================================= */
enum {
    PY_MT_ACQ_ARENA = 1,
    PY_MT_ACQ_SCRATCH = 2
};

enum {
    PY_MT_ERR_LOCK = -1,
    PY_MT_ERR_SAME_OS_THREAD = -2,
    PY_MT_ERR_SYNC_ACTIVE = -3
};

typedef struct {
    int kind;
    void *inner;
    uint64_t enter_gen;
    uint64_t token;
} PyMtAcqEntry;

typedef struct {
    uint64_t owner_id;
    PyMtAcqEntry *items;
    size_t len;
    size_t cap;
    uint32_t sync_cb_depth;
} PyMtExecCtx;

#define OCELOT_PY_INTERP_ERR_KEY "__ocelot_py_mt_error_type__"

static void raise_sync_bad_state(void) {
    PyInterpreterState *interp = PyInterpreterState_Get();
    PyObject *idict = interp ? PyInterpreterState_GetDict(interp) : NULL;
    PyObject *err_type = idict ? PyDict_GetItemString(idict, OCELOT_PY_INTERP_ERR_KEY) : NULL;
    if (err_type != NULL) {
        Py_INCREF(err_type);
        PyObject *arg = PyLong_FromLong((long)OCELOT_BAD_STATE);
        if (arg != NULL) {
            PyErr_SetObject(err_type, arg);
            Py_DECREF(arg);
            Py_DECREF(err_type);
            return;
        }
        Py_DECREF(err_type);
        PyErr_Clear();
    }
    PyErr_Format(PyExc_RuntimeError, "OCELOT_BAD_STATE (%d)", (int)OCELOT_BAD_STATE);
}

static _Atomic uint64_t g_next_tid = 1ULL;
static _Atomic uint64_t g_next_acq_token = 1ULL;
static _Atomic uint64_t g_fork_gen = 1ULL;
static _Atomic uint64_t g_sole_survivor_tid = 0ULL;
static _Atomic uint64_t g_sole_survivor_since_gen = 1ULL;

/* Non-zero 64-bit monotonic allocator preventing wraparound to sentinel 0ULL [R4-Nit-05] */
static uint64_t next_nonzero_u64(_Atomic uint64_t *ctr) {
    for (;;) {
        uint64_t v = atomic_fetch_add_explicit(ctr, 1ULL, memory_order_relaxed);
        if (v != 0ULL) {
            return v;
        }
    }
}

static void py_mt_tls_thread_exit(void *raw_ctx);

#ifndef _WIN32
static _Thread_local uint64_t tls_my_tid = 0ULL;
static pthread_once_t g_runtime_once = PTHREAD_ONCE_INIT;
static pthread_key_t g_tls_ctx_key;
static int g_runtime_init_ok = 0;
/* Fork-coordinated leaf lock serializing pointer detach, sync replacement, and physical free [R4-P0-01, R4-P0-02] */
static pthread_mutex_t g_fork_reclaim_mu = PTHREAD_MUTEX_INITIALIZER;

static inline void py_mt_reclaim_lock(void) {
    (void)pthread_mutex_lock(&g_fork_reclaim_mu);
}

static inline void py_mt_reclaim_unlock(void) {
    (void)pthread_mutex_unlock(&g_fork_reclaim_mu);
}

static uint64_t py_mt_tid(void);

static void py_mt_atfork_prepare(void) {
    (void)pthread_mutex_lock(&g_fork_reclaim_mu);
}

static void py_mt_atfork_parent(void) {
    (void)pthread_mutex_unlock(&g_fork_reclaim_mu);
}

static void py_mt_atfork_child(void) {
    uint64_t me = py_mt_tid();
    uint64_t prev_tid = atomic_load_explicit(&g_sole_survivor_tid, memory_order_relaxed);
    uint64_t old_gen = atomic_load_explicit(&g_fork_gen, memory_order_relaxed);
    if (old_gen == 1ULL || prev_tid != me) {
        atomic_store_explicit(&g_sole_survivor_tid, me, memory_order_relaxed);
        atomic_store_explicit(&g_sole_survivor_since_gen, old_gen, memory_order_relaxed);
    }
    atomic_store_explicit(&g_fork_gen, old_gen + 1ULL, memory_order_release);
    (void)pthread_mutex_unlock(&g_fork_reclaim_mu);
}

static void py_mt_runtime_init_once(void) {
    if (pthread_atfork(py_mt_atfork_prepare, py_mt_atfork_parent, py_mt_atfork_child) != 0) {
        g_runtime_init_ok = 0;
        return;
    }
    if (pthread_key_create(&g_tls_ctx_key, py_mt_tls_thread_exit) != 0) {
        g_runtime_init_ok = 0;
        return;
    }
    g_runtime_init_ok = 1;
}

static int py_mt_ensure_runtime(void) {
    (void)pthread_once(&g_runtime_once, py_mt_runtime_init_once);
    return g_runtime_init_ok ? 0 : -1;
}
#else
static INIT_ONCE g_runtime_once = INIT_ONCE_STATIC_INIT;
static DWORD g_fls_ctx_index = FLS_OUT_OF_INDEXES;
static SRWLOCK g_fork_reclaim_srw = SRWLOCK_INIT;

static inline void py_mt_reclaim_lock(void) {
    AcquireSRWLockExclusive(&g_fork_reclaim_srw);
}

static inline void py_mt_reclaim_unlock(void) {
    ReleaseSRWLockExclusive(&g_fork_reclaim_srw);
}

static VOID NTAPI py_mt_fls_callback(PVOID lpFlsData) {
    if (lpFlsData) {
        py_mt_tls_thread_exit(lpFlsData);
    }
}

static BOOL CALLBACK py_mt_runtime_init_win(PINIT_ONCE InitOnce, PVOID Parameter, PVOID *Context) {
    (void)InitOnce;
    (void)Parameter;
    (void)Context;
    g_fls_ctx_index = FlsAlloc(py_mt_fls_callback);
    return TRUE;
}

static int py_mt_ensure_runtime(void) {
    (void)InitOnceExecuteOnce(&g_runtime_once, py_mt_runtime_init_win, NULL, NULL);
    return (g_fls_ctx_index != FLS_OUT_OF_INDEXES) ? 0 : -1;
}
#endif

static PyMtExecCtx *py_mt_get_exec_ctx(int create_if_missing) {
#if OCELOT_PY_ENABLE_TEST_HOOKS
    if (tls_test_force_null_tid) {
        return NULL;
    }
#endif
    if (py_mt_ensure_runtime() != 0) {
        return NULL;
    }
    PyMtExecCtx *ctx = NULL;
#ifndef _WIN32
    ctx = (PyMtExecCtx *)pthread_getspecific(g_tls_ctx_key);
    if (!ctx && create_if_missing) {
        ctx = (PyMtExecCtx *)calloc(1u, sizeof(PyMtExecCtx));
        if (!ctx) {
            return NULL;
        }
        uint64_t t = tls_my_tid;
        if (t == 0ULL) {
            t = next_nonzero_u64(&g_next_tid);
            tls_my_tid = t;
        }
        ctx->owner_id = t;
        if (pthread_setspecific(g_tls_ctx_key, ctx) != 0) {
            free(ctx);
            return NULL;
        }
    }
#else
    ctx = (PyMtExecCtx *)FlsGetValue(g_fls_ctx_index);
    if (!ctx && create_if_missing) {
        ctx = (PyMtExecCtx *)calloc(1u, sizeof(PyMtExecCtx));
        if (!ctx) {
            return NULL;
        }
        ctx->owner_id = next_nonzero_u64(&g_next_tid);
        if (!FlsSetValue(g_fls_ctx_index, ctx)) {
            free(ctx);
            return NULL;
        }
    }
#endif
    return ctx;
}

static uint32_t py_mt_sync_cb_depth(void) {
    PyMtExecCtx *ctx = py_mt_get_exec_ctx(0);
    return ctx ? ctx->sync_cb_depth : 0u;
}

static void py_mt_sync_cb_push(int has_cb) {
    if (!has_cb) {
        return;
    }
    PyMtExecCtx *ctx = py_mt_get_exec_ctx(1);
    if (ctx) {
        ctx->sync_cb_depth += 1u;
    }
}

static void py_mt_sync_cb_pop(int has_cb) {
    if (!has_cb) {
        return;
    }
    PyMtExecCtx *ctx = py_mt_get_exec_ctx(0);
    if (ctx && ctx->sync_cb_depth > 0u) {
        ctx->sync_cb_depth -= 1u;
    }
}

static uint64_t py_mt_tid(void) {
#if OCELOT_PY_ENABLE_TEST_HOOKS
    if (tls_test_force_null_tid) {
        return 0ULL;
    }
    if (tls_test_override_exec_id != 0ULL) {
        return tls_test_override_exec_id;
    }
#endif
#ifndef _WIN32
    uint64_t t = tls_my_tid;
    if (t == 0ULL) {
        t = next_nonzero_u64(&g_next_tid);
        tls_my_tid = t;
    }
    return t;
#else
    PyMtExecCtx *ctx = py_mt_get_exec_ctx(1);
    return ctx ? ctx->owner_id : 0ULL;
#endif
}

static uint64_t py_mt_os_tid(void) {
#if OCELOT_PY_ENABLE_TEST_HOOKS
    if (tls_test_override_os_tid != 0ULL) {
        return tls_test_override_os_tid;
    }
#endif
#ifndef _WIN32
    uint64_t raw = (uint64_t)(uintptr_t)pthread_self();
    return (raw != 0ULL) ? raw : 1ULL;
#else
    uint64_t raw = (uint64_t)GetCurrentThreadId();
    return (raw != 0ULL) ? raw : 1ULL;
#endif
}

static void py_mt_yield(void) {
#ifndef _WIN32
    sched_yield();
#else
    SwitchToThread();
#endif
}

#if OCELOT_PY_ENABLE_TEST_HOOKS
static void py_mt_sleep_us(uint32_t us) {
#ifndef _WIN32
    struct timespec req;
    req.tv_sec = (time_t)(us / 1000000u);
    req.tv_nsec = (long)((us % 1000000u) * 1000u);
    nanosleep(&req, NULL);
#else
    Sleep((DWORD)((us + 999u) / 1000u));
#endif
}
#endif

static uint64_t current_fork_gen(void) {
    (void)py_mt_ensure_runtime();
    return atomic_load_explicit(&g_fork_gen, memory_order_acquire);
}

/* Exact O(1) continuous fork-survivor predicate across arbitrary generation gaps [R3-P1-09] */
static int did_tid_survive_forks(uint64_t tid, uint64_t from_gen, uint64_t to_gen) {
    if (tid == 0ULL || to_gen < from_gen) {
        return 0;
    }
    if (to_gen == from_gen) {
        return 1;
    }
    uint64_t sole_tid = atomic_load_explicit(&g_sole_survivor_tid, memory_order_acquire);
    uint64_t since_gen = atomic_load_explicit(&g_sole_survivor_since_gen, memory_order_acquire);
    return (tid == sole_tid && from_gen >= since_gen) ? 1 : 0;
}

#if OCELOT_PY_ENABLE_TEST_HOOKS
static void py_mt_maybe_test_pause(int expected_mode) {
    if (atomic_load_explicit(&g_test_pause_mode, memory_order_acquire) != expected_mode) {
        return;
    }
    uint64_t armed_gen = atomic_load_explicit(&g_test_pause_gen, memory_order_acquire);
    if (armed_gen != 0ULL && armed_gen != current_fork_gen()) {
        return;
    }
    int prev = 0;
    if (!atomic_compare_exchange_strong_explicit(
            &g_test_pause_hit, &prev, 1, memory_order_acq_rel, memory_order_relaxed)) {
        return;
    }
    while (!atomic_load_explicit(&g_test_pause_release, memory_order_acquire)) {
        if (armed_gen != 0ULL && armed_gen != current_fork_gen()) {
            break;
        }
        py_mt_sleep_us(500u);
    }
}
#else
#define py_mt_maybe_test_pause(expected_mode) ((void)0)
#endif

/* =========================================================================
 * Portable Heap-Allocated OS Synchronization Primitive (Never Reinit In-Place)
 * ========================================================================= */
typedef struct PyMtOsSync {
    uint64_t gen;
#ifndef _WIN32
    pthread_mutex_t mu;
    pthread_cond_t cv;
#else
    CRITICAL_SECTION mu;
    CONDITION_VARIABLE cv;
#endif
} PyMtOsSync;

static PyMtOsSync *py_mt_os_sync_new(uint64_t gen) {
#if OCELOT_PY_ENABLE_TEST_HOOKS
    int fail_sync = 1;
    if (atomic_compare_exchange_strong_explicit(
            &g_test_fail_next_sync_new, &fail_sync, 0, memory_order_acq_rel, memory_order_relaxed)) {
        return NULL;
    }
#endif
    PyMtOsSync *s = (PyMtOsSync *)calloc(1u, sizeof(PyMtOsSync));
    if (!s) {
        return NULL;
    }
    s->gen = gen;
#ifndef _WIN32
    if (pthread_mutex_init(&s->mu, NULL) != 0) {
        free(s);
        return NULL;
    }
    if (pthread_cond_init(&s->cv, NULL) != 0) {
        pthread_mutex_destroy(&s->mu);
        free(s);
        return NULL;
    }
#else
    InitializeCriticalSection(&s->mu);
    InitializeConditionVariable(&s->cv);
#endif
    return s;
}

static void py_mt_os_sync_destroy_same_gen(PyMtOsSync *s, uint64_t cur_gen) {
    if (!s) {
        return;
    }
    if (s->gen == cur_gen) {
#ifndef _WIN32
        pthread_cond_destroy(&s->cv);
        pthread_mutex_destroy(&s->mu);
#else
        DeleteCriticalSection(&s->mu);
#endif
    }
    free(s);
}

static int py_mt_os_lock(PyMtOsSync *s) {
    if (!s) {
        return -1;
    }
#ifndef _WIN32
    return pthread_mutex_lock(&s->mu);
#else
    EnterCriticalSection(&s->mu);
    return 0;
#endif
}

static void py_mt_os_unlock(PyMtOsSync *s) {
    if (!s) {
        return;
    }
#ifndef _WIN32
    (void)pthread_mutex_unlock(&s->mu);
#else
    LeaveCriticalSection(&s->mu);
#endif
}

static void py_mt_os_broadcast(PyMtOsSync *s) {
    if (!s) {
        return;
    }
#ifndef _WIN32
    (void)pthread_cond_broadcast(&s->cv);
#else
    WakeAllConditionVariable(&s->cv);
#endif
}

static void py_mt_os_wait(PyMtOsSync *s) {
#ifndef _WIN32
    (void)pthread_cond_wait(&s->cv, &s->mu);
#else
    (void)SleepConditionVariableCS(&s->cv, &s->mu, INFINITE);
#endif
}

static int py_mt_os_timedwait_ms(PyMtOsSync *s, uint32_t timeout_ms) {
#ifndef _WIN32
    struct timespec ts;
    clock_gettime(CLOCK_REALTIME, &ts);
    ts.tv_sec += (time_t)(timeout_ms / 1000u);
    ts.tv_nsec += (long)((timeout_ms % 1000u) * 1000000L);
    if (ts.tv_nsec >= 1000000000L) {
        ts.tv_sec += 1;
        ts.tv_nsec -= 1000000000L;
    }
    int rc = pthread_cond_timedwait(&s->cv, &s->mu, &ts);
    return (rc == ETIMEDOUT) ? 1 : 0;
#else
    BOOL ok = SleepConditionVariableCS(&s->cv, &s->mu, (DWORD)timeout_ms);
    if (!ok && GetLastError() == ERROR_TIMEOUT) {
        return 1;
    }
    return 0;
#endif
}

/* Generation-tagged repair spinlock: immune to nested fork() mid-repair [R2-P1-05] */
static void acquire_repair_lock(_Atomic uint64_t *lock_gen, uint64_t cur_gen) {
    for (;;) {
        uint64_t prev = atomic_load_explicit(lock_gen, memory_order_relaxed);
        if (prev != cur_gen) {
            if (atomic_compare_exchange_weak_explicit(
                    lock_gen, &prev, cur_gen, memory_order_acq_rel, memory_order_relaxed)) {
                return;
            }
        } else {
            py_mt_yield();
        }
    }
}

static void release_repair_lock(_Atomic uint64_t *lock_gen) {
    atomic_store_explicit(lock_gen, 0ULL, memory_order_release);
}

/* =========================================================================
 * Pre-Reserved Token-Specific Acquisition Registry [R3-P0-01, R3-P0-02, R3-P1-11]
 * ========================================================================= */
static PyMtExecCtx *py_mt_tls_reserve_one(void) {
    PyMtExecCtx *ctx = py_mt_get_exec_ctx(1);
    if (!ctx || ctx->owner_id == 0ULL) {
        return NULL;
    }
    if (ctx->len == ctx->cap) {
        size_t new_cap = (ctx->cap == 0u) ? 8u : (ctx->cap * 2u);
        PyMtAcqEntry *nitems = (PyMtAcqEntry *)realloc(ctx->items, new_cap * sizeof(PyMtAcqEntry));
        if (!nitems) {
            return NULL;
        }
        ctx->items = nitems;
        ctx->cap = new_cap;
    }
    return ctx;
}

/* Infallible O(1) push into a pre-reserved PyMtExecCtx slot while holding s->mu */
static void py_mt_tls_push_reserved(
    PyMtExecCtx *ctx,
    int kind,
    void *inner,
    uint64_t enter_gen,
    uint64_t token
) {
    ctx->items[ctx->len].kind = kind;
    ctx->items[ctx->len].inner = inner;
    ctx->items[ctx->len].enter_gen = enter_gen;
    ctx->items[ctx->len].token = token;
    ctx->len += 1u;
}

/* Pop most-recent matching registration from current thread/fiber; returns 1 iff matched [R3-P1-11] */
static int py_mt_tls_pop_one(int kind, void *inner) {
    PyMtExecCtx *ctx = py_mt_get_exec_ctx(0);
    if (!ctx || ctx->len == 0u) {
        return 0;
    }
    for (size_t idx = ctx->len; idx > 0u; --idx) {
        size_t i = idx - 1u;
        if (ctx->items[i].kind == kind && ctx->items[i].inner == inner) {
            for (size_t j = i; j + 1u < ctx->len; ++j) {
                ctx->items[j] = ctx->items[j + 1u];
            }
            ctx->len -= 1u;
            return 1;
        }
    }
    return 0;
}

/* Check without removing whether an exact acquisition token survives in current context [R4-P1-05] */
static int py_mt_tls_has_token(int kind, void *inner, uint64_t token) {
    PyMtExecCtx *ctx = py_mt_get_exec_ctx(0);
    if (!ctx || ctx->len == 0u || token == 0ULL) {
        return 0;
    }
    for (size_t idx = ctx->len; idx > 0u; --idx) {
        size_t i = idx - 1u;
        if (ctx->items[i].kind == kind &&
            ctx->items[i].inner == inner &&
            ctx->items[i].token == token) {
            return 1;
        }
    }
    return 0;
}

/* Claim and remove an exact acquisition token; returns 1 iff still present [R3-P0-02] */
static int py_mt_tls_claim_token(int kind, void *inner, uint64_t token) {
    PyMtExecCtx *ctx = py_mt_get_exec_ctx(0);
    if (!ctx || ctx->len == 0u || token == 0ULL) {
        return 0;
    }
    for (size_t idx = ctx->len; idx > 0u; --idx) {
        size_t i = idx - 1u;
        if (ctx->items[i].kind == kind &&
            ctx->items[i].inner == inner &&
            ctx->items[i].token == token) {
            for (size_t j = i; j + 1u < ctx->len; ++j) {
                ctx->items[j] = ctx->items[j + 1u];
            }
            ctx->len -= 1u;
            return 1;
        }
    }
    return 0;
}

/* =========================================================================
 * Argument Parsing & Aligned Allocation Helpers
 * ========================================================================= */
static int parse_uintptr(PyObject *obj, uintptr_t *out) {
    unsigned long long v = PyLong_AsUnsignedLongLong(obj);
    if (v == (unsigned long long)-1 && PyErr_Occurred()) {
        return -1;
    }
    if (v > (unsigned long long)UINTPTR_MAX) {
        PyErr_SetString(PyExc_OverflowError, "pointer address exceeds uintptr_t");
        return -1;
    }
    *out = (uintptr_t)v;
    return 0;
}

static int parse_u32(PyObject *obj, uint32_t *out) {
    unsigned long long v = PyLong_AsUnsignedLongLong(obj);
    if (v == (unsigned long long)-1 && PyErr_Occurred()) {
        return -1;
    }
    if (v > 0xFFFFFFFFULL) {
        PyErr_SetString(PyExc_OverflowError, "uint32 argument out of range");
        return -1;
    }
    *out = (uint32_t)v;
    return 0;
}

static int parse_size_t(PyObject *obj, size_t *out) {
    unsigned long long v = PyLong_AsUnsignedLongLong(obj);
    if (v == (unsigned long long)-1 && PyErr_Occurred()) {
        return -1;
    }
    if (v > (unsigned long long)SIZE_MAX) {
        PyErr_SetString(PyExc_OverflowError, "size_t argument out of range");
        return -1;
    }
    *out = (size_t)v;
    return 0;
}

static void *alloc_aligned_zeroed(size_t req_size, size_t align, size_t *out_alloc_bytes) {
    if (align < sizeof(void *) || (align & (align - 1u)) != 0u) {
        PyErr_SetString(PyExc_ValueError, "alignment must be a power of two >= sizeof(void*)");
        return NULL;
    }
    size_t sz = (req_size >= align) ? req_size : align;
    void *ptr = NULL;
#ifndef _WIN32
    int rc = posix_memalign(&ptr, align, sz);
    if (rc != 0 || !ptr) {
        PyErr_NoMemory();
        return NULL;
    }
#else
    ptr = _aligned_malloc(sz, align);
    if (!ptr) {
        PyErr_NoMemory();
        return NULL;
    }
#endif
    memset(ptr, 0, sz);
    *out_alloc_bytes = sz;
    atomic_fetch_add_explicit(&g_live_arena_bytes, (uint64_t)sz, memory_order_relaxed);
    atomic_fetch_add_explicit(&g_total_arena_allocs, 1u, memory_order_relaxed);
    return ptr;
}

static void free_raw_aligned(void *ptr) {
    if (!ptr) {
        return;
    }
#ifndef _WIN32
    free(ptr);
#else
    _aligned_free(ptr);
#endif
}

/* Zero-copy buffer borrow via stack Py_buffer (PyBUF_SIMPLE). */
static int pin_ro_buffer(
    PyObject *obj,
    Py_buffer *view,
    const void **out_ptr,
    size_t *out_len,
    void **out_tmp
) {
    memset(view, 0, sizeof(*view));
    *out_ptr = NULL;
    *out_len = 0;
    *out_tmp = NULL;

    if (PyObject_GetBuffer(obj, view, PyBUF_SIMPLE) == 0) {
        *out_len = (size_t)view->len;
        *out_ptr = (view->len > 0) ? view->buf : NULL;
        return 0;
    }

    if (!PyErr_ExceptionMatches(PyExc_BufferError)) {
        return -1;
    }
    PyErr_Clear();

    if (PyObject_GetBuffer(obj, view, PyBUF_STRIDES) != 0) {
        return -1;
    }
    if (view->len <= 0) {
        *out_len = 0;
        *out_ptr = NULL;
        return 0;
    }
    void *tmp = malloc((size_t)view->len);
    if (!tmp) {
        PyBuffer_Release(view);
        PyErr_NoMemory();
        return -1;
    }
    if (PyBuffer_ToContiguous(tmp, view, view->len, 'C') != 0) {
        free(tmp);
        PyBuffer_Release(view);
        return -1;
    }
    *out_tmp = tmp;
    *out_ptr = tmp;
    *out_len = (size_t)view->len;
    return 0;
}

static void unpin_ro_buffer(Py_buffer *view, void *tmp) {
    if (tmp) {
        free(tmp);
    }
    if (view->obj) {
        PyBuffer_Release(view);
    }
}

/* =========================================================================
 * NativeArena: Refcounted C-owned 64B-aligned arena + portable recursive monitor
 * ========================================================================= */
typedef struct {
    _Atomic size_t refcnt;
    _Atomic uint32_t wrapper_alive;
    _Atomic uint64_t repair_lock_gen;
    _Atomic uint64_t sync_gen;
    PyMtOsSync *sync;
    int sync_failed;

    uint64_t owner_tid;
    uint64_t owner_os_tid;
    uint32_t lock_depth;
    uint32_t enter_depth;
    uint32_t active_ops;
    uint32_t in_flight_mut;
    uint32_t py_mut_depth;

    void *ptr;
    size_t bytes;
    size_t alloc_bytes;
    void *handle;
    size_t key_bytes;
    size_t ws_bytes;
    int poisoned;
    int fork_invalidated;
    uint64_t reset_epoch;
    uint64_t reset_owner_tid;
    int reset_active;
    int reset_publishing;
    ocelot_sync_config_t sync_cfg;
    int has_sync_cfg;
    uint64_t origin_fork_gen;
    int sync_op_active;
    int sync_cb_active;
    uint64_t sync_op_tid;
    uint64_t sync_op_os_tid;

    int detached;
    void *reclaim_ptr;
    size_t reclaim_alloc_bytes;
    uint64_t reclaim_gen;

    _Atomic int closed;
    _Atomic int reclaimed;
} NativeArenaInner;

typedef struct {
    int valid;
    void *ptr;
    size_t alloc_bytes;
    uint64_t gen;
    int hold_ref;
} DetachedArenaResources;

typedef struct {
    PyObject_HEAD
    NativeArenaInner *inner;
} NativeArenaObject;

static void native_arena_inner_release(NativeArenaInner *in, size_t drop);
static PyMtOsSync *arena_ensure_gen(NativeArenaInner *in);

/* Unwind abandoned Python begin_mutation() calls when owner exits outermost __enter__ [R3-P1-08] */
static void arena_unwind_abandoned_py_mut_locked(NativeArenaInner *in) {
    if (in->py_mut_depth > 0u) {
        uint32_t leaked = in->py_mut_depth;
        in->py_mut_depth = 0u;
        in->in_flight_mut = (in->in_flight_mut > leaked) ? (in->in_flight_mut - leaked) : 0u;
        in->active_ops = (in->active_ops > leaked) ? (in->active_ops - leaked) : 0u;
        in->fork_invalidated = 1;
        in->poisoned = 1;
    }
    if (in->reset_publishing) {
        in->reset_publishing = 0;
        in->poisoned = 1;
    }
    in->reset_active = 0; in->reset_owner_tid = 0ULL;
}

/* Must be called with in->sync->mu held (or exclusive refcnt == 0); atomically detaches live pointer
 * and publishes reclaim_ptr under fork-coordinated g_fork_reclaim_mu [R4-P0-01, P2-19]. */
static DetachedArenaResources native_arena_detach_if_ready_locked(NativeArenaInner *in, int hold_ref) {
    DetachedArenaResources d;
    memset(&d, 0, sizeof(d));
    if (!atomic_load_explicit(&in->closed, memory_order_acquire)) {
        return d;
    }
    if (in->lock_depth != 0u || in->active_ops != 0u || in->detached) {
        return d;
    }
    py_mt_reclaim_lock();
    if (in->detached) {
        py_mt_reclaim_unlock();
        return d;
    }
    d.valid = 1;
    d.ptr = in->ptr;
    d.alloc_bytes = in->alloc_bytes;
    d.gen = atomic_load_explicit(&in->sync_gen, memory_order_relaxed);
    d.hold_ref = hold_ref;

    in->ptr = NULL;
    in->bytes = 0u;
    in->alloc_bytes = 0u;
    in->handle = NULL;
    in->poisoned = 0;
    in->reset_active = 0; in->reset_owner_tid = 0ULL;
    in->reset_publishing = 0;
    in->sync_op_active = 0;
    in->sync_cb_active = 0;
    in->sync_op_tid = 0ULL;
    in->sync_op_os_tid = 0ULL;

    in->reclaim_ptr = d.ptr;
    in->reclaim_alloc_bytes = d.alloc_bytes;
    in->reclaim_gen = d.gen;
    in->detached = 1;
    if (hold_ref) {
        atomic_fetch_add_explicit(&in->refcnt, 1u, memory_order_relaxed);
    }
    py_mt_reclaim_unlock();
    return d;
}

static void native_arena_finish_reclaim_unlocked(NativeArenaInner *in, DetachedArenaResources d) {
    if (!d.valid) {
        return;
    }
    py_mt_maybe_test_pause(PY_MT_PAUSE_ARENA_TEARDOWN);

    /* Atomically claim, retire reclaim_ptr, physically free, and update live byte accounting
     * under fork-coordinated g_fork_reclaim_mu so fork() never snapshots a freed pointer [R4-P0-01]! */
    py_mt_reclaim_lock();
    void *ptr_to_free = NULL;
    size_t bytes_to_sub = 0u;
    if (!in) {
        ptr_to_free = d.ptr;
        bytes_to_sub = d.alloc_bytes;
    } else {
        int prev_rec = 0;
        if (atomic_compare_exchange_strong_explicit(
                &in->reclaimed, &prev_rec, 1, memory_order_acq_rel, memory_order_relaxed)) {
            ptr_to_free = in->reclaim_ptr;
            bytes_to_sub = in->reclaim_alloc_bytes;
            in->reclaim_ptr = NULL;
            in->reclaim_alloc_bytes = 0u;
        }
    }
    free_raw_aligned(ptr_to_free);
    if (ptr_to_free && bytes_to_sub > 0u) {
        atomic_fetch_sub_explicit(&g_live_arena_bytes, (uint64_t)bytes_to_sub, memory_order_relaxed);
    }
    py_mt_reclaim_unlock();

    if (d.hold_ref && in) {
        native_arena_inner_release(in, 1u);
    }
}

static PyMtOsSync *arena_ensure_gen(NativeArenaInner *in) {
    uint64_t cur_gen = current_fork_gen();
    if (atomic_load_explicit(&in->sync_gen, memory_order_acquire) == cur_gen) {
        return in->sync_failed ? NULL : in->sync;
    }
    acquire_repair_lock(&in->repair_lock_gen, cur_gen);
    py_mt_maybe_test_pause(PY_MT_PAUSE_ARENA_REPAIR);
    uint64_t old_gen = atomic_load_explicit(&in->sync_gen, memory_order_relaxed);

    if (old_gen != cur_gen) {
        PyMtOsSync *fresh = py_mt_os_sync_new(cur_gen);

        /* Execute sync replacement, state repair, and physical free atomically wrt fork() [R4-P0-01, R4-P0-02] */
        py_mt_reclaim_lock();
        PyMtOsSync *old_sync = in->sync;
        if (!fresh) {
            in->sync = NULL;
            in->sync_failed = 1;
        } else {
            in->sync = fresh;
            in->sync_failed = 0;
        }

        uint32_t had_in_flight = in->in_flight_mut;
        if (had_in_flight > 0u) {
            in->fork_invalidated = 1;
            in->poisoned = 1;
            in->reset_active = 0; in->reset_owner_tid = 0ULL;
            in->reset_publishing = 0;
        }

        /* Exact fork-consistent refcnt & survivor reconstruction [R3-P0-01, R3-P1-09, R4-P2-10, R5-P1-02] */
        uint32_t surviving_enters = 0u;
        if (in->lock_depth > 0u || in->enter_depth > 0u) {
            if (did_tid_survive_forks(in->owner_tid, old_gen, cur_gen)) {
                surviving_enters = in->enter_depth;
                if (py_mt_tid() == in->owner_tid) {
                    in->owner_os_tid = py_mt_os_tid();
                }
                if (in->py_mut_depth > 0u || in->sync_op_active != 0) {
                    in->fork_invalidated = 1;
                    in->poisoned = 1;
                    in->reset_active = 0; in->reset_owner_tid = 0ULL;
                    in->reset_publishing = 0;
                    in->sync_op_active = 0;
                    in->sync_cb_active = 0;
                    in->sync_op_tid = 0ULL;
                    in->sync_op_os_tid = 0ULL;
                }
                /* Keep active_ops & in_flight_mut balanced with surviving py_mut_depth [R4-P2-10] */
                in->active_ops = in->py_mut_depth;
                in->in_flight_mut = in->py_mut_depth;
            } else {
                if (in->active_ops > 0u || in->py_mut_depth > 0u || in->reset_publishing ||
                    in->sync_op_active != 0) {
                    in->fork_invalidated = 1;
                    in->poisoned = 1;
                }
                in->sync_op_active = 0;
                in->sync_cb_active = 0;
                in->sync_op_tid = 0ULL;
                in->sync_op_os_tid = 0ULL;
                in->owner_tid = 0ULL;
                in->owner_os_tid = 0ULL;
                in->lock_depth = 0u;
                in->enter_depth = 0u;
                in->active_ops = 0u;
                in->in_flight_mut = 0u;
                in->py_mut_depth = 0u;
                in->reset_active = 0; in->reset_owner_tid = 0ULL;
                in->reset_publishing = 0;
            }
        } else {
            if (in->reset_publishing || in->sync_op_active != 0) {
                in->fork_invalidated = 1;
                in->poisoned = 1;
                in->reset_publishing = 0;
            }
            in->sync_op_active = 0;
            in->sync_cb_active = 0;
            in->sync_op_tid = 0ULL;
            in->sync_op_os_tid = 0ULL;
            in->reset_active = 0; in->reset_owner_tid = 0ULL;
            in->owner_tid = 0ULL;
            in->owner_os_tid = 0ULL;
            in->active_ops = 0u;
            in->in_flight_mut = 0u;
            in->py_mut_depth = 0u;
        }

        void *orphan_reclaim_ptr = NULL;
        size_t orphan_reclaim_alloc = 0u;
        if (in->detached) {
            int prev_rec = 0;
            if (atomic_compare_exchange_strong_explicit(
                    &in->reclaimed, &prev_rec, 1, memory_order_acq_rel, memory_order_relaxed)) {
                orphan_reclaim_ptr = in->reclaim_ptr;
                orphan_reclaim_alloc = in->reclaim_alloc_bytes;
                in->reclaim_ptr = NULL;
                in->reclaim_alloc_bytes = 0u;
            }
        }

        size_t wrap_ref = (size_t)atomic_load_explicit(&in->wrapper_alive, memory_order_acquire);
        atomic_store_explicit(&in->refcnt, wrap_ref + (size_t)surviving_enters, memory_order_release);
        atomic_store_explicit(&in->sync_gen, cur_gen, memory_order_release);

        /* Free old_sync & orphan arena AFTER publishing fresh sync and clearing reclaim_ptr [R4-P0-01, R4-P0-02] */
        free(old_sync);
        free_raw_aligned(orphan_reclaim_ptr);
        if (orphan_reclaim_ptr && orphan_reclaim_alloc > 0u) {
            atomic_fetch_sub_explicit(&g_live_arena_bytes, (uint64_t)orphan_reclaim_alloc, memory_order_relaxed);
        }
        py_mt_reclaim_unlock();
    }
    PyMtOsSync *res = in->sync_failed ? NULL : in->sync;
    release_repair_lock(&in->repair_lock_gen);
    return res;
}

static int arena_monitor_acquire(NativeArenaInner *in, int count_active_op, int is_mutation) {
    uint64_t me = py_mt_tid();
    if (me == 0ULL) {
        return PY_MT_ERR_LOCK;
    }
    uint64_t cur_os_tid = py_mt_os_tid();
    PyMtOsSync *s = arena_ensure_gen(in);
    if (!s || py_mt_os_lock(s) != 0) {
        return PY_MT_ERR_LOCK;
    }
    uint32_t caller_cb_depth = py_mt_sync_cb_depth();
    while ((in->lock_depth > 0u && in->owner_tid != me) || in->sync_op_active) {
        if (in->sync_op_active) {
            if (in->sync_op_tid == me || in->sync_cb_active || caller_cb_depth > 0u) {
                py_mt_os_unlock(s);
                return PY_MT_ERR_SYNC_ACTIVE;
            }
            if (in->sync_op_os_tid != 0ULL && in->sync_op_os_tid == cur_os_tid) {
                py_mt_os_unlock(s);
                return PY_MT_ERR_SAME_OS_THREAD;
            }
        }
        if (in->lock_depth > 0u && in->owner_tid != me) {
            if (caller_cb_depth > 0u) {
                py_mt_os_unlock(s);
                return PY_MT_ERR_SYNC_ACTIVE;
            }
            if (in->owner_os_tid != 0ULL && in->owner_os_tid == cur_os_tid) {
                py_mt_os_unlock(s);
                return PY_MT_ERR_SAME_OS_THREAD;
            }
        }
        py_mt_os_wait(s);
    }
    in->owner_tid = me;
    in->owner_os_tid = cur_os_tid;
    in->lock_depth += 1u;
    if (count_active_op) {
        in->active_ops += 1u;
    }
    if (is_mutation) {
        in->in_flight_mut += 1u;
    }
    py_mt_os_unlock(s);
    return 0;
}

static void arena_monitor_release(NativeArenaInner *in, int count_active_op, int is_mutation) {
    PyMtOsSync *s = arena_ensure_gen(in);
    if (!s || py_mt_os_lock(s) != 0) {
        return;
    }
    if (is_mutation && in->in_flight_mut > 0u) {
        in->in_flight_mut -= 1u;
    }
    if (count_active_op && in->active_ops > 0u) {
        in->active_ops -= 1u;
    }
    if (in->lock_depth > 0u) {
        in->lock_depth -= 1u;
    }
    DetachedArenaResources d;
    memset(&d, 0, sizeof(d));
    if (in->lock_depth == 0u) {
        in->owner_tid = 0ULL;
        in->owner_os_tid = 0ULL;
        d = native_arena_detach_if_ready_locked(in, 1);
        py_mt_os_broadcast(s);
    } else if (in->active_ops == 0u) {
        py_mt_os_broadcast(s);
    }
    py_mt_os_unlock(s);
    native_arena_finish_reclaim_unlocked(in, d);
}

static void native_arena_inner_release(NativeArenaInner *in, size_t drop) {
    if (!in || drop == 0u) {
        return;
    }
    if (atomic_fetch_sub_explicit(&in->refcnt, drop, memory_order_acq_rel) == drop) {
        atomic_store_explicit(&in->closed, 1, memory_order_release);
        PyMtOsSync *s = arena_ensure_gen(in);
        DetachedArenaResources d;
        memset(&d, 0, sizeof(d));
        if (s && py_mt_os_lock(s) == 0) {
            in->lock_depth = 0u;
            in->active_ops = 0u;
            in->py_mut_depth = 0u;
            d = native_arena_detach_if_ready_locked(in, 0);
            py_mt_os_unlock(s);
        } else {
            /* Exclusive ownership guaranteed because refcnt reached 0 */
            in->lock_depth = 0u;
            in->active_ops = 0u;
            in->py_mut_depth = 0u;
            d = native_arena_detach_if_ready_locked(in, 0);
        }
        native_arena_finish_reclaim_unlocked(in, d);
        py_mt_reclaim_lock();
        py_mt_os_sync_destroy_same_gen(in->sync, current_fork_gen());
        in->sync = NULL;
        free(in);
        py_mt_reclaim_unlock();
    }
}

static void NativeArena_dealloc(NativeArenaObject *self) {
    NativeArenaInner *in = self->inner;
    self->inner = NULL;
    if (in) {
        PyMtOsSync *s = arena_ensure_gen(in);
        atomic_store_explicit(&in->closed, 1, memory_order_release);
        uint64_t me = py_mt_tid();
        DetachedArenaResources d;
        memset(&d, 0, sizeof(d));
        uint32_t self_abandoned = 0u;
        if (s && py_mt_os_lock(s) == 0) {
            atomic_store_explicit(&in->wrapper_alive, 0u, memory_order_release);
            if (me != 0ULL && in->owner_tid == me && in->enter_depth > 0u) {
                arena_unwind_abandoned_py_mut_locked(in);
                if (in->active_ops == 0u) {
                    uint32_t popped = 0u;
                    while (popped < in->enter_depth &&
                           py_mt_tls_pop_one(PY_MT_ACQ_ARENA, (void *)in)) {
                        popped += 1u;
                    }
                    self_abandoned = popped;
                    in->enter_depth -= popped;
                    in->lock_depth = (in->lock_depth > popped) ? (in->lock_depth - popped) : 0u;
                    if (in->lock_depth == 0u) {
                        in->owner_tid = 0ULL;
                        in->owner_os_tid = 0ULL;
                    }
                }
            }
            d = native_arena_detach_if_ready_locked(in, 1);
            py_mt_os_unlock(s);
        } else {
            atomic_store_explicit(&in->wrapper_alive, 0u, memory_order_release);
        }
        if (d.valid) {
            Py_BEGIN_ALLOW_THREADS
            native_arena_finish_reclaim_unlocked(in, d);
            Py_END_ALLOW_THREADS
        }
        native_arena_inner_release(in, 1u + (size_t)self_abandoned);
    }
    Py_TYPE(self)->tp_free((PyObject *)self);
}

static PyObject *NativeArena_new(PyTypeObject *type, PyObject *args, PyObject *kwds) {
    static char *kwlist[] = {"size", "align", NULL};
    PyObject *size_obj = NULL;
    PyObject *align_obj = NULL;
    if (!PyArg_ParseTupleAndKeywords(args, kwds, "OO", kwlist, &size_obj, &align_obj)) {
        return NULL;
    }
    size_t req_size = 0, align = 0;
    if (parse_size_t(size_obj, &req_size) != 0 || parse_size_t(align_obj, &align) != 0) {
        return NULL;
    }

    size_t alloc_bytes = 0;
    void *ptr = alloc_aligned_zeroed(req_size, align, &alloc_bytes);
    if (!ptr) {
        return NULL;
    }
    Py_BEGIN_ALLOW_THREADS
    py_mt_maybe_test_pause(PY_MT_PAUSE_CTOR_PRE_SIGNAL);
    Py_END_ALLOW_THREADS
    if (PyErr_CheckSignals() != 0) {
        free_raw_aligned(ptr);
        if (alloc_bytes > 0u) {
            atomic_fetch_sub_explicit(&g_live_arena_bytes, (uint64_t)alloc_bytes, memory_order_relaxed);
        }
        return NULL;
    }

    NativeArenaObject *self = (NativeArenaObject *)type->tp_alloc(type, 0);
    if (!self) {
        free_raw_aligned(ptr);
        if (alloc_bytes > 0u) {
            atomic_fetch_sub_explicit(&g_live_arena_bytes, (uint64_t)alloc_bytes, memory_order_relaxed);
        }
        return NULL;
    }
    self->inner = NULL;

    NativeArenaInner *in = (NativeArenaInner *)calloc(1u, sizeof(NativeArenaInner));
    if (!in) {
        free_raw_aligned(ptr);
        if (alloc_bytes > 0u) {
            atomic_fetch_sub_explicit(&g_live_arena_bytes, (uint64_t)alloc_bytes, memory_order_relaxed);
        }
        Py_DECREF(self);
        return PyErr_NoMemory();
    }
    /* Sample fork generation AFTER PyErr_CheckSignals() so returning fork handlers cannot stale cur_gen! */
    uint64_t cur_gen = current_fork_gen();
    atomic_init(&in->refcnt, 1u);
    atomic_init(&in->wrapper_alive, 1u);
    atomic_init(&in->repair_lock_gen, 0ULL);
    atomic_init(&in->sync_gen, cur_gen);
    atomic_init(&in->closed, 0);
    atomic_init(&in->reclaimed, 0);
    in->origin_fork_gen = cur_gen;
    in->sync_op_active = 0;

    in->sync = py_mt_os_sync_new(cur_gen);
    if (!in->sync) {
        free_raw_aligned(ptr);
        if (alloc_bytes > 0u) {
            atomic_fetch_sub_explicit(&g_live_arena_bytes, (uint64_t)alloc_bytes, memory_order_relaxed);
        }
        free(in);
        Py_DECREF(self);
        return PyErr_NoMemory();
    }
    in->ptr = ptr;
    in->bytes = req_size;
    in->alloc_bytes = alloc_bytes;
    self->inner = in;
    return (PyObject *)self;
}

static PyObject *NativeArena_enter(NativeArenaObject *self, PyObject *Py_UNUSED(ignored)) {
    NativeArenaInner *in = self->inner;
    if (!in) {
        PyErr_SetString(PyExc_RuntimeError, "NativeArena is uninitialized");
        return NULL;
    }
    /* Pre-reserve TLS capacity & unique token BEFORE locking monitor [R3-P0-01, R3-P0-02, R4-P1-04] */
    PyMtExecCtx *ctx = py_mt_tls_reserve_one();
    uint64_t me = py_mt_tid();
    if (!ctx || me == 0ULL) {
        return PyErr_NoMemory();
    }
    uint64_t cur_os_tid = py_mt_os_tid();
    uint32_t caller_cb_depth = ctx->sync_cb_depth;
    uint64_t acq_token = next_nonzero_u64(&g_next_acq_token);
    int lrc = 0;

    Py_BEGIN_ALLOW_THREADS
    PyMtOsSync *s = arena_ensure_gen(in);
    if (!s || py_mt_os_lock(s) != 0) {
        lrc = PY_MT_ERR_LOCK;
    } else {
        while ((in->lock_depth > 0u && in->owner_tid != me) || in->sync_op_active) {
            if (in->sync_op_active) {
                if (in->sync_op_tid == me || in->sync_cb_active || caller_cb_depth > 0u) {
                    lrc = PY_MT_ERR_SYNC_ACTIVE;
                    break;
                }
                if (in->sync_op_os_tid != 0ULL && in->sync_op_os_tid == cur_os_tid) {
                    lrc = PY_MT_ERR_SAME_OS_THREAD;
                    break;
                }
            }
            if (in->lock_depth > 0u && in->owner_tid != me) {
                if (caller_cb_depth > 0u) {
                    lrc = PY_MT_ERR_SYNC_ACTIVE;
                    break;
                }
                if (in->owner_os_tid != 0ULL && in->owner_os_tid == cur_os_tid) {
                    lrc = PY_MT_ERR_SAME_OS_THREAD;
                    break;
                }
            }
            py_mt_os_wait(s);
        }
        if (lrc == 0) {
            in->owner_tid = me;
            in->owner_os_tid = cur_os_tid;
            in->lock_depth += 1u;
            in->enter_depth += 1u;
            atomic_fetch_add_explicit(&in->refcnt, 1u, memory_order_relaxed);
            py_mt_tls_push_reserved(ctx, PY_MT_ACQ_ARENA, (void *)in, s->gen, acq_token);
            py_mt_os_unlock(s);
            py_mt_maybe_test_pause(PY_MT_PAUSE_ARENA_ENTER);
        } else {
            py_mt_os_unlock(s);
        }
    }
    Py_END_ALLOW_THREADS

    if (lrc != 0) {
        if (lrc == PY_MT_ERR_SYNC_ACTIVE) {
            raise_sync_bad_state();
            return NULL;
        }
        PyErr_SetString(
            PyExc_RuntimeError,
            (lrc == PY_MT_ERR_SAME_OS_THREAD)
                ? "NativeArena.__enter__ cannot block on monitor held by another fiber on the same OS thread"
                : "monitor lock failed in NativeArena.__enter__"
        );
        return NULL;
    }
    if (PyErr_CheckSignals() != 0) {
        /* Token-specific rollback: skip unwind if signal handler already called __exit__() [R3-P0-02]! */
        PyMtOsSync *s = arena_ensure_gen(in);
        DetachedArenaResources d;
        memset(&d, 0, sizeof(d));
        int claimed = 0;
        if (s && py_mt_os_lock(s) == 0) {
            if (py_mt_tls_claim_token(PY_MT_ACQ_ARENA, (void *)in, acq_token)) {
                claimed = 1;
                if (in->enter_depth > 0u) in->enter_depth -= 1u;
                if (in->lock_depth > 0u) in->lock_depth -= 1u;
                if (in->enter_depth == 0u) {
                    arena_unwind_abandoned_py_mut_locked(in);
                }
                if (in->lock_depth == 0u) {
                    in->owner_tid = 0ULL;
                    in->owner_os_tid = 0ULL;
                    d = native_arena_detach_if_ready_locked(in, 1);
                    py_mt_os_broadcast(s);
                } else if (in->active_ops == 0u) {
                    py_mt_os_broadcast(s);
                }
            }
            py_mt_os_unlock(s);
        } else if (py_mt_tls_claim_token(PY_MT_ACQ_ARENA, (void *)in, acq_token)) {
            claimed = 1;
        }
        if (d.valid) {
            Py_BEGIN_ALLOW_THREADS
            native_arena_finish_reclaim_unlocked(in, d);
            Py_END_ALLOW_THREADS
        }
        if (claimed) {
            native_arena_inner_release(in, 1u);
        }
        return NULL;
    }
    /* Verify returning (non-raising) signal handler did not already exit this acquisition [R4-P1-05]! */
    if (!py_mt_tls_has_token(PY_MT_ACQ_ARENA, (void *)in, acq_token)) {
        PyErr_SetString(
            PyExc_RuntimeError,
            "NativeArena.__enter__ acquisition was already released by a returning signal handler"
        );
        return NULL;
    }
    Py_INCREF(self);
    return (PyObject *)self;
}

static PyObject *NativeArena_exit(NativeArenaObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)args;
    (void)nargs;
    NativeArenaInner *in = self->inner;
    if (!in) {
        Py_RETURN_FALSE;
    }
    uint64_t me = py_mt_tid();
    if (me == 0ULL) {
        PyErr_SetString(PyExc_RuntimeError, "NativeArena.__exit__ execution identity unavailable");
        return NULL;
    }
    PyMtOsSync *s = arena_ensure_gen(in);
    if (!s || py_mt_os_lock(s) != 0) {
        PyErr_SetString(PyExc_RuntimeError, "NativeArena monitor unavailable in __exit__");
        return NULL;
    }
    if (in->owner_tid != me || in->enter_depth == 0u || in->lock_depth == 0u ||
        !py_mt_tls_pop_one(PY_MT_ACQ_ARENA, (void *)in)) {
        int wrong_owner = (in->lock_depth > 0u && in->owner_tid != me);
        py_mt_os_unlock(s);
        PyErr_SetString(
            PyExc_RuntimeError,
            wrong_owner
                ? "NativeArena.__exit__ called from non-owning thread"
                : "unbalanced NativeArena.__exit__"
        );
        return NULL;
    }
    in->enter_depth -= 1u;
    in->lock_depth -= 1u;
    if (in->enter_depth == 0u) {
        /* Resolve abandoned mutation on outermost __exit__ so close() never deadlocks [R3-P1-08] */
        arena_unwind_abandoned_py_mut_locked(in);
    }
    DetachedArenaResources d;
    memset(&d, 0, sizeof(d));
    if (in->lock_depth == 0u) {
        in->owner_tid = 0ULL;
        in->owner_os_tid = 0ULL;
        d = native_arena_detach_if_ready_locked(in, 1);
        py_mt_os_broadcast(s);
    } else if (in->active_ops == 0u) {
        py_mt_os_broadcast(s);
    }
    py_mt_os_unlock(s);

    if (d.valid) {
        Py_BEGIN_ALLOW_THREADS
        native_arena_finish_reclaim_unlocked(in, d);
        Py_END_ALLOW_THREADS
    }
    native_arena_inner_release(in, 1u);
    Py_RETURN_FALSE;
}

static PyObject *NativeArena_close(NativeArenaObject *self, PyObject *Py_UNUSED(ignored)) {
    NativeArenaInner *in = self->inner;
    if (!in) {
        Py_RETURN_NONE;
    }
    uint64_t me = py_mt_tid();
    if (me == 0ULL) {
        PyErr_SetString(PyExc_RuntimeError, "NativeArena.close execution identity unavailable");
        return NULL;
    }
    uint64_t cur_os_tid = py_mt_os_tid();
    uint32_t caller_cb_depth = py_mt_sync_cb_depth();
    int same_os_err = 0;
    int reentrant_sync_err = 0;
    Py_BEGIN_ALLOW_THREADS
    PyMtOsSync *s = arena_ensure_gen(in);
    DetachedArenaResources d;
    memset(&d, 0, sizeof(d));
    if (s && py_mt_os_lock(s) == 0) {
        if ((in->sync_op_active && (in->sync_op_tid == me || in->sync_cb_active || caller_cb_depth > 0u)) ||
            (in->owner_tid != me && (in->active_ops > 0u || in->lock_depth > 0u) && caller_cb_depth > 0u)) {
            reentrant_sync_err = 1;
        } else if (in->owner_tid != me || (in->sync_op_active && in->sync_op_tid != me)) {
            while ((in->owner_tid != me && in->active_ops > 0u) ||
                   (in->sync_op_active && in->sync_op_tid != me)) {
                if ((in->sync_op_active && (in->sync_op_tid == me || in->sync_cb_active || caller_cb_depth > 0u)) ||
                    (in->owner_tid != me && in->active_ops > 0u && caller_cb_depth > 0u)) {
                    reentrant_sync_err = 1;
                    break;
                }
                if ((in->owner_tid != me && in->owner_os_tid != 0ULL && in->owner_os_tid == cur_os_tid) ||
                    (in->sync_op_active && in->sync_op_os_tid != 0ULL && in->sync_op_os_tid == cur_os_tid)) {
                    same_os_err = 1;
                    break;
                }
#if OCELOT_PY_ENABLE_TEST_HOOKS
                atomic_fetch_add_explicit(&g_test_close_active_wait_entered, 1u, memory_order_release);
#endif
                py_mt_os_wait(s);
            }
            if (!same_os_err && !reentrant_sync_err && in->owner_tid != me && in->lock_depth > 0u) {
                if (caller_cb_depth > 0u) {
                    reentrant_sync_err = 1;
                } else if (in->owner_os_tid != 0ULL && in->owner_os_tid == cur_os_tid) {
                    same_os_err = 1;
                } else {
#if OCELOT_PY_ENABLE_TEST_HOOKS
                    atomic_fetch_add_explicit(&g_test_close_timedwait_entered, 1u, memory_order_release);
#endif
                    int timed_out = py_mt_os_timedwait_ms(s, 50u);
#if OCELOT_PY_ENABLE_TEST_HOOKS
                    if (timed_out) {
                        atomic_fetch_add_explicit(&g_test_close_timedwait_expired, 1u, memory_order_release);
                    }
#else
                    (void)timed_out;
#endif
                    /* R5-P1-08 & R7-P2-06 & R3-SC-P1-01: Recheck active_ops & callback conflicts under native mutex after timed wait! */
                    while ((in->owner_tid != me && in->active_ops > 0u) ||
                           (in->sync_op_active && in->sync_op_tid != me)) {
                        if ((in->sync_op_active && (in->sync_op_tid == me || in->sync_cb_active || caller_cb_depth > 0u)) ||
                            (in->owner_tid != me && in->active_ops > 0u && caller_cb_depth > 0u)) {
                            reentrant_sync_err = 1;
                            break;
                        }
                        if ((in->owner_tid != me && in->owner_os_tid != 0ULL && in->owner_os_tid == cur_os_tid) ||
                            (in->sync_op_active && in->sync_op_os_tid != 0ULL && in->sync_op_os_tid == cur_os_tid)) {
                            same_os_err = 1;
                            break;
                        }
#if OCELOT_PY_ENABLE_TEST_HOOKS
                        if (timed_out) {
                            atomic_fetch_add_explicit(&g_test_close_post_timedwait_active_wait, 1u, memory_order_release);
                        }
#endif
                        py_mt_os_wait(s);
                    }
                }
            }
        }
        if (!same_os_err && !reentrant_sync_err) {
            atomic_store_explicit(&in->closed, 1, memory_order_release);
            d = native_arena_detach_if_ready_locked(in, 1);
        }
        py_mt_os_unlock(s);
    } else {
        atomic_store_explicit(&in->closed, 1, memory_order_release);
    }
    native_arena_finish_reclaim_unlocked(in, d);
    Py_END_ALLOW_THREADS
    if (reentrant_sync_err) {
        raise_sync_bad_state();
        return NULL;
    }
    if (same_os_err) {
        PyErr_SetString(
            PyExc_RuntimeError,
            "NativeArena.close cannot block on active monitor held by another fiber on the same OS thread"
        );
        return NULL;
    }
    if (PyErr_CheckSignals() != 0) {
        return NULL;
    }
    Py_RETURN_NONE;
}

static PyObject *NativeArena_finalize(NativeArenaObject *self, PyObject *Py_UNUSED(ignored)) {
    NativeArenaInner *in = self->inner;
    if (!in) {
        Py_RETURN_NONE;
    }
    PyMtOsSync *s = arena_ensure_gen(in);
    atomic_store_explicit(&in->closed, 1, memory_order_release);
    DetachedArenaResources d;
    memset(&d, 0, sizeof(d));
    if (s && py_mt_os_lock(s) == 0) {
        d = native_arena_detach_if_ready_locked(in, 1);
        py_mt_os_unlock(s);
    }
    if (d.valid) {
        Py_BEGIN_ALLOW_THREADS
        native_arena_finish_reclaim_unlocked(in, d);
        Py_END_ALLOW_THREADS
    }
    Py_RETURN_NONE;
}

static PyObject *NativeArena_set_state(NativeArenaObject *self, PyObject *const *args, Py_ssize_t nargs) {
    if (nargs != 3) {
        PyErr_SetString(PyExc_TypeError, "set_state(handle_addr, key_bytes, ws_bytes) expects 3 arguments");
        return NULL;
    }
    uintptr_t h = 0;
    size_t kb = 0, ws = 0;
    if (parse_uintptr(args[0], &h) != 0 || parse_size_t(args[1], &kb) != 0 || parse_size_t(args[2], &ws) != 0) {
        return NULL;
    }
    NativeArenaInner *in = self->inner;
    if (!in) {
        Py_RETURN_NONE;
    }
    Py_BEGIN_ALLOW_THREADS
    if (arena_monitor_acquire(in, 0, 0) == 0) {
        if (!atomic_load_explicit(&in->closed, memory_order_relaxed)) {
            in->handle = (void *)h;
            in->key_bytes = kb;
            in->ws_bytes = ws;
        }
        arena_monitor_release(in, 0, 0);
    }
    Py_END_ALLOW_THREADS
    Py_RETURN_NONE;
}

static PyObject *NativeArena_set_poisoned(NativeArenaObject *self, PyObject *const *args, Py_ssize_t nargs) {
    if (nargs != 1) {
        PyErr_SetString(PyExc_TypeError, "set_poisoned(flag) expects 1 argument");
        return NULL;
    }
    int flag = PyObject_IsTrue(args[0]);
    if (flag < 0) {
        return NULL;
    }
    NativeArenaInner *in = self->inner;
    if (!in) {
        Py_RETURN_NONE;
    }
    Py_BEGIN_ALLOW_THREADS
    if (arena_monitor_acquire(in, 0, 0) == 0) {
        in->poisoned = flag ? 1 : 0;
        arena_monitor_release(in, 0, 0);
    }
    Py_END_ALLOW_THREADS
    Py_RETURN_NONE;
}

static PyObject *NativeArena_begin_mutation(NativeArenaObject *self, PyObject *Py_UNUSED(ignored)) {
    NativeArenaInner *in = self->inner;
    if (!in || atomic_load_explicit(&in->closed, memory_order_acquire)) {
        Py_RETURN_FALSE;
    }
    int ok = 0;
    Py_BEGIN_ALLOW_THREADS
    PyMtOsSync *s = arena_ensure_gen(in);
    uint64_t me = py_mt_tid();
    if (me != 0ULL && s && py_mt_os_lock(s) == 0) {
        if (in->owner_tid == me && in->lock_depth > 0u && in->enter_depth > 0u &&
            !atomic_load_explicit(&in->closed, memory_order_relaxed) &&
            !in->fork_invalidated && !in->poisoned && in->ptr != NULL && in->handle != NULL &&
            !in->sync_op_active && !(in->has_sync_cfg && in->origin_fork_gen != current_fork_gen())) {
            in->active_ops += 1u;
            in->in_flight_mut += 1u;
            in->py_mut_depth += 1u;
            ok = 1;
        }
        py_mt_os_unlock(s);
    }
    Py_END_ALLOW_THREADS
    return PyBool_FromLong(ok);
}

static PyObject *NativeArena_end_mutation(NativeArenaObject *self, PyObject *Py_UNUSED(ignored)) {
    NativeArenaInner *in = self->inner;
    if (!in) {
        PyErr_SetString(PyExc_RuntimeError, "unbalanced NativeArena.end_mutation");
        return NULL;
    }
    uint64_t me = py_mt_tid();
    if (me == 0ULL) {
        PyErr_SetString(PyExc_RuntimeError, "NativeArena.end_mutation execution identity unavailable");
        return NULL;
    }
    int err_kind = 0; /* 1 = non-owner, 2 = unbalanced */
    Py_BEGIN_ALLOW_THREADS
    PyMtOsSync *s = arena_ensure_gen(in);
    DetachedArenaResources d;
    memset(&d, 0, sizeof(d));
    if (!s || py_mt_os_lock(s) != 0) {
        err_kind = 2;
    } else {
        /* Enforce exact owner + held acquisition + outstanding py_mut_depth [R3-P1-07] */
        if (in->owner_tid != me || in->lock_depth == 0u || in->enter_depth == 0u) {
            err_kind = (in->lock_depth > 0u && in->owner_tid != me) ? 1 : 2;
        } else if (in->py_mut_depth == 0u) {
            err_kind = 2;
        } else {
            in->py_mut_depth -= 1u;
            if (in->in_flight_mut > 0u) {
                in->in_flight_mut -= 1u;
            }
            if (in->active_ops > 0u) {
                in->active_ops -= 1u;
            }
            if (in->active_ops == 0u) {
                if (in->lock_depth == 0u) {
                    d = native_arena_detach_if_ready_locked(in, 1);
                }
                py_mt_os_broadcast(s);
            }
        }
        py_mt_os_unlock(s);
    }
    native_arena_finish_reclaim_unlocked(in, d);
    Py_END_ALLOW_THREADS

    if (err_kind != 0) {
        PyErr_SetString(
            PyExc_RuntimeError,
            (err_kind == 1)
                ? "NativeArena.end_mutation called from non-owning thread"
                : "unbalanced NativeArena.end_mutation"
        );
        return NULL;
    }
    Py_RETURN_NONE;
}

/* Native fork-repaired reset reentrancy guard [R4-P1-03, R5-P1-02, R5-P2-05] */
static PyObject *NativeArena_begin_reset(NativeArenaObject *self, PyObject *Py_UNUSED(ignored)) {
    NativeArenaInner *in = self->inner;
    if (!in || atomic_load_explicit(&in->closed, memory_order_acquire)) {
        return PyLong_FromUnsignedLongLong(0ULL);
    }
    uint64_t out_epoch = 0ULL;
    Py_BEGIN_ALLOW_THREADS
    if (arena_monitor_acquire(in, 0, 0) == 0) {
        if (!atomic_load_explicit(&in->closed, memory_order_relaxed) &&
            in->ptr != NULL && !in->reset_active && !in->reset_publishing &&
            !in->sync_op_active && !(in->has_sync_cfg && in->origin_fork_gen != current_fork_gen())) {
            in->reset_epoch += 1ULL;
            if (in->reset_epoch == 0ULL) in->reset_epoch = 1ULL;
            in->reset_active = 1; in->reset_owner_tid = in->owner_tid;
            out_epoch = in->reset_epoch;
        }
        arena_monitor_release(in, 0, 0);
    }
    Py_END_ALLOW_THREADS
    PyObject *ret = PyLong_FromUnsignedLongLong((unsigned long long)out_epoch);
    if (!ret && out_epoch != 0ULL) {
        Py_BEGIN_ALLOW_THREADS
        if (arena_monitor_acquire(in, 0, 0) == 0) {
            if (in->reset_epoch == out_epoch && !in->reset_publishing) {
                in->reset_active = 0; in->reset_owner_tid = 0ULL;
            }
            arena_monitor_release(in, 0, 0);
        }
        Py_END_ALLOW_THREADS
    }
    return ret;
}

/* Atomic native init/reset + epoch-guarded two-phase C/Python commit [R3-P1-13, R4-P1-03, R5-P1-02]
 * Signature: exec_reset(is_decoder, is_reinit, fn_addr, raw_cfg_bytes, keep_keys, new_key_bytes, new_ws_bytes)
 * Returns: (status_code, handle_addr, reset_epoch) */
static PyObject *NativeArena_exec_reset(NativeArenaObject *self, PyObject *const *args, Py_ssize_t nargs) {
    if (nargs != 7) {
        PyErr_SetString(PyExc_TypeError, "exec_reset expects 7 arguments");
        return NULL;
    }
    int is_decoder = PyObject_IsTrue(args[0]);
    int is_reinit = PyObject_IsTrue(args[1]);
    if (is_decoder < 0 || is_reinit < 0) {
        return NULL;
    }
    uintptr_t fn_addr = 0;
    uint32_t keep_keys = 0;
    size_t new_kb = 0, new_ws = 0;
    if (parse_uintptr(args[2], &fn_addr) != 0 ||
        parse_u32(args[4], &keep_keys) != 0 ||
        parse_size_t(args[5], &new_kb) != 0 ||
        parse_size_t(args[6], &new_ws) != 0) {
        return NULL;
    }
    Py_buffer cfg_view;
    const void *cfg_ptr = NULL;
    size_t cfg_len = 0;
    void *cfg_tmp = NULL;
    if (pin_ro_buffer(args[3], &cfg_view, &cfg_ptr, &cfg_len, &cfg_tmp) != 0) {
        return NULL;
    }
    if (cfg_len != sizeof(ocelot_stream_config_t) || !cfg_ptr) {
        unpin_ro_buffer(&cfg_view, cfg_tmp);
        PyErr_SetString(PyExc_ValueError, "raw config buffer size mismatch");
        return NULL;
    }
    ocelot_stream_config_t cfg_copy;
    memcpy(&cfg_copy, cfg_ptr, sizeof(cfg_copy));
    unpin_ro_buffer(&cfg_view, cfg_tmp);

    NativeArenaInner *in = self->inner;
    if (!in || fn_addr == 0u || atomic_load_explicit(&in->closed, memory_order_acquire)) {
        return Py_BuildValue("(LKK)", (long long)OCELOT_BAD_STATE, 0ULL, 0ULL);
    }

    int64_t st_code = (int64_t)OCELOT_BAD_STATE;
    uintptr_t out_handle_addr = 0u;
    uint64_t out_reset_epoch = 0ULL;
    int had_claim = 0;

    Py_BEGIN_ALLOW_THREADS
    if (arena_monitor_acquire(in, 1, 1) == 0) {
        if (atomic_load_explicit(&in->closed, memory_order_relaxed) || !in->ptr || in->reset_publishing) {
            /* Reject reentrant exec_reset while an enclosing reset publication is in flight [R4-P1-03]! */
            st_code = (int64_t)OCELOT_BAD_STATE;
        } else if (is_reinit) {
            if (keep_keys != 0u) {
                st_code = (int64_t)OCELOT_BAD_STATE;
            } else if (!is_decoder) {
                ocelot_encoder_init_fn_t init_fn = NULL;
                memcpy(&init_fn, &fn_addr, sizeof(init_fn));
                ocelot_stream_encoder_t *new_enc = NULL;
                ocelot_status_t st = init_fn(&cfg_copy, in->ptr, in->bytes, &new_enc);
                st_code = (int64_t)st;
                if (st == OCELOT_OK && new_enc != NULL) {
                    in->handle = (void *)new_enc;
                    in->key_bytes = new_kb;
                    in->ws_bytes = new_ws;
                    in->fork_invalidated = 0;
                    in->poisoned = 1;
                    had_claim = (in->reset_active && in->reset_epoch != 0ULL) ? 1 : 0;
                    if (!had_claim) {
                        in->reset_epoch += 1ULL;
                        if (in->reset_epoch == 0ULL) in->reset_epoch = 1ULL;
                    }
                    in->reset_active = 1; in->reset_owner_tid = in->owner_tid;
                    in->reset_publishing = 1;
                    out_reset_epoch = in->reset_epoch;
                    out_handle_addr = (uintptr_t)new_enc;
                }
            } else {
                ocelot_decoder_init_fn_t init_fn = NULL;
                memcpy(&init_fn, &fn_addr, sizeof(init_fn));
                ocelot_stream_decoder_t *new_dec = NULL;
                ocelot_status_t st = init_fn(&cfg_copy, in->ptr, in->bytes, &new_dec);
                st_code = (int64_t)st;
                if (st == OCELOT_OK && new_dec != NULL) {
                    in->handle = (void *)new_dec;
                    in->key_bytes = new_kb;
                    in->ws_bytes = new_ws;
                    in->fork_invalidated = 0;
                    in->poisoned = 1;
                    had_claim = (in->reset_active && in->reset_epoch != 0ULL) ? 1 : 0;
                    if (!had_claim) {
                        in->reset_epoch += 1ULL;
                        if (in->reset_epoch == 0ULL) in->reset_epoch = 1ULL;
                    }
                    in->reset_active = 1; in->reset_owner_tid = in->owner_tid;
                    in->reset_publishing = 1;
                    out_reset_epoch = in->reset_epoch;
                    out_handle_addr = (uintptr_t)new_dec;
                }
            }
        } else {
            if (in->fork_invalidated || !in->handle || (in->poisoned && keep_keys != 0u)) {
                st_code = (int64_t)OCELOT_BAD_STATE;
            } else if (!is_decoder) {
                ocelot_encoder_reset_fn_t rst_fn = NULL;
                memcpy(&rst_fn, &fn_addr, sizeof(rst_fn));
                ocelot_status_t st = rst_fn((ocelot_stream_encoder_t *)in->handle, &cfg_copy, keep_keys);
                st_code = (int64_t)st;
                if (st == OCELOT_OK) {
                    in->key_bytes = new_kb;
                    in->ws_bytes = new_ws;
                    in->poisoned = 1;
                    had_claim = (in->reset_active && in->reset_epoch != 0ULL) ? 1 : 0;
                    if (!had_claim) {
                        in->reset_epoch += 1ULL;
                        if (in->reset_epoch == 0ULL) in->reset_epoch = 1ULL;
                    }
                    in->reset_active = 1; in->reset_owner_tid = in->owner_tid;
                    in->reset_publishing = 1;
                    out_reset_epoch = in->reset_epoch;
                    out_handle_addr = (uintptr_t)in->handle;
                }
            } else {
                ocelot_decoder_reset_fn_t rst_fn = NULL;
                memcpy(&rst_fn, &fn_addr, sizeof(rst_fn));
                ocelot_status_t st = rst_fn((ocelot_stream_decoder_t *)in->handle, &cfg_copy, keep_keys);
                st_code = (int64_t)st;
                if (st == OCELOT_OK) {
                    in->key_bytes = new_kb;
                    in->ws_bytes = new_ws;
                    in->poisoned = 1;
                    had_claim = (in->reset_active && in->reset_epoch != 0ULL) ? 1 : 0;
                    if (!had_claim) {
                        in->reset_epoch += 1ULL;
                        if (in->reset_epoch == 0ULL) in->reset_epoch = 1ULL;
                    }
                    in->reset_active = 1; in->reset_owner_tid = in->owner_tid;
                    in->reset_publishing = 1;
                    out_reset_epoch = in->reset_epoch;
                    out_handle_addr = (uintptr_t)in->handle;
                }
            }
        }
        py_mt_maybe_test_pause(PY_MT_PAUSE_EXEC_RESET);
        arena_monitor_release(in, 1, 1);
    }
    Py_END_ALLOW_THREADS

    PyObject *ret = Py_BuildValue(
        "(LKK)",
        (long long)st_code,
        (unsigned long long)out_handle_addr,
        (unsigned long long)out_reset_epoch
    );
    if (!ret && out_reset_epoch != 0ULL && !had_claim) {
        Py_BEGIN_ALLOW_THREADS
        if (arena_monitor_acquire(in, 0, 0) == 0) {
            if (in->reset_epoch == out_reset_epoch) {
                in->reset_active = 0; in->reset_owner_tid = 0ULL;
                in->reset_publishing = 0;
                in->poisoned = 1;
            }
            arena_monitor_release(in, 0, 0);
        }
        Py_END_ALLOW_THREADS
    }
    return ret;
}

static int pin_ro_buffer_contig(
    PyObject *obj,
    Py_buffer *view,
    const void **out_ptr,
    size_t *out_len
) {
    memset(view, 0, sizeof(*view));
    *out_ptr = NULL;
    *out_len = 0;
    if (PyObject_GetBuffer(obj, view, PyBUF_SIMPLE) != 0) {
        return -1;
    }
    if (!PyBuffer_IsContiguous(view, 'C')) {
        PyBuffer_Release(view);
        PyErr_SetString(PyExc_BufferError, "C-contiguous PEP 3118 buffer required");
        return -1;
    }
    *out_len = (view->len > 0) ? (size_t)view->len : 0u;
    *out_ptr = (view->len > 0) ? view->buf : NULL;
    return 0;
}

static PyObject *NativeArena_set_sync_config(NativeArenaObject *self, PyObject *const *args, Py_ssize_t nargs) {
    if (nargs != 1) {
        PyErr_SetString(PyExc_TypeError, "set_sync_config(raw_cfg_bytes) expects 1 argument");
        return NULL;
    }
    Py_buffer cfg_view;
    const void *cfg_ptr = NULL;
    size_t cfg_len = 0;
    if (pin_ro_buffer_contig(args[0], &cfg_view, &cfg_ptr, &cfg_len) != 0) {
        return NULL;
    }
    if (cfg_len != sizeof(ocelot_sync_config_t) || !cfg_ptr) {
        PyBuffer_Release(&cfg_view);
        PyErr_SetString(PyExc_ValueError, "raw sync config buffer size mismatch");
        return NULL;
    }
    ocelot_sync_config_t cfg_copy;
    memcpy(&cfg_copy, cfg_ptr, sizeof(cfg_copy));
    PyBuffer_Release(&cfg_view);

    NativeArenaInner *in = self->inner;
    if (!in) {
        Py_RETURN_NONE;
    }
    Py_BEGIN_ALLOW_THREADS
    if (arena_monitor_acquire(in, 0, 0) == 0) {
        if (!atomic_load_explicit(&in->closed, memory_order_relaxed)) {
            in->sync_cfg = cfg_copy;
            in->has_sync_cfg = 1;
        }
        arena_monitor_release(in, 0, 0);
    }
    Py_END_ALLOW_THREADS
    Py_RETURN_NONE;
}

static PyObject *NativeArena_is_fork_inherited_get(NativeArenaObject *self, void *closure) {
    (void)closure;
    NativeArenaInner *in = self->inner;
    if (!in) {
        return PyBool_FromLong(0);
    }
    return PyBool_FromLong(in->origin_fork_gen != current_fork_gen());
}

/* Atomic OCELOT_1.0 sync native init/reset + epoch-guarded two-phase C/Python commit [R2-P0-05, R2-P2-16]
 * Signature: exec_sync_reset(is_decoder, is_reinit, fn_addr, raw_cfg_or_none, new_key_bytes, new_ws_bytes)
 * Returns: (status_code, handle_addr, reset_epoch) */
static PyObject *NativeArena_exec_sync_reset(NativeArenaObject *self, PyObject *const *args, Py_ssize_t nargs) {
    if (nargs != 6) {
        PyErr_SetString(PyExc_TypeError, "exec_sync_reset expects 6 arguments");
        return NULL;
    }
    int is_decoder = PyObject_IsTrue(args[0]);
    int is_reinit = PyObject_IsTrue(args[1]);
    if (is_decoder < 0 || is_reinit < 0) {
        return NULL;
    }
    uintptr_t fn_addr = 0;
    size_t new_kb = 0, new_ws = 0;
    if (parse_uintptr(args[2], &fn_addr) != 0 ||
        parse_size_t(args[4], &new_kb) != 0 ||
        parse_size_t(args[5], &new_ws) != 0) {
        return NULL;
    }
    int has_new_cfg = (args[3] != Py_None);
    ocelot_sync_config_t cfg_copy;
    memset(&cfg_copy, 0, sizeof(cfg_copy));
    NativeArenaInner *in = self->inner;
    if (!in || fn_addr == 0u ||
        atomic_load_explicit(&in->closed, memory_order_acquire) ||
        in->origin_fork_gen != current_fork_gen()) {
        return Py_BuildValue("(LKK)", (long long)OCELOT_BAD_STATE, 0ULL, 0ULL);
    }

    if (has_new_cfg) {
        Py_buffer cfg_view;
        const void *cfg_ptr = NULL;
        size_t cfg_len = 0;
        if (pin_ro_buffer_contig(args[3], &cfg_view, &cfg_ptr, &cfg_len) != 0) {
            return NULL;
        }
        if (cfg_len != sizeof(ocelot_sync_config_t) || !cfg_ptr) {
            PyBuffer_Release(&cfg_view);
            PyErr_SetString(PyExc_ValueError, "raw sync config buffer size mismatch");
            return NULL;
        }
        memcpy(&cfg_copy, cfg_ptr, sizeof(cfg_copy));
        PyBuffer_Release(&cfg_view);
    }

    int64_t st_code = (int64_t)OCELOT_BAD_STATE;
    uintptr_t out_handle_addr = 0u;
    uint64_t out_reset_epoch = 0ULL;
    int had_claim = 0;

    Py_BEGIN_ALLOW_THREADS
    if (arena_monitor_acquire(in, 1, 1) == 0) {
        if (atomic_load_explicit(&in->closed, memory_order_relaxed) ||
            in->origin_fork_gen != current_fork_gen() ||
            in->sync_op_active || !in->ptr || in->reset_publishing) {
            st_code = (int64_t)OCELOT_BAD_STATE;
        } else if (is_reinit) {
            if (!has_new_cfg && !in->has_sync_cfg) {
                st_code = (int64_t)OCELOT_BAD_STATE;
            } else {
                const ocelot_sync_config_t *use_cfg = has_new_cfg ? &cfg_copy : &in->sync_cfg;
                if (!is_decoder) {
                    ocelot_sync_encoder_init_fn_t init_fn = NULL;
                    memcpy(&init_fn, &fn_addr, sizeof(init_fn));
                    ocelot_sync_encoder_t *new_enc = NULL;
                    ocelot_status_t st = init_fn(use_cfg, in->ptr, in->bytes, &new_enc);
                    st_code = (int64_t)st;
                    if (st == OCELOT_OK && new_enc != NULL) {
                        in->handle = (void *)new_enc;
                        if (has_new_cfg) {
                            in->key_bytes = new_kb;
                            in->ws_bytes = new_ws;
                            in->sync_cfg = cfg_copy;
                            in->has_sync_cfg = 1;
                        }
                        in->fork_invalidated = 0;
                        in->poisoned = 1;
                        had_claim = (in->reset_active && in->reset_epoch != 0ULL) ? 1 : 0;
                        if (!had_claim) {
                            in->reset_epoch += 1ULL;
                            if (in->reset_epoch == 0ULL) in->reset_epoch = 1ULL;
                        }
                        in->reset_active = 1; in->reset_owner_tid = in->owner_tid;
                        in->reset_publishing = 1;
                        out_reset_epoch = in->reset_epoch;
                        out_handle_addr = (uintptr_t)new_enc;
                    }
                } else {
                    ocelot_sync_decoder_init_fn_t init_fn = NULL;
                    memcpy(&init_fn, &fn_addr, sizeof(init_fn));
                    ocelot_sync_decoder_t *new_dec = NULL;
                    ocelot_status_t st = init_fn(use_cfg, in->ptr, in->bytes, &new_dec);
                    st_code = (int64_t)st;
                    if (st == OCELOT_OK && new_dec != NULL) {
                        in->handle = (void *)new_dec;
                        if (has_new_cfg) {
                            in->key_bytes = new_kb;
                            in->ws_bytes = new_ws;
                            in->sync_cfg = cfg_copy;
                            in->has_sync_cfg = 1;
                        }
                        in->fork_invalidated = 0;
                        in->poisoned = 1;
                        had_claim = (in->reset_active && in->reset_epoch != 0ULL) ? 1 : 0;
                        if (!had_claim) {
                            in->reset_epoch += 1ULL;
                            if (in->reset_epoch == 0ULL) in->reset_epoch = 1ULL;
                        }
                        in->reset_active = 1; in->reset_owner_tid = in->owner_tid;
                        in->reset_publishing = 1;
                        out_reset_epoch = in->reset_epoch;
                        out_handle_addr = (uintptr_t)new_dec;
                    }
                }
            }
        } else {
            if (in->fork_invalidated || !in->handle || (in->poisoned && !has_new_cfg) ||
                (!has_new_cfg && !in->has_sync_cfg)) {
                st_code = (int64_t)OCELOT_BAD_STATE;
            } else if (!is_decoder) {
                ocelot_sync_encoder_reset_fn_t rst_fn = NULL;
                memcpy(&rst_fn, &fn_addr, sizeof(rst_fn));
                ocelot_status_t st = rst_fn((ocelot_sync_encoder_t *)in->handle, has_new_cfg ? &cfg_copy : &in->sync_cfg);
                st_code = (int64_t)st;
                if (st == OCELOT_OK) {
                    if (has_new_cfg) {
                        in->key_bytes = new_kb;
                        in->ws_bytes = new_ws;
                        in->sync_cfg = cfg_copy;
                        in->has_sync_cfg = 1;
                    }
                    in->poisoned = 1;
                    had_claim = (in->reset_active && in->reset_epoch != 0ULL) ? 1 : 0;
                    if (!had_claim) {
                        in->reset_epoch += 1ULL;
                        if (in->reset_epoch == 0ULL) in->reset_epoch = 1ULL;
                    }
                    in->reset_active = 1; in->reset_owner_tid = in->owner_tid;
                    in->reset_publishing = 1;
                    out_reset_epoch = in->reset_epoch;
                    out_handle_addr = (uintptr_t)in->handle;
                }
            } else {
                ocelot_sync_decoder_reset_fn_t rst_fn = NULL;
                memcpy(&rst_fn, &fn_addr, sizeof(rst_fn));
                ocelot_status_t st = rst_fn((ocelot_sync_decoder_t *)in->handle, has_new_cfg ? &cfg_copy : &in->sync_cfg);
                st_code = (int64_t)st;
                if (st == OCELOT_OK) {
                    if (has_new_cfg) {
                        in->key_bytes = new_kb;
                        in->ws_bytes = new_ws;
                        in->sync_cfg = cfg_copy;
                        in->has_sync_cfg = 1;
                    }
                    in->poisoned = 1;
                    had_claim = (in->reset_active && in->reset_epoch != 0ULL) ? 1 : 0;
                    if (!had_claim) {
                        in->reset_epoch += 1ULL;
                        if (in->reset_epoch == 0ULL) in->reset_epoch = 1ULL;
                    }
                    in->reset_active = 1; in->reset_owner_tid = in->owner_tid;
                    in->reset_publishing = 1;
                    out_reset_epoch = in->reset_epoch;
                    out_handle_addr = (uintptr_t)in->handle;
                }
            }
        }
        py_mt_maybe_test_pause(PY_MT_PAUSE_EXEC_RESET);
        arena_monitor_release(in, 1, 1);
    }
    Py_END_ALLOW_THREADS

    PyObject *ret = Py_BuildValue(
        "(LKK)",
        (long long)st_code,
        (unsigned long long)out_handle_addr,
        (unsigned long long)out_reset_epoch
    );
    if (!ret && out_reset_epoch != 0ULL && !had_claim) {
        Py_BEGIN_ALLOW_THREADS
        if (arena_monitor_acquire(in, 0, 0) == 0) {
            if (in->reset_epoch == out_reset_epoch) {
                in->reset_active = 0; in->reset_owner_tid = 0ULL;
                in->reset_publishing = 0;
                in->poisoned = 1;
            }
            arena_monitor_release(in, 0, 0);
        }
        Py_END_ALLOW_THREADS
    }
    return ret;
}

static PyObject *NativeArena_commit_reset(NativeArenaObject *self, PyObject *const *args, Py_ssize_t nargs) {
    if (nargs != 1) {
        PyErr_SetString(PyExc_TypeError, "commit_reset(epoch) expects 1 int argument");
        return NULL;
    }
    unsigned long long req_epoch = PyLong_AsUnsignedLongLong(args[0]);
    if (req_epoch == (unsigned long long)-1 && PyErr_Occurred()) {
        return NULL;
    }
    NativeArenaInner *in = self->inner;
    if (!in || req_epoch == 0ULL) {
        Py_RETURN_FALSE;
    }
    int ok = 0;
    Py_BEGIN_ALLOW_THREADS
    if (arena_monitor_acquire(in, 0, 0) == 0) {
        if (!atomic_load_explicit(&in->closed, memory_order_relaxed) &&
            in->ptr != NULL && !in->fork_invalidated &&
            in->reset_publishing && in->reset_epoch == (uint64_t)req_epoch) {
            in->reset_active = 0; in->reset_owner_tid = 0ULL;
            in->reset_publishing = 0;
            in->poisoned = 0;
            ok = 1;
        } else {
            /* Keep matching-epoch reset_active & reset_publishing held so Python clears self._cfg
             * before calling epoch-matched release_reset(epoch) [R6-P1-02]! */
            in->poisoned = 1;
            if (in->reset_epoch != (uint64_t)req_epoch && !in->reset_active) {
                in->reset_publishing = 0;
            }
        }
        arena_monitor_release(in, 0, 0);
    }
    Py_END_ALLOW_THREADS
    return PyBool_FromLong(ok);
}

static PyObject *NativeArena_abort_reset(NativeArenaObject *self, PyObject *const *args, Py_ssize_t nargs) {
    if (nargs != 1) {
        PyErr_SetString(PyExc_TypeError, "abort_reset(epoch) expects 1 int argument");
        return NULL;
    }
    unsigned long long req_epoch = PyLong_AsUnsignedLongLong(args[0]);
    if (req_epoch == (unsigned long long)-1 && PyErr_Occurred()) {
        return NULL;
    }
    NativeArenaInner *in = self->inner;
    if (!in || req_epoch == 0ULL) {
        Py_RETURN_FALSE;
    }
    int did_poison = 0;
    Py_BEGIN_ALLOW_THREADS
    if (arena_monitor_acquire(in, 0, 0) == 0) {
        if (in->reset_epoch == (uint64_t)req_epoch) {
            if (in->reset_publishing) {
                /* Keep reset_active & reset_publishing held across Python self._cfg = None cleanup
                 * until epoch-matched release_reset(epoch) completes [R6-P1-02]! */
                in->poisoned = 1;
                did_poison = 1;
            } else {
                in->reset_active = 0; in->reset_owner_tid = 0ULL;
            }
        }
        arena_monitor_release(in, 0, 0);
    }
    Py_END_ALLOW_THREADS
    return PyBool_FromLong(did_poison);
}

static PyObject *NativeArena_release_reset(NativeArenaObject *self, PyObject *const *args, Py_ssize_t nargs) {
    if (nargs != 1) {
        PyErr_SetString(PyExc_TypeError, "release_reset(epoch) expects 1 int argument");
        return NULL;
    }
    unsigned long long req_epoch = PyLong_AsUnsignedLongLong(args[0]);
    if (req_epoch == (unsigned long long)-1 && PyErr_Occurred()) {
        return NULL;
    }
    NativeArenaInner *in = self->inner;
    if (!in || req_epoch == 0ULL) {
        Py_RETURN_NONE;
    }
    Py_BEGIN_ALLOW_THREADS
    if (arena_monitor_acquire(in, 0, 0) == 0) {
        if (in->reset_epoch == (uint64_t)req_epoch) {
            if (in->reset_publishing) {
                in->reset_publishing = 0;
                in->poisoned = 1;
            }
            in->reset_active = 0; in->reset_owner_tid = 0ULL;
        }
        arena_monitor_release(in, 0, 0);
    }
    Py_END_ALLOW_THREADS
    Py_RETURN_NONE;
}

static PyObject *NativeArena_clear_fork_invalidated(NativeArenaObject *self, PyObject *Py_UNUSED(ignored)) {
    NativeArenaInner *in = self->inner;
    if (!in) {
        Py_RETURN_NONE;
    }
    Py_BEGIN_ALLOW_THREADS
    if (arena_monitor_acquire(in, 0, 0) == 0) {
        if (!atomic_load_explicit(&in->closed, memory_order_relaxed) && in->ptr != NULL) {
            in->fork_invalidated = 0;
            in->poisoned = 0;
        }
        arena_monitor_release(in, 0, 0);
    }
    Py_END_ALLOW_THREADS
    Py_RETURN_NONE;
}

static PyObject *NativeArena_addr_get(NativeArenaObject *self, void *closure) {
    (void)closure;
    NativeArenaInner *in = self->inner;
    if (!in || atomic_load_explicit(&in->closed, memory_order_acquire)) {
        return PyLong_FromUnsignedLongLong(0ULL);
    }
    uintptr_t a = 0;
    Py_BEGIN_ALLOW_THREADS
    if (arena_monitor_acquire(in, 0, 0) == 0) {
        if (!atomic_load_explicit(&in->closed, memory_order_relaxed) &&
            !in->fork_invalidated && !in->poisoned && in->ptr != NULL) {
            a = (uintptr_t)in->ptr;
        }
        arena_monitor_release(in, 0, 0);
    }
    Py_END_ALLOW_THREADS
    return PyLong_FromUnsignedLongLong((unsigned long long)a);
}

static PyObject *NativeArena_raw_addr_get(NativeArenaObject *self, void *closure) {
    (void)closure;
    NativeArenaInner *in = self->inner;
    if (!in || atomic_load_explicit(&in->closed, memory_order_acquire)) {
        return PyLong_FromUnsignedLongLong(0ULL);
    }
    uintptr_t a = 0;
    Py_BEGIN_ALLOW_THREADS
    if (arena_monitor_acquire(in, 0, 0) == 0) {
        if (!atomic_load_explicit(&in->closed, memory_order_relaxed) && in->ptr != NULL) {
            a = (uintptr_t)in->ptr;
        }
        arena_monitor_release(in, 0, 0);
    }
    Py_END_ALLOW_THREADS
    return PyLong_FromUnsignedLongLong((unsigned long long)a);
}

static PyObject *NativeArena_is_open_get(NativeArenaObject *self, void *closure) {
    (void)closure;
    NativeArenaInner *in = self->inner;
    if (!in || atomic_load_explicit(&in->closed, memory_order_acquire)) {
        return PyBool_FromLong(0);
    }
    int open_ok = 0;
    Py_BEGIN_ALLOW_THREADS
    if (arena_monitor_acquire(in, 0, 0) == 0) {
        open_ok = (!atomic_load_explicit(&in->closed, memory_order_relaxed) &&
                   !in->fork_invalidated && !in->poisoned && in->ptr != NULL && in->handle != NULL);
        arena_monitor_release(in, 0, 0);
    }
    Py_END_ALLOW_THREADS
    return PyBool_FromLong(open_ok);
}

static PyObject *NativeArena_is_fork_invalidated_get(NativeArenaObject *self, void *closure) {
    (void)closure;
    NativeArenaInner *in = self->inner;
    if (!in || atomic_load_explicit(&in->closed, memory_order_acquire)) {
        return PyBool_FromLong(0);
    }
    int inv = 0;
    Py_BEGIN_ALLOW_THREADS
    if (arena_monitor_acquire(in, 0, 0) == 0) {
        inv = (!atomic_load_explicit(&in->closed, memory_order_relaxed) &&
               in->fork_invalidated != 0 && in->ptr != NULL);
        arena_monitor_release(in, 0, 0);
    }
    Py_END_ALLOW_THREADS
    return PyBool_FromLong(inv);
}

static PyObject *NativeArena_is_poisoned_get(NativeArenaObject *self, void *closure) {
    (void)closure;
    NativeArenaInner *in = self->inner;
    if (!in || atomic_load_explicit(&in->closed, memory_order_acquire)) {
        return PyBool_FromLong(0);
    }
    int p = 0;
    Py_BEGIN_ALLOW_THREADS
    if (arena_monitor_acquire(in, 0, 0) == 0) {
        p = (!atomic_load_explicit(&in->closed, memory_order_relaxed) &&
             in->poisoned != 0 && in->ptr != NULL);
        arena_monitor_release(in, 0, 0);
    }
    Py_END_ALLOW_THREADS
    return PyBool_FromLong(p);
}

static PyObject *NativeArena_is_detached_get(NativeArenaObject *self, void *closure) {
    (void)closure;
    NativeArenaInner *in = self->inner;
    if (!in) {
        return PyBool_FromLong(1);
    }
    int det = 0;
    Py_BEGIN_ALLOW_THREADS
    PyMtOsSync *s = arena_ensure_gen(in);
    if (s && py_mt_os_lock(s) == 0) {
        det = in->detached != 0;
        py_mt_os_unlock(s);
    } else {
        det = atomic_load_explicit(&in->reclaimed, memory_order_acquire) != 0;
    }
    Py_END_ALLOW_THREADS
    return PyBool_FromLong(det);
}

static PyObject *NativeArena_is_closed_get(NativeArenaObject *self, void *closure) {
    (void)closure;
    NativeArenaInner *in = self->inner;
    if (!in) {
        return PyBool_FromLong(1);
    }
    return PyBool_FromLong(atomic_load_explicit(&in->closed, memory_order_acquire) != 0);
}

static PyObject *NativeArena_is_reclaimed_get(NativeArenaObject *self, void *closure) {
    (void)closure;
    NativeArenaInner *in = self->inner;
    if (!in) {
        return PyBool_FromLong(1);
    }
    int rec = 0;
    Py_BEGIN_ALLOW_THREADS
    (void)arena_ensure_gen(in);
    py_mt_reclaim_lock();
    rec = atomic_load_explicit(&in->reclaimed, memory_order_acquire) != 0;
    py_mt_reclaim_unlock();
    Py_END_ALLOW_THREADS
    return PyBool_FromLong(rec);
}

static PyMethodDef NativeArena_methods[] = {
    {"__enter__", (PyCFunction)NativeArena_enter, METH_NOARGS, "Acquire recursive native monitor."},
    {"__exit__", (PyCFunction)(void (*)(void))NativeArena_exit, METH_FASTCALL, "Release recursive native monitor."},
    {"close", (PyCFunction)NativeArena_close, METH_NOARGS, "Close handle and reclaim aligned arena."},
    {"finalize", (PyCFunction)NativeArena_finalize, METH_NOARGS, "Non-blocking finalizer safe for __del__."},
    {"set_state", (PyCFunction)(void (*)(void))NativeArena_set_state, METH_FASTCALL, "Update handle, key_bytes, and ws_bytes."},
    {"set_poisoned", (PyCFunction)(void (*)(void))NativeArena_set_poisoned, METH_FASTCALL, "Set poisoned flag."},
    {"begin_mutation", (PyCFunction)NativeArena_begin_mutation, METH_NOARGS, "Mark native mutation in flight under held monitor."},
    {"end_mutation", (PyCFunction)NativeArena_end_mutation, METH_NOARGS, "Complete native mutation under held monitor."},
    {"begin_reset", (PyCFunction)NativeArena_begin_reset, METH_NOARGS, "Claim fork-repaired reset epoch on native handle."},
    {"exec_reset", (PyCFunction)(void (*)(void))NativeArena_exec_reset, METH_FASTCALL, "Atomically execute native init/reset and return reset epoch."},
    {"exec_sync_reset", (PyCFunction)(void (*)(void))NativeArena_exec_sync_reset, METH_FASTCALL, "Atomically execute native sync init/reset and return reset epoch."},
    {"set_sync_config", (PyCFunction)(void (*)(void))NativeArena_set_sync_config, METH_FASTCALL, "Snapshot 128B ocelot_sync_config_t inside native arena."},
    {"commit_reset", (PyCFunction)(void (*)(void))NativeArena_commit_reset, METH_FASTCALL, "Commit epoch-matched Python reset publication."},
    {"abort_reset", (PyCFunction)(void (*)(void))NativeArena_abort_reset, METH_FASTCALL, "Abort interrupted Python reset publication."},
    {"release_reset", (PyCFunction)(void (*)(void))NativeArena_release_reset, METH_FASTCALL, "Release epoch-matched reset ownership after Python cleanup."},
    {"clear_fork_invalidated", (PyCFunction)NativeArena_clear_fork_invalidated, METH_NOARGS, "Clear fork invalidation after in-place init."},
    {NULL, NULL, 0, NULL},
};

static PyGetSetDef NativeArena_getset[] = {
    {"addr", (getter)NativeArena_addr_get, NULL, "Aligned memory address (0 when closed/poisoned/fork-invalidated).", NULL},
    {"raw_addr", (getter)NativeArena_raw_addr_get, NULL, "Raw aligned memory address for in-place reset reconstruction.", NULL},
    {"is_open", (getter)NativeArena_is_open_get, NULL, "True iff arena and native handle are open and valid.", NULL},
    {"is_closed", (getter)NativeArena_is_closed_get, NULL, "True iff native closure has committed.", NULL},
    {"is_fork_invalidated", (getter)NativeArena_is_fork_invalidated_get, NULL, "True iff interrupted mid-mutation by fork().", NULL},
    {"is_poisoned", (getter)NativeArena_is_poisoned_get, NULL, "True iff invalidated by abandoned/interrupted mutation.", NULL},
    {"is_detached", (getter)NativeArena_is_detached_get, NULL, "True iff live pointer has been detached for teardown.", NULL},
    {"is_reclaimed", (getter)NativeArena_is_reclaimed_get, NULL, "True iff aligned storage has been physically freed.", NULL},
    {"is_fork_inherited", (getter)NativeArena_is_fork_inherited_get, NULL, "True iff created prior to os.fork().", NULL},
    {NULL, NULL, NULL, NULL, NULL},
};

static PyTypeObject NativeArenaType = {
    PyVarObject_HEAD_INIT(NULL, 0)
    .tp_name = "ocelot._py_mt.NativeArena",
    .tp_basicsize = sizeof(NativeArenaObject),
    .tp_itemsize = 0,
    .tp_dealloc = (destructor)NativeArena_dealloc,
    .tp_flags = Py_TPFLAGS_DEFAULT,
    .tp_doc = "Refcounted C-owned 64-byte-aligned arena with fork-safe recursive monitor.",
    .tp_methods = NativeArena_methods,
    .tp_getset = NativeArena_getset,
    .tp_new = NativeArena_new,
};

/* =========================================================================
 * NativeScratch: Refcounted C-owned MT aligned arena + persistent pthread pool
 * ========================================================================= */
typedef struct NativeScratchInner NativeScratchInner;

typedef struct {
    NativeScratchInner *scratch;
    uint32_t tid;
} ocelot_py_worker_arg_t;

typedef struct {
    int valid;
    void *arena_ptr;
    size_t arena_alloc_bytes;
    uint64_t gen;
    int hold_ref;
#ifndef _WIN32
    pthread_t *workers;
    ocelot_py_worker_arg_t *worker_args;
    uint32_t worker_count;
    uint64_t pool_owner_gen;
    int pool_sync_init;
#endif
} DetachedScratchResources;

struct NativeScratchInner {
    _Atomic size_t refcnt;
    _Atomic uint32_t wrapper_alive;
    _Atomic uint64_t repair_lock_gen;
    _Atomic uint64_t sync_gen;
    PyMtOsSync *sync;
    int sync_failed;

    uint64_t owner_tid;
    uint64_t owner_os_tid;
    uint32_t lock_depth;
    uint32_t enter_depth;
    uint32_t active_ops;
    uint64_t origin_fork_gen;

#ifndef _WIN32
    uint64_t pool_owner_gen;
    pthread_mutex_t pool_mu;
    pthread_cond_t pool_cv;
    int pool_sync_init;
    pthread_t *workers;
    ocelot_py_worker_arg_t *worker_args;
    pthread_t *reclaim_workers;
    ocelot_py_worker_arg_t *reclaim_worker_args;
    uint32_t reclaim_worker_count;
#endif
    void *arena_ptr;
    size_t arena_bytes;
    size_t arena_alloc_bytes;

    int detached;
    void *reclaim_arena_ptr;
    size_t reclaim_arena_alloc;
    uint64_t reclaim_gen;

    uint32_t max_threads;
    uint32_t worker_count;
    uint32_t active_threads;
    uint32_t pending;
    uint64_t generation;
    uint64_t spawn_count;
    int stop;
    int sync_only;
    _Atomic int closed;
    _Atomic int reclaimed;
    ocelot_task_fn_t task_fn;
    void *task_ctx;
};

typedef struct {
    PyObject_HEAD
    NativeScratchInner *inner;
} NativeScratchObject;

static void native_scratch_inner_release(NativeScratchInner *p, size_t drop);
static PyMtOsSync *scratch_ensure_gen(NativeScratchInner *p);

#ifndef _WIN32
static void *ocelot_py_worker_main(void *arg) {
    ocelot_py_worker_arg_t *wa = (ocelot_py_worker_arg_t *)arg;
    NativeScratchInner *p = wa->scratch;
    uint32_t tid = wa->tid;
    uint64_t seen_gen = 0;

    for (;;) {
        ocelot_task_fn_t fn = NULL;
        void *ctx = NULL;
        uint32_t n_thr = 0;

        pthread_mutex_lock(&p->pool_mu);
        while (!p->stop && p->generation == seen_gen) {
            pthread_cond_wait(&p->pool_cv, &p->pool_mu);
        }
        if (p->stop) {
            pthread_mutex_unlock(&p->pool_mu);
            return NULL;
        }
        seen_gen = p->generation;
        fn = p->task_fn;
        ctx = p->task_ctx;
        n_thr = p->active_threads;
        pthread_mutex_unlock(&p->pool_mu);

        if (tid < n_thr && fn != NULL) {
            fn(ctx, tid, n_thr);
        }

        pthread_mutex_lock(&p->pool_mu);
        if (p->pending > 0u) {
            p->pending -= 1u;
        }
        if (p->pending == 0u) {
            pthread_cond_broadcast(&p->pool_cv);
        }
        pthread_mutex_unlock(&p->pool_mu);
    }
}
#endif

static DetachedScratchResources native_scratch_detach_if_ready_locked(NativeScratchInner *p, int hold_ref) {
    DetachedScratchResources d;
    memset(&d, 0, sizeof(d));
    if (!atomic_load_explicit(&p->closed, memory_order_acquire)) {
        return d;
    }
    if (p->lock_depth != 0u || p->active_ops != 0u || p->detached) {
        return d;
    }
    py_mt_reclaim_lock();
    if (p->detached) {
        py_mt_reclaim_unlock();
        return d;
    }
    d.valid = 1;
    d.arena_ptr = p->arena_ptr;
    d.arena_alloc_bytes = p->arena_alloc_bytes;
    d.gen = atomic_load_explicit(&p->sync_gen, memory_order_relaxed);
    d.hold_ref = hold_ref;

    p->arena_ptr = NULL;
    p->arena_bytes = 0u;
    p->arena_alloc_bytes = 0u;
#ifndef _WIN32
    d.workers = p->workers;
    d.worker_args = p->worker_args;
    d.worker_count = p->worker_count;
    d.pool_owner_gen = p->pool_owner_gen;
    d.pool_sync_init = p->pool_sync_init;
    /* Clear live worker pointers BEFORE publishing reclaim_* under g_fork_reclaim_mu [R4-P0-01]! */
    p->workers = NULL;
    p->worker_args = NULL;
    p->worker_count = 0u;
    p->reclaim_workers = d.workers;
    p->reclaim_worker_args = d.worker_args;
    p->reclaim_worker_count = (d.pool_owner_gen == d.gen) ? d.worker_count : 0u;
#endif
    p->reclaim_arena_ptr = d.arena_ptr;
    p->reclaim_arena_alloc = d.arena_alloc_bytes;
    p->reclaim_gen = d.gen;
    p->detached = 1;
    if (hold_ref) {
        atomic_fetch_add_explicit(&p->refcnt, 1u, memory_order_relaxed);
    }
    py_mt_reclaim_unlock();
    return d;
}

static void native_scratch_finish_reclaim_unlocked(NativeScratchInner *p, DetachedScratchResources d) {
    if (!d.valid) {
        return;
    }
    py_mt_maybe_test_pause(PY_MT_PAUSE_SCRATCH_TEARDOWN);
#ifndef _WIN32
    uint64_t cur_gen = current_fork_gen();
    if (d.worker_count > 0u && d.workers != NULL && d.pool_sync_init && d.pool_owner_gen == cur_gen) {
        pthread_mutex_lock(&p->pool_mu);
        p->stop = 1;
        pthread_cond_broadcast(&p->pool_cv);
        pthread_mutex_unlock(&p->pool_mu);
        for (uint32_t i = 0; i < d.worker_count; ++i) {
            pthread_join(d.workers[i], NULL);
        }
    }
#endif
    py_mt_maybe_test_pause(PY_MT_PAUSE_SCRATCH_POST_JOIN);

    /* Atomically claim, retire reclaim_*, physically free, and update accounting under g_fork_reclaim_mu [R4-P0-01]! */
    py_mt_reclaim_lock();
    void *arena_to_free = NULL;
    size_t bytes_to_sub = 0u;
#ifndef _WIN32
    pthread_t *workers_to_free = NULL;
    ocelot_py_worker_arg_t *args_to_free = NULL;
    uint32_t workers_to_sub = 0u;
#endif
    if (!p) {
        arena_to_free = d.arena_ptr;
        bytes_to_sub = d.arena_alloc_bytes;
#ifndef _WIN32
        workers_to_free = d.workers;
        args_to_free = d.worker_args;
        workers_to_sub = (d.pool_owner_gen == d.gen) ? d.worker_count : 0u;
#endif
    } else {
        int prev_rec = 0;
        if (atomic_compare_exchange_strong_explicit(
                &p->reclaimed, &prev_rec, 1, memory_order_acq_rel, memory_order_relaxed)) {
            arena_to_free = p->reclaim_arena_ptr;
            bytes_to_sub = p->reclaim_arena_alloc;
            p->reclaim_arena_ptr = NULL;
            p->reclaim_arena_alloc = 0u;
#ifndef _WIN32
            workers_to_free = p->reclaim_workers;
            args_to_free = p->reclaim_worker_args;
            workers_to_sub = p->reclaim_worker_count;
            p->reclaim_workers = NULL;
            p->reclaim_worker_args = NULL;
            p->reclaim_worker_count = 0u;
#endif
        }
    }
#ifndef _WIN32
    free(workers_to_free);
    free(args_to_free);
    if (workers_to_sub > 0u) {
        atomic_fetch_sub_explicit(&g_live_workers, (uint64_t)workers_to_sub, memory_order_relaxed);
    }
#endif
    free_raw_aligned(arena_to_free);
    if (arena_to_free && bytes_to_sub > 0u) {
        atomic_fetch_sub_explicit(&g_live_arena_bytes, (uint64_t)bytes_to_sub, memory_order_relaxed);
    }
    py_mt_reclaim_unlock();

    if (d.hold_ref && p) {
        native_scratch_inner_release(p, 1u);
    }
}

static PyMtOsSync *scratch_ensure_gen(NativeScratchInner *p) {
    uint64_t cur_gen = current_fork_gen();
    if (atomic_load_explicit(&p->sync_gen, memory_order_acquire) == cur_gen) {
        return p->sync_failed ? NULL : p->sync;
    }
    acquire_repair_lock(&p->repair_lock_gen, cur_gen);
    py_mt_maybe_test_pause(PY_MT_PAUSE_SCRATCH_REPAIR);
    uint64_t old_gen = atomic_load_explicit(&p->sync_gen, memory_order_relaxed);

    if (old_gen != cur_gen) {
        PyMtOsSync *fresh = py_mt_os_sync_new(cur_gen);

        /* Execute sync replacement, worker/orphan detach, and physical free atomically wrt fork() [R4-P0-01, R4-P0-02] */
        py_mt_reclaim_lock();
        PyMtOsSync *old_sync = p->sync;
        if (!fresh) {
            p->sync = NULL;
            p->sync_failed = 1;
        } else {
            p->sync = fresh;
            p->sync_failed = 0;
        }

        /* Parent worker pthreads do not survive fork(): detach pointers BEFORE free [R2-P0-01] */
        p->sync_only = 1;
#ifndef _WIN32
        pthread_t *old_workers = p->workers;
        ocelot_py_worker_arg_t *old_args = p->worker_args;
        p->workers = NULL;
        p->worker_args = NULL;
        p->pool_sync_init = 0;
#endif
        if (p->worker_count > 0u) {
            atomic_fetch_sub_explicit(&g_live_workers, (uint64_t)p->worker_count, memory_order_relaxed);
            p->worker_count = 0u;
        }

        uint32_t surviving_enters = 0u;
        if (p->lock_depth > 0u || p->enter_depth > 0u) {
            if (did_tid_survive_forks(p->owner_tid, old_gen, cur_gen)) {
                surviving_enters = p->enter_depth;
                if (py_mt_tid() == p->owner_tid) {
                    p->owner_os_tid = py_mt_os_tid();
                }
                p->active_ops = 0u;
            } else {
                p->owner_tid = 0ULL;
                p->owner_os_tid = 0ULL;
                p->lock_depth = 0u;
                p->enter_depth = 0u;
                p->active_ops = 0u;
            }
        } else {
            p->owner_tid = 0ULL;
            p->owner_os_tid = 0ULL;
            p->active_ops = 0u;
        }

        void *orphan_rec_arena = NULL;
        size_t orphan_rec_alloc = 0u;
#ifndef _WIN32
        pthread_t *orphan_rec_workers = NULL;
        ocelot_py_worker_arg_t *orphan_rec_args = NULL;
        uint32_t orphan_rec_wcount = 0u;
#endif
        if (p->detached) {
            int prev_rec = 0;
            if (atomic_compare_exchange_strong_explicit(
                    &p->reclaimed, &prev_rec, 1, memory_order_acq_rel, memory_order_relaxed)) {
                orphan_rec_arena = p->reclaim_arena_ptr;
                orphan_rec_alloc = p->reclaim_arena_alloc;
                p->reclaim_arena_ptr = NULL;
                p->reclaim_arena_alloc = 0u;
#ifndef _WIN32
                orphan_rec_workers = p->reclaim_workers;
                orphan_rec_args = p->reclaim_worker_args;
                orphan_rec_wcount = p->reclaim_worker_count;
                p->reclaim_workers = NULL;
                p->reclaim_worker_args = NULL;
                p->reclaim_worker_count = 0u;
#endif
            }
        }

        size_t wrap_ref = (size_t)atomic_load_explicit(&p->wrapper_alive, memory_order_acquire);
        atomic_store_explicit(&p->refcnt, wrap_ref + (size_t)surviving_enters, memory_order_release);
        atomic_store_explicit(&p->sync_gen, cur_gen, memory_order_release);

        free(old_sync);
#ifndef _WIN32
        free(old_workers);
        free(old_args);
        free(orphan_rec_workers);
        free(orphan_rec_args);
        if (orphan_rec_wcount > 0u) {
            atomic_fetch_sub_explicit(&g_live_workers, (uint64_t)orphan_rec_wcount, memory_order_relaxed);
        }
#endif
        free_raw_aligned(orphan_rec_arena);
        if (orphan_rec_arena && orphan_rec_alloc > 0u) {
            atomic_fetch_sub_explicit(&g_live_arena_bytes, (uint64_t)orphan_rec_alloc, memory_order_relaxed);
        }
        py_mt_reclaim_unlock();
    }
    PyMtOsSync *res = p->sync_failed ? NULL : p->sync;
    release_repair_lock(&p->repair_lock_gen);
    return res;
}

static int scratch_monitor_acquire(NativeScratchInner *p, int count_active_op) {
    uint64_t me = py_mt_tid();
    if (me == 0ULL) {
        return PY_MT_ERR_LOCK;
    }
    uint64_t cur_os_tid = py_mt_os_tid();
    PyMtOsSync *s = scratch_ensure_gen(p);
    if (!s || py_mt_os_lock(s) != 0) {
        return PY_MT_ERR_LOCK;
    }
    while (p->lock_depth > 0u && p->owner_tid != me) {
        if (p->owner_os_tid != 0ULL && p->owner_os_tid == cur_os_tid) {
            py_mt_os_unlock(s);
            return PY_MT_ERR_SAME_OS_THREAD;
        }
        py_mt_os_wait(s);
    }
    p->owner_tid = me;
    p->owner_os_tid = cur_os_tid;
    p->lock_depth += 1u;
    if (count_active_op) {
        p->active_ops += 1u;
    }
    py_mt_os_unlock(s);
    return 0;
}

static void scratch_monitor_release(NativeScratchInner *p, int count_active_op) {
    PyMtOsSync *s = scratch_ensure_gen(p);
    if (!s || py_mt_os_lock(s) != 0) {
        return;
    }
    if (count_active_op && p->active_ops > 0u) {
        p->active_ops -= 1u;
    }
    if (p->lock_depth > 0u) {
        p->lock_depth -= 1u;
    }
    DetachedScratchResources d;
    memset(&d, 0, sizeof(d));
    if (p->lock_depth == 0u) {
        p->owner_tid = 0ULL;
        p->owner_os_tid = 0ULL;
        d = native_scratch_detach_if_ready_locked(p, 1);
        py_mt_os_broadcast(s);
    } else if (p->active_ops == 0u) {
        py_mt_os_broadcast(s);
    }
    py_mt_os_unlock(s);
    native_scratch_finish_reclaim_unlocked(p, d);
}

static void native_scratch_inner_release(NativeScratchInner *p, size_t drop) {
    if (!p || drop == 0u) {
        return;
    }
    if (atomic_fetch_sub_explicit(&p->refcnt, drop, memory_order_acq_rel) == drop) {
        atomic_store_explicit(&p->closed, 1, memory_order_release);
        uint64_t cur_gen = current_fork_gen();
        (void)cur_gen;
        PyMtOsSync *s = scratch_ensure_gen(p);
        DetachedScratchResources d;
        memset(&d, 0, sizeof(d));
        if (s && py_mt_os_lock(s) == 0) {
            p->lock_depth = 0u;
            p->active_ops = 0u;
            d = native_scratch_detach_if_ready_locked(p, 0);
            py_mt_os_unlock(s);
        } else {
            p->lock_depth = 0u;
            p->active_ops = 0u;
            d = native_scratch_detach_if_ready_locked(p, 0);
        }
        native_scratch_finish_reclaim_unlocked(p, d);
#ifndef _WIN32
        if (p->pool_sync_init && p->pool_owner_gen == cur_gen) {
            pthread_cond_destroy(&p->pool_cv);
            pthread_mutex_destroy(&p->pool_mu);
            p->pool_sync_init = 0;
        }
#endif
        py_mt_reclaim_lock();
        py_mt_os_sync_destroy_same_gen(p->sync, current_fork_gen());
        p->sync = NULL;
        free(p);
        py_mt_reclaim_unlock();
    }
}

static void NativeScratch_dealloc(NativeScratchObject *self) {
    NativeScratchInner *p = self->inner;
    self->inner = NULL;
    if (p) {
        PyMtOsSync *s = scratch_ensure_gen(p);
        atomic_store_explicit(&p->closed, 1, memory_order_release);
        uint64_t me = py_mt_tid();
        DetachedScratchResources d;
        memset(&d, 0, sizeof(d));
        uint32_t self_abandoned = 0u;
        if (s && py_mt_os_lock(s) == 0) {
            atomic_store_explicit(&p->wrapper_alive, 0u, memory_order_release);
            if (me != 0ULL && p->owner_tid == me && p->active_ops == 0u && p->enter_depth > 0u) {
                uint32_t popped = 0u;
                while (popped < p->enter_depth &&
                       py_mt_tls_pop_one(PY_MT_ACQ_SCRATCH, (void *)p)) {
                    popped += 1u;
                }
                self_abandoned = popped;
                p->enter_depth -= popped;
                p->lock_depth = (p->lock_depth > popped) ? (p->lock_depth - popped) : 0u;
                if (p->lock_depth == 0u) {
                    p->owner_tid = 0ULL;
                    p->owner_os_tid = 0ULL;
                }
            }
            d = native_scratch_detach_if_ready_locked(p, 1);
            py_mt_os_unlock(s);
        } else {
            atomic_store_explicit(&p->wrapper_alive, 0u, memory_order_release);
        }
        if (d.valid) {
            Py_BEGIN_ALLOW_THREADS
            native_scratch_finish_reclaim_unlocked(p, d);
            Py_END_ALLOW_THREADS
        }
        native_scratch_inner_release(p, 1u + (size_t)self_abandoned);
    }
    Py_TYPE(self)->tp_free((PyObject *)self);
}

static void ocelot_py_mt_dispatch(
    void *pool_ctx,
    uint32_t num_threads,
    ocelot_task_fn_t task_fn,
    void *task_ctx
) {
    NativeScratchInner *p = (NativeScratchInner *)pool_ctx;
    if (!p || !task_fn || num_threads <= 1u || p->sync_only) {
        for (uint32_t tid = 0; tid < num_threads; ++tid) {
            task_fn(task_ctx, tid, num_threads);
            if (tid == 0u) {
                py_mt_maybe_test_pause(PY_MT_PAUSE_IN_MUTATION);
            }
        }
        return;
    }
#ifdef _WIN32
    for (uint32_t tid = 0; tid < num_threads; ++tid) {
        task_fn(task_ctx, tid, num_threads);
        if (tid == 0u) {
            py_mt_maybe_test_pause(PY_MT_PAUSE_IN_MUTATION);
        }
    }
#else
    if (!p->pool_sync_init || p->pool_owner_gen != current_fork_gen()) {
        p->sync_only = 1;
        for (uint32_t tid = 0; tid < num_threads; ++tid) {
            task_fn(task_ctx, tid, num_threads);
            if (tid == 0u) {
                py_mt_maybe_test_pause(PY_MT_PAUSE_IN_MUTATION);
            }
        }
        return;
    }
    uint32_t max_avail = p->worker_count + 1u;
    if (max_avail <= 1u) {
        for (uint32_t tid = 0; tid < num_threads; ++tid) {
            task_fn(task_ctx, tid, num_threads);
            if (tid == 0u) {
                py_mt_maybe_test_pause(PY_MT_PAUSE_IN_MUTATION);
            }
        }
        return;
    }

    /* Always preserve exact logical task divisor `num_threads`; calling thread executes
     * partition 0 plus any overflow partitions `max_avail .. num_threads - 1` [P2-18]! */
    pthread_mutex_lock(&p->pool_mu);
    p->task_fn = task_fn;
    p->task_ctx = task_ctx;
    p->active_threads = num_threads;
    p->pending = p->worker_count;
    p->generation += 1u;
    atomic_fetch_add_explicit(&g_total_mt_dispatches, 1u, memory_order_relaxed);
    pthread_cond_broadcast(&p->pool_cv);
    pthread_mutex_unlock(&p->pool_mu);

    task_fn(task_ctx, 0u, num_threads);
    py_mt_maybe_test_pause(PY_MT_PAUSE_IN_MUTATION);
    for (uint32_t extra_tid = max_avail; extra_tid < num_threads; ++extra_tid) {
        task_fn(task_ctx, extra_tid, num_threads);
    }

    pthread_mutex_lock(&p->pool_mu);
    while (p->pending > 0u) {
        pthread_cond_wait(&p->pool_cv, &p->pool_mu);
    }
    p->task_fn = NULL;
    p->task_ctx = NULL;
    pthread_mutex_unlock(&p->pool_mu);
#endif
}

static PyObject *NativeScratch_new(PyTypeObject *type, PyObject *args, PyObject *kwds) {
    static char *kwlist[] = {"total_bytes", "align", "max_threads", "fail_after", NULL};
    PyObject *bytes_obj = NULL;
    PyObject *align_obj = NULL;
    PyObject *thr_obj = NULL;
    long long fail_after = -1;
    if (!PyArg_ParseTupleAndKeywords(args, kwds, "OOO|L", kwlist, &bytes_obj, &align_obj, &thr_obj, &fail_after)) {
        return NULL;
    }
    size_t total_bytes = 0, align = 0;
    uint32_t max_threads = 0;
    if (parse_size_t(bytes_obj, &total_bytes) != 0 ||
        parse_size_t(align_obj, &align) != 0 ||
        parse_u32(thr_obj, &max_threads) != 0) {
        return NULL;
    }
    if (max_threads < 1u) {
        PyErr_SetString(PyExc_ValueError, "max_threads must be >= 1");
        return NULL;
    }

    size_t alloc_bytes = 0;
    void *arena = alloc_aligned_zeroed(total_bytes, align, &alloc_bytes);
    if (!arena) {
        return NULL;
    }
    Py_BEGIN_ALLOW_THREADS
    py_mt_maybe_test_pause(PY_MT_PAUSE_CTOR_PRE_SIGNAL);
    Py_END_ALLOW_THREADS
    /* Execute signal checkpoint BEFORE sampling fork generation & spawning workers so a returning
     * signal handler calling os.fork() never tags live child worker threads with stale parent gen [R4-P0-03]! */
    if (PyErr_CheckSignals() != 0) {
        free_raw_aligned(arena);
        if (alloc_bytes > 0u) {
            atomic_fetch_sub_explicit(&g_live_arena_bytes, (uint64_t)alloc_bytes, memory_order_relaxed);
        }
        return NULL;
    }

    NativeScratchObject *self = (NativeScratchObject *)type->tp_alloc(type, 0);
    if (!self) {
        free_raw_aligned(arena);
        if (alloc_bytes > 0u) {
            atomic_fetch_sub_explicit(&g_live_arena_bytes, (uint64_t)alloc_bytes, memory_order_relaxed);
        }
        return NULL;
    }
    self->inner = NULL;

    NativeScratchInner *p = (NativeScratchInner *)calloc(1u, sizeof(NativeScratchInner));
    if (!p) {
        free_raw_aligned(arena);
        if (alloc_bytes > 0u) {
            atomic_fetch_sub_explicit(&g_live_arena_bytes, (uint64_t)alloc_bytes, memory_order_relaxed);
        }
        Py_DECREF(self);
        return PyErr_NoMemory();
    }
    uint64_t cur_gen = current_fork_gen();
    atomic_init(&p->refcnt, 1u);
    atomic_init(&p->wrapper_alive, 1u);
    atomic_init(&p->repair_lock_gen, 0ULL);
    atomic_init(&p->sync_gen, cur_gen);
    atomic_init(&p->closed, 0);
    atomic_init(&p->reclaimed, 0);
    p->max_threads = max_threads;
    p->origin_fork_gen = cur_gen;

    p->sync = py_mt_os_sync_new(cur_gen);
    if (!p->sync) {
        free_raw_aligned(arena);
        if (alloc_bytes > 0u) {
            atomic_fetch_sub_explicit(&g_live_arena_bytes, (uint64_t)alloc_bytes, memory_order_relaxed);
        }
        free(p);
        Py_DECREF(self);
        return PyErr_NoMemory();
    }

#ifndef _WIN32
    p->pool_owner_gen = cur_gen;
    if (pthread_mutex_init(&p->pool_mu, NULL) != 0) {
        free_raw_aligned(arena);
        if (alloc_bytes > 0u) {
            atomic_fetch_sub_explicit(&g_live_arena_bytes, (uint64_t)alloc_bytes, memory_order_relaxed);
        }
        py_mt_os_sync_destroy_same_gen(p->sync, cur_gen);
        free(p);
        Py_DECREF(self);
        return PyErr_NoMemory();
    }
    if (pthread_cond_init(&p->pool_cv, NULL) != 0) {
        free_raw_aligned(arena);
        if (alloc_bytes > 0u) {
            atomic_fetch_sub_explicit(&g_live_arena_bytes, (uint64_t)alloc_bytes, memory_order_relaxed);
        }
        pthread_mutex_destroy(&p->pool_mu);
        py_mt_os_sync_destroy_same_gen(p->sync, cur_gen);
        free(p);
        Py_DECREF(self);
        return PyErr_NoMemory();
    }
    p->pool_sync_init = 1;
#endif
    p->arena_ptr = arena;
    p->arena_bytes = total_bytes;
    p->arena_alloc_bytes = alloc_bytes;
    self->inner = p;

#ifdef _WIN32
    p->sync_only = (max_threads > 1u) ? 1 : 0;
#else
    if (max_threads > 1u) {
        uint32_t aux = max_threads - 1u;
        p->workers = (pthread_t *)calloc((size_t)aux, sizeof(pthread_t));
        p->worker_args = (ocelot_py_worker_arg_t *)calloc((size_t)aux, sizeof(ocelot_py_worker_arg_t));
        if (!p->workers || !p->worker_args) {
            free(p->workers);
            free(p->worker_args);
            p->workers = NULL;
            p->worker_args = NULL;
            p->sync_only = 1;
        } else {
            int ctor_sync_failed = 0;
            Py_BEGIN_ALLOW_THREADS
#if OCELOT_PY_ENABLE_TEST_HOOKS
            int ctor_mode = atomic_load_explicit(&g_test_pause_mode, memory_order_acquire);
            if (ctor_mode == PY_MT_PAUSE_CTOR_PRE_SPAWN ||
                ctor_mode == PY_MT_PAUSE_CTOR_PRE_SPAWN_SYNC_FAIL) {
                int prev_hit = 0;
                if (atomic_compare_exchange_strong_explicit(
                        &g_test_pause_hit, &prev_hit, 1, memory_order_acq_rel, memory_order_relaxed)) {
                    /* Localize generation-mismatch fault strictly to this unpublished constructor object:
                     * NEVER mutate process-wide g_fork_gen while unrelated live worker pools exist [R6-P1-03]! */
                    if (p->pool_sync_init) {
                        pthread_cond_destroy(&p->pool_cv);
                        pthread_mutex_destroy(&p->pool_mu);
                        p->pool_sync_init = 0;
                    }
                    py_mt_os_sync_destroy_same_gen(p->sync, cur_gen);
                    p->sync = NULL;
                    atomic_store_explicit(&p->sync_gen, cur_gen - 1ULL, memory_order_relaxed);
                    cur_gen -= 1ULL;
                    if (ctor_mode == PY_MT_PAUSE_CTOR_PRE_SPAWN_SYNC_FAIL) {
                        atomic_store_explicit(&g_test_fail_next_sync_new, 1, memory_order_release);
                    }
                    atomic_store_explicit(&g_test_pause_mode, 0, memory_order_release);
                }
            }
#endif
            uint64_t spawn_gen = current_fork_gen();
            if (spawn_gen != cur_gen) {
                /* scratch_ensure_gen(p) frees p->workers / p->worker_args and sets p->sync_only = 1;
                 * keep p->sync_only = 1 (synchronous post-fork fallback) so NULL is never dereferenced [R5-P1-01],
                 * and propagate sync reconstruction failure instead of returning an unusable object [R6-P2-02]! */
                if (scratch_ensure_gen(p) == NULL) {
                    ctor_sync_failed = 1;
                }
                p->sync_only = 1;
            }
            if (!p->sync_only && !ctor_sync_failed) {
                for (uint32_t i = 0; i < aux; ++i) {
                    p->worker_args[i].scratch = p;
                    p->worker_args[i].tid = i + 1u;
                    int forced_fail = (fail_after >= 0 && (long long)i >= fail_after);
                    if (forced_fail ||
                        pthread_create(&p->workers[i], NULL, ocelot_py_worker_main, &p->worker_args[i]) != 0) {
                        p->sync_only = 1;
                        if (i > 0u) {
                            pthread_mutex_lock(&p->pool_mu);
                            p->stop = 1;
                            pthread_cond_broadcast(&p->pool_cv);
                            pthread_mutex_unlock(&p->pool_mu);
                            for (uint32_t j = 0; j < i; ++j) {
                                pthread_join(p->workers[j], NULL);
                                atomic_fetch_sub_explicit(&g_live_workers, 1u, memory_order_relaxed);
                            }
                            pthread_mutex_lock(&p->pool_mu);
                            p->stop = 0;
                            pthread_mutex_unlock(&p->pool_mu);
                        }
                        free(p->workers);
                        free(p->worker_args);
                        p->workers = NULL;
                        p->worker_args = NULL;
                        p->worker_count = 0u;
                        break;
                    }
                    p->worker_count = i + 1u;
                    p->spawn_count += 1u;
                    atomic_fetch_add_explicit(&g_live_workers, 1u, memory_order_relaxed);
                }
            }
            Py_END_ALLOW_THREADS
            if (ctor_sync_failed) {
                Py_DECREF(self);
                return PyErr_NoMemory();
            }
        }
    }
#endif

    if (PyErr_CheckSignals() != 0) {
        Py_DECREF(self);
        return NULL;
    }
    return (PyObject *)self;
}

static PyObject *NativeScratch_enter(NativeScratchObject *self, PyObject *Py_UNUSED(ignored)) {
    NativeScratchInner *p = self->inner;
    if (!p) {
        PyErr_SetString(PyExc_RuntimeError, "NativeScratch is uninitialized");
        return NULL;
    }
    PyMtExecCtx *ctx = py_mt_tls_reserve_one();
    uint64_t me = py_mt_tid();
    if (!ctx || me == 0ULL) {
        return PyErr_NoMemory();
    }
    uint64_t cur_os_tid = py_mt_os_tid();
    uint64_t acq_token = next_nonzero_u64(&g_next_acq_token);
    int lrc = 0;

    Py_BEGIN_ALLOW_THREADS
    PyMtOsSync *s = scratch_ensure_gen(p);
    if (!s || py_mt_os_lock(s) != 0) {
        lrc = PY_MT_ERR_LOCK;
    } else {
        while (p->lock_depth > 0u && p->owner_tid != me) {
            if (p->owner_os_tid != 0ULL && p->owner_os_tid == cur_os_tid) {
                lrc = PY_MT_ERR_SAME_OS_THREAD;
                break;
            }
            py_mt_os_wait(s);
        }
        if (lrc == 0) {
            p->owner_tid = me;
            p->owner_os_tid = cur_os_tid;
            p->lock_depth += 1u;
            p->enter_depth += 1u;
            atomic_fetch_add_explicit(&p->refcnt, 1u, memory_order_relaxed);
            py_mt_tls_push_reserved(ctx, PY_MT_ACQ_SCRATCH, (void *)p, s->gen, acq_token);
            py_mt_os_unlock(s);
            py_mt_maybe_test_pause(PY_MT_PAUSE_SCRATCH_ENTER);
        } else {
            py_mt_os_unlock(s);
        }
    }
    Py_END_ALLOW_THREADS

    if (lrc != 0) {
        PyErr_SetString(
            PyExc_RuntimeError,
            (lrc == PY_MT_ERR_SAME_OS_THREAD)
                ? "NativeScratch.__enter__ cannot block on monitor held by another fiber on the same OS thread"
                : "monitor lock failed in NativeScratch.__enter__"
        );
        return NULL;
    }
    if (PyErr_CheckSignals() != 0) {
        PyMtOsSync *s = scratch_ensure_gen(p);
        DetachedScratchResources d;
        memset(&d, 0, sizeof(d));
        int claimed = 0;
        if (s && py_mt_os_lock(s) == 0) {
            if (py_mt_tls_claim_token(PY_MT_ACQ_SCRATCH, (void *)p, acq_token)) {
                claimed = 1;
                if (p->enter_depth > 0u) p->enter_depth -= 1u;
                if (p->lock_depth > 0u) p->lock_depth -= 1u;
                if (p->lock_depth == 0u) {
                    p->owner_tid = 0ULL;
                    p->owner_os_tid = 0ULL;
                    d = native_scratch_detach_if_ready_locked(p, 1);
                    py_mt_os_broadcast(s);
                }
            }
            py_mt_os_unlock(s);
        } else if (py_mt_tls_claim_token(PY_MT_ACQ_SCRATCH, (void *)p, acq_token)) {
            claimed = 1;
        }
        if (d.valid) {
            Py_BEGIN_ALLOW_THREADS
            native_scratch_finish_reclaim_unlocked(p, d);
            Py_END_ALLOW_THREADS
        }
        if (claimed) {
            native_scratch_inner_release(p, 1u);
        }
        return NULL;
    }
    /* Verify returning (non-raising) signal handler did not already exit this acquisition [R4-P1-05]! */
    if (!py_mt_tls_has_token(PY_MT_ACQ_SCRATCH, (void *)p, acq_token)) {
        PyErr_SetString(
            PyExc_RuntimeError,
            "NativeScratch.__enter__ acquisition was already released by a returning signal handler"
        );
        return NULL;
    }
    Py_INCREF(self);
    return (PyObject *)self;
}

static PyObject *NativeScratch_exit(NativeScratchObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)args;
    (void)nargs;
    NativeScratchInner *p = self->inner;
    if (!p) {
        Py_RETURN_FALSE;
    }
    uint64_t me = py_mt_tid();
    if (me == 0ULL) {
        PyErr_SetString(PyExc_RuntimeError, "NativeScratch.__exit__ execution identity unavailable");
        return NULL;
    }
    PyMtOsSync *s = scratch_ensure_gen(p);
    if (!s || py_mt_os_lock(s) != 0) {
        PyErr_SetString(PyExc_RuntimeError, "NativeScratch monitor unavailable in __exit__");
        return NULL;
    }
    if (p->owner_tid != me || p->enter_depth == 0u || p->lock_depth == 0u ||
        !py_mt_tls_pop_one(PY_MT_ACQ_SCRATCH, (void *)p)) {
        int wrong_owner = (p->lock_depth > 0u && p->owner_tid != me);
        py_mt_os_unlock(s);
        PyErr_SetString(
            PyExc_RuntimeError,
            wrong_owner
                ? "NativeScratch.__exit__ called from non-owning thread"
                : "unbalanced NativeScratch.__exit__"
        );
        return NULL;
    }
    p->enter_depth -= 1u;
    p->lock_depth -= 1u;
    DetachedScratchResources d;
    memset(&d, 0, sizeof(d));
    if (p->lock_depth == 0u) {
        p->owner_tid = 0ULL;
        p->owner_os_tid = 0ULL;
        d = native_scratch_detach_if_ready_locked(p, 1);
        py_mt_os_broadcast(s);
    }
    py_mt_os_unlock(s);

    if (d.valid) {
        Py_BEGIN_ALLOW_THREADS
        native_scratch_finish_reclaim_unlocked(p, d);
        Py_END_ALLOW_THREADS
    }
    native_scratch_inner_release(p, 1u);
    Py_RETURN_FALSE;
}

static PyObject *NativeScratch_close(NativeScratchObject *self, PyObject *Py_UNUSED(ignored)) {
    NativeScratchInner *p = self->inner;
    if (!p) {
        Py_RETURN_NONE;
    }
    uint64_t me = py_mt_tid();
    if (me == 0ULL) {
        PyErr_SetString(PyExc_RuntimeError, "NativeScratch.close execution identity unavailable");
        return NULL;
    }
    uint64_t cur_os_tid = py_mt_os_tid();
    int same_os_err = 0;
    Py_BEGIN_ALLOW_THREADS
    PyMtOsSync *s = scratch_ensure_gen(p);
    DetachedScratchResources d;
    memset(&d, 0, sizeof(d));
    if (s && py_mt_os_lock(s) == 0) {
        if (p->owner_tid != me) {
            while (p->active_ops > 0u) {
                if (p->owner_os_tid != 0ULL && p->owner_os_tid == cur_os_tid) {
                    same_os_err = 1;
                    break;
                }
                py_mt_os_wait(s);
            }
            if (!same_os_err && p->lock_depth > 0u) {
                if (p->owner_os_tid != 0ULL && p->owner_os_tid == cur_os_tid) {
                    same_os_err = 1;
                } else {
                    (void)py_mt_os_timedwait_ms(s, 50u);
                }
            }
        }
        if (!same_os_err) {
            atomic_store_explicit(&p->closed, 1, memory_order_release);
            d = native_scratch_detach_if_ready_locked(p, 1);
        }
        py_mt_os_unlock(s);
    } else {
        atomic_store_explicit(&p->closed, 1, memory_order_release);
    }
    native_scratch_finish_reclaim_unlocked(p, d);
    Py_END_ALLOW_THREADS
    if (same_os_err) {
        PyErr_SetString(
            PyExc_RuntimeError,
            "NativeScratch.close cannot block on active monitor held by another fiber on the same OS thread"
        );
        return NULL;
    }
    if (PyErr_CheckSignals() != 0) {
        return NULL;
    }
    Py_RETURN_NONE;
}

static PyObject *NativeScratch_finalize(NativeScratchObject *self, PyObject *Py_UNUSED(ignored)) {
    NativeScratchInner *p = self->inner;
    if (!p) {
        Py_RETURN_NONE;
    }
    PyMtOsSync *s = scratch_ensure_gen(p);
    atomic_store_explicit(&p->closed, 1, memory_order_release);
    DetachedScratchResources d;
    memset(&d, 0, sizeof(d));
    if (s && py_mt_os_lock(s) == 0) {
        d = native_scratch_detach_if_ready_locked(p, 1);
        py_mt_os_unlock(s);
    }
    if (d.valid) {
        Py_BEGIN_ALLOW_THREADS
        native_scratch_finish_reclaim_unlocked(p, d);
        Py_END_ALLOW_THREADS
    }
    Py_RETURN_NONE;
}

static PyObject *NativeScratch_stats(NativeScratchObject *self, PyObject *Py_UNUSED(ignored)) {
    NativeScratchInner *p = self->inner;
    if (!p) {
        return Py_BuildValue("(KKO)", 0ULL, 0ULL, Py_True);
    }
    uint32_t wc = 0;
    uint64_t sc = 0;
    int so = 0;
    Py_BEGIN_ALLOW_THREADS
    if (scratch_monitor_acquire(p, 0) == 0) {
        wc = p->worker_count;
        sc = p->spawn_count;
        so = p->sync_only;
        scratch_monitor_release(p, 0);
    }
    Py_END_ALLOW_THREADS
    return Py_BuildValue("(KKO)", (unsigned long long)wc, (unsigned long long)sc, so ? Py_True : Py_False);
}

static PyObject *NativeScratch_max_threads_get(NativeScratchObject *self, void *closure) {
    (void)closure;
    NativeScratchInner *p = self->inner;
    if (!p || atomic_load_explicit(&p->closed, memory_order_acquire)) {
        return PyLong_FromUnsignedLong(0UL);
    }
    uint32_t mt = 0;
    Py_BEGIN_ALLOW_THREADS
    if (scratch_monitor_acquire(p, 0) == 0) {
        mt = atomic_load_explicit(&p->closed, memory_order_relaxed) ? 0u : p->max_threads;
        scratch_monitor_release(p, 0);
    }
    Py_END_ALLOW_THREADS
    return PyLong_FromUnsignedLong((unsigned long)mt);
}

static PyObject *NativeScratch_byte_len_get(NativeScratchObject *self, void *closure) {
    (void)closure;
    NativeScratchInner *p = self->inner;
    if (!p || atomic_load_explicit(&p->closed, memory_order_acquire)) {
        return PyLong_FromSize_t(0u);
    }
    size_t n = 0;
    Py_BEGIN_ALLOW_THREADS
    if (scratch_monitor_acquire(p, 0) == 0) {
        n = atomic_load_explicit(&p->closed, memory_order_relaxed) ? 0u : p->arena_bytes;
        scratch_monitor_release(p, 0);
    }
    Py_END_ALLOW_THREADS
    return PyLong_FromSize_t(n);
}

static PyObject *NativeScratch_is_open_get(NativeScratchObject *self, void *closure) {
    (void)closure;
    NativeScratchInner *p = self->inner;
    if (!p || atomic_load_explicit(&p->closed, memory_order_acquire)) {
        return PyBool_FromLong(0);
    }
    int open_ok = 0;
    Py_BEGIN_ALLOW_THREADS
    if (scratch_monitor_acquire(p, 0) == 0) {
        open_ok = (!atomic_load_explicit(&p->closed, memory_order_relaxed) && p->arena_ptr != NULL);
        scratch_monitor_release(p, 0);
    }
    Py_END_ALLOW_THREADS
    return PyBool_FromLong(open_ok);
}

static PyObject *NativeScratch_is_detached_get(NativeScratchObject *self, void *closure) {
    (void)closure;
    NativeScratchInner *p = self->inner;
    if (!p) {
        return PyBool_FromLong(1);
    }
    int det = 0;
    Py_BEGIN_ALLOW_THREADS
    PyMtOsSync *s = scratch_ensure_gen(p);
    if (s && py_mt_os_lock(s) == 0) {
        det = p->detached != 0;
        py_mt_os_unlock(s);
    } else {
        det = atomic_load_explicit(&p->reclaimed, memory_order_acquire) != 0;
    }
    Py_END_ALLOW_THREADS
    return PyBool_FromLong(det);
}

static PyObject *NativeScratch_is_closed_get(NativeScratchObject *self, void *closure) {
    (void)closure;
    NativeScratchInner *p = self->inner;
    if (!p) {
        return PyBool_FromLong(1);
    }
    return PyBool_FromLong(atomic_load_explicit(&p->closed, memory_order_acquire) != 0);
}

static PyObject *NativeScratch_is_reclaimed_get(NativeScratchObject *self, void *closure) {
    (void)closure;
    NativeScratchInner *p = self->inner;
    if (!p) {
        return PyBool_FromLong(1);
    }
    int rec = 0;
    Py_BEGIN_ALLOW_THREADS
    (void)scratch_ensure_gen(p);
    py_mt_reclaim_lock();
    rec = atomic_load_explicit(&p->reclaimed, memory_order_acquire) != 0;
    py_mt_reclaim_unlock();
    Py_END_ALLOW_THREADS
    return PyBool_FromLong(rec);
}

static PyMethodDef NativeScratch_methods[] = {
    {"__enter__", (PyCFunction)NativeScratch_enter, METH_NOARGS, "Acquire recursive native scratch monitor."},
    {"__exit__", (PyCFunction)(void (*)(void))NativeScratch_exit, METH_FASTCALL, "Release recursive native scratch monitor."},
    {"close", (PyCFunction)NativeScratch_close, METH_NOARGS, "Join workers and free aligned scratch arena."},
    {"finalize", (PyCFunction)NativeScratch_finalize, METH_NOARGS, "Non-blocking finalizer safe for __del__."},
    {"stats", (PyCFunction)NativeScratch_stats, METH_NOARGS, "Return (worker_count, spawn_count, sync_only)."},
    {NULL, NULL, 0, NULL},
};

static PyObject *NativeScratch_is_fork_inherited_get(NativeScratchObject *self, void *closure) {
    (void)closure;
    NativeScratchInner *p = self->inner;
    if (!p) {
        return PyBool_FromLong(0);
    }
    return PyBool_FromLong(p->origin_fork_gen != current_fork_gen());
}

static PyGetSetDef NativeScratch_getset[] = {
    {"is_fork_inherited", (getter)NativeScratch_is_fork_inherited_get, NULL, "True iff created prior to os.fork().", NULL},
    {"max_threads", (getter)NativeScratch_max_threads_get, NULL, "Maximum threads (0 when closed).", NULL},
    {"byte_len", (getter)NativeScratch_byte_len_get, NULL, "Scratch byte length (0 when closed).", NULL},
    {"is_open", (getter)NativeScratch_is_open_get, NULL, "True iff scratch arena is open.", NULL},
    {"is_closed", (getter)NativeScratch_is_closed_get, NULL, "True iff native scratch closure has committed.", NULL},
    {"is_detached", (getter)NativeScratch_is_detached_get, NULL, "True iff scratch pointers were detached for teardown.", NULL},
    {"is_reclaimed", (getter)NativeScratch_is_reclaimed_get, NULL, "True iff workers joined and scratch memory freed.", NULL},
    {NULL, NULL, NULL, NULL, NULL},
};

static PyTypeObject NativeScratchType = {
    PyVarObject_HEAD_INIT(NULL, 0)
    .tp_name = "ocelot._py_mt.NativeScratch",
    .tp_basicsize = sizeof(NativeScratchObject),
    .tp_itemsize = 0,
    .tp_dealloc = (destructor)NativeScratch_dealloc,
    .tp_flags = Py_TPFLAGS_DEFAULT,
    .tp_doc = "Refcounted C-owned aligned MT scratch arena + persistent fork-safe pthread worker pool.",
    .tp_methods = NativeScratch_methods,
    .tp_getset = NativeScratch_getset,
    .tp_new = NativeScratch_new,
};

/* Automatic thread/fiber-exit cleanup for permanently abandoned __enter__() acquisitions [R2-P1-07, R3-P1-08/11] */
static void py_mt_tls_thread_exit(void *raw_ctx) {
    PyMtExecCtx *ctx = (PyMtExecCtx *)raw_ctx;
    if (!ctx) {
        return;
    }
    /* Read owner_id directly from heap ctx rather than _Thread_local during thread teardown! */
    uint64_t me = ctx->owner_id;
    uint64_t cur_gen = current_fork_gen();
    while (ctx->len > 0u) {
        ctx->len -= 1u;
        PyMtAcqEntry e = ctx->items[ctx->len];
        if (!did_tid_survive_forks(me, e.enter_gen, cur_gen)) {
            continue;
        }
        if (e.kind == PY_MT_ACQ_ARENA) {
            NativeArenaInner *in = (NativeArenaInner *)e.inner;
            PyMtOsSync *s = arena_ensure_gen(in);
            DetachedArenaResources d;
            memset(&d, 0, sizeof(d));
            if (s && py_mt_os_lock(s) == 0) {
                if (in->owner_tid == me) {
                    if (in->enter_depth > 0u) in->enter_depth -= 1u;
                    if (in->lock_depth > 0u) in->lock_depth -= 1u;
                    if (in->enter_depth == 0u) {
                        arena_unwind_abandoned_py_mut_locked(in);
                    }
                    if (in->lock_depth == 0u) {
                        in->owner_tid = 0ULL;
                        in->owner_os_tid = 0ULL;
                        d = native_arena_detach_if_ready_locked(in, 1);
                        py_mt_os_broadcast(s);
                    } else if (in->active_ops == 0u) {
                        py_mt_os_broadcast(s);
                    }
                }
                py_mt_os_unlock(s);
            }
            native_arena_finish_reclaim_unlocked(in, d);
            native_arena_inner_release(in, 1u);
        } else if (e.kind == PY_MT_ACQ_SCRATCH) {
            NativeScratchInner *p = (NativeScratchInner *)e.inner;
            PyMtOsSync *s = scratch_ensure_gen(p);
            DetachedScratchResources d;
            memset(&d, 0, sizeof(d));
            if (s && py_mt_os_lock(s) == 0) {
                if (p->owner_tid == me) {
                    if (p->enter_depth > 0u) p->enter_depth -= 1u;
                    if (p->lock_depth > 0u) p->lock_depth -= 1u;
                    if (p->lock_depth == 0u) {
                        p->owner_tid = 0ULL;
                        p->owner_os_tid = 0ULL;
                        d = native_scratch_detach_if_ready_locked(p, 1);
                        py_mt_os_broadcast(s);
                    }
                }
                py_mt_os_unlock(s);
            }
            native_scratch_finish_reclaim_unlocked(p, d);
            native_scratch_inner_release(p, 1u);
        }
    }
    free(ctx->items);
    free(ctx);
}

/* =========================================================================
 * Zero-Alloc Hot-Path C99 ABI Dispatchers (METH_FASTCALL, 0 B tracemalloc)
 * Note: Post-mutation PyErr_CheckSignals() intentionally omitted [Fable N7]!
 * Uses 64-bit int64_t return codes for Windows 32-bit long safety [P2-17]!
 * ========================================================================= */
static PyObject *py_enc_ingest_batch_mt_fast(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs != 7) {
        PyErr_SetString(PyExc_TypeError, "enc_ingest_batch_mt_fast expects 7 arguments");
        return NULL;
    }
    uintptr_t st_fn_addr = 0, mt_fn_addr = 0;
    uint32_t num_threads = 0, allow_need_scratch = 0;
    if (parse_uintptr(args[0], &st_fn_addr) != 0 ||
        parse_uintptr(args[1], &mt_fn_addr) != 0 ||
        parse_u32(args[4], &num_threads) != 0 ||
        parse_u32(args[6], &allow_need_scratch) != 0) {
        return NULL;
    }
    if (!Py_IS_TYPE(args[2], &NativeArenaType)) {
        PyErr_SetString(PyExc_TypeError, "encoder arena must be NativeArena");
        return NULL;
    }
    NativeArenaObject *enc_obj = (NativeArenaObject *)args[2];
    NativeArenaInner *enc = enc_obj->inner;
    NativeScratchInner *scratch = NULL;
    if (args[5] != Py_None) {
        if (!Py_IS_TYPE(args[5], &NativeScratchType)) {
            PyErr_SetString(PyExc_TypeError, "scratch must be NativeScratch or None");
            return NULL;
        }
        scratch = ((NativeScratchObject *)args[5])->inner;
    }

    if (st_fn_addr == 0u || mt_fn_addr == 0u || !enc ||
        atomic_load_explicit(&enc->closed, memory_order_acquire)) {
        return PyLong_FromLongLong((long long)OCELOT_BAD_STATE);
    }
    if (allow_need_scratch == 0u && (!scratch || atomic_load_explicit(&scratch->closed, memory_order_acquire))) {
        return PyLong_FromLongLong((long long)OCELOT_BAD_STATE);
    }

    Py_buffer view;
    const void *ptr = NULL;
    size_t nbytes = 0;
    void *tmp_buf = NULL;
    if (pin_ro_buffer(args[3], &view, &ptr, &nbytes, &tmp_buf) != 0) {
        return NULL;
    }

    ocelot_encoder_ingest_batch_fn_t st_fn = NULL;
    ocelot_encoder_ingest_batch_mt_fn_t mt_fn = NULL;
    memcpy(&st_fn, &st_fn_addr, sizeof(st_fn));
    memcpy(&mt_fn, &mt_fn_addr, sizeof(mt_fn));

    int64_t ret_code = (int64_t)OCELOT_OK;
    Py_BEGIN_ALLOW_THREADS
    if (arena_monitor_acquire(enc, 1, 1) != 0) {
        ret_code = (int64_t)OCELOT_BAD_STATE;
    } else {
        if (atomic_load_explicit(&enc->closed, memory_order_relaxed) ||
            enc->fork_invalidated || enc->poisoned || !enc->handle) {
            ret_code = (int64_t)OCELOT_BAD_STATE;
        } else if (enc->key_bytes == 0u || (nbytes % enc->key_bytes) != 0u) {
            ret_code = (int64_t)OCELOT_INVALID_SIZE;
        } else {
            size_t key_count = nbytes / enc->key_bytes;
            if (allow_need_scratch == 0u && num_threads > 1u) {
                uint32_t req_thr = (key_count >= 2u && key_count < (size_t)num_threads)
                                       ? (uint32_t)key_count
                                       : num_threads;
                size_t aux_chk = (size_t)(req_thr - 1u);
                if (enc->ws_bytes > 0u && aux_chk > SIZE_MAX / enc->ws_bytes) {
                    ret_code = (int64_t)OCELOT_INVALID_SIZE;
                } else if (!scratch || scratch_monitor_acquire(scratch, 1) != 0) {
                    ret_code = (int64_t)OCELOT_BAD_STATE;
                } else {
                    size_t need_chk = enc->ws_bytes * aux_chk;
                    if (atomic_load_explicit(&scratch->closed, memory_order_relaxed) || !scratch->arena_ptr) {
                        ret_code = (int64_t)OCELOT_BAD_STATE;
                    } else if (scratch->arena_bytes < need_chk) {
                        ret_code = (int64_t)OCELOT_BUFFER_TOO_SMALL;
                    } else if (key_count == 0u) {
                        ret_code = (int64_t)OCELOT_OK;
                    } else if (key_count == 1u) {
                        ret_code = (int64_t)st_fn((ocelot_stream_encoder_t *)enc->handle, ptr, key_count);
                        py_mt_maybe_test_pause(PY_MT_PAUSE_IN_MUTATION);
                    } else {
                        ret_code = (int64_t)mt_fn(
                            (ocelot_stream_encoder_t *)enc->handle,
                            ptr,
                            key_count,
                            req_thr,
                            ocelot_py_mt_dispatch,
                            (void *)scratch,
                            scratch->arena_ptr,
                            scratch->arena_bytes
                        );
                    }
                    scratch_monitor_release(scratch, 1);
                }
            } else if (key_count == 0u) {
                ret_code = (int64_t)OCELOT_OK;
            } else if (key_count <= 1u || num_threads <= 1u) {
                ret_code = (int64_t)st_fn((ocelot_stream_encoder_t *)enc->handle, ptr, key_count);
                py_mt_maybe_test_pause(PY_MT_PAUSE_IN_MUTATION);
            } else {
                size_t aux = (size_t)(num_threads - 1u);
                if (enc->ws_bytes > 0u && aux > SIZE_MAX / enc->ws_bytes) {
                    ret_code = (int64_t)OCELOT_INVALID_SIZE;
                } else {
                    size_t need_bytes = enc->ws_bytes * aux;
                    if (!scratch) {
                        ret_code = allow_need_scratch ? -(int64_t)num_threads : (int64_t)OCELOT_BAD_STATE;
                    } else if (scratch_monitor_acquire(scratch, 1) != 0) {
                        ret_code = (int64_t)OCELOT_BAD_STATE;
                    } else {
                        if (atomic_load_explicit(&scratch->closed, memory_order_relaxed) || !scratch->arena_ptr) {
                            ret_code = allow_need_scratch ? -(int64_t)num_threads : (int64_t)OCELOT_BAD_STATE;
                        } else if (allow_need_scratch &&
                                   (scratch->arena_bytes < need_bytes || scratch->max_threads < num_threads)) {
                            ret_code = -(int64_t)num_threads;
                        } else if (scratch->arena_bytes < need_bytes) {
                            ret_code = (int64_t)OCELOT_BUFFER_TOO_SMALL;
                        } else {
                            ret_code = (int64_t)mt_fn(
                                (ocelot_stream_encoder_t *)enc->handle,
                                ptr,
                                key_count,
                                num_threads,
                                ocelot_py_mt_dispatch,
                                (void *)scratch,
                                scratch->arena_ptr,
                                scratch->arena_bytes
                            );
                        }
                        scratch_monitor_release(scratch, 1);
                    }
                }
            }
        }
        arena_monitor_release(enc, 1, 1);
    }
    Py_END_ALLOW_THREADS

    unpin_ro_buffer(&view, tmp_buf);
    return PyLong_FromLongLong((long long)ret_code);
}

static PyObject *py_enc_ingest_batch_fast(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs != 3) {
        PyErr_SetString(PyExc_TypeError, "enc_ingest_batch_fast expects 3 arguments");
        return NULL;
    }
    uintptr_t fn_addr = 0;
    if (parse_uintptr(args[0], &fn_addr) != 0) {
        return NULL;
    }
    if (!Py_IS_TYPE(args[1], &NativeArenaType)) {
        PyErr_SetString(PyExc_TypeError, "encoder arena must be NativeArena");
        return NULL;
    }
    NativeArenaInner *enc = ((NativeArenaObject *)args[1])->inner;
    if (fn_addr == 0u || !enc || atomic_load_explicit(&enc->closed, memory_order_acquire)) {
        return PyLong_FromLongLong((long long)OCELOT_BAD_STATE);
    }

    Py_buffer view;
    const void *ptr = NULL;
    size_t nbytes = 0;
    void *tmp_buf = NULL;
    if (pin_ro_buffer(args[2], &view, &ptr, &nbytes, &tmp_buf) != 0) {
        return NULL;
    }

    ocelot_encoder_ingest_batch_fn_t fn = NULL;
    memcpy(&fn, &fn_addr, sizeof(fn));

    int64_t ret_code = (int64_t)OCELOT_OK;
    Py_BEGIN_ALLOW_THREADS
    if (arena_monitor_acquire(enc, 1, 1) != 0) {
        ret_code = (int64_t)OCELOT_BAD_STATE;
    } else {
        if (atomic_load_explicit(&enc->closed, memory_order_relaxed) ||
            enc->fork_invalidated || enc->poisoned || !enc->handle) {
            ret_code = (int64_t)OCELOT_BAD_STATE;
        } else if (enc->key_bytes == 0u || (nbytes % enc->key_bytes) != 0u) {
            ret_code = (int64_t)OCELOT_INVALID_SIZE;
        } else {
            size_t key_count = nbytes / enc->key_bytes;
            if (key_count > 0u) {
                ret_code = (int64_t)fn((ocelot_stream_encoder_t *)enc->handle, ptr, key_count);
                py_mt_maybe_test_pause(PY_MT_PAUSE_IN_MUTATION);
            }
        }
        arena_monitor_release(enc, 1, 1);
    }
    Py_END_ALLOW_THREADS

    unpin_ro_buffer(&view, tmp_buf);
    return PyLong_FromLongLong((long long)ret_code);
}

static PyObject *py_enc_key_op_fast(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs != 3) {
        PyErr_SetString(PyExc_TypeError, "enc_key_op_fast expects 3 arguments");
        return NULL;
    }
    uintptr_t fn_addr = 0;
    if (parse_uintptr(args[0], &fn_addr) != 0) {
        return NULL;
    }
    if (!Py_IS_TYPE(args[1], &NativeArenaType)) {
        PyErr_SetString(PyExc_TypeError, "encoder arena must be NativeArena");
        return NULL;
    }
    NativeArenaInner *enc = ((NativeArenaObject *)args[1])->inner;
    if (fn_addr == 0u || !enc || atomic_load_explicit(&enc->closed, memory_order_acquire)) {
        return PyLong_FromLongLong((long long)OCELOT_BAD_STATE);
    }

    Py_buffer view;
    const void *ptr = NULL;
    size_t nbytes = 0;
    void *tmp_buf = NULL;
    if (pin_ro_buffer(args[2], &view, &ptr, &nbytes, &tmp_buf) != 0) {
        return NULL;
    }

    ocelot_encoder_add_key_fn_t fn = NULL;
    memcpy(&fn, &fn_addr, sizeof(fn));

    int64_t ret_code = (int64_t)OCELOT_OK;
    Py_BEGIN_ALLOW_THREADS
    if (arena_monitor_acquire(enc, 1, 1) != 0) {
        ret_code = (int64_t)OCELOT_BAD_STATE;
    } else {
        if (atomic_load_explicit(&enc->closed, memory_order_relaxed) ||
            enc->fork_invalidated || enc->poisoned || !enc->handle) {
            ret_code = (int64_t)OCELOT_BAD_STATE;
        } else if (enc->key_bytes == 0u || nbytes != enc->key_bytes || !ptr) {
            ret_code = (int64_t)OCELOT_INVALID_SIZE;
        } else {
            ret_code = (int64_t)fn((ocelot_stream_encoder_t *)enc->handle, ptr);
            py_mt_maybe_test_pause(PY_MT_PAUSE_IN_MUTATION);
        }
        arena_monitor_release(enc, 1, 1);
    }
    Py_END_ALLOW_THREADS

    unpin_ro_buffer(&view, tmp_buf);
    return PyLong_FromLongLong((long long)ret_code);
}

static PyObject *py_dec_ingest_local_batch_fast(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs != 3) {
        PyErr_SetString(PyExc_TypeError, "dec_ingest_local_batch_fast expects 3 arguments");
        return NULL;
    }
    uintptr_t fn_addr = 0;
    if (parse_uintptr(args[0], &fn_addr) != 0) {
        return NULL;
    }
    if (!Py_IS_TYPE(args[1], &NativeArenaType)) {
        PyErr_SetString(PyExc_TypeError, "decoder arena must be NativeArena");
        return NULL;
    }
    NativeArenaInner *dec = ((NativeArenaObject *)args[1])->inner;
    if (fn_addr == 0u || !dec || atomic_load_explicit(&dec->closed, memory_order_acquire)) {
        return PyLong_FromLongLong((long long)OCELOT_BAD_STATE);
    }

    Py_buffer view;
    const void *ptr = NULL;
    size_t nbytes = 0;
    void *tmp_buf = NULL;
    if (pin_ro_buffer(args[2], &view, &ptr, &nbytes, &tmp_buf) != 0) {
        return NULL;
    }

    ocelot_decoder_ingest_local_batch_fn_t fn = NULL;
    memcpy(&fn, &fn_addr, sizeof(fn));

    int64_t ret_code = (int64_t)OCELOT_OK;
    Py_BEGIN_ALLOW_THREADS
    if (arena_monitor_acquire(dec, 1, 1) != 0) {
        ret_code = (int64_t)OCELOT_BAD_STATE;
    } else {
        if (atomic_load_explicit(&dec->closed, memory_order_relaxed) ||
            dec->fork_invalidated || dec->poisoned || !dec->handle) {
            ret_code = (int64_t)OCELOT_BAD_STATE;
        } else if (dec->key_bytes == 0u || (nbytes % dec->key_bytes) != 0u) {
            ret_code = (int64_t)OCELOT_INVALID_SIZE;
        } else {
            size_t key_count = nbytes / dec->key_bytes;
            /* Always delegate key_count == 0 to C so peel_started / reconciled returns BAD_STATE (R4-P2-10) */
            ret_code = (int64_t)fn((ocelot_stream_decoder_t *)dec->handle, key_count > 0u ? ptr : NULL, key_count);
            if (key_count > 0u) {
                py_mt_maybe_test_pause(PY_MT_PAUSE_IN_MUTATION);
            }
        }
        arena_monitor_release(dec, 1, 1);
    }
    Py_END_ALLOW_THREADS

    unpin_ro_buffer(&view, tmp_buf);
    return PyLong_FromLongLong((long long)ret_code);
}


static int sync_obj_may_invoke_py_buffer_cb(PyObject *obj) {
    if (!obj || obj == Py_None) {
        return 0;
    }
    if (PyBytes_CheckExact(obj) || PyByteArray_CheckExact(obj)) {
        return 0;
    }
    if (Py_IS_TYPE(obj, &PyMemoryView_Type)) {
        PyObject *base = PyMemoryView_GET_BASE(obj);
        if (!base || PyBytes_CheckExact(base) || PyByteArray_CheckExact(base)) {
            return 0;
        }
    }
    return 1;
}

static int sync_op_has_immediate_conflict(NativeArenaInner *in, uint64_t me, uint64_t cur_os_tid, uint32_t caller_cb_depth) {
    PyMtOsSync *s = arena_ensure_gen(in);
    if (!s || py_mt_os_lock(s) != 0) {
        return 1;
    }
    int conflict = 0;
    if (atomic_load_explicit(&in->closed, memory_order_relaxed) ||
        in->origin_fork_gen != current_fork_gen()) {
        conflict = 1;
    } else if (in->sync_op_active) {
        if (in->sync_op_tid == me || in->sync_cb_active || caller_cb_depth > 0u ||
            (in->sync_op_os_tid != 0ULL && in->sync_op_os_tid == cur_os_tid)) {
            conflict = 1;
        }
    } else if (in->lock_depth > 0u && in->owner_tid != me) {
        /* R3-SC-P1-02: Never inspect mutable reset/poisoned/handle fields while a foreign monitor owner holds lock_depth > 0! */
        if (caller_cb_depth > 0u ||
            (in->owner_os_tid != 0ULL && in->owner_os_tid == cur_os_tid)) {
            conflict = 1;
        }
    } else if (in->reset_active || in->reset_publishing) {
        if (caller_cb_depth > 0u || in->owner_tid == me || in->reset_owner_tid == me) {
            conflict = 1;
        }
    } else if (in->fork_invalidated || in->poisoned || !in->handle) {
        conflict = 1;
    }
    py_mt_os_unlock(s);
    return conflict;
}

/* Reserve exclusive sync-operation ownership under the short native mutex BEFORE invoking any
 * Python buffer callbacks, resolving foreign monitor ownership before inspecting mutable reset
 * state while rejecting conflicting callback/reentrant operations immediately [R2-SC1-P1-01..02, R3-SC-P1-02]. */
static int sync_op_reserve(NativeArenaInner *in, int is_mut, int has_cb) {
    if (!in || atomic_load_explicit(&in->closed, memory_order_acquire) ||
        in->origin_fork_gen != current_fork_gen()) {
        return -1;
    }
    uint64_t me = py_mt_tid();
    if (me == 0ULL) {
        return -1;
    }
    uint64_t cur_os_tid = py_mt_os_tid();
    uint32_t caller_cb_depth = py_mt_sync_cb_depth();
    int ok = -1;

    Py_BEGIN_ALLOW_THREADS
    PyMtOsSync *s = arena_ensure_gen(in);
    if (s && py_mt_os_lock(s) == 0) {
        for (;;) {
            if (atomic_load_explicit(&in->closed, memory_order_relaxed) ||
                in->origin_fork_gen != current_fork_gen()) {
                break;
            }
            if (in->sync_op_active) {
                if (in->sync_op_tid == me || in->sync_cb_active || caller_cb_depth > 0u ||
                    (in->sync_op_os_tid != 0ULL && in->sync_op_os_tid == cur_os_tid)) {
                    break;
                }
                py_mt_os_wait(s);
                continue;
            }
            if (in->lock_depth > 0u && in->owner_tid != me) {
                if (caller_cb_depth > 0u ||
                    (in->owner_os_tid != 0ULL && in->owner_os_tid == cur_os_tid)) {
                    break;
                }
                py_mt_os_wait(s);
                continue;
            }
            if (in->reset_active || in->reset_publishing) {
                if (caller_cb_depth > 0u || in->owner_tid == me || in->reset_owner_tid == me) {
                    break;
                }
                py_mt_os_wait(s);
                continue;
            }
            if (in->fork_invalidated || in->poisoned || !in->handle) {
                break;
            }
            in->sync_op_active = 1;
            in->sync_cb_active = has_cb ? 1 : 0;
            in->sync_op_tid = me;
            in->sync_op_os_tid = cur_os_tid;
            in->active_ops += 1u;
            if (is_mut) {
                in->in_flight_mut += 1u;
            }
            if (has_cb) {
                py_mt_os_broadcast(s);
            }
            ok = 0;
            break;
        }
        py_mt_os_unlock(s);
    }
    Py_END_ALLOW_THREADS

    if (ok == 0 && has_cb) {
        py_mt_sync_cb_push(1);
    }
    return ok;
}

static void sync_op_leave_cb(NativeArenaInner *in, int has_cb) {
    if (!has_cb) {
        return;
    }
    py_mt_sync_cb_pop(1);
    PyMtOsSync *s = arena_ensure_gen(in);
    if (s && py_mt_os_lock(s) == 0) {
        in->sync_cb_active = 0;
        py_mt_os_unlock(s);
    }
}

static void sync_op_enter_cb(NativeArenaInner *in, int has_cb) {
    if (!has_cb) {
        return;
    }
    py_mt_sync_cb_push(1);
    PyMtOsSync *s = arena_ensure_gen(in);
    if (s && py_mt_os_lock(s) == 0) {
        in->sync_cb_active = 1;
        py_mt_os_broadcast(s);
        py_mt_os_unlock(s);
    }
}

static void sync_op_unreserve(NativeArenaInner *in, int is_mut, int has_cb) {
    if (has_cb) {
        py_mt_sync_cb_pop(1);
    }
    DetachedArenaResources d;
    memset(&d, 0, sizeof(d));
    PyMtOsSync *s = arena_ensure_gen(in);
    if (s && py_mt_os_lock(s) == 0) {
        in->sync_cb_active = 0;
        in->sync_op_active = 0;
        in->sync_op_tid = 0ULL;
        in->sync_op_os_tid = 0ULL;
        if (is_mut && in->in_flight_mut > 0u) {
            in->in_flight_mut -= 1u;
        }
        if (in->active_ops > 0u) {
            in->active_ops -= 1u;
        }
        if (in->lock_depth == 0u && in->active_ops == 0u) {
            d = native_arena_detach_if_ready_locked(in, 1);
        }
        py_mt_os_broadcast(s);
        py_mt_os_unlock(s);
    }
    if (d.valid) {
        Py_BEGIN_ALLOW_THREADS
        native_arena_finish_reclaim_unlocked(in, d);
        Py_END_ALLOW_THREADS
    }
}

static PyObject *py_sync_enc_ingest_batch_fast(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs != 3) {
        PyErr_SetString(PyExc_TypeError, "sync_enc_ingest_batch_fast expects 3 arguments");
        return NULL;
    }
    uintptr_t fn_addr = 0;
    if (parse_uintptr(args[0], &fn_addr) != 0) {
        return NULL;
    }
    if (!Py_IS_TYPE(args[1], &NativeArenaType)) {
        PyErr_SetString(PyExc_TypeError, "encoder arena must be NativeArena");
        return NULL;
    }
    NativeArenaInner *enc = ((NativeArenaObject *)args[1])->inner;
    int has_cb = sync_obj_may_invoke_py_buffer_cb(args[2]);
    if (fn_addr == 0u || sync_op_reserve(enc, 1, has_cb) != 0) {
        return PyLong_FromLongLong((long long)OCELOT_BAD_STATE);
    }

    Py_buffer view;
    const void *ptr = NULL;
    size_t nbytes = 0;
    if (pin_ro_buffer_contig(args[2], &view, &ptr, &nbytes) != 0) {
        sync_op_unreserve(enc, 1, has_cb);
        return NULL;
    }
    sync_op_leave_cb(enc, has_cb);

    ocelot_sync_encoder_ingest_batch_fn_t fn = NULL;
    memcpy(&fn, &fn_addr, sizeof(fn));

    int64_t ret_code = (int64_t)OCELOT_OK;
    Py_BEGIN_ALLOW_THREADS
    if (atomic_load_explicit(&enc->closed, memory_order_relaxed) ||
        enc->fork_invalidated || enc->poisoned || !enc->handle ||
        enc->origin_fork_gen != current_fork_gen()) {
        ret_code = (int64_t)OCELOT_BAD_STATE;
    } else if (enc->key_bytes == 0u || (nbytes % enc->key_bytes) != 0u) {
        ret_code = (int64_t)OCELOT_INVALID_SIZE;
    } else {
        size_t key_count = nbytes / enc->key_bytes;
        ret_code = (int64_t)fn((ocelot_sync_encoder_t *)enc->handle, key_count > 0u ? ptr : NULL, key_count);
        if (key_count > 0u) {
            py_mt_maybe_test_pause(PY_MT_PAUSE_IN_MUTATION);
        }
    }
    Py_END_ALLOW_THREADS

    sync_op_enter_cb(enc, has_cb);
    PyBuffer_Release(&view);
    sync_op_unreserve(enc, 1, has_cb);
    return PyLong_FromLongLong((long long)ret_code);
}

static PyObject *py_sync_enc_ingest_batch_mt_fast(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs != 8) {
        PyErr_SetString(PyExc_TypeError, "sync_enc_ingest_batch_mt_fast expects 8 arguments");
        return NULL;
    }
    uintptr_t st_fn_addr = 0, mt_fn_addr = 0, bytes_fn_addr = 0;
    uint32_t num_threads = 0, allow_need_scratch = 0;
    if (parse_uintptr(args[0], &st_fn_addr) != 0 ||
        parse_uintptr(args[1], &mt_fn_addr) != 0 ||
        parse_uintptr(args[2], &bytes_fn_addr) != 0 ||
        parse_u32(args[5], &num_threads) != 0 ||
        parse_u32(args[7], &allow_need_scratch) != 0) {
        return NULL;
    }
    if (!Py_IS_TYPE(args[3], &NativeArenaType)) {
        PyErr_SetString(PyExc_TypeError, "encoder arena must be NativeArena");
        return NULL;
    }
    NativeScratchInner *scratch = NULL;
    if (args[6] != Py_None) {
        if (!Py_IS_TYPE(args[6], &NativeScratchType)) {
            PyErr_SetString(PyExc_TypeError, "scratch must be NativeScratch or None");
            return NULL;
        }
        scratch = ((NativeScratchObject *)args[6])->inner;
    }
    if (num_threads == 0u || num_threads > OCELOT_SYNC_MAX_THREADS) {
        return PyLong_FromLongLong((long long)OCELOT_INVALID_INPUT);
    }
    NativeArenaInner *enc = ((NativeArenaObject *)args[3])->inner;
    if (st_fn_addr == 0u || mt_fn_addr == 0u || bytes_fn_addr == 0u) {
        return PyLong_FromLongLong((long long)OCELOT_BAD_STATE);
    }
    if (allow_need_scratch == 0u &&
        (!scratch || atomic_load_explicit(&scratch->closed, memory_order_acquire) ||
         scratch->origin_fork_gen != current_fork_gen())) {
        return PyLong_FromLongLong((long long)OCELOT_BAD_STATE);
    }
    int has_cb = sync_obj_may_invoke_py_buffer_cb(args[4]);
    if (sync_op_reserve(enc, 1, has_cb) != 0) {
        return PyLong_FromLongLong((long long)OCELOT_BAD_STATE);
    }

    Py_buffer view;
    const void *ptr = NULL;
    size_t nbytes = 0;
    if (pin_ro_buffer_contig(args[4], &view, &ptr, &nbytes) != 0) {
        sync_op_unreserve(enc, 1, has_cb);
        return NULL;
    }
    sync_op_leave_cb(enc, has_cb);

    ocelot_sync_encoder_ingest_batch_fn_t st_fn = NULL;
    ocelot_sync_encoder_ingest_batch_mt_fn_t mt_fn = NULL;
    ocelot_sync_encoder_mt_scratch_bytes_fn_t bytes_fn = NULL;
    memcpy(&st_fn, &st_fn_addr, sizeof(st_fn));
    memcpy(&mt_fn, &mt_fn_addr, sizeof(mt_fn));
    memcpy(&bytes_fn, &bytes_fn_addr, sizeof(bytes_fn));

    int64_t ret_code = (int64_t)OCELOT_OK;
    Py_BEGIN_ALLOW_THREADS
    if (atomic_load_explicit(&enc->closed, memory_order_relaxed) ||
        enc->fork_invalidated || enc->poisoned || !enc->handle || !enc->has_sync_cfg ||
        enc->origin_fork_gen != current_fork_gen()) {
        ret_code = (int64_t)OCELOT_BAD_STATE;
    } else if (enc->key_bytes == 0u || (nbytes % enc->key_bytes) != 0u) {
        ret_code = (int64_t)OCELOT_INVALID_SIZE;
    } else {
        size_t key_count = nbytes / enc->key_bytes;
        if (allow_need_scratch == 0u && num_threads > 1u) {
            uint32_t req_thr = (key_count >= 2u && key_count < (size_t)num_threads)
                                   ? (uint32_t)key_count
                                   : num_threads;
            size_t need_bytes = 0u;
            ocelot_status_t bst = bytes_fn(&enc->sync_cfg, req_thr, &need_bytes);
            if (bst != OCELOT_OK) {
                ret_code = (int64_t)bst;
            } else if (!scratch || scratch->origin_fork_gen != current_fork_gen() ||
                       scratch_monitor_acquire(scratch, 1) != 0) {
                ret_code = (int64_t)OCELOT_BAD_STATE;
            } else {
                if (atomic_load_explicit(&scratch->closed, memory_order_relaxed) || !scratch->arena_ptr ||
                    scratch->origin_fork_gen != current_fork_gen()) {
                    ret_code = (int64_t)OCELOT_BAD_STATE;
                } else if (scratch->arena_bytes < need_bytes || scratch->max_threads < req_thr) {
                    ret_code = (int64_t)OCELOT_BUFFER_TOO_SMALL;
                } else if (key_count == 0u) {
                    ret_code = (int64_t)st_fn((ocelot_sync_encoder_t *)enc->handle, NULL, 0u);
                } else if (key_count == 1u) {
                    ret_code = (int64_t)st_fn((ocelot_sync_encoder_t *)enc->handle, ptr, 1u);
                    py_mt_maybe_test_pause(PY_MT_PAUSE_IN_MUTATION);
                } else {
                    ret_code = (int64_t)mt_fn(
                        (ocelot_sync_encoder_t *)enc->handle,
                        ptr,
                        key_count,
                        req_thr,
                        ocelot_py_mt_dispatch,
                        (void *)scratch,
                        scratch->arena_ptr,
                        scratch->arena_bytes
                    );
                }
                scratch_monitor_release(scratch, 1);
            }
        } else if (key_count == 0u) {
            ret_code = (int64_t)st_fn((ocelot_sync_encoder_t *)enc->handle, NULL, 0u);
        } else if (key_count <= 1u || num_threads <= 1u) {
            ret_code = (int64_t)st_fn((ocelot_sync_encoder_t *)enc->handle, ptr, key_count);
            py_mt_maybe_test_pause(PY_MT_PAUSE_IN_MUTATION);
        } else {
            uint32_t eff_thr = (key_count < (size_t)num_threads) ? (uint32_t)key_count : num_threads;
            size_t need_bytes = 0u;
            ocelot_status_t bst = bytes_fn(&enc->sync_cfg, eff_thr, &need_bytes);
            if (bst != OCELOT_OK) {
                ret_code = (int64_t)bst;
            } else if (!scratch || scratch->origin_fork_gen != current_fork_gen()) {
                ret_code = allow_need_scratch ? -(int64_t)eff_thr : (int64_t)OCELOT_BAD_STATE;
            } else if (scratch_monitor_acquire(scratch, 1) != 0) {
                ret_code = (int64_t)OCELOT_BAD_STATE;
            } else {
                if (atomic_load_explicit(&scratch->closed, memory_order_relaxed) || !scratch->arena_ptr ||
                    scratch->origin_fork_gen != current_fork_gen()) {
                    ret_code = allow_need_scratch ? -(int64_t)eff_thr : (int64_t)OCELOT_BAD_STATE;
                } else if (allow_need_scratch &&
                           (scratch->arena_bytes < need_bytes || scratch->max_threads < eff_thr)) {
                    ret_code = -(int64_t)eff_thr;
                } else if (scratch->arena_bytes < need_bytes || scratch->max_threads < eff_thr) {
                    ret_code = (int64_t)OCELOT_BUFFER_TOO_SMALL;
                } else {
                    ret_code = (int64_t)mt_fn(
                        (ocelot_sync_encoder_t *)enc->handle,
                        ptr,
                        key_count,
                        eff_thr,
                        ocelot_py_mt_dispatch,
                        (void *)scratch,
                        scratch->arena_ptr,
                        scratch->arena_bytes
                    );
                }
                scratch_monitor_release(scratch, 1);
            }
        }
    }
    Py_END_ALLOW_THREADS

    sync_op_enter_cb(enc, has_cb);
    PyBuffer_Release(&view);
    sync_op_unreserve(enc, 1, has_cb);
    return PyLong_FromLongLong((long long)ret_code);
}

static PyObject *py_sync_dec_ingest_local_batch_fast(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs != 3) {
        PyErr_SetString(PyExc_TypeError, "sync_dec_ingest_local_batch_fast expects 3 arguments");
        return NULL;
    }
    uintptr_t fn_addr = 0;
    if (parse_uintptr(args[0], &fn_addr) != 0) {
        return NULL;
    }
    if (!Py_IS_TYPE(args[1], &NativeArenaType)) {
        PyErr_SetString(PyExc_TypeError, "decoder arena must be NativeArena");
        return NULL;
    }
    NativeArenaInner *dec = ((NativeArenaObject *)args[1])->inner;
    int has_cb = sync_obj_may_invoke_py_buffer_cb(args[2]);
    if (fn_addr == 0u || sync_op_reserve(dec, 1, has_cb) != 0) {
        return PyLong_FromLongLong((long long)OCELOT_BAD_STATE);
    }

    Py_buffer view;
    const void *ptr = NULL;
    size_t nbytes = 0;
    if (pin_ro_buffer_contig(args[2], &view, &ptr, &nbytes) != 0) {
        sync_op_unreserve(dec, 1, has_cb);
        return NULL;
    }
    sync_op_leave_cb(dec, has_cb);

    ocelot_sync_decoder_ingest_local_batch_fn_t fn = NULL;
    memcpy(&fn, &fn_addr, sizeof(fn));

    int64_t ret_code = (int64_t)OCELOT_OK;
    Py_BEGIN_ALLOW_THREADS
    if (atomic_load_explicit(&dec->closed, memory_order_relaxed) ||
        dec->fork_invalidated || dec->poisoned || !dec->handle ||
        dec->origin_fork_gen != current_fork_gen()) {
        ret_code = (int64_t)OCELOT_BAD_STATE;
    } else if (dec->key_bytes == 0u || (nbytes % dec->key_bytes) != 0u) {
        ret_code = (int64_t)OCELOT_INVALID_SIZE;
    } else {
        size_t key_count = nbytes / dec->key_bytes;
        ret_code = (int64_t)fn((ocelot_sync_decoder_t *)dec->handle, key_count > 0u ? ptr : NULL, key_count);
        if (key_count > 0u) {
            py_mt_maybe_test_pause(PY_MT_PAUSE_IN_MUTATION);
        }
    }
    Py_END_ALLOW_THREADS

    sync_op_enter_cb(dec, has_cb);
    PyBuffer_Release(&view);
    sync_op_unreserve(dec, 1, has_cb);
    return PyLong_FromLongLong((long long)ret_code);
}

static PyObject *py_dec_ingest_local_batch_mt_fast(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs != 7) {
        PyErr_SetString(PyExc_TypeError, "dec_ingest_local_batch_mt_fast expects 7 arguments");
        return NULL;
    }
    uintptr_t st_fn_addr = 0, mt_fn_addr = 0;
    uint32_t num_threads = 0, allow_need_scratch = 0;
    if (parse_uintptr(args[0], &st_fn_addr) != 0 ||
        parse_uintptr(args[1], &mt_fn_addr) != 0 ||
        parse_u32(args[4], &num_threads) != 0 ||
        parse_u32(args[6], &allow_need_scratch) != 0) {
        return NULL;
    }
    if (!Py_IS_TYPE(args[2], &NativeArenaType)) {
        PyErr_SetString(PyExc_TypeError, "decoder arena must be NativeArena");
        return NULL;
    }
    NativeArenaInner *dec = ((NativeArenaObject *)args[2])->inner;
    NativeScratchInner *scratch = NULL;
    if (args[5] != Py_None) {
        if (!Py_IS_TYPE(args[5], &NativeScratchType)) {
            PyErr_SetString(PyExc_TypeError, "scratch must be NativeScratch or None");
            return NULL;
        }
        scratch = ((NativeScratchObject *)args[5])->inner;
    }
    if (st_fn_addr == 0u || mt_fn_addr == 0u || !dec ||
        atomic_load_explicit(&dec->closed, memory_order_acquire)) {
        return PyLong_FromLongLong((long long)OCELOT_BAD_STATE);
    }
    if (allow_need_scratch == 0u && (!scratch || atomic_load_explicit(&scratch->closed, memory_order_acquire))) {
        return PyLong_FromLongLong((long long)OCELOT_BAD_STATE);
    }

    Py_buffer view;
    const void *ptr = NULL;
    size_t nbytes = 0;
    void *tmp_buf = NULL;
    if (pin_ro_buffer(args[3], &view, &ptr, &nbytes, &tmp_buf) != 0) {
        return NULL;
    }

    ocelot_decoder_ingest_local_batch_fn_t st_fn = NULL;
    ocelot_decoder_ingest_local_batch_mt_fn_t mt_fn = NULL;
    memcpy(&st_fn, &st_fn_addr, sizeof(st_fn));
    memcpy(&mt_fn, &mt_fn_addr, sizeof(mt_fn));

    int64_t ret_code = (int64_t)OCELOT_OK;
    Py_BEGIN_ALLOW_THREADS
    if (arena_monitor_acquire(dec, 1, 1) != 0) {
        ret_code = (int64_t)OCELOT_BAD_STATE;
    } else {
        if (atomic_load_explicit(&dec->closed, memory_order_relaxed) ||
            dec->fork_invalidated || dec->poisoned || !dec->handle) {
            ret_code = (int64_t)OCELOT_BAD_STATE;
        } else if (dec->key_bytes == 0u || (nbytes % dec->key_bytes) != 0u) {
            ret_code = (int64_t)OCELOT_INVALID_SIZE;
        } else {
            /* Check native peel_started / reconciled state FIRST, then stateless max_keys == 0, then num_threads (R4-P2-10) */
            ocelot_status_t pre_st = st_fn((ocelot_stream_decoder_t *)dec->handle, NULL, 0u);
            if (pre_st != OCELOT_OK) {
                ret_code = (int64_t)pre_st;
            } else if (dec->ws_bytes == 0u) {
                ret_code = (int64_t)OCELOT_INVALID_INPUT;
            } else if (num_threads == 0u) {
                ret_code = (int64_t)OCELOT_INVALID_SIZE;
            } else {
            size_t unit_bytes = dec->ws_bytes;
            size_t key_count = nbytes / dec->key_bytes;
            if (allow_need_scratch == 0u) {
                if (!scratch || scratch_monitor_acquire(scratch, 1) != 0) {
                    ret_code = (int64_t)OCELOT_BAD_STATE;
                } else {
                    uint32_t req_thr = (key_count >= 2u && key_count < (size_t)num_threads)
                                           ? (uint32_t)key_count
                                           : num_threads;
                    size_t aux = (req_thr > 1u) ? (size_t)(req_thr - 1u) : 0u;
                    if (atomic_load_explicit(&scratch->closed, memory_order_relaxed) ||
                        (scratch->arena_bytes > 0u && !scratch->arena_ptr)) {
                        ret_code = (int64_t)OCELOT_BAD_STATE;
                    } else if (unit_bytes > 0u && aux > SIZE_MAX / unit_bytes) {
                        ret_code = (int64_t)OCELOT_INVALID_SIZE;
                    } else if (num_threads > 1u && (scratch->arena_bytes < unit_bytes * aux || scratch->max_threads < req_thr)) {
                        /* R5-P2-12: Explicit receiver WithScratch enforces both byte and worker-thread capacity */
                        ret_code = (int64_t)OCELOT_BUFFER_TOO_SMALL;
                    } else if (key_count <= 1u || num_threads <= 1u) {
                        ret_code = (int64_t)st_fn((ocelot_stream_decoder_t *)dec->handle, key_count > 0u ? ptr : NULL, key_count);
                    } else {
                        ret_code = (int64_t)mt_fn(
                            (ocelot_stream_decoder_t *)dec->handle,
                            ptr,
                            key_count,
                            req_thr,
                            ocelot_py_mt_dispatch,
                            (void *)scratch,
                            scratch->arena_ptr,
                            scratch->arena_bytes
                        );
                    }
                    scratch_monitor_release(scratch, 1);
                }
            } else if (num_threads <= 1u || key_count < 131072u) {
                ret_code = (int64_t)st_fn((ocelot_stream_decoder_t *)dec->handle, key_count > 0u ? ptr : NULL, key_count);
                if (key_count > 0u) {
                    py_mt_maybe_test_pause(PY_MT_PAUSE_IN_MUTATION);
                }
            } else {
                uint32_t eff_thr = (key_count < (size_t)num_threads) ? (uint32_t)key_count : num_threads;
                size_t aux = (size_t)(eff_thr - 1u);
                if (unit_bytes > 0u && aux > SIZE_MAX / unit_bytes) {
                    ret_code = (int64_t)OCELOT_INVALID_SIZE;
                } else {
                    size_t need_bytes = unit_bytes * aux;
                    if (!scratch) {
                        ret_code = -(int64_t)eff_thr;
                    } else if (scratch_monitor_acquire(scratch, 1) != 0) {
                        ret_code = -(int64_t)eff_thr;
                    } else {
                        if (atomic_load_explicit(&scratch->closed, memory_order_relaxed) || !scratch->arena_ptr ||
                            scratch->arena_bytes < need_bytes || scratch->max_threads < eff_thr) {
                            ret_code = -(int64_t)eff_thr;
                        } else {
                            ret_code = (int64_t)mt_fn(
                                (ocelot_stream_decoder_t *)dec->handle,
                                ptr,
                                key_count,
                                eff_thr,
                                ocelot_py_mt_dispatch,
                                (void *)scratch,
                                scratch->arena_ptr,
                                scratch->arena_bytes
                            );
                        }
                        scratch_monitor_release(scratch, 1);
                    }
                }
            }
            }
        }
        arena_monitor_release(dec, 1, 1);
    }
    Py_END_ALLOW_THREADS

    unpin_ro_buffer(&view, tmp_buf);
    return PyLong_FromLongLong((long long)ret_code);
}

static PyObject *py_dec_ingest_remote_frame_fast(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs != 3) {
        PyErr_SetString(PyExc_TypeError, "dec_ingest_remote_frame_fast expects 3 arguments");
        return NULL;
    }
    uintptr_t fn_addr = 0;
    if (parse_uintptr(args[0], &fn_addr) != 0) {
        return NULL;
    }
    if (!Py_IS_TYPE(args[1], &NativeArenaType)) {
        PyErr_SetString(PyExc_TypeError, "decoder arena must be NativeArena");
        return NULL;
    }
    NativeArenaInner *dec = ((NativeArenaObject *)args[1])->inner;
    if (fn_addr == 0u || !dec || atomic_load_explicit(&dec->closed, memory_order_acquire)) {
        return PyLong_FromLongLong((long long)OCELOT_BAD_STATE);
    }

    Py_buffer view;
    const void *ptr = NULL;
    size_t nbytes = 0;
    void *tmp_buf = NULL;
    if (pin_ro_buffer(args[2], &view, &ptr, &nbytes, &tmp_buf) != 0) {
        return NULL;
    }

    ocelot_decoder_ingest_remote_frame_fn_t fn = NULL;
    memcpy(&fn, &fn_addr, sizeof(fn));

    int64_t ret_code = (int64_t)OCELOT_OK;
    Py_BEGIN_ALLOW_THREADS
    if (arena_monitor_acquire(dec, 1, 1) != 0) {
        ret_code = (int64_t)OCELOT_BAD_STATE;
    } else {
        if (atomic_load_explicit(&dec->closed, memory_order_relaxed) ||
            dec->fork_invalidated || dec->poisoned || !dec->handle) {
            ret_code = (int64_t)OCELOT_BAD_STATE;
        } else if (nbytes == 0u || !ptr) {
            ret_code = (int64_t)OCELOT_INCOMPLETE;
        } else {
            ret_code = (int64_t)fn((ocelot_stream_decoder_t *)dec->handle, ptr, nbytes);
            py_mt_maybe_test_pause(PY_MT_PAUSE_IN_MUTATION);
        }
        arena_monitor_release(dec, 1, 1);
    }
    Py_END_ALLOW_THREADS

    unpin_ro_buffer(&view, tmp_buf);
    return PyLong_FromLongLong((long long)ret_code);
}

static PyObject *py_wire_header_decode_fast(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs != 3) {
        PyErr_SetString(PyExc_TypeError, "wire_header_decode_fast expects 3 arguments");
        return NULL;
    }
    uintptr_t fn_addr = 0, hdr_out_addr = 0;
    if (parse_uintptr(args[0], &fn_addr) != 0 || parse_uintptr(args[2], &hdr_out_addr) != 0) {
        return NULL;
    }
    if (fn_addr == 0u || hdr_out_addr == 0u) {
        PyErr_SetString(PyExc_ValueError, "null pointer passed to wire_header_decode_fast");
        return NULL;
    }

    Py_buffer view;
    const void *ptr = NULL;
    size_t nbytes = 0;
    void *tmp_buf = NULL;
    if (pin_ro_buffer(args[1], &view, &ptr, &nbytes, &tmp_buf) != 0) {
        return NULL;
    }

    ocelot_wire_header_decode_fn_t fn = NULL;
    memcpy(&fn, &fn_addr, sizeof(fn));

    size_t hdr_bytes = 0;
    ocelot_status_t st = OCELOT_INCOMPLETE;
    if (nbytes > 0u && ptr != NULL) {
        st = fn(ptr, nbytes, (ocelot_stream_wire_header_t *)hdr_out_addr, &hdr_bytes);
    }
    unpin_ro_buffer(&view, tmp_buf);
    return Py_BuildValue("(LK)", (long long)st, (unsigned long long)hdr_bytes);
}

#if OCELOT_PY_ENABLE_TEST_HOOKS
typedef struct {
    uint32_t sleep_ms;
    int send_sigint;
    _Atomic uint8_t completed[64];
} sigint_probe_ctx_t;

static void sigint_probe_task(void *task_ctx, uint32_t tid, uint32_t n_threads) {
    sigint_probe_ctx_t *ctx = (sigint_probe_ctx_t *)task_ctx;
    (void)n_threads;
    if (tid == 1u && ctx->sleep_ms > 0u) {
        py_mt_sleep_us(ctx->sleep_ms * 1000u);
    } else if (tid == 0u && ctx->send_sigint) {
        raise(SIGINT);
    }
    if (tid < 64u) {
        ctx->completed[tid] = 1;
    }
}

static PyObject *py_test_barrier_sigint(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs != 3) {
        PyErr_SetString(PyExc_TypeError, "test_barrier_sigint(native_scratch, n_threads, sleep_ms) expects 3 arguments");
        return NULL;
    }
    if (!Py_IS_TYPE(args[0], &NativeScratchType)) {
        PyErr_SetString(PyExc_TypeError, "first argument must be NativeScratch");
        return NULL;
    }
    NativeScratchInner *scratch = ((NativeScratchObject *)args[0])->inner;
    uint32_t n_threads = 0, sleep_ms = 0;
    if (parse_u32(args[1], &n_threads) != 0 || parse_u32(args[2], &sleep_ms) != 0) {
        return NULL;
    }
    if (n_threads < 2u || n_threads > 64u) {
        PyErr_SetString(PyExc_ValueError, "n_threads must be 2..64");
        return NULL;
    }
    if (!scratch) {
        PyErr_SetString(PyExc_RuntimeError, "NativeScratch is uninitialized");
        return NULL;
    }

    sigint_probe_ctx_t probe;
    memset(&probe, 0, sizeof(probe));
    probe.sleep_ms = sleep_ms;
    probe.send_sigint = 1;

    Py_BEGIN_ALLOW_THREADS
    if (scratch_monitor_acquire(scratch, 1) == 0) {
        if (!atomic_load_explicit(&scratch->closed, memory_order_relaxed)) {
            ocelot_py_mt_dispatch((void *)scratch, n_threads, sigint_probe_task, &probe);
        }
        scratch_monitor_release(scratch, 1);
    }
    Py_END_ALLOW_THREADS

    uint32_t done = 0;
    for (uint32_t i = 0; i < n_threads; ++i) {
        done += (probe.completed[i] != 0) ? 1u : 0u;
    }
    g_last_probe_completed = done;
    g_last_probe_expected = n_threads;

    if (done != n_threads) {
        PyErr_SetString(PyExc_AssertionError, "epoch barrier returned before all workers completed");
        return NULL;
    }
    if (PyErr_CheckSignals() != 0) {
        return NULL;
    }
    return PyLong_FromUnsignedLong((unsigned long)done);
}

static PyObject *py_arm_test_pause(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs != 1) {
        PyErr_SetString(PyExc_TypeError, "_arm_test_pause(mode) expects 1 int argument");
        return NULL;
    }
    long mode = PyLong_AsLong(args[0]);
    if (mode == -1 && PyErr_Occurred()) {
        return NULL;
    }
    atomic_store_explicit(&g_test_pause_mode, 0, memory_order_release);
    atomic_store_explicit(&g_test_pause_hit, 0, memory_order_release);
    atomic_store_explicit(&g_test_pause_release, 0, memory_order_release);
    atomic_store_explicit(&g_test_fail_next_sync_new, 0, memory_order_release);
    atomic_store_explicit(&g_test_pause_gen, (mode > 0) ? current_fork_gen() : 0ULL, memory_order_release);
    atomic_store_explicit(&g_test_pause_mode, (int)mode, memory_order_release);
    Py_RETURN_NONE;
}

static PyObject *py_wait_test_pause_hit(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs != 1) {
        PyErr_SetString(PyExc_TypeError, "_wait_test_pause_hit(timeout_ms) expects 1 int argument");
        return NULL;
    }
    uint32_t timeout_ms = 0;
    if (parse_u32(args[0], &timeout_ms) != 0) {
        return NULL;
    }
    int hit = 0;
    Py_BEGIN_ALLOW_THREADS
    uint32_t waited_us = 0;
    uint32_t limit_us = timeout_ms * 1000u;
    while (waited_us <= limit_us) {
        if (atomic_load_explicit(&g_test_pause_hit, memory_order_acquire) != 0) {
            hit = 1;
            break;
        }
        py_mt_sleep_us(500u);
        waited_us += 500u;
    }
    Py_END_ALLOW_THREADS
    return PyBool_FromLong(hit);
}

static PyObject *py_release_test_pause(PyObject *self, PyObject *Py_UNUSED(ignored)) {
    (void)self;
    atomic_store_explicit(&g_test_fail_next_sync_new, 0, memory_order_release);
    atomic_store_explicit(&g_test_pause_mode, 0, memory_order_release);
    atomic_store_explicit(&g_test_pause_release, 1, memory_order_release);
    Py_RETURN_NONE;
}

static PyObject *py_last_barrier_probe_counts(PyObject *self, PyObject *Py_UNUSED(ignored)) {
    (void)self;
    return Py_BuildValue("(kk)", (unsigned long)g_last_probe_completed, (unsigned long)g_last_probe_expected);
}

static PyObject *py_set_test_exec_overrides(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs != 3) {
        PyErr_SetString(PyExc_TypeError, "_set_test_exec_overrides(force_null_tid, exec_id, os_tid) expects 3 arguments");
        return NULL;
    }
    int force_null = PyObject_IsTrue(args[0]);
    if (force_null < 0) {
        return NULL;
    }
    unsigned long long exec_id = PyLong_AsUnsignedLongLong(args[1]);
    if (exec_id == (unsigned long long)-1 && PyErr_Occurred()) {
        return NULL;
    }
    unsigned long long os_tid = PyLong_AsUnsignedLongLong(args[2]);
    if (os_tid == (unsigned long long)-1 && PyErr_Occurred()) {
        return NULL;
    }
    tls_test_force_null_tid = force_null ? 1 : 0;
    tls_test_override_exec_id = (uint64_t)exec_id;
    tls_test_override_os_tid = (uint64_t)os_tid;
    Py_RETURN_NONE;
}

static PyObject *py_arena_mut_counters(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs != 1 || !PyObject_TypeCheck(args[0], &NativeArenaType)) {
        PyErr_SetString(PyExc_TypeError, "_arena_mut_counters(native_arena) expects a NativeArena");
        return NULL;
    }
    NativeArenaInner *in = ((NativeArenaObject *)args[0])->inner;
    if (!in) {
        return Py_BuildValue("(III)", 0u, 0u, 0u);
    }
    uint32_t pm = 0u, ifm = 0u, ao = 0u;
    Py_BEGIN_ALLOW_THREADS
    PyMtOsSync *s = arena_ensure_gen(in);
    if (s && py_mt_os_lock(s) == 0) {
        pm = in->py_mut_depth;
        ifm = in->in_flight_mut;
        ao = in->active_ops;
        py_mt_os_unlock(s);
    }
    Py_END_ALLOW_THREADS
    return Py_BuildValue("(III)", (unsigned int)pm, (unsigned int)ifm, (unsigned int)ao);
}

static PyObject *py_close_wait_stats(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs != 2 || !PyObject_TypeCheck(args[0], &NativeArenaType)) {
        PyErr_SetString(PyExc_TypeError, "_close_wait_stats(native_arena, reset_bool) expects (NativeArena, bool)");
        return NULL;
    }
    int do_reset = PyObject_IsTrue(args[1]);
    if (do_reset < 0) {
        return NULL;
    }
    if (do_reset) {
        atomic_store_explicit(&g_test_close_active_wait_entered, 0u, memory_order_release);
        atomic_store_explicit(&g_test_close_timedwait_entered, 0u, memory_order_release);
        atomic_store_explicit(&g_test_close_timedwait_expired, 0u, memory_order_release);
        atomic_store_explicit(&g_test_close_post_timedwait_active_wait, 0u, memory_order_release);
    }
    NativeArenaInner *in = ((NativeArenaObject *)args[0])->inner;
    int closed_flag = (!in) ? 1 : atomic_load_explicit(&in->closed, memory_order_acquire);
    uint64_t aw = atomic_load_explicit(&g_test_close_active_wait_entered, memory_order_acquire);
    uint64_t tw = atomic_load_explicit(&g_test_close_timedwait_entered, memory_order_acquire);
    uint64_t twe = atomic_load_explicit(&g_test_close_timedwait_expired, memory_order_acquire);
    uint64_t ptw = atomic_load_explicit(&g_test_close_post_timedwait_active_wait, memory_order_acquire);
    return Py_BuildValue("(KKKKi)",
                         (unsigned long long)aw,
                         (unsigned long long)tw,
                         (unsigned long long)twe,
                         (unsigned long long)ptw,
                         closed_flag);
}
#endif /* OCELOT_PY_ENABLE_TEST_HOOKS */

static PyObject *py_current_exec_id(PyObject *self, PyObject *Py_UNUSED(ignored)) {
    (void)self;
    uint64_t id = py_mt_tid();
    if (id == 0ULL) {
        return PyErr_NoMemory();
    }
    return PyLong_FromUnsignedLongLong((unsigned long long)id);
}


static int pin_rw_buffer(PyObject *obj, Py_buffer *view, void **out_ptr, size_t *out_len) {
    memset(view, 0, sizeof(*view));
    *out_ptr = NULL;
    *out_len = 0;
    if (PyObject_GetBuffer(obj, view, PyBUF_WRITABLE) != 0) {
        return -1;
    }
    if (view->readonly || !PyBuffer_IsContiguous(view, 'C')) {
        PyBuffer_Release(view);
        PyErr_SetString(PyExc_BufferError, "writable C-contiguous PEP 3118 buffer required");
        return -1;
    }
    *out_len = (view->len > 0) ? (size_t)view->len : 0u;
    *out_ptr = (view->len > 0) ? view->buf : NULL;
    return 0;
}

static int sync_ranges_overlap(const void *a, size_t a_len, const void *b, size_t b_len) {
    if (!a || !b || a_len == 0u || b_len == 0u) {
        return 0;
    }
    uintptr_t a0 = (uintptr_t)a;
    uintptr_t a1 = a0 + a_len;
    uintptr_t b0 = (uintptr_t)b;
    uintptr_t b1 = b0 + b_len;
    return (a0 < b1) && (b0 < a1);
}

static PyObject *py_sync_dec_ingest_local_batch_mt_fast(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs != 8) {
        PyErr_SetString(PyExc_TypeError, "sync_dec_ingest_local_batch_mt_fast expects 8 arguments");
        return NULL;
    }
    uintptr_t st_fn_addr = 0, mt_fn_addr = 0, bytes_fn_addr = 0;
    uint32_t num_threads = 0, allow_need_scratch = 0;
    if (parse_uintptr(args[0], &st_fn_addr) != 0 ||
        parse_uintptr(args[1], &mt_fn_addr) != 0 ||
        parse_uintptr(args[2], &bytes_fn_addr) != 0 ||
        parse_u32(args[5], &num_threads) != 0 ||
        parse_u32(args[7], &allow_need_scratch) != 0) {
        return NULL;
    }
    if (!Py_IS_TYPE(args[3], &NativeArenaType)) {
        PyErr_SetString(PyExc_TypeError, "decoder arena must be NativeArena");
        return NULL;
    }
    NativeScratchInner *scratch = NULL;
    if (args[6] != Py_None) {
        if (!Py_IS_TYPE(args[6], &NativeScratchType)) {
            PyErr_SetString(PyExc_TypeError, "scratch must be NativeScratch or None");
            return NULL;
        }
        scratch = ((NativeScratchObject *)args[6])->inner;
    }
    if (num_threads == 0u || num_threads > OCELOT_SYNC_MAX_THREADS) {
        return PyLong_FromLongLong((long long)OCELOT_INVALID_INPUT);
    }
    NativeArenaInner *dec = ((NativeArenaObject *)args[3])->inner;
    if (st_fn_addr == 0u || mt_fn_addr == 0u || bytes_fn_addr == 0u) {
        return PyLong_FromLongLong((long long)OCELOT_BAD_STATE);
    }
    if (allow_need_scratch == 0u &&
        (!scratch || atomic_load_explicit(&scratch->closed, memory_order_acquire) ||
         scratch->origin_fork_gen != current_fork_gen())) {
        return PyLong_FromLongLong((long long)OCELOT_BAD_STATE);
    }
    int has_cb = sync_obj_may_invoke_py_buffer_cb(args[4]);
    if (sync_op_reserve(dec, 1, has_cb) != 0) {
        return PyLong_FromLongLong((long long)OCELOT_BAD_STATE);
    }

    Py_buffer view;
    const void *ptr = NULL;
    size_t nbytes = 0;
    if (pin_ro_buffer_contig(args[4], &view, &ptr, &nbytes) != 0) {
        sync_op_unreserve(dec, 1, has_cb);
        return NULL;
    }
    sync_op_leave_cb(dec, has_cb);

    ocelot_sync_decoder_ingest_local_batch_fn_t st_fn = NULL;
    ocelot_sync_decoder_ingest_local_batch_mt_fn_t mt_fn = NULL;
    ocelot_sync_decoder_mt_scratch_bytes_fn_t bytes_fn = NULL;
    memcpy(&st_fn, &st_fn_addr, sizeof(st_fn));
    memcpy(&mt_fn, &mt_fn_addr, sizeof(mt_fn));
    memcpy(&bytes_fn, &bytes_fn_addr, sizeof(bytes_fn));

    int64_t ret_code = (int64_t)OCELOT_OK;
    Py_BEGIN_ALLOW_THREADS
    if (atomic_load_explicit(&dec->closed, memory_order_relaxed) ||
        dec->fork_invalidated || dec->poisoned || !dec->handle || !dec->has_sync_cfg ||
        dec->origin_fork_gen != current_fork_gen()) {
        ret_code = (int64_t)OCELOT_BAD_STATE;
    } else if (dec->key_bytes == 0u || (nbytes % dec->key_bytes) != 0u) {
        ret_code = (int64_t)OCELOT_INVALID_SIZE;
    } else {
        size_t key_count = nbytes / dec->key_bytes;
        if (allow_need_scratch == 0u && num_threads > 1u) {
            uint32_t req_thr = (key_count >= 2u && key_count < (size_t)num_threads)
                                   ? (uint32_t)key_count
                                   : num_threads;
            size_t need_bytes = 0u;
            ocelot_status_t bst = bytes_fn(&dec->sync_cfg, req_thr, &need_bytes);
            if (bst != OCELOT_OK) {
                ret_code = (int64_t)bst;
            } else if (!scratch || scratch->origin_fork_gen != current_fork_gen() ||
                       scratch_monitor_acquire(scratch, 1) != 0) {
                ret_code = (int64_t)OCELOT_BAD_STATE;
            } else {
                if (atomic_load_explicit(&scratch->closed, memory_order_relaxed) || !scratch->arena_ptr ||
                    scratch->origin_fork_gen != current_fork_gen()) {
                    ret_code = (int64_t)OCELOT_BAD_STATE;
                } else if (scratch->arena_bytes < need_bytes || scratch->max_threads < req_thr) {
                    ret_code = (int64_t)OCELOT_BUFFER_TOO_SMALL;
                } else if (key_count <= 1u) {
                    ret_code = (int64_t)st_fn((ocelot_sync_decoder_t *)dec->handle, key_count > 0u ? ptr : NULL, key_count);
                } else {
                    ret_code = (int64_t)mt_fn(
                        (ocelot_sync_decoder_t *)dec->handle,
                        ptr,
                        key_count,
                        req_thr,
                        ocelot_py_mt_dispatch,
                        (void *)scratch,
                        scratch->arena_ptr,
                        scratch->arena_bytes
                    );
                }
                scratch_monitor_release(scratch, 1);
            }
        } else if (key_count <= 1u || num_threads <= 1u) {
            ret_code = (int64_t)st_fn((ocelot_sync_decoder_t *)dec->handle, key_count > 0u ? ptr : NULL, key_count);
            if (key_count > 0u) {
                py_mt_maybe_test_pause(PY_MT_PAUSE_IN_MUTATION);
            }
        } else {
            uint32_t eff_thr = (key_count < (size_t)num_threads) ? (uint32_t)key_count : num_threads;
            size_t need_bytes = 0u;
            ocelot_status_t bst = bytes_fn(&dec->sync_cfg, eff_thr, &need_bytes);
            if (bst != OCELOT_OK) {
                ret_code = (int64_t)bst;
            } else if (!scratch || scratch->origin_fork_gen != current_fork_gen()) {
                ret_code = allow_need_scratch ? -(int64_t)eff_thr : (int64_t)OCELOT_BAD_STATE;
            } else if (scratch_monitor_acquire(scratch, 1) != 0) {
                ret_code = (int64_t)OCELOT_BAD_STATE;
            } else {
                if (atomic_load_explicit(&scratch->closed, memory_order_relaxed) || !scratch->arena_ptr ||
                    scratch->origin_fork_gen != current_fork_gen()) {
                    ret_code = allow_need_scratch ? -(int64_t)eff_thr : (int64_t)OCELOT_BAD_STATE;
                } else if (allow_need_scratch &&
                           (scratch->arena_bytes < need_bytes || scratch->max_threads < eff_thr)) {
                    ret_code = -(int64_t)eff_thr;
                } else if (scratch->arena_bytes < need_bytes || scratch->max_threads < eff_thr) {
                    ret_code = (int64_t)OCELOT_BUFFER_TOO_SMALL;
                } else {
                    ret_code = (int64_t)mt_fn(
                        (ocelot_sync_decoder_t *)dec->handle,
                        ptr,
                        key_count,
                        eff_thr,
                        ocelot_py_mt_dispatch,
                        (void *)scratch,
                        scratch->arena_ptr,
                        scratch->arena_bytes
                    );
                }
                scratch_monitor_release(scratch, 1);
            }
        }
    }
    Py_END_ALLOW_THREADS

    sync_op_enter_cb(dec, has_cb);
    PyBuffer_Release(&view);
    sync_op_unreserve(dec, 1, has_cb);
    return PyLong_FromLongLong((long long)ret_code);
}

static PyObject *py_sync_enc_merge_partial_fast(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs != 3) {
        PyErr_SetString(PyExc_TypeError, "sync_enc_merge_partial_fast expects 3 arguments");
        return NULL;
    }
    uintptr_t fn_addr = 0;
    if (parse_uintptr(args[0], &fn_addr) != 0) {
        return NULL;
    }
    if (!Py_IS_TYPE(args[1], &NativeArenaType) || !Py_IS_TYPE(args[2], &NativeArenaType)) {
        PyErr_SetString(PyExc_TypeError, "dst and src arenas must be NativeArena");
        return NULL;
    }
    NativeArenaInner *dst = ((NativeArenaObject *)args[1])->inner;
    NativeArenaInner *src = ((NativeArenaObject *)args[2])->inner;
    if (fn_addr == 0u || !dst || !src) {
        return PyLong_FromLongLong((long long)OCELOT_BAD_STATE);
    }
    if (dst == src) {
        return PyLong_FromLongLong((long long)OCELOT_INVALID_INPUT);
    }
    uint64_t cur_gen = current_fork_gen();
    if (atomic_load_explicit(&dst->closed, memory_order_acquire) ||
        atomic_load_explicit(&src->closed, memory_order_acquire) ||
        dst->origin_fork_gen != cur_gen || src->origin_fork_gen != cur_gen) {
        return PyLong_FromLongLong((long long)OCELOT_BAD_STATE);
    }

    ocelot_sync_encoder_merge_partial_fn_t fn = NULL;
    memcpy(&fn, &fn_addr, sizeof(fn));

    uint64_t me = py_mt_tid();
    uint64_t cur_os_tid = py_mt_os_tid();
    uint32_t cb_depth = py_mt_sync_cb_depth();
    if (me == 0ULL ||
        sync_op_has_immediate_conflict(dst, me, cur_os_tid, cb_depth) ||
        sync_op_has_immediate_conflict(src, me, cur_os_tid, cb_depth)) {
        return PyLong_FromLongLong((long long)OCELOT_BAD_STATE);
    }

    int dst_first = ((uintptr_t)dst < (uintptr_t)src) ? 1 : 0;
    NativeArenaInner *first = dst_first ? dst : src;
    NativeArenaInner *second = dst_first ? src : dst;
    int first_mut = dst_first ? 1 : 0;
    int second_mut = dst_first ? 0 : 1;

    if (sync_op_reserve(first, first_mut, 0) != 0) {
        return PyLong_FromLongLong((long long)OCELOT_BAD_STATE);
    }
    if (sync_op_reserve(second, second_mut, 0) != 0) {
        sync_op_unreserve(first, first_mut, 0);
        return PyLong_FromLongLong((long long)OCELOT_BAD_STATE);
    }

    int64_t ret_code = (int64_t)OCELOT_BAD_STATE;
    Py_BEGIN_ALLOW_THREADS
    uint64_t g = current_fork_gen();
    if (atomic_load_explicit(&dst->closed, memory_order_relaxed) ||
        atomic_load_explicit(&src->closed, memory_order_relaxed) ||
        dst->fork_invalidated || dst->poisoned || !dst->handle ||
        src->fork_invalidated || src->poisoned || !src->handle ||
        dst->origin_fork_gen != g || src->origin_fork_gen != g) {
        ret_code = (int64_t)OCELOT_BAD_STATE;
    } else {
        ret_code = (int64_t)fn(
            (ocelot_sync_encoder_t *)dst->handle,
            (const ocelot_sync_encoder_t *)src->handle
        );
        py_mt_maybe_test_pause(PY_MT_PAUSE_IN_MUTATION);
    }
    Py_END_ALLOW_THREADS

    sync_op_unreserve(second, second_mut, 0);
    sync_op_unreserve(first, first_mut, 0);
    return PyLong_FromLongLong((long long)ret_code);
}

static PyObject *py_sync_enc_emit_frame_into_fast(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs != 3) {
        PyErr_SetString(PyExc_TypeError, "sync_enc_emit_frame_into_fast expects 3 arguments");
        return NULL;
    }
    uintptr_t fn_addr = 0;
    if (parse_uintptr(args[0], &fn_addr) != 0) {
        return NULL;
    }
    if (!Py_IS_TYPE(args[1], &NativeArenaType)) {
        PyErr_SetString(PyExc_TypeError, "encoder arena must be NativeArena");
        return NULL;
    }
    NativeArenaInner *enc = ((NativeArenaObject *)args[1])->inner;
    int has_cb = sync_obj_may_invoke_py_buffer_cb(args[2]);
    if (fn_addr == 0u || sync_op_reserve(enc, 1, has_cb) != 0) {
        return PyLong_FromLongLong(-(long long)OCELOT_BAD_STATE);
    }

    Py_buffer view;
    void *out_ptr = NULL;
    size_t out_cap = 0;
    if (pin_rw_buffer(args[2], &view, &out_ptr, &out_cap) != 0) {
        sync_op_unreserve(enc, 1, has_cb);
        return NULL;
    }
    sync_op_leave_cb(enc, has_cb);

    ocelot_sync_encoder_emit_frame_fn_t fn = NULL;
    memcpy(&fn, &fn_addr, sizeof(fn));

    int64_t ret_val = -(int64_t)OCELOT_BAD_STATE;
    Py_BEGIN_ALLOW_THREADS
    if (atomic_load_explicit(&enc->closed, memory_order_relaxed) ||
        enc->fork_invalidated || enc->poisoned || !enc->handle ||
        enc->origin_fork_gen != current_fork_gen()) {
        ret_val = -(int64_t)OCELOT_BAD_STATE;
    } else {
        uint8_t dummy = 0u;
        size_t written = 0u;
        ocelot_status_t st = fn(
            (ocelot_sync_encoder_t *)enc->handle,
            out_cap > 0u ? out_ptr : (void *)&dummy,
            out_cap,
            &written
        );
        ret_val = (st == OCELOT_OK) ? (int64_t)written : -(int64_t)st;
        py_mt_maybe_test_pause(PY_MT_PAUSE_IN_MUTATION);
    }
    Py_END_ALLOW_THREADS

    sync_op_enter_cb(enc, has_cb);
    PyBuffer_Release(&view);
    sync_op_unreserve(enc, 1, has_cb);
    return PyLong_FromLongLong((long long)ret_val);
}

static PyObject *py_sync_dec_ingest_frame_fast(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs != 3) {
        PyErr_SetString(PyExc_TypeError, "sync_dec_ingest_frame_fast expects 3 arguments");
        return NULL;
    }
    uintptr_t fn_addr = 0;
    if (parse_uintptr(args[0], &fn_addr) != 0) {
        return NULL;
    }
    if (!Py_IS_TYPE(args[1], &NativeArenaType)) {
        PyErr_SetString(PyExc_TypeError, "decoder arena must be NativeArena");
        return NULL;
    }
    NativeArenaInner *dec = ((NativeArenaObject *)args[1])->inner;
    int has_cb = sync_obj_may_invoke_py_buffer_cb(args[2]);
    if (fn_addr == 0u || sync_op_reserve(dec, 1, has_cb) != 0) {
        return PyLong_FromLongLong((long long)OCELOT_BAD_STATE);
    }

    Py_buffer view;
    const void *ptr = NULL;
    size_t nbytes = 0;
    if (pin_ro_buffer_contig(args[2], &view, &ptr, &nbytes) != 0) {
        sync_op_unreserve(dec, 1, has_cb);
        return NULL;
    }
    sync_op_leave_cb(dec, has_cb);

    ocelot_sync_decoder_ingest_frame_fn_t fn = NULL;
    memcpy(&fn, &fn_addr, sizeof(fn));

    int64_t ret_code = (int64_t)OCELOT_BAD_STATE;
    Py_BEGIN_ALLOW_THREADS
    if (atomic_load_explicit(&dec->closed, memory_order_relaxed) ||
        dec->fork_invalidated || dec->poisoned || !dec->handle ||
        dec->origin_fork_gen != current_fork_gen()) {
        ret_code = (int64_t)OCELOT_BAD_STATE;
    } else {
        uint8_t dummy = 0u;
        ret_code = (int64_t)fn(
            (ocelot_sync_decoder_t *)dec->handle,
            nbytes > 0u ? ptr : (const void *)&dummy,
            nbytes
        );
        py_mt_maybe_test_pause(PY_MT_PAUSE_IN_MUTATION);
    }
    Py_END_ALLOW_THREADS

    sync_op_enter_cb(dec, has_cb);
    PyBuffer_Release(&view);
    sync_op_unreserve(dec, 1, has_cb);
    return PyLong_FromLongLong((long long)ret_code);
}

static PyObject *py_sync_dec_decode_fast(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs != 3) {
        PyErr_SetString(PyExc_TypeError, "sync_dec_decode_fast expects 3 arguments");
        return NULL;
    }
    uintptr_t fn_addr = 0;
    if (parse_uintptr(args[0], &fn_addr) != 0) {
        return NULL;
    }
    if (!Py_IS_TYPE(args[1], &NativeArenaType)) {
        PyErr_SetString(PyExc_TypeError, "decoder arena must be NativeArena");
        return NULL;
    }
    NativeArenaInner *dec = ((NativeArenaObject *)args[1])->inner;
    int has_sorted = (args[2] != Py_None) ? 1 : 0;
    int has_cb = has_sorted ? sync_obj_may_invoke_py_buffer_cb(args[2]) : 0;
    if (fn_addr == 0u || sync_op_reserve(dec, 1, has_cb) != 0) {
        return PyLong_FromLongLong((long long)OCELOT_BAD_STATE);
    }

    Py_buffer view;
    const void *ptr = NULL;
    size_t nbytes = 0;
    if (has_sorted && pin_ro_buffer_contig(args[2], &view, &ptr, &nbytes) != 0) {
        sync_op_unreserve(dec, 1, has_cb);
        return NULL;
    }
    sync_op_leave_cb(dec, has_cb);

    ocelot_sync_decoder_decode_fn_t fn = NULL;
    memcpy(&fn, &fn_addr, sizeof(fn));

    int64_t ret_code = (int64_t)OCELOT_BAD_STATE;
    Py_BEGIN_ALLOW_THREADS
    if (atomic_load_explicit(&dec->closed, memory_order_relaxed) ||
        dec->fork_invalidated || dec->poisoned || !dec->handle || !dec->has_sync_cfg ||
        dec->origin_fork_gen != current_fork_gen()) {
        ret_code = (int64_t)OCELOT_BAD_STATE;
    } else {
        int borrow_mode = (dec->sync_cfg.max_keys > 0u) &&
                          ((dec->sync_cfg.flags & OCELOT_SYNC_FLAG_BORROW_SORTED) != 0u);
        if (!borrow_mode && has_sorted) {
            ret_code = (int64_t)OCELOT_INVALID_INPUT;
        } else if (borrow_mode && !has_sorted) {
            ret_code = (int64_t)OCELOT_INVALID_INPUT;
        } else if (has_sorted && (dec->key_bytes == 0u || (nbytes % dec->key_bytes) != 0u)) {
            ret_code = (int64_t)OCELOT_INVALID_SIZE;
        } else {
            size_t cnt = has_sorted ? (nbytes / dec->key_bytes) : 0u;
            ret_code = (int64_t)fn(
                (ocelot_sync_decoder_t *)dec->handle,
                cnt > 0u ? ptr : NULL,
                cnt
            );
            py_mt_maybe_test_pause(PY_MT_PAUSE_IN_MUTATION);
        }
    }
    Py_END_ALLOW_THREADS

    if (has_sorted) {
        sync_op_enter_cb(dec, has_cb);
        PyBuffer_Release(&view);
    }
    sync_op_unreserve(dec, 1, has_cb);
    return PyLong_FromLongLong((long long)ret_code);
}

static PyObject *py_sync_dec_decode_mt_fast(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs != 8) {
        PyErr_SetString(PyExc_TypeError, "sync_dec_decode_mt_fast expects 8 arguments");
        return NULL;
    }
    uintptr_t st_fn_addr = 0, mt_fn_addr = 0, bytes_fn_addr = 0;
    uint32_t num_threads = 0, allow_need_scratch = 0;
    if (parse_uintptr(args[0], &st_fn_addr) != 0 ||
        parse_uintptr(args[1], &mt_fn_addr) != 0 ||
        parse_uintptr(args[2], &bytes_fn_addr) != 0 ||
        parse_u32(args[5], &num_threads) != 0 ||
        parse_u32(args[7], &allow_need_scratch) != 0) {
        return NULL;
    }
    if (!Py_IS_TYPE(args[3], &NativeArenaType)) {
        PyErr_SetString(PyExc_TypeError, "decoder arena must be NativeArena");
        return NULL;
    }
    NativeScratchInner *scratch = NULL;
    if (args[6] != Py_None) {
        if (!Py_IS_TYPE(args[6], &NativeScratchType)) {
            PyErr_SetString(PyExc_TypeError, "scratch must be NativeScratch or None");
            return NULL;
        }
        scratch = ((NativeScratchObject *)args[6])->inner;
    }
    if (num_threads == 0u || num_threads > OCELOT_SYNC_MAX_THREADS) {
        return PyLong_FromLongLong((long long)OCELOT_INVALID_INPUT);
    }
    NativeArenaInner *dec = ((NativeArenaObject *)args[3])->inner;
    if (st_fn_addr == 0u || mt_fn_addr == 0u || bytes_fn_addr == 0u) {
        return PyLong_FromLongLong((long long)OCELOT_BAD_STATE);
    }
    if (allow_need_scratch == 0u &&
        (!scratch || atomic_load_explicit(&scratch->closed, memory_order_acquire) ||
         scratch->origin_fork_gen != current_fork_gen())) {
        return PyLong_FromLongLong((long long)OCELOT_BAD_STATE);
    }
    int has_sorted = (args[4] != Py_None) ? 1 : 0;
    int has_cb = has_sorted ? sync_obj_may_invoke_py_buffer_cb(args[4]) : 0;
    if (sync_op_reserve(dec, 1, has_cb) != 0) {
        return PyLong_FromLongLong((long long)OCELOT_BAD_STATE);
    }

    Py_buffer view;
    const void *ptr = NULL;
    size_t nbytes = 0;
    if (has_sorted && pin_ro_buffer_contig(args[4], &view, &ptr, &nbytes) != 0) {
        sync_op_unreserve(dec, 1, has_cb);
        return NULL;
    }
    sync_op_leave_cb(dec, has_cb);

    ocelot_sync_decoder_decode_fn_t st_fn = NULL;
    ocelot_sync_decoder_decode_mt_fn_t mt_fn = NULL;
    ocelot_sync_decoder_mt_scratch_bytes_fn_t bytes_fn = NULL;
    memcpy(&st_fn, &st_fn_addr, sizeof(st_fn));
    memcpy(&mt_fn, &mt_fn_addr, sizeof(mt_fn));
    memcpy(&bytes_fn, &bytes_fn_addr, sizeof(bytes_fn));

    int64_t ret_code = (int64_t)OCELOT_BAD_STATE;
    Py_BEGIN_ALLOW_THREADS
    if (atomic_load_explicit(&dec->closed, memory_order_relaxed) ||
        dec->fork_invalidated || dec->poisoned || !dec->handle || !dec->has_sync_cfg ||
        dec->origin_fork_gen != current_fork_gen()) {
        ret_code = (int64_t)OCELOT_BAD_STATE;
    } else {
        int borrow_mode = (dec->sync_cfg.max_keys > 0u) &&
                          ((dec->sync_cfg.flags & OCELOT_SYNC_FLAG_BORROW_SORTED) != 0u);
        if (!borrow_mode && has_sorted) {
            ret_code = (int64_t)OCELOT_INVALID_INPUT;
        } else if (borrow_mode && !has_sorted) {
            ret_code = (int64_t)OCELOT_INVALID_INPUT;
        } else if (has_sorted && (dec->key_bytes == 0u || (nbytes % dec->key_bytes) != 0u)) {
            ret_code = (int64_t)OCELOT_INVALID_SIZE;
        } else {
            size_t cnt = has_sorted ? (nbytes / dec->key_bytes) : 0u;
            const void *sk_ptr = cnt > 0u ? ptr : NULL;
            if (allow_need_scratch == 0u && num_threads > 1u) {
                size_t need_bytes = 0u;
                ocelot_status_t bst = bytes_fn(&dec->sync_cfg, num_threads, &need_bytes);
                if (bst != OCELOT_OK) {
                    ret_code = (int64_t)bst;
                } else if (!scratch || scratch->origin_fork_gen != current_fork_gen() ||
                           scratch_monitor_acquire(scratch, 1) != 0) {
                    ret_code = (int64_t)OCELOT_BAD_STATE;
                } else {
                    if (atomic_load_explicit(&scratch->closed, memory_order_relaxed) || !scratch->arena_ptr ||
                        scratch->origin_fork_gen != current_fork_gen()) {
                        ret_code = (int64_t)OCELOT_BAD_STATE;
                    } else if (scratch->arena_bytes < need_bytes || scratch->max_threads < num_threads) {
                        ret_code = (int64_t)OCELOT_BUFFER_TOO_SMALL;
                    } else {
                        ret_code = (int64_t)mt_fn(
                            (ocelot_sync_decoder_t *)dec->handle,
                            sk_ptr,
                            cnt,
                            num_threads,
                            ocelot_py_mt_dispatch,
                            (void *)scratch,
                            scratch->arena_ptr,
                            scratch->arena_bytes
                        );
                    }
                    scratch_monitor_release(scratch, 1);
                }
            } else if (num_threads <= 1u) {
                ret_code = (int64_t)st_fn((ocelot_sync_decoder_t *)dec->handle, sk_ptr, cnt);
            } else {
                size_t need_bytes = 0u;
                ocelot_status_t bst = bytes_fn(&dec->sync_cfg, num_threads, &need_bytes);
                if (bst != OCELOT_OK) {
                    ret_code = (int64_t)bst;
                } else if (!scratch || scratch->origin_fork_gen != current_fork_gen()) {
                    ret_code = allow_need_scratch ? (-1000LL - (int64_t)num_threads) : (int64_t)OCELOT_BAD_STATE;
                } else if (scratch_monitor_acquire(scratch, 1) != 0) {
                    ret_code = (int64_t)OCELOT_BAD_STATE;
                } else {
                    if (atomic_load_explicit(&scratch->closed, memory_order_relaxed) || !scratch->arena_ptr ||
                        scratch->origin_fork_gen != current_fork_gen()) {
                        ret_code = allow_need_scratch ? (-1000LL - (int64_t)num_threads) : (int64_t)OCELOT_BAD_STATE;
                    } else if (allow_need_scratch &&
                               (scratch->arena_bytes < need_bytes || scratch->max_threads < num_threads)) {
                        ret_code = -1000LL - (int64_t)num_threads;
                    } else if (scratch->arena_bytes < need_bytes || scratch->max_threads < num_threads) {
                        ret_code = (int64_t)OCELOT_BUFFER_TOO_SMALL;
                    } else {
                        ret_code = (int64_t)mt_fn(
                            (ocelot_sync_decoder_t *)dec->handle,
                            sk_ptr,
                            cnt,
                            num_threads,
                            ocelot_py_mt_dispatch,
                            (void *)scratch,
                            scratch->arena_ptr,
                            scratch->arena_bytes
                        );
                    }
                    scratch_monitor_release(scratch, 1);
                }
            }
        }
    }
    Py_END_ALLOW_THREADS

    if (has_sorted) {
        sync_op_enter_cb(dec, has_cb);
        PyBuffer_Release(&view);
    }
    sync_op_unreserve(dec, 1, has_cb);
    return PyLong_FromLongLong((long long)ret_code);
}

static PyObject *py_sync_dec_diff_counts_fast(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs != 2) {
        PyErr_SetString(PyExc_TypeError, "sync_dec_diff_counts_fast expects 2 arguments");
        return NULL;
    }
    uintptr_t fn_addr = 0;
    if (parse_uintptr(args[0], &fn_addr) != 0) {
        return NULL;
    }
    if (!Py_IS_TYPE(args[1], &NativeArenaType)) {
        PyErr_SetString(PyExc_TypeError, "decoder arena must be NativeArena");
        return NULL;
    }
    NativeArenaInner *dec = ((NativeArenaObject *)args[1])->inner;
    if (fn_addr == 0u || sync_op_reserve(dec, 0, 0) != 0) {
        return Py_BuildValue("(LKK)", (long long)OCELOT_BAD_STATE, 0ULL, 0ULL);
    }

    ocelot_sync_decoder_diff_counts_fn_t fn = NULL;
    memcpy(&fn, &fn_addr, sizeof(fn));

    int64_t st_code = (int64_t)OCELOT_BAD_STATE;
    size_t rem_cnt = 0u, loc_cnt = 0u;
    Py_BEGIN_ALLOW_THREADS
    if (atomic_load_explicit(&dec->closed, memory_order_relaxed) ||
        dec->fork_invalidated || dec->poisoned || !dec->handle ||
        dec->origin_fork_gen != current_fork_gen()) {
        st_code = (int64_t)OCELOT_BAD_STATE;
    } else {
        st_code = (int64_t)fn((const ocelot_sync_decoder_t *)dec->handle, &rem_cnt, &loc_cnt);
    }
    Py_END_ALLOW_THREADS

    sync_op_unreserve(dec, 0, 0);
    return Py_BuildValue("(LKK)", (long long)st_code, (unsigned long long)rem_cnt, (unsigned long long)loc_cnt);
}

static PyObject *py_sync_dec_extract_diff_into_fast(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs != 5) {
        PyErr_SetString(PyExc_TypeError, "sync_dec_extract_diff_into_fast expects 5 arguments");
        return NULL;
    }
    uintptr_t counts_fn_addr = 0, extract_fn_addr = 0;
    if (parse_uintptr(args[0], &counts_fn_addr) != 0 ||
        parse_uintptr(args[1], &extract_fn_addr) != 0) {
        return NULL;
    }
    if (!Py_IS_TYPE(args[2], &NativeArenaType)) {
        PyErr_SetString(PyExc_TypeError, "decoder arena must be NativeArena");
        return NULL;
    }
    NativeArenaInner *dec = ((NativeArenaObject *)args[2])->inner;
    int has_cb = (sync_obj_may_invoke_py_buffer_cb(args[3]) ||
                  sync_obj_may_invoke_py_buffer_cb(args[4])) ? 1 : 0;
    if (counts_fn_addr == 0u || extract_fn_addr == 0u || sync_op_reserve(dec, 0, has_cb) != 0) {
        return PyLong_FromLongLong((long long)OCELOT_BAD_STATE);
    }

    Py_buffer r_view, l_view;
    void *r_ptr = NULL;
    void *l_ptr = NULL;
    size_t r_bytes = 0u, l_bytes = 0u;
    if (pin_rw_buffer(args[3], &r_view, &r_ptr, &r_bytes) != 0) {
        sync_op_unreserve(dec, 0, has_cb);
        return NULL;
    }
    if (pin_rw_buffer(args[4], &l_view, &l_ptr, &l_bytes) != 0) {
        PyObject *exc_type = NULL, *exc_val = NULL, *exc_tb = NULL;
        PyErr_Fetch(&exc_type, &exc_val, &exc_tb);
        PyBuffer_Release(&r_view);
        if (!PyErr_Occurred()) {
            PyErr_Restore(exc_type, exc_val, exc_tb);
        } else {
            Py_XDECREF(exc_type);
            Py_XDECREF(exc_val);
            Py_XDECREF(exc_tb);
        }
        sync_op_unreserve(dec, 0, has_cb);
        return NULL;
    }
    sync_op_leave_cb(dec, has_cb);

    ocelot_sync_decoder_diff_counts_fn_t counts_fn = NULL;
    ocelot_sync_decoder_extract_diff_fn_t extract_fn = NULL;
    memcpy(&counts_fn, &counts_fn_addr, sizeof(counts_fn));
    memcpy(&extract_fn, &extract_fn_addr, sizeof(extract_fn));

    int64_t st_code = (int64_t)OCELOT_BAD_STATE;
    Py_BEGIN_ALLOW_THREADS
    if (atomic_load_explicit(&dec->closed, memory_order_relaxed) ||
        dec->fork_invalidated || dec->poisoned || !dec->handle ||
        dec->origin_fork_gen != current_fork_gen()) {
        st_code = (int64_t)OCELOT_BAD_STATE;
    } else if (dec->key_bytes == 0u ||
               (r_bytes % dec->key_bytes) != 0u ||
               (l_bytes % dec->key_bytes) != 0u) {
        st_code = (int64_t)OCELOT_INVALID_SIZE;
    } else if (sync_ranges_overlap(r_ptr, r_bytes, l_ptr, l_bytes)) {
        st_code = (int64_t)OCELOT_INVALID_INPUT;
    } else {
        size_t r_need = 0u, l_need = 0u;
        ocelot_status_t cst = counts_fn((const ocelot_sync_decoder_t *)dec->handle, &r_need, &l_need);
        if (cst != OCELOT_OK) {
            st_code = (int64_t)cst;
        } else {
            size_t r_cap = r_bytes / dec->key_bytes;
            size_t l_cap = l_bytes / dec->key_bytes;
            if (r_cap < r_need || l_cap < l_need) {
                st_code = (int64_t)OCELOT_BUFFER_TOO_SMALL;
            } else {
                st_code = (int64_t)extract_fn(
                    (const ocelot_sync_decoder_t *)dec->handle,
                    r_cap > 0u ? r_ptr : NULL,
                    r_cap,
                    l_cap > 0u ? l_ptr : NULL,
                    l_cap
                );
            }
        }
    }
    Py_END_ALLOW_THREADS

    sync_op_enter_cb(dec, has_cb);
    PyBuffer_Release(&l_view);
    PyBuffer_Release(&r_view);
    sync_op_unreserve(dec, 0, has_cb);
    return PyLong_FromLongLong((long long)st_code);
}

static PyObject *py_live_worker_count(PyObject *self, PyObject *Py_UNUSED(ignored)) {
    (void)self;
    return PyLong_FromUnsignedLongLong(
        (unsigned long long)atomic_load_explicit(&g_live_workers, memory_order_relaxed)
    );
}

static PyObject *py_live_arena_bytes(PyObject *self, PyObject *Py_UNUSED(ignored)) {
    (void)self;
    return PyLong_FromUnsignedLongLong(
        (unsigned long long)atomic_load_explicit(&g_live_arena_bytes, memory_order_relaxed)
    );
}

static PyObject *py_total_arena_allocs(PyObject *self, PyObject *Py_UNUSED(ignored)) {
    (void)self;
    return PyLong_FromUnsignedLongLong(
        (unsigned long long)atomic_load_explicit(&g_total_arena_allocs, memory_order_relaxed)
    );
}

static PyObject *py_total_mt_dispatches(PyObject *self, PyObject *Py_UNUSED(ignored)) {
    (void)self;
    return PyLong_FromUnsignedLongLong(
        (unsigned long long)atomic_load_explicit(&g_total_mt_dispatches, memory_order_relaxed)
    );
}

static PyObject *py_set_error_type(PyObject *self, PyObject *err_cls) {
    (void)self;
    if (!err_cls || !PyType_Check(err_cls)) {
        PyErr_SetString(PyExc_TypeError, "set_error_type expects an exception class");
        return NULL;
    }
    PyInterpreterState *interp = PyInterpreterState_Get();
    PyObject *idict = interp ? PyInterpreterState_GetDict(interp) : NULL;
    if (!idict) {
        PyErr_SetString(PyExc_RuntimeError, "ocelot._py_mt failed to access interpreter dictionary");
        return NULL;
    }
    if (PyDict_SetItemString(idict, OCELOT_PY_INTERP_ERR_KEY, err_cls) < 0) {
        return NULL;
    }
    Py_RETURN_NONE;
}

static PyObject *py_cpu_has_ssse3(PyObject *self, PyObject *Py_UNUSED(ignored)) {
    (void)self;
#if defined(__x86_64__) || defined(_M_X64)
#if defined(_MSC_VER)
    int info[4] = {0, 0, 0, 0};
    __cpuid(info, 1);
    return PyBool_FromLong(((unsigned int)info[2] >> 9) & 1u);
#else
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    if (__get_cpuid(1, &eax, &ebx, &ecx, &edx)) {
        return PyBool_FromLong((ecx >> 9) & 1u);
    }
    return PyBool_FromLong(0);
#endif
#else
    return PyBool_FromLong(0);
#endif
}

static PyMethodDef g_py_mt_methods[] = {
    {"set_error_type", py_set_error_type, METH_O,
     "Register OcelotError exception class for native synchronization reentrancy errors."},
    {"cpu_has_ssse3", py_cpu_has_ssse3, METH_NOARGS,
     "Return True iff the current runtime processor exposes x86 SSSE3 in CPUID."},
    {"current_exec_id", py_current_exec_id, METH_NOARGS,
     "Return current thread/fiber monotonic execution context identifier."},
    {"live_worker_count", py_live_worker_count, METH_NOARGS,
     "Return total live persistent worker pthreads across all open NativeScratch pools."},
    {"live_arena_bytes", py_live_arena_bytes, METH_NOARGS,
     "Return total live aligned native arena bytes across all open handles."},
    {"total_arena_allocs", py_total_arena_allocs, METH_NOARGS,
     "Return cumulative aligned native arena allocation count."},
    {"total_mt_dispatches", py_total_mt_dispatches, METH_NOARGS,
     "Return cumulative multi-worker parallel dispatches across NativeScratch pools."},
    {"enc_ingest_batch_mt_fast", (PyCFunction)(void (*)(void))py_enc_ingest_batch_mt_fast, METH_FASTCALL,
     "Zero-copy, zero-alloc MT encoder batch ingest via native pthread epoch barrier."},
    {"enc_ingest_batch_fast", (PyCFunction)(void (*)(void))py_enc_ingest_batch_fast, METH_FASTCALL,
     "Zero-copy, zero-alloc single-thread encoder batch ingest."},
    {"enc_key_op_fast", (PyCFunction)(void (*)(void))py_enc_key_op_fast, METH_FASTCALL,
     "Zero-copy, zero-alloc encoder add_key / remove_key."},
    {"dec_ingest_local_batch_fast", (PyCFunction)(void (*)(void))py_dec_ingest_local_batch_fast, METH_FASTCALL,
     "Zero-copy, zero-alloc decoder ingest_local_batch."},
    {"sync_enc_ingest_batch_fast", (PyCFunction)(void (*)(void))py_sync_enc_ingest_batch_fast, METH_FASTCALL,
     "Zero-copy, zero-alloc sync single-thread encoder batch ingest."},
    {"sync_enc_ingest_batch_mt_fast", (PyCFunction)(void (*)(void))py_sync_enc_ingest_batch_mt_fast, METH_FASTCALL,
     "Zero-copy, zero-alloc sync MT encoder batch ingest via native pthread epoch barrier."},
    {"sync_dec_ingest_local_batch_fast", (PyCFunction)(void (*)(void))py_sync_dec_ingest_local_batch_fast, METH_FASTCALL,
     "Zero-copy, zero-alloc sync decoder ingest_local_batch."},
    {"sync_dec_ingest_local_batch_mt_fast", (PyCFunction)(void (*)(void))py_sync_dec_ingest_local_batch_mt_fast, METH_FASTCALL,
     "Zero-copy, zero-alloc sync MT decoder ingest_local_batch_mt via native pthread epoch barrier."},
    {"sync_enc_merge_partial_fast", (PyCFunction)(void (*)(void))py_sync_enc_merge_partial_fast, METH_FASTCALL,
     "Zero-alloc sync encoder merge_partial with deterministic dual-handle lock ordering."},
    {"sync_enc_emit_frame_into_fast", (PyCFunction)(void (*)(void))py_sync_enc_emit_frame_into_fast, METH_FASTCALL,
     "Zero-copy, zero-alloc sync encoder emit_frame into writable PEP 3118 buffer."},
    {"sync_dec_ingest_frame_fast", (PyCFunction)(void (*)(void))py_sync_dec_ingest_frame_fast, METH_FASTCALL,
     "Zero-copy, zero-alloc sync decoder ingest_frame."},
    {"sync_dec_decode_fast", (PyCFunction)(void (*)(void))py_sync_dec_decode_fast, METH_FASTCALL,
     "Zero-copy, zero-alloc sync decoder single-thread decode."},
    {"sync_dec_decode_mt_fast", (PyCFunction)(void (*)(void))py_sync_dec_decode_mt_fast, METH_FASTCALL,
     "Zero-copy, zero-alloc sync decoder MT decode via native pthread epoch barrier."},
    {"sync_dec_diff_counts_fast", (PyCFunction)(void (*)(void))py_sync_dec_diff_counts_fast, METH_FASTCALL,
     "Sync decoder verified directional difference counts."},
    {"sync_dec_extract_diff_into_fast", (PyCFunction)(void (*)(void))py_sync_dec_extract_diff_into_fast, METH_FASTCALL,
     "Zero-copy, zero-alloc sync decoder extract_diff into disjoint writable PEP 3118 buffers."},
    {"dec_ingest_local_batch_mt_fast", (PyCFunction)(void (*)(void))py_dec_ingest_local_batch_mt_fast, METH_FASTCALL,
     "Zero-copy, zero-alloc stateless MT decoder ingest_local_batch_mt."},
    {"dec_ingest_remote_frame_fast", (PyCFunction)(void (*)(void))py_dec_ingest_remote_frame_fast, METH_FASTCALL,
     "Zero-copy, zero-alloc decoder ingest_remote_frame."},
    {"wire_header_decode_fast", (PyCFunction)(void (*)(void))py_wire_header_decode_fast, METH_FASTCALL,
     "Zero-copy wire header decode over any contiguous buffer."},
#if OCELOT_PY_ENABLE_TEST_HOOKS
    {"test_barrier_sigint", (PyCFunction)(void (*)(void))py_test_barrier_sigint, METH_FASTCALL,
     "Test helper verifying C epoch barrier immunity to SIGINT/KeyboardInterrupt."},
    {"last_barrier_probe_counts", py_last_barrier_probe_counts, METH_NOARGS,
     "Return (completed, expected) from the last test_barrier_sigint call."},
    {"_arm_test_pause", (PyCFunction)(void (*)(void))py_arm_test_pause, METH_FASTCALL,
     "Internal test helper: arm deterministic pause mode (1..12, 0=off)."},
    {"_wait_test_pause_hit", (PyCFunction)(void (*)(void))py_wait_test_pause_hit, METH_FASTCALL,
     "Internal test helper: wait up to timeout_ms for armed pause point to be hit."},
    {"_release_test_pause", py_release_test_pause, METH_NOARGS,
     "Internal test helper: release paused thread and disarm pause mode."},
    {"_set_test_exec_overrides", (PyCFunction)(void (*)(void))py_set_test_exec_overrides, METH_FASTCALL,
     "Internal test helper: simulate FLS 0ULL failure or same-OS-thread sibling-fiber contention."},
    {"_arena_mut_counters", (PyCFunction)(void (*)(void))py_arena_mut_counters, METH_FASTCALL,
     "Internal test helper: return (py_mut_depth, in_flight_mut, active_ops) for a NativeArena."},
    {"_close_wait_stats", (PyCFunction)(void (*)(void))py_close_wait_stats, METH_FASTCALL,
     "Internal test helper: return (active_wait_entered, timedwait_entered, timedwait_expired, post_timedwait_active_wait, closed_flag)."},
#endif
    {NULL, NULL, 0, NULL},
};

static struct PyModuleDef g_py_mt_module = {
    PyModuleDef_HEAD_INIT,
    "_py_mt",
    "C-owned aligned arenas, persistent pthread pools, and zero-alloc ABI wrappers for ocelot.",
    -1,
    g_py_mt_methods,
    NULL,
    NULL,
    NULL,
    NULL,
};

PyMODINIT_FUNC PyInit__py_mt(void) {
    /* Fail module initialization explicitly if pthread_atfork / TLS / FLS setup fails [P2-14] */
    if (py_mt_ensure_runtime() != 0 || py_mt_get_exec_ctx(1) == NULL) {
        PyErr_SetString(PyExc_RuntimeError, "ocelot._py_mt failed to initialize thread/fork runtime");
        return NULL;
    }
    if (PyType_Ready(&NativeArenaType) < 0 || PyType_Ready(&NativeScratchType) < 0) {
        return NULL;
    }
    PyObject *m = PyModule_Create(&g_py_mt_module);
    if (!m) {
        return NULL;
    }
    Py_INCREF(&NativeArenaType);
    if (PyModule_AddObject(m, "NativeArena", (PyObject *)&NativeArenaType) < 0) {
        Py_DECREF(&NativeArenaType);
        Py_DECREF(m);
        return NULL;
    }
    Py_INCREF(&NativeScratchType);
    if (PyModule_AddObject(m, "NativeScratch", (PyObject *)&NativeScratchType) < 0) {
        Py_DECREF(&NativeScratchType);
        Py_DECREF(m);
        return NULL;
    }
    return m;
}
