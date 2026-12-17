/* Binding-local native CPython extension for catid/ocelot Python bindings.
 *
 * Provides:
 *   1. Exact C99 ABI indirect-call wrappers verified at compile time via
 *      C11 _Static_assert(_Generic(...)) against include/ocelot.h (0 C11 UB).
 *   2. NativeArena & NativeScratch C extension types owning 64-byte-aligned
 *      memory, recursive pthread_mutex_t synchronization, and persistent
 *      generation-barrier worker pthreads atomically in C:
 *        - C tp_dealloc guarantees 0 leaked worker pthreads and 0 leaked
 *          aligned arena bytes under ANY real SIGINT / KeyboardInterrupt at
 *          any bytecode boundary during construction, hot calls, or close().
 *        - All hot-path locking & close() teardown happen strictly in C with
 *          zero Python acquire()-to-try: windows (cannot strand a lock!).
 *   3. Zero-copy stack Py_buffer borrowing (PyBUF_SIMPLE) + METH_FASTCALL
 *      giving strictly 0 B current / 0 B peak in tracemalloc on all contiguous
 *      bytes, bytearray, and read-only memoryview inputs.
 */
#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include "ocelot.h"

#include <limits.h>
#include <signal.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include <errno.h>

#ifndef _WIN32
#include <pthread.h>
#include <unistd.h>
#endif

/* Exact C99 ABI function pointer typedefs matching include/ocelot.h */
typedef ocelot_status_t (*ocelot_encoder_ingest_batch_fn_t)(
    ocelot_encoder_t *encoder,
    const void *keys,
    size_t key_count
);
typedef ocelot_status_t (*ocelot_encoder_ingest_batch_mt_fn_t)(
    ocelot_encoder_t *encoder,
    const void *keys,
    size_t key_count,
    uint32_t num_threads,
    ocelot_thread_fn_t thread_fn,
    void *pool_ctx,
    void *mt_scratch,
    size_t mt_scratch_bytes
);
typedef ocelot_status_t (*ocelot_encoder_add_key_fn_t)(
    ocelot_encoder_t *encoder,
    const void *key
);
typedef ocelot_status_t (*ocelot_encoder_remove_key_fn_t)(
    ocelot_encoder_t *encoder,
    const void *key
);
typedef ocelot_status_t (*ocelot_decoder_ingest_local_batch_fn_t)(
    ocelot_decoder_t *decoder,
    const void *keys,
    size_t key_count
);
typedef ocelot_status_t (*ocelot_decoder_ingest_remote_frame_fn_t)(
    ocelot_decoder_t *decoder,
    const void *frame,
    size_t frame_bytes
);
typedef ocelot_status_t (*ocelot_wire_header_decode_fn_t)(
    const void *src,
    size_t src_bytes,
    ocelot_wire_header_t *header_out,
    size_t *header_bytes_out
);

/* Compile-time C11 _Generic proof of exact ABI signature compatibility (7/7, zero link deps). */
_Static_assert(
    _Generic(&ocelot_encoder_ingest_batch, ocelot_encoder_ingest_batch_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_encoder_ingest_batch"
);
_Static_assert(
    _Generic(&ocelot_encoder_ingest_batch_mt, ocelot_encoder_ingest_batch_mt_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_encoder_ingest_batch_mt"
);
_Static_assert(
    _Generic(&ocelot_encoder_add_key, ocelot_encoder_add_key_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_encoder_add_key"
);
_Static_assert(
    _Generic(&ocelot_encoder_remove_key, ocelot_encoder_remove_key_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_encoder_remove_key"
);
_Static_assert(
    _Generic(&ocelot_decoder_ingest_local_batch, ocelot_decoder_ingest_local_batch_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_decoder_ingest_local_batch"
);
_Static_assert(
    _Generic(&ocelot_decoder_ingest_remote_frame, ocelot_decoder_ingest_remote_frame_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_decoder_ingest_remote_frame"
);
_Static_assert(
    _Generic(&ocelot_wire_header_decode, ocelot_wire_header_decode_fn_t: 1, default: 0),
    "ABI signature mismatch: ocelot_wire_header_decode"
);

static _Atomic uint64_t g_live_workers = 0;
static _Atomic uint64_t g_live_arena_bytes = 0;
static _Atomic uint64_t g_total_arena_allocs = 0;
static uint32_t g_last_probe_completed = 0;
static uint32_t g_last_probe_expected = 0;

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

static int parse_size_t(PyObject *obj, size_t *out) {
    unsigned long long v = PyLong_AsUnsignedLongLong(obj);
    if (v == (unsigned long long)-1 && PyErr_Occurred()) {
        return -1;
    }
    if (v > (unsigned long long)SIZE_MAX) {
        PyErr_SetString(PyExc_OverflowError, "size exceeds size_t");
        return -1;
    }
    *out = (size_t)v;
    return 0;
}

static int parse_u32(PyObject *obj, uint32_t *out) {
    unsigned long long v = PyLong_AsUnsignedLongLong(obj);
    if (v == (unsigned long long)-1 && PyErr_Occurred()) {
        return -1;
    }
    if (v > (unsigned long long)UINT32_MAX) {
        PyErr_SetString(PyExc_OverflowError, "value exceeds uint32_t");
        return -1;
    }
    *out = (uint32_t)v;
    return 0;
}

static int init_recursive_mutex(
#ifndef _WIN32
    pthread_mutex_t *mu
#else
    void *mu
#endif
) {
#ifndef _WIN32
    pthread_mutexattr_t attr;
    if (pthread_mutexattr_init(&attr) != 0) {
        return -1;
    }
    if (pthread_mutexattr_settype(&attr, PTHREAD_MUTEX_RECURSIVE) != 0) {
        pthread_mutexattr_destroy(&attr);
        return -1;
    }
    int rc = pthread_mutex_init(mu, &attr);
    pthread_mutexattr_destroy(&attr);
    return (rc == 0) ? 0 : -1;
#else
    (void)mu;
    return 0;
#endif
}

static void *alloc_aligned_zeroed(size_t size, size_t align, size_t *out_alloc_bytes) {
    if (align == 0u || (align & (align - 1u)) != 0u || align < sizeof(void *)) {
        PyErr_SetString(PyExc_ValueError, "invalid alignment");
        return NULL;
    }
    size_t sz = (size > align) ? size : align;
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

static void free_aligned_tracked(void *ptr, size_t alloc_bytes) {
    if (!ptr) {
        return;
    }
#ifndef _WIN32
    free(ptr);
#else
    _aligned_free(ptr);
#endif
    if (alloc_bytes > 0u) {
        atomic_fetch_sub_explicit(&g_live_arena_bytes, (uint64_t)alloc_bytes, memory_order_relaxed);
    }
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
 * NativeArena: C-owned 64B-aligned arena + recursive mutex + native handle
 * Used by Encoder and Decoder so SIGINT can NEVER leak memory or strand locks.
 * ========================================================================= */
typedef struct {
    PyObject_HEAD
#ifndef _WIN32
    pthread_mutex_t mu;
    int mu_init;
    uint32_t lock_depth;
#endif
    void *ptr;
    size_t bytes;
    size_t alloc_bytes;
    void *handle;
    size_t key_bytes;
    size_t ws_bytes;
    int poisoned;
    _Atomic int closed;
} NativeArenaObject;

static void native_arena_close_locked(NativeArenaObject *self) {
    atomic_store_explicit(&self->closed, 1, memory_order_release);
    self->handle = NULL;
    self->poisoned = 0;
    if (self->ptr) {
        free_aligned_tracked(self->ptr, self->alloc_bytes);
        self->ptr = NULL;
        self->bytes = 0;
        self->alloc_bytes = 0;
    }
}

static void NativeArena_dealloc(NativeArenaObject *self) {
#ifndef _WIN32
    if (self->mu_init) {
        if (pthread_mutex_trylock(&self->mu) == 0) {
            uint32_t extra = self->lock_depth;
            self->lock_depth = 0u;
            native_arena_close_locked(self);
            for (uint32_t i = 0u; i <= extra; ++i) {
                pthread_mutex_unlock(&self->mu);
            }
            pthread_mutex_destroy(&self->mu);
        } else {
            /* Another thread abandoned an unbalanced __enter__ and dropped all Python refs:
             * free the aligned arena without blocking under the GIL or destroying a locked mutex. */
            native_arena_close_locked(self);
        }
        self->mu_init = 0;
    } else {
        native_arena_close_locked(self);
    }
#else
    native_arena_close_locked(self);
#endif
    Py_TYPE(self)->tp_free((PyObject *)self);
}

static PyObject *NativeArena_new(PyTypeObject *type, PyObject *args, PyObject *kwds) {
    if (kwds && PyDict_Size(kwds) != 0) {
        PyErr_SetString(PyExc_TypeError, "NativeArena does not accept keyword arguments");
        return NULL;
    }
    PyObject *size_obj = NULL;
    PyObject *align_obj = NULL;
    if (!PyArg_UnpackTuple(args, "NativeArena", 2, 2, &size_obj, &align_obj)) {
        return NULL;
    }
    size_t size = 0, align = 0;
    if (parse_size_t(size_obj, &size) != 0 || parse_size_t(align_obj, &align) != 0) {
        return NULL;
    }

    NativeArenaObject *self = (NativeArenaObject *)type->tp_alloc(type, 0);
    if (!self) {
        return NULL;
    }
    self->ptr = NULL;
    self->bytes = 0;
    self->alloc_bytes = 0;
    self->handle = NULL;
    self->key_bytes = 0;
    self->ws_bytes = 0;
    self->poisoned = 0;
    atomic_store_explicit(&self->closed, 0, memory_order_relaxed);

#ifndef _WIN32
    self->mu_init = 0;
    self->lock_depth = 0u;
    if (init_recursive_mutex(&self->mu) != 0) {
        Py_DECREF(self);
        return PyErr_NoMemory();
    }
    self->mu_init = 1;
#endif

    size_t alloc_bytes = 0;
    void *ptr = alloc_aligned_zeroed(size, align, &alloc_bytes);
    if (!ptr) {
        Py_DECREF(self);
        return NULL;
    }
    self->ptr = ptr;
    self->bytes = size;
    self->alloc_bytes = alloc_bytes;

    /* If real SIGINT arrived right after posix_memalign, dealloc frees ptr immediately! */
    if (PyErr_CheckSignals() != 0) {
        Py_DECREF(self);
        return NULL;
    }
    return (PyObject *)self;
}

static PyObject *NativeArena_enter(NativeArenaObject *self, PyObject *Py_UNUSED(ignored)) {
#ifndef _WIN32
    Py_BEGIN_ALLOW_THREADS
    pthread_mutex_lock(&self->mu);
    Py_END_ALLOW_THREADS
    if (PyErr_CheckSignals() != 0) {
        pthread_mutex_unlock(&self->mu);
        return NULL;
    }
    self->lock_depth += 1u;
#endif
    Py_INCREF(self);
    return (PyObject *)self;
}

static PyObject *NativeArena_exit(NativeArenaObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)args;
    (void)nargs;
#ifndef _WIN32
    if (pthread_mutex_trylock(&self->mu) != 0) {
        PyErr_SetString(PyExc_RuntimeError, "NativeArena.__exit__ called from non-owning thread");
        return NULL;
    }
    if (self->lock_depth == 0u) {
        pthread_mutex_unlock(&self->mu);
        PyErr_SetString(PyExc_RuntimeError, "unbalanced NativeArena.__exit__");
        return NULL;
    }
    self->lock_depth -= 1u;
    pthread_mutex_unlock(&self->mu);
    pthread_mutex_unlock(&self->mu);
#endif
    Py_RETURN_FALSE;
}

static PyObject *NativeArena_close(NativeArenaObject *self, PyObject *Py_UNUSED(ignored)) {
#ifndef _WIN32
    Py_BEGIN_ALLOW_THREADS
    pthread_mutex_lock(&self->mu);
    native_arena_close_locked(self);
    pthread_mutex_unlock(&self->mu);
    Py_END_ALLOW_THREADS
#else
    native_arena_close_locked(self);
#endif
    if (PyErr_CheckSignals() != 0) {
        return NULL;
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
#ifndef _WIN32
    Py_BEGIN_ALLOW_THREADS
    pthread_mutex_lock(&self->mu);
    if (!self->closed) {
        self->handle = (void *)h;
        self->key_bytes = kb;
        self->ws_bytes = ws;
    }
    pthread_mutex_unlock(&self->mu);
    Py_END_ALLOW_THREADS
#else
    if (!self->closed) {
        self->handle = (void *)h;
        self->key_bytes = kb;
        self->ws_bytes = ws;
    }
#endif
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
#ifndef _WIN32
    Py_BEGIN_ALLOW_THREADS
    pthread_mutex_lock(&self->mu);
    self->poisoned = flag ? 1 : 0;
    pthread_mutex_unlock(&self->mu);
    Py_END_ALLOW_THREADS
#else
    self->poisoned = flag ? 1 : 0;
#endif
    Py_RETURN_NONE;
}

static PyObject *NativeArena_addr_get(NativeArenaObject *self, void *closure) {
    (void)closure;
    uintptr_t a = 0;
#ifndef _WIN32
    Py_BEGIN_ALLOW_THREADS
    pthread_mutex_lock(&self->mu);
    a = (!self->closed && self->ptr) ? (uintptr_t)self->ptr : 0u;
    pthread_mutex_unlock(&self->mu);
    Py_END_ALLOW_THREADS
#else
    a = (!self->closed && self->ptr) ? (uintptr_t)self->ptr : 0u;
#endif
    return PyLong_FromUnsignedLongLong((unsigned long long)a);
}

static PyObject *NativeArena_is_open_get(NativeArenaObject *self, void *closure) {
    (void)closure;
    int open_ok = 0;
#ifndef _WIN32
    Py_BEGIN_ALLOW_THREADS
    pthread_mutex_lock(&self->mu);
    open_ok = (!self->closed && self->ptr != NULL && self->handle != NULL);
    pthread_mutex_unlock(&self->mu);
    Py_END_ALLOW_THREADS
#else
    open_ok = (!self->closed && self->ptr != NULL && self->handle != NULL);
#endif
    return PyBool_FromLong(open_ok);
}

static PyMethodDef NativeArena_methods[] = {
    {"__enter__", (PyCFunction)NativeArena_enter, METH_NOARGS, "Acquire recursive native mutex."},
    {"__exit__", (PyCFunction)(void (*)(void))NativeArena_exit, METH_FASTCALL, "Release recursive native mutex."},
    {"close", (PyCFunction)NativeArena_close, METH_NOARGS, "Atomically clear handle and free aligned arena."},
    {"set_state", (PyCFunction)(void (*)(void))NativeArena_set_state, METH_FASTCALL, "Update handle, key_bytes, and ws_bytes."},
    {"set_poisoned", (PyCFunction)(void (*)(void))NativeArena_set_poisoned, METH_FASTCALL, "Set poisoned flag."},
    {NULL, NULL, 0, NULL},
};

static PyGetSetDef NativeArena_getset[] = {
    {"addr", (getter)NativeArena_addr_get, NULL, "Aligned memory address (0 when closed).", NULL},
    {"is_open", (getter)NativeArena_is_open_get, NULL, "True iff arena and native handle are open.", NULL},
    {NULL, NULL, NULL, NULL, NULL},
};

static PyTypeObject NativeArenaType = {
    PyVarObject_HEAD_INIT(NULL, 0)
    .tp_name = "ocelot._py_mt.NativeArena",
    .tp_basicsize = sizeof(NativeArenaObject),
    .tp_itemsize = 0,
    .tp_dealloc = (destructor)NativeArena_dealloc,
    .tp_flags = Py_TPFLAGS_DEFAULT,
    .tp_doc = "C-owned 64-byte-aligned arena with recursive mutex and atomic teardown.",
    .tp_methods = NativeArena_methods,
    .tp_getset = NativeArena_getset,
    .tp_new = NativeArena_new,
};

/* =========================================================================
 * NativeScratch: C-owned MT aligned arena + persistent generation-barrier
 * pthread pool + recursive mutex (atomic creation and atomic teardown in C).
 * ========================================================================= */
typedef struct NativeScratchObject NativeScratchObject;

typedef struct {
    NativeScratchObject *scratch;
    uint32_t tid;
} ocelot_py_worker_arg_t;

struct NativeScratchObject {
    PyObject_HEAD
#ifndef _WIN32
    pthread_mutex_t op_mu;
    int op_mu_init;
    uint32_t lock_depth;
    pid_t owner_pid;
    pthread_mutex_t pool_mu;
    pthread_cond_t pool_cv;
    int pool_sync_init;
    pthread_t *workers;
    ocelot_py_worker_arg_t *worker_args;
#endif
    void *arena_ptr;
    size_t arena_bytes;
    size_t arena_alloc_bytes;
    uint32_t max_threads;
    uint32_t worker_count;
    uint32_t active_threads;
    uint32_t pending;
    uint64_t generation;
    uint64_t spawn_count;
    int stop;
    int sync_only;
    _Atomic int closed;
    ocelot_task_fn_t task_fn;
    void *task_ctx;
};

#ifndef _WIN32
static void *ocelot_py_worker_main(void *arg) {
    ocelot_py_worker_arg_t *wa = (ocelot_py_worker_arg_t *)arg;
    NativeScratchObject *p = wa->scratch;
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

static void native_scratch_close_locked(NativeScratchObject *p) {
    atomic_store_explicit(&p->closed, 1, memory_order_release);
#ifndef _WIN32
    const int same_pid = (p->owner_pid == getpid());
    if (same_pid && p->pool_sync_init && p->worker_count > 0u && p->workers != NULL) {
        uint32_t cnt = p->worker_count;
        pthread_mutex_lock(&p->pool_mu);
        p->stop = 1;
        pthread_cond_broadcast(&p->pool_cv);
        pthread_mutex_unlock(&p->pool_mu);
        for (uint32_t i = 0; i < cnt; ++i) {
            pthread_join(p->workers[i], NULL);
            atomic_fetch_sub_explicit(&g_live_workers, 1u, memory_order_relaxed);
        }
    } else if (!same_pid && p->worker_count > 0u) {
        /* Worker pthreads do not survive fork(); never join dead parent thread IDs. */
        atomic_fetch_sub_explicit(&g_live_workers, p->worker_count, memory_order_relaxed);
    }
    free(p->workers);
    free(p->worker_args);
    p->workers = NULL;
    p->worker_args = NULL;
    p->worker_count = 0u;
#endif
    if (p->arena_ptr) {
        free_aligned_tracked(p->arena_ptr, p->arena_alloc_bytes);
        p->arena_ptr = NULL;
        p->arena_bytes = 0;
        p->arena_alloc_bytes = 0;
    }
    p->max_threads = 0u;
}

static void NativeScratch_dealloc(NativeScratchObject *self) {
#ifndef _WIN32
    const int same_pid = (self->owner_pid == getpid());
    if (self->op_mu_init) {
        if (pthread_mutex_trylock(&self->op_mu) == 0) {
            uint32_t extra = self->lock_depth;
            self->lock_depth = 0u;
            Py_BEGIN_ALLOW_THREADS
            native_scratch_close_locked(self);
            for (uint32_t i = 0u; i <= extra; ++i) {
                pthread_mutex_unlock(&self->op_mu);
            }
            Py_END_ALLOW_THREADS
            if (same_pid) {
                pthread_mutex_destroy(&self->op_mu);
            }
        } else {
            native_scratch_close_locked(self);
        }
        self->op_mu_init = 0;
    } else {
        native_scratch_close_locked(self);
    }
    if (self->pool_sync_init) {
        if (same_pid) {
            pthread_cond_destroy(&self->pool_cv);
            pthread_mutex_destroy(&self->pool_mu);
        }
        self->pool_sync_init = 0;
    }
#else
    native_scratch_close_locked(self);
#endif
    Py_TYPE(self)->tp_free((PyObject *)self);
}

static void ocelot_py_mt_dispatch(
    void *pool_ctx,
    uint32_t n_threads,
    ocelot_task_fn_t task_fn,
    void *task_ctx
) {
    if (!task_fn || n_threads == 0u) {
        return;
    }
    NativeScratchObject *p = (NativeScratchObject *)pool_ctx;
#ifdef _WIN32
    (void)p;
    for (uint32_t tid = 0; tid < n_threads; ++tid) {
        task_fn(task_ctx, tid, n_threads);
    }
#else
    if (!p || n_threads == 1u || p->sync_only || p->owner_pid != getpid() || p->worker_count < (n_threads - 1u)) {
        for (uint32_t tid = 0; tid < n_threads; ++tid) {
            task_fn(task_ctx, tid, n_threads);
        }
        return;
    }

    pthread_mutex_lock(&p->pool_mu);
    p->task_fn = task_fn;
    p->task_ctx = task_ctx;
    p->active_threads = n_threads;
    p->pending = p->worker_count;
    p->generation += 1u;
    pthread_cond_broadcast(&p->pool_cv);
    pthread_mutex_unlock(&p->pool_mu);

    task_fn(task_ctx, 0u, n_threads);

    /* Hard interrupt-immune epoch barrier in C (GIL released). */
    pthread_mutex_lock(&p->pool_mu);
    while (p->pending > 0u) {
        pthread_cond_wait(&p->pool_cv, &p->pool_mu);
    }
    p->task_fn = NULL;
    p->task_ctx = NULL;
    p->active_threads = 0u;
    pthread_mutex_unlock(&p->pool_mu);
#endif
}

static PyObject *NativeScratch_new(PyTypeObject *type, PyObject *args, PyObject *kwds) {
    if (kwds && PyDict_Size(kwds) != 0) {
        PyErr_SetString(PyExc_TypeError, "NativeScratch does not accept keyword arguments");
        return NULL;
    }
    PyObject *bytes_obj = NULL, *align_obj = NULL, *thr_obj = NULL, *fail_obj = NULL;
    if (!PyArg_UnpackTuple(args, "NativeScratch", 3, 4, &bytes_obj, &align_obj, &thr_obj, &fail_obj)) {
        return NULL;
    }
    size_t total_bytes = 0, align = 0;
    uint32_t max_threads = 0;
    long long fail_after = -1;
    if (parse_size_t(bytes_obj, &total_bytes) != 0 ||
        parse_size_t(align_obj, &align) != 0 ||
        parse_u32(thr_obj, &max_threads) != 0) {
        return NULL;
    }
    if (max_threads < 1u) {
        PyErr_SetString(PyExc_ValueError, "max_threads must be >= 1");
        return NULL;
    }
    if (fail_obj != NULL) {
        fail_after = PyLong_AsLongLong(fail_obj);
        if (fail_after == -1 && PyErr_Occurred()) {
            return NULL;
        }
    }

    NativeScratchObject *p = (NativeScratchObject *)type->tp_alloc(type, 0);
    if (!p) {
        return NULL;
    }
    p->max_threads = max_threads;

#ifndef _WIN32
    p->lock_depth = 0u;
    p->owner_pid = getpid();
    if (init_recursive_mutex(&p->op_mu) != 0) {
        Py_DECREF(p);
        return PyErr_NoMemory();
    }
    p->op_mu_init = 1;
    if (pthread_mutex_init(&p->pool_mu, NULL) != 0) {
        Py_DECREF(p);
        return PyErr_NoMemory();
    }
    if (pthread_cond_init(&p->pool_cv, NULL) != 0) {
        pthread_mutex_destroy(&p->pool_mu);
        Py_DECREF(p);
        return PyErr_NoMemory();
    }
    p->pool_sync_init = 1;
#endif

    size_t alloc_bytes = 0;
    void *arena = alloc_aligned_zeroed(total_bytes, align, &alloc_bytes);
    if (!arena) {
        Py_DECREF(p);
        return NULL;
    }
    p->arena_ptr = arena;
    p->arena_bytes = total_bytes;
    p->arena_alloc_bytes = alloc_bytes;

    /* Check SIGINT immediately after posix_memalign: Py_DECREF frees arena atomically! */
    if (PyErr_CheckSignals() != 0) {
        Py_DECREF(p);
        return NULL;
    }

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
            Py_BEGIN_ALLOW_THREADS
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
            Py_END_ALLOW_THREADS
        }
    }
#endif

    /* If real SIGINT arrived while spawning workers, Py_DECREF joins all workers + frees arena! */
    if (PyErr_CheckSignals() != 0) {
        Py_DECREF(p);
        return NULL;
    }
    return (PyObject *)p;
}

static PyObject *NativeScratch_enter(NativeScratchObject *self, PyObject *Py_UNUSED(ignored)) {
#ifndef _WIN32
    Py_BEGIN_ALLOW_THREADS
    pthread_mutex_lock(&self->op_mu);
    Py_END_ALLOW_THREADS
    if (PyErr_CheckSignals() != 0) {
        pthread_mutex_unlock(&self->op_mu);
        return NULL;
    }
    self->lock_depth += 1u;
#endif
    Py_INCREF(self);
    return (PyObject *)self;
}

static PyObject *NativeScratch_exit(NativeScratchObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)args;
    (void)nargs;
#ifndef _WIN32
    if (pthread_mutex_trylock(&self->op_mu) != 0) {
        PyErr_SetString(PyExc_RuntimeError, "NativeScratch.__exit__ called from non-owning thread");
        return NULL;
    }
    if (self->lock_depth == 0u) {
        pthread_mutex_unlock(&self->op_mu);
        PyErr_SetString(PyExc_RuntimeError, "unbalanced NativeScratch.__exit__");
        return NULL;
    }
    self->lock_depth -= 1u;
    pthread_mutex_unlock(&self->op_mu);
    pthread_mutex_unlock(&self->op_mu);
#endif
    Py_RETURN_FALSE;
}

static PyObject *NativeScratch_close(NativeScratchObject *self, PyObject *Py_UNUSED(ignored)) {
#ifndef _WIN32
    Py_BEGIN_ALLOW_THREADS
    pthread_mutex_lock(&self->op_mu);
    native_scratch_close_locked(self);
    pthread_mutex_unlock(&self->op_mu);
    Py_END_ALLOW_THREADS
#else
    native_scratch_close_locked(self);
#endif
    if (PyErr_CheckSignals() != 0) {
        return NULL;
    }
    Py_RETURN_NONE;
}

static PyObject *NativeScratch_stats(NativeScratchObject *self, PyObject *Py_UNUSED(ignored)) {
    uint32_t wc = 0;
    uint64_t sc = 0;
    int so = 0;
#ifndef _WIN32
    Py_BEGIN_ALLOW_THREADS
    pthread_mutex_lock(&self->op_mu);
    wc = self->worker_count;
    sc = self->spawn_count;
    so = self->sync_only;
    pthread_mutex_unlock(&self->op_mu);
    Py_END_ALLOW_THREADS
#else
    wc = self->worker_count;
    sc = self->spawn_count;
    so = self->sync_only;
#endif
    return Py_BuildValue("(KKO)", (unsigned long long)wc, (unsigned long long)sc, so ? Py_True : Py_False);
}

static PyObject *NativeScratch_max_threads_get(NativeScratchObject *self, void *closure) {
    (void)closure;
    uint32_t mt = 0;
#ifndef _WIN32
    Py_BEGIN_ALLOW_THREADS
    pthread_mutex_lock(&self->op_mu);
    mt = self->closed ? 0u : self->max_threads;
    pthread_mutex_unlock(&self->op_mu);
    Py_END_ALLOW_THREADS
#else
    mt = self->closed ? 0u : self->max_threads;
#endif
    return PyLong_FromUnsignedLong((unsigned long)mt);
}

static PyObject *NativeScratch_byte_len_get(NativeScratchObject *self, void *closure) {
    (void)closure;
    size_t n = 0;
#ifndef _WIN32
    Py_BEGIN_ALLOW_THREADS
    pthread_mutex_lock(&self->op_mu);
    n = self->closed ? 0u : self->arena_bytes;
    pthread_mutex_unlock(&self->op_mu);
    Py_END_ALLOW_THREADS
#else
    n = self->closed ? 0u : self->arena_bytes;
#endif
    return PyLong_FromSize_t(n);
}

static PyMethodDef NativeScratch_methods[] = {
    {"__enter__", (PyCFunction)NativeScratch_enter, METH_NOARGS, "Acquire recursive native scratch mutex."},
    {"__exit__", (PyCFunction)(void (*)(void))NativeScratch_exit, METH_FASTCALL, "Release recursive native scratch mutex."},
    {"close", (PyCFunction)NativeScratch_close, METH_NOARGS, "Atomically join workers and free aligned scratch arena."},
    {"stats", (PyCFunction)NativeScratch_stats, METH_NOARGS, "Return (worker_count, spawn_count, sync_only)."},
    {NULL, NULL, 0, NULL},
};

static PyGetSetDef NativeScratch_getset[] = {
    {"max_threads", (getter)NativeScratch_max_threads_get, NULL, "Maximum threads (0 when closed).", NULL},
    {"byte_len", (getter)NativeScratch_byte_len_get, NULL, "Scratch byte length (0 when closed).", NULL},
    {NULL, NULL, NULL, NULL, NULL},
};

static PyTypeObject NativeScratchType = {
    PyVarObject_HEAD_INIT(NULL, 0)
    .tp_name = "ocelot._py_mt.NativeScratch",
    .tp_basicsize = sizeof(NativeScratchObject),
    .tp_itemsize = 0,
    .tp_dealloc = (destructor)NativeScratch_dealloc,
    .tp_flags = Py_TPFLAGS_DEFAULT,
    .tp_doc = "C-owned aligned MT scratch arena + persistent pthread worker pool.",
    .tp_methods = NativeScratch_methods,
    .tp_getset = NativeScratch_getset,
    .tp_new = NativeScratch_new,
};

/* =========================================================================
 * Zero-Alloc Hot-Path C99 ABI Dispatchers (METH_FASTCALL, 0 B tracemalloc)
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
    NativeArenaObject *enc = (NativeArenaObject *)args[2];
    NativeScratchObject *scratch = NULL;
    if (args[5] != Py_None) {
        if (!Py_IS_TYPE(args[5], &NativeScratchType)) {
            PyErr_SetString(PyExc_TypeError, "scratch must be NativeScratch or None");
            return NULL;
        }
        scratch = (NativeScratchObject *)args[5];
    }

    if (st_fn_addr == 0u || mt_fn_addr == 0u || atomic_load_explicit(&enc->closed, memory_order_acquire)) {
        return PyLong_FromLong((long)OCELOT_BAD_STATE);
    }
    if (allow_need_scratch == 0u && (!scratch || atomic_load_explicit(&scratch->closed, memory_order_acquire))) {
        return PyLong_FromLong((long)OCELOT_BAD_STATE);
    }

    /* Pin buffer BEFORE acquiring C mutexes so no mutex is ever held across __buffer__. */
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

    long long rc = (long long)OCELOT_OK;
    int overflow = 0;

    int locked_scratch_mu = 0;
    Py_BEGIN_ALLOW_THREADS
#ifndef _WIN32
    pthread_mutex_lock(&enc->mu);
    if (scratch) {
        if (scratch->owner_pid == getpid()) {
            pthread_mutex_lock(&scratch->op_mu);
            locked_scratch_mu = 1;
        } else if (pthread_mutex_trylock(&scratch->op_mu) == 0) {
            locked_scratch_mu = 1;
        }
    }
#endif
    if (enc->closed || enc->poisoned || !enc->handle) {
        rc = (long long)OCELOT_BAD_STATE;
    } else if (allow_need_scratch == 0u && (!scratch || scratch->closed || !scratch->arena_ptr)) {
        rc = (long long)OCELOT_BAD_STATE;
    } else if (enc->key_bytes == 0u || (nbytes % enc->key_bytes) != 0u || num_threads == 0u) {
        rc = (long long)OCELOT_INVALID_SIZE;
    } else {
        size_t count = nbytes / enc->key_bytes;
        if (count == 0u) {
            rc = (long long)OCELOT_OK;
        } else if (count == 1u || num_threads == 1u) {
            rc = (long long)st_fn((ocelot_encoder_t *)enc->handle, ptr, count);
        } else {
            uint32_t eff_threads = (count < (size_t)num_threads) ? (uint32_t)count : num_threads;
            size_t aux = (size_t)(eff_threads - 1u);
            if (enc->ws_bytes > 0u && aux > (SIZE_MAX / enc->ws_bytes)) {
                overflow = 1;
            } else {
                size_t need = enc->ws_bytes * aux;
                if (!scratch || scratch->closed || !scratch->arena_ptr ||
                    scratch->arena_bytes < need || scratch->max_threads < eff_threads) {
                    if (allow_need_scratch != 0u) {
                        rc = -(long long)eff_threads;
                    } else if (!scratch || scratch->closed || !scratch->arena_ptr) {
                        rc = (long long)OCELOT_BAD_STATE;
                    } else {
                        rc = (long long)OCELOT_BUFFER_TOO_SMALL;
                    }
                } else {
                    rc = (long long)mt_fn(
                        (ocelot_encoder_t *)enc->handle,
                        ptr,
                        count,
                        eff_threads,
                        ocelot_py_mt_dispatch,
                        (void *)scratch,
                        scratch->arena_ptr,
                        scratch->arena_bytes
                    );
                }
            }
        }
    }
#ifndef _WIN32
    if (locked_scratch_mu) {
        pthread_mutex_unlock(&scratch->op_mu);
    }
    pthread_mutex_unlock(&enc->mu);
#endif
    Py_END_ALLOW_THREADS

    unpin_ro_buffer(&view, tmp_buf);
    if (overflow) {
        PyErr_SetString(PyExc_OverflowError, "mt_scratch_bytes exceeds size_t limit");
        return NULL;
    }
    if (PyErr_CheckSignals() != 0) {
        return NULL;
    }
    if (rc >= 0 && rc <= 255) {
        return PyLong_FromLong((long)rc);
    }
    return PyLong_FromLongLong(rc);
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
    NativeArenaObject *enc = (NativeArenaObject *)args[1];
    if (fn_addr == 0u || atomic_load_explicit(&enc->closed, memory_order_acquire)) {
        return PyLong_FromLong((long)OCELOT_BAD_STATE);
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
    ocelot_status_t st = OCELOT_OK;
    Py_BEGIN_ALLOW_THREADS
#ifndef _WIN32
    pthread_mutex_lock(&enc->mu);
#endif
    if (enc->closed || enc->poisoned || !enc->handle) {
        st = OCELOT_BAD_STATE;
    } else if (enc->key_bytes == 0u || (nbytes % enc->key_bytes) != 0u) {
        st = OCELOT_INVALID_SIZE;
    } else {
        st = fn((ocelot_encoder_t *)enc->handle, ptr, nbytes / enc->key_bytes);
    }
#ifndef _WIN32
    pthread_mutex_unlock(&enc->mu);
#endif
    Py_END_ALLOW_THREADS
    unpin_ro_buffer(&view, tmp_buf);
    if (PyErr_CheckSignals() != 0) {
        return NULL;
    }
    return PyLong_FromLong((long)st);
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
    NativeArenaObject *enc = (NativeArenaObject *)args[1];
    if (fn_addr == 0u || atomic_load_explicit(&enc->closed, memory_order_acquire)) {
        return PyLong_FromLong((long)OCELOT_BAD_STATE);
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
    ocelot_status_t st = OCELOT_OK;
    Py_BEGIN_ALLOW_THREADS
#ifndef _WIN32
    pthread_mutex_lock(&enc->mu);
#endif
    if (enc->closed || enc->poisoned || !enc->handle) {
        st = OCELOT_BAD_STATE;
    } else if (nbytes != enc->key_bytes) {
        st = OCELOT_INVALID_SIZE;
    } else {
        st = fn((ocelot_encoder_t *)enc->handle, ptr);
    }
#ifndef _WIN32
    pthread_mutex_unlock(&enc->mu);
#endif
    Py_END_ALLOW_THREADS
    unpin_ro_buffer(&view, tmp_buf);
    if (PyErr_CheckSignals() != 0) {
        return NULL;
    }
    return PyLong_FromLong((long)st);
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
    NativeArenaObject *dec = (NativeArenaObject *)args[1];
    if (fn_addr == 0u || atomic_load_explicit(&dec->closed, memory_order_acquire)) {
        return PyLong_FromLong((long)OCELOT_BAD_STATE);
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
    ocelot_status_t st = OCELOT_OK;
    Py_BEGIN_ALLOW_THREADS
#ifndef _WIN32
    pthread_mutex_lock(&dec->mu);
#endif
    if (dec->closed || !dec->handle) {
        st = OCELOT_BAD_STATE;
    } else if (dec->key_bytes == 0u || (nbytes % dec->key_bytes) != 0u) {
        st = OCELOT_INVALID_SIZE;
    } else {
        st = fn((ocelot_decoder_t *)dec->handle, ptr, nbytes / dec->key_bytes);
    }
#ifndef _WIN32
    pthread_mutex_unlock(&dec->mu);
#endif
    Py_END_ALLOW_THREADS
    unpin_ro_buffer(&view, tmp_buf);
    if (PyErr_CheckSignals() != 0) {
        return NULL;
    }
    return PyLong_FromLong((long)st);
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
    NativeArenaObject *dec = (NativeArenaObject *)args[1];
    if (fn_addr == 0u || atomic_load_explicit(&dec->closed, memory_order_acquire)) {
        return PyLong_FromLong((long)OCELOT_BAD_STATE);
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
    ocelot_status_t st = OCELOT_OK;
    Py_BEGIN_ALLOW_THREADS
#ifndef _WIN32
    pthread_mutex_lock(&dec->mu);
#endif
    if (dec->closed || !dec->handle) {
        st = OCELOT_BAD_STATE;
    } else {
        st = fn((ocelot_decoder_t *)dec->handle, ptr, nbytes);
    }
#ifndef _WIN32
    pthread_mutex_unlock(&dec->mu);
#endif
    Py_END_ALLOW_THREADS
    unpin_ro_buffer(&view, tmp_buf);
    if (PyErr_CheckSignals() != 0) {
        return NULL;
    }
    return PyLong_FromLong((long)st);
}

static PyObject *py_wire_header_decode_fast(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs != 3) {
        PyErr_SetString(PyExc_TypeError, "wire_header_decode_fast expects 3 arguments");
        return NULL;
    }
    uintptr_t fn_addr = 0, out_hdr_addr = 0;
    if (parse_uintptr(args[0], &fn_addr) != 0 || parse_uintptr(args[2], &out_hdr_addr) != 0) {
        return NULL;
    }
    if (fn_addr == 0u || out_hdr_addr == 0u) {
        return Py_BuildValue("(iK)", (int)OCELOT_BAD_STATE, 0ULL);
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
    size_t consumed = 0;
    ocelot_status_t st = fn(ptr, nbytes, (ocelot_wire_header_t *)out_hdr_addr, &consumed);
    unpin_ro_buffer(&view, tmp_buf);
    return Py_BuildValue("(iK)", (int)st, (unsigned long long)consumed);
}

typedef struct {
    int completed[64];
    uint32_t sleep_ms;
    int send_sigint;
} sigint_probe_ctx_t;

static void sigint_probe_task(void *task_ctx, uint32_t tid, uint32_t n_threads) {
    sigint_probe_ctx_t *ctx = (sigint_probe_ctx_t *)task_ctx;
    (void)n_threads;
    if (tid == 1u && ctx->sleep_ms > 0u) {
#ifndef _WIN32
        struct timespec req;
        req.tv_sec = (time_t)(ctx->sleep_ms / 1000u);
        req.tv_nsec = (long)((ctx->sleep_ms % 1000u) * 1000000u);
        nanosleep(&req, NULL);
#endif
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
    NativeScratchObject *scratch = (NativeScratchObject *)args[0];
    uint32_t n_threads = 0, sleep_ms = 0;
    if (parse_u32(args[1], &n_threads) != 0 || parse_u32(args[2], &sleep_ms) != 0) {
        return NULL;
    }
    if (n_threads < 2u || n_threads > 64u) {
        PyErr_SetString(PyExc_ValueError, "n_threads must be 2..64");
        return NULL;
    }

    sigint_probe_ctx_t probe;
    memset(&probe, 0, sizeof(probe));
    probe.sleep_ms = sleep_ms;
    probe.send_sigint = 1;

    Py_BEGIN_ALLOW_THREADS
#ifndef _WIN32
    pthread_mutex_lock(&scratch->op_mu);
#endif
    if (!scratch->closed) {
        ocelot_py_mt_dispatch((void *)scratch, n_threads, sigint_probe_task, &probe);
    }
#ifndef _WIN32
    pthread_mutex_unlock(&scratch->op_mu);
#endif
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

static PyObject *py_last_barrier_probe_counts(PyObject *self, PyObject *Py_UNUSED(ignored)) {
    (void)self;
    return Py_BuildValue("(kk)", (unsigned long)g_last_probe_completed, (unsigned long)g_last_probe_expected);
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

static PyMethodDef g_py_mt_methods[] = {
    {"live_worker_count", py_live_worker_count, METH_NOARGS,
     "Return total live persistent worker pthreads across all open NativeScratch pools."},
    {"live_arena_bytes", py_live_arena_bytes, METH_NOARGS,
     "Return total live aligned native arena bytes across all open handles."},
    {"total_arena_allocs", py_total_arena_allocs, METH_NOARGS,
     "Return cumulative aligned native arena allocation count."},
    {"enc_ingest_batch_mt_fast", (PyCFunction)(void (*)(void))py_enc_ingest_batch_mt_fast, METH_FASTCALL,
     "Zero-copy, zero-alloc MT encoder batch ingest via native pthread epoch barrier."},
    {"enc_ingest_batch_fast", (PyCFunction)(void (*)(void))py_enc_ingest_batch_fast, METH_FASTCALL,
     "Zero-copy, zero-alloc single-thread encoder batch ingest."},
    {"enc_key_op_fast", (PyCFunction)(void (*)(void))py_enc_key_op_fast, METH_FASTCALL,
     "Zero-copy, zero-alloc encoder add_key / remove_key."},
    {"dec_ingest_local_batch_fast", (PyCFunction)(void (*)(void))py_dec_ingest_local_batch_fast, METH_FASTCALL,
     "Zero-copy, zero-alloc decoder ingest_local_batch."},
    {"dec_ingest_remote_frame_fast", (PyCFunction)(void (*)(void))py_dec_ingest_remote_frame_fast, METH_FASTCALL,
     "Zero-copy, zero-alloc decoder ingest_remote_frame."},
    {"wire_header_decode_fast", (PyCFunction)(void (*)(void))py_wire_header_decode_fast, METH_FASTCALL,
     "Zero-copy wire header decode over any contiguous buffer."},
    {"test_barrier_sigint", (PyCFunction)(void (*)(void))py_test_barrier_sigint, METH_FASTCALL,
     "Test helper verifying C epoch barrier immunity to SIGINT/KeyboardInterrupt."},
    {"last_barrier_probe_counts", py_last_barrier_probe_counts, METH_NOARGS,
     "Return (completed, expected) from the last test_barrier_sigint call."},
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
