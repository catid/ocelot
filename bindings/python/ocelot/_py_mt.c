/* Binding-local native CPython extension for catid/ocelot Python bindings.
 *
 * Provides:
 *   1. Zero-copy stack Py_buffer borrowing (PyBUF_SIMPLE) with 0 B tracemalloc
 *      overhead for contiguous bytes, bytearray, and read-only memoryview inputs.
 *   2. Persistent generation-barrier pthread pool whose dispatch barrier runs
 *      100% in C with the GIL released, immune to KeyboardInterrupt / BaseException
 *      mid-dispatch (closing P0-7a/b and P0-11 without touching libocelot.so).
 */
#define PY_SSIZE_T_CLEAN
#include <Python.h>

#include <limits.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#ifndef _WIN32
#include <pthread.h>
#endif

#define OCELOT_STATUS_OK 0
#define OCELOT_STATUS_INVALID_SIZE 3
#define OCELOT_STATUS_BUFFER_TOO_SMALL 7
#define OCELOT_STATUS_BAD_STATE 12

typedef void (*ocelot_task_fn_t)(void *task_ctx, uint32_t thread_idx, uint32_t num_threads);
typedef void (*ocelot_thread_fn_t)(
    void *pool_ctx,
    uint32_t num_threads,
    ocelot_task_fn_t task_fn,
    void *task_ctx
);
typedef int32_t (*ocelot_ingest_st_fn_t)(void *enc, const void *keys, size_t key_count);
typedef int32_t (*ocelot_ingest_mt_fn_t)(
    void *enc,
    const void *keys,
    size_t key_count,
    uint32_t num_threads,
    ocelot_thread_fn_t thread_fn,
    void *pool_ctx,
    void *mt_scratch,
    size_t mt_scratch_bytes
);
typedef int32_t (*ocelot_buf_bytes_fn_t)(void *handle, const void *buf, size_t len);
typedef int32_t (*ocelot_key_fn_t)(void *handle, const void *key);
typedef int32_t (*ocelot_hdr_decode_fn_t)(
    const void *buf,
    size_t len,
    void *out_hdr,
    size_t *out_consumed
);

typedef struct ocelot_py_mt_pool ocelot_py_mt_pool_t;

typedef struct {
    ocelot_py_mt_pool_t *pool;
    uint32_t tid;
} ocelot_py_worker_arg_t;

struct ocelot_py_mt_pool {
#ifndef _WIN32
    pthread_mutex_t mu;
    pthread_cond_t cv;
    pthread_t *workers;
    ocelot_py_worker_arg_t *worker_args;
#endif
    uint32_t max_threads;
    uint32_t worker_count;
    uint32_t active_threads;
    uint32_t pending;
    uint64_t generation;
    uint64_t spawn_count;
    int stop;
    int sync_only;
    ocelot_task_fn_t task_fn;
    void *task_ctx;
};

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

/* Zero-copy buffer borrow via stack Py_buffer (PyBUF_SIMPLE).
 * Allocates strictly 0 bytes for contiguous bytes, bytearray, and read-only memoryview.
 * Only falls back to malloc + PyBuffer_ToContiguous for non-contiguous strided views.
 */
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

#ifndef _WIN32
static void *ocelot_py_worker_main(void *arg) {
    ocelot_py_worker_arg_t *wa = (ocelot_py_worker_arg_t *)arg;
    ocelot_py_mt_pool_t *p = wa->pool;
    uint32_t tid = wa->tid;
    uint64_t seen_gen = 0;

    for (;;) {
        ocelot_task_fn_t fn = NULL;
        void *ctx = NULL;
        uint32_t n_thr = 0;

        pthread_mutex_lock(&p->mu);
        while (!p->stop && p->generation == seen_gen) {
            pthread_cond_wait(&p->cv, &p->mu);
        }
        if (p->stop) {
            pthread_mutex_unlock(&p->mu);
            return NULL;
        }
        seen_gen = p->generation;
        fn = p->task_fn;
        ctx = p->task_ctx;
        n_thr = p->active_threads;
        pthread_mutex_unlock(&p->mu);

        if (tid < n_thr && fn != NULL) {
            fn(ctx, tid, n_thr);
        }

        pthread_mutex_lock(&p->mu);
        if (p->pending > 0u) {
            p->pending -= 1u;
        }
        if (p->pending == 0u) {
            pthread_cond_broadcast(&p->cv);
        }
        pthread_mutex_unlock(&p->mu);
    }
}
#endif

/* Hard interrupt-immune epoch-barrier dispatch callback invoked by libocelot. */
static void ocelot_py_mt_dispatch(
    void *pool_ctx,
    uint32_t n_threads,
    ocelot_task_fn_t task_fn,
    void *task_ctx
) {
    if (!task_fn || n_threads == 0u) {
        return;
    }
    ocelot_py_mt_pool_t *p = (ocelot_py_mt_pool_t *)pool_ctx;
#ifdef _WIN32
    (void)p;
    for (uint32_t tid = 0; tid < n_threads; ++tid) {
        task_fn(task_ctx, tid, n_threads);
    }
#else
    if (!p || n_threads == 1u || p->sync_only || p->worker_count < (n_threads - 1u)) {
        for (uint32_t tid = 0; tid < n_threads; ++tid) {
            task_fn(task_ctx, tid, n_threads);
        }
        return;
    }

    pthread_mutex_lock(&p->mu);
    p->task_fn = task_fn;
    p->task_ctx = task_ctx;
    p->active_threads = n_threads;
    p->pending = p->worker_count;
    p->generation += 1u;
    pthread_cond_broadcast(&p->cv);
    pthread_mutex_unlock(&p->mu);

    /* Calling thread runs partition 0 concurrently with persistent workers 1..n-1. */
    task_fn(task_ctx, 0u, n_threads);

    /* Hard epoch barrier in C (GIL released, immune to KeyboardInterrupt / EINTR). */
    pthread_mutex_lock(&p->mu);
    while (p->pending > 0u) {
        pthread_cond_wait(&p->cv, &p->mu);
    }
    p->task_fn = NULL;
    p->task_ctx = NULL;
    p->active_threads = 0u;
    pthread_mutex_unlock(&p->mu);
#endif
}

static PyObject *py_pool_create(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs < 1 || nargs > 2) {
        PyErr_SetString(PyExc_TypeError, "pool_create(max_threads[, fail_after]) expects 1 or 2 arguments");
        return NULL;
    }
    uint32_t max_threads = 0;
    if (parse_u32(args[0], &max_threads) != 0) {
        return NULL;
    }
    if (max_threads < 1u) {
        PyErr_SetString(PyExc_ValueError, "max_threads must be >= 1");
        return NULL;
    }
    long long fail_after = -1;
    if (nargs == 2) {
        fail_after = PyLong_AsLongLong(args[1]);
        if (fail_after == -1 && PyErr_Occurred()) {
            return NULL;
        }
    }

    ocelot_py_mt_pool_t *p = (ocelot_py_mt_pool_t *)calloc(1u, sizeof(*p));
    if (!p) {
        return PyErr_NoMemory();
    }
    p->max_threads = max_threads;

#ifdef _WIN32
    p->sync_only = (max_threads > 1u) ? 1 : 0;
#else
    if (pthread_mutex_init(&p->mu, NULL) != 0) {
        free(p);
        return PyErr_NoMemory();
    }
    if (pthread_cond_init(&p->cv, NULL) != 0) {
        pthread_mutex_destroy(&p->mu);
        free(p);
        return PyErr_NoMemory();
    }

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
                p->worker_args[i].pool = p;
                p->worker_args[i].tid = i + 1u;
                int forced_fail = (fail_after >= 0 && (long long)i >= fail_after);
                if (forced_fail ||
                    pthread_create(&p->workers[i], NULL, ocelot_py_worker_main, &p->worker_args[i]) != 0) {
                    /* Cleanly stop and join any already-started workers, then run synchronously. */
                    p->sync_only = 1;
                    if (i > 0u) {
                        pthread_mutex_lock(&p->mu);
                        p->stop = 1;
                        pthread_cond_broadcast(&p->cv);
                        pthread_mutex_unlock(&p->mu);
                        for (uint32_t j = 0; j < i; ++j) {
                            pthread_join(p->workers[j], NULL);
                        }
                        pthread_mutex_lock(&p->mu);
                        p->stop = 0;
                        pthread_mutex_unlock(&p->mu);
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
            }
            Py_END_ALLOW_THREADS
        }
    }
#endif

    return PyLong_FromUnsignedLongLong((unsigned long long)(uintptr_t)p);
}

static PyObject *py_pool_destroy(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs != 1) {
        PyErr_SetString(PyExc_TypeError, "pool_destroy(pool_addr) expects 1 argument");
        return NULL;
    }
    uintptr_t addr = 0;
    if (parse_uintptr(args[0], &addr) != 0) {
        return NULL;
    }
    if (addr == 0u) {
        Py_RETURN_NONE;
    }
    ocelot_py_mt_pool_t *p = (ocelot_py_mt_pool_t *)addr;
#ifndef _WIN32
    if (p->worker_count > 0u && p->workers != NULL) {
        Py_BEGIN_ALLOW_THREADS
        pthread_mutex_lock(&p->mu);
        p->stop = 1;
        pthread_cond_broadcast(&p->cv);
        pthread_mutex_unlock(&p->mu);
        for (uint32_t i = 0; i < p->worker_count; ++i) {
            pthread_join(p->workers[i], NULL);
        }
        Py_END_ALLOW_THREADS
    }
    free(p->workers);
    free(p->worker_args);
    p->workers = NULL;
    p->worker_args = NULL;
    p->worker_count = 0u;
    pthread_cond_destroy(&p->cv);
    pthread_mutex_destroy(&p->mu);
#endif
    free(p);
    Py_RETURN_NONE;
}

static PyObject *py_pool_stats(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs != 1) {
        PyErr_SetString(PyExc_TypeError, "pool_stats(pool_addr) expects 1 argument");
        return NULL;
    }
    uintptr_t addr = 0;
    if (parse_uintptr(args[0], &addr) != 0) {
        return NULL;
    }
    if (addr == 0u) {
        return Py_BuildValue("(KKO)", 0ULL, 0ULL, Py_False);
    }
    ocelot_py_mt_pool_t *p = (ocelot_py_mt_pool_t *)addr;
    return Py_BuildValue(
        "(KKO)",
        (unsigned long long)p->worker_count,
        (unsigned long long)p->spawn_count,
        p->sync_only ? Py_True : Py_False
    );
}

/* Hot-path MT batch ingest: zero-copy stack Py_buffer + native pthread pool dispatch.
 * Allocates strictly 0 B in tracemalloc on all contiguous inputs (including 256 KiB RO memoryview).
 */
static PyObject *py_ingest_batch_mt_fast(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs != 12) {
        PyErr_SetString(PyExc_TypeError, "ingest_batch_mt_fast expects 12 arguments");
        return NULL;
    }
    uintptr_t st_fn_addr = 0, mt_fn_addr = 0, handle_addr = 0, pool_addr = 0, scratch_addr = 0;
    size_t key_bytes = 0, ws_bytes = 0, scratch_bytes = 0;
    uint32_t num_threads = 0, scratch_max_threads = 0, allow_need_scratch = 0;

    if (parse_uintptr(args[0], &st_fn_addr) != 0 ||
        parse_uintptr(args[1], &mt_fn_addr) != 0 ||
        parse_uintptr(args[2], &handle_addr) != 0 ||
        parse_size_t(args[4], &key_bytes) != 0 ||
        parse_u32(args[5], &num_threads) != 0 ||
        parse_size_t(args[6], &ws_bytes) != 0 ||
        parse_uintptr(args[7], &pool_addr) != 0 ||
        parse_uintptr(args[8], &scratch_addr) != 0 ||
        parse_size_t(args[9], &scratch_bytes) != 0 ||
        parse_u32(args[10], &scratch_max_threads) != 0 ||
        parse_u32(args[11], &allow_need_scratch) != 0) {
        return NULL;
    }

    if (st_fn_addr == 0u || mt_fn_addr == 0u || handle_addr == 0u) {
        return PyLong_FromLong(OCELOT_STATUS_BAD_STATE);
    }

    Py_buffer view;
    const void *ptr = NULL;
    size_t nbytes = 0;
    void *tmp_buf = NULL;
    if (pin_ro_buffer(args[3], &view, &ptr, &nbytes, &tmp_buf) != 0) {
        return NULL;
    }

    if (key_bytes == 0u || (nbytes % key_bytes) != 0u || num_threads == 0u) {
        unpin_ro_buffer(&view, tmp_buf);
        return PyLong_FromLong(OCELOT_STATUS_INVALID_SIZE);
    }

    size_t count = nbytes / key_bytes;
    if (count == 0u) {
        unpin_ro_buffer(&view, tmp_buf);
        return PyLong_FromLong(OCELOT_STATUS_OK);
    }

    ocelot_ingest_st_fn_t st_fn = NULL;
    ocelot_ingest_mt_fn_t mt_fn = NULL;
    memcpy(&st_fn, &st_fn_addr, sizeof(st_fn));
    memcpy(&mt_fn, &mt_fn_addr, sizeof(mt_fn));
    void *handle = (void *)handle_addr;

    if (count == 1u || num_threads == 1u) {
        int32_t st = OCELOT_STATUS_OK;
        Py_BEGIN_ALLOW_THREADS
        st = st_fn(handle, ptr, count);
        Py_END_ALLOW_THREADS
        unpin_ro_buffer(&view, tmp_buf);
        if (PyErr_CheckSignals() != 0) {
            return NULL;
        }
        return PyLong_FromLong((long)st);
    }

    uint32_t eff_threads = (count < (size_t)num_threads) ? (uint32_t)count : num_threads;
    if (ws_bytes > 0u && (size_t)eff_threads > (SIZE_MAX / ws_bytes)) {
        unpin_ro_buffer(&view, tmp_buf);
        PyErr_SetString(PyExc_OverflowError, "mt_scratch_bytes exceeds size_t limit");
        return NULL;
    }
    size_t need = ws_bytes * (size_t)eff_threads;

    if (pool_addr == 0u || scratch_addr == 0u || scratch_bytes < need || scratch_max_threads < eff_threads) {
        unpin_ro_buffer(&view, tmp_buf);
        if (allow_need_scratch != 0u) {
            return PyLong_FromLongLong(-(long long)eff_threads);
        }
        if (pool_addr == 0u || scratch_addr == 0u) {
            return PyLong_FromLong(OCELOT_STATUS_BAD_STATE);
        }
        return PyLong_FromLong(OCELOT_STATUS_BUFFER_TOO_SMALL);
    }

    int32_t st = OCELOT_STATUS_OK;
    Py_BEGIN_ALLOW_THREADS
    st = mt_fn(
        handle,
        ptr,
        count,
        eff_threads,
        ocelot_py_mt_dispatch,
        (void *)pool_addr,
        (void *)scratch_addr,
        scratch_bytes
    );
    Py_END_ALLOW_THREADS

    unpin_ro_buffer(&view, tmp_buf);
    if (PyErr_CheckSignals() != 0) {
        return NULL;
    }
    return PyLong_FromLong((long)st);
}

static PyObject *py_call_buf_count_fast(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs != 4) {
        PyErr_SetString(PyExc_TypeError, "call_buf_count_fast expects 4 arguments");
        return NULL;
    }
    uintptr_t fn_addr = 0, handle_addr = 0;
    size_t elem_bytes = 0;
    if (parse_uintptr(args[0], &fn_addr) != 0 ||
        parse_uintptr(args[1], &handle_addr) != 0 ||
        parse_size_t(args[3], &elem_bytes) != 0) {
        return NULL;
    }
    if (fn_addr == 0u || handle_addr == 0u) {
        return PyLong_FromLong(OCELOT_STATUS_BAD_STATE);
    }
    Py_buffer view;
    const void *ptr = NULL;
    size_t nbytes = 0;
    void *tmp_buf = NULL;
    if (pin_ro_buffer(args[2], &view, &ptr, &nbytes, &tmp_buf) != 0) {
        return NULL;
    }
    if (elem_bytes == 0u || (nbytes % elem_bytes) != 0u) {
        unpin_ro_buffer(&view, tmp_buf);
        return PyLong_FromLong(OCELOT_STATUS_INVALID_SIZE);
    }
    ocelot_ingest_st_fn_t fn = NULL;
    memcpy(&fn, &fn_addr, sizeof(fn));
    int32_t st = OCELOT_STATUS_OK;
    Py_BEGIN_ALLOW_THREADS
    st = fn((void *)handle_addr, ptr, nbytes / elem_bytes);
    Py_END_ALLOW_THREADS
    unpin_ro_buffer(&view, tmp_buf);
    if (PyErr_CheckSignals() != 0) {
        return NULL;
    }
    return PyLong_FromLong((long)st);
}

static PyObject *py_call_buf_bytes_fast(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs != 3) {
        PyErr_SetString(PyExc_TypeError, "call_buf_bytes_fast expects 3 arguments");
        return NULL;
    }
    uintptr_t fn_addr = 0, handle_addr = 0;
    if (parse_uintptr(args[0], &fn_addr) != 0 ||
        parse_uintptr(args[1], &handle_addr) != 0) {
        return NULL;
    }
    if (fn_addr == 0u || handle_addr == 0u) {
        return PyLong_FromLong(OCELOT_STATUS_BAD_STATE);
    }
    Py_buffer view;
    const void *ptr = NULL;
    size_t nbytes = 0;
    void *tmp_buf = NULL;
    if (pin_ro_buffer(args[2], &view, &ptr, &nbytes, &tmp_buf) != 0) {
        return NULL;
    }
    ocelot_buf_bytes_fn_t fn = NULL;
    memcpy(&fn, &fn_addr, sizeof(fn));
    int32_t st = OCELOT_STATUS_OK;
    Py_BEGIN_ALLOW_THREADS
    st = fn((void *)handle_addr, ptr, nbytes);
    Py_END_ALLOW_THREADS
    unpin_ro_buffer(&view, tmp_buf);
    if (PyErr_CheckSignals() != 0) {
        return NULL;
    }
    return PyLong_FromLong((long)st);
}

static PyObject *py_call_key_fast(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs != 4) {
        PyErr_SetString(PyExc_TypeError, "call_key_fast expects 4 arguments");
        return NULL;
    }
    uintptr_t fn_addr = 0, handle_addr = 0;
    size_t expected_bytes = 0;
    if (parse_uintptr(args[0], &fn_addr) != 0 ||
        parse_uintptr(args[1], &handle_addr) != 0 ||
        parse_size_t(args[3], &expected_bytes) != 0) {
        return NULL;
    }
    if (fn_addr == 0u || handle_addr == 0u) {
        return PyLong_FromLong(OCELOT_STATUS_BAD_STATE);
    }
    Py_buffer view;
    const void *ptr = NULL;
    size_t nbytes = 0;
    void *tmp_buf = NULL;
    if (pin_ro_buffer(args[2], &view, &ptr, &nbytes, &tmp_buf) != 0) {
        return NULL;
    }
    if (nbytes != expected_bytes) {
        unpin_ro_buffer(&view, tmp_buf);
        return PyLong_FromLong(OCELOT_STATUS_INVALID_SIZE);
    }
    ocelot_key_fn_t fn = NULL;
    memcpy(&fn, &fn_addr, sizeof(fn));
    int32_t st = OCELOT_STATUS_OK;
    Py_BEGIN_ALLOW_THREADS
    st = fn((void *)handle_addr, ptr);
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
    if (parse_uintptr(args[0], &fn_addr) != 0 ||
        parse_uintptr(args[2], &out_hdr_addr) != 0) {
        return NULL;
    }
    if (fn_addr == 0u || out_hdr_addr == 0u) {
        return Py_BuildValue("(iK)", OCELOT_STATUS_BAD_STATE, 0ULL);
    }
    Py_buffer view;
    const void *ptr = NULL;
    size_t nbytes = 0;
    void *tmp_buf = NULL;
    if (pin_ro_buffer(args[1], &view, &ptr, &nbytes, &tmp_buf) != 0) {
        return NULL;
    }
    ocelot_hdr_decode_fn_t fn = NULL;
    memcpy(&fn, &fn_addr, sizeof(fn));
    size_t consumed = 0;
    int32_t st = fn(ptr, nbytes, (void *)out_hdr_addr, &consumed);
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

/* Regression test helper: fires SIGINT on tid=0 while worker tid=1 sleeps inside
 * native task_fn, verifying that the C epoch barrier waits until ALL workers finish
 * writing to stack-allocated `probe` BEFORE returning and ONLY THEN delivers KeyboardInterrupt.
 */
static PyObject *py_test_barrier_sigint(PyObject *self, PyObject *const *args, Py_ssize_t nargs) {
    (void)self;
    if (nargs != 3) {
        PyErr_SetString(PyExc_TypeError, "test_barrier_sigint(pool_addr, n_threads, sleep_ms) expects 3 arguments");
        return NULL;
    }
    uintptr_t pool_addr = 0;
    uint32_t n_threads = 0, sleep_ms = 0;
    if (parse_uintptr(args[0], &pool_addr) != 0 ||
        parse_u32(args[1], &n_threads) != 0 ||
        parse_u32(args[2], &sleep_ms) != 0) {
        return NULL;
    }
    if (pool_addr == 0u || n_threads < 2u || n_threads > 64u) {
        PyErr_SetString(PyExc_ValueError, "invalid pool_addr or n_threads (must be 2..64)");
        return NULL;
    }

    sigint_probe_ctx_t probe;
    memset(&probe, 0, sizeof(probe));
    probe.sleep_ms = sleep_ms;
    probe.send_sigint = 1;

    Py_BEGIN_ALLOW_THREADS
    ocelot_py_mt_dispatch((void *)pool_addr, n_threads, sigint_probe_task, &probe);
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

static PyMethodDef g_py_mt_methods[] = {
    {"pool_create", (PyCFunction)(void (*)(void))py_pool_create, METH_FASTCALL,
     "Create a persistent native pthread worker pool."},
    {"pool_destroy", (PyCFunction)(void (*)(void))py_pool_destroy, METH_FASTCALL,
     "Stop, join, and destroy a native pthread worker pool."},
    {"pool_stats", (PyCFunction)(void (*)(void))py_pool_stats, METH_FASTCALL,
     "Return (worker_count, spawn_count, sync_only) for a native pool."},
    {"ingest_batch_mt_fast", (PyCFunction)(void (*)(void))py_ingest_batch_mt_fast, METH_FASTCALL,
     "Zero-copy, zero-alloc MT batch ingest via native pthread epoch barrier."},
    {"call_buf_count_fast", (PyCFunction)(void (*)(void))py_call_buf_count_fast, METH_FASTCALL,
     "Zero-copy, zero-alloc buffer-by-element-count C API invocation."},
    {"call_buf_bytes_fast", (PyCFunction)(void (*)(void))py_call_buf_bytes_fast, METH_FASTCALL,
     "Zero-copy, zero-alloc buffer-by-byte-length C API invocation."},
    {"call_key_fast", (PyCFunction)(void (*)(void))py_call_key_fast, METH_FASTCALL,
     "Zero-copy, zero-alloc fixed-width single-key C API invocation."},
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
    "Zero-allocation native buffer pin and persistent pthread pool for ocelot Python bindings.",
    -1,
    g_py_mt_methods,
    NULL,
    NULL,
    NULL,
    NULL,
};

PyMODINIT_FUNC PyInit__py_mt(void) {
    return PyModule_Create(&g_py_mt_module);
}
