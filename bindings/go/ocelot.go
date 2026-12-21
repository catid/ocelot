// Package ocelot provides safe, idiomatic Go bindings for catid/ocelot (OCELOT_1.0, all 61 exports).
package ocelot

/*
#cgo CFLAGS: -std=c99 -I${SRCDIR}/../../include -DOCELOT_STATIC=1
#cgo !windows LDFLAGS: ${SRCDIR}/native/libocelot.a -lstdc++ -lpthread
#cgo windows LDFLAGS: ${SRCDIR}/native/libocelot.a -lstdc++ -lpthread -lbcrypt

#define _POSIX_C_SOURCE 200112L
#include <ocelot.h>
#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
#include <cpuid.h>
#endif

static int ocelot_go_cpu_has_ssse3(void) {
#if defined(__x86_64__) || defined(_M_X64) || defined(__i386__) || defined(_M_IX86)
    unsigned int eax = 0, ebx = 0, ecx = 0, edx = 0;
    if (__get_cpuid(1, &eax, &ebx, &ecx, &edx)) {
        return (int)((ecx >> 9) & 1u);
    }
    return 0;
#else
    return 0;
#endif
}
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#include <malloc.h>
#endif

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

struct ocelot_go_mt_pool_s {
    pthread_mutex_t mu;
    pthread_cond_t cv_work;
    pthread_cond_t cv_done;
    pthread_t *threads;
    ocelot_go_worker_slot_t *slots;
    uint32_t max_threads;
    uint32_t num_workers;
    uint32_t active_workers;
    uint32_t remaining;
    uint64_t generation;
    uint64_t total_pthreads_created;
    uint64_t total_dispatches;
    ocelot_task_fn_t task_fn;
    void *task_ctx;
    uint32_t task_n_threads;
    int shutdown;
};

static void *ocelot_go_worker_main(void *raw_slot) {
    ocelot_go_worker_slot_t *slot = (ocelot_go_worker_slot_t *)raw_slot;
    ocelot_go_mt_pool_t *p = slot->pool;
    const uint32_t widx = slot->worker_idx;
    const uint32_t tid = widx + 1u;
    uint64_t seen_gen = 0u;

    pthread_mutex_lock(&p->mu);
    for (;;) {
        while (!p->shutdown && p->generation == seen_gen) {
            pthread_cond_wait(&p->cv_work, &p->mu);
        }
        if (p->shutdown) {
            pthread_mutex_unlock(&p->mu);
            return NULL;
        }
        seen_gen = p->generation;
        if (widx >= p->active_workers) {
            continue;
        }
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

static ocelot_go_mt_pool_t *ocelot_go_mt_pool_new(uint32_t max_threads) {
    if (max_threads == 0u) return NULL;
    ocelot_go_mt_pool_t *p = (ocelot_go_mt_pool_t *)calloc(1u, sizeof(ocelot_go_mt_pool_t));
    if (!p) return NULL;
    if (pthread_mutex_init(&p->mu, NULL) != 0) {
        free(p);
        return NULL;
    }
    if (pthread_cond_init(&p->cv_work, NULL) != 0) {
        pthread_mutex_destroy(&p->mu);
        free(p);
        return NULL;
    }
    if (pthread_cond_init(&p->cv_done, NULL) != 0) {
        pthread_cond_destroy(&p->cv_work);
        pthread_mutex_destroy(&p->mu);
        free(p);
        return NULL;
    }
    p->max_threads = max_threads;
    uint32_t want_workers = (max_threads > 1u) ? (max_threads - 1u) : 0u;
    if (want_workers > 0u) {
        p->threads = (pthread_t *)calloc(want_workers, sizeof(pthread_t));
        p->slots = (ocelot_go_worker_slot_t *)calloc(want_workers, sizeof(ocelot_go_worker_slot_t));
        if (!p->threads || !p->slots) {
            free(p->threads);
            free(p->slots);
            pthread_cond_destroy(&p->cv_done);
            pthread_cond_destroy(&p->cv_work);
            pthread_mutex_destroy(&p->mu);
            free(p);
            return NULL;
        }
        for (uint32_t w = 0u; w < want_workers; ++w) {
            p->slots[w].pool = p;
            p->slots[w].worker_idx = w;
            if (pthread_create(&p->threads[w], NULL, ocelot_go_worker_main, &p->slots[w]) != 0) {
                break;
            }
            p->num_workers = w + 1u;
            p->total_pthreads_created++;
        }
    }
    return p;
}

static void ocelot_go_mt_pool_free(ocelot_go_mt_pool_t *p) {
    if (!p) return;
    if (p->num_workers > 0u) {
        pthread_mutex_lock(&p->mu);
        p->shutdown = 1;
        pthread_cond_broadcast(&p->cv_work);
        pthread_mutex_unlock(&p->mu);
        for (uint32_t i = 0u; i < p->num_workers; ++i) {
            pthread_join(p->threads[i], NULL);
        }
    }
    pthread_cond_destroy(&p->cv_done);
    pthread_cond_destroy(&p->cv_work);
    pthread_mutex_destroy(&p->mu);
    free(p->threads);
    free(p->slots);
    free(p);
}

static void ocelot_go_mt_pool_stats(
    ocelot_go_mt_pool_t *p,
    uint32_t *out_num_workers,
    uint64_t *out_created,
    uint64_t *out_dispatches
) {
    if (!p) {
        if (out_num_workers) *out_num_workers = 0u;
        if (out_created) *out_created = 0u;
        if (out_dispatches) *out_dispatches = 0u;
        return;
    }
    pthread_mutex_lock(&p->mu);
    if (out_num_workers) *out_num_workers = p->num_workers;
    if (out_created) *out_created = p->total_pthreads_created;
    if (out_dispatches) *out_dispatches = p->total_dispatches;
    pthread_mutex_unlock(&p->mu);
}

static void ocelot_go_pthread_runner(
    void *pool_ctx,
    uint32_t num_threads,
    ocelot_task_fn_t task_fn,
    void *task_ctx
) {
    if (!task_fn || num_threads == 0u) return;
    if (num_threads == 1u) {
        task_fn(task_ctx, 0u, 1u);
        return;
    }
    ocelot_go_mt_pool_t *p = (ocelot_go_mt_pool_t *)pool_ctx;
    if (!p || p->num_workers == 0u) {
        for (uint32_t i = 0u; i < num_threads; ++i) {
            task_fn(task_ctx, i, num_threads);
        }
        return;
    }
    uint32_t active = num_threads - 1u;
    if (active > p->num_workers) {
        active = p->num_workers;
    }

    pthread_mutex_lock(&p->mu);
    p->task_fn = task_fn;
    p->task_ctx = task_ctx;
    p->task_n_threads = num_threads;
    p->active_workers = active;
    p->remaining = active;
    p->generation++;
    p->total_dispatches++;
    pthread_cond_broadcast(&p->cv_work);
    pthread_mutex_unlock(&p->mu);

    task_fn(task_ctx, 0u, num_threads);
    for (uint32_t tid = active + 1u; tid < num_threads; ++tid) {
        task_fn(task_ctx, tid, num_threads);
    }

    pthread_mutex_lock(&p->mu);
    while (p->remaining != 0u) {
        pthread_cond_wait(&p->cv_done, &p->mu);
    }
    p->task_fn = NULL;
    p->task_ctx = NULL;
    p->active_workers = 0u;
    pthread_mutex_unlock(&p->mu);
}

static ocelot_status_t ocelot_go_ingest_batch_mt(
    ocelot_stream_encoder_t *enc,
    const void *keys,
    size_t key_count,
    uint32_t num_threads,
    ocelot_go_mt_pool_t *pool,
    void *scratch,
    size_t scratch_bytes
) {
    return ocelot_stream_encoder_ingest_batch_mt(
        enc, keys, key_count, num_threads, ocelot_go_pthread_runner, pool, scratch, scratch_bytes
    );
}
ocelot_status_t ocelot_go_sync_ingest_batch_mt(
    ocelot_sync_encoder_t *enc,
    const void *keys,
    size_t key_count,
    uint32_t num_threads,
    ocelot_go_mt_pool_t *pool,
    void *scratch,
    size_t scratch_bytes
) {
    return ocelot_sync_encoder_ingest_batch_mt(
        enc, keys, key_count, num_threads, ocelot_go_pthread_runner, pool, scratch, scratch_bytes
    );
}

ocelot_status_t ocelot_go_sync_dec_ingest_local_batch_mt(
    ocelot_sync_decoder_t *dec,
    const void *keys,
    size_t key_count,
    uint32_t num_threads,
    ocelot_go_mt_pool_t *pool,
    void *scratch,
    size_t scratch_bytes
) {
    return ocelot_sync_decoder_ingest_local_batch_mt(
        dec, keys, key_count, num_threads, ocelot_go_pthread_runner, pool, scratch, scratch_bytes
    );
}

ocelot_status_t ocelot_go_sync_decoder_decode_mt(
    ocelot_sync_decoder_t *dec,
    const void *sorted_local_keys,
    size_t sorted_local_count,
    uint32_t num_threads,
    ocelot_go_mt_pool_t *pool,
    void *scratch,
    size_t scratch_bytes
) {
    return ocelot_sync_decoder_decode_mt(
        dec, sorted_local_keys, sorted_local_count, num_threads, ocelot_go_pthread_runner, pool, scratch, scratch_bytes
    );
}

ocelot_status_t ocelot_go_dec_ingest_local_batch_mt(
    ocelot_stream_decoder_t *dec,
    const void *keys,
    size_t key_count,
    uint32_t num_threads,
    ocelot_go_mt_pool_t *pool,
    void *scratch,
    size_t scratch_bytes
) {
    return ocelot_stream_decoder_ingest_local_batch_mt(
        dec, keys, key_count, num_threads, ocelot_go_pthread_runner, pool, scratch, scratch_bytes
    );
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

// Wire and protocol constants matching include/ocelot.h.
const (
	APIVersionConst         uint32 = C.OCELOT_API_VERSION
	StreamWireMagicAnchor         uint32 = C.OCELOT_STREAM_WIRE_MAGIC_ANCHOR
	StreamWireMagicCont           uint32 = C.OCELOT_STREAM_WIRE_MAGIC_CONT
	StreamWireHeaderBytes         int    = C.OCELOT_STREAM_WIRE_HEADER_BYTES
	StreamWireContHeaderBytes     int    = C.OCELOT_STREAM_WIRE_CONT_HEADER_BYTES
	WorkspaceAlignmentConst int    = C.OCELOT_WORKSPACE_ALIGNMENT
	StreamPacket0Cells            uint32 = C.OCELOT_STREAM_PACKET0_CELLS
	StreamPinSketchD32Capacity    uint32 = C.OCELOT_STREAM_PINSKETCH_D32_CAPACITY
	StreamPinSketchBytes          int    = C.OCELOT_STREAM_PINSKETCH_BYTES

	StreamFlagS3Escape     uint32 = C.OCELOT_STREAM_FLAG_S3_ESCAPE
	StreamFlagPinSketchD32 uint32 = C.OCELOT_STREAM_FLAG_PINSKETCH_D32
	StreamFlagPRFAES128MMO uint32 = C.OCELOT_STREAM_FLAG_PRF_AES128_MMO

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

// Profile identifies a wire coding profile.
type StreamProfile uint32

const (
	StreamProfilePair3_21B    StreamProfile = C.OCELOT_STREAM_PROFILE_PAIR3_21B
	StreamProfilePair3_20B    StreamProfile = C.OCELOT_STREAM_PROFILE_PAIR3_20B
	StreamProfilePair3_24B    StreamProfile = C.OCELOT_STREAM_PROFILE_PAIR3_24B
	StreamProfileSingleton13B StreamProfile = C.OCELOT_STREAM_PROFILE_SINGLETON_13B
	StreamProfileSingleton16B StreamProfile = C.OCELOT_STREAM_PROFILE_SINGLETON_16B
	StreamProfileKey128_24B   StreamProfile = C.OCELOT_STREAM_PROFILE_KEY128_24B
	StreamProfileKey128Pair3  StreamProfile = C.OCELOT_STREAM_PROFILE_KEY128_PAIR3
	StreamProfileKey256_40B   StreamProfile = C.OCELOT_STREAM_PROFILE_KEY256_40B
	StreamProfileKey256Pair3  StreamProfile = C.OCELOT_STREAM_PROFILE_KEY256_PAIR3
)

// ISA identifies a runtime SIMD dispatch tier.
type ISA uint32

const (
	ISAAuto           ISA = C.OCELOT_ISA_AUTO
	ISAScalar         ISA = C.OCELOT_ISA_SCALAR
	ISASSSE3          ISA = C.OCELOT_ISA_SSSE3
	ISAAVX2           ISA = C.OCELOT_ISA_AVX2
	ISAAVX2GFNI       ISA = C.OCELOT_ISA_AVX2_GFNI
	ISAAVX512         ISA = C.OCELOT_ISA_AVX512
	ISAAVX512GFNIVAES ISA = C.OCELOT_ISA_AVX512_GFNI_VAES
	ISANEONV80        ISA = C.OCELOT_ISA_NEON_V80
	ISANEONPMULL      ISA = C.OCELOT_ISA_NEON_PMULL
	ISAWasmSIMD128    ISA = C.OCELOT_ISA_WASM_SIMD128
)

// StatusError wraps a non-zero ocelot_status_t error code.
type StatusError struct {
	Code int32
}

func (e StatusError) Error() string {
	return fmt.Sprintf("ocelot: %s (%d)", StatusString(e.Code), e.Code)
}

// DecodeProgress summarizes non-fatal resumable decoder status.
type DecodeProgress int

const (
	ProgressSolved DecodeProgress = iota
	ProgressNeedMore
	ProgressMoreWork
	ProgressStalled
)

func checkStatus(st C.ocelot_status_t) error {
	if st == C.OCELOT_OK {
		return nil
	}
	return StatusError{Code: int32(st)}
}

// checkedSizeToInt guards size_t -> int against negative wrap on 32-bit platforms.
func checkedSizeToInt(n C.size_t) (int, error) {
	if uint64(n) > uint64(math.MaxInt) {
		return 0, StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	return int(n), nil
}

// checkedMulSize guards size_t * uint32 against integer overflow.
func checkedMulSize(a C.size_t, b uint32) (C.size_t, error) {
	if b == 0 {
		return 0, StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	ua := uint64(a)
	ub := uint64(b)
	if ua > uint64(math.MaxInt)/ub {
		return 0, StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	return C.size_t(ua * ub), nil
}

// APIVersion returns the compiled OCELOT_API_VERSION.
func APIVersion() uint32 {
	return uint32(C.ocelot_api_version())
}

// StatusString returns the static name of an ocelot_status_t code.
func StatusString(code int32) string {
	return C.GoString(C.ocelot_status_string(C.ocelot_status_t(code)))
}

// ActiveISA resolves the active runtime ISA or validates an explicit override.
func ActiveISA(override ISA) (ISA, error) {
	var out C.ocelot_isa_t
	if err := checkStatus(C.ocelot_active_isa(C.ocelot_isa_t(override), &out)); err != nil {
		return 0, err
	}
	return ISA(out), nil
}

// StreamRecommendedMaxDiff returns the recommended max_diff bound for the given parameters.
func StreamRecommendedMaxDiff(setCardinality, keyBytes uint32, profile StreamProfile) uint32 {
	return uint32(C.ocelot_stream_recommended_max_diff(
		C.uint32_t(setCardinality), C.uint32_t(keyBytes), C.ocelot_stream_profile_t(profile),
	))
}

// WorkspaceAlignment returns the required arena alignment in bytes (64).
func WorkspaceAlignment() int {
	return int(C.ocelot_workspace_alignment())
}

// StreamFrameBytesBound returns the exact upper bound in wire bytes for a frame.
func StreamFrameBytesBound(profile StreamProfile, flags, cellStart, cellCount uint32) (int, error) {
	var out C.size_t
	if err := checkStatus(C.ocelot_stream_frame_bytes_bound(
		C.ocelot_stream_profile_t(profile), C.uint32_t(flags), C.uint32_t(cellStart), C.uint32_t(cellCount), &out,
	)); err != nil {
		return 0, err
	}
	return checkedSizeToInt(out)
}

// StreamConfig mirrors the 128-byte ocelot_stream_config_t structure.
// Use NewStreamConfig to inherit C's ocelot_stream_config_init defaults (including StreamFlagS3Escape).
type StreamConfig struct {
	Profile          StreamProfile
	Flags            uint32
	ISAOverride      ISA
	KeyBytes         uint32
	MaxKeys          uint32
	MaxCells         uint32
	MaxDiff          uint32
	SessionID        [16]byte
	ChannelExporter  [32]byte
	HasExporter      bool
	RemoteCommitment [32]byte
	HasCommitment    bool
}

// NewStreamConfig initializes a StreamConfig matching C's ocelot_stream_config_init defaults
// (including Flags = StreamFlagS3Escape).
func NewStreamConfig(profile StreamProfile, keyBytes, maxKeys, maxCells, maxDiff uint32) StreamConfig {
	var raw C.ocelot_stream_config_t
	_ = C.ocelot_stream_config_init(&raw, C.sizeof_ocelot_stream_config_t)
	return StreamConfig{
		Profile:     profile,
		Flags:       uint32(raw.flags),
		ISAOverride: ISA(raw.isa_override),
		KeyBytes:    keyBytes,
		MaxKeys:     maxKeys,
		MaxCells:    maxCells,
		MaxDiff:     maxDiff,
	}
}

func (c StreamConfig) toC() (C.ocelot_stream_config_t, error) {
	var raw C.ocelot_stream_config_t
	if err := checkStatus(C.ocelot_stream_config_init(&raw, C.sizeof_ocelot_stream_config_t)); err != nil {
		return raw, err
	}
	raw.profile = C.uint32_t(c.Profile)
	raw.flags = C.uint32_t(c.Flags)
	raw.isa_override = C.uint32_t(c.ISAOverride)
	raw.key_bytes = C.uint32_t(c.KeyBytes)
	raw.max_keys = C.uint32_t(c.MaxKeys)
	raw.max_cells = C.uint32_t(c.MaxCells)
	raw.max_diff = C.uint32_t(c.MaxDiff)
	for i := 0; i < 16; i++ {
		raw.session_id[i] = C.uint8_t(c.SessionID[i])
	}
	if c.HasExporter {
		raw.exporter_bytes = 32
		for i := 0; i < 32; i++ {
			raw.channel_exporter[i] = C.uint8_t(c.ChannelExporter[i])
		}
	}
	if c.HasCommitment {
		raw.commitment_bytes = 32
		for i := 0; i < 32; i++ {
			raw.remote_commitment[i] = C.uint8_t(c.RemoteCommitment[i])
		}
	}
	return raw, nil
}

// EncoderWorkspaceBytes queries the required 64-byte-aligned encoder workspace size.
func (c StreamConfig) EncoderWorkspaceBytes() (int, error) {
	raw, err := c.toC()
	if err != nil {
		return 0, err
	}
	var out C.size_t
	if err := checkStatus(C.ocelot_stream_encoder_workspace_bytes(&raw, &out)); err != nil {
		return 0, err
	}
	return checkedSizeToInt(out)
}

// EncoderMtScratchBytes queries the required 64-byte-aligned MT scratch size for numThreads workers.
func (c StreamConfig) EncoderMtScratchBytes(numThreads uint32) (int, error) {
	raw, err := c.toC()
	if err != nil {
		return 0, err
	}
	var out C.size_t
	if err := checkStatus(C.ocelot_stream_encoder_mt_scratch_bytes(&raw, C.uint32_t(numThreads), &out)); err != nil {
		return 0, err
	}
	return checkedSizeToInt(out)
}

// DecoderWorkspaceBytes queries the required 64-byte-aligned decoder workspace size.
func (c StreamConfig) DecoderWorkspaceBytes() (int, error) {
	raw, err := c.toC()
	if err != nil {
		return 0, err
	}
	var out C.size_t
	if err := checkStatus(C.ocelot_stream_decoder_workspace_bytes(&raw, &out)); err != nil {
		return 0, err
	}
	return checkedSizeToInt(out)
}

// PinSketchWorkspaceBytes queries `(encoderBytes, decoderBytes)` for Packet-0 PinSketch.
func (c StreamConfig) PinSketchWorkspaceBytes() (int, int, error) {
	raw, err := c.toC()
	if err != nil {
		return 0, 0, err
	}
	var enc, dec C.size_t
	if err := checkStatus(C.ocelot_stream_pinsketch_workspace_bytes(&raw, &enc, &dec)); err != nil {
		return 0, 0, err
	}
	ei, err := checkedSizeToInt(enc)
	if err != nil {
		return 0, 0, err
	}
	di, err := checkedSizeToInt(dec)
	if err != nil {
		return 0, 0, err
	}
	return ei, di, nil
}

// StreamWireHeader represents a decoded 48-byte anchor or 16-byte continuation wire header.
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

// EncodeStreamWireHeader serializes h into dst, returning bytes written.
func EncodeStreamWireHeader(h StreamWireHeader, dst []byte) (int, error) {
	if len(dst) == 0 {
		return 0, StatusError{Code: int32(C.OCELOT_BUFFER_TOO_SMALL)}
	}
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
	var written C.size_t
	err := checkStatus(C.ocelot_stream_wire_header_encode(
		&raw, unsafe.Pointer(&dst[0]), C.size_t(len(dst)), &written,
	))
	runtime.KeepAlive(dst)
	if err != nil {
		return 0, err
	}
	return checkedSizeToInt(written)
}

// DecodeStreamWireHeader parses a wire header from src, returning the header and bytes consumed.
func DecodeStreamWireHeader(src []byte) (StreamWireHeader, int, error) {
	if len(src) == 0 {
		return StreamWireHeader{}, 0, StatusError{Code: int32(C.OCELOT_INCOMPLETE)}
	}
	var raw C.ocelot_stream_wire_header_t
	var consumed C.size_t
	err := checkStatus(C.ocelot_stream_wire_header_decode(
		unsafe.Pointer(&src[0]), C.size_t(len(src)), &raw, &consumed,
	))
	runtime.KeepAlive(src)
	if err != nil {
		return StreamWireHeader{}, 0, err
	}
	ci, err := checkedSizeToInt(consumed)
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
	return h, ci, nil
}

// mtScratchState is the single private pointer-backed owner of an MT scratch arena
// and its persistent native pthread worker pool. Finalizers attach exclusively to
// mtScratchState so accidental value copies of MtScratch share one synchronized owner.
type mtScratchState struct {
	mu         sync.Mutex
	arena      unsafe.Pointer
	arenaBytes C.size_t
	pool       *C.ocelot_go_mt_pool_t
	maxThreads uint32
	closed     bool
}

func (st *mtScratchState) closeImpl(asyncJoin bool) {
	if st == nil {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if st.closed {
		return
	}
	st.closed = true
	pool := st.pool
	arena := st.arena
	st.pool = nil
	st.arena = nil
	st.arenaBytes = 0
	st.maxThreads = 0
	runtime.SetFinalizer(st, nil)
	if asyncJoin && pool != nil {
		// Never block the Go GC finalizer goroutine on pthread_join [Nit-10]
		go func(p *C.ocelot_go_mt_pool_t, a unsafe.Pointer) {
			C.ocelot_go_mt_pool_free(p)
			if a != nil {
				C.ocelot_go_free_aligned(a)
			}
		}(pool, arena)
		return
	}
	if pool != nil {
		C.ocelot_go_mt_pool_free(pool)
	}
	if arena != nil {
		C.ocelot_go_free_aligned(arena)
	}
}

func (st *mtScratchState) close() {
	st.closeImpl(false)
}

func (st *mtScratchState) finalizeAsync() {
	st.closeImpl(true)
}

func (st *mtScratchState) poolStats() (numWorkers uint32, created uint64, dispatches uint64) {
	if st == nil {
		return 0, 0, 0
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if st.closed || st.pool == nil {
		return 0, 0, 0
	}
	var nw C.uint32_t
	var cr, dp C.uint64_t
	C.ocelot_go_mt_pool_stats(st.pool, &nw, &cr, &dp)
	return uint32(nw), uint64(cr), uint64(dp)
}

// MtScratch owns a reusable 64-byte-aligned MT scratch arena and persistent
// native pthread worker pool for strictly zero-allocation hot-path MT ingestion.
// All ownership state lives behind a private pointer so value copies remain safe.
type MtScratch struct {
	state *mtScratchState
}

// NewStreamMtScratch allocates a reusable MT scratch buffer and persistent worker pool
// sized for cfg and maxThreads.
func NewStreamMtScratch(cfg StreamConfig, maxThreads uint32) (*MtScratch, error) {
	if maxThreads == 0 {
		return nil, StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	raw, err := cfg.toC()
	if err != nil {
		return nil, err
	}
	var total C.size_t
	if err := checkStatus(C.ocelot_stream_encoder_mt_scratch_bytes(&raw, C.uint32_t(maxThreads), &total)); err != nil {
		return nil, err
	}
	if _, err := checkedSizeToInt(total); err != nil {
		return nil, err
	}
	return newMtScratchFromBytes(total, maxThreads)
}

func newMtScratchFromBytes(total C.size_t, maxThreads uint32) (*MtScratch, error) {
	arena := C.ocelot_go_alloc_aligned(C.ocelot_workspace_alignment(), total)
	if arena == nil {
		return nil, StatusError{Code: int32(C.OCELOT_CAPACITY)}
	}
	pool := C.ocelot_go_mt_pool_new(C.uint32_t(maxThreads))
	if pool == nil {
		C.ocelot_go_free_aligned(arena)
		return nil, StatusError{Code: int32(C.OCELOT_CAPACITY)}
	}
	st := &mtScratchState{
		arena:      arena,
		arenaBytes: total,
		pool:       pool,
		maxThreads: maxThreads,
	}
	runtime.SetFinalizer(st, (*mtScratchState).finalizeAsync)
	return &MtScratch{state: st}, nil
}

// Close releases the native scratch arena and joins all persistent worker pthreads.
// Safe to call multiple times or from any value copy of MtScratch.
func (s *MtScratch) Close() {
	if s == nil || s.state == nil {
		return
	}
	s.state.close()
}

// MaxThreads returns the maximum thread count supported by this scratch buffer.
func (s *MtScratch) MaxThreads() uint32 {
	if s == nil || s.state == nil {
		return 0
	}
	st := s.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if st.closed {
		return 0
	}
	return st.maxThreads
}

// ByteLen returns the logical MT scratch byte capacity (0 when closed or for 1-thread scratch).
func (s *MtScratch) ByteLen() int {
	if s == nil || s.state == nil {
		return 0
	}
	st := s.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if st.closed {
		return 0
	}
	return int(st.arenaBytes)
}

// encoderState is the single private pointer-backed owner of an ocelot_stream_encoder_t
// workspace, mutex, and cached MT scratch. Finalizers attach exclusively to
// encoderState so accidental value copies of StreamEncoder share one synchronized owner.
type encoderState struct {
	mu          sync.Mutex
	handle      *C.ocelot_stream_encoder_t
	arena       unsafe.Pointer
	wsBytes     C.size_t
	mtUnitBytes C.size_t
	cfg         StreamConfig
	mtScratch   *MtScratch
	closed      bool
}

func (st *encoderState) closeImpl(asyncJoin bool) {
	if st == nil {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if st.closed {
		return
	}
	st.closed = true
	if st.mtScratch != nil {
		if asyncJoin && st.mtScratch.state != nil {
			st.mtScratch.state.finalizeAsync()
		} else {
			st.mtScratch.Close()
		}
		st.mtScratch = nil
	}
	if st.arena != nil {
		C.ocelot_go_free_aligned(st.arena)
		st.arena = nil
	}
	st.handle = nil
	st.wsBytes = 0
	st.mtUnitBytes = 0
	runtime.SetFinalizer(st, nil)
}

func (st *encoderState) close() {
	st.closeImpl(false)
}

func (st *encoderState) finalizeAsync() {
	st.closeImpl(true)
}

func (st *encoderState) ensureOpenLocked() error {
	if st.closed || st.handle == nil || st.arena == nil {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	return nil
}

func (st *encoderState) ensureMtScratchLocked(numThreads uint32) error {
	if numThreads == 0 {
		return StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	var need C.size_t
	if numThreads > 1 {
		var err error
		need, err = checkedMulSize(st.mtUnitBytes, numThreads-1)
		if err != nil {
			return err
		}
	}
	if st.mtScratch != nil && st.mtScratch.state != nil {
		sst := st.mtScratch.state
		sst.mu.Lock()
		reusable := !sst.closed && sst.arena != nil && sst.pool != nil &&
			sst.arenaBytes >= need && sst.maxThreads >= numThreads
		sst.mu.Unlock()
		runtime.KeepAlive(sst)
		if reusable {
			return nil
		}
		st.mtScratch.Close()
		st.mtScratch = nil
	}
	s, err := newMtScratchFromBytes(need, numThreads)
	if err != nil {
		return err
	}
	st.mtScratch = s
	return nil
}

// StreamEncoder owns a 64-byte-aligned C workspace and opaque ocelot_stream_encoder_t handle.
// All ownership state lives behind a private pointer-backed owner synchronized by
// an internal mutex so concurrent Close() and value copies remain memory-safe.
type StreamEncoder struct {
	state *encoderState
}

// NewStreamEncoder allocates a 64-byte-aligned arena and initializes an StreamEncoder.
func NewStreamEncoder(cfg StreamConfig) (*StreamEncoder, error) {
	raw, err := cfg.toC()
	if err != nil {
		return nil, err
	}
	var ws, mtUnit C.size_t
	if err := checkStatus(C.ocelot_stream_encoder_workspace_bytes(&raw, &ws)); err != nil {
		return nil, err
	}
	if err := checkStatus(C.ocelot_stream_encoder_mt_scratch_bytes(&raw, 2, &mtUnit)); err != nil {
		return nil, err
	}
	if _, err := checkedSizeToInt(ws); err != nil {
		return nil, err
	}
	align := C.ocelot_workspace_alignment()
	arena := C.ocelot_go_alloc_aligned(align, ws)
	if arena == nil {
		return nil, StatusError{Code: int32(C.OCELOT_CAPACITY)}
	}
	var enc *C.ocelot_stream_encoder_t
	if err := checkStatus(C.ocelot_stream_encoder_init(&raw, arena, ws, &enc)); err != nil {
		C.ocelot_go_free_aligned(arena)
		return nil, err
	}
	st := &encoderState{handle: enc, arena: arena, wsBytes: ws, mtUnitBytes: mtUnit, cfg: cfg}
	runtime.SetFinalizer(st, (*encoderState).finalizeAsync)
	return &StreamEncoder{state: st}, nil
}

// Close releases the underlying native workspace and any cached MT scratch.
// Safe to call multiple times or from any value copy of StreamEncoder.
func (e *StreamEncoder) Close() {
	if e == nil || e.state == nil {
		return
	}
	e.state.close()
}

// ReserveMtScratch pre-allocates the internal MT scratch buffer and persistent worker pool
// for up to maxThreads so subsequent IngestBatchMT calls perform zero allocations and
// spawn zero OS threads.
func (e *StreamEncoder) ReserveMtScratch(maxThreads uint32) error {
	if e == nil || e.state == nil {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	st := e.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if err := st.ensureOpenLocked(); err != nil {
		return err
	}
	return st.ensureMtScratchLocked(maxThreads)
}

// Reset re-initializes the encoder within its existing workspace.
func (e *StreamEncoder) Reset(cfg StreamConfig, keepKeys bool) error {
	if e == nil || e.state == nil {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	st := e.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if err := st.ensureOpenLocked(); err != nil {
		return err
	}
	raw, err := cfg.toC()
	if err != nil {
		return err
	}
	var newWs, newMtUnit C.size_t
	if err := checkStatus(C.ocelot_stream_encoder_workspace_bytes(&raw, &newWs)); err != nil {
		return err
	}
	if err := checkStatus(C.ocelot_stream_encoder_mt_scratch_bytes(&raw, 2, &newMtUnit)); err != nil {
		return err
	}
	kk := C.uint32_t(0)
	if keepKeys {
		kk = 1
	}
	if err := checkStatus(C.ocelot_stream_encoder_reset(st.handle, &raw, kk)); err != nil {
		return err
	}
	st.cfg = cfg
	st.wsBytes = newWs
	st.mtUnitBytes = newMtUnit
	return nil
}

// IngestBatch ingests contiguous fixed-width keys (`len(keys) % keyBytes == 0`).
func (e *StreamEncoder) IngestBatch(keys []byte) error {
	if e == nil || e.state == nil {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	st := e.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if err := st.ensureOpenLocked(); err != nil {
		return err
	}
	kb := int(st.cfg.KeyBytes)
	if kb == 0 || len(keys)%kb != 0 {
		return StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	count := len(keys) / kb
	var ptr unsafe.Pointer
	if count > 0 {
		ptr = unsafe.Pointer(&keys[0])
	}
	err := checkStatus(C.ocelot_stream_encoder_ingest_batch(st.handle, ptr, C.size_t(count)))
	runtime.KeepAlive(keys)
	return err
}

// IngestBatchMTWithScratch runs lock-free MT ingestion using a caller-owned reusable MtScratch
// (zero native/Go allocations and zero pthread spawns on the hot path).
func (e *StreamEncoder) IngestBatchMTWithScratch(keys []byte, numThreads uint32, scratch *MtScratch) error {
	if e == nil || e.state == nil || scratch == nil || scratch.state == nil {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	st := e.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if err := st.ensureOpenLocked(); err != nil {
		return err
	}
	kb := int(st.cfg.KeyBytes)
	if kb == 0 || len(keys)%kb != 0 || numThreads == 0 {
		return StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	sst := scratch.state
	sst.mu.Lock()
	if sst.closed || sst.arena == nil || sst.pool == nil {
		sst.mu.Unlock()
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	count := len(keys) / kb
	reqThreads := numThreads
	if count >= 2 && uint64(reqThreads) > uint64(count) {
		reqThreads = uint32(count)
	}
	if numThreads > 1 {
		need, err := checkedMulSize(st.mtUnitBytes, reqThreads-1)
		if err != nil {
			sst.mu.Unlock()
			return err
		}
		if sst.arenaBytes < need {
			sst.mu.Unlock()
			return StatusError{Code: int32(C.OCELOT_BUFFER_TOO_SMALL)}
		}
	}
	if count == 0 {
		sst.mu.Unlock()
		return nil
	}
	if count == 1 || numThreads == 1 {
		err := checkStatus(C.ocelot_stream_encoder_ingest_batch(
			st.handle, unsafe.Pointer(&keys[0]), C.size_t(count),
		))
		runtime.KeepAlive(keys)
		runtime.KeepAlive(st)
		runtime.KeepAlive(sst)
		sst.mu.Unlock()
		return err
	}
	effThreads := reqThreads
	var err error
	err = checkStatus(C.ocelot_go_ingest_batch_mt(
		st.handle, unsafe.Pointer(&keys[0]), C.size_t(count), C.uint32_t(effThreads),
		sst.pool, sst.arena, sst.arenaBytes,
	))
	runtime.KeepAlive(keys)
	runtime.KeepAlive(st)
	runtime.KeepAlive(sst)
	sst.mu.Unlock()
	return err
}

// IngestBatchMT runs lock-free MT ingestion reusing the encoder's cached MT scratch
// and persistent worker pool. Empty, single-key, and single-thread calls short-circuit
// before allocating any MT scratch or worker threads.
func (e *StreamEncoder) IngestBatchMT(keys []byte, numThreads uint32) error {
	if e == nil || e.state == nil {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	st := e.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if err := st.ensureOpenLocked(); err != nil {
		return err
	}
	kb := int(st.cfg.KeyBytes)
	if kb == 0 || len(keys)%kb != 0 || numThreads == 0 {
		return StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	count := len(keys) / kb
	if count == 0 {
		return nil
	}
	if count == 1 || numThreads == 1 {
		err := checkStatus(C.ocelot_stream_encoder_ingest_batch(
			st.handle, unsafe.Pointer(&keys[0]), C.size_t(count),
		))
		runtime.KeepAlive(keys)
		runtime.KeepAlive(st)
		return err
	}
	effThreads := numThreads
	if uint64(effThreads) > uint64(count) {
		effThreads = uint32(count)
	}
	if err := st.ensureMtScratchLocked(effThreads); err != nil {
		return err
	}
	sst := st.mtScratch.state
	sst.mu.Lock()
	err := checkStatus(C.ocelot_go_ingest_batch_mt(
		st.handle, unsafe.Pointer(&keys[0]), C.size_t(count), C.uint32_t(effThreads),
		sst.pool, sst.arena, sst.arenaBytes,
	))
	runtime.KeepAlive(keys)
	runtime.KeepAlive(st)
	runtime.KeepAlive(sst)
	sst.mu.Unlock()
	return err
}

// AddKey incrementally adds a single key of width KeyBytes.
func (e *StreamEncoder) AddKey(key []byte) error {
	if e == nil || e.state == nil {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	st := e.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if err := st.ensureOpenLocked(); err != nil {
		return err
	}
	if len(key) != int(st.cfg.KeyBytes) {
		return StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	err := checkStatus(C.ocelot_stream_encoder_add_key(st.handle, unsafe.Pointer(&key[0])))
	runtime.KeepAlive(key)
	return err
}

// RemoveKey incrementally removes a single key of width KeyBytes.
func (e *StreamEncoder) RemoveKey(key []byte) error {
	if e == nil || e.state == nil {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	st := e.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if err := st.ensureOpenLocked(); err != nil {
		return err
	}
	if len(key) != int(st.cfg.KeyBytes) {
		return StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	err := checkStatus(C.ocelot_stream_encoder_remove_key(st.handle, unsafe.Pointer(&key[0])))
	runtime.KeepAlive(key)
	return err
}

// MergePartial homomorphically merges a disjoint partial encoder src into e.
func (e *StreamEncoder) MergePartial(src *StreamEncoder) error {
	if e == nil || e.state == nil || src == nil || src.state == nil {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	dstSt := e.state
	srcSt := src.state
	if dstSt == srcSt {
		return StatusError{Code: int32(C.OCELOT_INVALID_INPUT)}
	}
	// Canonical lock order by owner identity prevents deadlock on concurrent cross-merges.
	first, second := dstSt, srcSt
	if uintptr(unsafe.Pointer(srcSt)) < uintptr(unsafe.Pointer(dstSt)) {
		first, second = srcSt, dstSt
	}
	first.mu.Lock()
	defer first.mu.Unlock()
	second.mu.Lock()
	defer second.mu.Unlock()
	defer runtime.KeepAlive(dstSt)
	defer runtime.KeepAlive(srcSt)
	if err := dstSt.ensureOpenLocked(); err != nil {
		return err
	}
	if err := srcSt.ensureOpenLocked(); err != nil {
		return err
	}
	err := checkStatus(C.ocelot_stream_encoder_merge_partial(dstSt.handle, srcSt.handle))
	runtime.KeepAlive(dstSt)
	runtime.KeepAlive(srcSt)
	return err
}

// EmitCells writes coded cells `[cellStart, cellStart+cellCount)` into dst.
func (e *StreamEncoder) EmitCells(cellStart, cellCount uint32, dst []byte) (int, error) {
	if e == nil || e.state == nil {
		return 0, StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	st := e.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if err := st.ensureOpenLocked(); err != nil {
		return 0, err
	}
	if len(dst) == 0 {
		return 0, StatusError{Code: int32(C.OCELOT_BUFFER_TOO_SMALL)}
	}
	var written C.size_t
	err := checkStatus(C.ocelot_stream_encoder_emit_cells(
		st.handle, C.uint32_t(cellStart), C.uint32_t(cellCount),
		unsafe.Pointer(&dst[0]), C.size_t(len(dst)), &written,
	))
	runtime.KeepAlive(dst)
	if err != nil {
		return 0, err
	}
	return checkedSizeToInt(written)
}

// EmitPacket0 writes Packet 0 into dst, returning bytes written.
func (e *StreamEncoder) EmitPacket0(dst []byte) (int, error) {
	if e == nil || e.state == nil {
		return 0, StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	st := e.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if err := st.ensureOpenLocked(); err != nil {
		return 0, err
	}
	if len(dst) == 0 {
		return 0, StatusError{Code: int32(C.OCELOT_BUFFER_TOO_SMALL)}
	}
	var written C.size_t
	err := checkStatus(C.ocelot_stream_encoder_emit_packet0(
		st.handle, unsafe.Pointer(&dst[0]), C.size_t(len(dst)), &written,
	))
	runtime.KeepAlive(dst)
	if err != nil {
		return 0, err
	}
	return checkedSizeToInt(written)
}

// decoderState is the single private pointer-backed owner of an ocelot_stream_decoder_t
// workspace and mutex. Finalizers attach exclusively to decoderState so accidental
// value copies of StreamDecoder share one synchronized owner.
type decoderState struct {
	mu          sync.Mutex
	handle      *C.ocelot_stream_decoder_t
	arena       unsafe.Pointer
	mtUnitBytes C.size_t
	cfg         StreamConfig
	mtScratch   *MtScratch
	closed      bool
}

func (st *decoderState) closeImpl(asyncJoin bool) {
	if st == nil {
		return
	}
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if st.closed {
		return
	}
	st.closed = true
	if st.mtScratch != nil {
		if asyncJoin && st.mtScratch.state != nil {
			st.mtScratch.state.finalizeAsync()
		} else {
			st.mtScratch.Close()
		}
		st.mtScratch = nil
	}
	if st.arena != nil {
		C.ocelot_go_free_aligned(st.arena)
		st.arena = nil
	}
	st.handle = nil
	st.mtUnitBytes = 0
	runtime.SetFinalizer(st, nil)
}

func (st *decoderState) close()         { st.closeImpl(false) }
func (st *decoderState) finalizeAsync() { st.closeImpl(true) }

func (st *decoderState) ensureOpenLocked() error {
	if st.closed || st.handle == nil || st.arena == nil {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	return nil
}

// StreamDecoder owns a 64-byte-aligned C workspace and opaque ocelot_stream_decoder_t handle.
// All ownership state lives behind a private pointer-backed owner synchronized by
// an internal mutex so concurrent Close() and value copies remain memory-safe.
type StreamDecoder struct {
	state *decoderState
}

// NewStreamDecoder allocates a 64-byte-aligned arena and initializes a StreamDecoder.
func NewStreamDecoder(cfg StreamConfig) (*StreamDecoder, error) {
	raw, err := cfg.toC()
	if err != nil {
		return nil, err
	}
	var ws C.size_t
	if err := checkStatus(C.ocelot_stream_decoder_workspace_bytes(&raw, &ws)); err != nil {
		return nil, err
	}
	if _, err := checkedSizeToInt(ws); err != nil {
		return nil, err
	}
	align := C.ocelot_workspace_alignment()
	arena := C.ocelot_go_alloc_aligned(align, ws)
	if arena == nil {
		return nil, StatusError{Code: int32(C.OCELOT_CAPACITY)}
	}
	var mtUnit C.size_t
	if cfg.MaxKeys == 0 {
		if err := checkStatus(C.ocelot_stream_decoder_mt_scratch_bytes(&raw, 2, &mtUnit)); err != nil {
			C.ocelot_go_free_aligned(arena)
			return nil, err
		}
	}
	var dec *C.ocelot_stream_decoder_t
	if err := checkStatus(C.ocelot_stream_decoder_init(&raw, arena, ws, &dec)); err != nil {
		C.ocelot_go_free_aligned(arena)
		return nil, err
	}
	st := &decoderState{handle: dec, arena: arena, mtUnitBytes: mtUnit, cfg: cfg}
	runtime.SetFinalizer(st, (*decoderState).finalizeAsync)
	return &StreamDecoder{state: st}, nil
}

// Close releases the underlying native workspace. Safe to call multiple times or
// from any value copy of StreamDecoder.
func (d *StreamDecoder) Close() {
	if d == nil || d.state == nil {
		return
	}
	d.state.close()
}

// Reset re-initializes the decoder within its existing workspace.
func (d *StreamDecoder) Reset(cfg StreamConfig, keepKeys bool) error {
	if d == nil || d.state == nil {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	st := d.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if err := st.ensureOpenLocked(); err != nil {
		return err
	}
	raw, err := cfg.toC()
	if err != nil {
		return err
	}
	var newMtUnit C.size_t
	if cfg.MaxKeys == 0 {
		if err := checkStatus(C.ocelot_stream_decoder_mt_scratch_bytes(&raw, 2, &newMtUnit)); err != nil {
			return err
		}
	}
	kk := C.uint32_t(0)
	if keepKeys {
		kk = 1
	}
	if err := checkStatus(C.ocelot_stream_decoder_reset(st.handle, &raw, kk)); err != nil {
		return err
	}
	st.cfg = cfg
	st.mtUnitBytes = newMtUnit
	return nil
}

// IngestLocalBatch ingests the local peer's contiguous fixed-width keys.
func (d *StreamDecoder) IngestLocalBatch(keys []byte) error {
	if d == nil || d.state == nil {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	st := d.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if err := st.ensureOpenLocked(); err != nil {
		return err
	}
	kb := int(st.cfg.KeyBytes)
	if kb == 0 || len(keys)%kb != 0 {
		return StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	count := len(keys) / kb
	var ptr unsafe.Pointer
	if count > 0 {
		ptr = unsafe.Pointer(&keys[0])
	}
	err := checkStatus(C.ocelot_stream_decoder_ingest_local_batch(st.handle, ptr, C.size_t(count)))
	runtime.KeepAlive(keys)
	return err
}

// IngestRemoteFrame ingests a serialized Packet-0 or continuation wire frame.
func (d *StreamDecoder) IngestRemoteFrame(frame []byte) error {
	if d == nil || d.state == nil {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	st := d.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if err := st.ensureOpenLocked(); err != nil {
		return err
	}
	if len(frame) == 0 {
		return StatusError{Code: int32(C.OCELOT_INCOMPLETE)}
	}
	err := checkStatus(C.ocelot_stream_decoder_ingest_remote_frame(
		st.handle, unsafe.Pointer(&frame[0]), C.size_t(len(frame)),
	))
	runtime.KeepAlive(frame)
	return err
}

// TryPacket0 attempts 1-RTT Packet-0 PinSketch decoding.
func (d *StreamDecoder) TryPacket0() (DecodeProgress, error) {
	if d == nil || d.state == nil {
		return ProgressNeedMore, StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	st := d.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if err := st.ensureOpenLocked(); err != nil {
		return ProgressNeedMore, err
	}
	rc := C.ocelot_stream_decoder_try_packet0(st.handle)
	switch rc {
	case C.OCELOT_OK:
		return ProgressSolved, nil
	case C.OCELOT_STALLED:
		return ProgressStalled, nil
	case C.OCELOT_NEED_MORE, C.OCELOT_INCOMPLETE:
		return ProgressNeedMore, nil
	default:
		return ProgressNeedMore, StatusError{Code: int32(rc)}
	}
}

// StepPeel executes up to popBudget peeling pops (pass math.MaxUint32 or call PeelAll for unbounded).
func (d *StreamDecoder) StepPeel(popBudget uint32) (DecodeProgress, error) {
	if d == nil || d.state == nil {
		return ProgressNeedMore, StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	st := d.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if err := st.ensureOpenLocked(); err != nil {
		return ProgressNeedMore, err
	}
	rc := C.ocelot_stream_decoder_step_peel(st.handle, C.uint32_t(popBudget))
	switch rc {
	case C.OCELOT_OK:
		return ProgressSolved, nil
	case C.OCELOT_NEED_MORE, C.OCELOT_INCOMPLETE:
		return ProgressNeedMore, nil
	case C.OCELOT_MORE_WORK:
		return ProgressMoreWork, nil
	case C.OCELOT_STALLED:
		return ProgressStalled, nil
	default:
		return ProgressNeedMore, StatusError{Code: int32(rc)}
	}
}

// PeelAll peels to completion without a pop budget cap.
func (d *StreamDecoder) PeelAll() (DecodeProgress, error) {
	for {
		prog, err := d.StepPeel(math.MaxUint32)
		if err != nil || prog != ProgressMoreWork {
			return prog, err
		}
	}
}

// TryS3Escape attempts global S_3 2-key algebraic escape on a stalled singleton residual.
func (d *StreamDecoder) TryS3Escape() (DecodeProgress, error) {
	if d == nil || d.state == nil {
		return ProgressNeedMore, StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	st := d.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if err := st.ensureOpenLocked(); err != nil {
		return ProgressNeedMore, err
	}
	rc := C.ocelot_stream_decoder_try_s3_escape(st.handle)
	switch rc {
	case C.OCELOT_OK:
		return ProgressSolved, nil
	case C.OCELOT_NEED_MORE, C.OCELOT_INCOMPLETE:
		return ProgressNeedMore, nil
	case C.OCELOT_STALLED:
		return ProgressStalled, nil
	default:
		return ProgressNeedMore, StatusError{Code: int32(rc)}
	}
}

// DiffCounts returns verified `(onlyRemote, onlyLocal)` key counts once reconciled.
func (d *StreamDecoder) DiffCounts() (int, int, error) {
	if d == nil || d.state == nil {
		return 0, 0, StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	st := d.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if err := st.ensureOpenLocked(); err != nil {
		return 0, 0, err
	}
	var nr, nl C.size_t
	if err := checkStatus(C.ocelot_stream_decoder_diff_counts(st.handle, &nr, &nl)); err != nil {
		return 0, 0, err
	}
	nri, err := checkedSizeToInt(nr)
	if err != nil {
		return 0, 0, err
	}
	nli, err := checkedSizeToInt(nl)
	if err != nil {
		return 0, 0, err
	}
	return nri, nli, nil
}

// ExtractDiff returns sorted contiguous fixed-width `(onlyRemote, onlyLocal)` byte slices.
func (d *StreamDecoder) ExtractDiff() ([]byte, []byte, error) {
	if d == nil || d.state == nil {
		return nil, nil, StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	st := d.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if err := st.ensureOpenLocked(); err != nil {
		return nil, nil, err
	}
	var nr, nl C.size_t
	if err := checkStatus(C.ocelot_stream_decoder_diff_counts(st.handle, &nr, &nl)); err != nil {
		return nil, nil, err
	}
	rBytes, err := checkedMulSize(nr, st.cfg.KeyBytes)
	if err != nil {
		return nil, nil, err
	}
	lBytes, err := checkedMulSize(nl, st.cfg.KeyBytes)
	if err != nil {
		return nil, nil, err
	}
	rLen, err := checkedSizeToInt(rBytes)
	if err != nil {
		return nil, nil, err
	}
	lLen, err := checkedSizeToInt(lBytes)
	if err != nil {
		return nil, nil, err
	}
	onlyRemote := make([]byte, rLen)
	onlyLocal := make([]byte, lLen)
	var rPtr, lPtr unsafe.Pointer
	if nr > 0 {
		rPtr = unsafe.Pointer(&onlyRemote[0])
	}
	if nl > 0 {
		lPtr = unsafe.Pointer(&onlyLocal[0])
	}
	err = checkStatus(C.ocelot_stream_decoder_extract_diff(
		st.handle, rPtr, nr, lPtr, nl,
	))
	runtime.KeepAlive(onlyRemote)
	runtime.KeepAlive(onlyLocal)
	return onlyRemote, onlyLocal, err
}

// StreamBurstInterleave32Frame applies the 4x8 burst-aware frame bijection on slots 1..32.
func StreamBurstInterleave32Frame(slotIdx uint32) uint32 {
	return uint32(C.ocelot_stream_burst_interleave32_frame(C.uint32_t(slotIdx)))
}

// StreamScheduleTxFrame maps transmission slot txSlot to a logical 16-cell frame index with optional spaced anchor retry.
func StreamScheduleTxFrame(txSlot, anchorDupSlot uint32, useInterleave32 bool) uint32 {
	inter := C.uint32_t(0)
	if useInterleave32 {
		inter = 1
	}
	return uint32(C.ocelot_stream_schedule_tx_frame(C.uint32_t(txSlot), C.uint32_t(anchorDupSlot), inter))
}

// DecoderMtScratchBytes returns the exact 64-byte-aligned scratch buffer size for stateless parallel receiver ingestion.
func (c StreamConfig) DecoderMtScratchBytes(numThreads uint32) (int, error) {
	if numThreads == 0 {
		return 0, StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	raw, err := c.toC()
	if err != nil {
		return 0, err
	}
	var out C.size_t
	if err := checkStatus(C.ocelot_stream_decoder_mt_scratch_bytes(&raw, C.uint32_t(numThreads), &out)); err != nil {
		return 0, err
	}
	return checkedSizeToInt(out)
}

// NewStreamDecoderMtScratch allocates a reusable MT scratch buffer and persistent pthread pool for stateless StreamDecoder local ingestion.
func NewStreamDecoderMtScratch(cfg StreamConfig, maxThreads uint32) (*MtScratch, error) {
	if maxThreads == 0 {
		return nil, StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	raw, err := cfg.toC()
	if err != nil {
		return nil, err
	}
	var total C.size_t
	if err := checkStatus(C.ocelot_stream_decoder_mt_scratch_bytes(&raw, C.uint32_t(maxThreads), &total)); err != nil {
		return nil, err
	}
	if _, err := checkedSizeToInt(total); err != nil {
		return nil, err
	}
	return newMtScratchFromBytes(total, maxThreads)
}

// HasAnchor reports whether Frame 0 (session anchor) has been ingested into d.
func (d *StreamDecoder) HasAnchor() (bool, error) {
	if d == nil || d.state == nil {
		return false, StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	st := d.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if err := st.ensureOpenLocked(); err != nil {
		return false, err
	}
	return C.ocelot_stream_decoder_has_anchor(st.handle) != 0, nil
}

// ContiguousPrefixCells returns the exact gap-free contiguous received prefix length `[0, n)` in coded cells.
func (d *StreamDecoder) ContiguousPrefixCells() (uint32, error) {
	if d == nil || d.state == nil {
		return 0, StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	st := d.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if err := st.ensureOpenLocked(); err != nil {
		return 0, err
	}
	return uint32(C.ocelot_stream_decoder_contiguous_prefix_cells(st.handle)), nil
}

func (st *decoderState) ensureMtScratchLocked(numThreads uint32) error {
	if numThreads == 0 {
		return StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	var need C.size_t
	if numThreads > 1 {
		var err error
		need, err = checkedMulSize(st.mtUnitBytes, numThreads-1)
		if err != nil {
			return err
		}
	}
	if st.mtScratch != nil && st.mtScratch.state != nil {
		sst := st.mtScratch.state
		sst.mu.Lock()
		reusable := !sst.closed && sst.arena != nil && sst.pool != nil &&
			sst.arenaBytes >= need && sst.maxThreads >= numThreads
		sst.mu.Unlock()
		runtime.KeepAlive(sst)
		if reusable {
			return nil
		}
		st.mtScratch.Close()
		st.mtScratch = nil
	}
	ms, err := newMtScratchFromBytes(need, numThreads)
	if err != nil {
		return err
	}
	st.mtScratch = ms
	return nil
}

// IngestLocalBatchMTWithScratch ingests local keys across numThreads using caller-provided reusable MtScratch (stateless max_keys == 0).
func (d *StreamDecoder) IngestLocalBatchMTWithScratch(keys []byte, numThreads uint32, scratch *MtScratch) error {
	if d == nil || d.state == nil || scratch == nil || scratch.state == nil {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	st := d.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if err := st.ensureOpenLocked(); err != nil {
		return err
	}
	sst := scratch.state
	sst.mu.Lock()
	defer sst.mu.Unlock()
	defer runtime.KeepAlive(sst)
	if sst.closed || sst.arena == nil || sst.pool == nil {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	kb := int(st.cfg.KeyBytes)
	if kb <= 0 || len(keys)%kb != 0 {
		return StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	if err := checkStatus(C.ocelot_stream_decoder_ingest_local_batch(st.handle, nil, 0)); err != nil {
		return err
	}
	if st.cfg.MaxKeys != 0 {
		return StatusError{Code: int32(C.OCELOT_INVALID_INPUT)}
	}
	if numThreads == 0 {
		return StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	cnt := len(keys) / kb
	reqThreads := numThreads
	if cnt >= 2 && uint64(reqThreads) > uint64(cnt) {
		reqThreads = uint32(cnt)
	}
	if numThreads > 1 {
		need, err := checkedMulSize(st.mtUnitBytes, reqThreads-1)
		if err != nil {
			return err
		}
		if sst.arenaBytes < need || sst.maxThreads < reqThreads {
			return StatusError{Code: int32(C.OCELOT_BUFFER_TOO_SMALL)}
		}
	}
	var ptr unsafe.Pointer
	if cnt > 0 {
		ptr = unsafe.Pointer(&keys[0])
	}
	if numThreads == 1 || cnt <= 1 {
		err := checkStatus(C.ocelot_stream_decoder_ingest_local_batch(st.handle, ptr, C.size_t(cnt)))
		runtime.KeepAlive(keys)
		return err
	}
	err := checkStatus(C.ocelot_go_dec_ingest_local_batch_mt(
		st.handle, ptr, C.size_t(cnt), C.uint32_t(reqThreads), sst.pool, sst.arena, sst.arenaBytes,
	))
	runtime.KeepAlive(keys)
	return err
}

// IngestLocalBatchMT ingests local keys across numThreads using an internal cached MtScratch (stateless max_keys == 0).
func (d *StreamDecoder) IngestLocalBatchMT(keys []byte, numThreads uint32) error {
	if d == nil || d.state == nil {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	st := d.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if err := st.ensureOpenLocked(); err != nil {
		return err
	}
	kb := int(st.cfg.KeyBytes)
	if kb <= 0 || len(keys)%kb != 0 {
		return StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	if err := checkStatus(C.ocelot_stream_decoder_ingest_local_batch(st.handle, nil, 0)); err != nil {
		return err
	}
	if st.cfg.MaxKeys != 0 {
		return StatusError{Code: int32(C.OCELOT_INVALID_INPUT)}
	}
	if numThreads == 0 {
		return StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	cnt := len(keys) / kb
	var ptr unsafe.Pointer
	if cnt > 0 {
		ptr = unsafe.Pointer(&keys[0])
	}
	if numThreads == 1 || cnt < 131072 {
		err := checkStatus(C.ocelot_stream_decoder_ingest_local_batch(st.handle, ptr, C.size_t(cnt)))
		runtime.KeepAlive(keys)
		return err
	}
	effThreads := numThreads
	if uint64(cnt) < uint64(effThreads) {
		effThreads = uint32(cnt)
	}
	if err := st.ensureMtScratchLocked(effThreads); err != nil {
		return err
	}
	sst := st.mtScratch.state
	sst.mu.Lock()
	defer sst.mu.Unlock()
	defer runtime.KeepAlive(sst)
	err := checkStatus(C.ocelot_go_dec_ingest_local_batch_mt(
		st.handle, ptr, C.size_t(cnt), C.uint32_t(effThreads), sst.pool, sst.arena, sst.arenaBytes,
	))
	runtime.KeepAlive(keys)
	return err
}

// SetPeelGate configures the contiguous-prefix adjacent-count peel gate (`0` = stock disabled).
func (d *StreamDecoder) SetPeelGate(thresholdX100 uint32) error {
	if d == nil || d.state == nil {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	st := d.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if err := st.ensureOpenLocked(); err != nil {
		return err
	}
	return checkStatus(C.ocelot_stream_decoder_set_peel_gate(st.handle, C.uint32_t(thresholdX100)))
}

// StepPeelGated executes a gated streaming peel step (bypasses suppression on any gap or forceFinalPeel).
func (d *StreamDecoder) StepPeelGated(popBudget uint32, forceFinalPeel bool) (DecodeProgress, error) {
	if d == nil || d.state == nil {
		return ProgressNeedMore, StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	st := d.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if err := st.ensureOpenLocked(); err != nil {
		return ProgressNeedMore, err
	}
	ff := C.uint32_t(0)
	if forceFinalPeel {
		ff = 1
	}
	rc := C.ocelot_stream_decoder_step_peel_gated(st.handle, C.uint32_t(popBudget), ff)
	switch rc {
	case C.OCELOT_OK:
		return ProgressSolved, nil
	case C.OCELOT_NEED_MORE, C.OCELOT_INCOMPLETE:
		return ProgressNeedMore, nil
	case C.OCELOT_MORE_WORK:
		return ProgressMoreWork, nil
	case C.OCELOT_STALLED:
		return ProgressStalled, nil
	default:
		return ProgressNeedMore, StatusError{Code: int32(rc)}
	}
}

func hostHasSSSE3() bool {
	return C.ocelot_go_cpu_has_ssse3() != 0
}
