// Package ocelot provides safe, idiomatic Go bindings for catid/ocelot (OCELOT_1.0, all 30 exports).
package ocelot

/*
#cgo CFLAGS: -std=c99 -I${SRCDIR}/../../include -DOCELOT_STATIC=1
#cgo LDFLAGS: ${SRCDIR}/native/libocelot.a -lstdc++ -lpthread

#define _POSIX_C_SOURCE 200112L
#include <ocelot.h>
#include <pthread.h>
#include <stdlib.h>

static void *ocelot_go_alloc_aligned(size_t align, size_t bytes) {
    void *ptr = NULL;
    if (bytes < align) bytes = align;
    if (posix_memalign(&ptr, align, bytes) != 0) return NULL;
    return ptr;
}

typedef struct {
    ocelot_task_fn_t task_fn;
    void *task_ctx;
    uint32_t tid;
    uint32_t n_threads;
} ocelot_go_worker_arg_t;

static void *ocelot_go_worker_entry(void *arg) {
    ocelot_go_worker_arg_t *a = (ocelot_go_worker_arg_t *)arg;
    a->task_fn(a->task_ctx, a->tid, a->n_threads);
    return NULL;
}

static void ocelot_go_pthread_runner(
    void *pool_ctx,
    uint32_t num_threads,
    ocelot_task_fn_t task_fn,
    void *task_ctx
) {
    (void)pool_ctx;
    if (!task_fn || num_threads == 0) return;
    if (num_threads == 1) {
        task_fn(task_ctx, 0, 1);
        return;
    }
    pthread_t *threads = (pthread_t *)calloc(num_threads, sizeof(pthread_t));
    ocelot_go_worker_arg_t *args = (ocelot_go_worker_arg_t *)calloc(num_threads, sizeof(ocelot_go_worker_arg_t));
    if (!threads || !args) {
        free(threads);
        free(args);
        for (uint32_t i = 0; i < num_threads; ++i) task_fn(task_ctx, i, num_threads);
        return;
    }
    uint32_t spawned = 0;
    for (uint32_t i = 0; i < num_threads; ++i) {
        args[i].task_fn = task_fn;
        args[i].task_ctx = task_ctx;
        args[i].tid = i;
        args[i].n_threads = num_threads;
        if (pthread_create(&threads[i], NULL, ocelot_go_worker_entry, &args[i]) != 0) {
            break;
        }
        spawned++;
    }
    for (uint32_t i = spawned; i < num_threads; ++i) {
        task_fn(task_ctx, i, num_threads);
    }
    for (uint32_t i = 0; i < spawned; ++i) {
        pthread_join(threads[i], NULL);
    }
    free(threads);
    free(args);
}

static ocelot_status_t ocelot_go_ingest_batch_mt(
    ocelot_encoder_t *enc,
    const void *keys,
    size_t key_count,
    uint32_t num_threads,
    void *scratch,
    size_t scratch_bytes
) {
    return ocelot_encoder_ingest_batch_mt(
        enc, keys, key_count, num_threads, ocelot_go_pthread_runner, NULL, scratch, scratch_bytes
    );
}
*/
import "C"

import (
	"fmt"
	"math"
	"runtime"
	"unsafe"
)

// Wire and protocol constants matching include/ocelot.h.
const (
	APIVersionConst         uint32 = C.OCELOT_API_VERSION
	WireMagicAnchor        uint32 = C.OCELOT_WIRE_MAGIC_ANCHOR
	WireMagicCont          uint32 = C.OCELOT_WIRE_MAGIC_CONT
	WireHeaderBytes        int    = C.OCELOT_WIRE_HEADER_BYTES
	WireContHeaderBytes    int    = C.OCELOT_WIRE_CONT_HEADER_BYTES
	WorkspaceAlignmentConst int   = C.OCELOT_WORKSPACE_ALIGNMENT
	Packet0Cells           uint32 = C.OCELOT_PACKET0_CELLS
	PinSketchD32Capacity   uint32 = C.OCELOT_PINSKETCH_D32_CAPACITY
	PinSketchBytes         int    = C.OCELOT_PINSKETCH_BYTES

	FlagS3Escape     uint32 = C.OCELOT_FLAG_S3_ESCAPE
	FlagPinSketchD32 uint32 = C.OCELOT_FLAG_PINSKETCH_D32
	FlagPRFAES128MMO uint32 = C.OCELOT_FLAG_PRF_AES128_MMO

	SchedAuto     uint32 = C.OCELOT_SCHED_AUTO
	SchedBeta120  uint32 = C.OCELOT_SCHED_BETA_120
	SchedBeta162  uint32 = C.OCELOT_SCHED_BETA_162
	SchedHarmonic uint32 = C.OCELOT_SCHED_HARMONIC
)

// Profile selects the coded cell layout and key width.
type Profile uint32

const (
	ProfilePair3_21B     Profile = C.OCELOT_PROFILE_PAIR3_21B
	ProfilePair3_20B     Profile = C.OCELOT_PROFILE_PAIR3_20B
	ProfilePair3_24B     Profile = C.OCELOT_PROFILE_PAIR3_24B
	ProfileSingleton13B  Profile = C.OCELOT_PROFILE_SINGLETON_13B
	ProfileSingleton16B  Profile = C.OCELOT_PROFILE_SINGLETON_16B
	ProfileKey128_24B    Profile = C.OCELOT_PROFILE_KEY128_24B
	ProfileKey128Pair3   Profile = C.OCELOT_PROFILE_KEY128_PAIR3
	ProfileKey256_40B    Profile = C.OCELOT_PROFILE_KEY256_40B
	ProfileKey256Pair3   Profile = C.OCELOT_PROFILE_KEY256_PAIR3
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

// RecommendedMaxDiff returns the recommended max_diff bound for the given parameters.
func RecommendedMaxDiff(setCardinality, keyBytes uint32, profile Profile) uint32 {
	return uint32(C.ocelot_recommended_max_diff(
		C.uint32_t(setCardinality), C.uint32_t(keyBytes), C.ocelot_profile_t(profile),
	))
}

// WorkspaceAlignment returns the required arena alignment in bytes (64).
func WorkspaceAlignment() int {
	return int(C.ocelot_workspace_alignment())
}

// FrameBytesBound returns the exact upper bound in wire bytes for a frame.
func FrameBytesBound(profile Profile, flags, cellStart, cellCount uint32) (int, error) {
	var out C.size_t
	err := checkStatus(C.ocelot_frame_bytes_bound(
		C.ocelot_profile_t(profile), C.uint32_t(flags), C.uint32_t(cellStart), C.uint32_t(cellCount), &out,
	))
	return int(out), err
}

// Config mirrors the 128-byte ocelot_config_t structure.
type Config struct {
	Profile          Profile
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

func (c Config) toC() (C.ocelot_config_t, error) {
	var raw C.ocelot_config_t
	if err := checkStatus(C.ocelot_config_init(&raw, C.sizeof_ocelot_config_t)); err != nil {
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
func (c Config) EncoderWorkspaceBytes() (int, error) {
	raw, err := c.toC()
	if err != nil {
		return 0, err
	}
	var out C.size_t
	err = checkStatus(C.ocelot_encoder_workspace_bytes(&raw, &out))
	return int(out), err
}

// DecoderWorkspaceBytes queries the required 64-byte-aligned decoder workspace size.
func (c Config) DecoderWorkspaceBytes() (int, error) {
	raw, err := c.toC()
	if err != nil {
		return 0, err
	}
	var out C.size_t
	err = checkStatus(C.ocelot_decoder_workspace_bytes(&raw, &out))
	return int(out), err
}

// PinSketchWorkspaceBytes queries `(encoderBytes, decoderBytes)` for Packet-0 PinSketch.
func (c Config) PinSketchWorkspaceBytes() (int, int, error) {
	raw, err := c.toC()
	if err != nil {
		return 0, 0, err
	}
	var enc, dec C.size_t
	err = checkStatus(C.ocelot_pinsketch_workspace_bytes(&raw, &enc, &dec))
	return int(enc), int(dec), err
}

// WireHeader represents a decoded 48-byte anchor or 16-byte continuation wire header.
type WireHeader struct {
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

// EncodeWireHeader serializes h into dst, returning bytes written.
func EncodeWireHeader(h WireHeader, dst []byte) (int, error) {
	if len(dst) == 0 {
		return 0, StatusError{Code: int32(C.OCELOT_BUFFER_TOO_SMALL)}
	}
	var raw C.ocelot_wire_header_t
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
	err := checkStatus(C.ocelot_wire_header_encode(
		&raw, unsafe.Pointer(&dst[0]), C.size_t(len(dst)), &written,
	))
	runtime.KeepAlive(dst)
	return int(written), err
}

// DecodeWireHeader parses a wire header from src, returning the header and bytes consumed.
func DecodeWireHeader(src []byte) (WireHeader, int, error) {
	if len(src) == 0 {
		return WireHeader{}, 0, StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	var raw C.ocelot_wire_header_t
	var consumed C.size_t
	err := checkStatus(C.ocelot_wire_header_decode(
		unsafe.Pointer(&src[0]), C.size_t(len(src)), &raw, &consumed,
	))
	runtime.KeepAlive(src)
	if err != nil {
		return WireHeader{}, 0, err
	}
	h := WireHeader{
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
	return h, int(consumed), nil
}

// Encoder owns a 64-byte-aligned C workspace and opaque ocelot_encoder_t handle.
// Call Close() when done; a finalizer also releases native memory on GC.
type Encoder struct {
	handle  *C.ocelot_encoder_t
	arena   unsafe.Pointer
	wsBytes int
	cfg     Config
}

// NewEncoder allocates a 64-byte-aligned arena and initializes an Encoder.
func NewEncoder(cfg Config) (*Encoder, error) {
	raw, err := cfg.toC()
	if err != nil {
		return nil, err
	}
	var ws C.size_t
	if err := checkStatus(C.ocelot_encoder_workspace_bytes(&raw, &ws)); err != nil {
		return nil, err
	}
	align := C.ocelot_workspace_alignment()
	arena := C.ocelot_go_alloc_aligned(align, ws)
	if arena == nil {
		return nil, StatusError{Code: int32(C.OCELOT_CAPACITY)}
	}
	var enc *C.ocelot_encoder_t
	if err := checkStatus(C.ocelot_encoder_init(&raw, arena, ws, &enc)); err != nil {
		C.free(arena)
		return nil, err
	}
	e := &Encoder{handle: enc, arena: arena, wsBytes: int(ws), cfg: cfg}
	runtime.SetFinalizer(e, (*Encoder).Close)
	return e, nil
}

// Close releases the underlying native workspace. Safe to call multiple times.
func (e *Encoder) Close() {
	if e != nil && e.arena != nil {
		C.free(e.arena)
		e.arena = nil
		e.handle = nil
		runtime.SetFinalizer(e, nil)
	}
}

func (e *Encoder) ensureOpen() error {
	if e == nil || e.handle == nil {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	return nil
}

// Reset re-initializes the encoder within its existing workspace.
func (e *Encoder) Reset(cfg Config, keepKeys bool) error {
	if err := e.ensureOpen(); err != nil {
		return err
	}
	raw, err := cfg.toC()
	if err != nil {
		return err
	}
	kk := C.uint32_t(0)
	if keepKeys {
		kk = 1
	}
	if err := checkStatus(C.ocelot_encoder_reset(e.handle, &raw, kk)); err != nil {
		return err
	}
	e.cfg = cfg
	return nil
}

// IngestBatch ingests contiguous fixed-width keys (`len(keys) % keyBytes == 0`).
func (e *Encoder) IngestBatch(keys []byte) error {
	if err := e.ensureOpen(); err != nil {
		return err
	}
	kb := int(e.cfg.KeyBytes)
	if kb == 0 || len(keys)%kb != 0 {
		return StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	count := len(keys) / kb
	var ptr unsafe.Pointer
	if count > 0 {
		ptr = unsafe.Pointer(&keys[0])
	}
	err := checkStatus(C.ocelot_encoder_ingest_batch(e.handle, ptr, C.size_t(count)))
	runtime.KeepAlive(keys)
	return err
}

// IngestBatchMT runs lock-free multi-threaded ingestion over `numThreads` pthreads.
func (e *Encoder) IngestBatchMT(keys []byte, numThreads uint32) error {
	if err := e.ensureOpen(); err != nil {
		return err
	}
	kb := int(e.cfg.KeyBytes)
	if kb == 0 || len(keys)%kb != 0 || numThreads == 0 {
		return StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	scratchBytes := C.size_t(e.wsBytes) * C.size_t(numThreads)
	scratch := C.ocelot_go_alloc_aligned(C.ocelot_workspace_alignment(), scratchBytes)
	if scratch == nil {
		return StatusError{Code: int32(C.OCELOT_CAPACITY)}
	}
	defer C.free(scratch)
	count := len(keys) / kb
	var ptr unsafe.Pointer
	if count > 0 {
		ptr = unsafe.Pointer(&keys[0])
	}
	err := checkStatus(C.ocelot_go_ingest_batch_mt(
		e.handle, ptr, C.size_t(count), C.uint32_t(numThreads), scratch, scratchBytes,
	))
	runtime.KeepAlive(keys)
	return err
}

// AddKey incrementally adds a single key of width KeyBytes.
func (e *Encoder) AddKey(key []byte) error {
	if err := e.ensureOpen(); err != nil {
		return err
	}
	if len(key) != int(e.cfg.KeyBytes) {
		return StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	err := checkStatus(C.ocelot_encoder_add_key(e.handle, unsafe.Pointer(&key[0])))
	runtime.KeepAlive(key)
	return err
}

// RemoveKey incrementally removes a single key of width KeyBytes.
func (e *Encoder) RemoveKey(key []byte) error {
	if err := e.ensureOpen(); err != nil {
		return err
	}
	if len(key) != int(e.cfg.KeyBytes) {
		return StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	err := checkStatus(C.ocelot_encoder_remove_key(e.handle, unsafe.Pointer(&key[0])))
	runtime.KeepAlive(key)
	return err
}

// MergePartial homomorphically merges a disjoint partial encoder src into e.
func (e *Encoder) MergePartial(src *Encoder) error {
	if err := e.ensureOpen(); err != nil {
		return err
	}
	if err := src.ensureOpen(); err != nil {
		return err
	}
	return checkStatus(C.ocelot_encoder_merge_partial(e.handle, src.handle))
}

// EmitCells writes coded cells `[cellStart, cellStart+cellCount)` into dst.
func (e *Encoder) EmitCells(cellStart, cellCount uint32, dst []byte) (int, error) {
	if err := e.ensureOpen(); err != nil {
		return 0, err
	}
	if len(dst) == 0 {
		return 0, StatusError{Code: int32(C.OCELOT_BUFFER_TOO_SMALL)}
	}
	var written C.size_t
	err := checkStatus(C.ocelot_encoder_emit_cells(
		e.handle, C.uint32_t(cellStart), C.uint32_t(cellCount),
		unsafe.Pointer(&dst[0]), C.size_t(len(dst)), &written,
	))
	runtime.KeepAlive(dst)
	return int(written), err
}

// EmitPacket0 writes Packet 0 into dst, returning bytes written.
func (e *Encoder) EmitPacket0(dst []byte) (int, error) {
	if err := e.ensureOpen(); err != nil {
		return 0, err
	}
	if len(dst) == 0 {
		return 0, StatusError{Code: int32(C.OCELOT_BUFFER_TOO_SMALL)}
	}
	var written C.size_t
	err := checkStatus(C.ocelot_encoder_emit_packet0(
		e.handle, unsafe.Pointer(&dst[0]), C.size_t(len(dst)), &written,
	))
	runtime.KeepAlive(dst)
	return int(written), err
}

// Decoder owns a 64-byte-aligned C workspace and opaque ocelot_decoder_t handle.
type Decoder struct {
	handle *C.ocelot_decoder_t
	arena  unsafe.Pointer
	cfg    Config
}

// NewDecoder allocates a 64-byte-aligned arena and initializes a Decoder.
func NewDecoder(cfg Config) (*Decoder, error) {
	raw, err := cfg.toC()
	if err != nil {
		return nil, err
	}
	var ws C.size_t
	if err := checkStatus(C.ocelot_decoder_workspace_bytes(&raw, &ws)); err != nil {
		return nil, err
	}
	align := C.ocelot_workspace_alignment()
	arena := C.ocelot_go_alloc_aligned(align, ws)
	if arena == nil {
		return nil, StatusError{Code: int32(C.OCELOT_CAPACITY)}
	}
	var dec *C.ocelot_decoder_t
	if err := checkStatus(C.ocelot_decoder_init(&raw, arena, ws, &dec)); err != nil {
		C.free(arena)
		return nil, err
	}
	d := &Decoder{handle: dec, arena: arena, cfg: cfg}
	runtime.SetFinalizer(d, (*Decoder).Close)
	return d, nil
}

// Close releases the underlying native workspace. Safe to call multiple times.
func (d *Decoder) Close() {
	if d != nil && d.arena != nil {
		C.free(d.arena)
		d.arena = nil
		d.handle = nil
		runtime.SetFinalizer(d, nil)
	}
}

func (d *Decoder) ensureOpen() error {
	if d == nil || d.handle == nil {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	return nil
}

// Reset re-initializes the decoder within its existing workspace.
func (d *Decoder) Reset(cfg Config, keepKeys bool) error {
	if err := d.ensureOpen(); err != nil {
		return err
	}
	raw, err := cfg.toC()
	if err != nil {
		return err
	}
	kk := C.uint32_t(0)
	if keepKeys {
		kk = 1
	}
	if err := checkStatus(C.ocelot_decoder_reset(d.handle, &raw, kk)); err != nil {
		return err
	}
	d.cfg = cfg
	return nil
}

// IngestLocalBatch ingests the local peer's contiguous fixed-width keys.
func (d *Decoder) IngestLocalBatch(keys []byte) error {
	if err := d.ensureOpen(); err != nil {
		return err
	}
	kb := int(d.cfg.KeyBytes)
	if kb == 0 || len(keys)%kb != 0 {
		return StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	count := len(keys) / kb
	var ptr unsafe.Pointer
	if count > 0 {
		ptr = unsafe.Pointer(&keys[0])
	}
	err := checkStatus(C.ocelot_decoder_ingest_local_batch(d.handle, ptr, C.size_t(count)))
	runtime.KeepAlive(keys)
	return err
}

// IngestRemoteFrame ingests a serialized Packet-0 or continuation wire frame.
func (d *Decoder) IngestRemoteFrame(frame []byte) error {
	if err := d.ensureOpen(); err != nil {
		return err
	}
	if len(frame) == 0 {
		return StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	err := checkStatus(C.ocelot_decoder_ingest_remote_frame(
		d.handle, unsafe.Pointer(&frame[0]), C.size_t(len(frame)),
	))
	runtime.KeepAlive(frame)
	return err
}

// TryPacket0 attempts 1-RTT Packet-0 PinSketch decoding.
func (d *Decoder) TryPacket0() (DecodeProgress, error) {
	if err := d.ensureOpen(); err != nil {
		return ProgressNeedMore, err
	}
	st := C.ocelot_decoder_try_packet0(d.handle)
	switch st {
	case C.OCELOT_OK:
		return ProgressSolved, nil
	case C.OCELOT_NEED_MORE, C.OCELOT_INCOMPLETE:
		return ProgressNeedMore, nil
	default:
		return ProgressNeedMore, StatusError{Code: int32(st)}
	}
}

// StepPeel executes up to popBudget peeling pops (pass math.MaxUint32 or call PeelAll for unbounded).
func (d *Decoder) StepPeel(popBudget uint32) (DecodeProgress, error) {
	if err := d.ensureOpen(); err != nil {
		return ProgressNeedMore, err
	}
	st := C.ocelot_decoder_step_peel(d.handle, C.uint32_t(popBudget))
	switch st {
	case C.OCELOT_OK:
		return ProgressSolved, nil
	case C.OCELOT_NEED_MORE, C.OCELOT_INCOMPLETE:
		return ProgressNeedMore, nil
	case C.OCELOT_MORE_WORK:
		return ProgressMoreWork, nil
	case C.OCELOT_STALLED:
		return ProgressStalled, nil
	default:
		return ProgressNeedMore, StatusError{Code: int32(st)}
	}
}

// PeelAll peels without a pop budget cap.
func (d *Decoder) PeelAll() (DecodeProgress, error) {
	return d.StepPeel(math.MaxUint32)
}

// TryS3Escape attempts global S_3 2-key algebraic escape on a stalled singleton residual.
func (d *Decoder) TryS3Escape() (DecodeProgress, error) {
	if err := d.ensureOpen(); err != nil {
		return ProgressNeedMore, err
	}
	st := C.ocelot_decoder_try_s3_escape(d.handle)
	switch st {
	case C.OCELOT_OK:
		return ProgressSolved, nil
	case C.OCELOT_NEED_MORE, C.OCELOT_INCOMPLETE:
		return ProgressNeedMore, nil
	case C.OCELOT_STALLED:
		return ProgressStalled, nil
	default:
		return ProgressNeedMore, StatusError{Code: int32(st)}
	}
}

// DiffCounts returns verified `(onlyRemote, onlyLocal)` key counts once reconciled.
func (d *Decoder) DiffCounts() (int, int, error) {
	if err := d.ensureOpen(); err != nil {
		return 0, 0, err
	}
	var nr, nl C.size_t
	err := checkStatus(C.ocelot_decoder_diff_counts(d.handle, &nr, &nl))
	return int(nr), int(nl), err
}

// ExtractDiff returns sorted contiguous fixed-width `(onlyRemote, onlyLocal)` byte slices.
func (d *Decoder) ExtractDiff() ([]byte, []byte, error) {
	nr, nl, err := d.DiffCounts()
	if err != nil {
		return nil, nil, err
	}
	kb := int(d.cfg.KeyBytes)
	onlyRemote := make([]byte, nr*kb)
	onlyLocal := make([]byte, nl*kb)
	var rPtr, lPtr unsafe.Pointer
	if nr > 0 {
		rPtr = unsafe.Pointer(&onlyRemote[0])
	}
	if nl > 0 {
		lPtr = unsafe.Pointer(&onlyLocal[0])
	}
	err = checkStatus(C.ocelot_decoder_extract_diff(
		d.handle, rPtr, C.size_t(nr), lPtr, C.size_t(nl),
	))
	runtime.KeepAlive(onlyRemote)
	runtime.KeepAlive(onlyLocal)
	return onlyRemote, onlyLocal, err
}
