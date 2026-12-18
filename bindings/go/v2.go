package ocelot

/*
#define _POSIX_C_SOURCE 200112L
#include <ocelot.h>
#include <stdint.h>
#include <stdlib.h>

extern void *ocelot_go_alloc_aligned(size_t align, size_t bytes);
extern void ocelot_go_free_aligned(void *ptr);
typedef struct ocelot_go_mt_pool_s ocelot_go_mt_pool_t;
extern ocelot_status_t ocelot_go_v2_ingest_batch_mt(
    ocelot_v2_encoder_t *enc,
    const void *keys,
    size_t key_count,
    uint32_t num_threads,
    ocelot_go_mt_pool_t *pool,
    void *scratch,
    size_t scratch_bytes
);
extern ocelot_status_t ocelot_go_v2_set_lookup(
    ocelot_v2_decoder_t *dec,
    uintptr_t handle_id
);

static void *ocelot_go_v2_alloc(size_t align, size_t bytes) {
    void *ptr = NULL;
    if (bytes < align) bytes = align;
    if (posix_memalign(&ptr, align, bytes) != 0 || !ptr) return NULL;
    return ptr;
}
*/
import "C"

import (
	"runtime"
	"runtime/cgo"
	"sync"
	"unsafe"
)

const (
	V2APIVersionConst uint32 = C.OCELOT_V2_API_VERSION
	V2WireMagic       uint32 = C.OCELOT_V2_WIRE_MAGIC
	V2WireReqMagic    uint32 = C.OCELOT_V2_WIRE_REQ_MAGIC
	V2WireHeaderBytes int    = C.OCELOT_V2_WIRE_HEADER_BYTES
	V2WireReq16Bytes  int    = C.OCELOT_V2_WIRE_REQ16_BYTES
	V2WireReq32Bytes  int    = C.OCELOT_V2_WIRE_REQ32_BYTES
	V2MaxDiffSmall    uint32 = C.OCELOT_V2_MAX_DIFF_SMALL
	V2MaxDiff10K      uint32 = C.OCELOT_V2_MAX_DIFF_10K
	V2TierAuto        uint32 = C.OCELOT_V2_TIER_AUTO

	V2FlagJrIRS     uint32 = C.OCELOT_V2_FLAG_JR_IRS
	V2FlagTwoFlight uint32 = C.OCELOT_V2_FLAG_TWO_FLIGHT
)

// V2Profile identifies an OCELOT_2.0 (`OC20`/`OR20`) coding profile.
type V2Profile uint32

const (
	V2ProfileSLPB8       V2Profile = C.OCELOT_V2_PROFILE_SLPB8
	V2ProfileT3Indexed46 V2Profile = C.OCELOT_V2_PROFILE_T3_INDEXED46
	V2ProfileT5ACyclic32 V2Profile = C.OCELOT_V2_PROFILE_T5A_CYCLIC32
	V2ProfileT5CLookup32 V2Profile = C.OCELOT_V2_PROFILE_T5C_LOOKUP32
)

// V2Config configures an OCELOT_2.0 encoder or decoder session.
type V2Config struct {
	Profile         V2Profile
	Flags           uint32
	ISAOverride     ISA
	KeyBytes        uint32
	MaxKeys         uint32
	MaxDiff         uint32
	SessionID       [16]byte
	ChannelExporter *[32]byte
}

func (c V2Config) toC() (C.ocelot_v2_config_t, error) {
	var raw C.ocelot_v2_config_t
	if err := checkStatus(C.ocelot_v2_config_init(&raw, C.size_t(unsafe.Sizeof(raw)))); err != nil {
		return raw, err
	}
	raw.profile = C.uint32_t(c.Profile)
	raw.flags = C.uint32_t(c.Flags)
	raw.isa_override = C.uint32_t(c.ISAOverride)
	raw.key_bytes = C.uint32_t(c.KeyBytes)
	raw.max_keys = C.uint32_t(c.MaxKeys)
	raw.max_diff = C.uint32_t(c.MaxDiff)
	for i := 0; i < 16; i++ {
		raw.session_id[i] = C.uint8_t(c.SessionID[i])
	}
	if c.ChannelExporter != nil {
		raw.exporter_bytes = 32
		for i := 0; i < 32; i++ {
			raw.channel_exporter[i] = C.uint8_t(c.ChannelExporter[i])
		}
	}
	return raw, nil
}

func (c V2Config) EncoderWorkspaceBytes() (int, error) {
	raw, err := c.toC()
	if err != nil {
		return 0, err
	}
	var out C.size_t
	if err := checkStatus(C.ocelot_v2_encoder_workspace_bytes(&raw, &out)); err != nil {
		return 0, err
	}
	return checkedSizeToInt(out)
}

func (c V2Config) EncoderMtScratchBytes(numThreads uint32) (int, error) {
	raw, err := c.toC()
	if err != nil {
		return 0, err
	}
	var out C.size_t
	if err := checkStatus(C.ocelot_v2_encoder_mt_scratch_bytes(&raw, C.uint32_t(numThreads), &out)); err != nil {
		return 0, err
	}
	return checkedSizeToInt(out)
}

func (c V2Config) DecoderWorkspaceBytes() (int, error) {
	raw, err := c.toC()
	if err != nil {
		return 0, err
	}
	var out C.size_t
	if err := checkStatus(C.ocelot_v2_decoder_workspace_bytes(&raw, &out)); err != nil {
		return 0, err
	}
	return checkedSizeToInt(out)
}

func (c V2Config) FrameBytesBound() (int, error) {
	raw, err := c.toC()
	if err != nil {
		return 0, err
	}
	var out C.size_t
	if err := checkStatus(C.ocelot_v2_frame_bytes_bound(&raw, &out)); err != nil {
		return 0, err
	}
	return checkedSizeToInt(out)
}

// V2WireHeader represents a decoded 48-byte `OC20` wire header.
type V2WireHeader struct {
	Magic        uint32
	VersionMajor uint8
	VersionMinor uint8
	ProfileID    uint8
	FlightFlags  uint8
	ParamU32     uint32
	PayloadBytes uint32
	SenderCount  uint64
	G32          uint32
	SessionTag32 uint32
	VTCLo        uint64
	VTCHi        uint64
}

// DecodeV2WireHeader decodes a 48-byte `OC20` wire header.
func DecodeV2WireHeader(src []byte) (V2WireHeader, error) {
	var out V2WireHeader
	var raw C.ocelot_v2_wire_header_t
	var ptr unsafe.Pointer
	if len(src) > 0 {
		ptr = unsafe.Pointer(&src[0])
	}
	if err := checkStatus(C.ocelot_v2_wire_header_decode(ptr, C.size_t(len(src)), &raw)); err != nil {
		return out, err
	}
	out.Magic = uint32(raw.magic)
	out.VersionMajor = uint8(raw.version_major)
	out.VersionMinor = uint8(raw.version_minor)
	out.ProfileID = uint8(raw.profile_id)
	out.FlightFlags = uint8(raw.flight_flags)
	out.ParamU32 = uint32(raw.param_u32)
	out.PayloadBytes = uint32(raw.payload_bytes)
	out.SenderCount = uint64(raw.sender_count)
	out.G32 = uint32(raw.g32)
	out.SessionTag32 = uint32(raw.session_tag32)
	out.VTCLo = uint64(raw.vtc_lo)
	out.VTCHi = uint64(raw.vtc_hi)
	return out, nil
}

// NewV2MtScratch allocates a reusable MT scratch buffer and persistent pthread pool for V2Encoder.
func NewV2MtScratch(cfg V2Config, maxThreads uint32) (*MtScratch, error) {
	if maxThreads == 0 {
		return nil, StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	raw, err := cfg.toC()
	if err != nil {
		return nil, err
	}
	var total C.size_t
	if err := checkStatus(C.ocelot_v2_encoder_mt_scratch_bytes(&raw, C.uint32_t(maxThreads), &total)); err != nil {
		return nil, err
	}
	if _, err := checkedSizeToInt(total); err != nil {
		return nil, err
	}
	return newMtScratchFromBytes(total, maxThreads)
}

type v2EncoderState struct {
	mu         sync.Mutex
	handle     *C.ocelot_v2_encoder_t
	arena      unsafe.Pointer
	wsBytes    C.size_t
	frameBound C.size_t
	cfg        V2Config
	mtScratch  *MtScratch
	closed     bool
}

func (st *v2EncoderState) closeImpl(asyncJoin bool) {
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
		C.free(st.arena)
		st.arena = nil
	}
	st.handle = nil
	runtime.SetFinalizer(st, nil)
}

func (st *v2EncoderState) finalizeAsync() { st.closeImpl(true) }

func (st *v2EncoderState) ensureOpenLocked() error {
	if st.closed || st.handle == nil || st.arena == nil {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	return nil
}

// V2Encoder owns a 64-byte-aligned OCELOT_2.0 encoder workspace.
type V2Encoder struct {
	state *v2EncoderState
}

// NewV2Encoder initializes a 64-byte-aligned OCELOT_2.0 encoder.
func NewV2Encoder(cfg V2Config) (*V2Encoder, error) {
	raw, err := cfg.toC()
	if err != nil {
		return nil, err
	}
	var ws, fb C.size_t
	if err := checkStatus(C.ocelot_v2_encoder_workspace_bytes(&raw, &ws)); err != nil {
		return nil, err
	}
	if err := checkStatus(C.ocelot_v2_frame_bytes_bound(&raw, &fb)); err != nil {
		return nil, err
	}
	arena := C.ocelot_go_v2_alloc(C.ocelot_workspace_alignment(), ws)
	if arena == nil {
		return nil, StatusError{Code: int32(C.OCELOT_CAPACITY)}
	}
	var enc *C.ocelot_v2_encoder_t
	if err := checkStatus(C.ocelot_v2_encoder_init(&raw, arena, ws, &enc)); err != nil {
		C.free(arena)
		return nil, err
	}
	st := &v2EncoderState{handle: enc, arena: arena, wsBytes: ws, frameBound: fb, cfg: cfg}
	runtime.SetFinalizer(st, (*v2EncoderState).finalizeAsync)
	return &V2Encoder{state: st}, nil
}

func (e *V2Encoder) Close() {
	if e != nil && e.state != nil {
		e.state.closeImpl(false)
	}
}

func (e *V2Encoder) Reset(cfg *V2Config) error {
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
	if cfg == nil {
		return checkStatus(C.ocelot_v2_encoder_reset(st.handle, nil))
	}
	raw, err := cfg.toC()
	if err != nil {
		return err
	}
	var fb C.size_t
	if err := checkStatus(C.ocelot_v2_frame_bytes_bound(&raw, &fb)); err != nil {
		return err
	}
	if err := checkStatus(C.ocelot_v2_encoder_reset(st.handle, &raw)); err != nil {
		return err
	}
	st.cfg = *cfg
	st.frameBound = fb
	return nil
}

func (e *V2Encoder) IngestBatch(keys []byte) error {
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
	if kb <= 0 || len(keys)%kb != 0 {
		return StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	cnt := len(keys) / kb
	if cnt == 0 {
		return nil
	}
	return checkStatus(C.ocelot_v2_encoder_ingest_batch(st.handle, unsafe.Pointer(&keys[0]), C.size_t(cnt)))
}

func (e *V2Encoder) IngestBatchMT(keys []byte, numThreads uint32) error {
	if e == nil || e.state == nil {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	if numThreads == 0 {
		return StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	st := e.state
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
	cnt := len(keys) / kb
	if cnt == 0 {
		return nil
	}
	if numThreads == 1 || cnt <= 1 {
		return checkStatus(C.ocelot_v2_encoder_ingest_batch(st.handle, unsafe.Pointer(&keys[0]), C.size_t(cnt)))
	}
	raw, err := st.cfg.toC()
	if err != nil {
		return err
	}
	var need C.size_t
	if err := checkStatus(C.ocelot_v2_encoder_mt_scratch_bytes(&raw, C.uint32_t(numThreads), &need)); err != nil {
		return err
	}
	if st.mtScratch == nil || st.mtScratch.state == nil || st.mtScratch.state.arenaBytes < need || st.mtScratch.state.maxThreads < numThreads {
		if st.mtScratch != nil {
			st.mtScratch.Close()
			st.mtScratch = nil
		}
		ms, err := newMtScratchFromBytes(need, numThreads)
		if err != nil {
			return err
		}
		st.mtScratch = ms
	}
	sst := st.mtScratch.state
	sst.mu.Lock()
	defer sst.mu.Unlock()
	defer runtime.KeepAlive(sst)
	return checkStatus(C.ocelot_go_v2_ingest_batch_mt(
		st.handle,
		unsafe.Pointer(&keys[0]),
		C.size_t(cnt),
		C.uint32_t(numThreads),
		sst.pool,
		sst.arena,
		sst.arenaBytes,
	))
}

func (e *V2Encoder) MergePartial(src *V2Encoder) error {
	if e == nil || e.state == nil || src == nil || src.state == nil {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	if e.state == src.state {
		return StatusError{Code: int32(C.OCELOT_INVALID_INPUT)}
	}
	a, b := e.state, src.state
	if uintptr(unsafe.Pointer(a)) < uintptr(unsafe.Pointer(b)) {
		a.mu.Lock()
		defer a.mu.Unlock()
		b.mu.Lock()
		defer b.mu.Unlock()
	} else {
		b.mu.Lock()
		defer b.mu.Unlock()
		a.mu.Lock()
		defer a.mu.Unlock()
	}
	defer runtime.KeepAlive(a)
	defer runtime.KeepAlive(b)
	if err := a.ensureOpenLocked(); err != nil {
		return err
	}
	if err := b.ensureOpenLocked(); err != nil {
		return err
	}
	return checkStatus(C.ocelot_v2_encoder_merge_partial(a.handle, b.handle))
}

func (e *V2Encoder) EmitFlight1(tierHint uint32) ([]byte, error) {
	if e == nil || e.state == nil {
		return nil, StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	st := e.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if err := st.ensureOpenLocked(); err != nil {
		return nil, err
	}
	fb, err := checkedSizeToInt(st.frameBound)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, fb)
	var written C.size_t
	if err := checkStatus(C.ocelot_v2_encoder_emit_flight1(
		st.handle, C.uint32_t(tierHint), unsafe.Pointer(&buf[0]), st.frameBound, &written,
	)); err != nil {
		return nil, err
	}
	return buf[:int(written)], nil
}

func (e *V2Encoder) Respond(reqFrame []byte) ([]byte, error) {
	if e == nil || e.state == nil {
		return nil, StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	if len(reqFrame) == 0 {
		return nil, StatusError{Code: int32(C.OCELOT_INCOMPLETE)}
	}
	st := e.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if err := st.ensureOpenLocked(); err != nil {
		return nil, err
	}
	fb, err := checkedSizeToInt(st.frameBound)
	if err != nil {
		return nil, err
	}
	buf := make([]byte, fb)
	var written C.size_t
	if err := checkStatus(C.ocelot_v2_encoder_respond(
		st.handle, unsafe.Pointer(&reqFrame[0]), C.size_t(len(reqFrame)),
		unsafe.Pointer(&buf[0]), st.frameBound, &written,
	)); err != nil {
		return nil, err
	}
	return buf[:int(written)], nil
}

type v2DecoderState struct {
	mu           sync.Mutex
	handle       *C.ocelot_v2_decoder_t
	arena        unsafe.Pointer
	wsBytes      C.size_t
	cfg          V2Config
	lookupHandle cgo.Handle
	hasLookup    bool
	closed       bool
}

func (st *v2DecoderState) clearLookupLocked() {
	if st.hasLookup {
		if st.handle != nil {
			_ = C.ocelot_go_v2_set_lookup(st.handle, 0)
		}
		st.lookupHandle.Delete()
		st.lookupHandle = 0
		st.hasLookup = false
	}
}

func (st *v2DecoderState) close() {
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
	st.clearLookupLocked()
	if st.arena != nil {
		C.free(st.arena)
		st.arena = nil
	}
	st.handle = nil
	runtime.SetFinalizer(st, nil)
}

func (st *v2DecoderState) ensureOpenLocked() error {
	if st.closed || st.handle == nil || st.arena == nil {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	return nil
}

// V2Decoder owns a 64-byte-aligned OCELOT_2.0 decoder workspace and optional cgo.Handle lookup hook.
type V2Decoder struct {
	state *v2DecoderState
}

// NewV2Decoder initializes a 64-byte-aligned OCELOT_2.0 decoder.
func NewV2Decoder(cfg V2Config) (*V2Decoder, error) {
	raw, err := cfg.toC()
	if err != nil {
		return nil, err
	}
	var ws C.size_t
	if err := checkStatus(C.ocelot_v2_decoder_workspace_bytes(&raw, &ws)); err != nil {
		return nil, err
	}
	arena := C.ocelot_go_v2_alloc(C.ocelot_workspace_alignment(), ws)
	if arena == nil {
		return nil, StatusError{Code: int32(C.OCELOT_CAPACITY)}
	}
	var dec *C.ocelot_v2_decoder_t
	if err := checkStatus(C.ocelot_v2_decoder_init(&raw, arena, ws, &dec)); err != nil {
		C.free(arena)
		return nil, err
	}
	st := &v2DecoderState{handle: dec, arena: arena, wsBytes: ws, cfg: cfg}
	runtime.SetFinalizer(st, (*v2DecoderState).close)
	return &V2Decoder{state: st}, nil
}

func (d *V2Decoder) Close() {
	if d != nil && d.state != nil {
		d.state.close()
	}
}

// SetLookup installs (or clears when fn == nil) a cold-DB 32-byte key lookup callback for T5C_LOOKUP32.
func (d *V2Decoder) SetLookup(fn V2LookupFunc) error {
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
	st.clearLookupLocked()
	if fn == nil {
		return checkStatus(C.ocelot_go_v2_set_lookup(st.handle, 0))
	}
	h := cgo.NewHandle(fn)
	if err := checkStatus(C.ocelot_go_v2_set_lookup(st.handle, C.uintptr_t(h))); err != nil {
		h.Delete()
		return err
	}
	st.lookupHandle = h
	st.hasLookup = true
	return nil
}

func (d *V2Decoder) Reset(cfg *V2Config) error {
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
	st.clearLookupLocked()
	if cfg == nil {
		return checkStatus(C.ocelot_v2_decoder_reset(st.handle, nil))
	}
	raw, err := cfg.toC()
	if err != nil {
		return err
	}
	if err := checkStatus(C.ocelot_v2_decoder_reset(st.handle, &raw)); err != nil {
		return err
	}
	st.cfg = *cfg
	return nil
}

func (d *V2Decoder) IngestLocalBatch(keys []byte) error {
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
	cnt := len(keys) / kb
	if cnt == 0 {
		return nil
	}
	return checkStatus(C.ocelot_v2_decoder_ingest_local_batch(st.handle, unsafe.Pointer(&keys[0]), C.size_t(cnt)))
}

// ProcessFrame ingests an `OC20` frame. It returns `(nil, nil)` when reconciled (`OCELOT_OK`),
// or `(reqBytes, nil)` when a second flight is required (`OCELOT_NEED_MORE`).
func (d *V2Decoder) ProcessFrame(remoteFrame []byte) ([]byte, error) {
	if d == nil || d.state == nil {
		return nil, StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	if len(remoteFrame) == 0 {
		return nil, StatusError{Code: int32(C.OCELOT_INCOMPLETE)}
	}
	st := d.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if err := st.ensureOpenLocked(); err != nil {
		return nil, err
	}
	var reqBuf [64]byte
	var reqWr C.size_t
	rc := C.ocelot_v2_decoder_process_frame(
		st.handle,
		unsafe.Pointer(&remoteFrame[0]),
		C.size_t(len(remoteFrame)),
		unsafe.Pointer(&reqBuf[0]),
		C.size_t(len(reqBuf)),
		&reqWr,
	)
	if rc == C.OCELOT_OK {
		return nil, nil
	}
	if rc == C.OCELOT_NEED_MORE {
		out := make([]byte, int(reqWr))
		copy(out, reqBuf[:int(reqWr)])
		return out, nil
	}
	return nil, StatusError{Code: int32(rc)}
}

func (d *V2Decoder) DiffCounts() (int, int, error) {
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
	if err := checkStatus(C.ocelot_v2_decoder_diff_counts(st.handle, &nr, &nl)); err != nil {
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

func (d *V2Decoder) ExtractDiff() ([]byte, []byte, error) {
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
	if err := checkStatus(C.ocelot_v2_decoder_diff_counts(st.handle, &nr, &nl)); err != nil {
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
	remOut := make([]byte, rLen)
	locOut := make([]byte, lLen)
	var rPtr, lPtr unsafe.Pointer
	if rLen > 0 {
		rPtr = unsafe.Pointer(&remOut[0])
	}
	if lLen > 0 {
		lPtr = unsafe.Pointer(&locOut[0])
	}
	if err := checkStatus(C.ocelot_v2_decoder_extract_diff(st.handle, rPtr, nr, lPtr, nl)); err != nil {
		return nil, nil, err
	}
	return remOut, locOut, nil
}
