package ocelot

/*
#include <ocelot.h>
#include <stdint.h>

extern void *ocelot_go_alloc_aligned(size_t align, size_t bytes);
extern void ocelot_go_free_aligned(void *ptr);
typedef struct ocelot_go_mt_pool_s ocelot_go_mt_pool_t;
extern ocelot_status_t ocelot_go_sync_ingest_batch_mt(
    ocelot_sync_encoder_t *enc,
    const void *keys,
    size_t key_count,
    uint32_t num_threads,
    ocelot_go_mt_pool_t *pool,
    void *scratch,
    size_t scratch_bytes
);
extern ocelot_status_t ocelot_go_sync_set_lookup(
    ocelot_sync_decoder_t *dec,
    uintptr_t handle_id
);
extern uint64_t ocelot_go_current_os_tid(void);
*/
import "C"

import (
	"runtime"
	"runtime/cgo"
	"sync"
	"sync/atomic"
	"unsafe"
)

const (
	SyncAPIVersionConst uint32 = C.OCELOT_API_VERSION
	SyncWireMagic       uint32 = C.OCELOT_SYNC_WIRE_MAGIC
	SyncWireReqMagic    uint32 = C.OCELOT_SYNC_WIRE_REQ_MAGIC
	SyncWireHeaderBytes int    = C.OCELOT_SYNC_WIRE_HEADER_BYTES
	SyncWireReq16Bytes  int    = C.OCELOT_SYNC_WIRE_REQ16_BYTES
	SyncWireReq32Bytes  int    = C.OCELOT_SYNC_WIRE_REQ32_BYTES
	SyncMaxDiffSmall    uint32 = C.OCELOT_SYNC_MAX_DIFF_SMALL
	SyncMaxDiff10K      uint32 = C.OCELOT_SYNC_MAX_DIFF_10K
	SyncTierAuto        uint32 = C.OCELOT_SYNC_TIER_AUTO
	SyncLookupError     uint32 = C.OCELOT_SYNC_LOOKUP_ERROR

	SyncFlagJrIRS     uint32 = C.OCELOT_SYNC_FLAG_JR_IRS
	SyncFlagTwoFlight uint32 = C.OCELOT_SYNC_FLAG_TWO_FLIGHT
)

// SyncProfile identifies an OCELOT_1.0 (`OCSY`/`OCSR`) coding profile.
type SyncProfile uint32

const (
	SyncProfileSLPB8       SyncProfile = C.OCELOT_SYNC_PROFILE_SLPB8
	SyncProfileIndexed46 SyncProfile = C.OCELOT_SYNC_PROFILE_INDEXED46
	SyncProfileCyclic32 SyncProfile = C.OCELOT_SYNC_PROFILE_CYCLIC32
	SyncProfileLookup32 SyncProfile = C.OCELOT_SYNC_PROFILE_LOOKUP32
)

// SyncConfig configures an OCELOT_1.0 encoder or decoder session.
type SyncConfig struct {
	Profile         SyncProfile
	Flags           uint32
	ISAOverride     ISA
	KeyBytes        uint32
	MaxKeys         uint32
	MaxDiff         uint32
	SessionID       [16]byte
	ChannelExporter *[32]byte
}

// syncFrozenConfig stores an immutable deep-copied snapshot of SyncConfig (R1-P1-12).
type syncFrozenConfig struct {
	profile     SyncProfile
	flags       uint32
	isaOverride ISA
	keyBytes    uint32
	maxKeys     uint32
	maxDiff     uint32
	sessionID   [16]byte
	hasExporter bool
	exporter    [32]byte
}

func (c SyncConfig) freeze() syncFrozenConfig {
	f := syncFrozenConfig{
		profile:     c.Profile,
		flags:       c.Flags,
		isaOverride: c.ISAOverride,
		keyBytes:    c.KeyBytes,
		maxKeys:     c.MaxKeys,
		maxDiff:     c.MaxDiff,
		sessionID:   c.SessionID,
	}
	if c.ChannelExporter != nil {
		f.hasExporter = true
		f.exporter = *c.ChannelExporter
	}
	return f
}

func (f syncFrozenConfig) toC() (C.ocelot_sync_config_t, error) {
	var raw C.ocelot_sync_config_t
	if err := checkStatus(C.ocelot_sync_config_init(&raw, C.size_t(unsafe.Sizeof(raw)))); err != nil {
		return raw, err
	}
	raw.profile = C.uint32_t(f.profile)
	raw.flags = C.uint32_t(f.flags)
	raw.isa_override = C.uint32_t(f.isaOverride)
	raw.key_bytes = C.uint32_t(f.keyBytes)
	raw.max_keys = C.uint32_t(f.maxKeys)
	raw.max_diff = C.uint32_t(f.maxDiff)
	for i := 0; i < 16; i++ {
		raw.session_id[i] = C.uint8_t(f.sessionID[i])
	}
	if f.hasExporter {
		raw.exporter_bytes = 32
		for i := 0; i < 32; i++ {
			raw.channel_exporter[i] = C.uint8_t(f.exporter[i])
		}
	}
	return raw, nil
}

func (c SyncConfig) toC() (C.ocelot_sync_config_t, error) {
	return c.freeze().toC()
}

func (c SyncConfig) EncoderWorkspaceBytes() (int, error) {
	raw, err := c.toC()
	if err != nil {
		return 0, err
	}
	var out C.size_t
	if err := checkStatus(C.ocelot_sync_encoder_workspace_bytes(&raw, &out)); err != nil {
		return 0, err
	}
	return checkedSizeToInt(out)
}

func (c SyncConfig) EncoderMtScratchBytes(numThreads uint32) (int, error) {
	if numThreads == 0 || numThreads > 1024 {
		return 0, StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	raw, err := c.toC()
	if err != nil {
		return 0, err
	}
	var out C.size_t
	if err := checkStatus(C.ocelot_sync_encoder_mt_scratch_bytes(&raw, C.uint32_t(numThreads), &out)); err != nil {
		return 0, err
	}
	return checkedSizeToInt(out)
}

func (c SyncConfig) DecoderWorkspaceBytes() (int, error) {
	raw, err := c.toC()
	if err != nil {
		return 0, err
	}
	var out C.size_t
	if err := checkStatus(C.ocelot_sync_decoder_workspace_bytes(&raw, &out)); err != nil {
		return 0, err
	}
	return checkedSizeToInt(out)
}

func (c SyncConfig) FrameBytesBound() (int, error) {
	raw, err := c.toC()
	if err != nil {
		return 0, err
	}
	var out C.size_t
	if err := checkStatus(C.ocelot_sync_frame_bytes_bound(&raw, &out)); err != nil {
		return 0, err
	}
	return checkedSizeToInt(out)
}

// SyncWireHeader represents a decoded 48-byte `OCSY` wire header.
type SyncWireHeader struct {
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

// DecodeSyncWireHeader decodes a 48-byte `OCSY` wire header.
func DecodeSyncWireHeader(src []byte) (SyncWireHeader, error) {
	var out SyncWireHeader
	var raw C.ocelot_sync_wire_header_t
	var dummy byte
	ptr := unsafe.Pointer(&dummy)
	if len(src) > 0 {
		ptr = unsafe.Pointer(&src[0])
	}
	if err := checkStatus(C.ocelot_sync_wire_header_decode(ptr, C.size_t(len(src)), &raw)); err != nil {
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

// NewSyncMtScratch allocates a reusable MT scratch buffer and persistent pthread pool for SyncEncoder.
func NewSyncMtScratch(cfg SyncConfig, maxThreads uint32) (*MtScratch, error) {
	if maxThreads == 0 || maxThreads > 1024 {
		return nil, StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	raw, err := cfg.toC()
	if err != nil {
		return nil, err
	}
	var total C.size_t
	if err := checkStatus(C.ocelot_sync_encoder_mt_scratch_bytes(&raw, C.uint32_t(maxThreads), &total)); err != nil {
		return nil, err
	}
	if _, err := checkedSizeToInt(total); err != nil {
		return nil, err
	}
	return newMtScratchFromBytes(total, maxThreads)
}

type syncEncoderState struct {
	mu              sync.Mutex
	handle          *C.ocelot_sync_encoder_t
	arena           unsafe.Pointer
	cCfg            *C.ocelot_sync_config_t
	cSizeOut        *C.size_t
	cachedMtThreads uint32
	cachedMtNeed    C.size_t
	wsBytes         C.size_t
	frameBound      C.size_t
	cfg             syncFrozenConfig
	mtScratch       *MtScratch
	closed          bool
}

func (st *syncEncoderState) closeImpl(asyncJoin bool) {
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
	if st.cCfg != nil {
		C.ocelot_go_free_aligned(unsafe.Pointer(st.cCfg))
		st.cCfg = nil
	}
	if st.cSizeOut != nil {
		C.ocelot_go_free_aligned(unsafe.Pointer(st.cSizeOut))
		st.cSizeOut = nil
	}
	st.handle = nil
	st.cachedMtThreads = 0
	st.cachedMtNeed = 0
	runtime.SetFinalizer(st, nil)
}

func (st *syncEncoderState) finalizeAsync() { st.closeImpl(true) }

func (st *syncEncoderState) ensureOpenLocked() error {
	if st.closed || st.handle == nil || st.arena == nil || st.cCfg == nil || st.cSizeOut == nil {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	return nil
}

func (st *syncEncoderState) mtNeedLocked(numThreads uint32) (C.size_t, error) {
	if st.cachedMtThreads == numThreads && st.cachedMtThreads != 0 {
		return st.cachedMtNeed, nil
	}
	if err := checkStatus(C.ocelot_sync_encoder_mt_scratch_bytes(st.cCfg, C.uint32_t(numThreads), st.cSizeOut)); err != nil {
		return 0, err
	}
	need := *st.cSizeOut
	st.cachedMtThreads = numThreads
	st.cachedMtNeed = need
	return need, nil
}

func (st *syncEncoderState) ensureMtScratchLocked(numThreads uint32) error {
	need, err := st.mtNeedLocked(numThreads)
	if err != nil {
		return err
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

// SyncEncoder owns a 64-byte-aligned OCELOT_1.0 encoder workspace.
var syncDeregLookupHook = func(st *syncDecoderState) int32 {
	return int32(C.ocelot_go_sync_set_lookup(st.handle, 0))
}

type SyncEncoder struct {
	state *syncEncoderState
}

// NewSyncEncoder initializes a 64-byte-aligned OCELOT_1.0 encoder.
func NewSyncEncoder(cfg SyncConfig) (*SyncEncoder, error) {
	frozen := cfg.freeze()
	raw, err := frozen.toC()
	if err != nil {
		return nil, err
	}
	var ws, fb C.size_t
	if err := checkStatus(C.ocelot_sync_encoder_workspace_bytes(&raw, &ws)); err != nil {
		return nil, err
	}
	if err := checkStatus(C.ocelot_sync_frame_bytes_bound(&raw, &fb)); err != nil {
		return nil, err
	}
	arena := C.ocelot_go_alloc_aligned(C.ocelot_workspace_alignment(), ws)
	if arena == nil {
		return nil, StatusError{Code: int32(C.OCELOT_CAPACITY)}
	}
	cCfgPtr := (*C.ocelot_sync_config_t)(C.ocelot_go_alloc_aligned(64, C.size_t(unsafe.Sizeof(raw))))
	if cCfgPtr == nil {
		C.ocelot_go_free_aligned(arena)
		return nil, StatusError{Code: int32(C.OCELOT_CAPACITY)}
	}
	cOutPtr := (*C.size_t)(C.ocelot_go_alloc_aligned(64, C.size_t(unsafe.Sizeof(ws))))
	if cOutPtr == nil {
		C.ocelot_go_free_aligned(unsafe.Pointer(cCfgPtr))
		C.ocelot_go_free_aligned(arena)
		return nil, StatusError{Code: int32(C.OCELOT_CAPACITY)}
	}
	*cCfgPtr = raw
	var enc *C.ocelot_sync_encoder_t
	if err := checkStatus(C.ocelot_sync_encoder_init(cCfgPtr, arena, ws, &enc)); err != nil {
		C.ocelot_go_free_aligned(unsafe.Pointer(cOutPtr))
		C.ocelot_go_free_aligned(unsafe.Pointer(cCfgPtr))
		C.ocelot_go_free_aligned(arena)
		return nil, err
	}
	st := &syncEncoderState{
		handle:     enc,
		arena:      arena,
		cCfg:       cCfgPtr,
		cSizeOut:   cOutPtr,
		wsBytes:    ws,
		frameBound: fb,
		cfg:        frozen,
	}
	runtime.SetFinalizer(st, (*syncEncoderState).finalizeAsync)
	return &SyncEncoder{state: st}, nil
}

func (e *SyncEncoder) Close() {
	if e != nil && e.state != nil {
		e.state.closeImpl(false)
	}
}

func (e *SyncEncoder) Reset(cfg *SyncConfig) error {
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
		return checkStatus(C.ocelot_sync_encoder_reset(st.handle, nil))
	}
	frozen := cfg.freeze()
	raw, err := frozen.toC()
	if err != nil {
		return err
	}
	var fb C.size_t
	if err := checkStatus(C.ocelot_sync_frame_bytes_bound(&raw, &fb)); err != nil {
		return err
	}
	if err := checkStatus(C.ocelot_sync_encoder_reset(st.handle, &raw)); err != nil {
		return err
	}
	*st.cCfg = raw
	st.cfg = frozen
	st.frameBound = fb
	st.cachedMtThreads = 0
	st.cachedMtNeed = 0
	return nil
}

func (e *SyncEncoder) IngestBatch(keys []byte) error {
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
	kb := int(st.cfg.keyBytes)
	if kb <= 0 || len(keys)%kb != 0 {
		return StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	cnt := len(keys) / kb
	if cnt == 0 {
		return nil
	}
	err := checkStatus(C.ocelot_sync_encoder_ingest_batch(st.handle, unsafe.Pointer(&keys[0]), C.size_t(cnt)))
	runtime.KeepAlive(keys)
	return err
}

// IngestBatchMTWithScratch ingests keys across numThreads using caller-provided reusable MtScratch (R1-P2-14, R3-P0-05).
func (e *SyncEncoder) IngestBatchMTWithScratch(keys []byte, numThreads uint32, scratch *MtScratch) error {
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
	sst := scratch.state
	sst.mu.Lock()
	defer sst.mu.Unlock()
	defer runtime.KeepAlive(sst)
	if sst.closed || (sst.arenaBytes > 0 && sst.arena == nil) || sst.pool == nil {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	kb := int(st.cfg.keyBytes)
	if kb <= 0 || len(keys)%kb != 0 || numThreads == 0 || numThreads > 1024 {
		return StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	cnt := len(keys) / kb
	reqThreads := numThreads
	if cnt >= 2 && uint64(reqThreads) > uint64(cnt) {
		reqThreads = uint32(cnt)
	}
	if numThreads > 1 {
		need, err := st.mtNeedLocked(reqThreads)
		if err != nil {
			return err
		}
		if sst.arenaBytes < need || sst.maxThreads < reqThreads {
			return StatusError{Code: int32(C.OCELOT_BUFFER_TOO_SMALL)}
		}
	}
	if cnt == 0 {
		return nil
	}
	if numThreads == 1 || cnt <= 1 {
		err := checkStatus(C.ocelot_sync_encoder_ingest_batch(st.handle, unsafe.Pointer(&keys[0]), C.size_t(cnt)))
		runtime.KeepAlive(keys)
		return err
	}
	err := checkStatus(C.ocelot_go_sync_ingest_batch_mt(
		st.handle,
		unsafe.Pointer(&keys[0]),
		C.size_t(cnt),
		C.uint32_t(reqThreads),
		sst.pool,
		sst.arena,
		sst.arenaBytes,
	))
	runtime.KeepAlive(keys)
	return err
}

func (e *SyncEncoder) IngestBatchMT(keys []byte, numThreads uint32) error {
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
	kb := int(st.cfg.keyBytes)
	if kb <= 0 || len(keys)%kb != 0 || numThreads == 0 || numThreads > 1024 {
		return StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	cnt := len(keys) / kb
	if cnt == 0 {
		return nil
	}
	if numThreads == 1 || cnt <= 1 {
		err := checkStatus(C.ocelot_sync_encoder_ingest_batch(st.handle, unsafe.Pointer(&keys[0]), C.size_t(cnt)))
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
	err := checkStatus(C.ocelot_go_sync_ingest_batch_mt(
		st.handle,
		unsafe.Pointer(&keys[0]),
		C.size_t(cnt),
		C.uint32_t(effThreads),
		sst.pool,
		sst.arena,
		sst.arenaBytes,
	))
	runtime.KeepAlive(keys)
	return err
}

func (e *SyncEncoder) MergePartial(src *SyncEncoder) error {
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
	return checkStatus(C.ocelot_sync_encoder_merge_partial(a.handle, b.handle))
}

func (e *SyncEncoder) EmitFlight1(tierHint uint32) ([]byte, error) {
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
	buf := make([]byte, max(fb, 1))
	var written C.size_t
	if err := checkStatus(C.ocelot_sync_encoder_emit_flight1(
		st.handle, C.uint32_t(tierHint), unsafe.Pointer(&buf[0]), st.frameBound, &written,
	)); err != nil {
		return nil, err
	}
	return buf[:int(written)], nil
}

func (e *SyncEncoder) Respond(reqFrame []byte) ([]byte, error) {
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
	buf := make([]byte, max(fb, 1))
	var dummy byte
	reqPtr := unsafe.Pointer(&dummy)
	if len(reqFrame) > 0 {
		reqPtr = unsafe.Pointer(&reqFrame[0])
	}
	var written C.size_t
	if err := checkStatus(C.ocelot_sync_encoder_respond(
		st.handle, reqPtr, C.size_t(len(reqFrame)),
		unsafe.Pointer(&buf[0]), st.frameBound, &written,
	)); err != nil {
		return nil, err
	}
	return buf[:int(written)], nil
}

// syncCallbackHolder stores SyncLookupFunc OUTSIDE the finalized syncDecoderState so a closure
// capturing *SyncDecoder / SyncDecoder never forms a GC finalizer cycle with syncDecoderState (R3-P2-19).
type syncCallbackHolder struct {
	mu sync.Mutex
	fn SyncLookupFunc
}

func (h *syncCallbackHolder) set(fn SyncLookupFunc) {
	if h == nil {
		return
	}
	h.mu.Lock()
	h.fn = fn
	h.mu.Unlock()
}

func (h *syncCallbackHolder) get() SyncLookupFunc {
	if h == nil {
		return nil
	}
	h.mu.Lock()
	fn := h.fn
	h.mu.Unlock()
	return fn
}

type syncDecoderState struct {
	inCallback      atomic.Bool
	cbOsTid         atomic.Uint64
	pendingClose    atomic.Bool
	mu              sync.Mutex
	handle          *C.ocelot_sync_decoder_t
	arena           unsafe.Pointer
	wsBytes         C.size_t
	cfg             syncFrozenConfig
	retainedHandles []cgo.Handle
	testFinHook     func()
	poisoned        bool
	closed          bool
}

func (st *syncDecoderState) isDirectCallbackReentry() bool {
	if st == nil || !st.inCallback.Load() {
		return false
	}
	cur := uint64(C.ocelot_go_current_os_tid())
	return cur != 0 && cur == st.cbOsTid.Load()
}

func (st *syncDecoderState) closeLocked() {
	if st.closed {
		return
	}
	st.closed = true
	st.pendingClose.Store(false)
	if st.arena != nil {
		C.ocelot_go_free_aligned(st.arena)
		st.arena = nil
	}
	st.handle = nil
	for _, rh := range st.retainedHandles {
		rh.Delete()
	}
	st.retainedHandles = nil
	if st.testFinHook != nil {
		hook := st.testFinHook
		st.testFinHook = nil
		hook()
	}
	runtime.SetFinalizer(st, nil)
}

func (st *syncDecoderState) tryClose() error {
	if st == nil {
		return nil
	}
	if st.inCallback.Load() || !st.mu.TryLock() {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	st.closeLocked()
	return nil
}

func (st *syncDecoderState) close() error {
	if st == nil {
		return nil
	}
	if st.isDirectCallbackReentry() {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	st.pendingClose.Store(true)
	if st.mu.TryLock() {
		defer st.mu.Unlock()
		defer runtime.KeepAlive(st)
		st.closeLocked()
		return nil
	}
	if !st.inCallback.Load() {
		st.mu.Lock()
		defer st.mu.Unlock()
		defer runtime.KeepAlive(st)
		st.closeLocked()
		return nil
	}
	// Another goroutine is inside an active Go lookup callback; pendingClose is latched
	// and ProcessFrame will deterministically free the arena on exit.
	runtime.KeepAlive(st)
	return nil
}

func (st *syncDecoderState) finalize() { _ = st.close() }

func (st *syncDecoderState) ensureOpenLocked() error {
	if st.closed || st.pendingClose.Load() || st.poisoned || st.handle == nil || st.arena == nil {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	return nil
}

// SyncDecoder owns a 64-byte-aligned OCELOT_1.0 decoder workspace and optional Go lookup hook.
type SyncDecoder struct {
	state *syncDecoderState
	cb    *syncCallbackHolder
}

// NewSyncDecoder initializes a 64-byte-aligned OCELOT_1.0 decoder.
func NewSyncDecoder(cfg SyncConfig) (*SyncDecoder, error) {
	frozen := cfg.freeze()
	raw, err := frozen.toC()
	if err != nil {
		return nil, err
	}
	var ws C.size_t
	if err := checkStatus(C.ocelot_sync_decoder_workspace_bytes(&raw, &ws)); err != nil {
		return nil, err
	}
	arena := C.ocelot_go_alloc_aligned(C.ocelot_workspace_alignment(), ws)
	if arena == nil {
		return nil, StatusError{Code: int32(C.OCELOT_CAPACITY)}
	}
	var dec *C.ocelot_sync_decoder_t
	if err := checkStatus(C.ocelot_sync_decoder_init(&raw, arena, ws, &dec)); err != nil {
		C.ocelot_go_free_aligned(arena)
		return nil, err
	}
	st := &syncDecoderState{handle: dec, arena: arena, wsBytes: ws, cfg: frozen}
	runtime.SetFinalizer(st, (*syncDecoderState).finalize)
	return &SyncDecoder{state: st, cb: &syncCallbackHolder{}}, nil
}

// Close releases the native arena (ignored on direct callback reentry; if called concurrently during ProcessFrame,
// schedules deterministic arena reclamation and callback retirement immediately upon callback exit).
func (d *SyncDecoder) Close() {
	if d != nil && d.state != nil {
		if err := d.state.close(); err == nil && d.cb != nil {
			d.cb.set(nil)
		}
	}
}

// TryClose attempts non-blocking immediate closure, returning StatusBadState if ProcessFrame or a lookup callback is active.
func (d *SyncDecoder) TryClose() error {
	if d == nil || d.state == nil {
		return nil
	}
	if err := d.state.tryClose(); err != nil {
		return err
	}
	if d.cb != nil {
		d.cb.set(nil)
	}
	return nil
}

// SetLookup installs (or clears when fn == nil) a cold-DB 32-byte key lookup callback strictly for T5C_LOOKUP32.
func (d *SyncDecoder) SetLookup(fn SyncLookupFunc) error {
	if d == nil || d.state == nil || d.state.inCallback.Load() {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	st := d.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if err := st.ensureOpenLocked(); err != nil {
		return err
	}
	if st.cfg.profile != SyncProfileLookup32 {
		return StatusError{Code: int32(C.OCELOT_UNSUPPORTED_PROFILE)}
	}
	if err := checkStatus(C.ocelot_go_sync_set_lookup(st.handle, 0)); err != nil {
		return err
	}
	if d.cb != nil {
		d.cb.set(fn)
	}
	return nil
}

// Reset resets the decoder, clearing any installed lookup callback on success and preserving it on failure.
func (d *SyncDecoder) Reset(cfg *SyncConfig) error {
	if d == nil || d.state == nil || d.state.inCallback.Load() {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	st := d.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if err := st.ensureOpenLocked(); err != nil {
		return err
	}
	if cfg == nil {
		if err := checkStatus(C.ocelot_sync_decoder_reset(st.handle, nil)); err != nil {
			return err
		}
		if d.cb != nil {
			d.cb.set(nil)
		}
		return nil
	}
	frozen := cfg.freeze()
	raw, err := frozen.toC()
	if err != nil {
		return err
	}
	if err := checkStatus(C.ocelot_sync_decoder_reset(st.handle, &raw)); err != nil {
		return err
	}
	st.cfg = frozen
	if d.cb != nil {
		d.cb.set(nil)
	}
	return nil
}

func (d *SyncDecoder) IngestLocalBatch(keys []byte) error {
	if d == nil || d.state == nil || d.state.inCallback.Load() {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	st := d.state
	st.mu.Lock()
	defer st.mu.Unlock()
	defer runtime.KeepAlive(st)
	if err := st.ensureOpenLocked(); err != nil {
		return err
	}
	kb := int(st.cfg.keyBytes)
	if kb <= 0 || len(keys)%kb != 0 {
		return StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	cnt := len(keys) / kb
	var ptr unsafe.Pointer
	if cnt > 0 {
		ptr = unsafe.Pointer(&keys[0])
	}
	err := checkStatus(C.ocelot_sync_decoder_ingest_local_batch(st.handle, ptr, C.size_t(cnt)))
	runtime.KeepAlive(keys)
	return err
}

// ProcessFrame ingests an `OCSY` frame. It returns `(nil, nil)` when reconciled (`OCELOT_OK`),
// or `(reqBytes, nil)` when a second flight is required (`OCELOT_NEED_MORE`).
func (d *SyncDecoder) ProcessFrame(remoteFrame []byte) ([]byte, error) {
	if d == nil || d.state == nil || d.state.inCallback.Load() {
		return nil, StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	st := d.state
	st.mu.Lock()
	defer runtime.KeepAlive(st)

	if err := st.ensureOpenLocked(); err != nil {
		st.mu.Unlock()
		return nil, err
	}

	var dummy byte
	frmPtr := unsafe.Pointer(&dummy)
	if len(remoteFrame) > 0 {
		frmPtr = unsafe.Pointer(&remoteFrame[0])
	}

	var op *syncLookupOp
	var h cgo.Handle
	hasOp := false
	var activeFn SyncLookupFunc
	if d.cb != nil {
		activeFn = d.cb.get()
	}
	if activeFn != nil && st.cfg.profile == SyncProfileLookup32 {
		op = &syncLookupOp{st: st, fn: activeFn}
		h = cgo.NewHandle(op)
		if err := checkStatus(C.ocelot_go_sync_set_lookup(st.handle, C.uintptr_t(h))); err != nil {
			h.Delete()
			st.mu.Unlock()
			return nil, err
		}
		hasOp = true
	}

	var reqBuf [64]byte
	var reqWr C.size_t
	rc := C.ocelot_sync_decoder_process_frame(
		st.handle,
		frmPtr,
		C.size_t(len(remoteFrame)),
		unsafe.Pointer(&reqBuf[0]),
		C.size_t(len(reqBuf)),
		&reqWr,
	)
	runtime.KeepAlive(remoteFrame)

	var deregErr error
	if hasOp {
		if err := checkStatus(C.ocelot_status_t(syncDeregLookupHook(st))); err != nil {
			deregErr = err
			op.fn = nil
			op.st = nil
			op.badCandErr = StatusError{Code: int32(C.OCELOT_BAD_STATE)}
			st.poisoned = true
			st.retainedHandles = append(st.retainedHandles, h)
		} else {
			h.Delete()
		}
	}
	if st.pendingClose.Load() {
		if d.cb != nil {
			d.cb.set(nil)
		}
		st.closeLocked()
	}
	st.mu.Unlock()

	if op != nil && op.panicked {
		panic(op.panicVal)
	}
	if deregErr != nil {
		return nil, deregErr
	}
	if op != nil && op.badCandErr != nil {
		return nil, op.badCandErr
	}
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

func (d *SyncDecoder) DiffCounts() (int, int, error) {
	if d == nil || d.state == nil || d.state.inCallback.Load() {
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
	if err := checkStatus(C.ocelot_sync_decoder_diff_counts(st.handle, &nr, &nl)); err != nil {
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

func (d *SyncDecoder) ExtractDiff() ([]byte, []byte, error) {
	if d == nil || d.state == nil || d.state.inCallback.Load() {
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
	if err := checkStatus(C.ocelot_sync_decoder_diff_counts(st.handle, &nr, &nl)); err != nil {
		return nil, nil, err
	}
	rBytes, err := checkedMulSize(nr, st.cfg.keyBytes)
	if err != nil {
		return nil, nil, err
	}
	lBytes, err := checkedMulSize(nl, st.cfg.keyBytes)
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
	if err := checkStatus(C.ocelot_sync_decoder_extract_diff(st.handle, rPtr, nr, lPtr, nl)); err != nil {
		return nil, nil, err
	}
	return remOut, locOut, nil
}
