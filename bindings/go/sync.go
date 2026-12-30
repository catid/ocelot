package ocelot

/*
#include <ocelot.h>
#include <stdint.h>
#include <stdlib.h>

extern void *ocelot_go_alloc_aligned(size_t align, size_t bytes);
extern void ocelot_go_free_aligned(void *ptr);
typedef struct ocelot_go_mt_pool_s ocelot_go_mt_pool_t;
extern void ocelot_go_fill_exec(
    ocelot_exec_t *out,
    uint32_t num_threads,
    ocelot_go_mt_pool_t *pool,
    void *scratch,
    size_t scratch_bytes
);

// Single packed C scratch struct per Sync handle (O-33: cuts CGo allocs 3 -> 1).
typedef struct {
    ocelot_sync_config_t cfg;
    uint8_t exporter[32];
    ocelot_exec_t exec;
    ocelot_sync_plan_t plan;
    ocelot_progress_t prog;
    ocelot_diff_view_t view;
    size_t out_size;
    size_t counts[2];
} ocelot_go_sync_cscratch_t;

static ocelot_go_sync_cscratch_t *ocelot_go_sync_cscratch_new(void) {
    return (ocelot_go_sync_cscratch_t *)calloc(1u, sizeof(ocelot_go_sync_cscratch_t));
}

static void ocelot_go_sync_cscratch_free(ocelot_go_sync_cscratch_t *s) {
    free(s);
}
*/
import "C"

import (
	"runtime"
	"sync"
	"unsafe"
)

const (
	SyncWireMagic       uint32 = C.OCELOT_SYNC_WIRE_MAGIC
	SyncWireMajor       uint8  = C.OCELOT_SYNC_WIRE_MAJOR
	SyncWireMinor       uint8  = C.OCELOT_SYNC_WIRE_MINOR
	SyncWireHeaderBytes int    = C.OCELOT_SYNC_WIRE_HEADER_BYTES
	SyncVTCBytes        int    = C.OCELOT_SYNC_VTC_BYTES

	SyncMaxDiff    uint32 = C.OCELOT_SYNC_MAX_DIFF
	SyncDefaultMTU uint16 = C.OCELOT_SYNC_DEFAULT_MTU
	SyncMinMTU     uint16 = C.OCELOT_SYNC_MIN_MTU
	SyncMaxMTU     uint16 = C.OCELOT_SYNC_MAX_MTU
	SyncMaxThreads uint32 = C.OCELOT_SYNC_MAX_THREADS

	SyncWireStateless uint8 = C.OCELOT_SYNC_WIRE_STATELESS
	SyncWireG24       uint8 = C.OCELOT_SYNC_WIRE_G24
	SyncWireModeMask  uint8 = C.OCELOT_SYNC_WIRE_MODE_MASK
	SyncWireTierShift uint8 = C.OCELOT_SYNC_WIRE_TIER_SHIFT
)

// Orientation selects how the OCSY wire carries set orientation information (O-31).
type Orientation uint8

const (
	OrientMemberIndex Orientation = C.OCELOT_ORIENT_MEMBER_INDEX
	OrientMod4        Orientation = C.OCELOT_ORIENT_MOD4
)

// Storage selects local receiver key indexing (O-31).
type Storage uint8

const (
	StorageNone       Storage = C.OCELOT_STORAGE_NONE
	StorageOwnedIndex Storage = C.OCELOT_STORAGE_OWNED_INDEX
	StorageSortedView Storage = C.OCELOT_STORAGE_SORTED_VIEW
)

// SyncConfig configures a one-way rateless OCSY 1.0 encoder or decoder session.
// SessionID MUST be non-zero; Exporter == nil requires explicit PublicSession: true (O-6/O-31).
type SyncConfig struct {
	KeyBytes      uint8
	Orientation   Orientation
	Storage       Storage
	HeadMoments   uint8 // 0 or 12 = Gold G12, 24 = G24
	ISA           ISA
	PublicSession bool
	MTUBytes      uint16 // 0 -> SyncDefaultMTU (1408)
	MaxKeys       uint32
	MaxDiff       uint32
	SessionID     [16]byte
	Exporter      *[32]byte
}

// NewSyncConfigAuthenticated returns an authenticated SyncConfig with a 32-byte channel exporter.
func NewSyncConfigAuthenticated(
	keyBytes uint8,
	orient Orientation,
	storage Storage,
	maxKeys, maxDiff uint32,
	sessionID [16]byte,
	exporter [32]byte,
) SyncConfig {
	exp := exporter
	return SyncConfig{
		KeyBytes:      keyBytes,
		Orientation:   orient,
		Storage:       storage,
		HeadMoments:   12,
		MTUBytes:      SyncDefaultMTU,
		MaxKeys:       maxKeys,
		MaxDiff:       maxDiff,
		SessionID:     sessionID,
		Exporter:      &exp,
		PublicSession: false,
	}
}

// NewSyncConfigPublic returns a SyncConfig with explicit public-session opt-in (Exporter == nil).
func NewSyncConfigPublic(
	keyBytes uint8,
	orient Orientation,
	storage Storage,
	maxKeys, maxDiff uint32,
	sessionID [16]byte,
) SyncConfig {
	return SyncConfig{
		KeyBytes:      keyBytes,
		Orientation:   orient,
		Storage:       storage,
		HeadMoments:   12,
		MTUBytes:      SyncDefaultMTU,
		MaxKeys:       maxKeys,
		MaxDiff:       maxDiff,
		SessionID:     sessionID,
		PublicSession: true,
	}
}

func (c SyncConfig) EffectiveKeyBytes() uint8 {
	if c.KeyBytes == 0 {
		return 8
	}
	return c.KeyBytes
}

// EffectiveMTUBytes normalizes mtu=0 to SyncDefaultMTU (1408) matching Rust & Python (O-10).
func (c SyncConfig) EffectiveMTUBytes() uint16 {
	if c.MTUBytes == 0 {
		return SyncDefaultMTU
	}
	return c.MTUBytes
}

func (c SyncConfig) cloneValue() SyncConfig {
	out := c
	if c.Exporter != nil {
		cp := *c.Exporter
		out.Exporter = &cp
	}
	return out
}

func (c SyncConfig) populateC(cs *C.ocelot_go_sync_cscratch_t) error {
	if !validISA(c.ISA) {
		return StatusError{Code: StatusUnsupportedISA}
	}
	raw := &cs.cfg
	*raw = C.ocelot_sync_config_t{}
	raw.key_bytes = C.uint8_t(c.KeyBytes)
	raw.orientation = C.uint8_t(c.Orientation)
	raw.storage = C.uint8_t(c.Storage)
	raw.head_moments = C.uint8_t(c.HeadMoments)
	raw.isa = C.uint8_t(c.ISA)
	if c.PublicSession {
		raw.flags = C.OCELOT_SYNC_FLAG_PUBLIC_SESSION
	}
	raw.mtu_bytes = C.uint16_t(c.EffectiveMTUBytes())
	raw.max_keys = C.uint32_t(c.MaxKeys)
	raw.max_diff = C.uint32_t(c.MaxDiff)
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
	return nil
}

// SyncPlan holds resolved workspace, scratch, and framing geometry for SyncConfig.
type SyncPlan struct {
	EncoderWorkspaceBytes int
	DecoderWorkspaceBytes int
	EncoderScratchBytes   int
	DecoderScratchBytes   int
	Alignment             int
	MaxFrameBytes         int
	CanonicalMaxDiff      uint32
	ResolvedISA           ISA
}

func syncPlanFromC(raw C.ocelot_sync_plan_t) (SyncPlan, error) {
	ew, err := checkedSizeToInt(raw.encoder_workspace_bytes)
	if err != nil {
		return SyncPlan{}, err
	}
	dw, err := checkedSizeToInt(raw.decoder_workspace_bytes)
	if err != nil {
		return SyncPlan{}, err
	}
	es, err := checkedSizeToInt(raw.encoder_scratch_bytes)
	if err != nil {
		return SyncPlan{}, err
	}
	ds, err := checkedSizeToInt(raw.decoder_scratch_bytes)
	if err != nil {
		return SyncPlan{}, err
	}
	al, err := checkedSizeToInt(raw.alignment)
	if err != nil {
		return SyncPlan{}, err
	}
	mf, err := checkedSizeToInt(raw.max_frame_bytes)
	if err != nil {
		return SyncPlan{}, err
	}
	return SyncPlan{
		EncoderWorkspaceBytes: ew,
		DecoderWorkspaceBytes: dw,
		EncoderScratchBytes:   es,
		DecoderScratchBytes:   ds,
		Alignment:             al,
		MaxFrameBytes:         mf,
		CanonicalMaxDiff:      uint32(raw.canonical_max_diff),
		ResolvedISA:           ISA(raw.resolved_isa),
	}, nil
}

// Plan resolves workspace/scratch sizes and framing geometry for maxThreads (0 -> 1).
func (c SyncConfig) Plan(maxThreads uint32) (SyncPlan, error) {
	cs := C.ocelot_go_sync_cscratch_new()
	if cs == nil {
		return SyncPlan{}, StatusError{Code: StatusCapacity}
	}
	defer C.ocelot_go_sync_cscratch_free(cs)
	if err := c.populateC(cs); err != nil {
		return SyncPlan{}, err
	}
	if err := checkStatus(C.ocelot_sync_plan(&cs.cfg, C.uint32_t(maxThreads), &cs.plan)); err != nil {
		return SyncPlan{}, err
	}
	return syncPlanFromC(cs.plan)
}

// NewSyncEncoderMtScratch allocates MT scratch + persistent worker pool for SyncEncoder.
func NewSyncEncoderMtScratch(cfg SyncConfig, maxThreads uint32) (*MtScratch, error) {
	if maxThreads == 0 || maxThreads > MaxThreadsConst {
		return nil, StatusError{Code: StatusInvalidSize}
	}
	plan, err := cfg.Plan(maxThreads)
	if err != nil {
		return nil, err
	}
	return newMtScratchOwned(C.size_t(plan.EncoderScratchBytes), maxThreads)
}

// NewSyncDecoderMtScratch allocates MT scratch + persistent worker pool for SyncDecoder.
func NewSyncDecoderMtScratch(cfg SyncConfig, maxThreads uint32) (*MtScratch, error) {
	if maxThreads == 0 || maxThreads > MaxThreadsConst {
		return nil, StatusError{Code: StatusInvalidSize}
	}
	plan, err := cfg.Plan(maxThreads)
	if err != nil {
		return nil, err
	}
	return newMtScratchOwned(C.size_t(plan.DecoderScratchBytes), maxThreads)
}

// SyncWireHeader is the decoded 16-byte OCSY 1.0 wire header.
type SyncWireHeader struct {
	Magic        uint32
	VersionMajor uint8
	VersionMinor uint8
	KeyBytes     uint8
	Flags        uint8
	SessionTag32 uint32
	FrameSeq     uint16
	BitLen       uint16
}

func DecodeSyncWireHeader(frame []byte) (SyncWireHeader, error) {
	var ptr unsafe.Pointer
	if len(frame) > 0 {
		ptr = unsafe.Pointer(&frame[0])
	} else {
		ptr = emptyFramePtr()
	}
	var raw C.ocelot_sync_wire_header_t
	rc := C.ocelot_sync_wire_header_decode(ptr, C.size_t(len(frame)), &raw)
	runtime.KeepAlive(frame)
	if err := checkStatus(rc); err != nil {
		return SyncWireHeader{}, err
	}
	return SyncWireHeader{
		Magic:        uint32(raw.magic),
		VersionMajor: uint8(raw.version_major),
		VersionMinor: uint8(raw.version_minor),
		KeyBytes:     uint8(raw.key_bytes),
		Flags:        uint8(raw.flags),
		SessionTag32: uint32(raw.session_tag32),
		FrameSeq:     uint16(raw.frame_seq),
		BitLen:       uint16(raw.bit_len),
	}, nil
}

// ---------------------------------------------------------------------------
// SyncEncoder
// ---------------------------------------------------------------------------

type syncEncoderState struct {
	mu           sync.Mutex
	arena        unsafe.Pointer
	arenaBytes   C.size_t
	cscratch     *C.ocelot_go_sync_cscratch_t
	handle       *C.ocelot_sync_encoder_t
	cfg          SyncConfig
	plan         SyncPlan
	numThreads   uint32
	boundScratch *mtScratchState
	scratch      *MtScratch
	ownsScratch  bool
	closed       bool
}

func (st *syncEncoderState) close() {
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
		C.ocelot_go_sync_cscratch_free(cs)
	}
	if bs != nil {
		bs.release()
	}
	if owns && scr != nil {
		scr.Close()
	}
}

type SyncEncoder struct {
	state *syncEncoderState
}

func newSyncEncoderImpl(cfg SyncConfig, numThreads uint32, scratch *MtScratch, ownsScratch bool) (*SyncEncoder, error) {
	if numThreads == 0 || numThreads > MaxThreadsConst {
		return nil, StatusError{Code: StatusInvalidSize}
	}
	cfgCopy := cfg.cloneValue()
	cs := C.ocelot_go_sync_cscratch_new()
	if cs == nil {
		return nil, StatusError{Code: StatusCapacity}
	}
	if err := cfgCopy.populateC(cs); err != nil {
		C.ocelot_go_sync_cscratch_free(cs)
		return nil, err
	}
	if err := checkStatus(C.ocelot_sync_plan(&cs.cfg, C.uint32_t(numThreads), &cs.plan)); err != nil {
		C.ocelot_go_sync_cscratch_free(cs)
		return nil, err
	}
	plan, err := syncPlanFromC(cs.plan)
	if err != nil {
		C.ocelot_go_sync_cscratch_free(cs)
		return nil, err
	}

	var ownScr *MtScratch
	if numThreads > 1 && scratch == nil {
		ownScr, err = newMtScratchOwned(cs.plan.encoder_scratch_bytes, numThreads)
		if err != nil {
			C.ocelot_go_sync_cscratch_free(cs)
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
			C.ocelot_go_sync_cscratch_free(cs)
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
		C.ocelot_go_sync_cscratch_free(cs)
		return nil, StatusError{Code: StatusCapacity}
	}
	var handle *C.ocelot_sync_encoder_t
	if boundScr != nil {
		boundScr.execMu.Lock()
	}
	initErr := checkStatus(C.ocelot_sync_encoder_init(&cs.cfg, arena, cs.plan.encoder_workspace_bytes, execPtr, &handle))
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
		C.ocelot_go_sync_cscratch_free(cs)
		return nil, initErr
	}
	st := &syncEncoderState{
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
	runtime.SetFinalizer(st, func(s *syncEncoderState) { s.close() })
	return &SyncEncoder{state: st}, nil
}

func NewSyncEncoder(cfg SyncConfig) (*SyncEncoder, error) {
	return newSyncEncoderImpl(cfg, 1, nil, false)
}

func NewSyncEncoderWithThreads(cfg SyncConfig, numThreads uint32) (*SyncEncoder, error) {
	return newSyncEncoderImpl(cfg, numThreads, nil, false)
}

func NewSyncEncoderWithScratch(cfg SyncConfig, numThreads uint32, scratch *MtScratch) (*SyncEncoder, error) {
	if numThreads > 1 && scratch == nil {
		return nil, StatusError{Code: StatusInvalidInput}
	}
	return newSyncEncoderImpl(cfg, numThreads, scratch, false)
}

func (e *SyncEncoder) Plan() SyncPlan {
	if e == nil || e.state == nil {
		return SyncPlan{}
	}
	e.state.mu.Lock()
	defer e.state.mu.Unlock()
	return e.state.plan
}

func (e *SyncEncoder) Close() {
	if e == nil || e.state == nil {
		return
	}
	e.state.close()
	runtime.KeepAlive(e.state)
}

func (e *SyncEncoder) Reset(cfg *SyncConfig) error {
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
	if err := checkStatus(C.ocelot_sync_plan(&st.cscratch.cfg, C.uint32_t(st.numThreads), &st.cscratch.plan)); err != nil {
		return err
	}
	nextPlan, err := syncPlanFromC(st.cscratch.plan)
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
	if st.boundScratch != nil {
		st.boundScratch.execMu.Lock()
		defer st.boundScratch.execMu.Unlock()
	}
	if err := checkStatus(C.ocelot_sync_encoder_reset(st.handle, &st.cscratch.cfg, execPtr)); err != nil {
		return err
	}
	st.cfg = nextCfg
	st.plan = nextPlan
	return nil
}

func (e *SyncEncoder) IngestBatch(keys []byte) error {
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
	kb := int(st.cfg.EffectiveKeyBytes())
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
	rc := C.ocelot_sync_encoder_ingest_batch(st.handle, ptr, C.size_t(cnt))
	runtime.KeepAlive(keys)
	return checkStatus(rc)
}

func (e *SyncEncoder) MergePartial(src *SyncEncoder) error {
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
	return checkStatus(C.ocelot_sync_encoder_merge_partial(e.state.handle, src.state.handle))
}

func (e *SyncEncoder) EmitFrameInto(dst []byte) (int, error) {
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
	if st.boundScratch != nil {
		st.boundScratch.execMu.Lock()
		defer st.boundScratch.execMu.Unlock()
	}
	rc := C.ocelot_sync_encoder_emit_frame(st.handle, ptr, C.size_t(len(dst)), &st.cscratch.out_size)
	runtime.KeepAlive(dst)
	if err := checkStatus(rc); err != nil {
		return 0, err
	}
	return checkedSizeToInt(st.cscratch.out_size)
}

func (e *SyncEncoder) EmitFrame() ([]byte, error) {
	if e == nil || e.state == nil {
		return nil, StatusError{Code: StatusBadState}
	}
	buf := make([]byte, e.Plan().MaxFrameBytes)
	n, err := e.EmitFrameInto(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// ---------------------------------------------------------------------------
// SyncDecoder
// ---------------------------------------------------------------------------

type syncDecoderState struct {
	mu           sync.Mutex
	arena        unsafe.Pointer
	arenaBytes   C.size_t
	cscratch     *C.ocelot_go_sync_cscratch_t
	handle       *C.ocelot_sync_decoder_t
	cfg          SyncConfig
	plan         SyncPlan
	numThreads   uint32
	boundScratch *mtScratchState
	scratch      *MtScratch
	ownsScratch  bool
	sortedPin    runtime.Pinner
	sortedKeep   []byte
	closed       bool
}

func (st *syncDecoderState) unpinSortedLocked() {
	if st.sortedKeep != nil {
		st.sortedPin.Unpin()
		st.sortedKeep = nil
	}
}

func (st *syncDecoderState) close() {
	st.mu.Lock()
	if st.closed {
		st.mu.Unlock()
		return
	}
	st.closed = true
	st.handle = nil
	st.unpinSortedLocked()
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
		C.ocelot_go_sync_cscratch_free(cs)
	}
	if bs != nil {
		bs.release()
	}
	if owns && scr != nil {
		scr.Close()
	}
}

type SyncDecoder struct {
	state *syncDecoderState
}

func newSyncDecoderImpl(cfg SyncConfig, numThreads uint32, scratch *MtScratch, ownsScratch bool) (*SyncDecoder, error) {
	if numThreads == 0 || numThreads > MaxThreadsConst {
		return nil, StatusError{Code: StatusInvalidSize}
	}
	cfgCopy := cfg.cloneValue()
	cs := C.ocelot_go_sync_cscratch_new()
	if cs == nil {
		return nil, StatusError{Code: StatusCapacity}
	}
	if err := cfgCopy.populateC(cs); err != nil {
		C.ocelot_go_sync_cscratch_free(cs)
		return nil, err
	}
	if err := checkStatus(C.ocelot_sync_plan(&cs.cfg, C.uint32_t(numThreads), &cs.plan)); err != nil {
		C.ocelot_go_sync_cscratch_free(cs)
		return nil, err
	}
	plan, err := syncPlanFromC(cs.plan)
	if err != nil {
		C.ocelot_go_sync_cscratch_free(cs)
		return nil, err
	}

	var ownScr *MtScratch
	if numThreads > 1 && scratch == nil {
		ownScr, err = newMtScratchOwned(cs.plan.decoder_scratch_bytes, numThreads)
		if err != nil {
			C.ocelot_go_sync_cscratch_free(cs)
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
			C.ocelot_go_sync_cscratch_free(cs)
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
		C.ocelot_go_sync_cscratch_free(cs)
		return nil, StatusError{Code: StatusCapacity}
	}
	var handle *C.ocelot_sync_decoder_t
	if boundScr != nil {
		boundScr.execMu.Lock()
	}
	initErr := checkStatus(C.ocelot_sync_decoder_init(&cs.cfg, arena, cs.plan.decoder_workspace_bytes, execPtr, &handle))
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
		C.ocelot_go_sync_cscratch_free(cs)
		return nil, initErr
	}
	st := &syncDecoderState{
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
	runtime.SetFinalizer(st, func(s *syncDecoderState) { s.close() })
	return &SyncDecoder{state: st}, nil
}

func NewSyncDecoder(cfg SyncConfig) (*SyncDecoder, error) {
	return newSyncDecoderImpl(cfg, 1, nil, false)
}

func NewSyncDecoderWithThreads(cfg SyncConfig, numThreads uint32) (*SyncDecoder, error) {
	return newSyncDecoderImpl(cfg, numThreads, nil, false)
}

func NewSyncDecoderWithScratch(cfg SyncConfig, numThreads uint32, scratch *MtScratch) (*SyncDecoder, error) {
	if numThreads > 1 && scratch == nil {
		return nil, StatusError{Code: StatusInvalidInput}
	}
	return newSyncDecoderImpl(cfg, numThreads, scratch, false)
}

func (d *SyncDecoder) Plan() SyncPlan {
	if d == nil || d.state == nil {
		return SyncPlan{}
	}
	d.state.mu.Lock()
	defer d.state.mu.Unlock()
	return d.state.plan
}

func (d *SyncDecoder) Close() {
	if d == nil || d.state == nil {
		return
	}
	d.state.close()
	runtime.KeepAlive(d.state)
}

func (d *SyncDecoder) Reset(cfg *SyncConfig) error {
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
	if err := checkStatus(C.ocelot_sync_plan(&st.cscratch.cfg, C.uint32_t(st.numThreads), &st.cscratch.plan)); err != nil {
		return err
	}
	nextPlan, err := syncPlanFromC(st.cscratch.plan)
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
	if st.boundScratch != nil {
		st.boundScratch.execMu.Lock()
		defer st.boundScratch.execMu.Unlock()
	}
	if err := checkStatus(C.ocelot_sync_decoder_reset(st.handle, &st.cscratch.cfg, execPtr)); err != nil {
		return err
	}
	st.unpinSortedLocked()
	st.cfg = nextCfg
	st.plan = nextPlan
	return nil
}

func (d *SyncDecoder) IngestLocalBatch(keys []byte) error {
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
	kb := int(st.cfg.EffectiveKeyBytes())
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
	rc := C.ocelot_sync_decoder_ingest_local_batch(st.handle, ptr, C.size_t(cnt))
	runtime.KeepAlive(keys)
	return checkStatus(rc)
}

// SetSortedLocal binds an immutable strictly ascending unsigned bytewise (memcmp) sorted local key
// slice for StorageSortedView, pinning its backing array safely until Reset or Close (O-15/O-31).
// Exclusivity contract: the caller MUST NOT mutate the backing array of sortedKeys while bound
// (concurrently or between Poll calls) until Reset or Close completes.
func (d *SyncDecoder) SetSortedLocal(sortedKeys []byte) error {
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
	kb := int(st.cfg.EffectiveKeyBytes())
	if len(sortedKeys)%kb != 0 {
		return StatusError{Code: StatusInvalidSize}
	}
	cnt := len(sortedKeys) / kb
	var ptr unsafe.Pointer
	var newPin runtime.Pinner
	if cnt > 0 {
		newPin.Pin(&sortedKeys[0])
		ptr = unsafe.Pointer(&sortedKeys[0])
	}
	if st.boundScratch != nil {
		st.boundScratch.execMu.Lock()
		defer st.boundScratch.execMu.Unlock()
	}
	rc := C.ocelot_sync_decoder_set_sorted_local(st.handle, ptr, C.size_t(cnt))
	if rc != C.OCELOT_OK {
		if cnt > 0 {
			newPin.Unpin()
		}
		return StatusError{Code: int32(rc)}
	}
	st.unpinSortedLocked()
	if cnt > 0 {
		st.sortedPin = newPin
		st.sortedKeep = sortedKeys
	}
	return nil
}

func (d *SyncDecoder) IngestFrame(frame []byte) error {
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
	/* R2-P0-2: First frame invokes parallel sync_finalize_sketch on bound_exec.scratch. */
	if st.boundScratch != nil {
		st.boundScratch.execMu.Lock()
		defer st.boundScratch.execMu.Unlock()
	}
	rc := C.ocelot_sync_decoder_ingest_frame(st.handle, ptr, C.size_t(len(frame)))
	runtime.KeepAlive(frame)
	return checkStatus(rc)
}

func (d *SyncDecoder) Poll() (Progress, error) {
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
	if st.boundScratch != nil {
		st.boundScratch.execMu.Lock()
		defer st.boundScratch.execMu.Unlock()
	}
	if err := checkStatus(C.ocelot_sync_decoder_poll(st.handle, &st.cscratch.prog)); err != nil {
		return Progress{}, err
	}
	return progressFromC(st.cscratch.prog)
}

// WithDiffView invokes fn with scoped, read-only zero-copy borrowed diff slices while
// holding the decoder lock and retaining the native arena alive. Callers MUST NOT mutate
// the slices, let them escape fn, or reentrantly call methods on d from inside fn.
func (d *SyncDecoder) WithDiffView(fn func(DiffView) error) error {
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
	if err := checkStatus(C.ocelot_sync_decoder_diff_view(st.handle, &st.cscratch.view)); err != nil {
		return err
	}
	v, err := diffViewFromC(st.cscratch.view)
	if err != nil {
		return err
	}
	return fn(v)
}

func (d *SyncDecoder) ExtractDiffInto(remote, local []byte) (int, int, error) {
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
	kb := int(st.cfg.EffectiveKeyBytes())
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
	rc := C.ocelot_sync_decoder_extract_diff(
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

func (d *SyncDecoder) ExtractDiff() ([]byte, []byte, error) {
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
	if err := checkStatus(C.ocelot_sync_decoder_diff_view(st.handle, &st.cscratch.view)); err != nil {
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
	rc := C.ocelot_sync_decoder_extract_diff(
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
