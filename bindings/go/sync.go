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
extern ocelot_status_t ocelot_go_sync_dec_ingest_local_batch_mt(
    ocelot_sync_decoder_t *dec,
    const void *keys,
    size_t key_count,
    uint32_t num_threads,
    ocelot_go_mt_pool_t *pool,
    void *scratch,
    size_t scratch_bytes
);
extern ocelot_status_t ocelot_go_sync_decoder_decode_mt(
    ocelot_sync_decoder_t *dec,
    const void *sorted_local_keys,
    size_t sorted_local_count,
    uint32_t num_threads,
    ocelot_go_mt_pool_t *pool,
    void *scratch,
    size_t scratch_bytes
);
*/
import "C"

import (
	"runtime"
	"sync"
	"unsafe"
)

const (
	SyncAPIVersionConst uint32 = C.OCELOT_API_VERSION
	SyncWireMagic       uint32 = C.OCELOT_SYNC_WIRE_MAGIC
	SyncWireMajor       uint8  = C.OCELOT_SYNC_WIRE_MAJOR
	SyncWireMinor       uint8  = C.OCELOT_SYNC_WIRE_MINOR
	SyncWireHeaderBytes int    = C.OCELOT_SYNC_WIRE_HEADER_BYTES
	SyncVTCBytes        int    = C.OCELOT_SYNC_VTC_BYTES

	SyncMaxDiff    uint32 = C.OCELOT_SYNC_MAX_DIFF
	SyncDefaultMTU uint32 = C.OCELOT_SYNC_DEFAULT_MTU
	SyncMinMTU     uint32 = C.OCELOT_SYNC_MIN_MTU
	SyncMaxMTU     uint32 = C.OCELOT_SYNC_MAX_MTU
	SyncMaxThreads uint32 = C.OCELOT_SYNC_MAX_THREADS

	SyncFlagG24          uint32 = C.OCELOT_SYNC_FLAG_G24
	SyncFlagBorrowSorted uint32 = C.OCELOT_SYNC_FLAG_BORROW_SORTED

	SyncWireStateless uint8 = C.OCELOT_SYNC_WIRE_STATELESS
	SyncWireG24       uint8 = C.OCELOT_SYNC_WIRE_G24
)

// SyncMtScratch aliases the reusable 64B-aligned MT scratch + persistent pthread pool.
type SyncMtScratch = MtScratch

// SyncProfile identifies a one-way rateless synchronization coding profile.
type SyncProfile uint32

const (
	SyncProfileGold SyncProfile = C.OCELOT_SYNC_PROFILE_GOLD
)

// SyncConfig configures a one-way rateless OCSY 1.0 encoder or decoder session.
type SyncConfig struct {
	Profile         SyncProfile
	Flags           uint32
	ISAOverride     ISA
	KeyBytes        uint32
	MaxKeys         uint32
	MaxDiff         uint32
	MTUBytes        uint32
	SessionID       [16]byte
	ChannelExporter *[32]byte
}

// NewSyncConfig returns a default Gold rateless SyncConfig.
func NewSyncConfig(keyBytes, maxKeys, maxDiff uint32) SyncConfig {
	return SyncConfig{
		Profile:  SyncProfileGold,
		KeyBytes: keyBytes,
		MaxKeys:  maxKeys,
		MaxDiff:  maxDiff,
		MTUBytes: SyncDefaultMTU,
	}
}

type syncFrozenConfig struct {
	profile     SyncProfile
	flags       uint32
	isaOverride ISA
	keyBytes    uint32
	maxKeys     uint32
	maxDiff     uint32
	mtuBytes    uint32
	sessionID   [16]byte
	hasExporter bool
	exporter    [32]byte
}

func (c SyncConfig) freeze() syncFrozenConfig {
	prof := c.Profile
	if prof == 0 {
		prof = SyncProfileGold
	}
	mtu := c.MTUBytes
	if mtu == 0 {
		mtu = SyncDefaultMTU
	}
	f := syncFrozenConfig{
		profile:     prof,
		flags:       c.Flags,
		isaOverride: c.ISAOverride,
		keyBytes:    c.KeyBytes,
		maxKeys:     c.MaxKeys,
		maxDiff:     c.MaxDiff,
		mtuBytes:    mtu,
		sessionID:   c.SessionID,
	}
	if c.ChannelExporter != nil {
		f.hasExporter = true
		f.exporter = *c.ChannelExporter
	}
	return f
}

func (f syncFrozenConfig) populateC(raw *C.ocelot_sync_config_t) error {
	if err := checkStatus(C.ocelot_sync_config_init(raw, C.size_t(unsafe.Sizeof(*raw)))); err != nil {
		return err
	}
	raw.profile = C.uint32_t(f.profile)
	raw.flags = C.uint32_t(f.flags)
	raw.isa_override = C.uint32_t(f.isaOverride)
	raw.key_bytes = C.uint32_t(f.keyBytes)
	raw.max_keys = C.uint32_t(f.maxKeys)
	raw.max_diff = C.uint32_t(f.maxDiff)
	raw.mtu_bytes = C.uint32_t(f.mtuBytes)
	for i := 0; i < 16; i++ {
		raw.session_id[i] = C.uint8_t(f.sessionID[i])
	}
	if f.hasExporter {
		raw.exporter_bytes = 32
		for i := 0; i < 32; i++ {
			raw.channel_exporter[i] = C.uint8_t(f.exporter[i])
		}
	}
	return nil
}

func (f syncFrozenConfig) toC() (C.ocelot_sync_config_t, error) {
	var raw C.ocelot_sync_config_t
	err := f.populateC(&raw)
	return raw, err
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
	if numThreads == 0 || numThreads > SyncMaxThreads {
		return 0, StatusError{Code: int32(C.OCELOT_INVALID_INPUT)}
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

func (c SyncConfig) DecoderMtScratchBytes(numThreads uint32) (int, error) {
	if numThreads == 0 || numThreads > SyncMaxThreads {
		return 0, StatusError{Code: int32(C.OCELOT_INVALID_INPUT)}
	}
	raw, err := c.toC()
	if err != nil {
		return 0, err
	}
	var out C.size_t
	if err := checkStatus(C.ocelot_sync_decoder_mt_scratch_bytes(&raw, C.uint32_t(numThreads), &out)); err != nil {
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

// SyncWireHeader represents a decoded 16-byte OCSY 1.0 wire header.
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

// DecodeSyncWireHeader decodes a 16-byte OCSY 1.0 wire header.
func DecodeSyncWireHeader(src []byte) (SyncWireHeader, error) {
	var out SyncWireHeader
	var raw C.ocelot_sync_wire_header_t
	var dummy byte
	ptr := unsafe.Pointer(&dummy)
	if len(src) > 0 {
		ptr = unsafe.Pointer(&src[0])
	}
	rc := C.ocelot_sync_wire_header_decode(ptr, C.size_t(len(src)), &raw)
	runtime.KeepAlive(src)
	if err := checkStatus(rc); err != nil {
		return out, err
	}
	out.Magic = uint32(raw.magic)
	out.VersionMajor = uint8(raw.version_major)
	out.VersionMinor = uint8(raw.version_minor)
	out.KeyBytes = uint8(raw.key_bytes)
	out.Flags = uint8(raw.flags)
	out.SessionTag32 = uint32(raw.session_tag32)
	out.FrameSeq = uint16(raw.frame_seq)
	out.BitLen = uint16(raw.bit_len)
	return out, nil
}

// NewSyncMtScratch allocates reusable MT scratch + persistent pthread pool for SyncEncoder.
func NewSyncMtScratch(cfg SyncConfig, maxThreads uint32) (*SyncMtScratch, error) {
	if maxThreads == 0 || maxThreads > SyncMaxThreads {
		return nil, StatusError{Code: int32(C.OCELOT_INVALID_INPUT)}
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

// NewSyncDecoderMtScratch allocates reusable MT scratch + persistent pthread pool for SyncDecoder.
func NewSyncDecoderMtScratch(cfg SyncConfig, maxThreads uint32) (*SyncMtScratch, error) {
	if maxThreads == 0 || maxThreads > SyncMaxThreads {
		return nil, StatusError{Code: int32(C.OCELOT_INVALID_INPUT)}
	}
	raw, err := cfg.toC()
	if err != nil {
		return nil, err
	}
	var total C.size_t
	if err := checkStatus(C.ocelot_sync_decoder_mt_scratch_bytes(&raw, C.uint32_t(maxThreads), &total)); err != nil {
		return nil, err
	}
	if _, err := checkedSizeToInt(total); err != nil {
		return nil, err
	}
	return newMtScratchFromBytes(total, maxThreads)
}

// NewSyncBidirectionalMtScratch allocates reusable MT scratch sized for both SyncEncoder and SyncDecoder.
func NewSyncBidirectionalMtScratch(cfg SyncConfig, maxThreads uint32) (*SyncMtScratch, error) {
	if maxThreads == 0 || maxThreads > SyncMaxThreads {
		return nil, StatusError{Code: int32(C.OCELOT_INVALID_INPUT)}
	}
	raw, err := cfg.toC()
	if err != nil {
		return nil, err
	}
	var eBytes, dBytes C.size_t
	if err := checkStatus(C.ocelot_sync_encoder_mt_scratch_bytes(&raw, C.uint32_t(maxThreads), &eBytes)); err != nil {
		return nil, err
	}
	if err := checkStatus(C.ocelot_sync_decoder_mt_scratch_bytes(&raw, C.uint32_t(maxThreads), &dBytes)); err != nil {
		return nil, err
	}
	total := eBytes
	if dBytes > total {
		total = dBytes
	}
	if _, err := checkedSizeToInt(total); err != nil {
		return nil, err
	}
	return newMtScratchFromBytes(total, maxThreads)
}

// =========================================================================
// SyncEncoder (Pointer-Backed Synchronized Native Owner, 0 Hot Allocations)
// =========================================================================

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
	mtScratch       *SyncMtScratch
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

// SyncEncoder owns a 64-byte-aligned native rateless encoder workspace.
type SyncEncoder struct {
	state *syncEncoderState
}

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
	if _, err := checkedSizeToInt(ws); err != nil {
		return nil, err
	}
	if _, err := checkedSizeToInt(fb); err != nil {
		return nil, err
	}

	arena := C.ocelot_go_alloc_aligned(C.size_t(WorkspaceAlignment()), ws)
	if arena == nil {
		return nil, StatusError{Code: int32(C.OCELOT_BUFFER_TOO_SMALL)}
	}
	cCfg := (*C.ocelot_sync_config_t)(C.ocelot_go_alloc_aligned(64, C.size_t(unsafe.Sizeof(raw))))
	cSizeOut := (*C.size_t)(C.ocelot_go_alloc_aligned(64, C.size_t(unsafe.Sizeof(ws))))
	if cCfg == nil || cSizeOut == nil {
		if cCfg != nil {
			C.ocelot_go_free_aligned(unsafe.Pointer(cCfg))
		}
		if cSizeOut != nil {
			C.ocelot_go_free_aligned(unsafe.Pointer(cSizeOut))
		}
		C.ocelot_go_free_aligned(arena)
		return nil, StatusError{Code: int32(C.OCELOT_BUFFER_TOO_SMALL)}
	}
	*cCfg = raw

	var handle *C.ocelot_sync_encoder_t
	if err := checkStatus(C.ocelot_sync_encoder_init(cCfg, arena, ws, &handle)); err != nil {
		C.ocelot_go_free_aligned(unsafe.Pointer(cSizeOut))
		C.ocelot_go_free_aligned(unsafe.Pointer(cCfg))
		C.ocelot_go_free_aligned(arena)
		return nil, err
	}
	st := &syncEncoderState{
		handle:     handle,
		arena:      arena,
		cCfg:       cCfg,
		cSizeOut:   cSizeOut,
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

func (e *SyncEncoder) FrameBytesBound() (int, error) {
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
	return int(st.frameBound), nil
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
		return checkStatus(C.ocelot_sync_encoder_reset(st.handle, st.cCfg))
	}
	frozen := cfg.freeze()
	var tmpCfg C.ocelot_sync_config_t
	if err := frozen.populateC(&tmpCfg); err != nil {
		return err
	}
	var fb C.size_t
	if err := checkStatus(C.ocelot_sync_frame_bytes_bound(&tmpCfg, &fb)); err != nil {
		return err
	}
	if err := checkStatus(C.ocelot_sync_encoder_reset(st.handle, &tmpCfg)); err != nil {
		return err
	}
	*st.cCfg = tmpCfg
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
	count := len(keys) / kb
	var ptr unsafe.Pointer
	if count > 0 {
		ptr = unsafe.Pointer(&keys[0])
	}
	rc := C.ocelot_sync_encoder_ingest_batch(st.handle, ptr, C.size_t(count))
	runtime.KeepAlive(keys)
	return checkStatus(rc)
}

func (e *SyncEncoder) IngestBatchMTWithScratch(keys []byte, threads int, scratch *SyncMtScratch) error {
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
	if threads <= 0 || threads > int(SyncMaxThreads) {
		return StatusError{Code: int32(C.OCELOT_INVALID_INPUT)}
	}
	if scratch == nil || scratch.state == nil {
		return StatusError{Code: int32(C.OCELOT_INVALID_INPUT)}
	}
	kb := int(st.cfg.keyBytes)
	if kb <= 0 || len(keys)%kb != 0 {
		return StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	nt := uint32(threads)
	count := len(keys) / kb
	need, err := st.mtNeedLocked(nt)
	if err != nil {
		return err
	}

	sst := scratch.state
	sst.mu.Lock()
	defer sst.mu.Unlock()
	defer runtime.KeepAlive(sst)
	if sst.closed {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	if sst.arenaBytes < need || (nt > 1 && sst.maxThreads < nt) {
		return StatusError{Code: int32(C.OCELOT_BUFFER_TOO_SMALL)}
	}
	if count < 2048 || nt == 1 {
		var ptr unsafe.Pointer
		if count > 0 {
			ptr = unsafe.Pointer(&keys[0])
		}
		rc := C.ocelot_sync_encoder_ingest_batch(st.handle, ptr, C.size_t(count))
		runtime.KeepAlive(keys)
		return checkStatus(rc)
	}
	if sst.pool == nil || sst.arena == nil {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	rc := C.ocelot_go_sync_ingest_batch_mt(
		st.handle,
		unsafe.Pointer(&keys[0]),
		C.size_t(count),
		C.uint32_t(nt),
		sst.pool,
		sst.arena,
		sst.arenaBytes,
	)
	runtime.KeepAlive(keys)
	return checkStatus(rc)
}

func (e *SyncEncoder) IngestBatchMT(keys []byte, threads int) error {
	if e == nil || e.state == nil {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	st := e.state
	st.mu.Lock()
	defer runtime.KeepAlive(st)
	if err := st.ensureOpenLocked(); err != nil {
		st.mu.Unlock()
		return err
	}
	if threads <= 0 || threads > int(SyncMaxThreads) {
		st.mu.Unlock()
		return StatusError{Code: int32(C.OCELOT_INVALID_INPUT)}
	}
	kb := int(st.cfg.keyBytes)
	if kb <= 0 || len(keys)%kb != 0 {
		st.mu.Unlock()
		return StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	nt := uint32(threads)
	count := len(keys) / kb
	if count < 2048 || nt == 1 {
		var ptr unsafe.Pointer
		if count > 0 {
			ptr = unsafe.Pointer(&keys[0])
		}
		rc := C.ocelot_sync_encoder_ingest_batch(st.handle, ptr, C.size_t(count))
		runtime.KeepAlive(keys)
		st.mu.Unlock()
		return checkStatus(rc)
	}
	need, err := st.mtNeedLocked(nt)
	if err != nil {
		st.mu.Unlock()
		return err
	}
	if st.mtScratch != nil && st.mtScratch.state != nil {
		sstCheck := st.mtScratch.state
		sstCheck.mu.Lock()
		reusable := !sstCheck.closed && sstCheck.arena != nil && sstCheck.pool != nil &&
			sstCheck.arenaBytes >= need && sstCheck.maxThreads >= nt
		sstCheck.mu.Unlock()
		runtime.KeepAlive(sstCheck)
		if !reusable {
			st.mtScratch.Close()
			st.mtScratch = nil
		}
	}
	if st.mtScratch == nil {
		scr, err := newMtScratchFromBytes(need, nt)
		if err != nil {
			st.mu.Unlock()
			return err
		}
		st.mtScratch = scr
	}
	sst := st.mtScratch.state
	sst.mu.Lock()
	rc := C.ocelot_go_sync_ingest_batch_mt(
		st.handle,
		unsafe.Pointer(&keys[0]),
		C.size_t(count),
		C.uint32_t(nt),
		sst.pool,
		sst.arena,
		sst.arenaBytes,
	)
	runtime.KeepAlive(keys)
	sst.mu.Unlock()
	st.mu.Unlock()
	return checkStatus(rc)
}

func (e *SyncEncoder) MergePartial(src *SyncEncoder) error {
	if e == nil || e.state == nil || src == nil || src.state == nil {
		return StatusError{Code: int32(C.OCELOT_INVALID_INPUT)}
	}
	if e.state == src.state {
		return StatusError{Code: int32(C.OCELOT_INVALID_INPUT)}
	}
	a, b := e.state, src.state
	if uintptr(unsafe.Pointer(a)) < uintptr(unsafe.Pointer(b)) {
		a.mu.Lock()
		b.mu.Lock()
	} else {
		b.mu.Lock()
		a.mu.Lock()
	}
	defer a.mu.Unlock()
	defer b.mu.Unlock()
	defer runtime.KeepAlive(a)
	defer runtime.KeepAlive(b)
	if err := e.state.ensureOpenLocked(); err != nil {
		return err
	}
	if err := src.state.ensureOpenLocked(); err != nil {
		return err
	}
	return checkStatus(C.ocelot_sync_encoder_merge_partial(e.state.handle, src.state.handle))
}

func (e *SyncEncoder) EmitFrameInto(dst []byte) (int, error) {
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
	*st.cSizeOut = 0
	rc := C.ocelot_sync_encoder_emit_frame(
		st.handle,
		unsafe.Pointer(&dst[0]),
		C.size_t(len(dst)),
		st.cSizeOut,
	)
	runtime.KeepAlive(dst)
	if err := checkStatus(rc); err != nil {
		return 0, err
	}
	return int(*st.cSizeOut), nil
}

func (e *SyncEncoder) EmitFrame() ([]byte, error) {
	fb, err := e.FrameBytesBound()
	if err != nil {
		return nil, err
	}
	buf := make([]byte, fb)
	n, err := e.EmitFrameInto(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

// =========================================================================
// SyncDecoder (Pointer-Backed Synchronized Native Owner, 0 Hot Allocations)
// =========================================================================

type syncDecoderState struct {
	mu              sync.Mutex
	handle          *C.ocelot_sync_decoder_t
	arena           unsafe.Pointer
	cCfg            *C.ocelot_sync_config_t
	cCounts         *C.size_t // [2] C-owned size_t slots (0 Go heap escape on DiffCounts!)
	cachedMtThreads uint32
	cachedMtNeed    C.size_t
	wsBytes         C.size_t
	cfg             syncFrozenConfig
	mtScratch       *SyncMtScratch
	closed          bool
}

func (st *syncDecoderState) closeImpl(asyncJoin bool) {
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
	if st.cCounts != nil {
		C.ocelot_go_free_aligned(unsafe.Pointer(st.cCounts))
		st.cCounts = nil
	}
	st.handle = nil
	st.cachedMtThreads = 0
	st.cachedMtNeed = 0
	runtime.SetFinalizer(st, nil)
}

func (st *syncDecoderState) finalizeAsync() { st.closeImpl(true) }

func (st *syncDecoderState) ensureOpenLocked() error {
	if st.closed || st.handle == nil || st.arena == nil || st.cCfg == nil || st.cCounts == nil {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	return nil
}

func (st *syncDecoderState) mtNeedLocked(numThreads uint32) (C.size_t, error) {
	if st.cachedMtThreads == numThreads && st.cachedMtThreads != 0 {
		return st.cachedMtNeed, nil
	}
	if err := checkStatus(C.ocelot_sync_decoder_mt_scratch_bytes(st.cCfg, C.uint32_t(numThreads), st.cCounts)); err != nil {
		return 0, err
	}
	need := *st.cCounts
	st.cachedMtThreads = numThreads
	st.cachedMtNeed = need
	return need, nil
}

// SyncDecoder owns a 64-byte-aligned native rateless decoder workspace.
type SyncDecoder struct {
	state *syncDecoderState
}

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
	if _, err := checkedSizeToInt(ws); err != nil {
		return nil, err
	}

	arena := C.ocelot_go_alloc_aligned(C.size_t(WorkspaceAlignment()), ws)
	if arena == nil {
		return nil, StatusError{Code: int32(C.OCELOT_BUFFER_TOO_SMALL)}
	}
	cCfg := (*C.ocelot_sync_config_t)(C.ocelot_go_alloc_aligned(64, C.size_t(unsafe.Sizeof(raw))))
	cCounts := (*C.size_t)(C.ocelot_go_alloc_aligned(64, 2*C.size_t(unsafe.Sizeof(ws))))
	if cCfg == nil || cCounts == nil {
		if cCfg != nil {
			C.ocelot_go_free_aligned(unsafe.Pointer(cCfg))
		}
		if cCounts != nil {
			C.ocelot_go_free_aligned(unsafe.Pointer(cCounts))
		}
		C.ocelot_go_free_aligned(arena)
		return nil, StatusError{Code: int32(C.OCELOT_BUFFER_TOO_SMALL)}
	}
	*cCfg = raw

	var handle *C.ocelot_sync_decoder_t
	if err := checkStatus(C.ocelot_sync_decoder_init(cCfg, arena, ws, &handle)); err != nil {
		C.ocelot_go_free_aligned(unsafe.Pointer(cCounts))
		C.ocelot_go_free_aligned(unsafe.Pointer(cCfg))
		C.ocelot_go_free_aligned(arena)
		return nil, err
	}
	st := &syncDecoderState{
		handle:  handle,
		arena:   arena,
		cCfg:    cCfg,
		cCounts: cCounts,
		wsBytes: ws,
		cfg:     frozen,
	}
	runtime.SetFinalizer(st, (*syncDecoderState).finalizeAsync)
	return &SyncDecoder{state: st}, nil
}

func (d *SyncDecoder) Close() {
	if d != nil && d.state != nil {
		d.state.closeImpl(false)
	}
}

func (d *SyncDecoder) Reset(cfg *SyncConfig) error {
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
	if cfg == nil {
		return checkStatus(C.ocelot_sync_decoder_reset(st.handle, st.cCfg))
	}
	frozen := cfg.freeze()
	var tmpCfg C.ocelot_sync_config_t
	if err := frozen.populateC(&tmpCfg); err != nil {
		return err
	}
	if err := checkStatus(C.ocelot_sync_decoder_reset(st.handle, &tmpCfg)); err != nil {
		return err
	}
	*st.cCfg = tmpCfg
	st.cfg = frozen
	st.cachedMtThreads = 0
	st.cachedMtNeed = 0
	return nil
}

func (d *SyncDecoder) IngestLocalBatch(keys []byte) error {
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
	kb := int(st.cfg.keyBytes)
	if kb <= 0 || len(keys)%kb != 0 {
		return StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	count := len(keys) / kb
	var ptr unsafe.Pointer
	if count > 0 {
		ptr = unsafe.Pointer(&keys[0])
	}
	rc := C.ocelot_sync_decoder_ingest_local_batch(st.handle, ptr, C.size_t(count))
	runtime.KeepAlive(keys)
	return checkStatus(rc)
}

func (d *SyncDecoder) IngestLocalBatchMTWithScratch(keys []byte, threads int, scratch *SyncMtScratch) error {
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
	if threads <= 0 || threads > int(SyncMaxThreads) {
		return StatusError{Code: int32(C.OCELOT_INVALID_INPUT)}
	}
	if scratch == nil || scratch.state == nil {
		return StatusError{Code: int32(C.OCELOT_INVALID_INPUT)}
	}
	kb := int(st.cfg.keyBytes)
	if kb <= 0 || len(keys)%kb != 0 {
		return StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	nt := uint32(threads)
	count := len(keys) / kb
	need, err := st.mtNeedLocked(nt)
	if err != nil {
		return err
	}

	sst := scratch.state
	sst.mu.Lock()
	defer sst.mu.Unlock()
	defer runtime.KeepAlive(sst)
	if sst.closed {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	if sst.arenaBytes < need || (nt > 1 && sst.maxThreads < nt) {
		return StatusError{Code: int32(C.OCELOT_BUFFER_TOO_SMALL)}
	}
	if count < 2048 || nt == 1 {
		var ptr unsafe.Pointer
		if count > 0 {
			ptr = unsafe.Pointer(&keys[0])
		}
		rc := C.ocelot_sync_decoder_ingest_local_batch(st.handle, ptr, C.size_t(count))
		runtime.KeepAlive(keys)
		return checkStatus(rc)
	}
	if sst.pool == nil || sst.arena == nil {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	rc := C.ocelot_go_sync_dec_ingest_local_batch_mt(
		st.handle,
		unsafe.Pointer(&keys[0]),
		C.size_t(count),
		C.uint32_t(nt),
		sst.pool,
		sst.arena,
		sst.arenaBytes,
	)
	runtime.KeepAlive(keys)
	return checkStatus(rc)
}

func (d *SyncDecoder) IngestLocalBatchMT(keys []byte, threads int) error {
	if d == nil || d.state == nil {
		return StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	st := d.state
	st.mu.Lock()
	defer runtime.KeepAlive(st)
	if err := st.ensureOpenLocked(); err != nil {
		st.mu.Unlock()
		return err
	}
	if threads <= 0 || threads > int(SyncMaxThreads) {
		st.mu.Unlock()
		return StatusError{Code: int32(C.OCELOT_INVALID_INPUT)}
	}
	kb := int(st.cfg.keyBytes)
	if kb <= 0 || len(keys)%kb != 0 {
		st.mu.Unlock()
		return StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	nt := uint32(threads)
	count := len(keys) / kb
	if count < 2048 || nt == 1 {
		var ptr unsafe.Pointer
		if count > 0 {
			ptr = unsafe.Pointer(&keys[0])
		}
		rc := C.ocelot_sync_decoder_ingest_local_batch(st.handle, ptr, C.size_t(count))
		runtime.KeepAlive(keys)
		st.mu.Unlock()
		return checkStatus(rc)
	}
	need, err := st.mtNeedLocked(nt)
	if err != nil {
		st.mu.Unlock()
		return err
	}
	if st.mtScratch != nil && st.mtScratch.state != nil {
		sstCheck := st.mtScratch.state
		sstCheck.mu.Lock()
		reusable := !sstCheck.closed && sstCheck.arena != nil && sstCheck.pool != nil &&
			sstCheck.arenaBytes >= need && sstCheck.maxThreads >= nt
		sstCheck.mu.Unlock()
		runtime.KeepAlive(sstCheck)
		if !reusable {
			st.mtScratch.Close()
			st.mtScratch = nil
		}
	}
	if st.mtScratch == nil {
		scr, err := newMtScratchFromBytes(need, nt)
		if err != nil {
			st.mu.Unlock()
			return err
		}
		st.mtScratch = scr
	}
	sst := st.mtScratch.state
	sst.mu.Lock()
	rc := C.ocelot_go_sync_dec_ingest_local_batch_mt(
		st.handle,
		unsafe.Pointer(&keys[0]),
		C.size_t(count),
		C.uint32_t(nt),
		sst.pool,
		sst.arena,
		sst.arenaBytes,
	)
	runtime.KeepAlive(keys)
	sst.mu.Unlock()
	st.mu.Unlock()
	return checkStatus(rc)
}

func (d *SyncDecoder) IngestFrame(frame []byte) error {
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
	ptr := unsafe.Pointer(st.cCounts)
	if len(frame) > 0 {
		ptr = unsafe.Pointer(&frame[0])
	}
	rc := C.ocelot_sync_decoder_ingest_frame(st.handle, ptr, C.size_t(len(frame)))
	runtime.KeepAlive(frame)
	return checkStatus(rc)
}

func prepareSortedLocalArg(sortedLocal []byte, kb int, borrowMode bool) (unsafe.Pointer, C.size_t, error) {
	if !borrowMode {
		if len(sortedLocal) != 0 {
			return nil, 0, StatusError{Code: int32(C.OCELOT_INVALID_INPUT)}
		}
		return nil, 0, nil
	}
	if kb <= 0 || len(sortedLocal)%kb != 0 {
		return nil, 0, StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	cnt := len(sortedLocal) / kb
	if cnt == 0 {
		return nil, 0, nil
	}
	return unsafe.Pointer(&sortedLocal[0]), C.size_t(cnt), nil
}

func translateSyncDecodeStatus(rc C.ocelot_status_t) (DecodeProgress, error) {
	switch rc {
	case C.OCELOT_OK:
		return ProgressSolved, nil
	case C.OCELOT_NEED_MORE:
		return ProgressNeedMore, nil
	default:
		return ProgressNeedMore, checkStatus(rc)
	}
}

func (d *SyncDecoder) Decode(sortedLocal []byte) (DecodeProgress, error) {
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
	borrow := st.cfg.maxKeys > 0 && (st.cfg.flags&SyncFlagBorrowSorted) != 0
	ptr, cnt, err := prepareSortedLocalArg(sortedLocal, int(st.cfg.keyBytes), borrow)
	if err != nil {
		return ProgressNeedMore, err
	}
	rc := C.ocelot_sync_decoder_decode(st.handle, ptr, cnt)
	runtime.KeepAlive(sortedLocal)
	return translateSyncDecodeStatus(rc)
}

func (d *SyncDecoder) DecodeMTWithScratch(sortedLocal []byte, threads int, scratch *SyncMtScratch) (DecodeProgress, error) {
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
	if threads <= 0 || threads > int(SyncMaxThreads) {
		return ProgressNeedMore, StatusError{Code: int32(C.OCELOT_INVALID_INPUT)}
	}
	if scratch == nil || scratch.state == nil {
		return ProgressNeedMore, StatusError{Code: int32(C.OCELOT_INVALID_INPUT)}
	}
	nt := uint32(threads)
	need, err := st.mtNeedLocked(nt)
	if err != nil {
		return ProgressNeedMore, err
	}
	borrow := st.cfg.maxKeys > 0 && (st.cfg.flags&SyncFlagBorrowSorted) != 0
	ptr, cnt, err := prepareSortedLocalArg(sortedLocal, int(st.cfg.keyBytes), borrow)
	if err != nil {
		return ProgressNeedMore, err
	}

	sst := scratch.state
	sst.mu.Lock()
	defer sst.mu.Unlock()
	defer runtime.KeepAlive(sst)
	if sst.closed {
		return ProgressNeedMore, StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	if sst.arenaBytes < need || (nt > 1 && sst.maxThreads < nt) {
		return ProgressNeedMore, StatusError{Code: int32(C.OCELOT_BUFFER_TOO_SMALL)}
	}
	if nt == 1 {
		rc := C.ocelot_sync_decoder_decode(st.handle, ptr, cnt)
		runtime.KeepAlive(sortedLocal)
		return translateSyncDecodeStatus(rc)
	}
	if sst.pool == nil || sst.arena == nil {
		return ProgressNeedMore, StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	rc := C.ocelot_go_sync_decoder_decode_mt(
		st.handle,
		ptr,
		cnt,
		C.uint32_t(nt),
		sst.pool,
		sst.arena,
		sst.arenaBytes,
	)
	runtime.KeepAlive(sortedLocal)
	return translateSyncDecodeStatus(rc)
}

func (d *SyncDecoder) DecodeMT(sortedLocal []byte, threads int) (DecodeProgress, error) {
	if d == nil || d.state == nil {
		return ProgressNeedMore, StatusError{Code: int32(C.OCELOT_BAD_STATE)}
	}
	st := d.state
	st.mu.Lock()
	defer runtime.KeepAlive(st)
	if err := st.ensureOpenLocked(); err != nil {
		st.mu.Unlock()
		return ProgressNeedMore, err
	}
	if threads <= 0 || threads > int(SyncMaxThreads) {
		st.mu.Unlock()
		return ProgressNeedMore, StatusError{Code: int32(C.OCELOT_INVALID_INPUT)}
	}
	nt := uint32(threads)
	borrow := st.cfg.maxKeys > 0 && (st.cfg.flags&SyncFlagBorrowSorted) != 0
	ptr, cnt, err := prepareSortedLocalArg(sortedLocal, int(st.cfg.keyBytes), borrow)
	if err != nil {
		st.mu.Unlock()
		return ProgressNeedMore, err
	}
	if nt == 1 {
		rc := C.ocelot_sync_decoder_decode(st.handle, ptr, cnt)
		runtime.KeepAlive(sortedLocal)
		st.mu.Unlock()
		return translateSyncDecodeStatus(rc)
	}
	need, err := st.mtNeedLocked(nt)
	if err != nil {
		st.mu.Unlock()
		return ProgressNeedMore, err
	}
	if st.mtScratch != nil && st.mtScratch.state != nil {
		sstCheck := st.mtScratch.state
		sstCheck.mu.Lock()
		reusable := !sstCheck.closed && sstCheck.arena != nil && sstCheck.pool != nil &&
			sstCheck.arenaBytes >= need && sstCheck.maxThreads >= nt
		sstCheck.mu.Unlock()
		runtime.KeepAlive(sstCheck)
		if !reusable {
			st.mtScratch.Close()
			st.mtScratch = nil
		}
	}
	if st.mtScratch == nil {
		scr, err := newMtScratchFromBytes(need, nt)
		if err != nil {
			st.mu.Unlock()
			return ProgressNeedMore, err
		}
		st.mtScratch = scr
	}
	sst := st.mtScratch.state
	sst.mu.Lock()
	rc := C.ocelot_go_sync_decoder_decode_mt(
		st.handle,
		ptr,
		cnt,
		C.uint32_t(nt),
		sst.pool,
		sst.arena,
		sst.arenaBytes,
	)
	runtime.KeepAlive(sortedLocal)
	sst.mu.Unlock()
	st.mu.Unlock()
	return translateSyncDecodeStatus(rc)
}

func (d *SyncDecoder) DiffCounts() (int, int, error) {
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
	c0 := st.cCounts
	c1 := (*C.size_t)(unsafe.Add(unsafe.Pointer(st.cCounts), unsafe.Sizeof(*st.cCounts)))
	if err := checkStatus(C.ocelot_sync_decoder_diff_counts(st.handle, c0, c1)); err != nil {
		return 0, 0, err
	}
	return int(*c0), int(*c1), nil
}

func (d *SyncDecoder) ExtractDiffInto(remote, local []byte) error {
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
	kb := int(st.cfg.keyBytes)
	if kb <= 0 || len(remote)%kb != 0 || len(local)%kb != 0 {
		return StatusError{Code: int32(C.OCELOT_INVALID_SIZE)}
	}
	c0 := st.cCounts
	c1 := (*C.size_t)(unsafe.Add(unsafe.Pointer(st.cCounts), unsafe.Sizeof(*st.cCounts)))
	if err := checkStatus(C.ocelot_sync_decoder_diff_counts(st.handle, c0, c1)); err != nil {
		return err
	}
	remCap := len(remote) / kb
	locCap := len(local) / kb
	if remCap < int(*c0) || locCap < int(*c1) {
		return StatusError{Code: int32(C.OCELOT_BUFFER_TOO_SMALL)}
	}
	var rPtr, lPtr unsafe.Pointer
	if remCap > 0 {
		rPtr = unsafe.Pointer(&remote[0])
	}
	if locCap > 0 {
		lPtr = unsafe.Pointer(&local[0])
	}
	rc := C.ocelot_sync_decoder_extract_diff(
		st.handle,
		rPtr,
		C.size_t(remCap),
		lPtr,
		C.size_t(locCap),
	)
	runtime.KeepAlive(remote)
	runtime.KeepAlive(local)
	return checkStatus(rc)
}

func (d *SyncDecoder) ExtractDiff() ([]byte, []byte, error) {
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
	c0 := st.cCounts
	c1 := (*C.size_t)(unsafe.Add(unsafe.Pointer(st.cCounts), unsafe.Sizeof(*st.cCounts)))
	if err := checkStatus(C.ocelot_sync_decoder_diff_counts(st.handle, c0, c1)); err != nil {
		return nil, nil, err
	}
	nr := *c0
	nl := *c1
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
	rem := make([]byte, rLen)
	loc := make([]byte, lLen)
	var rPtr, lPtr unsafe.Pointer
	if nr > 0 {
		rPtr = unsafe.Pointer(&rem[0])
	}
	if nl > 0 {
		lPtr = unsafe.Pointer(&loc[0])
	}
	rc := C.ocelot_sync_decoder_extract_diff(st.handle, rPtr, nr, lPtr, nl)
	runtime.KeepAlive(rem)
	runtime.KeepAlive(loc)
	if err := checkStatus(rc); err != nil {
		return nil, nil, err
	}
	return rem, loc, nil
}
