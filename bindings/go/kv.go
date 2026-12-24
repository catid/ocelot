package ocelot

/*
#include <ocelot.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

extern void *ocelot_go_alloc_aligned(size_t align, size_t bytes);
extern void ocelot_go_free_aligned(void *ptr);

typedef struct {
    ocelot_kv_config_t cfg;
    uint8_t exporter[32];
    uint8_t commitment[32];
    ocelot_kv_plan_t plan;
    ocelot_progress_t prog;
    ocelot_kv_diff_view_t view;
    size_t out_size;
} ocelot_go_kv_cscratch_t;

static ocelot_go_kv_cscratch_t *ocelot_go_kv_cscratch_new(void) {
    return (ocelot_go_kv_cscratch_t *)calloc(1u, sizeof(ocelot_go_kv_cscratch_t));
}

static void ocelot_go_kv_cscratch_free(ocelot_go_kv_cscratch_t *s) {
    free(s);
}

static ocelot_status_t ocelot_go_kv_enc_ingest(
    ocelot_kv_encoder_t *enc,
    const void *keys,
    const void *values,
    const uint32_t *offsets,
    const uint32_t *lengths,
    const int32_t *mults,
    size_t count,
    size_t stride)
{
    ocelot_kv_batch_t b;
    memset(&b, 0, sizeof(b));
    b.keys           = keys;
    b.values         = values;
    b.value_offsets  = offsets;
    b.value_lengths  = lengths;
    b.multiplicities = mults;
    b.count          = count;
    b.value_stride   = stride;
    return ocelot_kv_encoder_ingest_batch(enc, &b);
}

static ocelot_status_t ocelot_go_kv_dec_ingest_local(
    ocelot_kv_decoder_t *dec,
    const void *keys,
    const void *values,
    const uint32_t *offsets,
    const uint32_t *lengths,
    const int32_t *mults,
    size_t count,
    size_t stride)
{
    ocelot_kv_batch_t b;
    memset(&b, 0, sizeof(b));
    b.keys           = keys;
    b.values         = values;
    b.value_offsets  = offsets;
    b.value_lengths  = lengths;
    b.multiplicities = mults;
    b.count          = count;
    b.value_stride   = stride;
    return ocelot_kv_decoder_ingest_local_batch(dec, &b);
}
*/
import "C"

import (
	"math/bits"
	"runtime"
	"sync"
	"unsafe"
)

const (
	KvWireMagicAnchor     uint32 = C.OCELOT_KV_WIRE_MAGIC_ANCHOR
	KvWireMagicCont       uint32 = C.OCELOT_KV_WIRE_MAGIC_CONT
	KvWireMajor           uint8  = C.OCELOT_KV_WIRE_MAJOR
	KvWireMinor           uint8  = C.OCELOT_KV_WIRE_MINOR
	KvWireHeaderBytes     int    = C.OCELOT_KV_WIRE_HEADER_BYTES
	KvWireContHeaderBytes int    = C.OCELOT_KV_WIRE_CONT_HEADER_BYTES
	KvPacket0Cells        uint32 = C.OCELOT_KV_PACKET0_CELLS
	KvMaxInlineBytes      uint16 = C.OCELOT_KV_MAX_INLINE_BYTES
	KvDefaultInline       uint16 = C.OCELOT_KV_DEFAULT_INLINE
	KvMaxDiff             uint32 = C.OCELOT_KV_MAX_DIFF

	KvFlagNone          uint16 = C.OCELOT_KV_FLAG_NONE
	KvFlagPinSketchD32  uint16 = C.OCELOT_KV_FLAG_PINSKETCH_D32
	KvFlagPublicSession uint16 = C.OCELOT_KV_FLAG_PUBLIC_SESSION
)

type KvMode uint8

const (
	KvModeMap      KvMode = C.OCELOT_KV_MODE_MAP
	KvModeMultiset KvMode = C.OCELOT_KV_MODE_MULTISET
)

type KvValueKind uint8

const (
	KvValueFixed  KvValueKind = C.OCELOT_KV_VALUE_FIXED
	KvValueVarlen KvValueKind = C.OCELOT_KV_VALUE_VARLEN
)

type KvDiffOp uint8

const (
	KvOpInsert         KvDiffOp = C.OCELOT_KV_OP_INSERT
	KvOpDelete         KvDiffOp = C.OCELOT_KV_OP_DELETE
	KvOpMutate         KvDiffOp = C.OCELOT_KV_OP_MUTATE
	KvOpInsertOversize KvDiffOp = C.OCELOT_KV_OP_INSERT_OVERSIZE
	KvOpMutateOversize KvDiffOp = C.OCELOT_KV_OP_MUTATE_OVERSIZE
	KvOpMultisetDelta  KvDiffOp = C.OCELOT_KV_OP_MULTISET_DELTA
)

type KvConfig struct {
	KeyBytes         uint8
	Mode             KvMode
	ValueKind        KvValueKind
	Schedule         Schedule
	Prf              Prf
	ISA              ISA
	ValueSlotBytes   uint16
	Flags            uint16
	MaxRecords       uint32
	MaxCells         uint32
	MaxDiff          uint32
	SessionID        [16]byte
	Exporter         *[32]byte
	RemoteCommitment *[32]byte
}

type KvPlan struct {
	Alignment              int
	EncoderArenaBytes      int
	DecoderArenaBytes      int
	MtWorkerScratchBytes   int
	AnchorFrameBytes       int
	WireCellBytes          int
	ResolvedMaxCells       uint32
	ResolvedKeyBytes       uint32
	ResolvedValueSlotBytes uint32
	ActiveISA              ISA
}

func fillKvConfigC(cs *C.ocelot_go_kv_cscratch_t, cfg KvConfig) error {
	if !validISA(cfg.ISA) {
		return StatusError{Code: StatusUnsupportedISA}
	}
	C.memset(unsafe.Pointer(&cs.cfg), 0, C.sizeof_ocelot_kv_config_t)
	cs.cfg.key_bytes = C.uint8_t(cfg.KeyBytes)
	cs.cfg.mode = C.uint8_t(cfg.Mode)
	cs.cfg.value_kind = C.uint8_t(cfg.ValueKind)
	cs.cfg.schedule = C.uint8_t(cfg.Schedule)
	cs.cfg.prf = C.uint8_t(cfg.Prf)
	cs.cfg.isa = C.uint8_t(cfg.ISA)
	cs.cfg.value_slot_bytes = C.uint16_t(cfg.ValueSlotBytes)
	cs.cfg.flags = C.uint16_t(cfg.Flags)
	cs.cfg.max_records = C.uint32_t(cfg.MaxRecords)
	cs.cfg.max_cells = C.uint32_t(cfg.MaxCells)
	cs.cfg.max_diff = C.uint32_t(cfg.MaxDiff)
	C.memcpy(unsafe.Pointer(&cs.cfg.session_id[0]), unsafe.Pointer(&cfg.SessionID[0]), 16)
	if cfg.Exporter != nil {
		C.memcpy(unsafe.Pointer(&cs.exporter[0]), unsafe.Pointer(&cfg.Exporter[0]), 32)
		cs.cfg.exporter_32 = &cs.exporter[0]
	}
	if cfg.RemoteCommitment != nil {
		C.memcpy(unsafe.Pointer(&cs.commitment[0]), unsafe.Pointer(&cfg.RemoteCommitment[0]), 32)
		cs.cfg.remote_commitment_32 = &cs.commitment[0]
	}
	return nil
}

func (cfg KvConfig) Plan(maxThreads uint32) (KvPlan, error) {
	cs := C.ocelot_go_kv_cscratch_new()
	if cs == nil {
		return KvPlan{}, StatusError{Code: StatusCapacity}
	}
	defer C.ocelot_go_kv_cscratch_free(cs)
	if err := fillKvConfigC(cs, cfg); err != nil {
		return KvPlan{}, err
	}
	if err := checkStatus(C.ocelot_kv_plan(&cs.cfg, C.uint32_t(maxThreads), &cs.plan)); err != nil {
		return KvPlan{}, err
	}
	align, _ := checkedSizeToInt(cs.plan.alignment)
	encBytes, _ := checkedSizeToInt(cs.plan.encoder_arena_bytes)
	decBytes, _ := checkedSizeToInt(cs.plan.decoder_arena_bytes)
	mtBytes, _ := checkedSizeToInt(cs.plan.mt_worker_scratch_bytes)
	ancBytes, _ := checkedSizeToInt(cs.plan.anchor_frame_bytes)
	wcb, _ := checkedSizeToInt(cs.plan.wire_cell_bytes)
	return KvPlan{
		Alignment:              align,
		EncoderArenaBytes:      encBytes,
		DecoderArenaBytes:      decBytes,
		MtWorkerScratchBytes:   mtBytes,
		AnchorFrameBytes:       ancBytes,
		WireCellBytes:          wcb,
		ResolvedMaxCells:       uint32(cs.plan.resolved_max_cells),
		ResolvedKeyBytes:       uint32(cs.plan.resolved_key_bytes),
		ResolvedValueSlotBytes: uint32(cs.plan.resolved_value_slot_bytes),
		ActiveISA:              ISA(cs.plan.active_isa),
	}, nil
}

type KvBatch struct {
	Keys           []byte
	Values         []byte
	ValueOffsets   []uint32
	ValueLengths   []uint32
	Multiplicities []int32
	Count          int
	ValueStride    int
}

type KvDiffEntry struct {
	Op                KvDiffOp
	Key               []byte
	Value             []byte
	ValueBytes        uint32
	DeltaMultiplicity int32
	LocalIndex        uint32
	RemoteDigest128   [16]byte
}

func validateKvBatchPtrs(b KvBatch, kb, vsb int, vkind KvValueKind) (
	keysPtr, valsPtr unsafe.Pointer,
	offsPtr, lensPtr *C.uint32_t,
	multsPtr *C.int32_t,
	cnt, stride C.size_t,
	err error,
) {
	if b.Count < 0 || kb < 0 || vsb < 0 {
		err = StatusError{Code: StatusInvalidSize}
		return
	}
	if vkind != KvValueVarlen && b.ValueLengths != nil {
		err = StatusError{Code: StatusInvalidInput}
		return
	}
	if vkind == KvValueVarlen && b.Count > 0 && b.ValueLengths == nil {
		err = StatusError{Code: StatusInvalidInput}
		return
	}
	needKHi, needKLo := bits.Mul64(uint64(b.Count), uint64(kb))
	if needKHi != 0 || needKLo > uint64(len(b.Keys)) {
		err = StatusError{Code: StatusInvalidSize}
		return
	}
	if b.ValueOffsets != nil && len(b.ValueOffsets) < b.Count {
		err = StatusError{Code: StatusInvalidSize}
		return
	}
	if b.ValueLengths != nil && len(b.ValueLengths) < b.Count {
		err = StatusError{Code: StatusInvalidSize}
		return
	}
	if b.Multiplicities != nil && len(b.Multiplicities) < b.Count {
		err = StatusError{Code: StatusInvalidSize}
		return
	}
	effStride := b.ValueStride
	if effStride < 0 {
		err = StatusError{Code: StatusInvalidSize}
		return
	}
	if effStride == 0 && b.ValueOffsets == nil {
		effStride = vsb
	}
	if b.Values != nil && b.Count > 0 {
		valLen := uint64(len(b.Values))
		if b.ValueOffsets != nil {
			for i := 0; i < b.Count; i++ {
				o := uint64(b.ValueOffsets[i])
				l := uint64(vsb)
				if b.ValueLengths != nil {
					l = uint64(b.ValueLengths[i])
				}
				end, carry := bits.Add64(o, l, 0)
				if carry != 0 || end > valLen {
					err = StatusError{Code: StatusInvalidSize}
					return
				}
			}
		} else if vkind == KvValueVarlen {
			for i := 0; i < b.Count; i++ {
				offHi, offLo := bits.Mul64(uint64(i), uint64(effStride))
				end, carry := bits.Add64(offLo, uint64(b.ValueLengths[i]), 0)
				if offHi != 0 || carry != 0 || end > valLen {
					err = StatusError{Code: StatusInvalidSize}
					return
				}
			}
		} else if vsb > 0 {
			offHi, offLo := bits.Mul64(uint64(b.Count-1), uint64(effStride))
			end, carry := bits.Add64(offLo, uint64(vsb), 0)
			if offHi != 0 || carry != 0 || end > valLen {
				err = StatusError{Code: StatusInvalidSize}
				return
			}
		}
	}
	if b.Count > 0 && len(b.Keys) > 0 {
		keysPtr = unsafe.Pointer(&b.Keys[0])
	}
	if len(b.Values) > 0 {
		valsPtr = unsafe.Pointer(&b.Values[0])
	} else if b.Values != nil {
		valsPtr = emptyFramePtr()
	}
	if len(b.ValueOffsets) > 0 {
		offsPtr = (*C.uint32_t)(unsafe.Pointer(&b.ValueOffsets[0]))
	}
	if len(b.ValueLengths) > 0 {
		lensPtr = (*C.uint32_t)(unsafe.Pointer(&b.ValueLengths[0]))
	}
	if len(b.Multiplicities) > 0 {
		multsPtr = (*C.int32_t)(unsafe.Pointer(&b.Multiplicities[0]))
	}
	cnt = C.size_t(b.Count)
	stride = C.size_t(b.ValueStride)
	return
}

type KvEncoder struct {
	mu     sync.Mutex
	handle *C.ocelot_kv_encoder_t
	arena  unsafe.Pointer
	cs     *C.ocelot_go_kv_cscratch_t
	cfg    KvConfig
	plan   KvPlan
}

func NewKvEncoder(cfg KvConfig) (*KvEncoder, error) {
	plan, err := cfg.Plan(1)
	if err != nil {
		return nil, err
	}
	cs := C.ocelot_go_kv_cscratch_new()
	if cs == nil {
		return nil, StatusError{Code: StatusCapacity}
	}
	if err := fillKvConfigC(cs, cfg); err != nil {
		C.ocelot_go_kv_cscratch_free(cs)
		return nil, err
	}
	arena := C.ocelot_go_alloc_aligned(C.size_t(WorkspaceAlignmentConst), C.size_t(plan.EncoderArenaBytes))
	if arena == nil {
		C.ocelot_go_kv_cscratch_free(cs)
		return nil, StatusError{Code: StatusCapacity}
	}
	var h *C.ocelot_kv_encoder_t
	if err := checkStatus(C.ocelot_kv_encoder_init(&cs.cfg, arena, C.size_t(plan.EncoderArenaBytes), nil, &h)); err != nil {
		C.ocelot_go_free_aligned(arena)
		C.ocelot_go_kv_cscratch_free(cs)
		return nil, err
	}
	enc := &KvEncoder{handle: h, arena: arena, cs: cs, cfg: cfg, plan: plan}
	runtime.SetFinalizer(enc, (*KvEncoder).Close)
	return enc, nil
}

func (e *KvEncoder) Plan() KvPlan { return e.plan }

func (e *KvEncoder) IngestBatch(b KvBatch) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.handle == nil {
		return StatusError{Code: StatusBadState}
	}
	kp, vp, op, lp, mp, cnt, st, err := validateKvBatchPtrs(
		b, int(e.plan.ResolvedKeyBytes), int(e.plan.ResolvedValueSlotBytes), e.cfg.ValueKind,
	)
	if err != nil {
		return err
	}
	rc := C.ocelot_go_kv_enc_ingest(e.handle, kp, vp, op, lp, mp, cnt, st)
	runtime.KeepAlive(b)
	return checkStatus(rc)
}

func (e *KvEncoder) Upsert(key, value []byte, multiplicity int32) error {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.handle == nil {
		return StatusError{Code: StatusBadState}
	}
	if len(key) != int(e.plan.ResolvedKeyBytes) {
		return StatusError{Code: StatusInvalidSize}
	}
	var vPtr unsafe.Pointer
	if len(value) > 0 {
		vPtr = unsafe.Pointer(&value[0])
	} else if value != nil {
		vPtr = emptyFramePtr()
	}
	rc := C.ocelot_kv_encoder_upsert(
		e.handle,
		unsafe.Pointer(&key[0]),
		vPtr,
		C.uint32_t(len(value)),
		C.int32_t(multiplicity),
	)
	runtime.KeepAlive(key)
	runtime.KeepAlive(value)
	return checkStatus(rc)
}

func (e *KvEncoder) EmitCells(cellStart, cellCount uint32) ([]byte, error) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.handle == nil {
		return nil, StatusError{Code: StatusBadState}
	}
	usePin := C.uint32_t(0)
	if (e.cfg.Flags & KvFlagPinSketchD32) != 0 {
		usePin = 1
	}
	if err := checkStatus(C.ocelot_kv_plan(&e.cs.cfg, 1, &e.cs.plan)); err != nil {
		return nil, err
	}
	if err := checkStatus(C.ocelot_kv_frame_bytes(&e.cs.plan, usePin, C.uint32_t(cellStart), C.uint32_t(cellCount), &e.cs.out_size)); err != nil {
		return nil, err
	}
	capBytes, err := checkedSizeToInt(e.cs.out_size)
	if err != nil {
		return nil, err
	}
	out := make([]byte, capBytes)
	var dst unsafe.Pointer
	if capBytes > 0 {
		dst = unsafe.Pointer(&out[0])
	} else {
		dst = emptyFramePtr()
	}
	rc := C.ocelot_kv_encoder_emit_cells(e.handle, C.uint32_t(cellStart), C.uint32_t(cellCount), dst, C.size_t(capBytes), &e.cs.out_size)
	runtime.KeepAlive(out)
	if err := checkStatus(rc); err != nil {
		return nil, err
	}
	return out[:int(e.cs.out_size)], nil
}

func (e *KvEncoder) Close() {
	e.mu.Lock()
	defer e.mu.Unlock()
	e.handle = nil
	if e.arena != nil {
		C.ocelot_go_free_aligned(e.arena)
		e.arena = nil
	}
	if e.cs != nil {
		C.ocelot_go_kv_cscratch_free(e.cs)
		e.cs = nil
	}
}

type KvDecoder struct {
	mu     sync.Mutex
	handle *C.ocelot_kv_decoder_t
	arena  unsafe.Pointer
	cs     *C.ocelot_go_kv_cscratch_t
	cfg    KvConfig
	plan   KvPlan
}

func NewKvDecoder(cfg KvConfig) (*KvDecoder, error) {
	plan, err := cfg.Plan(1)
	if err != nil {
		return nil, err
	}
	cs := C.ocelot_go_kv_cscratch_new()
	if cs == nil {
		return nil, StatusError{Code: StatusCapacity}
	}
	if err := fillKvConfigC(cs, cfg); err != nil {
		C.ocelot_go_kv_cscratch_free(cs)
		return nil, err
	}
	arena := C.ocelot_go_alloc_aligned(C.size_t(WorkspaceAlignmentConst), C.size_t(plan.DecoderArenaBytes))
	if arena == nil {
		C.ocelot_go_kv_cscratch_free(cs)
		return nil, StatusError{Code: StatusCapacity}
	}
	var h *C.ocelot_kv_decoder_t
	if err := checkStatus(C.ocelot_kv_decoder_init(&cs.cfg, arena, C.size_t(plan.DecoderArenaBytes), nil, &h)); err != nil {
		C.ocelot_go_free_aligned(arena)
		C.ocelot_go_kv_cscratch_free(cs)
		return nil, err
	}
	dec := &KvDecoder{handle: h, arena: arena, cs: cs, cfg: cfg, plan: plan}
	runtime.SetFinalizer(dec, (*KvDecoder).Close)
	return dec, nil
}

func (d *KvDecoder) Plan() KvPlan { return d.plan }

func (d *KvDecoder) IngestLocalBatch(b KvBatch) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.handle == nil {
		return StatusError{Code: StatusBadState}
	}
	kp, vp, op, lp, mp, cnt, st, err := validateKvBatchPtrs(
		b, int(d.plan.ResolvedKeyBytes), int(d.plan.ResolvedValueSlotBytes), d.cfg.ValueKind,
	)
	if err != nil {
		return err
	}
	rc := C.ocelot_go_kv_dec_ingest_local(d.handle, kp, vp, op, lp, mp, cnt, st)
	runtime.KeepAlive(b)
	return checkStatus(rc)
}

func (d *KvDecoder) IngestFrame(frame []byte) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.handle == nil {
		return StatusError{Code: StatusBadState}
	}
	var ptr unsafe.Pointer
	if len(frame) > 0 {
		ptr = unsafe.Pointer(&frame[0])
	} else {
		ptr = emptyFramePtr()
	}
	rc := C.ocelot_kv_decoder_ingest_frame(d.handle, ptr, C.size_t(len(frame)))
	runtime.KeepAlive(frame)
	return checkStatus(rc)
}

func (d *KvDecoder) Poll(workBudget uint32) (Progress, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.handle == nil {
		return Progress{}, StatusError{Code: StatusBadState}
	}
	if err := checkStatus(C.ocelot_kv_decoder_poll(d.handle, C.uint32_t(workBudget), &d.cs.prog)); err != nil {
		return Progress{}, err
	}
	rc, _ := checkedSizeToInt(d.cs.prog.remote_count)
	lc, _ := checkedSizeToInt(d.cs.prog.local_count)
	return Progress{
		Kind:        ProgressKind(d.cs.prog.kind),
		RemoteCount: rc,
		LocalCount:  lc,
	}, nil
}

func (d *KvDecoder) Entries() ([]KvDiffEntry, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.handle == nil {
		return nil, StatusError{Code: StatusBadState}
	}
	if err := checkStatus(C.ocelot_kv_decoder_diff_view(d.handle, &d.cs.view)); err != nil {
		return nil, err
	}
	cnt, err := checkedSizeToInt(d.cs.view.count)
	if err != nil || cnt == 0 {
		return nil, err
	}
	kStride, _ := checkedSizeToInt(d.cs.view.key_stride)
	rawEntries := unsafe.Slice(d.cs.view.entries, cnt)
	out := make([]KvDiffEntry, cnt)
	for i, re := range rawEntries {
		op := KvDiffOp(re.op)
		kPtr := unsafe.Add(unsafe.Pointer(d.cs.view.key_arena), int(re.key_offset))
		kCopy := C.GoBytes(kPtr, C.int(kStride))
		var vCopy []byte
		if (op == KvOpInsert || op == KvOpMutate) && re.value_bytes > 0 && d.cs.view.value_arena != nil {
			vPtr := unsafe.Add(unsafe.Pointer(d.cs.view.value_arena), int(re.value_offset))
			vCopy = C.GoBytes(vPtr, C.int(re.value_bytes))
		}
		var dig [16]byte
		C.memcpy(unsafe.Pointer(&dig[0]), unsafe.Pointer(&re.remote_digest128[0]), 16)
		out[i] = KvDiffEntry{
			Op:                op,
			Key:               kCopy,
			Value:             vCopy,
			ValueBytes:        uint32(re.value_bytes),
			DeltaMultiplicity: int32(re.delta_multiplicity),
			LocalIndex:        uint32(re.local_index),
			RemoteDigest128:   dig,
		}
	}
	return out, nil
}

func (d *KvDecoder) Close() {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.handle = nil
	if d.arena != nil {
		C.ocelot_go_free_aligned(d.arena)
		d.arena = nil
	}
	if d.cs != nil {
		C.ocelot_go_kv_cscratch_free(d.cs)
		d.cs = nil
	}
}
