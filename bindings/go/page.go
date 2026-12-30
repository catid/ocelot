package ocelot

/*
#include <ocelot.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

extern void *ocelot_go_alloc_aligned(size_t align, size_t bytes);
extern void ocelot_go_free_aligned(void *ptr);

typedef struct {
    ocelot_page_config_t cfg;
    uint8_t exporter[32];
    ocelot_exec_t exec;
    ocelot_page_plan_t plan;
    ocelot_page_result_t res;
    size_t out_size;
} ocelot_go_page_cscratch_t;

static ocelot_go_page_cscratch_t *ocelot_go_page_cscratch_new(void) {
    return (ocelot_go_page_cscratch_t *)calloc(1u, sizeof(ocelot_go_page_cscratch_t));
}

static void ocelot_go_page_cscratch_free(ocelot_go_page_cscratch_t *s) {
    free(s);
}

typedef struct {
    const uint32_t *page_nos;
    const uint8_t  *pages;
    size_t          count;
    size_t          stride;
    int             is_sorted;
} ocelot_go_page_tbl_t;

static int ocelot_go_page_nos_is_sorted(const uint32_t *page_nos, size_t count) {
    if (!page_nos || count <= 1u) return 1;
    for (size_t i = 1u; i < count; ++i) {
        if (page_nos[i - 1u] >= page_nos[i]) return 0;
    }
    return 1;
}

static ocelot_status_t ocelot_go_page_tbl_lookup(
    void *raw_ctx,
    uint32_t page_no,
    const void **page_ptr_out)
{
    const ocelot_go_page_tbl_t *t = (const ocelot_go_page_tbl_t *)raw_ctx;
    if (!t || !page_ptr_out) return OCELOT_INVALID_INPUT;
    if (t->is_sorted) {
        size_t lo = 0u, hi = t->count;
        while (lo < hi) {
            const size_t mid = lo + ((hi - lo) >> 1u);
            const uint32_t cur = t->page_nos[mid];
            if (cur == page_no) {
                *page_ptr_out = t->pages + mid * t->stride;
                return OCELOT_OK;
            }
            if (cur < page_no) {
                lo = mid + 1u;
            } else {
                hi = mid;
            }
        }
    } else {
        for (size_t i = 0u; i < t->count; ++i) {
            if (t->page_nos[i] == page_no) {
                *page_ptr_out = t->pages + i * t->stride;
                return OCELOT_OK;
            }
        }
    }
    *page_ptr_out = NULL;
    return OCELOT_MISSING_KEY;
}

static ocelot_status_t ocelot_go_page_build_patch(
    ocelot_page_sync_t *primary_sync,
    const void *sketch_frames,
    const size_t *frame_lengths,
    size_t frame_count,
    const uint32_t *page_nos,
    const uint8_t *pages,
    size_t page_count,
    size_t page_stride,
    void *patch_dst,
    size_t patch_dst_bytes,
    size_t *written_out)
{
    ocelot_go_page_tbl_t tbl;
    tbl.page_nos  = page_nos;
    tbl.pages     = pages;
    tbl.count     = page_count;
    tbl.stride    = page_stride;
    tbl.is_sorted = ocelot_go_page_nos_is_sorted(page_nos, page_count);
    return ocelot_page_sync_build_patch(
        primary_sync,
        sketch_frames,
        frame_lengths,
        frame_count,
        ocelot_go_page_tbl_lookup,
        &tbl,
        patch_dst,
        patch_dst_bytes,
        written_out);
}

static ocelot_status_t ocelot_go_page_apply(
    ocelot_page_sync_t *replica_sync,
    const void *wire_data,
    size_t wire_bytes,
    const uint32_t *page_nos,
    const uint8_t *pages,
    size_t page_count,
    size_t page_stride,
    ocelot_page_result_t *res_out)
{
    ocelot_go_page_tbl_t tbl;
    tbl.page_nos  = page_nos;
    tbl.pages     = pages;
    tbl.count     = page_count;
    tbl.stride    = page_stride;
    tbl.is_sorted = ocelot_go_page_nos_is_sorted(page_nos, page_count);
    return ocelot_page_sync_apply(
        replica_sync,
        wire_data,
        wire_bytes,
        ocelot_go_page_tbl_lookup,
        &tbl,
        res_out);
}
*/
import "C"

import (
	"math/bits"
	"runtime"
	"sync"
	"unsafe"
)

func checkedPageSpanBytes(count, stride, pb int) (uint64, bool) {
	if count <= 0 {
		return 0, true
	}
	if stride < pb || pb < 0 {
		return 0, false
	}
	hi, lo := bits.Mul64(uint64(count-1), uint64(stride))
	if hi != 0 {
		return 0, false
	}
	sum, carry := bits.Add64(lo, uint64(pb), 0)
	if carry != 0 {
		return 0, false
	}
	return sum, true
}

const (
	PageWireMagicSketch uint32 = C.OCELOT_PAGE_WIRE_MAGIC_SKETCH
	PageWireMagicPatch  uint32 = C.OCELOT_PAGE_WIRE_MAGIC_PATCH
	PageWireMajor       uint8  = C.OCELOT_PAGE_WIRE_MAJOR
	PageWireMinor       uint8  = C.OCELOT_PAGE_WIRE_MINOR
	PageSubblocks       uint32 = C.OCELOT_PAGE_SUBBLOCKS
	PageTagsBytes       int    = C.OCELOT_PAGE_TAGS_BYTES
	PageMaxDirtyPages   uint32 = C.OCELOT_PAGE_MAX_DIRTY_PAGES

	PageFlagNone          uint8 = C.OCELOT_PAGE_FLAG_NONE
	PageFlagPublicSession uint8 = C.OCELOT_PAGE_FLAG_PUBLIC_SESSION
	PageFlagDigestOnly    uint8 = C.OCELOT_PAGE_FLAG_DIGEST_ONLY
)

type PageMode uint8

const (
	PageModePatch1Rtt  PageMode = C.OCELOT_PAGE_MODE_PATCH_1RTT
	PageModeOneway0Rtt PageMode = C.OCELOT_PAGE_MODE_ONEWAY_0RTT
)

type PageActionOp uint8

const (
	PageOpHealed         PageActionOp = C.OCELOT_PAGE_OP_HEALED
	PageOpDelete         PageActionOp = C.OCELOT_PAGE_OP_DELETE
	PageOpNeedsFullFetch PageActionOp = C.OCELOT_PAGE_OP_NEEDS_FULL_FETCH
)

type PageConfig struct {
	PageBytes       uint16
	Mode            PageMode
	SubpageCorrectT uint8
	Schedule        Schedule
	Prf             Prf
	ISA             ISA
	Flags           uint8
	MaxPages        uint32
	MaxDirtyPages   uint32
	MaxCells        uint32
	SessionID       [16]byte
	Exporter        *[32]byte
}

func (c PageConfig) cloneValue() PageConfig {
	out := c
	if c.Exporter != nil {
		cp := *c.Exporter
		out.Exporter = &cp
	}
	return out
}

type PagePlan struct {
	Alignment             int
	WorkspaceBytes        int
	MtWorkerScratchBytes  int
	SketchCellBytes       int
	AnchorSketchBytes     int
	MaxPatchBytes         int
	ResolvedPageBytes     uint32
	ResolvedSubblockBytes uint32
	ResolvedCorrectT      uint32
	ResolvedMaxCells      uint32
	ActiveISA             ISA
}

func pagePlanFromC(cp C.ocelot_page_plan_t) (PagePlan, error) {
	align, err := checkedSizeToInt(cp.alignment)
	if err != nil {
		return PagePlan{}, err
	}
	ws, err := checkedSizeToInt(cp.workspace_bytes)
	if err != nil {
		return PagePlan{}, err
	}
	mt, err := checkedSizeToInt(cp.mt_worker_scratch_bytes)
	if err != nil {
		return PagePlan{}, err
	}
	scb, err := checkedSizeToInt(cp.sketch_cell_bytes)
	if err != nil {
		return PagePlan{}, err
	}
	anc, err := checkedSizeToInt(cp.anchor_sketch_bytes)
	if err != nil {
		return PagePlan{}, err
	}
	mp, err := checkedSizeToInt(cp.max_patch_bytes)
	if err != nil {
		return PagePlan{}, err
	}
	return PagePlan{
		Alignment:             align,
		WorkspaceBytes:        ws,
		MtWorkerScratchBytes:  mt,
		SketchCellBytes:       scb,
		AnchorSketchBytes:     anc,
		MaxPatchBytes:         mp,
		ResolvedPageBytes:     uint32(cp.resolved_page_bytes),
		ResolvedSubblockBytes: uint32(cp.resolved_subblock_bytes),
		ResolvedCorrectT:      uint32(cp.resolved_correct_t),
		ResolvedMaxCells:      uint32(cp.resolved_max_cells),
		ActiveISA:             ISA(cp.active_isa),
	}, nil
}

func pageTotalMtScratchBytes(numThreads uint32, perWorker C.size_t) (C.size_t, error) {
	if numThreads <= 1 {
		return 0, nil
	}
	return checkedMulSize(perWorker, numThreads-1)
}

func fillPageConfigC(cs *C.ocelot_go_page_cscratch_t, cfg PageConfig) error {
	if !validISA(cfg.ISA) {
		return StatusError{Code: StatusUnsupportedISA}
	}
	C.memset(unsafe.Pointer(&cs.cfg), 0, C.sizeof_ocelot_page_config_t)
	cs.cfg.page_bytes = C.uint16_t(cfg.PageBytes)
	cs.cfg.mode = C.uint8_t(cfg.Mode)
	cs.cfg.subpage_correct_t = C.uint8_t(cfg.SubpageCorrectT)
	cs.cfg.schedule = C.uint8_t(cfg.Schedule)
	cs.cfg.prf = C.uint8_t(cfg.Prf)
	cs.cfg.isa = C.uint8_t(cfg.ISA)
	cs.cfg.flags = C.uint8_t(cfg.Flags)
	cs.cfg.max_pages = C.uint32_t(cfg.MaxPages)
	cs.cfg.max_dirty_pages = C.uint32_t(cfg.MaxDirtyPages)
	cs.cfg.max_cells = C.uint32_t(cfg.MaxCells)
	C.memcpy(unsafe.Pointer(&cs.cfg.session_id[0]), unsafe.Pointer(&cfg.SessionID[0]), 16)
	if cfg.Exporter != nil {
		C.memcpy(unsafe.Pointer(&cs.exporter[0]), unsafe.Pointer(&cfg.Exporter[0]), 32)
		cs.cfg.exporter_32 = &cs.exporter[0]
	}
	return nil
}

func (cfg PageConfig) Plan(maxThreads uint32) (PagePlan, error) {
	cs := C.ocelot_go_page_cscratch_new()
	if cs == nil {
		return PagePlan{}, StatusError{Code: StatusCapacity}
	}
	defer C.ocelot_go_page_cscratch_free(cs)
	if err := fillPageConfigC(cs, cfg); err != nil {
		return PagePlan{}, err
	}
	if err := checkStatus(C.ocelot_page_plan(&cs.cfg, C.uint32_t(maxThreads), &cs.plan)); err != nil {
		return PagePlan{}, err
	}
	return pagePlanFromC(cs.plan)
}

// NewPageSyncMtScratch allocates MT scratch + persistent worker pool for PageSync.
func NewPageSyncMtScratch(cfg PageConfig, maxThreads uint32) (*MtScratch, error) {
	if maxThreads == 0 || maxThreads > MaxThreadsConst {
		return nil, StatusError{Code: StatusInvalidSize}
	}
	plan, err := cfg.Plan(maxThreads)
	if err != nil {
		return nil, err
	}
	need, err := pageTotalMtScratchBytes(maxThreads, C.size_t(plan.MtWorkerScratchBytes))
	if err != nil {
		return nil, err
	}
	return newMtScratchOwned(need, maxThreads)
}

type PageAction struct {
	PageNo          uint32
	Op              PageActionOp
	DirtySubblocks  uint8
	CollisionHealed uint8
	HealedPage      []byte
	TargetDigest128 [16]byte
}

type PageResult struct {
	Actions        []PageAction
	HealedCount    int
	DeletedCount   int
	NeedsFullFetch []PageAction
}

type PageSync struct {
	mu           sync.Mutex
	handle       *C.ocelot_page_sync_t
	arena        unsafe.Pointer
	cs           *C.ocelot_go_page_cscratch_t
	cfg          PageConfig
	plan         PagePlan
	numThreads   uint32
	boundScratch *mtScratchState
	scratch      *MtScratch
	ownsScratch  bool
	closed       bool
}

func newPageSyncImpl(cfg PageConfig, numThreads uint32, scratch *MtScratch, ownsScratch bool) (*PageSync, error) {
	if numThreads == 0 || numThreads > MaxThreadsConst {
		return nil, StatusError{Code: StatusInvalidSize}
	}
	cfgCopy := cfg.cloneValue()
	cs := C.ocelot_go_page_cscratch_new()
	if cs == nil {
		return nil, StatusError{Code: StatusCapacity}
	}
	if err := fillPageConfigC(cs, cfgCopy); err != nil {
		C.ocelot_go_page_cscratch_free(cs)
		return nil, err
	}
	if err := checkStatus(C.ocelot_page_plan(&cs.cfg, C.uint32_t(numThreads), &cs.plan)); err != nil {
		C.ocelot_go_page_cscratch_free(cs)
		return nil, err
	}
	plan, err := pagePlanFromC(cs.plan)
	if err != nil {
		C.ocelot_go_page_cscratch_free(cs)
		return nil, err
	}
	needScr, err := pageTotalMtScratchBytes(numThreads, cs.plan.mt_worker_scratch_bytes)
	if err != nil {
		C.ocelot_go_page_cscratch_free(cs)
		return nil, err
	}
	var ownScr *MtScratch
	if numThreads > 1 && scratch == nil {
		ownScr, err = newMtScratchOwned(needScr, numThreads)
		if err != nil {
			C.ocelot_go_page_cscratch_free(cs)
			return nil, err
		}
		scratch = ownScr
		ownsScratch = true
	}
	var execPtr *C.ocelot_exec_t
	var boundScr *mtScratchState
	if numThreads > 1 {
		boundScr, err = scratch.retainExec(&cs.exec, numThreads, needScr)
		if err != nil {
			if ownScr != nil {
				ownScr.Close()
			}
			C.ocelot_go_page_cscratch_free(cs)
			return nil, err
		}
		execPtr = &cs.exec
	}
	arena := C.ocelot_go_alloc_aligned(C.size_t(WorkspaceAlignmentConst), cs.plan.workspace_bytes)
	if arena == nil {
		if boundScr != nil {
			boundScr.release()
		}
		if ownScr != nil {
			ownScr.Close()
		}
		C.ocelot_go_page_cscratch_free(cs)
		return nil, StatusError{Code: StatusCapacity}
	}
	var h *C.ocelot_page_sync_t
	if boundScr != nil {
		boundScr.execMu.Lock()
	}
	initErr := checkStatus(C.ocelot_page_sync_init(&cs.cfg, arena, cs.plan.workspace_bytes, execPtr, &h))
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
		C.ocelot_go_page_cscratch_free(cs)
		return nil, initErr
	}
	ps := &PageSync{
		handle:       h,
		arena:        arena,
		cs:           cs,
		cfg:          cfgCopy,
		plan:         plan,
		numThreads:   numThreads,
		boundScratch: boundScr,
		scratch:      scratch,
		ownsScratch:  ownsScratch,
	}
	runtime.SetFinalizer(ps, (*PageSync).Close)
	return ps, nil
}

func NewPageSync(cfg PageConfig) (*PageSync, error) {
	return newPageSyncImpl(cfg, 1, nil, false)
}

func NewPageSyncWithThreads(cfg PageConfig, numThreads uint32) (*PageSync, error) {
	return newPageSyncImpl(cfg, numThreads, nil, false)
}

func NewPageSyncWithScratch(cfg PageConfig, numThreads uint32, scratch *MtScratch) (*PageSync, error) {
	if numThreads > 1 && scratch == nil {
		return nil, StatusError{Code: StatusInvalidInput}
	}
	return newPageSyncImpl(cfg, numThreads, scratch, false)
}

func (p *PageSync) Plan() PagePlan {
	if p == nil {
		return PagePlan{}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.plan
}

func (p *PageSync) Reset(cfg *PageConfig, keepPages bool) error {
	if p == nil {
		return StatusError{Code: StatusBadState}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.handle == nil {
		return StatusError{Code: StatusBadState}
	}
	nextCfg := p.cfg
	if cfg != nil {
		nextCfg = cfg.cloneValue()
	}
	if err := fillPageConfigC(p.cs, nextCfg); err != nil {
		return err
	}
	if err := checkStatus(C.ocelot_page_plan(&p.cs.cfg, C.uint32_t(p.numThreads), &p.cs.plan)); err != nil {
		return err
	}
	nextPlan, err := pagePlanFromC(p.cs.plan)
	if err != nil {
		return err
	}
	var execPtr *C.ocelot_exec_t
	if p.numThreads > 1 {
		needScr, err := pageTotalMtScratchBytes(p.numThreads, p.cs.plan.mt_worker_scratch_bytes)
		if err != nil {
			return err
		}
		if err := p.boundScratch.fillRetainedExec(&p.cs.exec, p.numThreads, needScr); err != nil {
			return err
		}
		execPtr = &p.cs.exec
	}
	var kp C.uint32_t
	if keepPages {
		kp = 1
	}
	if p.boundScratch != nil {
		p.boundScratch.execMu.Lock()
		defer p.boundScratch.execMu.Unlock()
	}
	if err := checkStatus(C.ocelot_page_sync_reset(p.handle, &p.cs.cfg, execPtr, kp)); err != nil {
		return err
	}
	p.cfg = nextCfg
	p.plan = nextPlan
	return nil
}

func (p *PageSync) IngestContiguousPages(pageNos []uint32, pages []byte, pageStride int) error {
	if p == nil {
		return StatusError{Code: StatusBadState}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.handle == nil {
		return StatusError{Code: StatusBadState}
	}
	if pageStride < 0 {
		return StatusError{Code: StatusInvalidSize}
	}
	if len(pageNos) == 0 {
		if p.boundScratch != nil {
			p.boundScratch.execMu.Lock()
			defer p.boundScratch.execMu.Unlock()
		}
		return checkStatus(C.ocelot_page_sync_ingest_pages(p.handle, nil, nil, 0, nil, nil, 0))
	}
	pb := int(p.plan.ResolvedPageBytes)
	stride := pageStride
	if stride == 0 {
		stride = pb
	}
	needSpan, ok := checkedPageSpanBytes(len(pageNos), stride, pb)
	if !ok || uint64(len(pages)) < needSpan {
		return StatusError{Code: StatusInvalidSize}
	}
	if p.boundScratch != nil {
		p.boundScratch.execMu.Lock()
		defer p.boundScratch.execMu.Unlock()
	}
	rc := C.ocelot_page_sync_ingest_pages(
		p.handle,
		(*C.uint32_t)(unsafe.Pointer(&pageNos[0])),
		unsafe.Pointer(&pages[0]),
		C.size_t(stride),
		nil,
		nil,
		C.size_t(len(pageNos)),
	)
	runtime.KeepAlive(pageNos)
	runtime.KeepAlive(pages)
	return checkStatus(rc)
}

func (p *PageSync) EmitSketch(cellStart, cellCount uint32) ([]byte, error) {
	if p == nil {
		return nil, StatusError{Code: StatusBadState}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.handle == nil {
		return nil, StatusError{Code: StatusBadState}
	}
	if p.boundScratch != nil {
		p.boundScratch.execMu.Lock()
		defer p.boundScratch.execMu.Unlock()
	}
	if cellCount == 0 || uint64(cellStart)+uint64(cellCount) > uint64(p.plan.ResolvedMaxCells) {
		var dummy [1]byte
		rc := C.ocelot_page_sync_emit_sketch(
			p.handle,
			C.uint32_t(cellStart),
			C.uint32_t(cellCount),
			unsafe.Pointer(&dummy[0]),
			1,
			&p.cs.out_size,
		)
		if err := checkStatus(rc); err != nil {
			return nil, err
		}
		return nil, StatusError{Code: StatusInvalidSize}
	}
	hdr := uint64(20)
	if cellStart == 0 {
		hdr = 48
	}
	hi, lo := bits.Mul64(uint64(cellCount), uint64(p.plan.SketchCellBytes))
	sum, carry := bits.Add64(lo, hdr, 0)
	if hi != 0 || carry != 0 || sum > uint64(^uint(0)>>1) {
		return nil, StatusError{Code: StatusInvalidSize}
	}
	capBytes := int(sum)
	out := make([]byte, capBytes)
	rc := C.ocelot_page_sync_emit_sketch(
		p.handle,
		C.uint32_t(cellStart),
		C.uint32_t(cellCount),
		unsafe.Pointer(&out[0]),
		C.size_t(capBytes),
		&p.cs.out_size,
	)
	runtime.KeepAlive(out)
	if err := checkStatus(rc); err != nil {
		return nil, err
	}
	return out[:int(p.cs.out_size)], nil
}

func (p *PageSync) BuildPatch(sketchFrames [][]byte, primaryPageNos []uint32, primaryPages []byte) ([]byte, error) {
	if p == nil {
		return nil, StatusError{Code: StatusBadState}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.handle == nil {
		return nil, StatusError{Code: StatusBadState}
	}
	pb := int(p.plan.ResolvedPageBytes)
	if len(primaryPageNos) > 0 {
		needSpan, ok := checkedPageSpanBytes(len(primaryPageNos), pb, pb)
		if !ok || uint64(len(primaryPages)) < needSpan {
			return nil, StatusError{Code: StatusInvalidSize}
		}
	}
	maxInt := int(^uint(0) >> 1)
	totalSketch := 0
	cLens := make([]C.size_t, len(sketchFrames))
	for i, f := range sketchFrames {
		if len(f) > maxInt-totalSketch {
			return nil, StatusError{Code: StatusInvalidSize}
		}
		totalSketch += len(f)
		cLens[i] = C.size_t(len(f))
	}
	concat := make([]byte, totalSketch)
	pos := 0
	for _, f := range sketchFrames {
		copy(concat[pos:], f)
		pos += len(f)
	}
	out := make([]byte, p.plan.MaxPatchBytes)
	var skPtr unsafe.Pointer
	var lenPtr *C.size_t
	if len(concat) > 0 {
		skPtr = unsafe.Pointer(&concat[0])
	}
	if len(cLens) > 0 {
		lenPtr = &cLens[0]
	}
	var pnoPtr *C.uint32_t
	var pgPtr *C.uint8_t
	if len(primaryPageNos) > 0 {
		pnoPtr = (*C.uint32_t)(unsafe.Pointer(&primaryPageNos[0]))
		pgPtr = (*C.uint8_t)(unsafe.Pointer(&primaryPages[0]))
	}
	if p.boundScratch != nil {
		p.boundScratch.execMu.Lock()
		defer p.boundScratch.execMu.Unlock()
	}
	rc := C.ocelot_go_page_build_patch(
		p.handle,
		skPtr,
		lenPtr,
		C.size_t(len(sketchFrames)),
		pnoPtr,
		pgPtr,
		C.size_t(len(primaryPageNos)),
		C.size_t(pb),
		unsafe.Pointer(&out[0]),
		C.size_t(len(out)),
		&p.cs.out_size,
	)
	runtime.KeepAlive(concat)
	runtime.KeepAlive(cLens)
	runtime.KeepAlive(primaryPageNos)
	runtime.KeepAlive(primaryPages)
	runtime.KeepAlive(out)
	if err := checkStatus(rc); err != nil {
		return nil, err
	}
	return out[:int(p.cs.out_size)], nil
}

func (p *PageSync) Apply(wireData []byte, replicaPageNos []uint32, replicaPages []byte) (PageResult, error) {
	if p == nil {
		return PageResult{}, StatusError{Code: StatusBadState}
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.closed || p.handle == nil {
		return PageResult{}, StatusError{Code: StatusBadState}
	}
	pb := int(p.plan.ResolvedPageBytes)
	if len(replicaPageNos) > 0 {
		needSpan, ok := checkedPageSpanBytes(len(replicaPageNos), pb, pb)
		if !ok || uint64(len(replicaPages)) < needSpan {
			return PageResult{}, StatusError{Code: StatusInvalidSize}
		}
	}
	var wPtr unsafe.Pointer
	if len(wireData) > 0 {
		wPtr = unsafe.Pointer(&wireData[0])
	} else {
		wPtr = emptyFramePtr()
	}
	var pnoPtr *C.uint32_t
	var pgPtr *C.uint8_t
	if len(replicaPageNos) > 0 {
		pnoPtr = (*C.uint32_t)(unsafe.Pointer(&replicaPageNos[0]))
		pgPtr = (*C.uint8_t)(unsafe.Pointer(&replicaPages[0]))
	}
	if p.boundScratch != nil {
		p.boundScratch.execMu.Lock()
		defer p.boundScratch.execMu.Unlock()
	}
	rc := C.ocelot_go_page_apply(
		p.handle,
		wPtr,
		C.size_t(len(wireData)),
		pnoPtr,
		pgPtr,
		C.size_t(len(replicaPageNos)),
		C.size_t(pb),
		&p.cs.res,
	)
	runtime.KeepAlive(wireData)
	runtime.KeepAlive(replicaPageNos)
	runtime.KeepAlive(replicaPages)
	if err := checkStatus(rc); err != nil {
		return PageResult{}, err
	}

	decodeSlice := func(ptr *C.ocelot_page_action_t, n C.size_t) []PageAction {
		cnt, err := checkedSizeToInt(n)
		if err != nil || cnt == 0 || ptr == nil {
			return nil
		}
		raw := unsafe.Slice(ptr, cnt)
		out := make([]PageAction, cnt)
		for i, a := range raw {
			op := PageActionOp(a.op)
			var healed []byte
			if op == PageOpHealed && uint32(a.healed_offset) != 0xFFFFFFFF && p.cs.res.healed_pages != nil {
				hPtr := unsafe.Add(unsafe.Pointer(p.cs.res.healed_pages), int(a.healed_offset))
				healed = C.GoBytes(hPtr, C.int(pb))
			}
			var dig [16]byte
			C.memcpy(unsafe.Pointer(&dig[0]), unsafe.Pointer(&a.target_digest128[0]), 16)
			out[i] = PageAction{
				PageNo:          uint32(a.page_no),
				Op:              op,
				DirtySubblocks:  uint8(a.dirty_subblocks),
				CollisionHealed: uint8(a.collision_healed),
				HealedPage:      healed,
				TargetDigest128: dig,
			}
		}
		return out
	}

	hc, _ := checkedSizeToInt(p.cs.res.healed_count)
	dc, _ := checkedSizeToInt(p.cs.res.deleted_count)
	return PageResult{
		Actions:        decodeSlice(p.cs.res.actions, p.cs.res.action_count),
		HealedCount:    hc,
		DeletedCount:   dc,
		NeedsFullFetch: decodeSlice(p.cs.res.needs_full_fetch, p.cs.res.needs_full_fetch_count),
	}, nil
}

func (p *PageSync) Close() {
	if p == nil {
		return
	}
	p.mu.Lock()
	if p.closed {
		p.mu.Unlock()
		return
	}
	p.closed = true
	p.handle = nil
	a := p.arena
	p.arena = nil
	cs := p.cs
	p.cs = nil
	bs := p.boundScratch
	p.boundScratch = nil
	scr := p.scratch
	owns := p.ownsScratch
	p.scratch = nil
	p.ownsScratch = false
	p.mu.Unlock()
	if a != nil {
		C.ocelot_go_free_aligned(a)
	}
	if cs != nil {
		C.ocelot_go_page_cscratch_free(cs)
	}
	if bs != nil {
		bs.release()
	}
	if owns && scr != nil {
		scr.Close()
	}
}
