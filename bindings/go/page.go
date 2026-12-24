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
	"runtime"
	"sync"
	"unsafe"
)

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
	align, _ := checkedSizeToInt(cs.plan.alignment)
	ws, _ := checkedSizeToInt(cs.plan.workspace_bytes)
	mt, _ := checkedSizeToInt(cs.plan.mt_worker_scratch_bytes)
	scb, _ := checkedSizeToInt(cs.plan.sketch_cell_bytes)
	anc, _ := checkedSizeToInt(cs.plan.anchor_sketch_bytes)
	mp, _ := checkedSizeToInt(cs.plan.max_patch_bytes)
	return PagePlan{
		Alignment:             align,
		WorkspaceBytes:        ws,
		MtWorkerScratchBytes:  mt,
		SketchCellBytes:       scb,
		AnchorSketchBytes:     anc,
		MaxPatchBytes:         mp,
		ResolvedPageBytes:     uint32(cs.plan.resolved_page_bytes),
		ResolvedSubblockBytes: uint32(cs.plan.resolved_subblock_bytes),
		ResolvedCorrectT:      uint32(cs.plan.resolved_correct_t),
		ResolvedMaxCells:      uint32(cs.plan.resolved_max_cells),
		ActiveISA:             ISA(cs.plan.active_isa),
	}, nil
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
	mu     sync.Mutex
	handle *C.ocelot_page_sync_t
	arena  unsafe.Pointer
	cs     *C.ocelot_go_page_cscratch_t
	plan   PagePlan
}

func NewPageSync(cfg PageConfig) (*PageSync, error) {
	plan, err := cfg.Plan(1)
	if err != nil {
		return nil, err
	}
	cs := C.ocelot_go_page_cscratch_new()
	if cs == nil {
		return nil, StatusError{Code: StatusCapacity}
	}
	if err := fillPageConfigC(cs, cfg); err != nil {
		C.ocelot_go_page_cscratch_free(cs)
		return nil, err
	}
	arena := C.ocelot_go_alloc_aligned(C.size_t(WorkspaceAlignmentConst), C.size_t(plan.WorkspaceBytes))
	if arena == nil {
		C.ocelot_go_page_cscratch_free(cs)
		return nil, StatusError{Code: StatusCapacity}
	}
	var h *C.ocelot_page_sync_t
	if err := checkStatus(C.ocelot_page_sync_init(&cs.cfg, arena, C.size_t(plan.WorkspaceBytes), nil, &h)); err != nil {
		C.ocelot_go_free_aligned(arena)
		C.ocelot_go_page_cscratch_free(cs)
		return nil, err
	}
	ps := &PageSync{handle: h, arena: arena, cs: cs, plan: plan}
	runtime.SetFinalizer(ps, (*PageSync).Close)
	return ps, nil
}

func (p *PageSync) Plan() PagePlan { return p.plan }

func (p *PageSync) IngestContiguousPages(pageNos []uint32, pages []byte, pageStride int) error {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.handle == nil {
		return StatusError{Code: StatusBadState}
	}
	if len(pageNos) == 0 {
		return nil
	}
	pb := int(p.plan.ResolvedPageBytes)
	stride := pageStride
	if stride == 0 {
		stride = pb
	}
	if stride < pb || len(pages) < (len(pageNos)-1)*stride+pb {
		return StatusError{Code: StatusInvalidSize}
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
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.handle == nil {
		return nil, StatusError{Code: StatusBadState}
	}
	hdr := 20
	if cellStart == 0 {
		hdr = 48
	}
	capBytes := hdr + int(cellCount)*p.plan.SketchCellBytes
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
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.handle == nil {
		return nil, StatusError{Code: StatusBadState}
	}
	pb := int(p.plan.ResolvedPageBytes)
	if len(primaryPageNos) > 0 && len(primaryPages) < (len(primaryPageNos)-1)*pb+pb {
		return nil, StatusError{Code: StatusInvalidSize}
	}
	totalSketch := 0
	cLens := make([]C.size_t, len(sketchFrames))
	for i, f := range sketchFrames {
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
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.handle == nil {
		return PageResult{}, StatusError{Code: StatusBadState}
	}
	pb := int(p.plan.ResolvedPageBytes)
	if len(replicaPageNos) > 0 && len(replicaPages) < (len(replicaPageNos)-1)*pb+pb {
		return PageResult{}, StatusError{Code: StatusInvalidSize}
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
	p.mu.Lock()
	defer p.mu.Unlock()
	p.handle = nil
	if p.arena != nil {
		C.ocelot_go_free_aligned(p.arena)
		p.arena = nil
	}
	if p.cs != nil {
		C.ocelot_go_page_cscratch_free(p.cs)
		p.cs = nil
	}
}
