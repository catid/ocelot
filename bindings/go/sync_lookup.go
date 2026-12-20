package ocelot

/*
#include <ocelot.h>
#include <stdint.h>

extern uint64_t ocelot_go_current_os_tid(void);
*/
import "C"

import (
	"encoding/binary"
	"runtime/cgo"
	"unsafe"
)

// SyncLookupFunc returns local 32-byte keys matching the leading 64-bit little-endian word h0.
type SyncLookupFunc func(h0 uint64) [][]byte

type syncLookupOp struct {
	st         *syncDecoderState
	fn         SyncLookupFunc
	panicked   bool
	panicVal   any
	badCandErr error
}

//export ocelotGoSyncLookupTrampoline
func ocelotGoSyncLookupTrampoline(handleID C.uintptr_t, h0 C.uint64_t, outKeys32 unsafe.Pointer, maxMatches C.uint32_t) (ret C.uint32_t) {
	var op *syncLookupOp
	completed := false
	defer func() {
		r := recover()
		if !completed || r != nil {
			if op != nil {
				op.panicked = true
				op.panicVal = r
			}
			ret = C.OCELOT_SYNC_LOOKUP_ERROR
		}
	}()

	if handleID == 0 {
		completed = true
		return C.OCELOT_SYNC_LOOKUP_ERROR
	}
	val := cgo.Handle(handleID).Value()
	var ok bool
	op, ok = val.(*syncLookupOp)
	if !ok || op == nil || op.fn == nil || op.panicked || op.badCandErr != nil {
		completed = true
		return C.OCELOT_SYNC_LOOKUP_ERROR
	}
	if op.st != nil {
		op.st.cbOsTid.Store(uint64(C.ocelot_go_current_os_tid()))
		op.st.inCallback.Store(true)
		defer func() {
			op.st.inCallback.Store(false)
			op.st.cbOsTid.Store(0)
		}()
	}

	targetH0 := uint64(h0)
	matches := op.fn(targetH0)
	if len(matches) == 0 || outKeys32 == nil || maxMatches == 0 {
		completed = true
		return 0
	}
	capOut := int(maxMatches)
	dst := unsafe.Slice((*byte)(outKeys32), capOut*32)
	for i := range dst {
		dst[i] = 0
	}
	limit := capOut
	if limit > 8 {
		limit = 8
	}
	scanCount := len(matches)
	if scanCount > limit {
		scanCount = limit
	}
	var seen [8][32]byte
	var written int
	for idx := 0; idx < scanCount; idx++ {
		k := matches[idx]
		if len(k) != 32 || binary.LittleEndian.Uint64(k[:8]) != targetH0 {
			for i := range dst {
				dst[i] = 0
			}
			op.badCandErr = StatusError{Code: int32(C.OCELOT_BAD_STATE)}
			completed = true
			return C.OCELOT_SYNC_LOOKUP_ERROR
		}
		var arr [32]byte
		copy(arr[:], k)
		for j := 0; j < written; j++ {
			if seen[j] == arr {
				for i := range dst {
					dst[i] = 0
				}
				op.badCandErr = StatusError{Code: int32(C.OCELOT_BAD_STATE)}
				completed = true
				return C.OCELOT_SYNC_LOOKUP_ERROR
			}
		}
		seen[written] = arr
		copy(dst[written*32:(written+1)*32], k)
		written++
	}
	completed = true
	return C.uint32_t(written)
}

func callSyncTrampolineForTest(handleID uintptr, h0 uint64) uint32 {
	var buf [8 * 32]byte
	return uint32(ocelotGoSyncLookupTrampoline(C.uintptr_t(handleID), C.uint64_t(h0), unsafe.Pointer(&buf[0]), 8))
}
