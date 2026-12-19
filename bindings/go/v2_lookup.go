package ocelot

/*
#include <ocelot.h>
#include <stdint.h>
*/
import "C"

import (
	"encoding/binary"
	"runtime/cgo"
	"unsafe"
)

// V2LookupFunc returns local 32-byte keys matching the leading 64-bit little-endian word h0.
type V2LookupFunc func(h0 uint64) [][]byte

type v2LookupOp struct {
	st         *v2DecoderState
	fn         V2LookupFunc
	panicked   bool
	panicVal   any
	badCandErr error
}

//export ocelotGoV2LookupTrampoline
func ocelotGoV2LookupTrampoline(handleID C.uintptr_t, h0 C.uint64_t, outKeys32 unsafe.Pointer, maxMatches C.uint32_t) C.uint32_t {
	if handleID == 0 {
		return 0
	}
	op, ok := cgo.Handle(handleID).Value().(*v2LookupOp)
	if !ok || op == nil || op.fn == nil || op.panicked || op.badCandErr != nil {
		return 0
	}
	if op.st != nil {
		op.st.inCallback.Store(true)
		defer op.st.inCallback.Store(false)
	}
	defer func() {
		if r := recover(); r != nil {
			op.panicked = true
			op.panicVal = r
		}
	}()

	targetH0 := uint64(h0)
	matches := op.fn(targetH0)
	if len(matches) == 0 || outKeys32 == nil || maxMatches == 0 {
		return 0
	}
	capOut := int(maxMatches)
	dst := unsafe.Slice((*byte)(outKeys32), capOut*32)
	for i := range dst {
		dst[i] = 0
	}
	seen := make(map[[32]byte]struct{}, len(matches))
	var written uint32
	for _, k := range matches {
		if len(k) != 32 || binary.LittleEndian.Uint64(k[:8]) != targetH0 {
			for i := range dst {
				dst[i] = 0
			}
			op.badCandErr = StatusError{Code: int32(C.OCELOT_INVALID_INPUT)}
			return 0
		}
		var arr [32]byte
		copy(arr[:], k)
		if _, dup := seen[arr]; dup {
			for i := range dst {
				dst[i] = 0
			}
			op.badCandErr = StatusError{Code: int32(C.OCELOT_INVALID_INPUT)}
			return 0
		}
		seen[arr] = struct{}{}
		if int(written) < capOut {
			copy(dst[int(written)*32:(int(written)+1)*32], k)
			written++
		}
	}
	return C.uint32_t(written)
}
