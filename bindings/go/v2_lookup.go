package ocelot

/*
#include <stdint.h>
*/
import "C"

import (
	"runtime/cgo"
	"unsafe"
)

// V2LookupFunc returns local 32-byte keys matching the leading 64-bit little-endian word h0.
type V2LookupFunc func(h0 uint64) [][]byte

//export ocelotGoV2LookupTrampoline
func ocelotGoV2LookupTrampoline(handleID C.uintptr_t, h0 C.uint64_t, outKeys32 unsafe.Pointer, maxMatches C.uint32_t) C.uint32_t {
	if handleID == 0 {
		return 0
	}
	fn, ok := cgo.Handle(handleID).Value().(V2LookupFunc)
	if !ok || fn == nil {
		return 0
	}
	matches := fn(uint64(h0))
	if len(matches) == 0 || outKeys32 == nil || maxMatches == 0 {
		return C.uint32_t(len(matches))
	}
	capOut := int(maxMatches)
	dst := unsafe.Slice((*byte)(outKeys32), capOut*32)
	var written uint32
	for _, k := range matches {
		if len(k) != 32 {
			continue
		}
		if int(written) < capOut {
			copy(dst[int(written)*32:(int(written)+1)*32], k)
		}
		written++
	}
	return C.uint32_t(written)
}
