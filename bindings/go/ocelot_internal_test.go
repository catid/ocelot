package ocelot

import (
	"bytes"
	"encoding/binary"
	"runtime/cgo"
	"testing"
)

func makeTestKeys(count int, seed uint64) []byte {
	out := make([]byte, count*8)
	for i := 0; i < count; i++ {
		v := seed + uint64(i)*0x9E3779B97F4A7C15
		binary.LittleEndian.PutUint64(out[i*8:(i+1)*8], v)
	}
	return out
}

// Regression test for P0-11: empty, single-key, and numThreads==1 calls must
// short-circuit BEFORE allocating or reserving any MT scratch or worker threads.
func TestMtShortCircuitZeroScratchAlloc(t *testing.T) {
	cfg := NewConfig(ProfilePair3_21B, 8, 2048, 512, 512)
	cfg.Flags = FlagPinSketchD32 | FlagPRFAES128MMO
	cfg.SessionID[0] = 0x33

	enc, err := NewEncoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()

	// 0 keys with 4 threads -> 0 B MT scratch allocated.
	if err := enc.IngestBatchMT(nil, 4); err != nil {
		t.Fatalf("IngestBatchMT(0 keys, 4T) failed: %v", err)
	}
	if enc.state.mtScratch != nil {
		t.Fatalf("expected 0 B MT scratch after 0-key IngestBatchMT, got non-nil mtScratch")
	}

	// 1 key with 4 threads -> 0 B MT scratch allocated.
	oneKey := makeTestKeys(1, 0xCAFE0001)
	if err := enc.IngestBatchMT(oneKey, 4); err != nil {
		t.Fatalf("IngestBatchMT(1 key, 4T) failed: %v", err)
	}
	if enc.state.mtScratch != nil {
		t.Fatalf("expected 0 B MT scratch after 1-key IngestBatchMT, got non-nil mtScratch")
	}

	// Many keys with 1 thread -> 0 B MT scratch allocated.
	moreKeys := makeTestKeys(32, 0xBEEF0001)
	if err := enc.IngestBatchMT(moreKeys, 1); err != nil {
		t.Fatalf("IngestBatchMT(32 keys, 1T) failed: %v", err)
	}
	if enc.state.mtScratch != nil {
		t.Fatalf("expected 0 B MT scratch after 1-thread IngestBatchMT, got non-nil mtScratch")
	}

	// Verify the short-circuited 33 keys actually ingested cleanly into the sketch.
	ref, err := NewEncoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ref.Close()
	allKeys := append(append([]byte{}, oneKey...), moreKeys...)
	if err := ref.IngestBatch(allKeys); err != nil {
		t.Fatal(err)
	}
	capBytes, err := FrameBytesBound(cfg.Profile, cfg.Flags, 0, Packet0Cells)
	if err != nil {
		t.Fatal(err)
	}
	bufA := make([]byte, capBytes)
	bufB := make([]byte, capBytes)
	nA, err := enc.EmitPacket0(bufA)
	if err != nil {
		t.Fatal(err)
	}
	nB, err := ref.EmitPacket0(bufB)
	if err != nil {
		t.Fatal(err)
	}
	if nA != nB || !bytes.Equal(bufA[:nA], bufB[:nB]) {
		t.Fatalf("short-circuited MT ingest wire output diverged from reference")
	}
}

// Regression test for P0-11: persistent native pthread pool spawns workers once
// inside NewMtScratch and performs 0 pthread spawns and 0 Go allocations across
// steady-state repeated MT ingest calls.
func TestMtPersistentWorkerPoolReuseAndZeroAllocs(t *testing.T) {
	cfg := NewConfig(ProfilePair3_21B, 8, 0, 256, 128)
	cfg.Flags = FlagPinSketchD32 | FlagPRFAES128MMO
	cfg.SessionID[0] = 0x5A

	enc, err := NewEncoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()

	scratch, err := NewMtScratch(cfg, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer scratch.Close()

	nw, created0, disp0 := scratch.state.poolStats()
	if nw != 3 || created0 != 3 || disp0 != 0 {
		t.Fatalf("unexpected initial pool stats: workers=%d created=%d dispatches=%d", nw, created0, disp0)
	}

	keys := makeTestKeys(256, 0x10000001)
	threadSeq := []uint32{4, 2, 3, 4, 2, 4, 3, 4}
	for round := 0; round < 32; round++ {
		if err := enc.Reset(cfg, false); err != nil {
			t.Fatal(err)
		}
		nt := threadSeq[round%len(threadSeq)]
		if err := enc.IngestBatchMTWithScratch(keys, nt, scratch); err != nil {
			t.Fatalf("round %d (%dT) failed: %v", round, nt, err)
		}
	}

	nw1, created1, disp1 := scratch.state.poolStats()
	if nw1 != 3 {
		t.Fatalf("expected 3 persistent workers, got %d", nw1)
	}
	if created1 != created0 {
		t.Fatalf("persistent worker pool spawned extra pthreads on hot path: before=%d after=%d", created0, created1)
	}
	if disp1 != 32 {
		t.Fatalf("expected 32 pool dispatches, got %d", disp1)
	}

	// Verify wire output matches 1T reference after 32nd reused dispatch.
	ref, err := NewEncoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ref.Close()
	if err := ref.IngestBatch(keys); err != nil {
		t.Fatal(err)
	}
	capBytes, err := FrameBytesBound(cfg.Profile, cfg.Flags, 0, Packet0Cells)
	if err != nil {
		t.Fatal(err)
	}
	bufMT := make([]byte, capBytes)
	buf1T := make([]byte, capBytes)
	nMT, err := enc.EmitPacket0(bufMT)
	if err != nil {
		t.Fatal(err)
	}
	n1T, err := ref.EmitPacket0(buf1T)
	if err != nil {
		t.Fatal(err)
	}
	if nMT != n1T || !bytes.Equal(bufMT[:nMT], buf1T[:n1T]) {
		t.Fatalf("persistent MT pool output diverged from 1T reference")
	}

	// Steady-state Go heap allocation floor: 0 allocs/run for IngestBatchMTWithScratch
	// and pre-reserved IngestBatchMT.
	allocsWithScratch := testing.AllocsPerRun(20, func() {
		if err := enc.IngestBatchMTWithScratch(keys, 4, scratch); err != nil {
			panic(err)
		}
	})
	if allocsWithScratch != 0 {
		t.Fatalf("expected 0 Go allocs/run for IngestBatchMTWithScratch, got %v", allocsWithScratch)
	}

	if err := enc.ReserveMtScratch(4); err != nil {
		t.Fatal(err)
	}
	_, cachedCreatedBefore, _ := enc.state.mtScratch.state.poolStats()
	allocsCached := testing.AllocsPerRun(20, func() {
		if err := enc.IngestBatchMT(keys, 4); err != nil {
			panic(err)
		}
	})
	if allocsCached != 0 {
		t.Fatalf("expected 0 Go allocs/run for pre-reserved IngestBatchMT, got %v", allocsCached)
	}
	_, cachedCreatedAfter, cachedDispatches := enc.state.mtScratch.state.poolStats()
	if cachedCreatedAfter != cachedCreatedBefore {
		t.Fatalf("cached MT pool spawned extra pthreads: before=%d after=%d", cachedCreatedBefore, cachedCreatedAfter)
	}
	if cachedDispatches < 20 {
		t.Fatalf("expected >= 20 cached MT dispatches, got %d", cachedDispatches)
	}
}

func TestR2P214TrampolineInvalidHandleRecovery(t *testing.T) {
	// Zero handle returns OCELOT_V2_LOOKUP_ERROR without panic.
	if got := callV2TrampolineForTest(0, 42); got != V2LookupError {
		t.Fatalf("handle 0 returned %d, want %d", got, V2LookupError)
	}
	// Retired nonzero cgo.Handle triggers panic inside cgo.Handle.Value(), which MUST be caught at trampoline entry!
	h := cgo.NewHandle(12345)
	h.Delete()
	if got := callV2TrampolineForTest(uintptr(h), 42); got != V2LookupError {
		t.Fatalf("deleted handle returned %d, want %d", got, V2LookupError)
	}
	// Valid cgo.Handle holding wrong type returns OCELOT_V2_LOOKUP_ERROR cleanly.
	hWrong := cgo.NewHandle("wrong_type")
	defer hWrong.Delete()
	if got := callV2TrampolineForTest(uintptr(hWrong), 42); got != V2LookupError {
		t.Fatalf("wrong-type handle returned %d, want %d", got, V2LookupError)
	}
}
