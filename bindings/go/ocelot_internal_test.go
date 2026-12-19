package ocelot

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"os/exec"
	"runtime"
	"runtime/cgo"
	"sync/atomic"
	"testing"
	"time"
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

func assertGoStatus(t *testing.T, err error, want int32) {
	t.Helper()
	var se StatusError
	if !errors.As(err, &se) {
		t.Fatalf("expected StatusError(%d), got %v", want, err)
	}
	if se.Code != want {
		t.Fatalf("expected StatusError(%d), got StatusError(%d)", want, se.Code)
	}
}

func TestR3P005ZeroAllocsDecoderAndV2EncoderMT(t *testing.T) {
	// 1. Stateless v1 Decoder MT: genuine >= 131,072-key parallel dispatch + explicit scratch
	cfg := NewConfig(ProfilePair3_21B, 8, 0, 256, 128)
	cfg.Flags = FlagPinSketchD32 | FlagPRFAES128MMO
	cfg.SessionID[0] = 0x71

	dec, err := NewDecoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer dec.Close()

	decScr, err := NewDecoderMtScratch(cfg, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer decScr.Close()

	smallKeys := makeTestKeys(512, 0x30000001)
	bigKeys := makeTestKeys(131072, 0x40000001)

	// Warm cached scratch via genuine 131,072-key parallel dispatch
	if err := dec.IngestLocalBatchMT(bigKeys, 4); err != nil {
		t.Fatal(err)
	}
	if dec.state.mtScratch == nil {
		t.Fatalf("expected cached mtScratch allocated on >= 131072 keys")
	}
	_, decCreated0, decDisp0 := dec.state.mtScratch.state.poolStats()
	if decDisp0 < 1 {
		t.Fatalf("expected >= 1 parallel dispatch on 131072 keys, got %d", decDisp0)
	}

	allocDecWithScratch := testing.AllocsPerRun(10, func() {
		if err := dec.IngestLocalBatchMTWithScratch(smallKeys, 4, decScr); err != nil {
			panic(err)
		}
	})
	if allocDecWithScratch != 0 {
		t.Fatalf("expected 0 Go allocs/run for Decoder.IngestLocalBatchMTWithScratch, got %v", allocDecWithScratch)
	}

	allocDecCached := testing.AllocsPerRun(5, func() {
		if err := dec.IngestLocalBatchMT(bigKeys, 4); err != nil {
			panic(err)
		}
	})
	if allocDecCached != 0 {
		t.Fatalf("expected 0 Go allocs/run for parallel 131k Decoder.IngestLocalBatchMT, got %v", allocDecCached)
	}
	_, decCreated1, decDisp1 := dec.state.mtScratch.state.poolStats()
	if decCreated1 != decCreated0 || decDisp1 <= decDisp0 {
		t.Fatalf("unexpected Decoder MT pool stats: created %d->%d disp %d->%d", decCreated0, decCreated1, decDisp0, decDisp1)
	}

	// 2. V2Encoder MT: explicit scratch + cached parallel dispatch
	v2Cfg := V2Config{
		Profile:   V2ProfileT3Indexed46,
		KeyBytes:  8,
		MaxDiff:   64,
		SessionID: [16]byte{0x91, 0x92},
	}
	v2Enc, err := NewV2Encoder(v2Cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer v2Enc.Close()

	v2Scr, err := NewV2MtScratch(v2Cfg, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer v2Scr.Close()

	// Warm V2 cached scratch & mtNeedLocked cache
	if err := v2Enc.IngestBatchMT(smallKeys, 4); err != nil {
		t.Fatal(err)
	}
	if err := v2Enc.IngestBatchMTWithScratch(smallKeys, 4, v2Scr); err != nil {
		t.Fatal(err)
	}

	allocV2WithScratch := testing.AllocsPerRun(10, func() {
		if err := v2Enc.IngestBatchMTWithScratch(smallKeys, 4, v2Scr); err != nil {
			panic(err)
		}
	})
	if allocV2WithScratch != 0 {
		t.Fatalf("expected 0 Go allocs/run for V2Encoder.IngestBatchMTWithScratch, got %v", allocV2WithScratch)
	}

	allocV2Cached := testing.AllocsPerRun(10, func() {
		if err := v2Enc.IngestBatchMT(smallKeys, 4); err != nil {
			panic(err)
		}
	})
	if allocV2Cached != 0 {
		t.Fatalf("expected 0 Go allocs/run for V2Encoder.IngestBatchMT, got %v", allocV2Cached)
	}
}

func TestR3P110PanicNilUnderGodebugPanicNil1(t *testing.T) {
	if os.Getenv("OCELOT_TEST_PANICNIL_SUBPROC") == "1" {
		cfg := V2Config{
			Profile:   V2ProfileT5CLookup32,
			KeyBytes:  32,
			MaxKeys:   0,
			MaxDiff:   16,
			SessionID: [16]byte{0x44, 0x55},
		}
		enc, err := NewV2Encoder(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer enc.Close()
		var remKey [32]byte
		binary.LittleEndian.PutUint64(remKey[:8], 0xCAFE123456789ABC)
		remKey[8] = 1
		if err := enc.IngestBatch(remKey[:]); err != nil {
			t.Fatal(err)
		}
		f1, err := enc.EmitFlight1(V2TierAuto)
		if err != nil {
			t.Fatal(err)
		}

		dec, err := NewV2Decoder(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer dec.Close()
		if err := dec.SetLookup(func(uint64) [][]byte {
			var nilAny any
			panic(nilAny)
		}); err != nil {
			t.Fatal(err)
		}

		caught := false
		func() {
			defer func() {
				_ = recover()
				caught = true
			}()
			_, err := dec.ProcessFrame(f1)
			t.Fatalf("ProcessFrame returned normally instead of re-panicking panic(nil): err=%v", err)
		}()
		if !caught {
			t.Fatalf("expected ProcessFrame to re-panic")
		}
		_, _, errCnt := dec.DiffCounts()
		assertGoStatus(t, errCnt, StatusBadState)
		_, _, errExt := dec.ExtractDiff()
		assertGoStatus(t, errExt, StatusBadState)
		return
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestR3P110PanicNilUnderGodebugPanicNil1$", "-test.v")
	cmd.Env = append(os.Environ(), "GODEBUG=panicnil=1", "OCELOT_TEST_PANICNIL_SUBPROC=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("GODEBUG=panicnil=1 subprocess failed: %v\n%s", err, string(out))
	}
}

func TestR3P214AndP217ValidationAndBoundaryMatrix(t *testing.T) {
	// Non-stateless (MaxKeys != 0) MUST return StatusInvalidInput across both MT variants and numThreads=1
	idxCfg := NewConfig(ProfilePair3_21B, 8, 64, 128, 32)
	idxDec, err := NewDecoder(idxCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer idxDec.Close()

	stCfg := NewConfig(ProfilePair3_21B, 8, 0, 128, 32)
	scr2, err := NewDecoderMtScratch(stCfg, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer scr2.Close()

	k2 := makeTestKeys(2, 0x1234)
	for _, nt := range []uint32{1, 2, 4} {
		assertGoStatus(t, idxDec.IngestLocalBatchMT(k2, nt), StatusInvalidInput)
		assertGoStatus(t, idxDec.IngestLocalBatchMTWithScratch(k2, nt, scr2), StatusInvalidInput)
	}

	// Effective-thread scratch check: 2-thread scratch succeeds on 2 keys with numThreads=8 (reqThreads=2),
	// and rejects 0/1 keys with numThreads=8 > scr2.maxThreads=2 (matching Encoder & V2Encoder WithScratch contract).
	stDec, err := NewDecoder(stCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer stDec.Close()
	if err := stDec.IngestLocalBatchMTWithScratch(k2, 8, scr2); err != nil {
		t.Fatalf("2-key 8-thread with 2-thread scratch should succeed (reqThreads=2), got %v", err)
	}
	assertGoStatus(t, stDec.IngestLocalBatchMTWithScratch(k2[:8], 8, scr2), StatusBufferTooSmall)
	// 4 keys with numThreads=4 exceeds 2-thread scratch -> BufferTooSmall
	k4 := makeTestKeys(4, 0x5678)
	assertGoStatus(t, stDec.IngestLocalBatchMTWithScratch(k4, 4, scr2), StatusBufferTooSmall)
	assertGoStatus(t, stDec.IngestLocalBatchMT(k2, 0), StatusInvalidSize)

	// V2Encoder thread boundary matrix {0, 1, 1024, 1025} x {0, 1, 2} keys
	v2Cfg := V2Config{Profile: V2ProfileT3Indexed46, KeyBytes: 8, MaxDiff: 32}
	v2Enc, err := NewV2Encoder(v2Cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer v2Enc.Close()
	v2Scr2, err := NewV2MtScratch(v2Cfg, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer v2Scr2.Close()

	for _, kc := range []int{0, 1, 2} {
		slice := k2[:kc*8]
		assertGoStatus(t, v2Enc.IngestBatchMT(slice, 0), StatusInvalidSize)
		assertGoStatus(t, v2Enc.IngestBatchMT(slice, 1025), StatusInvalidSize)
		assertGoStatus(t, v2Enc.IngestBatchMTWithScratch(slice, 0, v2Scr2), StatusInvalidSize)
		assertGoStatus(t, v2Enc.IngestBatchMTWithScratch(slice, 1025, v2Scr2), StatusInvalidSize)
		if err := v2Enc.IngestBatchMT(slice, 1); err != nil {
			t.Fatalf("V2 IngestBatchMT(kc=%d, 1T) failed: %v", kc, err)
		}
		if err := v2Enc.IngestBatchMT(slice, 1024); err != nil {
			t.Fatalf("V2 IngestBatchMT(kc=%d, 1024T) failed: %v", kc, err)
		}
	}
	// 2 keys with numThreads=1024 on 2-thread scratch succeeds (reqThreads=2), while 0/1 keys checks numThreads=1024 > 2
	if err := v2Enc.IngestBatchMTWithScratch(k2, 1024, v2Scr2); err != nil {
		t.Fatalf("V2 2-key 1024T on 2T scratch failed: %v", err)
	}
	assertGoStatus(t, v2Enc.IngestBatchMTWithScratch(k2[:8], 1024, v2Scr2), StatusBufferTooSmall)

	// Closed state takes precedence over invalid args
	v2Enc.Close()
	assertGoStatus(t, v2Enc.IngestBatchMT(k2[:1], 0), StatusBadState)
}

func TestR3P219SelfCapturingV2DecoderFinalizes(t *testing.T) {
	var finalized atomic.Bool
	func() {
		cfg := V2Config{
			Profile:   V2ProfileT5CLookup32,
			KeyBytes:  32,
			MaxKeys:   0,
			MaxDiff:   16,
			SessionID: [16]byte{0xAA, 0xBB},
		}
		dec, err := NewV2Decoder(cfg)
		if err != nil {
			t.Fatal(err)
		}
		dec.state.testFinHook = func() {
			finalized.Store(true)
		}
		// Install a lookup closure that captures dec (*V2Decoder), then drop dec without Close()!
		if err := dec.SetLookup(func(h0 uint64) [][]byte {
			if dec == nil || h0 == 0 {
				return nil
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}()

	for i := 0; i < 40 && !finalized.Load(); i++ {
		runtime.GC()
		time.Sleep(2 * time.Millisecond)
	}
	if !finalized.Load() {
		t.Fatalf("self-capturing abandoned V2Decoder failed to run arena finalizer (GC cycle!)")
	}
}

func TestR3P220RetainedHandlesCleanedOnClose(t *testing.T) {
	cfg := V2Config{Profile: V2ProfileT5CLookup32, KeyBytes: 32, MaxKeys: 0, MaxDiff: 16}
	dec, err := NewV2Decoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h := cgo.NewHandle(&v2LookupOp{})
	dec.state.mu.Lock()
	dec.state.retainedHandles = append(dec.state.retainedHandles, h)
	dec.state.mu.Unlock()

	dec.Close()

	// Verify h was deleted by Close() (calling h.Value() must panic)
	deleted := false
	func() {
		defer func() {
			if recover() != nil {
				deleted = true
			}
		}()
		_ = h.Value()
	}()
	if !deleted {
		h.Delete()
		t.Fatalf("retained cgo.Handle was not deleted during V2Decoder.Close()")
	}
}
