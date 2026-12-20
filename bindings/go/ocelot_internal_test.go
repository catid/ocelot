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
	cfg := NewStreamConfig(StreamProfilePair3_21B, 8, 2048, 512, 512)
	cfg.Flags = StreamFlagPinSketchD32 | StreamFlagPRFAES128MMO
	cfg.SessionID[0] = 0x33

	enc, err := NewStreamEncoder(cfg)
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
	ref, err := NewStreamEncoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ref.Close()
	allKeys := append(append([]byte{}, oneKey...), moreKeys...)
	if err := ref.IngestBatch(allKeys); err != nil {
		t.Fatal(err)
	}
	capBytes, err := StreamFrameBytesBound(cfg.Profile, cfg.Flags, 0, StreamPacket0Cells)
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
// inside NewStreamMtScratch and performs 0 pthread spawns and 0 Go allocations across
// steady-state repeated MT ingest calls.
func TestMtPersistentWorkerPoolReuseAndZeroAllocs(t *testing.T) {
	cfg := NewStreamConfig(StreamProfilePair3_21B, 8, 0, 256, 128)
	cfg.Flags = StreamFlagPinSketchD32 | StreamFlagPRFAES128MMO
	cfg.SessionID[0] = 0x5A

	enc, err := NewStreamEncoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()

	scratch, err := NewStreamMtScratch(cfg, 4)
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
	ref, err := NewStreamEncoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ref.Close()
	if err := ref.IngestBatch(keys); err != nil {
		t.Fatal(err)
	}
	capBytes, err := StreamFrameBytesBound(cfg.Profile, cfg.Flags, 0, StreamPacket0Cells)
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
	// Zero handle returns OCELOT_SYNC_LOOKUP_ERROR without panic.
	if got := callSyncTrampolineForTest(0, 42); got != SyncLookupError {
		t.Fatalf("handle 0 returned %d, want %d", got, SyncLookupError)
	}
	// Retired nonzero cgo.Handle triggers panic inside cgo.Handle.Value(), which MUST be caught at trampoline entry!
	h := cgo.NewHandle(12345)
	h.Delete()
	if got := callSyncTrampolineForTest(uintptr(h), 42); got != SyncLookupError {
		t.Fatalf("deleted handle returned %d, want %d", got, SyncLookupError)
	}
	// Valid cgo.Handle holding wrong type returns OCELOT_SYNC_LOOKUP_ERROR cleanly.
	hWrong := cgo.NewHandle("wrong_type")
	defer hWrong.Delete()
	if got := callSyncTrampolineForTest(uintptr(hWrong), 42); got != SyncLookupError {
		t.Fatalf("wrong-type handle returned %d, want %d", got, SyncLookupError)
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

func TestZeroAllocsDecoderAndSyncEncoderMT(t *testing.T) {
	// 1. Stateless StreamDecoder MT: genuine >= 131,072-key parallel dispatch + explicit scratch
	cfg := NewStreamConfig(StreamProfilePair3_21B, 8, 0, 256, 128)
	cfg.Flags = StreamFlagPinSketchD32 | StreamFlagPRFAES128MMO
	cfg.SessionID[0] = 0x71

	dec, err := NewStreamDecoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer dec.Close()

	decScr, err := NewStreamDecoderMtScratch(cfg, 4)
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

	// Preserve 512-key shortcut 0-alloc measurement AND measure genuine 131,072-key parallel dispatch!
	allocDecShortcut := testing.AllocsPerRun(10, func() {
		if err := dec.IngestLocalBatchMTWithScratch(smallKeys, 4, decScr); err != nil {
			panic(err)
		}
	})
	if allocDecShortcut != 0 {
		t.Fatalf("expected 0 Go allocs/run for shortcut StreamDecoder.IngestLocalBatchMTWithScratch, got %v", allocDecShortcut)
	}

	_, decScrCreated0, decScrDisp0 := decScr.state.poolStats()
	allocDecWithScratch := testing.AllocsPerRun(4, func() {
		if err := dec.IngestLocalBatchMTWithScratch(bigKeys, 4, decScr); err != nil {
			panic(err)
		}
	})
	_, decScrCreated1, decScrDisp1 := decScr.state.poolStats()
	if allocDecWithScratch != 0 || decScrCreated1 != decScrCreated0 || decScrDisp1 < decScrDisp0+4 {
		t.Fatalf("explicit 131k StreamDecoder MT: allocs=%v created %d->%d disp %d->%d",
			allocDecWithScratch, decScrCreated0, decScrCreated1, decScrDisp0, decScrDisp1)
	}

	allocDecCached := testing.AllocsPerRun(4, func() {
		if err := dec.IngestLocalBatchMT(bigKeys, 4); err != nil {
			panic(err)
		}
	})
	_, decCreated1, decDisp1 := dec.state.mtScratch.state.poolStats()
	if allocDecCached != 0 || decCreated1 != decCreated0 || decDisp1 < decDisp0+4 {
		t.Fatalf("cached 131k StreamDecoder MT: allocs=%v created %d->%d disp %d->%d",
			allocDecCached, decCreated0, decCreated1, decDisp0, decDisp1)
	}

	// Verify exact serial vs parallel directional reconciliation parity on 131,072 keys (R4-P2-09)
	{
		enc131, err := NewStreamEncoder(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer enc131.Close()
		remOnly := makeTestKeys(3, 0x77770001)
		locOnly := makeTestKeys(2, 0x88880001)
		if err := enc131.IngestBatchMT(bigKeys, 4); err != nil {
			t.Fatal(err)
		}
		if err := enc131.IngestBatch(remOnly); err != nil {
			t.Fatal(err)
		}
		bound, err := StreamFrameBytesBound(cfg.Profile, cfg.Flags, 0, cfg.MaxCells)
		if err != nil {
			t.Fatal(err)
		}
		frmBuf := make([]byte, bound)
		nFrm, err := enc131.EmitCells(0, cfg.MaxCells, frmBuf)
		if err != nil {
			t.Fatal(err)
		}
		frm := frmBuf[:nFrm]
		dec1T, err := NewStreamDecoder(cfg)
		if err != nil {
			t.Fatal(err)
		}
		defer dec1T.Close()
		if err := dec1T.IngestLocalBatch(bigKeys); err != nil {
			t.Fatal(err)
		}
		if err := dec1T.IngestLocalBatch(locOnly); err != nil {
			t.Fatal(err)
		}
		if err := dec1T.IngestRemoteFrame(frm); err != nil {
			t.Fatal(err)
		}
		if p, err := dec1T.PeelAll(); err != nil || p != ProgressSolved {
			t.Fatalf("1T PeelAll=(%v,%v)", p, err)
		}
		rem1T, loc1T, err := dec1T.ExtractDiff()
		if err != nil {
			t.Fatal(err)
		}
		for _, useExplicit := range []bool{false, true} {
			if err := dec.Reset(cfg, false); err != nil {
				t.Fatal(err)
			}
			if useExplicit {
				if err := dec.IngestLocalBatchMTWithScratch(bigKeys, 4, decScr); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := dec.IngestLocalBatchMT(bigKeys, 4); err != nil {
					t.Fatal(err)
				}
			}
			if err := dec.IngestLocalBatch(locOnly); err != nil {
				t.Fatal(err)
			}
			if err := dec.IngestRemoteFrame(frm); err != nil {
				t.Fatal(err)
			}
			if p, err := dec.PeelAll(); err != nil || p != ProgressSolved {
				t.Fatalf("MT(explicit=%v) PeelAll=(%v,%v)", useExplicit, p, err)
			}
			remMT, locMT, err := dec.ExtractDiff()
			if err != nil {
				t.Fatal(err)
			}
			if string(remMT) != string(rem1T) || string(locMT) != string(loc1T) {
				t.Fatalf("131k StreamDecoder 1T vs MT(explicit=%v) directional diff mismatch", useExplicit)
			}
		}
	}

	// 2. SyncEncoder MT: explicit scratch + cached genuine parallel dispatch (131,072-key workload) + 1-key shortcut
	syncCfg := SyncConfig{
		Profile:   SyncProfileIndexed46,
		KeyBytes:  8,
		MaxDiff:   64,
		SessionID: [16]byte{0x91, 0x92},
	}
	syncEnc, err := NewSyncEncoder(syncCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer syncEnc.Close()

	syncScr, err := NewSyncMtScratch(syncCfg, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer syncScr.Close()

	syncParKeys := makeTestKeys(131072, 0x50000001)

	// Warm Sync cached scratch & mtNeedLocked cache on genuine 131,072-key parallel batch
	if err := syncEnc.IngestBatchMT(syncParKeys, 4); err != nil {
		t.Fatal(err)
	}
	if err := syncEnc.IngestBatchMTWithScratch(syncParKeys, 4, syncScr); err != nil {
		t.Fatal(err)
	}

	allocSyncShortcut := testing.AllocsPerRun(10, func() {
		if err := syncEnc.IngestBatchMTWithScratch(smallKeys[:8], 4, syncScr); err != nil {
			panic(err)
		}
	})
	if allocSyncShortcut != 0 {
		t.Fatalf("expected 0 Go allocs/run for shortcut SyncEncoder.IngestBatchMTWithScratch, got %v", allocSyncShortcut)
	}

	_, syncScrCreated0, syncScrDisp0 := syncScr.state.poolStats()
	allocSyncWithScratch := testing.AllocsPerRun(6, func() {
		if err := syncEnc.IngestBatchMTWithScratch(syncParKeys, 4, syncScr); err != nil {
			panic(err)
		}
	})
	_, syncScrCreated1, syncScrDisp1 := syncScr.state.poolStats()
	if allocSyncWithScratch != 0 || syncScrCreated1 != syncScrCreated0 || syncScrDisp1 < syncScrDisp0+6 {
		t.Fatalf("explicit 131k SyncEncoder MT: allocs=%v created %d->%d disp %d->%d",
			allocSyncWithScratch, syncScrCreated0, syncScrCreated1, syncScrDisp0, syncScrDisp1)
	}

	_, syncCachedCreated0, syncCachedDisp0 := syncEnc.state.mtScratch.state.poolStats()
	allocSyncCached := testing.AllocsPerRun(6, func() {
		if err := syncEnc.IngestBatchMT(syncParKeys, 4); err != nil {
			panic(err)
		}
	})
	_, syncCachedCreated1, syncCachedDisp1 := syncEnc.state.mtScratch.state.poolStats()
	if allocSyncCached != 0 || syncCachedCreated1 != syncCachedCreated0 || syncCachedDisp1 < syncCachedDisp0+6 {
		t.Fatalf("cached 131k SyncEncoder MT: allocs=%v created %d->%d disp %d->%d",
			allocSyncCached, syncCachedCreated0, syncCachedCreated1, syncCachedDisp0, syncCachedDisp1)
	}

	// Verify exact serial vs parallel Sync directional reconciliation parity on 131,072 keys (R4-P2-09, R6-Nit-06)
	{
		syncRemExtra := makeTestKeys(4, 0x99990001)
		syncLocExtra := makeTestKeys(3, 0xAAAA0001)
		syncEnc1T, err := NewSyncEncoder(syncCfg)
		if err != nil {
			t.Fatal(err)
		}
		defer syncEnc1T.Close()
		if err := syncEnc1T.IngestBatch(syncParKeys); err != nil {
			t.Fatal(err)
		}
		if err := syncEnc1T.IngestBatch(syncRemExtra); err != nil {
			t.Fatal(err)
		}
		f1T, err := syncEnc1T.EmitFlight1(SyncTierAuto)
		if err != nil {
			t.Fatal(err)
		}
		syncDecCfg := syncCfg
		syncDecCfg.MaxKeys = 262144
		syncDec1T, err := NewSyncDecoder(syncDecCfg)
		if err != nil {
			t.Fatal(err)
		}
		defer syncDec1T.Close()
		if err := syncDec1T.IngestLocalBatch(syncParKeys); err != nil {
			t.Fatal(err)
		}
		if err := syncDec1T.IngestLocalBatch(syncLocExtra); err != nil {
			t.Fatal(err)
		}
		if req, err := syncDec1T.ProcessFrame(f1T); err != nil || req != nil {
			t.Fatalf("sync 1T ProcessFrame: req=%v err=%v", req, err)
		}
		syncRem1T, syncLoc1T, err := syncDec1T.ExtractDiff()
		if err != nil {
			t.Fatal(err)
		}
		for _, useExplicit := range []bool{false, true} {
			if err := syncEnc.Reset(nil); err != nil {
				t.Fatal(err)
			}
			if useExplicit {
				if err := syncEnc.IngestBatchMTWithScratch(syncParKeys, 4, syncScr); err != nil {
					t.Fatal(err)
				}
			} else {
				if err := syncEnc.IngestBatchMT(syncParKeys, 4); err != nil {
					t.Fatal(err)
				}
			}
			if err := syncEnc.IngestBatch(syncRemExtra); err != nil {
				t.Fatal(err)
			}
			fMT, err := syncEnc.EmitFlight1(SyncTierAuto)
			if err != nil {
				t.Fatal(err)
			}
			if string(fMT) != string(f1T) {
				t.Fatalf("131k SyncEncoder 1T vs MT(explicit=%v) frame mismatch", useExplicit)
			}
			syncDecMT, err := NewSyncDecoder(syncDecCfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := syncDecMT.IngestLocalBatch(syncParKeys); err != nil {
				syncDecMT.Close()
				t.Fatal(err)
			}
			if err := syncDecMT.IngestLocalBatch(syncLocExtra); err != nil {
				syncDecMT.Close()
				t.Fatal(err)
			}
			if req, err := syncDecMT.ProcessFrame(fMT); err != nil || req != nil {
				syncDecMT.Close()
				t.Fatalf("sync MT ProcessFrame: req=%v err=%v", req, err)
			}
			syncRemMT, syncLocMT, err := syncDecMT.ExtractDiff()
			syncDecMT.Close()
			if err != nil {
				t.Fatal(err)
			}
			if string(syncRemMT) != string(syncRem1T) || string(syncLocMT) != string(syncLoc1T) {
				t.Fatalf("131k Sync 1T vs MT(explicit=%v) directional diff mismatch", useExplicit)
			}
		}
	}
	t.Logf("ZERO_ALLOC_MT_RECEIPT: dec_explicit=%.1f(disp+%d) dec_cached=%.1f(disp+%d) sync_explicit=%.1f(disp+%d) sync_cached=%.1f(disp+%d) shortcuts=(%.1f,%.1f)",
		allocDecWithScratch, decScrDisp1-decScrDisp0, allocDecCached, decDisp1-decDisp0,
		allocSyncWithScratch, syncScrDisp1-syncScrDisp0, allocSyncCached, syncCachedDisp1-syncCachedDisp0,
		allocDecShortcut, allocSyncShortcut)
}

func TestR3P110PanicNilUnderGodebugPanicNil1(t *testing.T) {
	if os.Getenv("OCELOT_TEST_PANICNIL_SUBPROC") == "1" {
		cfg := SyncConfig{
			Profile:   SyncProfileLookup32,
			KeyBytes:  32,
			MaxKeys:   0,
			MaxDiff:   16,
			SessionID: [16]byte{0x44, 0x55},
		}
		enc, err := NewSyncEncoder(cfg)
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
		f1, err := enc.EmitFlight1(SyncTierAuto)
		if err != nil {
			t.Fatal(err)
		}

		dec, err := NewSyncDecoder(cfg)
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
	idxCfg := NewStreamConfig(StreamProfilePair3_21B, 8, 64, 128, 32)
	idxDec, err := NewStreamDecoder(idxCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer idxDec.Close()

	stCfg := NewStreamConfig(StreamProfilePair3_21B, 8, 0, 128, 32)
	scr2, err := NewStreamDecoderMtScratch(stCfg, 2)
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
	// and rejects 0/1 keys with numThreads=8 > scr2.maxThreads=2 (matching StreamEncoder & SyncEncoder WithScratch contract).
	stDec, err := NewStreamDecoder(stCfg)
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
	// R5-P2-12: Large-byte 2-worker scratch MUST still reject 4 requested threads when count >= 4!
	bigCellCfg := stCfg
	bigCellCfg.MaxCells = 2048
	scrBig2, err := NewStreamDecoderMtScratch(bigCellCfg, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer scrBig2.Close()
	assertGoStatus(t, stDec.IngestLocalBatchMTWithScratch(makeTestKeys(8, 0x9ABC), 4, scrBig2), StatusBufferTooSmall)
	assertGoStatus(t, stDec.IngestLocalBatchMT(k2, 0), StatusInvalidSize)

	// SyncEncoder thread boundary matrix {0, 1, 1024, 1025} x {0, 1, 2} keys
	syncCfg := SyncConfig{Profile: SyncProfileIndexed46, KeyBytes: 8, MaxDiff: 32}
	syncEnc, err := NewSyncEncoder(syncCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer syncEnc.Close()
	syncScr2, err := NewSyncMtScratch(syncCfg, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer syncScr2.Close()

	for _, kc := range []int{0, 1, 2} {
		slice := k2[:kc*8]
		assertGoStatus(t, syncEnc.IngestBatchMT(slice, 0), StatusInvalidSize)
		assertGoStatus(t, syncEnc.IngestBatchMT(slice, 1025), StatusInvalidSize)
		assertGoStatus(t, syncEnc.IngestBatchMTWithScratch(slice, 0, syncScr2), StatusInvalidSize)
		assertGoStatus(t, syncEnc.IngestBatchMTWithScratch(slice, 1025, syncScr2), StatusInvalidSize)
		if err := syncEnc.IngestBatchMT(slice, 1); err != nil {
			t.Fatalf("Sync IngestBatchMT(kc=%d, 1T) failed: %v", kc, err)
		}
		if err := syncEnc.IngestBatchMT(slice, 1024); err != nil {
			t.Fatalf("Sync IngestBatchMT(kc=%d, 1024T) failed: %v", kc, err)
		}
	}
	// 2 keys with numThreads=1024 on 2-thread scratch succeeds (reqThreads=2), while 0/1 keys checks numThreads=1024 > 2
	if err := syncEnc.IngestBatchMTWithScratch(k2, 1024, syncScr2); err != nil {
		t.Fatalf("Sync 2-key 1024T on 2T scratch failed: %v", err)
	}
	assertGoStatus(t, syncEnc.IngestBatchMTWithScratch(k2[:8], 1024, syncScr2), StatusBufferTooSmall)

	// Closed state takes precedence over invalid args
	syncEnc.Close()
	assertGoStatus(t, syncEnc.IngestBatchMT(k2[:1], 0), StatusBadState)
}

func TestSelfCapturingSyncDecoderFinalizes(t *testing.T) {
	var finalized atomic.Bool
	func() {
		cfg := SyncConfig{
			Profile:   SyncProfileLookup32,
			KeyBytes:  32,
			MaxKeys:   0,
			MaxDiff:   16,
			SessionID: [16]byte{0xAA, 0xBB},
		}
		dec, err := NewSyncDecoder(cfg)
		if err != nil {
			t.Fatal(err)
		}
		dec.state.testFinHook = func() {
			finalized.Store(true)
		}
		// Install a lookup closure that captures dec (*SyncDecoder), then drop dec without Close()!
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
		t.Fatalf("self-capturing abandoned SyncDecoder failed to run arena finalizer (GC cycle!)")
	}
}

func TestR3P220RetainedHandlesCleanedOnClose(t *testing.T) {
	cfg := SyncConfig{Profile: SyncProfileLookup32, KeyBytes: 32, MaxKeys: 0, MaxDiff: 16}
	dec, err := NewSyncDecoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	h := cgo.NewHandle(&syncLookupOp{})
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
		t.Fatalf("retained cgo.Handle was not deleted during SyncDecoder.Close()")
	}

	// R4-P2-12: Exercise ACTUAL ProcessFrame deregistration failure via syncDeregLookupHook!
	encF, err := NewSyncEncoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer encF.Close()
	var k32 [32]byte
	k32[0] = 0x5A
	if err := encF.IngestBatch(k32[:]); err != nil {
		t.Fatal(err)
	}
	f1, err := encF.EmitFlight1(SyncTierAuto)
	if err != nil {
		t.Fatal(err)
	}

	decF, err := NewSyncDecoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := decF.SetLookup(func(uint64) [][]byte { return nil }); err != nil {
		decF.Close()
		t.Fatal(err)
	}

	origHook := syncDeregLookupHook
	syncDeregLookupHook = func(_ *syncDecoderState) int32 {
		return StatusBadState
	}
	_, procErr := decF.ProcessFrame(f1)
	syncDeregLookupHook = origHook

	se, ok := procErr.(StatusError)
	if !ok || se.Code != StatusBadState {
		decF.Close()
		t.Fatalf("expected StatusBadState on deregistration failure, got %v", procErr)
	}
	decF.state.mu.Lock()
	if !decF.state.poisoned || len(decF.state.retainedHandles) != 1 {
		nRet := len(decF.state.retainedHandles)
		decF.state.mu.Unlock()
		decF.Close()
		t.Fatalf("expected poisoned=true and 1 retained cgo.Handle, got poisoned=%v retained=%d", decF.state.poisoned, nRet)
	}
	retH := decF.state.retainedHandles[0]
	retOp, _ := retH.Value().(*syncLookupOp)
	decF.state.mu.Unlock()
	if retOp == nil || retOp.fn != nil || retOp.st != nil {
		decF.Close()
		t.Fatalf("retained syncLookupOp failed to sever fn/st references: %+v", retOp)
	}
	if _, _, errDC := decF.DiffCounts(); errDC == nil {
		decF.Close()
		t.Fatalf("expected DiffCounts rejection after deregistration failure")
	}
	if _, _, errED := decF.ExtractDiff(); errED == nil {
		decF.Close()
		t.Fatalf("expected ExtractDiff rejection after deregistration failure")
	}
	_ = origHook(decF.state)
	decF.Close()
	retDeleted := false
	func() {
		defer func() {
			if recover() != nil {
				retDeleted = true
			}
		}()
		_ = retH.Value()
	}()
	if !retDeleted {
		retH.Delete()
		t.Fatalf("actual deregistration-failed cgo.Handle was not deleted by Close()")
	}
}
