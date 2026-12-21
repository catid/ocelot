package ocelot

import (
	"bytes"
	"encoding/binary"
	"errors"
	"sort"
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

	// 2. Wave 2 SyncEncoder + SyncDecoder end-to-end 0-alloc/op verification (testing.AllocsPerRun == 0)
	syncCfg := SyncConfig{
		Profile:  SyncProfileGold,
		KeyBytes: 8,
		MaxKeys:  0,
		MaxDiff:  64,
		MTUBytes: 1408,
	}
	syncEnc, err := NewSyncEncoder(syncCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer syncEnc.Close()
	syncDec, err := NewSyncDecoder(syncCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer syncDec.Close()
	syncScr, err := NewSyncBidirectionalMtScratch(syncCfg, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer syncScr.Close()

	syncParKeys := makeTestKeys(16384, 0x50000001)
	syncRemExtra := makeTestKeys(4, 0x99990001)
	syncLocExtra := makeTestKeys(3, 0xAAAA0001)
	frameBuf := make([]byte, 1408)
	outRemBuf := make([]byte, 8*8)
	outLocBuf := make([]byte, 8*8)

	// Warm cached & explicit scratch paths
	if err := syncEnc.IngestBatchMT(syncParKeys, 4); err != nil {
		t.Fatal(err)
	}
	if err := syncEnc.Reset(nil); err != nil {
		t.Fatal(err)
	}
	if err := syncEnc.IngestBatchMTWithScratch(syncParKeys, 4, syncScr); err != nil {
		t.Fatal(err)
	}

	_, syncScrCreated0, syncScrDisp0 := syncScr.state.poolStats()
	allocSyncE2E := testing.AllocsPerRun(5, func() {
		if err := syncEnc.Reset(nil); err != nil {
			panic(err)
		}
		if err := syncDec.Reset(nil); err != nil {
			panic(err)
		}
		if err := syncEnc.IngestBatchMTWithScratch(syncParKeys, 4, syncScr); err != nil {
			panic(err)
		}
		if err := syncEnc.IngestBatch(syncRemExtra); err != nil {
			panic(err)
		}
		if err := syncDec.IngestLocalBatchMTWithScratch(syncParKeys, 4, syncScr); err != nil {
			panic(err)
		}
		if err := syncDec.IngestLocalBatch(syncLocExtra); err != nil {
			panic(err)
		}
		solved := false
		for step := 0; step < 32; step++ {
			n, err := syncEnc.EmitFrameInto(frameBuf)
			if err != nil {
				panic(err)
			}
			if err := syncDec.IngestFrame(frameBuf[:n]); err != nil {
				panic(err)
			}
			prog, err := syncDec.DecodeMTWithScratch(nil, 4, syncScr)
			if err != nil {
				panic(err)
			}
			if prog == ProgressSolved {
				solved = true
				break
			}
		}
		if !solved {
			panic("sync E2E did not solve")
		}
		rn, ln, err := syncDec.DiffCounts()
		if err != nil || rn != 4 || ln != 3 {
			panic("unexpected DiffCounts")
		}
		if err := syncDec.ExtractDiffInto(outRemBuf[:rn*8], outLocBuf[:ln*8]); err != nil {
			panic(err)
		}
	})
	_, syncScrCreated1, syncScrDisp1 := syncScr.state.poolStats()
	if allocSyncE2E != 0 || syncScrCreated1 != syncScrCreated0 || syncScrDisp1 <= syncScrDisp0 {
		t.Fatalf("Wave 2 Sync E2E zero-alloc check failed: allocs=%v created %d->%d disp %d->%d",
			allocSyncE2E, syncScrCreated0, syncScrCreated1, syncScrDisp0, syncScrDisp1)
	}
	// 3. R2-SC1-P2-03: Isolated stateful SyncDecoder (Owned & Borrowed) local MT ingestion
	//    dispatch-counter increments AND warmed 0-alloc/op verification across cached & explicit scratch!
	sortedArr := make([][8]byte, 2540)
	for i := range sortedArr {
		binary.LittleEndian.PutUint64(sortedArr[i][:], uint64(i+1)*0x9E3779B97F4A7C15)
	}
	sort.Slice(sortedArr, func(i, j int) bool {
		return bytes.Compare(sortedArr[i][:], sortedArr[j][:]) < 0
	})
	sortedStatefulKeys := make([]byte, 0, 2540*8)
	for _, k := range sortedArr {
		sortedStatefulKeys = append(sortedStatefulKeys, k[:]...)
	}

	for _, borrowMode := range []bool{false, true} {
		stSyncCfg := SyncConfig{
			Profile:  SyncProfileGold,
			KeyBytes: 8,
			MaxKeys:  3000,
			MaxDiff:  64,
			MTUBytes: 1408,
		}
		if borrowMode {
			stSyncCfg.Flags |= SyncFlagBorrowSorted
		}
		stDecCached, err := NewSyncDecoder(stSyncCfg)
		if err != nil {
			t.Fatal(err)
		}
		stDecExplicit, err := NewSyncDecoder(stSyncCfg)
		if err != nil {
			stDecCached.Close()
			t.Fatal(err)
		}
		stScr4, err := NewSyncDecoderMtScratch(stSyncCfg, 4)
		if err != nil {
			stDecExplicit.Close()
			stDecCached.Close()
			t.Fatal(err)
		}

		// Warm cached & explicit scratch pools
		if err := stDecCached.IngestLocalBatchMT(sortedStatefulKeys, 4); err != nil {
			t.Fatal(err)
		}
		if stDecCached.state.mtScratch == nil {
			t.Fatalf("stateful SyncDecoder(borrow=%v) failed to allocate cached MT scratch", borrowMode)
		}
		if err := stDecExplicit.IngestLocalBatchMTWithScratch(sortedStatefulKeys, 4, stScr4); err != nil {
			t.Fatal(err)
		}

		_, cCr0, cDp0 := stDecCached.state.mtScratch.state.poolStats()
		allocStCached := testing.AllocsPerRun(5, func() {
			if err := stDecCached.Reset(nil); err != nil {
				panic(err)
			}
			if err := stDecCached.IngestLocalBatchMT(sortedStatefulKeys, 4); err != nil {
				panic(err)
			}
		})
		_, cCr1, cDp1 := stDecCached.state.mtScratch.state.poolStats()
		if allocStCached != 0 || cCr1 != cCr0 || cDp1 < cDp0+5 {
			t.Fatalf("stateful cached IngestLocalBatchMT(borrow=%v) check failed: allocs=%v created %d->%d disp %d->%d",
				borrowMode, allocStCached, cCr0, cCr1, cDp0, cDp1)
		}

		_, eCr0, eDp0 := stScr4.state.poolStats()
		allocStExplicit := testing.AllocsPerRun(5, func() {
			if err := stDecExplicit.Reset(nil); err != nil {
				panic(err)
			}
			if err := stDecExplicit.IngestLocalBatchMTWithScratch(sortedStatefulKeys, 4, stScr4); err != nil {
				panic(err)
			}
		})
		_, eCr1, eDp1 := stScr4.state.poolStats()
		if allocStExplicit != 0 || eCr1 != eCr0 || eDp1 < eDp0+5 {
			t.Fatalf("stateful explicit IngestLocalBatchMTWithScratch(borrow=%v) check failed: allocs=%v created %d->%d disp %d->%d",
				borrowMode, allocStExplicit, eCr0, eCr1, eDp0, eDp1)
		}

		stScr4.Close()
		stDecExplicit.Close()
		stDecCached.Close()
	}

	t.Logf("ZERO_ALLOC_MT_RECEIPT: stream_dec_explicit=%.1f stream_dec_cached=%.1f sync_e2e=%.1f",
		allocDecWithScratch, allocDecCached, allocSyncE2E)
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

	// Wave 2 SyncEncoder / SyncDecoder thread boundary matrix {0, 1, 8, 9}
	syncCfg := SyncConfig{Profile: SyncProfileGold, KeyBytes: 8, MaxDiff: 32}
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
		assertGoStatus(t, syncEnc.IngestBatchMT(slice, 0), StatusInvalidInput)
		assertGoStatus(t, syncEnc.IngestBatchMT(slice, 9), StatusInvalidInput)
		assertGoStatus(t, syncEnc.IngestBatchMTWithScratch(slice, 0, syncScr2), StatusInvalidInput)
		assertGoStatus(t, syncEnc.IngestBatchMTWithScratch(slice, 9, syncScr2), StatusInvalidInput)
		if err := syncEnc.IngestBatchMT(slice, 1); err != nil {
			t.Fatalf("Sync IngestBatchMT(kc=%d, 1T) failed: %v", kc, err)
		}
		if err := syncEnc.IngestBatchMT(slice, 8); err != nil {
			t.Fatalf("Sync IngestBatchMT(kc=%d, 8T) failed: %v", kc, err)
		}
	}
	assertGoStatus(t, syncEnc.IngestBatchMTWithScratch(k2[:8], 4, syncScr2), StatusBufferTooSmall)

	// Closed state takes precedence over invalid args & value-copy Close is idempotent
	encCopy := *syncEnc
	syncEnc.Close()
	encCopy.Close()
	assertGoStatus(t, syncEnc.IngestBatchMT(k2[:1], 0), StatusBadState)
}
