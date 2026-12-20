package ocelot_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"math"
	"runtime"
	"sort"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	ocelot "github.com/catid/ocelot/bindings/go"
)

func u64SliceToBytes(vals []uint64) []byte {
	out := make([]byte, len(vals)*8)
	for i, v := range vals {
		binary.LittleEndian.PutUint64(out[i*8:(i+1)*8], v)
	}
	return out
}

func assertStatusCode(t *testing.T, err error, want int32) {
	t.Helper()
	if err == nil {
		t.Fatalf("expected status %d, got nil", want)
	}
	var se ocelot.StatusError
	if !errors.As(err, &se) || se.Code != want {
		t.Fatalf("expected status %d, got %v", want, err)
	}
}

func TestDiagnosticsAndWireHeader(t *testing.T) {
	if ocelot.APIVersion() != ocelot.APIVersionConst {
		t.Fatalf("unexpected API version")
	}
	if ocelot.WorkspaceAlignment() != 64 {
		t.Fatalf("expected 64-byte alignment, got %d", ocelot.WorkspaceAlignment())
	}
	isa, err := ocelot.ActiveISA(ocelot.ISAScalar)
	if err != nil || isa != ocelot.ISAScalar {
		t.Fatalf("ActiveISA(Scalar) = (%v, %v)", isa, err)
	}
	if ocelot.StreamRecommendedMaxDiff(10000, 8, ocelot.StreamProfilePair3_21B) == 0 {
		t.Fatalf("StreamRecommendedMaxDiff returned 0")
	}

	// P1-25: NewStreamConfig matches C's ocelot_stream_config_init default (StreamFlagS3Escape)
	cfg := ocelot.NewStreamConfig(ocelot.StreamProfilePair3_21B, 8, 512, 256, 128)
	if cfg.Flags != ocelot.StreamFlagS3Escape {
		t.Fatalf("expected NewStreamConfig default Flags=%d, got %d", ocelot.StreamFlagS3Escape, cfg.Flags)
	}
	cfg.Flags |= ocelot.StreamFlagPinSketchD32
	ew, dw, err := cfg.PinSketchWorkspaceBytes()
	if err != nil || ew == 0 || dw == 0 {
		t.Fatalf("PinSketchWorkspaceBytes = (%d, %d, %v)", ew, dw, err)
	}

	// P2-05: empty DecodeStreamWireHeader returns OCELOT_INCOMPLETE (15)
	_, _, err = ocelot.DecodeStreamWireHeader(nil)
	assertStatusCode(t, err, ocelot.StatusIncomplete)

	hdr := ocelot.StreamWireHeader{
		Magic:        ocelot.StreamWireMagicAnchor,
		VersionMajor: 1,
		VersionMinor: 0,
		Profile:      uint8(ocelot.StreamProfilePair3_21B),
		Flags:        uint8(ocelot.StreamFlagPinSketchD32),
		CellStart:    0,
		CellCount:    16,
	}
	hdr.SessionID[0] = 0x55
	hdr.VTCSum128[0] = 0x99

	buf := make([]byte, 64)
	n, err := ocelot.EncodeStreamWireHeader(hdr, buf)
	if err != nil || n != 48 {
		t.Fatalf("EncodeStreamWireHeader = (%d, %v)", n, err)
	}
	dec, consumed, err := ocelot.DecodeStreamWireHeader(buf[:n])
	if err != nil || consumed != 48 || dec != hdr {
		t.Fatalf("DecodeStreamWireHeader mismatch: got=%+v consumed=%d err=%v", dec, consumed, err)
	}
}

func TestPacket0AndStreamingMTMergeLiveOps(t *testing.T) {
	var aIDs, bIDs []uint64
	for i := uint64(0); i < 500; i++ {
		id := uint64(0x1000000000000000) + i*0x9E3779B97F4A7C15
		aIDs = append(aIDs, id)
		bIDs = append(bIDs, id)
	}
	for i := uint64(0); i < 5; i++ {
		aIDs = append(aIDs, 0xAAAA000000000001+i)
	}
	for i := uint64(0); i < 4; i++ {
		bIDs = append(bIDs, 0xBBBB000000000001+i)
	}

	cfg := ocelot.NewStreamConfig(ocelot.StreamProfilePair3_21B, 8, 2048, 512, 512)
	cfg.Flags = ocelot.StreamFlagPinSketchD32 | ocelot.StreamFlagPRFAES128MMO
	cfg.SessionID[0] = 0x42

	enc, err := ocelot.NewStreamEncoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()

	dec, err := ocelot.NewStreamDecoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer dec.Close()

	// P2-05: empty remote frame returns OCELOT_INCOMPLETE (15)
	assertStatusCode(t, dec.IngestRemoteFrame(nil), ocelot.StatusIncomplete)

	aBytes := u64SliceToBytes(aIDs)
	bBytes := u64SliceToBytes(bIDs)

	// P0-11: reusable MtScratch zero-alloc MT ingest
	scratch, err := ocelot.NewStreamMtScratch(cfg, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer scratch.Close()
	if err := enc.IngestBatchMTWithScratch(aBytes, 4, scratch); err != nil {
		t.Fatal(err)
	}

	// Live add + remove cancellation
	tmp := u64SliceToBytes([]uint64{0xDEADBEEFCAFEBABE})
	if err := enc.AddKey(tmp); err != nil {
		t.Fatal(err)
	}
	if err := enc.RemoveKey(tmp); err != nil {
		t.Fatal(err)
	}
	if err := dec.IngestLocalBatch(bBytes); err != nil {
		t.Fatal(err)
	}

	pkt0Cap, err := ocelot.StreamFrameBytesBound(cfg.Profile, cfg.Flags, 0, ocelot.StreamPacket0Cells)
	if err != nil {
		t.Fatal(err)
	}
	pkt0 := make([]byte, pkt0Cap)
	n, err := enc.EmitPacket0(pkt0)
	if err != nil {
		t.Fatal(err)
	}
	if err := dec.IngestRemoteFrame(pkt0[:n]); err != nil {
		t.Fatal(err)
	}
	prog, err := dec.TryPacket0()
	if err != nil || prog != ocelot.ProgressSolved {
		t.Fatalf("TryPacket0 = (%v, %v)", prog, err)
	}
	onlyA, onlyB, err := dec.ExtractDiff()
	if err != nil {
		t.Fatal(err)
	}
	if len(onlyA) != 5*8 || len(onlyB) != 4*8 {
		t.Fatalf("unexpected diff lengths: %d, %d", len(onlyA), len(onlyB))
	}

	// MergePartial equivalence check (all errors checked per P2-11)
	enc1, err := ocelot.NewStreamEncoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer enc1.Close()
	enc2, err := ocelot.NewStreamEncoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer enc2.Close()
	half := (len(aIDs) / 2) * 8
	if err := enc1.IngestBatch(aBytes[:half]); err != nil {
		t.Fatal(err)
	}
	if err := enc2.IngestBatch(aBytes[half:]); err != nil {
		t.Fatal(err)
	}
	if err := enc1.MergePartial(enc2); err != nil {
		t.Fatal(err)
	}
	pkt0M := make([]byte, pkt0Cap)
	nm, err := enc1.EmitPacket0(pkt0M)
	if err != nil || nm != n || !bytes.Equal(pkt0[:n], pkt0M[:nm]) {
		t.Fatalf("MergePartial wire mismatch")
	}

	// Cached internal MT scratch reuse check
	if err := enc1.ReserveMtScratch(4); err != nil {
		t.Fatal(err)
	}
	if err := enc1.Reset(cfg, false); err != nil {
		t.Fatal(err)
	}
	if err := enc1.IngestBatchMT(aBytes, 4); err != nil {
		t.Fatal(err)
	}

	// Reset with new session ID (keepKeys=true)
	cfgNext := cfg
	cfgNext.SessionID[0] = 0x99
	if err := enc.Reset(cfgNext, true); err != nil {
		t.Fatal(err)
	}
	if err := dec.Reset(cfgNext, true); err != nil {
		t.Fatal(err)
	}
	nNext, err := enc.EmitPacket0(pkt0)
	if err != nil {
		t.Fatal(err)
	}
	if err := dec.IngestRemoteFrame(pkt0[:nNext]); err != nil {
		t.Fatal(err)
	}
	if pNext, err := dec.TryPacket0(); err != nil || pNext != ocelot.ProgressSolved {
		t.Fatalf("Reset(keepKeys=true) TryPacket0 = (%v, %v)", pNext, err)
	}

	// Singleton S3 escape test
	cfgS3 := ocelot.NewStreamConfig(ocelot.StreamProfileSingleton13B, 8, 256, 128, 64)
	cfgS3.SessionID[0] = 0x19
	encS3, err := ocelot.NewStreamEncoder(cfgS3)
	if err != nil {
		t.Fatal(err)
	}
	defer encS3.Close()
	decS3, err := ocelot.NewStreamDecoder(cfgS3)
	if err != nil {
		t.Fatal(err)
	}
	defer decS3.Close()
	ka := u64SliceToBytes([]uint64{0x1111222233334444})
	kb := u64SliceToBytes([]uint64{0x5555666677778888})
	if err := encS3.IngestBatch(ka); err != nil {
		t.Fatal(err)
	}
	if err := decS3.IngestLocalBatch(kb); err != nil {
		t.Fatal(err)
	}
	capS3, err := ocelot.StreamFrameBytesBound(cfgS3.Profile, cfgS3.Flags, 0, 16)
	if err != nil {
		t.Fatal(err)
	}
	bufS3 := make([]byte, capS3)
	nS3, err := encS3.EmitCells(0, 16, bufS3)
	if err != nil {
		t.Fatal(err)
	}
	if err := decS3.IngestRemoteFrame(bufS3[:nS3]); err != nil {
		t.Fatal(err)
	}
	p2, err := decS3.PeelAll()
	if err != nil {
		t.Fatal(err)
	}
	if p2 == ocelot.ProgressStalled {
		p2, err = decS3.TryS3Escape()
		if err != nil {
			t.Fatal(err)
		}
	}
	if p2 != ocelot.ProgressSolved {
		t.Fatalf("expected Solved, got %v", p2)
	}
	ra, rb, err := decS3.ExtractDiff()
	if err != nil || !bytes.Equal(ra, ka) || !bytes.Equal(rb, kb) {
		t.Fatalf("S3 diff mismatch: err=%v", err)
	}
}

// Regression test for P0-9 (KeepAlive + GC finalizer safety) and P0-10 (concurrent Close synchronization)
func TestConcurrentCloseAndGCFinalizerSafety(t *testing.T) {
	cfg := ocelot.NewStreamConfig(ocelot.StreamProfilePair3_21B, 8, 256, 128, 64)
	keys := u64SliceToBytes([]uint64{1, 2, 3, 4, 5, 6, 7, 8})
	for round := 0; round < 32; round++ {
		enc, err := ocelot.NewStreamEncoder(cfg)
		if err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			_ = enc.IngestBatch(keys)
		}()
		go func() {
			defer wg.Done()
			enc.Close()
		}()
		go func() {
			defer wg.Done()
			runtime.GC()
			enc.Close()
		}()
		wg.Wait()
	}
}

// Regression test for P0-10: accidental value copies of StreamEncoder, StreamDecoder, and MtScratch
// share a single private pointer-backed owner with synchronized Close and finalizer lifetime.
func TestValueCopyCloseSafety(t *testing.T) {
	cfg := ocelot.NewStreamConfig(ocelot.StreamProfilePair3_21B, 8, 256, 128, 64)
	keys := u64SliceToBytes([]uint64{10, 20, 30, 40})

	// 1. StreamEncoder value copy: closing copy invalidates original with zero double-free / UAF.
	enc, err := ocelot.NewStreamEncoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	encCopy := *enc
	encCopy.Close()
	enc.Close() // idempotent second close on original
	assertStatusCode(t, enc.IngestBatch(keys), ocelot.StatusBadState)
	assertStatusCode(t, encCopy.IngestBatch(keys), ocelot.StatusBadState)

	// 2. Value copy outliving original *StreamEncoder across GC cycles (finalizer is on state, not *StreamEncoder).
	encLive, err := ocelot.NewStreamEncoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	encCopyLive := *encLive
	encLive = nil
	for i := 0; i < 4; i++ {
		runtime.GC()
	}
	if err := encCopyLive.IngestBatch(keys); err != nil {
		t.Fatalf("value copy failed after original pointer collected: %v", err)
	}
	encCopyLive.Close()

	// 3. StreamDecoder value copy close safety.
	dec, err := ocelot.NewStreamDecoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	decCopy := *dec
	decCopy.Close()
	dec.Close()
	assertStatusCode(t, dec.IngestLocalBatch(keys), ocelot.StatusBadState)
	if _, err := decCopy.PeelAll(); err == nil {
		t.Fatalf("expected error on closed decoder copy")
	} else {
		assertStatusCode(t, err, ocelot.StatusBadState)
	}

	// 4. MtScratch value copy close safety.
	enc2, err := ocelot.NewStreamEncoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer enc2.Close()
	scratch, err := ocelot.NewStreamMtScratch(cfg, 4)
	if err != nil {
		t.Fatal(err)
	}
	scratchCopy := *scratch
	scratchCopy.Close()
	scratch.Close()
	if scratch.MaxThreads() != 0 || scratchCopy.MaxThreads() != 0 {
		t.Fatalf("expected MaxThreads == 0 after close")
	}
	assertStatusCode(t, enc2.IngestBatchMTWithScratch(keys, 4, scratch), ocelot.StatusBadState)
	assertStatusCode(t, enc2.IngestBatchMTWithScratch(keys, 4, &scratchCopy), ocelot.StatusBadState)

	// 5. Concurrent value-copy Close + Ingest under -race.
	for round := 0; round < 16; round++ {
		e, err := ocelot.NewStreamEncoder(cfg)
		if err != nil {
			t.Fatal(err)
		}
		cp1 := *e
		cp2 := *e
		var wg sync.WaitGroup
		wg.Add(3)
		go func() {
			defer wg.Done()
			_ = e.IngestBatch(keys)
		}()
		go func() {
			defer wg.Done()
			cp1.Close()
		}()
		go func() {
			defer wg.Done()
			cp2.Close()
		}()
		wg.Wait()
	}

	// 6. Zero-value structs fail closed without panicking.
	var zeroEnc ocelot.StreamEncoder
	var zeroDec ocelot.StreamDecoder
	var zeroScratch ocelot.MtScratch
	zeroEnc.Close()
	zeroDec.Close()
	zeroScratch.Close()
	assertStatusCode(t, zeroEnc.IngestBatch(keys), ocelot.StatusBadState)
	assertStatusCode(t, zeroDec.IngestLocalBatch(keys), ocelot.StatusBadState)
	if zeroScratch.MaxThreads() != 0 {
		t.Fatalf("expected 0 MaxThreads for zero MtScratch")
	}
}

// Regression test for P0-10: MergePartial rejects identical owners (direct and via value copy)
// and orders locks by owner pointer identity across concurrent cross-merges.
func TestMergePartialSelfAndCopyRejection(t *testing.T) {
	cfg := ocelot.NewStreamConfig(ocelot.StreamProfilePair3_21B, 8, 0, 128, 64)
	encA, err := ocelot.NewStreamEncoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer encA.Close()
	encB, err := ocelot.NewStreamEncoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer encB.Close()

	// Self-merge directly and via value copy must return OCELOT_INVALID_INPUT without deadlocking.
	assertStatusCode(t, encA.MergePartial(encA), ocelot.StatusInvalidInput)
	copyA := *encA
	assertStatusCode(t, encA.MergePartial(&copyA), ocelot.StatusInvalidInput)
	assertStatusCode(t, copyA.MergePartial(encA), ocelot.StatusInvalidInput)

	// Concurrent bidirectional cross-merges across original and value-copy handles must not deadlock.
	copyB := *encB
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		for i := 0; i < 64; i++ {
			if err := encA.MergePartial(&copyB); err != nil {
				t.Errorf("A<-copyB failed: %v", err)
				return
			}
		}
	}()
	go func() {
		defer wg.Done()
		for i := 0; i < 64; i++ {
			if err := encB.MergePartial(&copyA); err != nil {
				t.Errorf("B<-copyA failed: %v", err)
				return
			}
		}
	}()
	wg.Wait()
}

// Regression test for Reset reducing max_cells (64 -> 32) followed by MT ingest,
// plus small batches where key_count < num_threads (e.g. 2 keys with 4 threads).
func TestResetReducedMaxCellsAndSmallMT(t *testing.T) {
	cfg64 := ocelot.NewStreamConfig(ocelot.StreamProfilePair3_21B, 8, 256, 64, 32)
	cfg32 := ocelot.NewStreamConfig(ocelot.StreamProfilePair3_21B, 8, 256, 32, 16)
	cfg32.SessionID[0] = 0x77

	enc, err := ocelot.NewStreamEncoder(cfg64)
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()

	if err := enc.Reset(cfg32, false); err != nil {
		t.Fatal(err)
	}
	scratch32, err := ocelot.NewStreamMtScratch(cfg32, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer scratch32.Close()

	twoKeys := u64SliceToBytes([]uint64{0x1111, 0x2222})
	if err := enc.IngestBatchMTWithScratch(twoKeys, 4, scratch32); err != nil {
		t.Fatalf("IngestBatchMTWithScratch after Reset(64->32) failed: %v", err)
	}

	// Reconcile against StreamDecoder to verify exact sketch fidelity.
	dec, err := ocelot.NewStreamDecoder(cfg32)
	if err != nil {
		t.Fatal(err)
	}
	defer dec.Close()
	frameCap, err := ocelot.StreamFrameBytesBound(cfg32.Profile, cfg32.Flags, 0, 32)
	if err != nil {
		t.Fatal(err)
	}
	frame := make([]byte, frameCap)
	n, err := enc.EmitCells(0, 32, frame)
	if err != nil {
		t.Fatal(err)
	}
	if err := dec.IngestRemoteFrame(frame[:n]); err != nil {
		t.Fatal(err)
	}
	prog, err := dec.PeelAll()
	if err != nil || prog != ocelot.ProgressSolved {
		t.Fatalf("PeelAll = (%v, %v)", prog, err)
	}
	onlyA, onlyB, err := dec.ExtractDiff()
	if err != nil || !bytes.Equal(onlyA, twoKeys) || len(onlyB) != 0 {
		t.Fatalf("diff mismatch after Reset(64->32) MT ingest: err=%v lenA=%d lenB=%d", err, len(onlyA), len(onlyB))
	}

	// Default IngestBatchMT after Reset(64->32) with 2 keys / 4 threads.
	if err := enc.Reset(cfg32, false); err != nil {
		t.Fatal(err)
	}
	if err := enc.IngestBatchMT(twoKeys, 4); err != nil {
		t.Fatalf("IngestBatchMT after Reset(64->32) failed: %v", err)
	}
}

func TestC8StatefulMtScratchSizing(t *testing.T) {
	cfg := ocelot.NewStreamConfig(ocelot.StreamProfilePair3_21B, 8, 1_000_000, 2048, 1024)
	ws, err := cfg.EncoderWorkspaceBytes()
	if err != nil {
		t.Fatal(err)
	}
	if ws <= 15_000_000 {
		t.Fatalf("expected stateful encoder workspace > 15 MB, got %d", ws)
	}
	mt1, err := cfg.EncoderMtScratchBytes(1)
	if err != nil || mt1 != 0 {
		t.Fatalf("EncoderMtScratchBytes(1) = (%d, %v), want (0, nil)", mt1, err)
	}
	mt8, err := cfg.EncoderMtScratchBytes(8)
	if err != nil || mt8 != 518784 {
		t.Fatalf("EncoderMtScratchBytes(8) = (%d, %v), want (518784, nil)", mt8, err)
	}
	scratch, err := ocelot.NewStreamMtScratch(cfg, 8)
	if err != nil {
		t.Fatal(err)
	}
	defer scratch.Close()
	if scratch.ByteLen() != mt8 {
		t.Fatalf("scratch.ByteLen() = %d, want %d", scratch.ByteLen(), mt8)
	}
}

func TestR4TerminalStatusesBoundedResumptionAndStatusExports(t *testing.T) {
	// 1. All 22 status constants exported including StatusExhausted (19) and StatusCorrupt (16) [Nit-09]
	if ocelot.StatusExhausted != 19 || ocelot.StatusCorrupt != 16 || ocelot.StatusStalled != 21 {
		t.Fatalf("unexpected exported status values: exhausted=%d corrupt=%d stalled=%d",
			ocelot.StatusExhausted, ocelot.StatusCorrupt, ocelot.StatusStalled)
	}

	// 2. Bounded StepPeel(1) resumption across ProgressMoreWork -> ProgressSolved
	cfg := ocelot.NewStreamConfig(ocelot.StreamProfilePair3_21B, 8, 64, 64, 32)
	enc, err := ocelot.NewStreamEncoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()

	dec, err := ocelot.NewStreamDecoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer dec.Close()

	rem := make([]byte, 12*8)
	for i := 0; i < 12; i++ {
		v := uint64(0x9000 + i)
		for b := 0; b < 8; b++ {
			rem[i*8+b] = byte(v >> (8 * b))
		}
	}
	if err := enc.IngestBatch(rem); err != nil {
		t.Fatal(err)
	}
	frameBuf := make([]byte, 8192)
	fn, err := enc.EmitCells(0, 64, frameBuf)
	if err != nil {
		t.Fatal(err)
	}
	if err := dec.IngestRemoteFrame(frameBuf[:fn]); err != nil {
		t.Fatal(err)
	}
	steps := 0
	for {
		steps++
		prog, err := dec.StepPeel(1)
		if err != nil {
			t.Fatalf("StepPeel(1) failed at step %d: %v", steps, err)
		}
		if prog == ocelot.ProgressSolved {
			break
		}
		if prog != ocelot.ProgressMoreWork || steps > 512 {
			t.Fatalf("unexpected StepPeel(1) progress=%v steps=%d", prog, steps)
		}
	}
	if steps < 2 {
		t.Fatalf("expected multi-step bounded resumption, got %d step", steps)
	}
	nr, nl, err := dec.DiffCounts()
	if err != nil || nr != 12 || nl != 0 {
		t.Fatalf("DiffCounts() = (%d, %d, %v), want (12, 0, nil)", nr, nl, err)
	}

	// 3. Terminal StatusExhausted (19) when all max_cells=1 are spent without closing residual
	exCfg := ocelot.NewStreamConfig(ocelot.StreamProfileSingleton16B, 8, 0, 1, 8)
	exCfg.Flags = ocelot.StreamFlagPinSketchD32
	exEnc, err := ocelot.NewStreamEncoder(exCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer exEnc.Close()
	if err := exEnc.IngestBatch(rem[:4*8]); err != nil {
		t.Fatal(err)
	}
	exBuf := make([]byte, 1024)
	exN, err := exEnc.EmitCells(0, 1, exBuf)
	if err != nil {
		t.Fatal(err)
	}
	exDec, err := ocelot.NewStreamDecoder(exCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer exDec.Close()
	if err := exDec.IngestRemoteFrame(exBuf[:exN]); err != nil {
		t.Fatal(err)
	}
	_, err = exDec.PeelAll()
	assertStatusCode(t, err, ocelot.StatusExhausted)

	// 4. Forced ProgressStalled (OCELOT_STALLED == 21) on TryPacket0 and PeelAll [Nit-16]
	stCfg := ocelot.NewStreamConfig(ocelot.StreamProfileSingleton16B, 8, 0, 96, 8)
	stCfg.Flags = ocelot.StreamFlagPinSketchD32
	stEnc, err := ocelot.NewStreamEncoder(stCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer stEnc.Close()
	manyKeys := make([]byte, 2048*8)
	for i := 0; i < 2048; i++ {
		binary.LittleEndian.PutUint64(manyKeys[i*8:(i+1)*8], uint64(0x770000+i*11))
	}
	if err := stEnc.IngestBatch(manyKeys); err != nil {
		t.Fatal(err)
	}
	stCap, err := ocelot.StreamFrameBytesBound(stCfg.Profile, stCfg.Flags, 0, 48)
	if err != nil {
		t.Fatal(err)
	}
	stF0 := make([]byte, stCap)
	stF1 := make([]byte, stCap)
	n0, err := stEnc.EmitCells(0, 48, stF0)
	if err != nil {
		t.Fatal(err)
	}
	n1, err := stEnc.EmitCells(48, 48, stF1)
	if err != nil {
		t.Fatal(err)
	}
	stDec, err := ocelot.NewStreamDecoder(stCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer stDec.Close()
	if err := stDec.IngestRemoteFrame(stF0[:n0]); err != nil {
		t.Fatal(err)
	}
	if err := stDec.IngestRemoteFrame(stF1[:n1]); err != nil {
		t.Fatal(err)
	}
	if pSt, err := stDec.TryPacket0(); err != nil || pSt != ocelot.ProgressStalled {
		t.Fatalf("TryPacket0 stalled = (%v, %v), want ProgressStalled", pSt, err)
	}
	if pSt2, err := stDec.PeelAll(); err != nil || pSt2 != ocelot.ProgressStalled {
		t.Fatalf("PeelAll stalled = (%v, %v), want ProgressStalled", pSt2, err)
	}

	// 5. Explicit zero-fill checks on 16B continuation wire header decode & Reset(keepKeys=false) [Nit-16]
	contIn := ocelot.StreamWireHeader{
		Magic:        ocelot.StreamWireMagicCont,
		VersionMajor: 1,
		VersionMinor: 0,
		Profile:      uint8(ocelot.StreamProfilePair3_21B),
		Flags:        uint8(ocelot.StreamFlagPinSketchD32),
		CellStart:    16,
		CellCount:    4,
	}
	for i := 0; i < 16; i++ {
		contIn.SessionID[i] = 0xAA
		contIn.VTCSum128[i] = 0xBB
	}
	contBuf := make([]byte, 32)
	for i := range contBuf {
		contBuf[i] = 0xFF
	}
	cn, err := ocelot.EncodeStreamWireHeader(contIn, contBuf)
	if err != nil || cn != ocelot.StreamWireContHeaderBytes {
		t.Fatalf("EncodeStreamWireHeader(CONT) = (%d, %v)", cn, err)
	}
	contOut, cConsumed, err := ocelot.DecodeStreamWireHeader(contBuf[:cn])
	if err != nil || cConsumed != ocelot.StreamWireContHeaderBytes {
		t.Fatalf("DecodeStreamWireHeader(CONT) = (%d, %v)", cConsumed, err)
	}
	var zero16 [16]byte
	wantSess := [16]byte{0xAA, 0xAA, 0xAA, 0xAA}
	if contOut.VersionMajor != 1 || contOut.VersionMinor != 0 ||
		contOut.Flags != uint8(ocelot.StreamFlagPinSketchD32) ||
		contOut.SessionID != wantSess || contOut.VTCSum128 != zero16 {
		t.Fatalf("continuation DecodeStreamWireHeader did not zero-fill session_id[4:16] & vtc_sum128: %+v", contOut)
	}

	if err := enc.Reset(cfg, false); err != nil {
		t.Fatal(err)
	}
	emptyBuf := bytes.Repeat([]byte{0xFF}, 4096)
	en, err := enc.EmitCells(0, 4, emptyBuf)
	if err != nil {
		t.Fatal(err)
	}
	ehdr, ehBytes, err := ocelot.DecodeStreamWireHeader(emptyBuf[:en])
	if err != nil || ehdr.VTCSum128 != zero16 {
		t.Fatalf("reset(keepKeys=false) VTC not zero-filled: err=%v hdr=%+v", err, ehdr)
	}
	for i := ehBytes; i < en; i++ {
		if emptyBuf[i] != 0 {
			t.Fatalf("reset(keepKeys=false) emitted non-zero cell byte at %d: 0x%02x", i, emptyBuf[i])
		}
	}
}

func TestOcelotSyncAllProfilesAndLookup(t *testing.T) {
	var sid [16]byte
	var exp [32]byte
	for i := range sid {
		sid[i] = byte(0x31 + i)
	}
	for i := range exp {
		exp[i] = byte(0x71 + i)
	}

	profiles := []ocelot.SyncProfile{
		ocelot.SyncProfileSLPB8,
		ocelot.SyncProfileIndexed46,
		ocelot.SyncProfileCyclic32,
		ocelot.SyncProfileLookup32,
	}

	for _, prof := range profiles {
		kb := uint32(8)
		if prof == ocelot.SyncProfileCyclic32 || prof == ocelot.SyncProfileLookup32 {
			kb = 32
		}
		for _, twoFl := range []bool{false, true} {
			useCB := prof == ocelot.SyncProfileLookup32 && twoFl
			flags := ocelot.SyncFlagJrIRS
			if twoFl {
				flags |= ocelot.SyncFlagTwoFlight
			}
			maxKeys := uint32(256)
			if useCB {
				maxKeys = 0
			}
			cfg := ocelot.SyncConfig{
				Profile:         prof,
				Flags:           flags,
				KeyBytes:        kb,
				MaxKeys:         maxKeys,
				MaxDiff:         128,
				SessionID:       sid,
				ChannelExporter: &exp,
			}

			makeKey := func(tag uint64) []byte {
				b := make([]byte, int(kb))
				binary.LittleEndian.PutUint64(b[0:8], 0x55AA000000000000^(tag*0x9E3779B97F4A7C15))
				if kb == 32 {
					binary.LittleEndian.PutUint64(b[8:16], tag*0xBF58476D1CE4E5B9)
					binary.LittleEndian.PutUint64(b[16:24], tag*0x94D049BB133111EB)
					binary.LittleEndian.PutUint64(b[24:32], tag^0x123456789ABCDEF0)
				}
				return b
			}

			var shared, onlyRem, onlyLoc [][]byte
			for i := 0; i < 36; i++ {
				shared = append(shared, makeKey(uint64(100+i)))
			}
			for i := 0; i < 17; i++ {
				onlyRem = append(onlyRem, makeKey(uint64(600+i)))
			}
			for i := 0; i < 11; i++ {
				onlyLoc = append(onlyLoc, makeKey(uint64(900+i)))
			}

			remBlob := bytes.Join(append(append([][]byte(nil), shared...), onlyRem...), nil)
			locKeys := append(append([][]byte(nil), shared...), onlyLoc...)
			locBlob := bytes.Join(locKeys, nil)

			byH0 := make(map[uint64][][]byte)
			if kb == 32 {
				for _, k := range locKeys {
					h0 := binary.LittleEndian.Uint64(k[:8])
					byH0[h0] = append(byH0[h0], k)
				}
			}

			enc, err := ocelot.NewSyncEncoder(cfg)
			if err != nil {
				t.Fatalf("NewSyncEncoder(%v): %v", prof, err)
			}
			enc2, err := ocelot.NewSyncEncoder(cfg)
			if err != nil {
				enc.Close()
				t.Fatalf("NewSyncEncoder2(%v): %v", prof, err)
			}
			dec, err := ocelot.NewSyncDecoder(cfg)
			if err != nil {
				enc.Close()
				enc2.Close()
				t.Fatalf("NewSyncDecoder(%v): %v", prof, err)
			}

			if useCB {
				if err := dec.SetLookup(func(h0 uint64) [][]byte { return byH0[h0] }); err != nil {
					t.Fatalf("SetLookup: %v", err)
				}
			}

			split := 24 * int(kb)
			if err := enc.IngestBatchMT(remBlob[:split], 2); err != nil {
				t.Fatalf("IngestBatchMT: %v", err)
			}
			if err := enc2.IngestBatch(remBlob[split:]); err != nil {
				t.Fatalf("IngestBatch: %v", err)
			}
			if err := enc.MergePartial(enc2); err != nil {
				t.Fatalf("MergePartial: %v", err)
			}
			if err := dec.IngestLocalBatch(locBlob); err != nil {
				t.Fatalf("IngestLocalBatch: %v", err)
			}

			f1, err := enc.EmitFlight1(ocelot.SyncTierAuto)
			if err != nil {
				t.Fatalf("EmitFlight1: %v", err)
			}
			wh, err := ocelot.DecodeSyncWireHeader(f1)
			if err != nil || wh.Magic != ocelot.SyncWireMagic || wh.SenderCount != 53 {
				t.Fatalf("DecodeSyncWireHeader = (%+v, %v)", wh, err)
			}

			req, err := dec.ProcessFrame(f1)
			if err != nil {
				t.Fatalf("ProcessFrame(f1): %v", err)
			}
			for r := 0; req != nil; r++ {
				if r >= 1 {
					t.Fatalf("TWO_FLIGHT exceeded 2 sender frames (r=%d)", r)
				}
				f2, err := enc.Respond(req)
				if err != nil {
					t.Fatalf("Respond: %v", err)
				}
				req, err = dec.ProcessFrame(f2)
				if err != nil {
					t.Fatalf("ProcessFrame(f2): %v", err)
				}
			}

			nr, nl, err := dec.DiffCounts()
			if err != nil || nr != 17 || nl != 11 {
				t.Fatalf("DiffCounts = (%d, %d, %v), want (17, 11, nil)", nr, nl, err)
			}
			sortedRem := append([][]byte(nil), onlyRem...)
			sortedLoc := append([][]byte(nil), onlyLoc...)
			sort.Slice(sortedRem, func(i, j int) bool { return bytes.Compare(sortedRem[i], sortedRem[j]) < 0 })
			sort.Slice(sortedLoc, func(i, j int) bool { return bytes.Compare(sortedLoc[i], sortedLoc[j]) < 0 })
			wantRem := bytes.Join(sortedRem, nil)
			wantLoc := bytes.Join(sortedLoc, nil)
			gotRem, gotLoc, err := dec.ExtractDiff()
			if err != nil || !bytes.Equal(gotRem, wantRem) || !bytes.Equal(gotLoc, wantLoc) {
				t.Fatalf("ExtractDiff exact content mismatch: err=%v len=(%d,%d)", err, len(gotRem), len(gotLoc))
			}

			enc.Close()
			enc2.Close()
			dec.Close()
		}
	}
}

func TestSyncCallbackSafetyPanicReentryScratchAndCollisions(t *testing.T) {
	var sid [16]byte
	for i := 0; i < 16; i++ {
		sid[i] = byte(i + 1)
	}
	var exp [32]byte
	for i := 0; i < 32; i++ {
		exp[i] = byte(0xA0 + i)
	}

	// 1. R1-P0-05: SetLookup rejected on non-T5C profiles
	for _, tc := range []struct {
		p  ocelot.SyncProfile
		kb uint32
		mk uint32
	}{
		{ocelot.SyncProfileSLPB8, 8, 0},
		{ocelot.SyncProfileIndexed46, 8, 64},
		{ocelot.SyncProfileCyclic32, 32, 0},
	} {
		dec, err := ocelot.NewSyncDecoder(ocelot.SyncConfig{Profile: tc.p, KeyBytes: tc.kb, MaxKeys: tc.mk, MaxDiff: 24, SessionID: sid})
		if err != nil {
			t.Fatalf("NewSyncDecoder(%v): %v", tc.p, err)
		}
		assertStatusCode(t, dec.SetLookup(func(uint64) [][]byte { return nil }), ocelot.StatusUnsupportedProfile)
		dec.Close()
	}

	// 2. R1-P1-12 & R1-P2-14 & R1-P2-16: Deep-copied ChannelExporter + IngestBatchMTWithScratch + empty/thread checks
	cfgExp := ocelot.SyncConfig{
		Profile:         ocelot.SyncProfileSLPB8,
		Flags:           ocelot.SyncFlagTwoFlight,
		KeyBytes:        8,
		MaxKeys:         0,
		MaxDiff:         64,
		SessionID:       sid,
		ChannelExporter: &exp,
	}
	encE, err := ocelot.NewSyncEncoder(cfgExp)
	if err != nil {
		t.Fatalf("NewSyncEncoder: %v", err)
	}
	defer encE.Close()
	decE, err := ocelot.NewSyncDecoder(cfgExp)
	if err != nil {
		t.Fatalf("NewSyncDecoder: %v", err)
	}
	defer decE.Close()

	// Mutate caller's exporter array after construction: must NOT affect encE/decE!
	exp[0] ^= 0xFF
	_, err = ocelot.DecodeSyncWireHeader(nil)
	assertStatusCode(t, err, ocelot.StatusIncomplete)
	_, err = decE.ProcessFrame(nil)
	assertStatusCode(t, err, ocelot.StatusIncomplete)
	_, err = encE.Respond(nil)
	assertStatusCode(t, err, ocelot.StatusIncomplete)

	for _, badThr := range []uint32{0, 1025} {
		_, err := ocelot.NewSyncMtScratch(cfgExp, badThr)
		assertStatusCode(t, err, ocelot.StatusInvalidSize)
		assertStatusCode(t, encE.IngestBatchMT(nil, badThr), ocelot.StatusInvalidSize)
	}

	syncScr, err := ocelot.NewSyncMtScratch(cfgExp, 4)
	if err != nil {
		t.Fatalf("NewSyncMtScratch: %v", err)
	}
	defer syncScr.Close()
	rem8 := make([]byte, 12*8)
	for i := 0; i < 12; i++ {
		binary.LittleEndian.PutUint64(rem8[i*8:], uint64(5000+i))
	}
	if err := encE.IngestBatchMTWithScratch(rem8, 4, syncScr); err != nil {
		t.Fatalf("IngestBatchMTWithScratch: %v", err)
	}
	f1e, err := encE.EmitFlight1(ocelot.SyncTierAuto)
	if err != nil {
		t.Fatalf("EmitFlight1: %v", err)
	}
	reqE, err := decE.ProcessFrame(f1e)
	if err != nil {
		t.Fatalf("ProcessFrame: %v", err)
	}
	if reqE != nil {
		f2e, err := encE.Respond(reqE)
		if err != nil {
			t.Fatalf("Respond: %v", err)
		}
		if req2, err := decE.ProcessFrame(f2e); err != nil || req2 != nil {
			t.Fatalf("Flight2 ProcessFrame: req2=%v, err=%v", req2, err)
		}
	}
	gotRem8, gotLoc8, err := decE.ExtractDiff()
	if err != nil || !bytes.Equal(gotRem8, rem8) || len(gotLoc8) != 0 {
		t.Fatalf("exact 8B diff mismatch: err=%v, gotLen=%d", err, len(gotRem8))
	}

	// 3. R1-P0-09, R1-P1-10, R1-P1-11, R1-P1-08 & R1-P0-13:
	t5cCfg := ocelot.SyncConfig{Profile: ocelot.SyncProfileLookup32, KeyBytes: 32, MaxKeys: 0, MaxDiff: 64, SessionID: sid}
	mk32 := func(w0, w1, w2, w3 uint64) []byte {
		b := make([]byte, 32)
		binary.LittleEndian.PutUint64(b[0:8], w0)
		binary.LittleEndian.PutUint64(b[8:16], w1)
		binary.LittleEndian.PutUint64(b[16:24], w2)
		binary.LittleEndian.PutUint64(b[24:32], w3)
		return b
	}

	// 3a. (1,1) opposite-side prefix cancellation + distinct non-colliding keys
	{
		e11, err := ocelot.NewSyncEncoder(t5cCfg)
		if err != nil {
			t.Fatal(err)
		}
		defer e11.Close()
		d11, err := ocelot.NewSyncDecoder(t5cCfg)
		if err != nil {
			t.Fatal(err)
		}
		defer d11.Close()
		rk11 := [][]byte{mk32(0x1111222233334444, 1, 2, 3), mk32(0x0102030405060708, 7, 8, 9)}
		lk11 := [][]byte{mk32(0x1111222233334444, 4, 5, 6), mk32(0xA1A2A3A4A5A6A7A8, 9, 8, 7)}
		sort.Slice(rk11, func(i, j int) bool { return bytes.Compare(rk11[i], rk11[j]) < 0 })
		sort.Slice(lk11, func(i, j int) bool { return bytes.Compare(lk11[i], lk11[j]) < 0 })
		m11 := map[uint64][][]byte{}
		for _, k := range lk11 {
			h0 := binary.LittleEndian.Uint64(k[:8])
			m11[h0] = append(m11[h0], k)
		}
		if err := e11.IngestBatch(bytes.Join(rk11, nil)); err != nil {
			t.Fatal(err)
		}
		if err := d11.SetLookup(func(h0 uint64) [][]byte { return m11[h0] }); err != nil {
			t.Fatal(err)
		}
		if err := d11.IngestLocalBatch(bytes.Join(lk11, nil)); err != nil {
			t.Fatal(err)
		}
		f11, err := e11.EmitFlight1(ocelot.SyncTierAuto)
		if err != nil {
			t.Fatal(err)
		}
		if req, err := d11.ProcessFrame(f11); err != nil || req != nil {
			t.Fatalf("(1,1) ProcessFrame: req=%v, err=%v", req, err)
		}
		gr11, gl11, err := d11.ExtractDiff()
		if err != nil || !bytes.Equal(gr11, bytes.Join(rk11, nil)) || !bytes.Equal(gl11, bytes.Join(lk11, nil)) {
			t.Fatalf("(1,1) ExtractDiff mismatch: err=%v", err)
		}
	}

	// 3b. (2,2) opposite-side multi-way prefix collision + reentry + failed Reset + panic + malformed prefix
	encC, err := ocelot.NewSyncEncoder(t5cCfg)
	if err != nil {
		t.Fatalf("NewSyncEncoder(T5C): %v", err)
	}
	defer encC.Close()
	decC, err := ocelot.NewSyncDecoder(t5cCfg)
	if err != nil {
		t.Fatalf("NewSyncDecoder(T5C): %v", err)
	}
	defer decC.Close()

	rKeys := [][]byte{
		mk32(0x9999888877776666, 10, 20, 30),
		mk32(0x9999888877776666, 40, 50, 60),
		mk32(0x3333444455556666, 111, 222, 333),
	}
	lKeys := [][]byte{
		mk32(0x9999888877776666, 11, 22, 33),
		mk32(0x9999888877776666, 44, 55, 66),
		mk32(0x777788889999AAAA, 444, 555, 666),
	}
	sort.Slice(rKeys, func(i, j int) bool { return bytes.Compare(rKeys[i], rKeys[j]) < 0 })
	sort.Slice(lKeys, func(i, j int) bool { return bytes.Compare(lKeys[i], lKeys[j]) < 0 })
	byH0 := map[uint64][][]byte{}
	rBlob := bytes.Join(rKeys, nil)
	lBlob := bytes.Join(lKeys, nil)
	for _, k := range lKeys {
		h0 := binary.LittleEndian.Uint64(k[:8])
		byH0[h0] = append(byH0[h0], k)
	}
	if err := encC.IngestBatch(rBlob); err != nil {
		t.Fatalf("encC.IngestBatch: %v", err)
	}
	f1c, err := encC.EmitFlight1(ocelot.SyncTierAuto)
	if err != nil {
		t.Fatalf("encC.EmitFlight1: %v", err)
	}

	reentryChecks := 0
	if err := decC.SetLookup(func(h0 uint64) [][]byte {
		assertStatusCode(t, decC.Reset(nil), ocelot.StatusBadState)
		assertStatusCode(t, decC.SetLookup(nil), ocelot.StatusBadState)
		assertStatusCode(t, decC.TryClose(), ocelot.StatusBadState)
		decC.Close() // direct callback reentry ignored without freeing active arena
		assertStatusCode(t, decC.IngestLocalBatch(nil), ocelot.StatusBadState)
		_, errP := decC.ProcessFrame(f1c)
		assertStatusCode(t, errP, ocelot.StatusBadState)
		_, _, errD := decC.DiffCounts()
		assertStatusCode(t, errD, ocelot.StatusBadState)
		_, _, errE := decC.ExtractDiff()
		assertStatusCode(t, errE, ocelot.StatusBadState)
		reentryChecks++
		return byH0[h0]
	}); err != nil {
		t.Fatalf("SetLookup: %v", err)
	}

	badCfg := ocelot.SyncConfig{Profile: ocelot.SyncProfileLookup32, KeyBytes: 4, MaxKeys: 0, MaxDiff: 64, SessionID: sid}
	if err := decC.Reset(&badCfg); err == nil {
		t.Fatal("Reset(badCfg) expected error")
	}
	if err := decC.IngestLocalBatch(lBlob); err != nil {
		t.Fatalf("IngestLocalBatch: %v", err)
	}
	if req, err := decC.ProcessFrame(f1c); err != nil || req != nil {
		t.Fatalf("T5C (2,2) collision ProcessFrame: req=%v, err=%v", req, err)
	}
	if reentryChecks == 0 {
		t.Fatal("callback was not invoked")
	}
	gotR, gotL, err := decC.ExtractDiff()
	if err != nil || !bytes.Equal(gotR, rBlob) || !bytes.Equal(gotL, lBlob) {
		t.Fatalf("T5C exact byte diff mismatch: err=%v", err)
	}

	// Panic inside Go lookup callback must be caught across C and re-panicked cleanly in Go
	if err := decC.Reset(nil); err != nil {
		t.Fatalf("Reset(nil): %v", err)
	}
	if err := decC.SetLookup(func(uint64) [][]byte {
		panic("go_t5c_callback_panic")
	}); err != nil {
		t.Fatalf("SetLookup(panic): %v", err)
	}
	if err := decC.IngestLocalBatch(lBlob); err != nil {
		t.Fatalf("IngestLocalBatch: %v", err)
	}
	panicked := false
	func() {
		defer func() {
			if r := recover(); r == "go_t5c_callback_panic" {
				panicked = true
			}
		}()
		_, _ = decC.ProcessFrame(f1c)
	}()
	if !panicked {
		t.Fatal("expected go_t5c_callback_panic to propagate after C cleanup")
	}

	// Malformed candidate prefix must be rejected with BAD_STATE (R5-P1-06)
	if err := decC.Reset(nil); err != nil {
		t.Fatalf("Reset(nil) after panic: %v", err)
	}
	if err := decC.SetLookup(func(h0 uint64) [][]byte {
		return [][]byte{mk32(h0^1, 1, 2, 3)}
	}); err != nil {
		t.Fatalf("SetLookup(badPrefix): %v", err)
	}
	if err := decC.IngestLocalBatch(lBlob); err != nil {
		t.Fatalf("IngestLocalBatch: %v", err)
	}
	_, err = decC.ProcessFrame(f1c)
	assertStatusCode(t, err, ocelot.StatusBadState)
}

func TestR3GoLifecycleConcurrencyExcessiveAndAdditiveAPIs(t *testing.T) {
	var sid [16]byte
	var exp [32]byte
	for i := range sid {
		sid[i] = byte(0x50 + i)
	}
	for i := range exp {
		exp[i] = byte(0x90 + i)
	}
	mk32 := func(w0, w1, w2, w3 uint64) []byte {
		b := make([]byte, 32)
		binary.LittleEndian.PutUint64(b[0:8], w0)
		binary.LittleEndian.PutUint64(b[8:16], w1)
		binary.LittleEndian.PutUint64(b[16:24], w2)
		binary.LittleEndian.PutUint64(b[24:32], w3)
		return b
	}

	// 1. R2-P2-19: Exporter mutation invariance across scratch sizing & subsequent sessions
	syncCfg := ocelot.SyncConfig{
		Profile:         ocelot.SyncProfileSLPB8,
		KeyBytes:        8,
		MaxKeys:         0,
		MaxDiff:         64,
		SessionID:       sid,
		ChannelExporter: &exp,
	}
	wantScratch, err := syncCfg.EncoderMtScratchBytes(4)
	if err != nil || wantScratch <= 0 {
		t.Fatalf("EncoderMtScratchBytes(4) = (%d, %v)", wantScratch, err)
	}
	encSnap, err := ocelot.NewSyncEncoder(syncCfg)
	if err != nil {
		t.Fatal(err)
	}
	decSnap, err := ocelot.NewSyncDecoder(syncCfg)
	if err != nil {
		encSnap.Close()
		t.Fatal(err)
	}
	// Mutate caller's exporter array in place AND point syncCfg.ChannelExporter elsewhere (R4-P2-12)
	for i := range exp {
		exp[i] ^= 0xFF
	}
	otherExp := [32]byte{0xDE, 0xAD, 0xBE, 0xEF}
	syncCfg.ChannelExporter = &otherExp
	afterScratch, err := syncCfg.EncoderMtScratchBytes(4)
	if err != nil || afterScratch != wantScratch {
		t.Fatalf("EncoderMtScratchBytes(4) after exporter mutation = (%d, %v), want %d", afterScratch, err, wantScratch)
	}
	mutEnc, err := ocelot.NewSyncEncoder(syncCfg)
	if err != nil {
		t.Fatal(err)
	}
	mutFrm, err := mutEnc.EmitFlight1(ocelot.SyncTierAuto)
	mutEnc.Close()
	if err != nil {
		t.Fatal(err)
	}
	if _, mutErr := decSnap.ProcessFrame(mutFrm); mutErr == nil {
		t.Fatalf("expected session auth failure against mutated exporter frame")
	}
	k8 := make([]byte, 16)
	binary.LittleEndian.PutUint64(k8[0:8], 0x1111)
	binary.LittleEndian.PutUint64(k8[8:16], 0x2222)
	if err := encSnap.IngestBatchMT(k8, 4); err != nil {
		t.Fatalf("IngestBatchMT after exporter mutation: %v", err)
	}
	fSnap, err := encSnap.EmitFlight1(ocelot.SyncTierAuto)
	if err != nil {
		t.Fatal(err)
	}
	if req, err := decSnap.ProcessFrame(fSnap); err != nil || req != nil {
		t.Fatalf("ProcessFrame after exporter mutation: req=%v err=%v", req, err)
	}
	// R2-P2-17: Post-reconciled empty IngestLocalBatch MUST return StatusBadState (delegated to C)!
	assertStatusCode(t, decSnap.IngestLocalBatch(nil), ocelot.StatusBadState)

	// R2-P2-17 & R2-P2-19: Valid 1024-thread empty, 1-key, and multi-key boundary + explicit scratch precedence
	if err := encSnap.Reset(nil); err != nil {
		t.Fatal(err)
	}
	if err := encSnap.IngestBatchMT(nil, 1024); err != nil {
		t.Fatalf("IngestBatchMT(empty, 1024): %v", err)
	}
	if err := encSnap.IngestBatchMT(k8[:8], 1024); err != nil {
		t.Fatalf("IngestBatchMT(1-key, 1024): %v", err)
	}
	smallScr, err := ocelot.NewSyncMtScratch(syncCfg, 2)
	if err != nil {
		t.Fatal(err)
	}
	// Explicit scratch undersized for 4 threads MUST return StatusBufferTooSmall even on empty input (R2-P2-17)
	assertStatusCode(t, encSnap.IngestBatchMTWithScratch(nil, 4, smallScr), ocelot.StatusBufferTooSmall)
	smallScr.Close()
	assertStatusCode(t, encSnap.IngestBatchMTWithScratch(nil, 2, smallScr), ocelot.StatusBadState)
	encSnap.Close()
	decSnap.Close()

	// 2. R2-P1-09, R2-P2-18 & R2-P2-19: Commit exclusion on panic/bad-candidate, callback retirement, and 100k excess slice
	t5cCfg := ocelot.SyncConfig{Profile: ocelot.SyncProfileLookup32, KeyBytes: 32, MaxKeys: 0, MaxDiff: 64, SessionID: sid}
	encT, err := ocelot.NewSyncEncoder(t5cCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer encT.Close()
	rOnly := mk32(0xABCDEF0123456789, 1, 2, 3)
	if err := encT.IngestBatch(rOnly); err != nil {
		t.Fatal(err)
	}
	fT, err := encT.EmitFlight1(ocelot.SyncTierAuto)
	if err != nil {
		t.Fatal(err)
	}

	decT, err := ocelot.NewSyncDecoder(t5cCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer decT.Close()

	// During remote-only verification (empty local set), callback panic MUST NOT allow C to commit reconciliation!
	if err := decT.SetLookup(func(uint64) [][]byte { panic("db_read_failure") }); err != nil {
		t.Fatal(err)
	}
	func() {
		defer func() { _ = recover() }()
		_, _ = decT.ProcessFrame(fT)
	}()
	_, _, errDC := decT.DiffCounts()
	assertStatusCode(t, errDC, ocelot.StatusBadState)
	_, _, errED := decT.ExtractDiff()
	assertStatusCode(t, errED, ocelot.StatusBadState)

	// Bad candidate during remote-only verification MUST NOT allow C to commit reconciliation!
	if err := decT.Reset(nil); err != nil {
		t.Fatal(err)
	}
	if err := decT.SetLookup(func(h0 uint64) [][]byte { return [][]byte{mk32(h0^1, 9, 9, 9)} }); err != nil {
		t.Fatal(err)
	}
	_, errPF := decT.ProcessFrame(fT)
	assertStatusCode(t, errPF, ocelot.StatusBadState)
	_, _, errDC = decT.DiffCounts()
	assertStatusCode(t, errDC, ocelot.StatusBadState)

	// R5-P2-13: Track each callback individually so retirement of #0..#3 and liveness of active replacement #4 are proven independently!
	var retiredEach [5]atomic.Bool
	var liveInvoked4 atomic.Int32
	installTrackedAt := func(slot int) {
		token := new([64]byte)
		token[0] = byte(slot + 1)
		runtime.SetFinalizer(token, func(*[64]byte) { retiredEach[slot].Store(true) })
		if err := decT.SetLookup(func(h0 uint64) [][]byte {
			runtime.KeepAlive(token)
			if slot == 4 {
				liveInvoked4.Add(1)
				return [][]byte{mk32(h0, 9, 8, 7)}
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
	}
	if err := decT.Reset(nil); err != nil {
		t.Fatal(err)
	}
	installTrackedAt(0)
	if err := decT.SetLookup(nil); err != nil {
		t.Fatal(err)
	}
	installTrackedAt(1)
	if err := decT.Reset(nil); err != nil {
		t.Fatal(err)
	}
	installTrackedAt(2)
	if err := decT.Reset(&t5cCfg); err != nil {
		t.Fatal(err)
	}
	// Direct non-null (#3) -> non-null (#4) SetLookup replacement MUST retire #3 while #4 stays live and callable!
	installTrackedAt(3)
	installTrackedAt(4)
	for tries := 0; tries < 30; tries++ {
		runtime.GC()
		if retiredEach[0].Load() && retiredEach[1].Load() && retiredEach[2].Load() && retiredEach[3].Load() {
			break
		}
		time.Sleep(2 * time.Millisecond)
	}
	for s := 0; s < 4; s++ {
		if !retiredEach[s].Load() {
			t.Fatalf("expected replaced/reset callback #%d retired by GC", s)
		}
	}
	if retiredEach[4].Load() {
		t.Fatalf("active replacement callback #4 retired prematurely while still registered")
	}
	// Prove replacement callback #4 is genuinely live and invoked during ProcessFrame
	encLive, err := ocelot.NewSyncEncoder(t5cCfg)
	if err != nil {
		t.Fatal(err)
	}
	if err := encLive.IngestBatch(mk32(0x4444555566667777, 1, 2, 3)); err != nil {
		encLive.Close()
		t.Fatal(err)
	}
	fLive, err := encLive.EmitFlight1(ocelot.SyncTierAuto)
	encLive.Close()
	if err != nil {
		t.Fatal(err)
	}
	if err := decT.IngestLocalBatch(mk32(0x4444555566667777, 9, 8, 7)); err != nil {
		t.Fatalf("IngestLocalBatch for replacement callback #4: %v", err)
	}
	if _, err := decT.ProcessFrame(fLive); err != nil {
		t.Fatalf("ProcessFrame with active replacement callback #4 failed: %v", err)
	}
	if nr, nl, err := decT.DiffCounts(); err != nil || nr != 1 || nl != 1 {
		t.Fatalf("unexpected DiffCounts after replacement callback #4: nr=%d nl=%d err=%v", nr, nl, err)
	}
	if liveInvoked4.Load() == 0 || retiredEach[4].Load() {
		t.Fatalf("expected replacement callback #4 invoked and still live (invoked=%d retired=%v)", liveInvoked4.Load(), retiredEach[4].Load())
	}
	if err := decT.SetLookup(nil); err != nil {
		t.Fatal(err)
	}
	for tries := 0; tries < 30 && !retiredEach[4].Load(); tries++ {
		runtime.GC()
		time.Sleep(2 * time.Millisecond)
	}
	if !retiredEach[4].Load() {
		t.Fatalf("expected deregistered callback #4 retired by GC after SetLookup(nil)")
	}

	// Excessive 100,000-record slice bounded to <= 8 inspections in O(1) (R2-P2-18)
	huge := make([][]byte, 100000)
	for i := 0; i < 8; i++ {
		huge[i] = mk32(0xABCDEF0123456789, uint64(100+i), 2, 3)
	}
	// Put malformed slice at index 8 (beyond cap=8): bounded prefix inspection MUST NOT touch huge[8:]!
	huge[8] = []byte("malformed_beyond_cap8")
	if err := decT.Reset(nil); err != nil {
		t.Fatal(err)
	}
	if err := decT.SetLookup(func(h0 uint64) [][]byte {
		if h0 == 0xABCDEF0123456789 {
			return huge
		}
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	t0 := time.Now()
	if req, err := decT.ProcessFrame(fT); err != nil || req != nil {
		t.Fatalf("ProcessFrame with 100k excess candidates failed: req=%v err=%v", req, err)
	}
	if elapsed := time.Since(t0); elapsed > 250*time.Millisecond {
		t.Fatalf("100k excess candidates took too long (%v)", elapsed)
	}

	// 3. R2-P1-11: Concurrent Close() from another goroutine while ProcessFrame is inside lookup callback
	decConc, err := ocelot.NewSyncDecoder(t5cCfg)
	if err != nil {
		t.Fatal(err)
	}
	inCB := make(chan struct{})
	allowExit := make(chan struct{})
	if err := decConc.SetLookup(func(uint64) [][]byte {
		close(inCB)
		<-allowExit
		return nil
	}); err != nil {
		t.Fatal(err)
	}
	procDone := make(chan error, 1)
	go func() {
		_, err := decConc.ProcessFrame(fT)
		procDone <- err
	}()
	<-inCB
	// Unrelated goroutine calls Close() while callback is active: must not deadlock AND must close deterministically on exit!
	assertStatusCode(t, decConc.TryClose(), ocelot.StatusBadState)
	decConc.Close()
	close(allowExit)
	if err := <-procDone; err != nil {
		t.Fatalf("concurrent ProcessFrame returned unexpected error: %v", err)
	}
	_, _, errAfterClose := decConc.DiffCounts()
	assertStatusCode(t, errAfterClose, ocelot.StatusBadState)
	assertStatusCode(t, decConc.Reset(nil), ocelot.StatusBadState)

	// 4. Verify the 8 additive OCELOT_1.0 streaming / MT-receiver / gated-peel helpers
	if got := ocelot.StreamBurstInterleave32Frame(2); got != 9 {
		t.Fatalf("StreamBurstInterleave32Frame(2) = %d, want 9", got)
	}
	if got := ocelot.StreamScheduleTxFrame(4, 4, true); got != 0 {
		t.Fatalf("StreamScheduleTxFrame(4, 4, true) = %d, want 0", got)
	}
	streamCfg := ocelot.NewStreamConfig(ocelot.StreamProfilePair3_21B, 8, 0, 256, 64)
	decScr, err := ocelot.NewStreamDecoderMtScratch(streamCfg, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer decScr.Close()
	streamEnc, err := ocelot.NewStreamEncoder(streamCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer streamEnc.Close()
	streamDec, err := ocelot.NewStreamDecoder(streamCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer streamDec.Close()
	if err := streamEnc.IngestBatch(k8); err != nil {
		t.Fatal(err)
	}
	if err := streamDec.IngestLocalBatchMTWithScratch(k8[:8], 2, decScr); err != nil {
		t.Fatal(err)
	}
	if err := streamDec.SetPeelGate(250); err != nil {
		t.Fatal(err)
	}
	hasAnc, err := streamDec.HasAnchor()
	if err != nil || hasAnc {
		t.Fatalf("HasAnchor before frame = (%v, %v)", hasAnc, err)
	}
	fBuf := make([]byte, 4096)
	fn, err := streamEnc.EmitCells(0, 32, fBuf)
	if err != nil {
		t.Fatal(err)
	}
	if err := streamDec.IngestRemoteFrame(fBuf[:fn]); err != nil {
		t.Fatal(err)
	}
	hasAnc, err = streamDec.HasAnchor()
	if err != nil || !hasAnc {
		t.Fatalf("HasAnchor after frame = (%v, %v)", hasAnc, err)
	}
	pfx, err := streamDec.ContiguousPrefixCells()
	if err != nil || pfx != 32 {
		t.Fatalf("ContiguousPrefixCells = (%d, %v), want 32", pfx, err)
	}
	prog, err := streamDec.StepPeelGated(math.MaxUint32, true)
	if err != nil || prog != ocelot.ProgressSolved {
		t.Fatalf("StepPeelGated(force=true) = (%v, %v)", prog, err)
	}
}
