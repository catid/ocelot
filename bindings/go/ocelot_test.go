package ocelot_test

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"errors"
	"math"
	"runtime"
	"sync"
	"testing"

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

func TestOcelotSyncRatelessModesMergeMTAndRejection(t *testing.T) {
	var sid [16]byte
	var exp [32]byte
	for i := range sid {
		sid[i] = byte(0x42 + i)
	}
	for i := range exp {
		exp[i] = byte(0xA5 + i)
	}

	for _, kb := range []uint32{8, 16, 32} {
		kbi := int(kb)
		makeRec := func(dom, idx uint64) []byte {
			out := make([]byte, kbi)
			for w := 0; w < kbi/8; w++ {
				z := (dom << 48) ^ (idx << 8) ^ uint64(w) ^ 0x9E3779B97F4A7C15
				z = (z ^ (z >> 30)) * 0xBF58476D1CE4E5B9
				z = (z ^ (z >> 27)) * 0x94D049BB133111EB
				z ^= z >> 31
				binary.LittleEndian.PutUint64(out[w*8:(w+1)*8], z)
			}
			return out
		}
		var remKeys, locKeys, expRem, expLoc []byte
		for i := uint64(0); i < 48; i++ {
			r := makeRec(1, i)
			remKeys = append(remKeys, r...)
			locKeys = append(locKeys, r...)
		}
		for i := uint64(0); i < 14; i++ {
			r := makeRec(2, i)
			remKeys = append(remKeys, r...)
			expRem = append(expRem, r...)
		}
		for i := uint64(0); i < 9; i++ {
			r := makeRec(3, i)
			locKeys = append(locKeys, r...)
			expLoc = append(expLoc, r...)
		}
		sortFlat := func(buf []byte) {
			n := len(buf) / kbi
			tmp := make([]byte, kbi)
			for i := 1; i < n; i++ {
				copy(tmp, buf[i*kbi:(i+1)*kbi])
				j := i
				for j > 0 && bytes.Compare(buf[(j-1)*kbi:j*kbi], tmp) > 0 {
					copy(buf[j*kbi:(j+1)*kbi], buf[(j-1)*kbi:j*kbi])
					j--
				}
				copy(buf[j*kbi:(j+1)*kbi], tmp)
			}
		}
		sortFlat(locKeys)
		sortFlat(expRem)
		sortFlat(expLoc)

		for mode := 0; mode < 3; mode++ {
			cfg := ocelot.SyncConfig{
				Profile:         ocelot.SyncProfileGold,
				KeyBytes:        kb,
				MaxKeys:         128,
				MaxDiff:         64,
				MTUBytes:        256,
				SessionID:       sid,
				ChannelExporter: &exp,
			}
			if mode == 1 {
				cfg.Flags = ocelot.SyncFlagBorrowSorted
			} else if mode == 2 {
				cfg.MaxKeys = 0
				cfg.Flags = ocelot.SyncFlagG24
			}

			enc1, err := ocelot.NewSyncEncoder(cfg)
			if err != nil {
				t.Fatal(err)
			}
			enc2, err := ocelot.NewSyncEncoder(cfg)
			if err != nil {
				enc1.Close()
				t.Fatal(err)
			}
			dec, err := ocelot.NewSyncDecoder(cfg)
			if err != nil {
				enc1.Close()
				enc2.Close()
				t.Fatal(err)
			}
			scr, err := ocelot.NewSyncBidirectionalMtScratch(cfg, 2)
			if err != nil {
				enc1.Close()
				enc2.Close()
				dec.Close()
				t.Fatal(err)
			}

			splitB := 30 * kbi
			if err := enc1.IngestBatch(remKeys[:splitB]); err != nil {
				t.Fatal(err)
			}
			if err := enc2.IngestBatch(remKeys[splitB:]); err != nil {
				t.Fatal(err)
			}
			if err := enc1.MergePartial(enc2); err != nil {
				t.Fatal(err)
			}
			if err := dec.IngestLocalBatchMTWithScratch(locKeys, 2, scr); err != nil {
				t.Fatal(err)
			}

			fb, err := enc1.FrameBytesBound()
			if err != nil {
				t.Fatal(err)
			}
			fbuf := make([]byte, fb)
			prog := ocelot.ProgressNeedMore
			for seq := uint16(0); prog == ocelot.ProgressNeedMore; seq++ {
				n, err := enc1.EmitFrameInto(fbuf)
				if err != nil {
					t.Fatal(err)
				}
				wh, err := ocelot.DecodeSyncWireHeader(fbuf[:n])
				if err != nil || wh.Magic != ocelot.SyncWireMagic || wh.FrameSeq != seq {
					t.Fatalf("DecodeSyncWireHeader = (%+v, %v)", wh, err)
				}
				if err := dec.IngestFrame(fbuf[:n]); err != nil {
					t.Fatal(err)
				}
				var sl []byte
				if mode == 1 {
					sl = locKeys
				}
				prog, err = dec.DecodeMTWithScratch(sl, 2, scr)
				if err != nil {
					t.Fatal(err)
				}
			}
			rn, ln, err := dec.DiffCounts()
			if err != nil || rn != 14 || ln != 9 {
				t.Fatalf("DiffCounts = (%d, %d, %v)", rn, ln, err)
			}
			gotRem := make([]byte, rn*kbi)
			gotLoc := make([]byte, ln*kbi)
			if err := dec.ExtractDiffInto(gotRem, gotLoc); err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(gotRem, expRem) || !bytes.Equal(gotLoc, expLoc) {
				t.Fatalf("extracted directional diff mismatch")
			}

			scr.Close()
			dec.Close()
			enc2.Close()
			enc1.Close()
		}
	}

	// Exporter deep-copy snapshot invariance + tampered frame canary check + additive stream APIs
	expCopy := exp
	snapCfg := ocelot.NewSyncConfig(8, 0, 32)
	snapCfg.MTUBytes = 128
	snapCfg.SessionID = sid
	snapCfg.ChannelExporter = &expCopy
	decSnap, err := ocelot.NewSyncDecoder(snapCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer decSnap.Close()

	// Mutate caller exporter array -> new encoder produces mismatched session_tag32 rejected by decSnap
	expCopy[0] ^= 0xFF
	mutEnc, err := ocelot.NewSyncEncoder(snapCfg)
	if err != nil {
		t.Fatal(err)
	}
	defer mutEnc.Close()
	mutFrm, err := mutEnc.EmitFrame()
	if err != nil {
		t.Fatal(err)
	}
	assertStatusCode(t, decSnap.IngestFrame(mutFrm), ocelot.StatusSessionMismatch)

	canR := bytes.Repeat([]byte{0xAA}, 16)
	canL := bytes.Repeat([]byte{0x55}, 16)
	if err := decSnap.ExtractDiffInto(canR, canL); err == nil {
		t.Fatalf("expected error extracting from incomplete decoder")
	}
	if !bytes.Equal(canR, bytes.Repeat([]byte{0xAA}, 16)) || !bytes.Equal(canL, bytes.Repeat([]byte{0x55}, 16)) {
		t.Fatalf("ExtractDiffInto mutated caller canary slice on non-verified decoder")
	}

	// Verify the 8 additive OCELOT_1.0 streaming / MT-receiver / gated-peel helpers remain intact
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
	k8 := make([]byte, 16)
	binary.LittleEndian.PutUint64(k8[0:8], 0x1001)
	binary.LittleEndian.PutUint64(k8[8:16], 0x2002)
	if err := streamEnc.IngestBatch(k8); err != nil {
		t.Fatal(err)
	}
	if err := streamDec.IngestLocalBatchMTWithScratch(k8[:8], 2, decScr); err != nil {
		t.Fatal(err)
	}
	if err := streamDec.SetPeelGate(250); err != nil {
		t.Fatal(err)
	}
	fBuf := make([]byte, 4096)
	fn, err := streamEnc.EmitCells(0, 32, fBuf)
	if err != nil {
		t.Fatal(err)
	}
	if err := streamDec.IngestRemoteFrame(fBuf[:fn]); err != nil {
		t.Fatal(err)
	}
	prog, err := streamDec.StepPeelGated(math.MaxUint32, true)
	if err != nil || prog != ocelot.ProgressSolved {
		t.Fatalf("StepPeelGated(force=true) = (%v, %v)", prog, err)
	}
}


func decodeKatHexGo(t *testing.T, h string) []byte {
	t.Helper()
	if h == "-" || h == "" {
		return nil
	}
	b, err := hex.DecodeString(h)
	if err != nil {
		t.Fatalf("hex decode %q: %v", h, err)
	}
	return b
}

func TestSyncR2KatsRaceThreadNarrowingAndStatefulMT(t *testing.T) {
	// SC1-P2-01: Validate original int before narrowing (e.g. 1<<32 + 1 on 64-bit) & return StatusInvalidInput
	cfgT := ocelot.NewSyncConfig(8, 4096, 128)
	encT, err := ocelot.NewSyncEncoder(cfgT)
	if err != nil {
		t.Fatal(err)
	}
	defer encT.Close()
	decT, err := ocelot.NewSyncDecoder(cfgT)
	if err != nil {
		t.Fatal(err)
	}
	defer decT.Close()
	scrT, err := ocelot.NewSyncBidirectionalMtScratch(cfgT, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer scrT.Close()

	badInts := []int{0, -1, 9}
	if strconv.IntSize == 64 {
		over32 := uint64(1)<<32 + 1
		badInts = append(badInts, int(over32))
	}
	for _, bt := range badInts {
		assertStatusCode(t, encT.IngestBatchMT(make([]byte, 8), bt), ocelot.StatusInvalidInput)
		assertStatusCode(t, encT.IngestBatchMTWithScratch(make([]byte, 8), bt, scrT), ocelot.StatusInvalidInput)
		assertStatusCode(t, decT.IngestLocalBatchMT(make([]byte, 8), bt), ocelot.StatusInvalidInput)
		assertStatusCode(t, decT.IngestLocalBatchMTWithScratch(make([]byte, 8), bt, scrT), ocelot.StatusInvalidInput)
		_, derr := decT.DecodeMT(nil, bt)
		assertStatusCode(t, derr, ocelot.StatusInvalidInput)
		_, derr2 := decT.DecodeMTWithScratch(nil, bt, scrT)
		assertStatusCode(t, derr2, ocelot.StatusInvalidInput)
	}
	_, serr := ocelot.NewSyncMtScratch(cfgT, 0)
	assertStatusCode(t, serr, ocelot.StatusInvalidInput)
	_, serr = ocelot.NewSyncDecoderMtScratch(cfgT, 9)
	assertStatusCode(t, serr, ocelot.StatusInvalidInput)

	// SC1-P0-01 + R2-SC1-P2-02: Forced SSSE3 sync round-trip when runtime CPU supports SSSE3, StatusUnsupportedISA otherwise
	{
		sCfg := ocelot.NewSyncConfig(16, 128, 32)
		sCfg.ISAOverride = ocelot.ISASSSE3
		sCfg.MTUBytes = 192
		for i := range sCfg.SessionID {
			sCfg.SessionID[i] = 0x42
		}
		if !ocelot.HostHasSSSE3ForTest() {
			_, errE := ocelot.NewSyncEncoder(sCfg)
			assertStatusCode(t, errE, ocelot.StatusUnsupportedISA)
			_, errD := ocelot.NewSyncDecoder(sCfg)
			assertStatusCode(t, errD, ocelot.StatusUnsupportedISA)
		} else {
			se, err := ocelot.NewSyncEncoder(sCfg)
			if err != nil {
				t.Fatal(err)
			}
			defer se.Close()
			sd, err := ocelot.NewSyncDecoder(sCfg)
			if err != nil {
				t.Fatal(err)
			}
			defer sd.Close()
		remS := make([]byte, 0, 27*16)
		locS := make([]byte, 0, 25*16)
		var buf16 [16]byte
		for i := uint64(0); i < 20; i++ {
			binary.LittleEndian.PutUint64(buf16[0:8], 0x1000+i)
			binary.LittleEndian.PutUint64(buf16[8:16], 0xAAAABBBBCCCCDDDD)
			remS = append(remS, buf16[:]...)
			locS = append(locS, buf16[:]...)
		}
		for i := uint64(0); i < 7; i++ {
			binary.LittleEndian.PutUint64(buf16[0:8], 0x5000+i)
			binary.LittleEndian.PutUint64(buf16[8:16], 0x1111222233334444)
			remS = append(remS, buf16[:]...)
		}
		for i := uint64(0); i < 5; i++ {
			binary.LittleEndian.PutUint64(buf16[0:8], 0x9000+i)
			binary.LittleEndian.PutUint64(buf16[8:16], 0x5555666677778888)
			locS = append(locS, buf16[:]...)
		}
		if err := se.IngestBatch(remS); err != nil {
			t.Fatal(err)
		}
		if err := sd.IngestLocalBatch(locS); err != nil {
			t.Fatal(err)
		}
		solvedS := false
		for step := 0; step < 16; step++ {
			fr, err := se.EmitFrame()
			if err != nil {
				t.Fatal(err)
			}
			if err := sd.IngestFrame(fr); err != nil {
				t.Fatal(err)
			}
			prog, err := sd.Decode(nil)
			if err != nil {
				t.Fatal(err)
			}
			if prog == ocelot.ProgressSolved {
				solvedS = true
				break
			}
		}
			if !solvedS {
				t.Fatal("forced Pure-SSSE3 sync round-trip did not solve")
			}
		}
	}

	// SC1-P1-05: >= 2,048-key (2,560 keys) parallel MT local ingestion in BOTH owned and borrowed-sorted modes
	for _, borrow := range []bool{false, true} {
		mtCfg := ocelot.NewSyncConfig(8, 3000, 64)
		if borrow {
			mtCfg.Flags |= ocelot.SyncFlagBorrowSorted
		}
		for i := range mtCfg.SessionID {
			mtCfg.SessionID[i] = 0x79
		}
		keysArr := make([][8]byte, 2560)
		for i := range keysArr {
			binary.LittleEndian.PutUint64(keysArr[i][:], uint64(i+1)*0x9E3779B97F4A7C15)
		}
		sort.Slice(keysArr, func(i, j int) bool {
			return bytes.Compare(keysArr[i][:], keysArr[j][:]) < 0
		})
		locFlat := make([]byte, 0, 2540*8)
		for _, k := range keysArr[:2540] {
			locFlat = append(locFlat, k[:]...)
		}
		remFlat := make([]byte, 0, 2545*8)
		for _, k := range keysArr[15:2560] {
			remFlat = append(remFlat, k[:]...)
		}

		encM, err := ocelot.NewSyncEncoder(mtCfg)
		if err != nil {
			t.Fatal(err)
		}
		dec1, err := ocelot.NewSyncDecoder(mtCfg)
		if err != nil {
			t.Fatal(err)
		}
		dec4, err := ocelot.NewSyncDecoder(mtCfg)
		if err != nil {
			t.Fatal(err)
		}
		scr4, err := ocelot.NewSyncBidirectionalMtScratch(mtCfg, 4)
		if err != nil {
			t.Fatal(err)
		}
		if err := encM.IngestBatchMTWithScratch(remFlat, 4, scr4); err != nil {
			t.Fatal(err)
		}
		if err := dec1.IngestLocalBatch(locFlat); err != nil {
			t.Fatal(err)
		}
		if err := dec4.IngestLocalBatchMTWithScratch(locFlat, 4, scr4); err != nil {
			t.Fatal(err)
		}
		var sl []byte
		if borrow {
			sl = locFlat
		}
		s1, s4 := false, false
		for step := 0; step < 16 && (!s1 || !s4); step++ {
			fr, err := encM.EmitFrame()
			if err != nil {
				t.Fatal(err)
			}
			if !s1 {
				if err := dec1.IngestFrame(fr); err != nil {
					t.Fatal(err)
				}
				p1, err := dec1.Decode(sl)
				if err != nil {
					t.Fatal(err)
				}
				s1 = (p1 == ocelot.ProgressSolved)
			}
			if !s4 {
				if err := dec4.IngestFrame(fr); err != nil {
					t.Fatal(err)
				}
				p4, err := dec4.DecodeMTWithScratch(sl, 4, scr4)
				if err != nil {
					t.Fatal(err)
				}
				s4 = (p4 == ocelot.ProgressSolved)
			}
		}
		if !s1 || !s4 {
			t.Fatal("stateful 2560-key MT sync round-trip did not solve")
		}
		r1, l1, err := dec1.ExtractDiff()
		if err != nil {
			t.Fatal(err)
		}
		r4, l4, err := dec4.ExtractDiff()
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(r1, r4) || !bytes.Equal(l1, l4) {
			t.Fatal("1T vs 4T stateful local ingest diff mismatch")
		}
		scr4.Close()
		dec4.Close()
		dec1.Close()
		encM.Close()
	}

	// SC1-P1-01: Concurrent SyncDecoder.Reset(newKeyWidth) vs SyncDecoder.ExtractDiff() under -race
	{
		cfg8 := ocelot.NewSyncConfig(8, 0, 32)
		cfg32 := ocelot.NewSyncConfig(32, 0, 32)
		// Pre-allocate with 32B workspace so in-place Reset between 8B and 32B succeeds!
		raceDec, err := ocelot.NewSyncDecoder(cfg32)
		if err != nil {
			t.Fatal(err)
		}
		defer raceDec.Close()
		enc8, err := ocelot.NewSyncEncoder(cfg8)
		if err != nil {
			t.Fatal(err)
		}
		defer enc8.Close()
		if err := enc8.IngestBatch(u64SliceToBytes([]uint64{0x1111, 0x2222})); err != nil {
			t.Fatal(err)
		}
		f8, err := enc8.EmitFrame()
		if err != nil {
			t.Fatal(err)
		}

		var wg sync.WaitGroup
		wg.Add(2)
		go func() {
			defer wg.Done()
			for it := 0; it < 200; it++ {
				_ = raceDec.Reset(&cfg8)
				if raceDec.IngestFrame(f8) == nil {
					_, _ = raceDec.Decode(nil)
				}
				_ = raceDec.Reset(&cfg32)
			}
		}()
		go func() {
			defer wg.Done()
			for it := 0; it < 200; it++ {
				rem, loc, err := raceDec.ExtractDiff()
				if err == nil {
					if len(rem)%8 != 0 || len(loc)%8 != 0 {
						t.Errorf("corrupted ExtractDiff slice length: rem=%d loc=%d", len(rem), len(loc))
					}
				}
			}
		}()
		wg.Wait()
	}

	// SC1-P1-06: Shared 4-language C99 KAT corpus verification
	katBytes, err := os.ReadFile(filepath.Join("..", "..", "tests", "vectors", "ocsy_4lang_kats.txt"))
	if err != nil {
		t.Fatalf("read ocsy_4lang_kats.txt: %v", err)
	}
	posCnt, negHdrCnt, negDecCnt := 0, 0, 0
	for _, rawLine := range strings.Split(string(katBytes), "\n") {
		line := strings.TrimSpace(rawLine)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.Split(line, "\t")
		switch cols[0] {
		case "POS":
			if len(cols) != 15 {
				t.Fatalf("bad POS line %s", cols[1])
			}
			kb, _ := strconv.Atoi(cols[2])
			mode, _ := strconv.Atoi(cols[3])
			g24, _ := strconv.Atoi(cols[4])
			maxKeys, _ := strconv.Atoi(cols[5])
			maxDiff, _ := strconv.Atoi(cols[6])
			mtu, _ := strconv.Atoi(cols[7])
			sidB := decodeKatHexGo(t, cols[8])
			expB := decodeKatHexGo(t, cols[9])
			remK := decodeKatHexGo(t, cols[10])
			locK := decodeKatHexGo(t, cols[11])
			frameParts := strings.Split(cols[12], ",")
			expRem := decodeKatHexGo(t, cols[13])
			expLoc := decodeKatHexGo(t, cols[14])

			cfg := ocelot.NewSyncConfig(uint32(kb), uint32(maxKeys), uint32(maxDiff))
			cfg.MTUBytes = uint32(mtu)
			if g24 != 0 {
				cfg.Flags |= ocelot.SyncFlagG24
			}
			if mode == 1 {
				cfg.Flags |= ocelot.SyncFlagBorrowSorted
			}
			copy(cfg.SessionID[:], sidB)
			if len(expB) == 32 {
				var expArr [32]byte
				copy(expArr[:], expB)
				cfg.ChannelExporter = &expArr
			}

			enc, err := ocelot.NewSyncEncoder(cfg)
			if err != nil {
				t.Fatal(err)
			}
			dec, err := ocelot.NewSyncDecoder(cfg)
			if err != nil {
				t.Fatal(err)
			}
			if err := enc.IngestBatch(remK); err != nil {
				t.Fatal(err)
			}
			if err := dec.IngestLocalBatch(locK); err != nil {
				t.Fatal(err)
			}
			var sl []byte
			if mode == 1 {
				sl = locK
			}
			prog := ocelot.ProgressNeedMore
			for fi, fh := range frameParts {
				expF := decodeKatHexGo(t, fh)
				gotF, err := enc.EmitFrame()
				if err != nil {
					t.Fatal(err)
				}
				if !bytes.Equal(gotF, expF) {
					t.Fatalf("Go frame %d mismatch on %s", fi, cols[1])
				}
				if err := dec.IngestFrame(expF); err != nil {
					t.Fatal(err)
				}
				prog, err = dec.Decode(sl)
				if err != nil {
					t.Fatal(err)
				}
				if fi+1 < len(frameParts) && prog != ocelot.ProgressNeedMore {
					t.Fatalf("unexpected early solve on %s", cols[1])
				}
			}
			if prog != ocelot.ProgressSolved {
				t.Fatalf("expected solved on %s", cols[1])
			}
			gotR, gotL, err := dec.ExtractDiff()
			if err != nil {
				t.Fatal(err)
			}
			if !bytes.Equal(gotR, expRem) || !bytes.Equal(gotL, expLoc) {
				t.Fatalf("diff mismatch on %s", cols[1])
			}
			dec.Close()
			enc.Close()
			posCnt++
		case "NEG_HDR":
			raw := decodeKatHexGo(t, cols[2])
			if _, err := ocelot.DecodeSyncWireHeader(raw); err == nil {
				t.Fatalf("expected DecodeSyncWireHeader error on %s", cols[1])
			}
			negHdrCnt++
		case "NEG_DEC":
			kb, _ := strconv.Atoi(cols[2])
			mode, _ := strconv.Atoi(cols[3])
			g24, _ := strconv.Atoi(cols[4])
			maxKeys, _ := strconv.Atoi(cols[5])
			maxDiff, _ := strconv.Atoi(cols[6])
			mtu, _ := strconv.Atoi(cols[7])
			cfg := ocelot.NewSyncConfig(uint32(kb), uint32(maxKeys), uint32(maxDiff))
			cfg.MTUBytes = uint32(mtu)
			if g24 != 0 {
				cfg.Flags |= ocelot.SyncFlagG24
			}
			if mode == 1 {
				cfg.Flags |= ocelot.SyncFlagBorrowSorted
			}
			copy(cfg.SessionID[:], decodeKatHexGo(t, cols[8]))
			dec, err := ocelot.NewSyncDecoder(cfg)
			if err != nil {
				t.Fatal(err)
			}
			raw := decodeKatHexGo(t, cols[10])
			if cols[9] == "ingest" {
				if err := dec.IngestFrame(raw); err == nil {
					t.Fatalf("expected IngestFrame error on %s", cols[1])
				}
			} else if cols[9] == "decode" {
				if err := dec.IngestFrame(raw); err != nil {
					t.Fatal(err)
				}
				if _, err := dec.Decode(nil); err == nil {
					t.Fatalf("expected Decode error on %s", cols[1])
				}
			} else {
				if err := dec.IngestFrame(raw); err != nil {
					t.Fatal(err)
				}
				if progN, err := dec.Decode(nil); err == nil && progN == ocelot.ProgressSolved {
					t.Fatalf("tampered VTC unexpectedly solved on %s", cols[1])
				}
				if _, _, err := dec.DiffCounts(); err == nil {
					t.Fatalf("expected DiffCounts rejection on %s", cols[1])
				}
			}
			dec.Close()
			negDecCnt++
		}
	}
	if posCnt != 18 || negHdrCnt != 6 || negDecCnt != 4 {
		t.Fatalf("unexpected KAT counts: %d %d %d", posCnt, negHdrCnt, negDecCnt)
	}
}
