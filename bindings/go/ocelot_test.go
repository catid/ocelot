package ocelot_test

import (
	"bytes"
	"encoding/binary"
	"errors"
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
	if ocelot.RecommendedMaxDiff(10000, 8, ocelot.ProfilePair3_21B) == 0 {
		t.Fatalf("RecommendedMaxDiff returned 0")
	}

	// P1-25: NewConfig matches C's ocelot_config_init default (FlagS3Escape)
	cfg := ocelot.NewConfig(ocelot.ProfilePair3_21B, 8, 512, 256, 128)
	if cfg.Flags != ocelot.FlagS3Escape {
		t.Fatalf("expected NewConfig default Flags=%d, got %d", ocelot.FlagS3Escape, cfg.Flags)
	}
	cfg.Flags |= ocelot.FlagPinSketchD32
	ew, dw, err := cfg.PinSketchWorkspaceBytes()
	if err != nil || ew == 0 || dw == 0 {
		t.Fatalf("PinSketchWorkspaceBytes = (%d, %d, %v)", ew, dw, err)
	}

	// P2-05: empty DecodeWireHeader returns OCELOT_INCOMPLETE (15)
	_, _, err = ocelot.DecodeWireHeader(nil)
	assertStatusCode(t, err, ocelot.StatusIncomplete)

	hdr := ocelot.WireHeader{
		Magic:        ocelot.WireMagicAnchor,
		VersionMajor: 1,
		VersionMinor: 0,
		Profile:      uint8(ocelot.ProfilePair3_21B),
		Flags:        uint8(ocelot.FlagPinSketchD32),
		CellStart:    0,
		CellCount:    16,
	}
	hdr.SessionID[0] = 0x55
	hdr.VTCSum128[0] = 0x99

	buf := make([]byte, 64)
	n, err := ocelot.EncodeWireHeader(hdr, buf)
	if err != nil || n != 48 {
		t.Fatalf("EncodeWireHeader = (%d, %v)", n, err)
	}
	dec, consumed, err := ocelot.DecodeWireHeader(buf[:n])
	if err != nil || consumed != 48 || dec != hdr {
		t.Fatalf("DecodeWireHeader mismatch: got=%+v consumed=%d err=%v", dec, consumed, err)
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

	cfg := ocelot.NewConfig(ocelot.ProfilePair3_21B, 8, 2048, 512, 512)
	cfg.Flags = ocelot.FlagPinSketchD32 | ocelot.FlagPRFAES128MMO
	cfg.SessionID[0] = 0x42

	enc, err := ocelot.NewEncoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()

	dec, err := ocelot.NewDecoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer dec.Close()

	// P2-05: empty remote frame returns OCELOT_INCOMPLETE (15)
	assertStatusCode(t, dec.IngestRemoteFrame(nil), ocelot.StatusIncomplete)

	aBytes := u64SliceToBytes(aIDs)
	bBytes := u64SliceToBytes(bIDs)

	// P0-11: reusable MtScratch zero-alloc MT ingest
	scratch, err := ocelot.NewMtScratch(cfg, 4)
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

	pkt0Cap, err := ocelot.FrameBytesBound(cfg.Profile, cfg.Flags, 0, ocelot.Packet0Cells)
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
	enc1, err := ocelot.NewEncoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer enc1.Close()
	enc2, err := ocelot.NewEncoder(cfg)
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
	cfgS3 := ocelot.NewConfig(ocelot.ProfileSingleton13B, 8, 256, 128, 64)
	cfgS3.SessionID[0] = 0x19
	encS3, err := ocelot.NewEncoder(cfgS3)
	if err != nil {
		t.Fatal(err)
	}
	defer encS3.Close()
	decS3, err := ocelot.NewDecoder(cfgS3)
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
	capS3, err := ocelot.FrameBytesBound(cfgS3.Profile, cfgS3.Flags, 0, 16)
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
	cfg := ocelot.NewConfig(ocelot.ProfilePair3_21B, 8, 256, 128, 64)
	keys := u64SliceToBytes([]uint64{1, 2, 3, 4, 5, 6, 7, 8})
	for round := 0; round < 32; round++ {
		enc, err := ocelot.NewEncoder(cfg)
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

// Regression test for P0-10: accidental value copies of Encoder, Decoder, and MtScratch
// share a single private pointer-backed owner with synchronized Close and finalizer lifetime.
func TestValueCopyCloseSafety(t *testing.T) {
	cfg := ocelot.NewConfig(ocelot.ProfilePair3_21B, 8, 256, 128, 64)
	keys := u64SliceToBytes([]uint64{10, 20, 30, 40})

	// 1. Encoder value copy: closing copy invalidates original with zero double-free / UAF.
	enc, err := ocelot.NewEncoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	encCopy := *enc
	encCopy.Close()
	enc.Close() // idempotent second close on original
	assertStatusCode(t, enc.IngestBatch(keys), ocelot.StatusBadState)
	assertStatusCode(t, encCopy.IngestBatch(keys), ocelot.StatusBadState)

	// 2. Value copy outliving original *Encoder across GC cycles (finalizer is on state, not *Encoder).
	encLive, err := ocelot.NewEncoder(cfg)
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

	// 3. Decoder value copy close safety.
	dec, err := ocelot.NewDecoder(cfg)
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
	enc2, err := ocelot.NewEncoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer enc2.Close()
	scratch, err := ocelot.NewMtScratch(cfg, 4)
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
		e, err := ocelot.NewEncoder(cfg)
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
	var zeroEnc ocelot.Encoder
	var zeroDec ocelot.Decoder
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
	cfg := ocelot.NewConfig(ocelot.ProfilePair3_21B, 8, 0, 128, 64)
	encA, err := ocelot.NewEncoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer encA.Close()
	encB, err := ocelot.NewEncoder(cfg)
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
	cfg64 := ocelot.NewConfig(ocelot.ProfilePair3_21B, 8, 256, 64, 32)
	cfg32 := ocelot.NewConfig(ocelot.ProfilePair3_21B, 8, 256, 32, 16)
	cfg32.SessionID[0] = 0x77

	enc, err := ocelot.NewEncoder(cfg64)
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()

	if err := enc.Reset(cfg32, false); err != nil {
		t.Fatal(err)
	}
	scratch32, err := ocelot.NewMtScratch(cfg32, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer scratch32.Close()

	twoKeys := u64SliceToBytes([]uint64{0x1111, 0x2222})
	if err := enc.IngestBatchMTWithScratch(twoKeys, 4, scratch32); err != nil {
		t.Fatalf("IngestBatchMTWithScratch after Reset(64->32) failed: %v", err)
	}

	// Reconcile against Decoder to verify exact sketch fidelity.
	dec, err := ocelot.NewDecoder(cfg32)
	if err != nil {
		t.Fatal(err)
	}
	defer dec.Close()
	frameCap, err := ocelot.FrameBytesBound(cfg32.Profile, cfg32.Flags, 0, 32)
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
	cfg := ocelot.NewConfig(ocelot.ProfilePair3_21B, 8, 1_000_000, 2048, 1024)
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
	scratch, err := ocelot.NewMtScratch(cfg, 8)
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
	cfg := ocelot.NewConfig(ocelot.ProfilePair3_21B, 8, 64, 64, 32)
	enc, err := ocelot.NewEncoder(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()

	dec, err := ocelot.NewDecoder(cfg)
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
	exCfg := ocelot.NewConfig(ocelot.ProfileSingleton16B, 8, 0, 1, 8)
	exCfg.Flags = ocelot.FlagPinSketchD32
	exEnc, err := ocelot.NewEncoder(exCfg)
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
	exDec, err := ocelot.NewDecoder(exCfg)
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
	stCfg := ocelot.NewConfig(ocelot.ProfileSingleton16B, 8, 0, 96, 8)
	stCfg.Flags = ocelot.FlagPinSketchD32
	stEnc, err := ocelot.NewEncoder(stCfg)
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
	stCap, err := ocelot.FrameBytesBound(stCfg.Profile, stCfg.Flags, 0, 48)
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
	stDec, err := ocelot.NewDecoder(stCfg)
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
	contIn := ocelot.WireHeader{
		Magic:        ocelot.WireMagicCont,
		VersionMajor: 1,
		VersionMinor: 0,
		Profile:      uint8(ocelot.ProfilePair3_21B),
		Flags:        uint8(ocelot.FlagPinSketchD32),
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
	cn, err := ocelot.EncodeWireHeader(contIn, contBuf)
	if err != nil || cn != ocelot.WireContHeaderBytes {
		t.Fatalf("EncodeWireHeader(CONT) = (%d, %v)", cn, err)
	}
	contOut, cConsumed, err := ocelot.DecodeWireHeader(contBuf[:cn])
	if err != nil || cConsumed != ocelot.WireContHeaderBytes {
		t.Fatalf("DecodeWireHeader(CONT) = (%d, %v)", cConsumed, err)
	}
	var zero16 [16]byte
	wantSess := [16]byte{0xAA, 0xAA, 0xAA, 0xAA}
	if contOut.VersionMajor != 1 || contOut.VersionMinor != 0 ||
		contOut.Flags != uint8(ocelot.FlagPinSketchD32) ||
		contOut.SessionID != wantSess || contOut.VTCSum128 != zero16 {
		t.Fatalf("continuation DecodeWireHeader did not zero-fill session_id[4:16] & vtc_sum128: %+v", contOut)
	}

	if err := enc.Reset(cfg, false); err != nil {
		t.Fatal(err)
	}
	emptyBuf := bytes.Repeat([]byte{0xFF}, 4096)
	en, err := enc.EmitCells(0, 4, emptyBuf)
	if err != nil {
		t.Fatal(err)
	}
	ehdr, ehBytes, err := ocelot.DecodeWireHeader(emptyBuf[:en])
	if err != nil || ehdr.VTCSum128 != zero16 {
		t.Fatalf("reset(keepKeys=false) VTC not zero-filled: err=%v hdr=%+v", err, ehdr)
	}
	for i := ehBytes; i < en; i++ {
		if emptyBuf[i] != 0 {
			t.Fatalf("reset(keepKeys=false) emitted non-zero cell byte at %d: 0x%02x", i, emptyBuf[i])
		}
	}
}


func TestOcelotV2AllProfilesAndLookup(t *testing.T) {
	var sid [16]byte
	var exp [32]byte
	for i := range sid {
		sid[i] = byte(0x31 + i)
	}
	for i := range exp {
		exp[i] = byte(0x71 + i)
	}

	profiles := []ocelot.V2Profile{
		ocelot.V2ProfileSLPB8,
		ocelot.V2ProfileT3Indexed46,
		ocelot.V2ProfileT5ACyclic32,
		ocelot.V2ProfileT5CLookup32,
	}

	for _, prof := range profiles {
		kb := uint32(8)
		if prof == ocelot.V2ProfileT5ACyclic32 || prof == ocelot.V2ProfileT5CLookup32 {
			kb = 32
		}
		for _, twoFl := range []bool{false, true} {
			useCB := prof == ocelot.V2ProfileT5CLookup32 && twoFl
			flags := ocelot.V2FlagJrIRS
			if twoFl {
				flags |= ocelot.V2FlagTwoFlight
			}
			maxKeys := uint32(256)
			if useCB {
				maxKeys = 0
			}
			cfg := ocelot.V2Config{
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

			enc, err := ocelot.NewV2Encoder(cfg)
			if err != nil {
				t.Fatalf("NewV2Encoder(%v): %v", prof, err)
			}
			enc2, err := ocelot.NewV2Encoder(cfg)
			if err != nil {
				enc.Close()
				t.Fatalf("NewV2Encoder2(%v): %v", prof, err)
			}
			dec, err := ocelot.NewV2Decoder(cfg)
			if err != nil {
				enc.Close()
				enc2.Close()
				t.Fatalf("NewV2Decoder(%v): %v", prof, err)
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

			f1, err := enc.EmitFlight1(ocelot.V2TierAuto)
			if err != nil {
				t.Fatalf("EmitFlight1: %v", err)
			}
			wh, err := ocelot.DecodeV2WireHeader(f1)
			if err != nil || wh.Magic != ocelot.V2WireMagic || wh.SenderCount != 53 {
				t.Fatalf("DecodeV2WireHeader = (%+v, %v)", wh, err)
			}

			req, err := dec.ProcessFrame(f1)
			if err != nil {
				t.Fatalf("ProcessFrame(f1): %v", err)
			}
			for r := 0; req != nil; r++ {
				if r >= 3 {
					t.Fatalf("too many flights")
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
			gotRem, gotLoc, err := dec.ExtractDiff()
			if err != nil || len(gotRem) != 17*int(kb) || len(gotLoc) != 11*int(kb) {
				t.Fatalf("ExtractDiff len=(%d, %d), err=%v", len(gotRem), len(gotLoc), err)
			}

			enc.Close()
			enc2.Close()
			dec.Close()
		}
	}
}
