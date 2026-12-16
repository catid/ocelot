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
	if _, _, err := ocelot.DecodeWireHeader(nil); err == nil {
		t.Fatalf("expected error on empty wire header")
	} else {
		var se ocelot.StatusError
		if !errors.As(err, &se) || se.Code != ocelot.StatusIncomplete {
			t.Fatalf("expected OCELOT_INCOMPLETE (%d), got %v", ocelot.StatusIncomplete, err)
		}
	}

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
	if err := dec.IngestRemoteFrame(nil); err == nil {
		t.Fatalf("expected error on empty remote frame")
	} else {
		var se ocelot.StatusError
		if !errors.As(err, &se) || se.Code != ocelot.StatusIncomplete {
			t.Fatalf("expected OCELOT_INCOMPLETE (%d), got %v", ocelot.StatusIncomplete, err)
		}
	}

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
