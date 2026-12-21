package ocelot

import (
	"encoding/binary"
	"math"
	"math/bits"
	"testing"
)

func makeU64Keys(vals []uint64) []byte {
	out := make([]byte, len(vals)*8)
	for i, v := range vals {
		binary.LittleEndian.PutUint64(out[i*8:(i+1)*8], v)
	}
	return out
}

func TestCheckedSizeToIntOverflowGuard(t *testing.T) {
	// O-8: Verify size_t -> int overflow guard works cleanly on boundary values.
	if _, err := checkedSizeToInt(0); err != nil {
		t.Fatalf("0 failed: %v", err)
	}
	if v, err := checkedSizeToInt(12345); err != nil || v != 12345 {
		t.Fatalf("12345 failed: v=%d err=%v", v, err)
	}
	hi := uint64(1) << (bits.UintSize - 4)
	if _, err := checkedMulSize(sizeFromUint64(hi), 32); err == nil {
		t.Fatalf("expected overflow error on 2^(UintSize-4) * 32")
	}
	if math.MaxInt == math.MaxInt32 {
		if _, err := checkedSizeToInt(1 << 31); err == nil {
			t.Fatalf("expected StatusInvalidSize on 32-bit int overflow")
		}
	}
}

func TestThreadPoolFailClosedAndExactSingleWorkerWakeups(t *testing.T) {
	// O-7: Partial worker spawn failure MUST fail closed with StatusCapacity.
	if _, err := newThreadPoolImpl(4, 2); err == nil {
		t.Fatalf("expected fail-closed error on partial worker spawn failure")
	} else if se, ok := err.(StatusError); !ok || se.Code != StatusCapacity {
		t.Fatalf("expected StatusCapacity, got %v", err)
	}

	// O-18: 2T job on an 8T pool wakes strictly 1 auxiliary worker per dispatch (not 7!).
	pool8, err := NewThreadPool(8)
	if err != nil {
		t.Fatalf("NewThreadPool(8): %v", err)
	}
	defer pool8.Close()

	var sid [16]byte
	sid[0] = 0x51
	cfg := NewSyncConfigPublic(8, OrientMemberIndex, StorageNone, 0, 1024, sid)
	plan2, err := cfg.Plan(2)
	if err != nil {
		t.Fatalf("Plan(2): %v", err)
	}
	scr, err := NewMtScratchWithPool(pool8, plan2.EncoderScratchBytes)
	if err != nil {
		t.Fatalf("NewMtScratchWithPool: %v", err)
	}
	defer scr.Close()

	enc2, err := NewSyncEncoderWithScratch(cfg, 2, scr)
	if err != nil {
		t.Fatalf("NewSyncEncoderWithScratch: %v", err)
	}
	defer enc2.Close()

	vals := make([]uint64, 4096)
	for i := range vals {
		vals[i] = uint64(i + 1)
	}
	keys := makeU64Keys(vals)

	_, cr0, d0, w0 := pool8.stats()
	if err := enc2.IngestBatch(keys); err != nil {
		t.Fatalf("IngestBatch: %v", err)
	}
	frameBuf := make([]byte, plan2.MaxFrameBytes)
	if _, err := enc2.EmitFrameInto(frameBuf); err != nil {
		t.Fatalf("EmitFrameInto: %v", err)
	}
	nw, cr1, d1, w1 := pool8.stats()
	if nw != 7 || cr1 != cr0 {
		t.Fatalf("unexpected pool workers=%d created=%d->%d", nw, cr0, cr1)
	}
	dd := d1 - d0
	wd := w1 - w0
	if dd == 0 || wd != dd {
		t.Fatalf("O-18 invariant violated: expected 1 aux wakeup per 2T dispatch on 8T pool (dispatches=%d, wakeups=%d)", dd, wd)
	}
}

func TestZeroAllocsSteadyStateStreamAndSyncMT(t *testing.T) {
	// Zero Go heap allocations in steady-state 4T Stream + Sync loops (including stateful 32-shard receiver!)
	remVals := make([]uint64, 8198)
	locVals := make([]uint64, 8196)
	for i := 0; i < 8192; i++ {
		v := uint64(i+1) * 0x9E3779B97F4A7C15
		remVals[i] = v
		locVals[i] = v
	}
	for i := 0; i < 6; i++ {
		remVals[8192+i] = 0xAA000000 + uint64(i)
	}
	for i := 0; i < 4; i++ {
		locVals[8192+i] = 0xBB000000 + uint64(i)
	}
	remBytes := makeU64Keys(remVals)
	locBytes := makeU64Keys(locVals)

	streamCfg := NewStreamConfig(8, CellPair3, 16384, 256, 128)
	streamCfg.SessionID[0] = 0x42
	encScr, err := NewStreamEncoderMtScratch(streamCfg, 4)
	if err != nil {
		t.Fatalf("NewStreamEncoderMtScratch: %v", err)
	}
	defer encScr.Close()
	decScr, err := NewStreamDecoderMtScratch(streamCfg, 4)
	if err != nil {
		t.Fatalf("NewStreamDecoderMtScratch: %v", err)
	}
	defer decScr.Close()

	enc, err := NewStreamEncoderWithScratch(streamCfg, 4, encScr)
	if err != nil {
		t.Fatalf("NewStreamEncoderWithScratch: %v", err)
	}
	defer enc.Close()
	dec, err := NewStreamDecoderWithScratch(streamCfg, 4, decScr)
	if err != nil {
		t.Fatalf("NewStreamDecoderWithScratch: %v", err)
	}
	defer dec.Close()

	frameCap, err := enc.Plan().FrameBytes(0, 128)
	if err != nil {
		t.Fatalf("FrameBytes: %v", err)
	}
	frameBuf := make([]byte, frameCap)
	outR := make([]byte, 16*8)
	outL := make([]byte, 16*8)

	// Warmup
	if err := enc.IngestBatch(remBytes); err != nil {
		t.Fatalf("warmup enc: %v", err)
	}
	if err := dec.IngestLocalBatch(locBytes); err != nil {
		t.Fatalf("warmup dec: %v", err)
	}

	_, _, sd0, _ := encScr.state.pool.stats()
	_, _, dd0, _ := decScr.state.pool.stats()
	allocsStream := testing.AllocsPerRun(5, func() {
		if err := enc.Reset(nil, false); err != nil {
			t.Fatalf("enc.Reset: %v", err)
		}
		if err := dec.Reset(nil, false); err != nil {
			t.Fatalf("dec.Reset: %v", err)
		}
		if err := enc.IngestBatch(remBytes); err != nil {
			t.Fatalf("enc.IngestBatch: %v", err)
		}
		if err := dec.IngestLocalBatch(locBytes); err != nil {
			t.Fatalf("dec.IngestLocalBatch: %v", err)
		}
		n, err := enc.EmitCellsInto(0, 128, frameBuf)
		if err != nil {
			t.Fatalf("EmitCellsInto: %v", err)
		}
		if err := dec.IngestFrame(frameBuf[:n]); err != nil {
			t.Fatalf("IngestFrame: %v", err)
		}
		prog, err := dec.Poll(^uint32(0), true)
		if err != nil || !prog.IsVerified() || prog.RemoteCount != 6 || prog.LocalCount != 4 {
			t.Fatalf("Poll: %+v %v", prog, err)
		}
		rn, ln, err := dec.ExtractDiffInto(outR, outL)
		if err != nil || rn != 6 || ln != 4 {
			t.Fatalf("ExtractDiffInto: %d %d %v", rn, ln, err)
		}
	})
	_, _, sd1, _ := encScr.state.pool.stats()
	_, _, dd1, _ := decScr.state.pool.stats()
	if allocsStream != 0 {
		t.Fatalf("expected 0 Go allocs/run in 4T Stream hot loop, got %.2f", allocsStream)
	}
	if sd1 <= sd0 || dd1 <= dd0 {
		t.Fatalf("expected MT dispatches in both StreamEncoder (%d->%d) and stateful StreamDecoder (%d->%d)", sd0, sd1, dd0, dd1)
	}

	// Sync 4T zero-alloc loop
	var sid [16]byte
	sid[0] = 0x55
	var exp [32]byte
	exp[0] = 0x7E
	syncEncCfg := NewSyncConfigAuthenticated(8, OrientMemberIndex, StorageNone, 0, 2500, sid, exp)
	syncDecCfg := syncEncCfg
	syncDecCfg.Storage = StorageOwnedIndex
	syncDecCfg.MaxKeys = 16384

	sEncScr, err := NewSyncEncoderMtScratch(syncEncCfg, 4)
	if err != nil {
		t.Fatalf("NewSyncEncoderMtScratch: %v", err)
	}
	defer sEncScr.Close()
	sDecScr, err := NewSyncDecoderMtScratch(syncDecCfg, 4)
	if err != nil {
		t.Fatalf("NewSyncDecoderMtScratch: %v", err)
	}
	defer sDecScr.Close()

	sEnc, err := NewSyncEncoderWithScratch(syncEncCfg, 4, sEncScr)
	if err != nil {
		t.Fatalf("NewSyncEncoderWithScratch: %v", err)
	}
	defer sEnc.Close()
	sDec, err := NewSyncDecoderWithScratch(syncDecCfg, 4, sDecScr)
	if err != nil {
		t.Fatalf("NewSyncDecoderWithScratch: %v", err)
	}
	defer sDec.Close()

	sFrame := make([]byte, sEnc.Plan().MaxFrameBytes)
	allocsSync := testing.AllocsPerRun(5, func() {
		if err := sEnc.Reset(nil); err != nil {
			t.Fatalf("sEnc.Reset: %v", err)
		}
		if err := sDec.Reset(nil); err != nil {
			t.Fatalf("sDec.Reset: %v", err)
		}
		if err := sEnc.IngestBatch(remBytes); err != nil {
			t.Fatalf("sEnc.IngestBatch: %v", err)
		}
		if err := sDec.IngestLocalBatch(locBytes); err != nil {
			t.Fatalf("sDec.IngestLocalBatch: %v", err)
		}
		for {
			fn, err := sEnc.EmitFrameInto(sFrame)
			if err != nil {
				t.Fatalf("EmitFrameInto: %v", err)
			}
			if err := sDec.IngestFrame(sFrame[:fn]); err != nil {
				t.Fatalf("IngestFrame: %v", err)
			}
			p, err := sDec.Poll()
			if err != nil {
				t.Fatalf("Poll: %v", err)
			}
			if p.IsVerified() {
				break
			}
		}
		rn, ln, err := sDec.ExtractDiffInto(outR, outL)
		if err != nil || rn != 6 || ln != 4 {
			t.Fatalf("ExtractDiffInto: %d %d %v", rn, ln, err)
		}
	})
	if allocsSync != 0 {
		t.Fatalf("expected 0 Go allocs/run in 4T Sync hot loop, got %.2f", allocsSync)
	}
}
