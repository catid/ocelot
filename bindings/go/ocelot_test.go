package ocelot_test

import (
	"bytes"
	"encoding/binary"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"

	ocelot "github.com/catid/ocelot/bindings/go"
)

func u64sToLE(vals []uint64) []byte {
	out := make([]byte, len(vals)*8)
	for i, v := range vals {
		binary.LittleEndian.PutUint64(out[i*8:(i+1)*8], v)
	}
	return out
}

func decodeHexBlob(t *testing.T, s string) []byte {
	t.Helper()
	if s == "" || s == "-" {
		return nil
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("bad hex %q: %v", s, err)
	}
	return b
}

func TestDiagnosticsAnd20BContWireHeader(t *testing.T) {
	if ocelot.APIVersion() != ocelot.APIVersionConst {
		t.Fatalf("api version mismatch: %d", ocelot.APIVersion())
	}
	if ocelot.WorkspaceAlignment() != 64 {
		t.Fatalf("alignment mismatch: %d", ocelot.WorkspaceAlignment())
	}
	isa, err := ocelot.ActiveISA(ocelot.ISAScalar)
	if err != nil || isa != ocelot.ISAScalar {
		t.Fatalf("ActiveISA(Scalar): isa=%v err=%v", isa, err)
	}
	if ocelot.StreamEstimatedWireCrossover(10000, 8) == 0 {
		t.Fatalf("expected non-zero crossover")
	}
	if ocelot.StreamBurstInterleave32Frame(0) != 0 {
		t.Fatalf("expected interleave32(0) == 0")
	}
	if ocelot.StreamScheduleTxFrame(0, 4, true) != 0 {
		t.Fatalf("expected schedule(0) == 0")
	}

	var sid [16]byte
	for i := range sid {
		sid[i] = byte(0x10 + i)
	}
	planCfg := ocelot.NewStreamConfig(8, 0, 128, 32)
	plan, err := planCfg.Plan(1)
	if err != nil {
		t.Fatalf("Plan: %v", err)
	}
	anchor := ocelot.StreamWireHeader{
		Magic:        ocelot.StreamWireMagicAnchor,
		VersionMajor: ocelot.StreamWireMajor,
		VersionMinor: ocelot.StreamWireMinor,
		Profile:      plan.WireProfile,
		Flags:        plan.WireFlags,
		CellStart:    0,
		CellCount:    16,
		SessionID:    sid,
	}
	encA, err := anchor.Encode()
	if err != nil || len(encA) != ocelot.StreamWireHeaderBytes {
		t.Fatalf("anchor encode: len=%d err=%v", len(encA), err)
	}
	decA, nA, err := ocelot.DecodeStreamWireHeader(encA)
	if err != nil || nA != 48 || decA.SessionID != sid {
		t.Fatalf("anchor decode: n=%d dec=%+v err=%v", nA, decA, err)
	}

	cont := anchor
	cont.Magic = ocelot.StreamWireMagicCont
	cont.CellStart = 16
	cont.CellCount = 32
	encC, err := cont.Encode()
	if err != nil || len(encC) != ocelot.StreamWireContHeaderBytes {
		t.Fatalf("cont encode: len=%d (expected 20) err=%v", len(encC), err)
	}
	decC, nC, err := ocelot.DecodeStreamWireHeader(encC)
	if err != nil || nC != 20 || !bytes.Equal(decC.SessionID[:8], sid[:8]) {
		t.Fatalf("cont decode: n=%d dec=%+v err=%v", nC, decC, err)
	}
}

func TestStreamOrthogonalProfilesDuplicatesLiveOpsAndMerge(t *testing.T) {
	type spec struct {
		kb    uint8
		cw    ocelot.CountWidth
		sched ocelot.Schedule
		prf   ocelot.Prf
	}
	cases := []spec{
		{4, ocelot.CountPacked8, ocelot.SchedAuto, ocelot.PrfAes128Mmo},
		{8, ocelot.CountPacked8Tag24, ocelot.SchedBeta120, ocelot.PrfSipHash24},
		{8, ocelot.CountAligned32, ocelot.SchedHarmonic, ocelot.PrfAes128Mmo},
		{16, ocelot.CountPacked8, ocelot.SchedBeta162, ocelot.PrfAes128Mmo},
		{32, ocelot.CountPacked8, ocelot.SchedAuto, ocelot.PrfAes128Mmo},
	}

	for _, tc := range cases {
		cfg := ocelot.NewStreamConfig(tc.kb, 4096, 256, 64)
		cfg.CountWidth = tc.cw
		cfg.Schedule = tc.sched
		cfg.Prf = tc.prf
		cfg.SessionID[0] = tc.kb

		enc, err := ocelot.NewStreamEncoderWithThreads(cfg, 4)
		if err != nil {
			t.Fatalf("NewStreamEncoderWithThreads(%+v): %v", tc, err)
		}
		dec, err := ocelot.NewStreamDecoderWithThreads(cfg, 4)
		if err != nil {
			enc.Close()
			t.Fatalf("NewStreamDecoderWithThreads(%+v): %v", tc, err)
		}

		kb := int(tc.kb)
		rem := make([]byte, 2500*kb)
		loc := make([]byte, 2498*kb)
		for i := 0; i < 2495; i++ {
			v := uint32(uint64(i+1) * 0x9E3779B97F4A7C15)
			binary.LittleEndian.PutUint32(rem[i*kb:], v)
			binary.LittleEndian.PutUint32(loc[i*kb:], v)
		}
		for i := 0; i < 5; i++ {
			binary.LittleEndian.PutUint32(rem[(2495+i)*kb:], 0xAA000000+uint32(i))
		}
		for i := 0; i < 3; i++ {
			binary.LittleEndian.PutUint32(loc[(2495+i)*kb:], 0xBB000000+uint32(i))
		}

		if err := enc.IngestBatch(rem); err != nil {
			t.Fatalf("enc.IngestBatch: %v", err)
		}
		if err := dec.IngestLocalBatch(loc); err != nil {
			t.Fatalf("dec.IngestLocalBatch: %v", err)
		}
		frame0, err := enc.EmitCells(0, 64)
		if err != nil {
			t.Fatalf("EmitCells(0,64): %v", err)
		}
		frame1, err := enc.EmitCells(64, 64)
		if err != nil {
			t.Fatalf("EmitCells(64,64): %v", err)
		}
		// Ingest + benign duplicate retransmission (O-32)!
		if err := dec.IngestFrame(frame0); err != nil {
			t.Fatalf("IngestFrame(0): %v", err)
		}
		if err := dec.IngestFrame(frame0); err != nil {
			t.Fatalf("duplicate IngestFrame(0) should be benign no-op: %v", err)
		}
		if !dec.HasAnchor() || dec.ContiguousPrefixCells() != 64 {
			t.Fatalf("anchor/prefix mismatch: anchor=%v prefix=%d", dec.HasAnchor(), dec.ContiguousPrefixCells())
		}
		if err := dec.IngestFrame(frame1); err != nil {
			t.Fatalf("IngestFrame(1): %v", err)
		}
		if err := dec.IngestFrame(frame1); err != nil {
			t.Fatalf("duplicate IngestFrame(1) should be benign no-op: %v", err)
		}
		prog, err := dec.Poll(^uint32(0), true)
		if err != nil || !prog.IsVerified() || prog.RemoteCount != 5 || prog.LocalCount != 3 {
			t.Fatalf("Poll(%+v): prog=%+v err=%v", tc, prog, err)
		}
		var viewR, viewL []byte
		if err := dec.WithDiffView(func(view ocelot.DiffView) error {
			if view.RemoteCount != 5 || view.LocalCount != 3 {
				t.Fatalf("WithDiffView: %+v", view)
			}
			viewR = append([]byte(nil), view.RemoteOnly...)
			viewL = append([]byte(nil), view.LocalOnly...)
			return nil
		}); err != nil {
			t.Fatalf("WithDiffView: %v", err)
		}
		outR, outL, err := dec.ExtractDiff()
		if err != nil || !bytes.Equal(outR, viewR) || !bytes.Equal(outL, viewL) {
			t.Fatalf("ExtractDiff mismatch: %v", err)
		}
		enc.Close()
		dec.Close()
	}

	// AddKey, RemoveKey, MergePartial & self-merge rejection
	cfg := ocelot.NewStreamConfig(8, 128, 128, 32)
	cfg.SessionID[0] = 0x99
	e1, err := ocelot.NewStreamEncoder(cfg)
	if err != nil {
		t.Fatalf("NewStreamEncoder e1: %v", err)
	}
	defer e1.Close()
	e2, err := ocelot.NewStreamEncoder(cfg)
	if err != nil {
		t.Fatalf("NewStreamEncoder e2: %v", err)
	}
	defer e2.Close()

	k1 := u64sToLE([]uint64{101})
	k2 := u64sToLE([]uint64{202})
	k3 := u64sToLE([]uint64{303})
	if err := e1.AddKey(k1); err != nil {
		t.Fatalf("AddKey k1: %v", err)
	}
	if err := e1.AddKey(k2); err != nil {
		t.Fatalf("AddKey k2: %v", err)
	}
	if err := e1.RemoveKey(k2); err != nil {
		t.Fatalf("RemoveKey k2: %v", err)
	}
	if err := e2.AddKey(k3); err != nil {
		t.Fatalf("AddKey k3: %v", err)
	}
	if err := e1.MergePartial(e1); err == nil {
		t.Fatalf("expected self-merge error")
	}
	if err := e1.MergePartial(e2); err != nil {
		t.Fatalf("MergePartial: %v", err)
	}
}

func TestSyncSecurityEmptySliceMTU0SortedViewAndHeterogeneousMulticast(t *testing.T) {
	// O-6 / O-31: All-zero session_id rejected; missing exporter without PublicSession rejected.
	zeroCfg := ocelot.NewSyncConfigPublic(8, ocelot.OrientMod4, ocelot.StorageNone, 0, 1024, [16]byte{})
	if _, err := zeroCfg.Plan(1); err == nil {
		t.Fatalf("expected error on all-zero session_id")
	}
	var sid [16]byte
	sid[0] = 0x33
	missingOptIn := ocelot.SyncConfig{
		KeyBytes:      8,
		Orientation:   ocelot.OrientMod4,
		Storage:       ocelot.StorageNone,
		HeadMoments:   12,
		MTUBytes:      0, // O-10: normalizes to 1408
		MaxDiff:       1024,
		SessionID:     sid,
		PublicSession: false,
	}
	if missingOptIn.EffectiveMTUBytes() != ocelot.SyncDefaultMTU {
		t.Fatalf("expected EffectiveMTUBytes == 1408")
	}
	if _, err := missingOptIn.Plan(1); err == nil {
		t.Fatalf("expected rejection when Exporter == nil && !PublicSession")
	} else if se, ok := err.(ocelot.StatusError); !ok || se.Code != ocelot.StatusInvalidInput {
		t.Fatalf("expected StatusInvalidInput, got %v", err)
	}
	missingOptIn.PublicSession = true
	plan0, err := missingOptIn.Plan(1)
	if err != nil || plan0.MaxFrameBytes != 1408 {
		t.Fatalf("mtu=0 normalization failed: plan=%+v err=%v", plan0, err)
	}

	// O-10 + O-20(b) + O-31: 1-to-3 heterogeneous multicast (sender max_diff=100k -> receivers {1024, 10k, 100k})
	// exercising empty-slice ingest, OwnedIndex, runtime.Pinner SortedView (under cgocheck2!), and Mod4 stateless.
	var exp [32]byte
	for i := range exp {
		exp[i] = 0xA7
	}
	var msid [16]byte
	for i := range msid {
		msid[i] = 0x88
	}
	encCfg := ocelot.NewSyncConfigAuthenticated(8, ocelot.OrientMod4, ocelot.StorageNone, 0, 100000, msid, exp)
	enc, err := ocelot.NewSyncEncoderWithThreads(encCfg, 4)
	if err != nil {
		t.Fatalf("NewSyncEncoderWithThreads: %v", err)
	}
	defer enc.Close()

	common := make([]uint64, 512)
	for i := range common {
		common[i] = uint64(i+1) * 0x9E3779B97F4A7C15
	}
	remOnly := []uint64{0x1111, 0x2222, 0x3333, 0x4444}
	locOnly := []uint64{0x5555, 0x6666, 0x7777}
	remKeys := u64sToLE(append(append([]uint64(nil), common...), remOnly...))
	locKeys := u64sToLE(append(append([]uint64(nil), common...), locOnly...))

	// Sort locKeys in ascending unsigned bytewise (memcmp) order for StorageSortedView.
	sortedLoc := make([]byte, len(locKeys))
	copy(sortedLoc, locKeys)
	chunks := make([][]byte, len(sortedLoc)/8)
	for i := range chunks {
		chunks[i] = append([]byte(nil), sortedLoc[i*8:(i+1)*8]...)
	}
	sort.Slice(chunks, func(i, j int) bool { return bytes.Compare(chunks[i], chunks[j]) < 0 })
	sortedLoc = sortedLoc[:0]
	for _, c := range chunks {
		sortedLoc = append(sortedLoc, c...)
	}

	// Empty slice ingest (O-10) must succeed cleanly!
	if err := enc.IngestBatch(nil); err != nil {
		t.Fatalf("empty nil ingest: %v", err)
	}
	if err := enc.IngestBatch([]byte{}); err != nil {
		t.Fatalf("empty slice ingest: %v", err)
	}
	if err := enc.IngestBatch(remKeys); err != nil {
		t.Fatalf("enc.IngestBatch: %v", err)
	}

	// 3 heterogeneous receivers: max_diff = 1024 (OwnedIndex), 10000 (SortedView), 100000 (Stateless Mod4)
	d1Cfg := ocelot.NewSyncConfigAuthenticated(8, ocelot.OrientMod4, ocelot.StorageOwnedIndex, 2048, 1024, msid, exp)
	d2Cfg := ocelot.NewSyncConfigAuthenticated(8, ocelot.OrientMod4, ocelot.StorageSortedView, 0, 10000, msid, exp)
	d3Cfg := ocelot.NewSyncConfigAuthenticated(8, ocelot.OrientMod4, ocelot.StorageNone, 0, 100000, msid, exp)

	d1, err := ocelot.NewSyncDecoderWithThreads(d1Cfg, 4)
	if err != nil {
		t.Fatalf("d1: %v", err)
	}
	defer d1.Close()
	d2, err := ocelot.NewSyncDecoderWithThreads(d2Cfg, 4)
	if err != nil {
		t.Fatalf("d2: %v", err)
	}
	defer d2.Close()
	d3, err := ocelot.NewSyncDecoder(d3Cfg)
	if err != nil {
		t.Fatalf("d3: %v", err)
	}
	defer d3.Close()

	if err := d1.IngestLocalBatch([]byte{}); err != nil {
		t.Fatalf("d1 empty ingest: %v", err)
	}
	if err := d1.IngestLocalBatch(locKeys); err != nil {
		t.Fatalf("d1 ingest: %v", err)
	}
	if err := d2.SetSortedLocal(sortedLoc); err != nil {
		t.Fatalf("d2 SetSortedLocal: %v", err)
	}
	if err := d3.IngestLocalBatch(locKeys); err != nil {
		t.Fatalf("d3 ingest: %v", err)
	}

	// Force GC between SetSortedLocal and Poll to verify Pinner soundness under cgocheck2!
	runtime.GC()

	s1, s2, s3 := false, false, false
	for !(s1 && s2 && s3) {
		fr, err := enc.EmitFrame()
		if err != nil {
			t.Fatalf("EmitFrame: %v", err)
		}
		if !s1 {
			if err := d1.IngestFrame(fr); err != nil {
				t.Fatalf("d1.IngestFrame: %v", err)
			}
			p, err := d1.Poll()
			if err != nil {
				t.Fatalf("d1.Poll: %v", err)
			}
			s1 = p.IsVerified()
		}
		if !s2 {
			if err := d2.IngestFrame(fr); err != nil {
				t.Fatalf("d2.IngestFrame: %v", err)
			}
			p, err := d2.Poll()
			if err != nil {
				t.Fatalf("d2.Poll: %v", err)
			}
			s2 = p.IsVerified()
		}
		if !s3 {
			if err := d3.IngestFrame(fr); err != nil {
				t.Fatalf("d3.IngestFrame: %v", err)
			}
			p, err := d3.Poll()
			if err != nil {
				t.Fatalf("d3.Poll: %v", err)
			}
			s3 = p.IsVerified()
		}
	}

	var r1, l1, r2, l2, r3, l3 []byte
	var rc1, lc1 int
	if err := d1.WithDiffView(func(v ocelot.DiffView) error {
		rc1, lc1 = v.RemoteCount, v.LocalCount
		r1 = append([]byte(nil), v.RemoteOnly...)
		l1 = append([]byte(nil), v.LocalOnly...)
		return nil
	}); err != nil {
		t.Fatalf("d1.WithDiffView: %v", err)
	}
	if err := d2.WithDiffView(func(v ocelot.DiffView) error {
		r2 = append([]byte(nil), v.RemoteOnly...)
		l2 = append([]byte(nil), v.LocalOnly...)
		return nil
	}); err != nil {
		t.Fatalf("d2.WithDiffView: %v", err)
	}
	if err := d3.WithDiffView(func(v ocelot.DiffView) error {
		r3 = append([]byte(nil), v.RemoteOnly...)
		l3 = append([]byte(nil), v.LocalOnly...)
		return nil
	}); err != nil {
		t.Fatalf("d3.WithDiffView: %v", err)
	}
	if rc1 != 4 || lc1 != 3 ||
		!bytes.Equal(r1, r2) || !bytes.Equal(r1, r3) ||
		!bytes.Equal(l1, l2) || !bytes.Equal(l1, l3) {
		t.Fatalf("heterogeneous multicast diff mismatch")
	}
	er1, el1, err := d1.ExtractDiff()
	if err != nil || !bytes.Equal(er1, r1) || !bytes.Equal(el1, l1) {
		t.Fatalf("d1.ExtractDiff mismatch: err=%v", err)
	}
}

func TestConcurrentCloseAndValueCopySafety(t *testing.T) {
	var sid [16]byte
	sid[0] = 0x71
	cfg := ocelot.NewSyncConfigPublic(8, ocelot.OrientMod4, ocelot.StorageNone, 0, 128, sid)
	enc, err := ocelot.NewSyncEncoder(cfg)
	if err != nil {
		t.Fatalf("NewSyncEncoder: %v", err)
	}
	copied := *enc
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			batch := u64sToLE([]uint64{1, 2, 3})
			for j := 0; j < 64; j++ {
				_ = enc.IngestBatch(batch)
			}
		}()
	}
	for i := 0; i < 4; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			copied.Close()
		}()
	}
	close(start)
	wg.Wait()
	if err := enc.IngestBatch(u64sToLE([]uint64{1})); err == nil {
		t.Fatalf("expected StatusBadState after Close")
	}
}

func TestOcsy4LangKatParity(t *testing.T) {
	katPath := filepath.Join("..", "..", "tests", "vectors", "ocsy_4lang_kats.txt")
	rawBytes, err := os.ReadFile(katPath)
	if err != nil {
		t.Fatalf("read %s: %v", katPath, err)
	}

	posCnt, negHdrCnt, negDecCnt := 0, 0, 0
	for _, rawLine := range strings.Split(string(rawBytes), "\n") {
		line := strings.TrimRight(rawLine, "\r\n")
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		cols := strings.Split(line, "\t")
		switch cols[0] {
		case "POS":
			if len(cols) != 15 {
				t.Fatalf("POS column count %d", len(cols))
			}
			posCnt++
			name := cols[1]
			kb, _ := strconv.Atoi(cols[2])
			mode, _ := strconv.Atoi(cols[3])
			g24, _ := strconv.Atoi(cols[4])
			maxKeys, _ := strconv.Atoi(cols[5])
			maxDiff, _ := strconv.Atoi(cols[6])
			mtu, _ := strconv.Atoi(cols[7])
			sidSlice := decodeHexBlob(t, cols[8])
			var sid [16]byte
			copy(sid[:], sidSlice)
			expSlice := decodeHexBlob(t, cols[9])
			remKeys := decodeHexBlob(t, cols[10])
			locKeys := decodeHexBlob(t, cols[11])
			frameHexes := strings.Split(cols[12], ",")
			expRem := decodeHexBlob(t, cols[13])
			expLoc := decodeHexBlob(t, cols[14])

			orient := ocelot.OrientMemberIndex
			if mode == 2 {
				orient = ocelot.OrientMod4
			}
			decStorage := ocelot.StorageOwnedIndex
			if mode == 1 {
				decStorage = ocelot.StorageSortedView
			} else if mode == 2 {
				decStorage = ocelot.StorageNone
			}

			var encCfg ocelot.SyncConfig
			if len(expSlice) == 32 {
				var exp [32]byte
				copy(exp[:], expSlice)
				encCfg = ocelot.NewSyncConfigAuthenticated(uint8(kb), orient, ocelot.StorageNone, 0, uint32(maxDiff), sid, exp)
			} else {
				encCfg = ocelot.NewSyncConfigPublic(uint8(kb), orient, ocelot.StorageNone, 0, uint32(maxDiff), sid)
			}
			if g24 != 0 {
				encCfg.HeadMoments = 24
			}
			encCfg.MTUBytes = uint16(mtu)

			decCfg := encCfg
			decCfg.Storage = decStorage
			if decStorage == ocelot.StorageOwnedIndex {
				decCfg.MaxKeys = uint32(maxKeys)
			} else {
				decCfg.MaxKeys = 0
			}

			enc, err := ocelot.NewSyncEncoder(encCfg)
			if err != nil {
				t.Fatalf("POS %s NewSyncEncoder: %v", name, err)
			}
			if err := enc.IngestBatch(remKeys); err != nil {
				enc.Close()
				t.Fatalf("POS %s enc.IngestBatch: %v", name, err)
			}
			frames := make([][]byte, len(frameHexes))
			for fi, fh := range frameHexes {
				expFr := decodeHexBlob(t, fh)
				gotFr, err := enc.EmitFrame()
				if err != nil {
					enc.Close()
					t.Fatalf("POS %s EmitFrame[%d]: %v", name, fi, err)
				}
				if !bytes.Equal(gotFr, expFr) {
					enc.Close()
					t.Fatalf("POS %s frame %d wire mismatch", name, fi)
				}
				frames[fi] = expFr
			}
			enc.Close()

			dec, err := ocelot.NewSyncDecoder(decCfg)
			if err != nil {
				t.Fatalf("POS %s NewSyncDecoder: %v", name, err)
			}
			if mode == 1 {
				if err := dec.SetSortedLocal(locKeys); err != nil {
					dec.Close()
					t.Fatalf("POS %s SetSortedLocal: %v", name, err)
				}
			} else {
				if err := dec.IngestLocalBatch(locKeys); err != nil {
					dec.Close()
					t.Fatalf("POS %s IngestLocalBatch: %v", name, err)
				}
			}
			solved := false
			for fi, fr := range frames {
				hdr, err := ocelot.DecodeSyncWireHeader(fr)
				if err != nil || int(hdr.FrameSeq) != fi {
					dec.Close()
					t.Fatalf("POS %s DecodeSyncWireHeader[%d]: %+v %v", name, fi, hdr, err)
				}
				if err := dec.IngestFrame(fr); err != nil {
					dec.Close()
					t.Fatalf("POS %s IngestFrame[%d]: %v", name, fi, err)
				}
				prog, err := dec.Poll()
				if err != nil {
					dec.Close()
					t.Fatalf("POS %s Poll[%d]: %v", name, fi, err)
				}
				if fi+1 < len(frames) {
					if prog.Kind != ocelot.ProgressNeedInput {
						dec.Close()
						t.Fatalf("POS %s expected NeedInput at frame %d, got %+v", name, fi, prog)
					}
				} else {
					if !prog.IsVerified() {
						dec.Close()
						t.Fatalf("POS %s expected Verified at final frame, got %+v", name, prog)
					}
					solved = true
				}
			}
			if !solved {
				dec.Close()
				t.Fatalf("POS %s never solved", name)
			}
			outR, outL, err := dec.ExtractDiff()
			dec.Close()
			if err != nil || !bytes.Equal(outR, expRem) || !bytes.Equal(outL, expLoc) {
				t.Fatalf("POS %s diff mismatch: err=%v", name, err)
			}

		case "NEG_HDR":
			if len(cols) != 3 {
				t.Fatalf("NEG_HDR column count %d", len(cols))
			}
			negHdrCnt++
			raw := decodeHexBlob(t, cols[2])
			if _, err := ocelot.DecodeSyncWireHeader(raw); err == nil {
				t.Fatalf("NEG_HDR %s unexpectedly succeeded", cols[1])
			}

		case "NEG_DEC":
			if len(cols) != 11 {
				t.Fatalf("NEG_DEC column count %d", len(cols))
			}
			negDecCnt++
			name := cols[1]
			kb, _ := strconv.Atoi(cols[2])
			mode, _ := strconv.Atoi(cols[3])
			g24, _ := strconv.Atoi(cols[4])
			maxKeys, _ := strconv.Atoi(cols[5])
			maxDiff, _ := strconv.Atoi(cols[6])
			mtu, _ := strconv.Atoi(cols[7])
			sidSlice := decodeHexBlob(t, cols[8])
			var sid [16]byte
			copy(sid[:], sidSlice)
			phase := cols[9]
			frameHexes := strings.Split(cols[10], ",")

			orient := ocelot.OrientMemberIndex
			if mode == 2 {
				orient = ocelot.OrientMod4
			}
			decStorage := ocelot.StorageOwnedIndex
			if mode == 1 {
				decStorage = ocelot.StorageSortedView
			} else if mode == 2 {
				decStorage = ocelot.StorageNone
			}
			mk := uint32(0)
			if decStorage == ocelot.StorageOwnedIndex {
				mk = uint32(maxKeys)
			}
			cfg := ocelot.NewSyncConfigPublic(uint8(kb), orient, decStorage, mk, uint32(maxDiff), sid)
			if g24 != 0 {
				cfg.HeadMoments = 24
			}
			cfg.MTUBytes = uint16(mtu)

			dec, err := ocelot.NewSyncDecoder(cfg)
			if err != nil {
				t.Fatalf("NEG_DEC %s NewSyncDecoder: %v", name, err)
			}
			if mode == 1 {
				if err := dec.SetSortedLocal(nil); err != nil {
					dec.Close()
					t.Fatalf("NEG_DEC %s SetSortedLocal(nil): %v", name, err)
				}
			}
			if phase == "ingest" {
				raw := decodeHexBlob(t, frameHexes[0])
				if err := dec.IngestFrame(raw); err == nil {
					dec.Close()
					t.Fatalf("NEG_DEC %s ingest unexpectedly succeeded", name)
				}
			} else {
				var finalErr error
				for _, fh := range frameHexes {
					raw := decodeHexBlob(t, fh)
					if err := dec.IngestFrame(raw); err != nil {
						finalErr = err
						break
					}
					p, err := dec.Poll()
					if err != nil {
						finalErr = err
						break
					}
					if p.IsVerified() {
						dec.Close()
						t.Fatalf("NEG_DEC %s unexpectedly verified", name)
					}
				}
				if finalErr == nil {
					dec.Close()
					t.Fatalf("NEG_DEC %s did not return an error", name)
				}
				se, ok := finalErr.(ocelot.StatusError)
				if !ok {
					dec.Close()
					t.Fatalf("NEG_DEC %s non-StatusError %v", name, finalErr)
				}
				if name == "neg_dec_capacity_exceeded" && se.Code != ocelot.StatusCapacity {
					dec.Close()
					t.Fatalf("NEG_DEC %s expected StatusCapacity, got %v", name, se)
				}
				if name == "neg_dec_tampered_vtc128" && se.Code != ocelot.StatusCorrupt {
					dec.Close()
					t.Fatalf("NEG_DEC %s expected StatusCorrupt, got %v", name, se)
				}
			}
			dec.Close()

		default:
			t.Fatalf("unknown KAT kind %q", cols[0])
		}
	}
	if posCnt != 18 || negHdrCnt != 6 || negDecCnt != 4 {
		t.Fatalf("unexpected KAT counts pos=%d neg_hdr=%d neg_dec=%d", posCnt, negHdrCnt, negDecCnt)
	}
}

func TestGoISABoundsEmptyFramesAndScopedDiffView(t *testing.T) {
	var sid [16]byte
	sid[0] = 0x81
	scfg := ocelot.NewStreamConfig(8, 0, 256, 32)
	scfg.SessionID = sid
	scfg.ISA = ocelot.ISA(257)
	if _, err := scfg.Plan(1); err == nil || err.(ocelot.StatusError).Code != ocelot.StatusUnsupportedISA {
		t.Fatalf("expected StreamConfig.Plan to reject ISA(257) with StatusUnsupportedISA, got %v", err)
	}
	ycfg := ocelot.NewSyncConfigPublic(8, ocelot.OrientMod4, ocelot.StorageNone, 0, 128, sid)
	ycfg.ISA = ocelot.ISA(257)
	if _, err := ycfg.Plan(1); err == nil || err.(ocelot.StatusError).Code != ocelot.StatusUnsupportedISA {
		t.Fatalf("expected SyncConfig.Plan to reject ISA(257) with StatusUnsupportedISA, got %v", err)
	}

	if _, _, err := ocelot.DecodeStreamWireHeader(nil); err == nil || err.(ocelot.StatusError).Code != ocelot.StatusIncomplete {
		t.Fatalf("DecodeStreamWireHeader(nil) got %v, want StatusIncomplete", err)
	}
	if _, err := ocelot.DecodeSyncWireHeader(nil); err == nil || err.(ocelot.StatusError).Code != ocelot.StatusIncomplete {
		t.Fatalf("DecodeSyncWireHeader(nil) got %v, want StatusIncomplete", err)
	}
	scfg.ISA = ocelot.ISAAuto
	sdec, err := ocelot.NewStreamDecoder(scfg)
	if err != nil {
		t.Fatalf("NewStreamDecoder: %v", err)
	}
	defer sdec.Close()
	if err := sdec.IngestFrame(nil); err == nil || err.(ocelot.StatusError).Code != ocelot.StatusIncomplete {
		t.Fatalf("StreamDecoder.IngestFrame(nil) got %v, want StatusIncomplete", err)
	}
	if err := sdec.WithDiffView(nil); err == nil || err.(ocelot.StatusError).Code != ocelot.StatusInvalidInput {
		t.Fatalf("StreamDecoder.WithDiffView(nil) got %v, want StatusInvalidInput", err)
	}

	ycfg.ISA = ocelot.ISAAuto
	ydec, err := ocelot.NewSyncDecoder(ycfg)
	if err != nil {
		t.Fatalf("NewSyncDecoder: %v", err)
	}
	defer ydec.Close()
	if err := ydec.IngestFrame(nil); err == nil || err.(ocelot.StatusError).Code != ocelot.StatusCorrupt {
		t.Fatalf("SyncDecoder.IngestFrame(nil) got %v, want StatusCorrupt", err)
	}
	if err := ydec.WithDiffView(nil); err == nil || err.(ocelot.StatusError).Code != ocelot.StatusInvalidInput {
		t.Fatalf("SyncDecoder.WithDiffView(nil) got %v, want StatusInvalidInput", err)
	}
}

func TestGoSharedPoolSharedScratchAndDeferredCloseLeases(t *testing.T) {
	pool, err := ocelot.NewThreadPool(4)
	if err != nil {
		t.Fatalf("NewThreadPool: %v", err)
	}
	var exp [32]byte
	exp[0] = 0x5E
	var sid0 [16]byte
	sid0[0] = 0x91
	baseEncCfg := ocelot.NewSyncConfigAuthenticated(8, ocelot.OrientMod4, ocelot.StorageNone, 0, 128, sid0, exp)
	baseDecCfg := baseEncCfg
	baseDecCfg.Storage = ocelot.StorageOwnedIndex
	baseDecCfg.MaxKeys = 1024
	plan4, err := baseDecCfg.Plan(4)
	if err != nil {
		t.Fatalf("Plan(4): %v", err)
	}
	need := plan4.EncoderScratchBytes
	if plan4.DecoderScratchBytes > need {
		need = plan4.DecoderScratchBytes
	}
	sharedScr, err := ocelot.NewMtScratchWithPool(pool, need)
	if err != nil {
		t.Fatalf("NewMtScratchWithPool: %v", err)
	}

	type pair struct {
		enc *ocelot.SyncEncoder
		dec *ocelot.SyncDecoder
		rem []byte
		loc []byte
	}
	pairs := make([]pair, 4)
	for g := 0; g < 4; g++ {
		var sid [16]byte
		sid[0] = byte(0xA0 + g)
		ec := ocelot.NewSyncConfigAuthenticated(8, ocelot.OrientMod4, ocelot.StorageNone, 0, 128, sid, exp)
		dc := ec
		dc.Storage = ocelot.StorageOwnedIndex
		dc.MaxKeys = 1024
		enc, err := ocelot.NewSyncEncoderWithScratch(ec, 4, sharedScr)
		if err != nil {
			t.Fatalf("NewSyncEncoderWithScratch[%d]: %v", g, err)
		}
		dec, err := ocelot.NewSyncDecoderWithScratch(dc, 4, sharedScr)
		if err != nil {
			t.Fatalf("NewSyncDecoderWithScratch[%d]: %v", g, err)
		}
		remU := make([]uint64, 0, 420)
		locU := make([]uint64, 0, 420)
		for i := uint64(0); i < 400; i++ {
			k := (uint64(g+1) << 40) | (i*11 + 5)
			remU = append(remU, k)
			locU = append(locU, k)
		}
		for i := uint64(0); i < 10; i++ {
			remU = append(remU, (uint64(g+1)<<40)|(1_000_000+i*13))
			locU = append(locU, (uint64(g+1)<<40)|(2_000_000+i*17))
		}
		pairs[g] = pair{enc: enc, dec: dec, rem: u64sToLE(remU), loc: u64sToLE(locU)}
	}

	pool.Close()
	sharedScr.Close()

	var wg sync.WaitGroup
	errCh := make(chan error, len(pairs))
	for idx := range pairs {
		p := pairs[idx]
		wg.Add(1)
		go func() {
			defer wg.Done()
			defer p.enc.Close()
			defer p.dec.Close()
			for round := 0; round < 6; round++ {
				if err := p.enc.Reset(nil); err != nil {
					errCh <- err
					return
				}
				if err := p.dec.Reset(nil); err != nil {
					errCh <- err
					return
				}
				if err := p.enc.IngestBatch(p.rem); err != nil {
					errCh <- err
					return
				}
				if err := p.dec.IngestLocalBatch(p.loc); err != nil {
					errCh <- err
					return
				}
				verified := false
				for f := 0; f < 32; f++ {
					fr, err := p.enc.EmitFrame()
					if err != nil {
						errCh <- err
						return
					}
					if err := p.dec.IngestFrame(fr); err != nil {
						errCh <- err
						return
					}
					prog, err := p.dec.Poll()
					if err != nil {
						errCh <- err
						return
					}
					if prog.IsVerified() {
						verified = true
						break
					}
				}
				if !verified {
					errCh <- ocelot.StatusError{Code: ocelot.StatusExhausted}
					return
				}
				r, l, err := p.dec.ExtractDiff()
				if err != nil || len(r) != 10*8 || len(l) != 10*8 {
					errCh <- ocelot.StatusError{Code: ocelot.StatusCorrupt}
					return
				}
			}
		}()
	}
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("concurrent shared pool/scratch failure: %v", err)
	}
}

// R2-P1-11: True concurrent shared-pool test with ONE ThreadPool and INDEPENDENT MtScratch arenas
// per goroutine (no shared execMu serialization) + barrier start + confirmed MT dispatches + exact keys.
func TestGoSharedPoolIndependentScratchesConcurrency(t *testing.T) {
	pool, err := ocelot.NewThreadPool(4)
	if err != nil {
		t.Fatalf("NewThreadPool(4): %v", err)
	}
	defer pool.Close()

	var exp [32]byte
	for i := range exp {
		exp[i] = byte(0x71 + i)
	}
	baseCfg := ocelot.NewSyncConfigAuthenticated(8, ocelot.OrientMod4, ocelot.StorageNone, 0, 256, [16]byte{1}, exp)
	plan4, err := baseCfg.Plan(4)
	if err != nil {
		t.Fatalf("Plan(4): %v", err)
	}
	need := plan4.EncoderScratchBytes
	if plan4.DecoderScratchBytes > need {
		need = plan4.DecoderScratchBytes
	}

	const workers = 4
	start := make(chan struct{})
	var ready sync.WaitGroup
	ready.Add(workers)
	var wg sync.WaitGroup
	errCh := make(chan error, workers)

	for g := 0; g < workers; g++ {
		wg.Add(1)
		go func(gid int) {
			defer wg.Done()
			scrEnc, err := ocelot.NewMtScratchWithPool(pool, need)
			if err != nil {
				ready.Done()
				errCh <- err
				return
			}
			defer scrEnc.Close()
			scrDec, err := ocelot.NewMtScratchWithPool(pool, need)
			if err != nil {
				ready.Done()
				errCh <- err
				return
			}
			defer scrDec.Close()

			var sid [16]byte
			sid[0] = byte(0xC0 + gid)
			ec := ocelot.NewSyncConfigAuthenticated(8, ocelot.OrientMod4, ocelot.StorageNone, 0, 256, sid, exp)
			enc, err := ocelot.NewSyncEncoderWithScratch(ec, 4, scrEnc)
			if err != nil {
				ready.Done()
				errCh <- err
				return
			}
			defer enc.Close()
			dec, err := ocelot.NewSyncDecoderWithScratch(ec, 4, scrDec)
			if err != nil {
				ready.Done()
				errCh <- err
				return
			}
			defer dec.Close()

			const sharedN = 2500
			const diffN = 12
			remU := make([]uint64, 0, sharedN+diffN)
			locU := make([]uint64, 0, sharedN+diffN)
			expRem := make([]uint64, 0, diffN)
			expLoc := make([]uint64, 0, diffN)
			for i := uint64(0); i < sharedN; i++ {
				k := (uint64(gid+1) << 44) | (i*17 + 3)
				remU = append(remU, k)
				locU = append(locU, k)
			}
			for i := uint64(0); i < diffN; i++ {
				rk := (uint64(gid+1) << 44) | (5_000_000 + i*19)
				lk := (uint64(gid+1) << 44) | (6_000_000 + i*23)
				remU = append(remU, rk)
				locU = append(locU, lk)
				expRem = append(expRem, rk)
				expLoc = append(expLoc, lk)
			}
			remB := u64sToLE(remU)
			locB := u64sToLE(locU)
			expRemB := u64sToLE(expRem)
			expLocB := u64sToLE(expLoc)

			ready.Done()
			<-start

			for round := 0; round < 4; round++ {
				if err := enc.Reset(nil); err != nil {
					errCh <- err
					return
				}
				if err := dec.Reset(nil); err != nil {
					errCh <- err
					return
				}
				if err := enc.IngestBatch(remB); err != nil {
					errCh <- err
					return
				}
				if err := dec.IngestLocalBatch(locB); err != nil {
					errCh <- err
					return
				}
				verified := false
				for f := 0; f < 32; f++ {
					fr, err := enc.EmitFrame()
					if err != nil {
						errCh <- err
						return
					}
					if err := dec.IngestFrame(fr); err != nil {
						errCh <- err
						return
					}
					prog, err := dec.Poll()
					if err != nil {
						errCh <- err
						return
					}
					if prog.IsVerified() {
						verified = true
						break
					}
				}
				if !verified {
					errCh <- ocelot.StatusError{Code: ocelot.StatusExhausted}
					return
				}
				r, l, err := dec.ExtractDiff()
				if err != nil {
					errCh <- err
					return
				}
				if len(r) != len(expRemB) || len(l) != len(expLocB) {
					errCh <- ocelot.StatusError{Code: ocelot.StatusCorrupt}
					return
				}
				// Verify exact bytewise sorted key membership
				for i := 0; i < diffN; i++ {
					foundR, foundL := false, false
					for j := 0; j < diffN; j++ {
						if bytes.Equal(r[j*8:(j+1)*8], expRemB[i*8:(i+1)*8]) {
							foundR = true
						}
						if bytes.Equal(l[j*8:(j+1)*8], expLocB[i*8:(i+1)*8]) {
							foundL = true
						}
					}
					if !foundR || !foundL {
						errCh <- ocelot.StatusError{Code: ocelot.StatusCorrupt}
						return
					}
				}
			}
		}(g)
	}

	ready.Wait()
	close(start)
	wg.Wait()
	close(errCh)
	for err := range errCh {
		t.Fatalf("independent-scratch shared-pool worker failed: %v", err)
	}
	_, _, dispatches, wakeups := pool.StatsForTest()
	if dispatches == 0 || wakeups == 0 {
		t.Fatalf("expected non-zero shared-pool MT dispatches and wakeups, got dispatches=%d wakeups=%d", dispatches, wakeups)
	}
}
