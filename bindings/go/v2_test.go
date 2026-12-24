package ocelot_test

import (
	"bytes"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	ocelot "github.com/catid/ocelot/bindings/go"
)

func TestKvMapVarlenAndMultisetV2(t *testing.T) {
	var sid [16]byte
	var exp [32]byte
	for i := range sid {
		sid[i] = byte(0x21 + i)
	}
	for i := range exp {
		exp[i] = byte(0x81 + i)
	}

	cfg := ocelot.KvConfig{
		KeyBytes:       16,
		Mode:           ocelot.KvModeMap,
		ValueKind:      ocelot.KvValueVarlen,
		ValueSlotBytes: 64,
		MaxRecords:     128,
		MaxDiff:        32,
		SessionID:      sid,
		Exporter:       &exp,
	}
	enc, err := ocelot.NewKvEncoder(cfg)
	if err != nil {
		t.Fatalf("NewKvEncoder: %v", err)
	}
	defer enc.Close()

	dec, err := ocelot.NewKvDecoder(cfg)
	if err != nil {
		t.Fatalf("NewKvDecoder: %v", err)
	}
	defer dec.Close()

	kShared := bytes.Repeat([]byte{0x11}, 16)
	vShared := []byte("shared-inline-payload")
	kIns := bytes.Repeat([]byte{0x22}, 16)
	vIns := []byte("inserted-inline-payload")
	kDel := bytes.Repeat([]byte{0x33}, 16)
	vDel := []byte("deleted-local-payload")
	kMut := bytes.Repeat([]byte{0x44}, 16)
	vMutA := []byte("mutated-remote-A")
	vMutB := []byte("mutated-local-B")
	kBig := bytes.Repeat([]byte{0x55}, 16)
	vBig := bytes.Repeat([]byte{0xEE}, 150)

	pack := func(ks, vs [][]byte) ocelot.KvBatch {
		var fk, fv []byte
		offs := make([]uint32, len(ks))
		lens := make([]uint32, len(ks))
		for i := range ks {
			fk = append(fk, ks[i]...)
			offs[i] = uint32(len(fv))
			lens[i] = uint32(len(vs[i]))
			fv = append(fv, vs[i]...)
		}
		return ocelot.KvBatch{
			Keys:         fk,
			Values:       fv,
			ValueOffsets: offs,
			ValueLengths: lens,
			Count:        len(ks),
		}
	}

	if err := enc.IngestBatch(pack([][]byte{kShared, kIns, kMut, kBig}, [][]byte{vShared, vIns, vMutA, vBig})); err != nil {
		t.Fatalf("enc.IngestBatch: %v", err)
	}
	if err := dec.IngestLocalBatch(pack([][]byte{kShared, kDel, kMut}, [][]byte{vShared, vDel, vMutB})); err != nil {
		t.Fatalf("dec.IngestLocalBatch: %v", err)
	}
	frame, err := enc.EmitCells(0, enc.Plan().ResolvedMaxCells)
	if err != nil {
		t.Fatalf("enc.EmitCells: %v", err)
	}
	if err := dec.IngestFrame(frame); err != nil {
		t.Fatalf("dec.IngestFrame: %v", err)
	}
	prog, err := dec.Poll(0xFFFFFFFF)
	if err != nil || !prog.IsVerified() {
		t.Fatalf("dec.Poll: prog=%+v err=%v", prog, err)
	}
	entries, err := dec.Entries()
	if err != nil || len(entries) != 4 {
		t.Fatalf("dec.Entries: len=%d err=%v", len(entries), err)
	}

	// Multiset mode
	msCfg := ocelot.KvConfig{
		KeyBytes:   8,
		Mode:       ocelot.KvModeMultiset,
		ValueKind:  ocelot.KvValueFixed,
		MaxRecords: 64,
		MaxDiff:    16,
		SessionID:  sid,
		Exporter:   &exp,
	}
	msEnc, err := ocelot.NewKvEncoder(msCfg)
	if err != nil {
		t.Fatalf("msEnc: %v", err)
	}
	defer msEnc.Close()
	msDec, err := ocelot.NewKvDecoder(msCfg)
	if err != nil {
		t.Fatalf("msDec: %v", err)
	}
	defer msDec.Close()

	k8 := []byte{1, 2, 3, 4, 5, 6, 7, 8}
	if err := msEnc.Upsert(k8, nil, 777); err != nil {
		t.Fatalf("msEnc.Upsert: %v", err)
	}
	if err := msDec.IngestLocalBatch(ocelot.KvBatch{Keys: k8, Multiplicities: []int32{77}, Count: 1}); err != nil {
		t.Fatalf("msDec.IngestLocalBatch: %v", err)
	}
	msFrame, err := msEnc.EmitCells(0, msEnc.Plan().ResolvedMaxCells)
	if err != nil {
		t.Fatalf("msEnc.EmitCells: %v", err)
	}
	if err := msDec.IngestFrame(msFrame); err != nil {
		t.Fatalf("msDec.IngestFrame: %v", err)
	}
	msProg, err := msDec.Poll(0xFFFFFFFF)
	if err != nil || !msProg.IsVerified() {
		t.Fatalf("msDec.Poll: %+v %v", msProg, err)
	}
	msEntries, err := msDec.Entries()
	if err != nil || len(msEntries) != 1 || msEntries[0].DeltaMultiplicity != 700 {
		t.Fatalf("msDec.Entries: %+v %v", msEntries, err)
	}
}

func TestPageSyncPatch1RttAndOneway0RttV2(t *testing.T) {
	var sid [16]byte
	var exp [32]byte
	sid[0] = 0x99
	exp[0] = 0x44

	pnos := []uint32{1, 2, 3}
	repPages := make([]byte, 3*4096)
	for i := range repPages {
		repPages[i] = byte((i*29 + 7) & 0xFF)
	}
	primPages := append([]byte(nil), repPages...)
	for i := 4096 + 64; i < 4096+192; i++ {
		primPages[i] ^= 0x5A
	}

	// 1-RTT
	cfg1 := ocelot.PageConfig{
		PageBytes:       4096,
		Mode:            ocelot.PageModePatch1Rtt,
		SubpageCorrectT: 1,
		MaxPages:        16,
		MaxDirtyPages:   8,
		SessionID:       sid,
		Exporter:        &exp,
	}
	p1, err := ocelot.NewPageSync(cfg1)
	if err != nil {
		t.Fatalf("p1: %v", err)
	}
	defer p1.Close()
	r1, err := ocelot.NewPageSync(cfg1)
	if err != nil {
		t.Fatalf("r1: %v", err)
	}
	defer r1.Close()
	if err := p1.IngestContiguousPages(pnos, primPages, 4096); err != nil {
		t.Fatal(err)
	}
	if err := r1.IngestContiguousPages(pnos, repPages, 4096); err != nil {
		t.Fatal(err)
	}
	sk1, err := r1.EmitSketch(0, r1.Plan().ResolvedMaxCells)
	if err != nil {
		t.Fatal(err)
	}
	patch, err := p1.BuildPatch([][]byte{sk1}, pnos, primPages)
	if err != nil {
		t.Fatal(err)
	}
	res1, err := r1.Apply(patch, pnos, repPages)
	if err != nil || res1.HealedCount != 1 || !bytes.Equal(res1.Actions[0].HealedPage, primPages[4096:8192]) {
		t.Fatalf("res1 mismatch: err=%v healed=%d", err, res1.HealedCount)
	}

	// 0-RTT
	cfg0 := cfg1
	cfg0.Mode = ocelot.PageModeOneway0Rtt
	cfg0.SubpageCorrectT = 4
	p0, err := ocelot.NewPageSync(cfg0)
	if err != nil {
		t.Fatal(err)
	}
	defer p0.Close()
	r0, err := ocelot.NewPageSync(cfg0)
	if err != nil {
		t.Fatal(err)
	}
	defer r0.Close()
	if err := p0.IngestContiguousPages(pnos, primPages, 4096); err != nil {
		t.Fatal(err)
	}
	if err := r0.IngestContiguousPages(pnos, repPages, 4096); err != nil {
		t.Fatal(err)
	}
	sk0, err := p0.EmitSketch(0, p0.Plan().ResolvedMaxCells)
	if err != nil {
		t.Fatal(err)
	}
	res0, err := r0.Apply(sk0, pnos, repPages)
	if err != nil || res0.HealedCount != 1 || !bytes.Equal(res0.Actions[0].HealedPage, primPages[4096:8192]) {
		t.Fatalf("res0 mismatch: err=%v healed=%d", err, res0.HealedCount)
	}
}

func TestCHeaderGoEnumStatusAnd78ExportsParity(t *testing.T) {
	if ocelot.APIVersion() != 2 || ocelot.APIVersionConst != 2 {
		t.Fatalf("expected APIVersion == 2, got %d / %d", ocelot.APIVersion(), ocelot.APIVersionConst)
	}
	hdrBytes, err := os.ReadFile(filepath.Join("..", "..", "include", "ocelot.h"))
	if err != nil {
		t.Fatalf("read ocelot.h: %v", err)
	}
	re := regexp.MustCompile(`(?m)^OCELOT_API\s+[^;(]+?\b(ocelot_[a-z0-9_]+)\s*\(`)
	matches := re.FindAllStringSubmatch(string(hdrBytes), -1)
	seen := make(map[string]struct{}, len(matches))
	for _, m := range matches {
		seen[m[1]] = struct{}{}
	}
	if len(seen) != 78 {
		t.Fatalf("expected 78 OCELOT_API exports in include/ocelot.h, got %d", len(seen))
	}
	if ocelot.StatusOK != 0 || ocelot.StatusStalled != 21 {
		t.Fatalf("status parity failed")
	}
	if ocelot.KvModeMap != 0 || ocelot.KvModeMultiset != 1 || ocelot.KvOpMultisetDelta != 5 {
		t.Fatalf("kv enum parity failed")
	}
	if ocelot.PageModePatch1Rtt != 0 || ocelot.PageModeOneway0Rtt != 1 || ocelot.PageOpNeedsFullFetch != 2 {
		t.Fatalf("page enum parity failed")
	}
}


func TestRound3KvFixedValueLengthsAndOverflowBounds(t *testing.T) {
	var sid [16]byte
	var exp [32]byte
	sid[0] = 0x61
	exp[0] = 0x91

	fcfg := ocelot.KvConfig{
		KeyBytes:       8,
		Mode:           ocelot.KvModeMap,
		ValueKind:      ocelot.KvValueFixed,
		ValueSlotBytes: 16,
		MaxRecords:     16,
		MaxDiff:        8,
		SessionID:      sid,
		Exporter:       &exp,
	}
	enc, err := ocelot.NewKvEncoder(fcfg)
	if err != nil {
		t.Fatal(err)
	}
	defer enc.Close()

	// B-BUG-P0-03: FIXED mode rejects non-nil ValueLengths
	err = enc.IngestBatch(ocelot.KvBatch{
		Keys:         make([]byte, 8),
		Values:       make([]byte, 16),
		ValueLengths: []uint32{8},
		Count:        1,
	})
	if se, ok := err.(ocelot.StatusError); !ok || se.Code != ocelot.StatusInvalidInput {
		t.Fatalf("expected StatusInvalidInput for FIXED + ValueLengths, got %v", err)
	}

	// B-BUG-P1-21: Huge ValueOffsets[0] = 0xFFFFFFFF must fail cleanly with StatusInvalidSize
	err = enc.IngestBatch(ocelot.KvBatch{
		Keys:         make([]byte, 8),
		Values:       make([]byte, 16),
		ValueOffsets: []uint32{0xFFFFFFFF},
		Count:        1,
	})
	if se, ok := err.(ocelot.StatusError); !ok || se.Code != ocelot.StatusInvalidSize {
		t.Fatalf("expected StatusInvalidSize for overflowing ValueOffsets, got %v", err)
	}

	// Rank 13: Unsorted pageNos [30, 10, 20] in PageSync
	pcfg := ocelot.PageConfig{
		PageBytes:       4096,
		Mode:            ocelot.PageModePatch1Rtt,
		SubpageCorrectT: 1,
		MaxPages:        16,
		MaxDirtyPages:   4,
		SessionID:       sid,
		Exporter:        &exp,
	}
	pA, err := ocelot.NewPageSync(pcfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pA.Close()
	pB, err := ocelot.NewPageSync(pcfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pB.Close()

	pnos := []uint32{30, 10, 20}
	pgsA := bytes.Repeat([]byte{0x44}, 3*4096)
	pgsB := append([]byte(nil), pgsA...)
	pgsA[2*4096+11] ^= 0x3C
	if err := pA.IngestContiguousPages(pnos, pgsA, 4096); err != nil {
		t.Fatal(err)
	}
	if err := pB.IngestContiguousPages(pnos, pgsB, 4096); err != nil {
		t.Fatal(err)
	}
	sk, err := pB.EmitSketch(0, pB.Plan().ResolvedMaxCells)
	if err != nil {
		t.Fatal(err)
	}
	patch, err := pA.BuildPatch([][]byte{sk}, pnos, pgsA)
	if err != nil {
		t.Fatal(err)
	}
	res, err := pB.Apply(patch, pnos, pgsB)
	if err != nil || res.HealedCount != 1 || res.Actions[0].PageNo != 20 || !bytes.Equal(res.Actions[0].HealedPage, pgsA[2*4096:3*4096]) {
		t.Fatalf("unsorted PageSync failed: err=%v res=%+v", err, res)
	}
}
