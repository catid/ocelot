package ocelot_test

import (
	"bytes"
	"encoding/binary"
	"math"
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
	if len(seen) != 80 {
		t.Fatalf("expected 80 OCELOT_API exports in include/ocelot.h, got %d", len(seen))
	}
	if ocelot.VersionMajorConst != 2 || ocelot.VersionMinorConst != 1 {
		t.Fatalf("expected Version 2.1, got %d.%d", ocelot.VersionMajorConst, ocelot.VersionMinorConst)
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


func TestRound5GoParityCommitmentsMtResetAndPublicSession(t *testing.T) {
	var sid [16]byte
	var exp [32]byte
	sid[0] = 0xA1
	exp[0] = 0x5A

	// 1. Harmonized StatusUnsupportedISA across ALL 4 engines + ActiveISA
	if _, err := ocelot.ActiveISA(ocelot.ISA(99)); err == nil || err.(ocelot.StatusError).Code != ocelot.StatusUnsupportedISA {
		t.Fatalf("ActiveISA(99) expected StatusUnsupportedISA, got %v", err)
	}
	scfgBad := ocelot.NewStreamConfig(8, 32, 0, 16)
	scfgBad.ISA = ocelot.ISA(257)
	if _, err := scfgBad.Plan(1); err == nil || err.(ocelot.StatusError).Code != ocelot.StatusUnsupportedISA {
		t.Fatalf("StreamConfig.Plan(ISA 257) expected StatusUnsupportedISA, got %v", err)
	}
	ycfgBad := ocelot.NewSyncConfigPublic(8, ocelot.OrientMod4, ocelot.StorageNone, 0, 64, sid)
	ycfgBad.ISA = ocelot.ISA(257)
	if _, err := ycfgBad.Plan(1); err == nil || err.(ocelot.StatusError).Code != ocelot.StatusUnsupportedISA {
		t.Fatalf("SyncConfig.Plan(ISA 257) expected StatusUnsupportedISA, got %v", err)
	}
	kcfgBad := ocelot.KvConfig{KeyBytes: 8, Flags: ocelot.KvFlagPublicSession, MaxDiff: 16, SessionID: sid, ISA: ocelot.ISA(257)}
	if _, err := kcfgBad.Plan(1); err == nil || err.(ocelot.StatusError).Code != ocelot.StatusUnsupportedISA {
		t.Fatalf("KvConfig.Plan(ISA 257) expected StatusUnsupportedISA, got %v", err)
	}
	pcfgBad := ocelot.PageConfig{PageBytes: 4096, Flags: ocelot.PageFlagPublicSession, MaxDirtyPages: 8, SessionID: sid, ISA: ocelot.ISA(257)}
	if _, err := pcfgBad.Plan(1); err == nil || err.(ocelot.StatusError).Code != ocelot.StatusUnsupportedISA {
		t.Fatalf("PageConfig.Plan(ISA 257) expected StatusUnsupportedISA, got %v", err)
	}

	// 2. StreamAutoMaxCells, MaxCells: 0, PeelGateX100, and StreamEncoder.Commitment() (stateful & stateless)
	if got := ocelot.StreamAutoMaxCells(16, ocelot.SchedAuto); got != 86 {
		t.Fatalf("StreamAutoMaxCells(16, Auto) = %d, want 86", got)
	}
	if got := ocelot.StreamAutoMaxCells(16, ocelot.SchedBeta120); got != 156 {
		t.Fatalf("StreamAutoMaxCells(16, Beta120) = %d, want 156", got)
	}
	scfg := ocelot.NewStreamConfig(8, 32, 0, 16)
	scfg.SessionID = sid
	scfg.Exporter = &exp
	scfg.PeelGateX100 = 115
	senc, err := ocelot.NewStreamEncoder(scfg)
	if err != nil {
		t.Fatal(err)
	}
	defer senc.Close()

	var remKeys, locKeys [32]byte
	for i, k := range []uint64{11, 22, 33, 44} {
		binary.LittleEndian.PutUint64(remKeys[i*8:], k)
	}
	for i, k := range []uint64{11, 22, 99} {
		binary.LittleEndian.PutUint64(locKeys[i*8:], k)
	}
	if err := senc.IngestBatch(remKeys[:]); err != nil {
		t.Fatal(err)
	}
	cmtStateful, err := senc.Commitment()
	if err != nil {
		t.Fatalf("stateful Commitment: %v", err)
	}

	stNo := scfg
	stNo.MaxKeys = 0
	sencNo, err := ocelot.NewStreamEncoder(stNo)
	if err != nil {
		t.Fatal(err)
	}
	defer sencNo.Close()
	_ = sencNo.IngestBatch(remKeys[:])
	if _, err := sencNo.Commitment(); err == nil || err.(ocelot.StatusError).Code != ocelot.StatusBadState {
		t.Fatalf("stateless without TrackCommitment expected StatusBadState, got %v", err)
	}

	stYes := stNo
	stYes.TrackCommitment = true
	sencYes, err := ocelot.NewStreamEncoder(stYes)
	if err != nil {
		t.Fatal(err)
	}
	defer sencYes.Close()
	if err := sencYes.IngestBatch(remKeys[:]); err != nil {
		t.Fatal(err)
	}
	cmtStateless, err := sencYes.Commitment()
	if err != nil || cmtStateless != cmtStateful {
		t.Fatalf("stateless Commitment mismatch: err=%v", err)
	}

	sdcfg := scfg
	sdcfg.RemoteCommitment = &cmtStateful
	sdec, err := ocelot.NewStreamDecoder(sdcfg)
	if err != nil {
		t.Fatal(err)
	}
	defer sdec.Close()
	if err := sdec.IngestLocalBatch(locKeys[:24]); err != nil {
		t.Fatal(err)
	}
	sfr, err := senc.EmitCells(0, 32)
	if err != nil {
		t.Fatal(err)
	}
	if err := sdec.IngestFrame(sfr); err != nil {
		t.Fatal(err)
	}
	sp, err := sdec.Poll(0xFFFFFFFF, true)
	if err != nil || !sp.IsVerified() || sp.RemoteCount != 2 || sp.LocalCount != 1 {
		t.Fatalf("Stream Poll: %+v err=%v", sp, err)
	}

	// 3. KV PUBLIC_SESSION fail-closed, 4T MT, MergePartial, Commitment, DecodeKvWireHeader, Reset
	kcfgNoPub := ocelot.KvConfig{
		KeyBytes:       8,
		Mode:           ocelot.KvModeMap,
		ValueKind:      ocelot.KvValueFixed,
		ValueSlotBytes: 16,
		MaxRecords:     0,
		MaxDiff:        32,
		SessionID:      sid,
	}
	if _, err := kcfgNoPub.Plan(1); err == nil || err.(ocelot.StatusError).Code != ocelot.StatusInvalidInput {
		t.Fatalf("KvConfig without PUBLIC_SESSION expected StatusInvalidInput, got %v", err)
	}
	kcfg := kcfgNoPub
	kcfg.Flags = ocelot.KvFlagPublicSession | ocelot.KvFlagCommitment

	kScr, err := ocelot.NewKvEncoderMtScratch(kcfg, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer kScr.Close()
	ke1, err := ocelot.NewKvEncoderWithScratch(kcfg, 4, kScr)
	if err != nil {
		t.Fatal(err)
	}
	defer ke1.Close()
	ke2, err := ocelot.NewKvEncoder(kcfg)
	if err != nil {
		t.Fatal(err)
	}
	defer ke2.Close()

	keys70 := make([]byte, 70*8)
	vals70 := make([]byte, 70*16)
	for i := 0; i < 70; i++ {
		binary.LittleEndian.PutUint64(keys70[i*8:], uint64(1000+i))
		vals70[i*16] = byte(i + 1)
	}
	if err := ke1.IngestBatch(ocelot.KvBatch{Keys: keys70[:65*8], Values: vals70[:65*16], Count: 65, ValueStride: 16}); err != nil {
		t.Fatal(err)
	}
	if err := ke2.IngestBatch(ocelot.KvBatch{Keys: keys70[65*8:], Values: vals70[65*16:], Count: 5, ValueStride: 16}); err != nil {
		t.Fatal(err)
	}
	if err := ke1.MergePartial(ke2); err != nil {
		t.Fatal(err)
	}
	kcmt, err := ke1.Commitment()
	if err != nil {
		t.Fatal(err)
	}

	kf0, err := ke1.EmitCells(0, 16)
	if err != nil {
		t.Fatal(err)
	}
	kf1, err := ke1.EmitCells(16, 48)
	if err != nil {
		t.Fatal(err)
	}
	wh0, n0, err := ocelot.DecodeKvWireHeader(kf0)
	if err != nil || n0 != 48 || wh0.Magic != ocelot.KvWireMagicAnchor || wh0.CellCount != 16 {
		t.Fatalf("DecodeKvWireHeader anchor: %+v n=%d err=%v", wh0, n0, err)
	}
	wh1, n1, err := ocelot.DecodeKvWireHeader(kf1)
	if err != nil || n1 != 20 || wh1.Magic != ocelot.KvWireMagicCont || wh1.CellStart != 16 || wh1.CellCount != 48 {
		t.Fatalf("DecodeKvWireHeader cont: %+v n=%d err=%v", wh1, n1, err)
	}

	kdcfg := kcfg
	kdcfg.MaxRecords = 128
	kdcfg.RemoteCommitment = &kcmt
	kdec, err := ocelot.NewKvDecoderWithThreads(kdcfg, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer kdec.Close()
	if err := kdec.IngestLocalBatch(ocelot.KvBatch{Keys: keys70[:65*8], Values: vals70[:65*16], Count: 65, ValueStride: 16}); err != nil {
		t.Fatal(err)
	}
	if err := kdec.IngestFrame(kf0); err != nil {
		t.Fatal(err)
	}
	if err := kdec.IngestFrame(kf1); err != nil {
		t.Fatal(err)
	}
	kp, err := kdec.Poll(0xFFFFFFFF)
	if err != nil || !kp.IsVerified() || kp.RemoteCount != 5 {
		t.Fatalf("KvDecoder 4T Poll: %+v err=%v", kp, err)
	}

	// KvDecoder.Reset with tampered commitment -> StatusCorrupt
	badKcmt := kcmt
	badKcmt[0] ^= 0xFF
	kdcfg.RemoteCommitment = &badKcmt
	if err := kdec.Reset(&kdcfg, true); err != nil {
		t.Fatal(err)
	}
	_ = kdec.IngestFrame(kf0)
	_ = kdec.IngestFrame(kf1)
	if _, err := kdec.Poll(0xFFFFFFFF); err == nil || err.(ocelot.StatusError).Code != ocelot.StatusCorrupt {
		t.Fatalf("tampered Kv commitment expected StatusCorrupt, got %v", err)
	}

	// 4. Multiset signed int32 multiplicity overflow -> StatusCapacity
	mcfg := ocelot.KvConfig{
		KeyBytes:  8,
		Mode:      ocelot.KvModeMultiset,
		Flags:     ocelot.KvFlagPublicSession,
		MaxCells:  16,
		MaxDiff:   8,
		SessionID: sid,
	}
	menc, err := ocelot.NewKvEncoder(mcfg)
	if err != nil {
		t.Fatal(err)
	}
	defer menc.Close()
	mdec, err := ocelot.NewKvDecoder(mcfg)
	if err != nil {
		t.Fatal(err)
	}
	defer mdec.Close()
	var mk [8]byte
	mk[0] = 7
	if err := menc.IngestBatch(ocelot.KvBatch{Keys: mk[:], Multiplicities: []int32{math.MaxInt32}, Count: 1}); err != nil {
		t.Fatal(err)
	}
	if err := mdec.IngestLocalBatch(ocelot.KvBatch{Keys: mk[:], Multiplicities: []int32{-10}, Count: 1}); err != nil {
		t.Fatal(err)
	}
	mfr, err := menc.EmitCells(0, 16)
	if err != nil {
		t.Fatal(err)
	}
	if err := mdec.IngestFrame(mfr); err != nil {
		t.Fatal(err)
	}
	if _, err := mdec.Poll(0xFFFFFFFF); err == nil || err.(ocelot.StatusError).Code != ocelot.StatusCapacity {
		t.Fatalf("Multiset int32 overflow expected StatusCapacity, got %v", err)
	}

	// 5. Page PUBLIC_SESSION fail-closed, PageFlagDigestOnly (44 B cells), 4T MT, and PageSync.Reset
	pcfgNoPub := ocelot.PageConfig{
		PageBytes:     4096,
		Mode:          ocelot.PageModePatch1Rtt,
		MaxPages:      64,
		MaxDirtyPages: 8,
		SessionID:     sid,
	}
	if _, err := pcfgNoPub.Plan(1); err == nil || err.(ocelot.StatusError).Code != ocelot.StatusInvalidInput {
		t.Fatalf("PageConfig without PUBLIC_SESSION expected StatusInvalidInput, got %v", err)
	}
	pcfg := pcfgNoPub
	pcfg.Flags = ocelot.PageFlagPublicSession | ocelot.PageFlagDigestOnly
	pplan, err := pcfg.Plan(4)
	if err != nil || pplan.SketchCellBytes != 44 {
		t.Fatalf("PagePlan DigestOnly expected 44B cell, got %+v err=%v", pplan, err)
	}
	pScr, err := ocelot.NewPageSyncMtScratch(pcfg, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer pScr.Close()
	pa, err := ocelot.NewPageSyncWithScratch(pcfg, 4, pScr)
	if err != nil {
		t.Fatal(err)
	}
	defer pa.Close()
	pb, err := ocelot.NewPageSyncWithThreads(pcfg, 4)
	if err != nil {
		t.Fatal(err)
	}
	defer pb.Close()

	pnos := make([]uint32, 40)
	pgsA := bytes.Repeat([]byte{0x66}, 40*4096)
	for i := 0; i < 40; i++ {
		pnos[i] = uint32(i + 1)
		pgsA[i*4096] = byte(i + 1)
	}
	pgsB := append([]byte(nil), pgsA...)
	pgsA[0] ^= 0xFF
	if err := pa.IngestContiguousPages(pnos, pgsA, 4096); err != nil {
		t.Fatal(err)
	}
	if err := pb.IngestContiguousPages(pnos, pgsB, 4096); err != nil {
		t.Fatal(err)
	}
	pcfg2 := pcfg
	pcfg2.SessionID[0] ^= 0x11
	if err := pa.Reset(&pcfg2, true); err != nil {
		t.Fatal(err)
	}
	if err := pb.Reset(&pcfg2, true); err != nil {
		t.Fatal(err)
	}
	psk, err := pb.EmitSketch(0, pb.Plan().ResolvedMaxCells)
	if err != nil {
		t.Fatal(err)
	}
	ppatch, err := pa.BuildPatch([][]byte{psk}, pnos, pgsA)
	if err != nil {
		t.Fatal(err)
	}
	pres, err := pb.Apply(ppatch, pnos, pgsB)
	if err != nil || pres.HealedCount != 1 || !bytes.Equal(pres.Actions[0].HealedPage, pgsA[:4096]) {
		t.Fatalf("Page DigestOnly 4T Reset+Apply failed: err=%v res=%+v", err, pres)
	}
}

func TestRound6AdversarialRegressions(t *testing.T) {
	var sid [16]byte
	sid[0] = 0x6A
	pcfg := ocelot.PageConfig{
		PageBytes:     4096,
		Mode:          ocelot.PageModePatch1Rtt,
		Flags:         ocelot.PageFlagPublicSession,
		MaxPages:      16,
		MaxDirtyPages: 4,
		SessionID:     sid,
	}
	ps, err := ocelot.NewPageSyncWithThreads(pcfg, 2)
	if err != nil {
		t.Fatal(err)
	}
	defer ps.Close()

	// 1. Signed int overflow on (len(pageNos)-1)*pageStride + pb (`pageStride = math.MaxInt`) and negative stride
	maxInt := int(^uint(0) >> 1)
	onePage := make([]byte, 4096)
	if err := ps.IngestContiguousPages([]uint32{1, 2}, onePage, maxInt); err == nil || err.(ocelot.StatusError).Code != ocelot.StatusInvalidSize {
		t.Fatalf("expected StatusInvalidSize on maxInt stride overflow, got %v", err)
	}
	if err := ps.IngestContiguousPages([]uint32{1}, onePage, -1); err == nil || err.(ocelot.StatusError).Code != ocelot.StatusInvalidSize {
		t.Fatalf("expected StatusInvalidSize on negative stride, got %v", err)
	}

	// 2. Untrusted cellCount = math.MaxUint32 on EmitSketch must return StatusInvalidSize without makeslice panic
	if _, err := ps.EmitSketch(0, ^uint32(0)); err == nil || err.(ocelot.StatusError).Code != ocelot.StatusInvalidSize {
		t.Fatalf("expected StatusInvalidSize on EmitSketch(0, MaxUint32), got %v", err)
	}
	if _, err := ps.EmitSketch(^uint32(0), 1); err == nil || err.(ocelot.StatusError).Code != ocelot.StatusInvalidSize {
		t.Fatalf("expected StatusInvalidSize on EmitSketch(MaxUint32, 1), got %v", err)
	}
	if _, err := ps.EmitSketch(0, 0); err == nil || err.(ocelot.StatusError).Code != ocelot.StatusInvalidSize {
		t.Fatalf("expected StatusInvalidSize on EmitSketch(0, 0), got %v", err)
	}

	// 3. Post-sketch empty IngestContiguousPages must forward to C and return StatusBadState
	if err := ps.IngestContiguousPages([]uint32{1}, onePage, 4096); err != nil {
		t.Fatal(err)
	}
	sk, err := ps.EmitSketch(0, ps.Plan().ResolvedMaxCells)
	if err != nil {
		t.Fatal(err)
	}
	psRep, err := ocelot.NewPageSync(pcfg)
	if err != nil {
		t.Fatal(err)
	}
	defer psRep.Close()
	if _, err := psRep.BuildPatch([][]byte{sk}, []uint32{1}, onePage); err != nil {
		t.Fatal(err)
	}
	if err := psRep.IngestContiguousPages(nil, nil, 0); err == nil || err.(ocelot.StatusError).Code != ocelot.StatusBadState {
		t.Fatalf("expected StatusBadState on post-decode empty IngestContiguousPages, got %v", err)
	}
}
