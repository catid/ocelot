package main

import (
	"encoding/binary"
	"fmt"
	"log"

	ocelot "github.com/catid/ocelot/bindings/go"
)

func u64ToBytes(vals []uint64) []byte {
	out := make([]byte, len(vals)*8)
	for i, v := range vals {
		binary.LittleEndian.PutUint64(out[i*8:(i+1)*8], v)
	}
	return out
}

func main() {
	isa, err := ocelot.ActiveISA(ocelot.ISAAuto)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("Ocelot Go demo (ABI v%d, active ISA=%d)\n", ocelot.APIVersion(), isa)

	var aIDs, bIDs []uint64
	for i := uint64(0); i < 1000; i++ {
		id := uint64(0x1000000000000000) + i*0x9E3779B97F4A7C15
		aIDs = append(aIDs, id)
		bIDs = append(bIDs, id)
	}
	for i := uint64(0); i < 6; i++ {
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
		log.Fatal(err)
	}
	defer enc.Close()

	dec, err := ocelot.NewStreamDecoder(cfg)
	if err != nil {
		log.Fatal(err)
	}
	defer dec.Close()

	scratch, err := ocelot.NewStreamMtScratch(cfg, 4)
	if err != nil {
		log.Fatal(err)
	}
	defer scratch.Close()

	if err := enc.IngestBatchMTWithScratch(u64ToBytes(aIDs), 4, scratch); err != nil {
		log.Fatal(err)
	}
	if err := dec.IngestLocalBatch(u64ToBytes(bIDs)); err != nil {
		log.Fatal(err)
	}

	pkt0Cap, err := ocelot.StreamFrameBytesBound(cfg.Profile, cfg.Flags, 0, ocelot.StreamPacket0Cells)
	if err != nil {
		log.Fatal(err)
	}
	pkt0 := make([]byte, pkt0Cap)
	n, err := enc.EmitPacket0(pkt0)
	if err != nil {
		log.Fatal(err)
	}
	if err := dec.IngestRemoteFrame(pkt0[:n]); err != nil {
		log.Fatal(err)
	}
	prog, err := dec.TryPacket0()
	if err != nil || prog != ocelot.ProgressSolved {
		log.Fatalf("TryPacket0 failed: prog=%v err=%v", prog, err)
	}
	onlyA, onlyB, err := dec.ExtractDiff()
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("  [1-RTT Packet-0] |A\\B|=%d, |B\\A|=%d in %d wire bytes\n", len(onlyA)/8, len(onlyB)/8, n)

	// 2. One-way rateless OCSY 1.0 synchronization with reusable MTU frame & caller output slices
	syncCfg := ocelot.NewSyncConfig(8, 0, 64)
	syncCfg.MTUBytes = 1200
	syncCfg.SessionID[0] = 0x77
	sEnc, err := ocelot.NewSyncEncoder(syncCfg)
	if err != nil {
		log.Fatal(err)
	}
	defer sEnc.Close()
	sDec, err := ocelot.NewSyncDecoder(syncCfg)
	if err != nil {
		log.Fatal(err)
	}
	defer sDec.Close()

	if err := sEnc.IngestBatch(u64ToBytes(aIDs)); err != nil {
		log.Fatal(err)
	}
	if err := sDec.IngestLocalBatch(u64ToBytes(bIDs)); err != nil {
		log.Fatal(err)
	}
	mtuBuf := make([]byte, 1200)
	syncBytes := 0
	for {
		fn, err := sEnc.EmitFrameInto(mtuBuf)
		if err != nil {
			log.Fatal(err)
		}
		syncBytes += fn
		if err := sDec.IngestFrame(mtuBuf[:fn]); err != nil {
			log.Fatal(err)
		}
		sProg, err := sDec.Decode(nil)
		if err != nil {
			log.Fatal(err)
		}
		if sProg == ocelot.ProgressSolved {
			break
		}
	}
	rn, ln, err := sDec.DiffCounts()
	if err != nil {
		log.Fatal(err)
	}
	remBuf := make([]byte, rn*8)
	locBuf := make([]byte, ln*8)
	if err := sDec.ExtractDiffInto(remBuf, locBuf); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("  [Rateless OCSY 1.0] |A\\B|=%d, |B\\A|=%d in %d wire bytes\n", rn, ln, syncBytes)
}
