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

	// 1. Algebraic Streaming (Packet-0 PinSketch + 4T encoder)
	cfg := ocelot.NewStreamConfig(8, ocelot.CellPair3, 2048, 512, 512)
	cfg.PinSketchD32 = true
	cfg.SessionID[0] = 0x42

	scratch, err := ocelot.NewStreamEncoderMtScratch(cfg, 4)
	if err != nil {
		log.Fatal(err)
	}
	defer scratch.Close()

	enc, err := ocelot.NewStreamEncoderWithScratch(cfg, 4, scratch)
	if err != nil {
		log.Fatal(err)
	}
	defer enc.Close()

	dec, err := ocelot.NewStreamDecoder(cfg)
	if err != nil {
		log.Fatal(err)
	}
	defer dec.Close()

	if err := enc.IngestBatch(u64ToBytes(aIDs)); err != nil {
		log.Fatal(err)
	}
	if err := dec.IngestLocalBatch(u64ToBytes(bIDs)); err != nil {
		log.Fatal(err)
	}

	pkt0 := make([]byte, enc.Plan().Packet0FrameBytes)
	n, err := enc.EmitCellsInto(0, ocelot.StreamPacket0Cells, pkt0)
	if err != nil {
		log.Fatal(err)
	}
	if err := dec.IngestFrame(pkt0[:n]); err != nil {
		log.Fatal(err)
	}
	prog, err := dec.Poll(^uint32(0), true)
	if err != nil || !prog.IsVerified() {
		log.Fatalf("StreamDecoder Poll failed: prog=%+v err=%v", prog, err)
	}
	if err := dec.WithDiffView(func(view ocelot.DiffView) error {
		fmt.Printf("  [1-RTT Packet-0] |A\\B|=%d, |B\\A|=%d in %d wire bytes\n", view.RemoteCount, view.LocalCount, n)
		return nil
	}); err != nil {
		log.Fatal(err)
	}

	// 2. One-way rateless OCSY 1.0 synchronization
	var sid [16]byte
	sid[0] = 0x77
	var exp [32]byte
	exp[0] = 0xA5
	syncEncCfg := ocelot.NewSyncConfigAuthenticated(8, ocelot.OrientMod4, ocelot.StorageNone, 0, 64, sid, exp)
	syncEncCfg.MTUBytes = 1200

	sEnc, err := ocelot.NewSyncEncoder(syncEncCfg)
	if err != nil {
		log.Fatal(err)
	}
	defer sEnc.Close()
	sDec, err := ocelot.NewSyncDecoder(syncEncCfg)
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
		sProg, err := sDec.Poll()
		if err != nil {
			log.Fatal(err)
		}
		if sProg.IsVerified() {
			break
		}
	}
	var remBuf, locBuf []byte
	if err := sDec.WithDiffView(func(sView ocelot.DiffView) error {
		remBuf = make([]byte, sView.RemoteCount*8)
		locBuf = make([]byte, sView.LocalCount*8)
		return nil
	}); err != nil {
		log.Fatal(err)
	}
	rn, ln, err := sDec.ExtractDiffInto(remBuf, locBuf)
	if err != nil {
		log.Fatal(err)
	}
	fmt.Printf("  [Rateless OCSY 1.0] |A\\B|=%d, |B\\A|=%d in %d wire bytes\n", rn, ln, syncBytes)
}
