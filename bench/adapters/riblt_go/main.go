package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"math"
	"os"
	"runtime"
	"sort"
	"syscall"
	"time"

	"github.com/dchest/siphash"
	"github.com/yangl1996/riblt"
)

type WorkloadHeader struct {
	Magic          [8]byte
	FormatVersion  uint16
	DistributionID uint8
	KeyBytes       uint8
	Flags          uint32
	TrialSeed      uint64
	CountA         uint64
	CountB         uint64
	GroundTruthD   uint64
	ChurnCount     uint64
	Reserved       uint64
}

type Key [32]byte

type Record struct {
	Timestamp uint64
	Key       Key
}

type ChurnOp struct {
	LogicalTime uint64
	Endpoint    uint8
	Operation   uint8
	Timestamp   uint64
	Key         Key
}

type Workload struct {
	Header    WorkloadHeader
	SHA256Hex string
	A         []Record
	B         []Record
	Churn     []ChurnOp
}

func distName(id uint8) string {
	switch id {
	case 1:
		return "uniform"
	case 2:
		return "recent_tail"
	case 3:
		return "10_hist_holes"
	case 4:
		return "one_sided"
	case 5:
		return "bimodal"
	case 6:
		return "10_writer_bursts"
	case 7:
		return "churn"
	default:
		return "unknown"
	}
}

func readWorkload(path string) (*Workload, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	if len(raw) < 64 || string(raw[:8]) != "OCELOT01" {
		return nil, fmt.Errorf("invalid OCELOT01 workload: %s", path)
	}
	sum := sha256.Sum256(raw)
	w := &Workload{SHA256Hex: hex.EncodeToString(sum[:])}
	copy(w.Header.Magic[:], raw[:8])
	w.Header.FormatVersion = binary.LittleEndian.Uint16(raw[8:10])
	w.Header.DistributionID = raw[10]
	w.Header.KeyBytes = raw[11]
	w.Header.Flags = binary.LittleEndian.Uint32(raw[12:16])
	w.Header.TrialSeed = binary.LittleEndian.Uint64(raw[16:24])
	w.Header.CountA = binary.LittleEndian.Uint64(raw[24:32])
	w.Header.CountB = binary.LittleEndian.Uint64(raw[32:40])
	w.Header.GroundTruthD = binary.LittleEndian.Uint64(raw[40:48])
	w.Header.ChurnCount = binary.LittleEndian.Uint64(raw[48:56])
	w.Header.Reserved = binary.LittleEndian.Uint64(raw[56:64])

	kb := int(w.Header.KeyBytes)
	off := 64
	w.A = make([]Record, w.Header.CountA)
	for i := range w.A {
		w.A[i].Timestamp = binary.LittleEndian.Uint64(raw[off : off+8])
		off += 8
		copy(w.A[i].Key[:kb], raw[off:off+kb])
		off += kb
	}
	w.B = make([]Record, w.Header.CountB)
	for i := range w.B {
		w.B[i].Timestamp = binary.LittleEndian.Uint64(raw[off : off+8])
		off += 8
		copy(w.B[i].Key[:kb], raw[off:off+kb])
		off += kb
	}
	w.Churn = make([]ChurnOp, w.Header.ChurnCount)
	for i := range w.Churn {
		w.Churn[i].LogicalTime = binary.LittleEndian.Uint64(raw[off : off+8])
		off += 8
		w.Churn[i].Endpoint = raw[off]
		w.Churn[i].Operation = raw[off+1]
		off += 2
		w.Churn[i].Timestamp = binary.LittleEndian.Uint64(raw[off : off+8])
		off += 8
		copy(w.Churn[i].Key[:kb], raw[off:off+kb])
		off += kb
	}
	return w, nil
}

func sortKeys(keys []Key, kb int) []Key {
	out := append([]Key(nil), keys...)
	sort.Slice(out, func(i, j int) bool {
		return bytes.Compare(out[i][:kb], out[j][:kb]) < 0
	})
	return out
}

func computeTruth(w *Workload) ([]Key, []Key) {
	kb := int(w.Header.KeyBytes)
	ka := make([]Key, len(w.A))
	for i, r := range w.A {
		ka[i] = r.Key
	}
	kbSlice := make([]Key, len(w.B))
	for i, r := range w.B {
		kbSlice[i] = r.Key
	}
	ka = sortKeys(ka, kb)
	kbSlice = sortKeys(kbSlice, kb)
	var aOnly, bOnly []Key
	i, j := 0, 0
	for i < len(ka) && j < len(kbSlice) {
		c := bytes.Compare(ka[i][:kb], kbSlice[j][:kb])
		if c < 0 {
			aOnly = append(aOnly, ka[i])
			i++
		} else if c > 0 {
			bOnly = append(bOnly, kbSlice[j])
			j++
		} else {
			i++
			j++
		}
	}
	aOnly = append(aOnly, ka[i:]...)
	bOnly = append(bOnly, kbSlice[j:]...)
	return aOnly, bOnly
}

func equalKeyLists(a, b []Key, kb int) bool {
	if len(a) != len(b) {
		return false
	}
	sa := sortKeys(a, kb)
	sb := sortKeys(b, kb)
	for i := range sa {
		if !bytes.Equal(sa[i][:kb], sb[i][:kb]) {
			return false
		}
	}
	return true
}

// Fixed-width native Symbol implementations
type Key4 [4]byte

func (x Key4) XOR(y Key4) Key4 {
	var r Key4
	for i := 0; i < 4; i++ {
		r[i] = x[i] ^ y[i]
	}
	return r
}
func (x Key4) Hash() uint64 { return siphash.Hash(123, 456, x[:]) }

type Key8 [8]byte

func (x Key8) XOR(y Key8) Key8 {
	var r Key8
	for i := 0; i < 8; i++ {
		r[i] = x[i] ^ y[i]
	}
	return r
}
func (x Key8) Hash() uint64 { return siphash.Hash(123, 456, x[:]) }

type Key16 [16]byte

func (x Key16) XOR(y Key16) Key16 {
	var r Key16
	for i := 0; i < 16; i++ {
		r[i] = x[i] ^ y[i]
	}
	return r
}
func (x Key16) Hash() uint64 { return siphash.Hash(123, 456, x[:]) }

type Key32 [32]byte

func (x Key32) XOR(y Key32) Key32 {
	var r Key32
	for i := 0; i < 32; i++ {
		r[i] = x[i] ^ y[i]
	}
	return r
}
func (x Key32) Hash() uint64 { return siphash.Hash(123, 456, x[:]) }

type JsonlRecord struct {
	Schema             int     `json:"schema"`
	RunID              string  `json:"run_id"`
	Implementation     string  `json:"implementation"`
	Revision           string  `json:"revision"`
	Mode               string  `json:"mode"`
	Profile            string  `json:"profile"`
	Host               string  `json:"host"`
	Architecture       string  `json:"architecture"`
	Threads            uint32  `json:"threads"`
	Trial              uint64  `json:"trial"`
	Repetition         uint32  `json:"repetition"`
	SeedHex            string  `json:"seed_hex"`
	WorkloadSHA256     string  `json:"workload_sha256"`
	Distribution       string  `json:"distribution"`
	NA                 uint64  `json:"n_a"`
	NB                 uint64  `json:"n_b"`
	D                  uint64  `json:"d"`
	KeyBytes           uint32  `json:"key_bytes"`
	ShortIDBits        uint32  `json:"short_id_bits"`
	BuildANs           int64   `json:"build_a_ns"`
	BuildBNs           int64   `json:"build_b_ns"`
	EncodeNs           int64   `json:"encode_ns"`
	SerializeNs        int64   `json:"serialize_ns"`
	DeserializeNs      int64   `json:"deserialize_ns"`
	DecodeNs           int64   `json:"decode_ns"`
	VerifyNs           int64   `json:"verify_ns"`
	InsertNs           *int64  `json:"insert_ns"`
	DeleteNs           *int64  `json:"delete_ns"`
	InsertCount        uint64  `json:"insert_count"`
	DeleteCount        uint64  `json:"delete_count"`
	CellsGenerated     uint64  `json:"cells_generated"`
	CellUpdates        uint64  `json:"cell_updates"`
	CellsTransmitted   uint64  `json:"cells_transmitted"`
	CellsConsumed      uint64  `json:"cells_consumed"`
	BytesAToB          uint64  `json:"bytes_a_to_b"`
	BytesBToA          uint64  `json:"bytes_b_to_a"`
	ApplicationBytes   uint64  `json:"application_bytes"`
	RoundTrips         uint64  `json:"round_trips"`
	Extensions         uint64  `json:"extensions"`
	Fallbacks          uint64  `json:"fallbacks"`
	PeakRSSBytes       uint64  `json:"peak_rss_bytes"`
	AllocatorPeakBytes *uint64 `json:"allocator_peak_bytes"`
	HotAllocations     *uint64 `json:"hot_allocations"`
	Status             string  `json:"status"`
	Verification       string  `json:"verification"`
	TranscriptID       *string `json:"transcript_id"`
}

func peakRSS() uint64 {
	var ru syscall.Rusage
	if err := syscall.Getrusage(syscall.RUSAGE_SELF, &ru); err != nil {
		return 0
	}
	return uint64(ru.Maxrss) * 1024
}

func runTyped[T riblt.Symbol[T]](
	w *Workload,
	mode string,
	toSym func(Key) T,
	fromSym func(T) Key,
	serCell func([]byte, riblt.CodedSymbol[T]),
	deserCell func([]byte) riblt.CodedSymbol[T],
	cellWireBytes int,
	rec *JsonlRecord,
) ([]Key, []Key, bool) {
	aSyms := make([]T, len(w.A))
	for i, r := range w.A {
		aSyms[i] = toSym(r.Key)
	}
	bSyms := make([]T, len(w.B))
	for i, r := range w.B {
		bSyms[i] = toSym(r.Key)
	}

	if mode == "streaming" {
		t0 := time.Now()
		var enc riblt.Encoder[T]
		for _, s := range aSyms {
			enc.AddSymbol(s)
		}
		t1 := time.Now()
		var dec riblt.Decoder[T]
		for _, s := range bSyms {
			dec.AddSymbol(s)
		}
		t2 := time.Now()
		rec.BuildANs = t1.Sub(t0).Nanoseconds()
		rec.BuildBNs = t2.Sub(t1).Nanoseconds()

		maxCells := uint64(256)
		if 8*rec.D+256 > maxCells {
			maxCells = 8*rec.D + 256
		}
		const batch = 32
		cellBuf := make([]byte, cellWireBytes*batch)
		produced := uint64(0)
		ok := false

		for produced < maxCells {
			te0 := time.Now()
			syms := make([]riblt.CodedSymbol[T], batch)
			for i := 0; i < batch; i++ {
				syms[i] = enc.ProduceNextCodedSymbol()
			}
			te1 := time.Now()
			rec.EncodeNs += te1.Sub(te0).Nanoseconds()

			ts0 := time.Now()
			for i := 0; i < batch; i++ {
				serCell(cellBuf[i*cellWireBytes:(i+1)*cellWireBytes], syms[i])
			}
			ts1 := time.Now()
			rec.SerializeNs += ts1.Sub(ts0).Nanoseconds()

			td0 := time.Now()
			rx := make([]riblt.CodedSymbol[T], batch)
			for i := 0; i < batch; i++ {
				rx[i] = deserCell(cellBuf[i*cellWireBytes : (i+1)*cellWireBytes])
			}
			td1 := time.Now()
			rec.DeserializeNs += td1.Sub(td0).Nanoseconds()

			tp0 := time.Now()
			for i := 0; i < batch; i++ {
				dec.AddCodedSymbol(rx[i])
				dec.TryDecode()
				produced++
				if dec.Decoded() {
					ok = true
					break
				}
			}
			tp1 := time.Now()
			rec.DecodeNs += tp1.Sub(tp0).Nanoseconds()

			if ok {
				break
			}
		}

		rec.CellsGenerated = produced
		rec.CellsTransmitted = produced
		rec.CellsConsumed = produced
		rec.BytesAToB = produced * uint64(cellWireBytes)
		rec.BytesBToA = 8
		rec.RoundTrips = 1

		if !ok {
			return nil, nil, false
		}
		rem := dec.Remote()
		loc := dec.Local()
		gotA := make([]Key, len(rem))
		for i, hs := range rem {
			gotA[i] = fromSym(hs.Symbol)
		}
		gotB := make([]Key, len(loc))
		for i, hs := range loc {
			gotB[i] = fromSym(hs.Symbol)
		}
		return gotA, gotB, true
	}

	// fixed-prefix Sketch mode
	dRef := rec.D
	if dRef < 1 {
		dRef = 1
	}
	m := int(math.Ceil(1.8*float64(dRef))) + 16
	if m < 16 {
		m = 16
	}
	for attempt := 0; attempt < 6; attempt++ {
		if attempt > 0 {
			rec.Extensions++
			rec.BytesBToA += 8
			m *= 2
		}
		t0 := time.Now()
		sa := make(riblt.Sketch[T], m)
		for _, s := range aSyms {
			sa.AddSymbol(s)
		}
		t1 := time.Now()
		sb := make(riblt.Sketch[T], m)
		for _, s := range bSyms {
			sb.AddSymbol(s)
		}
		t2 := time.Now()

		wire := make([]byte, m*cellWireBytes)
		for i := 0; i < m; i++ {
			serCell(wire[i*cellWireBytes:(i+1)*cellWireBytes], sa[i])
		}
		t3 := time.Now()

		rx := make(riblt.Sketch[T], m)
		for i := 0; i < m; i++ {
			rx[i] = deserCell(wire[i*cellWireBytes : (i+1)*cellWireBytes])
		}
		t4 := time.Now()

		rx.Subtract(sb)
		fwd, rev, ok := rx.Decode()
		t5 := time.Now()

		rec.BuildANs += t1.Sub(t0).Nanoseconds()
		rec.BuildBNs += t2.Sub(t1).Nanoseconds()
		rec.SerializeNs += t3.Sub(t2).Nanoseconds()
		rec.DeserializeNs += t4.Sub(t3).Nanoseconds()
		rec.DecodeNs += t5.Sub(t4).Nanoseconds()
		rec.CellsGenerated += uint64(m)
		rec.CellsTransmitted += uint64(m)
		rec.CellsConsumed += uint64(m)
		rec.BytesAToB += uint64(len(wire))
		rec.RoundTrips++

		if ok {
			if len(w.Churn) > 0 {
				var insNs, delNs int64
				var insC, delC uint64
				for _, op := range w.Churn {
					sym := toSym(op.Key)
					c0 := time.Now()
					if op.Operation == 0 {
						sa.AddSymbol(sym)
						insNs += time.Since(c0).Nanoseconds()
						insC++
					} else {
						sa.RemoveSymbol(sym)
						delNs += time.Since(c0).Nanoseconds()
						delC++
					}
				}
				rec.InsertNs = &insNs
				rec.DeleteNs = &delNs
				rec.InsertCount = insC
				rec.DeleteCount = delC
			}
			gotA := make([]Key, len(fwd))
			for i, hs := range fwd {
				gotA[i] = fromSym(hs.Symbol)
			}
			gotB := make([]Key, len(rev))
			for i, hs := range rev {
				gotB[i] = fromSym(hs.Symbol)
			}
			return gotA, gotB, true
		}
	}
	return nil, nil, false
}

func main() {
	workloadPath := flag.String("workload", "", "canonical OCELOT01 workload path")
	mode := flag.String("mode", "streaming", "streaming or sketch")
	profile := flag.String("profile", "custom", "profile name")
	runID := flag.String("run-id", "phase0-selfcheck", "run id")
	outputPath := flag.String("output", "-", "jsonl output path")
	threads := flag.Uint("threads", 1, "threads")
	warmup := flag.Uint("warmup", 1, "warmup iterations")
	reps := flag.Uint("repetitions", 1, "measured repetitions")
	trial := flag.Uint64("trial", 0, "trial id")
	flag.Uint64("trial-start", 0, "alias")
	flag.Uint64("trial-count", 1, "alias")
	flag.String("transcript", "", "optional transcript")
	flag.Parse()

	if *workloadPath == "" {
		fmt.Fprintln(os.Stderr, "--workload is required")
		os.Exit(2)
	}
	runtime.GOMAXPROCS(int(*threads))
	w, err := readWorkload(*workloadPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "read workload: %v\n", err)
		os.Exit(1)
	}
	wantA, wantB := computeTruth(w)
	host, _ := os.Hostname()
	kb := int(w.Header.KeyBytes)

	var outLines []string
	totalIters := *warmup + *reps
	for iter := uint(0); iter < totalIters; iter++ {
		runtime.GC()
		var ms0, ms1 runtime.MemStats
		runtime.ReadMemStats(&ms0)

		rec := JsonlRecord{
			Schema:         1,
			RunID:          *runID,
			Implementation: "riblt_go",
			Revision:       "4afa6bc06cb2237d9ea273a51d97a7e05b3f573b",
			Mode:           *mode,
			Profile:        *profile,
			Host:           host,
			Architecture:   "x86_64",
			Threads:        uint32(*threads),
			Trial:          *trial,
			SeedHex:        fmt.Sprintf("0x%016x", w.Header.TrialSeed),
			WorkloadSHA256: w.SHA256Hex,
			Distribution:   distName(w.Header.DistributionID),
			NA:             uint64(len(w.A)),
			NB:             uint64(len(w.B)),
			D:              uint64(len(wantA) + len(wantB)),
			KeyBytes:       uint32(kb),
			ShortIDBits:    uint32(kb * 8),
		}
		if iter >= *warmup {
			rec.Repetition = uint32(iter - *warmup)
		}

		var gotA, gotB []Key
		var ok bool
		switch kb {
		case 4:
			gotA, gotB, ok = runTyped[Key4](w, *mode,
				func(k Key) Key4 { var r Key4; copy(r[:], k[:4]); return r },
				func(s Key4) Key { var k Key; copy(k[:4], s[:]); return k },
				func(b []byte, c riblt.CodedSymbol[Key4]) {
					copy(b[0:4], c.Symbol[:])
					binary.LittleEndian.PutUint64(b[4:12], c.Hash)
					binary.LittleEndian.PutUint64(b[12:20], uint64(c.Count))
				},
				func(b []byte) riblt.CodedSymbol[Key4] {
					var c riblt.CodedSymbol[Key4]
					copy(c.Symbol[:], b[0:4])
					c.Hash = binary.LittleEndian.Uint64(b[4:12])
					c.Count = int64(binary.LittleEndian.Uint64(b[12:20]))
					return c
				}, 20, &rec)
		case 8:
			gotA, gotB, ok = runTyped[Key8](w, *mode,
				func(k Key) Key8 { var r Key8; copy(r[:], k[:8]); return r },
				func(s Key8) Key { var k Key; copy(k[:8], s[:]); return k },
				func(b []byte, c riblt.CodedSymbol[Key8]) {
					copy(b[0:8], c.Symbol[:])
					binary.LittleEndian.PutUint64(b[8:16], c.Hash)
					binary.LittleEndian.PutUint64(b[16:24], uint64(c.Count))
				},
				func(b []byte) riblt.CodedSymbol[Key8] {
					var c riblt.CodedSymbol[Key8]
					copy(c.Symbol[:], b[0:8])
					c.Hash = binary.LittleEndian.Uint64(b[8:16])
					c.Count = int64(binary.LittleEndian.Uint64(b[16:24]))
					return c
				}, 24, &rec)
		case 16:
			gotA, gotB, ok = runTyped[Key16](w, *mode,
				func(k Key) Key16 { var r Key16; copy(r[:], k[:16]); return r },
				func(s Key16) Key { var k Key; copy(k[:16], s[:]); return k },
				func(b []byte, c riblt.CodedSymbol[Key16]) {
					copy(b[0:16], c.Symbol[:])
					binary.LittleEndian.PutUint64(b[16:24], c.Hash)
					binary.LittleEndian.PutUint64(b[24:32], uint64(c.Count))
				},
				func(b []byte) riblt.CodedSymbol[Key16] {
					var c riblt.CodedSymbol[Key16]
					copy(c.Symbol[:], b[0:16])
					c.Hash = binary.LittleEndian.Uint64(b[16:24])
					c.Count = int64(binary.LittleEndian.Uint64(b[24:32]))
					return c
				}, 32, &rec)
		case 32:
			gotA, gotB, ok = runTyped[Key32](w, *mode,
				func(k Key) Key32 { var r Key32; copy(r[:], k[:32]); return r },
				func(s Key32) Key { var k Key; copy(k[:32], s[:]); return k },
				func(b []byte, c riblt.CodedSymbol[Key32]) {
					copy(b[0:32], c.Symbol[:])
					binary.LittleEndian.PutUint64(b[32:40], c.Hash)
					binary.LittleEndian.PutUint64(b[40:48], uint64(c.Count))
				},
				func(b []byte) riblt.CodedSymbol[Key32] {
					var c riblt.CodedSymbol[Key32]
					copy(c.Symbol[:], b[0:32])
					c.Hash = binary.LittleEndian.Uint64(b[32:40])
					c.Count = int64(binary.LittleEndian.Uint64(b[40:48]))
					return c
				}, 48, &rec)
		default:
			fmt.Fprintf(os.Stderr, "unsupported key_bytes: %d\n", kb)
			os.Exit(1)
		}

		runtime.ReadMemStats(&ms1)
		peakHeap := ms1.HeapInuse
		rec.AllocatorPeakBytes = &peakHeap
		rec.PeakRSSBytes = peakRSS()

		if ok && equalKeyLists(gotA, wantA, kb) && equalKeyLists(gotB, wantB, kb) {
			rec.Status = "ok"
			rec.Verification = "exact_match"
		} else if !ok {
			rec.Status = "decode_failed"
			rec.Verification = "failed"
		} else {
			rec.Status = "silent_mismatch"
			rec.Verification = "mismatch"
		}

		if iter >= *warmup {
			b, _ := json.Marshal(rec)
			outLines = append(outLines, string(b))
		}
	}

	if *outputPath == "-" || *outputPath == "" {
		for _, l := range outLines {
			fmt.Println(l)
		}
	} else {
		f, err := os.OpenFile(*outputPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
		if err != nil {
			fmt.Fprintf(os.Stderr, "open output: %v\n", err)
			os.Exit(1)
		}
		for _, l := range outLines {
			_, _ = fmt.Fprintln(f, l)
		}
		_ = f.Close()
	}
}
