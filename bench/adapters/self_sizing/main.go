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

	"self-sizing-artifact/rateless-vs-self-sizing/internal/plain"
)

const (
	defaultM1       = 512
	defaultAlpha    = 1.824
	defaultSeed1    = uint64(0x9E3779B97F4A7C15)
	defaultSeed2    = uint64(0xD1B54A32D192ED03)
	wireBytesPerCell = 32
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

type Workload struct {
	Header    WorkloadHeader
	SHA256Hex string
	A         []Record
	B         []Record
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

func keyToFPID(k Key, kb int) (uint64, uint64) {
	switch kb {
	case 4:
		id := uint64(binary.LittleEndian.Uint32(k[:4]))
		return plain.Mix64(id ^ 0x6a09e667f3bcc909), id
	case 8:
		id := binary.LittleEndian.Uint64(k[:8])
		return plain.Mix64(id ^ 0x6a09e667f3bcc909), id
	case 16:
		lo := binary.LittleEndian.Uint64(k[0:8])
		hi := binary.LittleEndian.Uint64(k[8:16])
		return plain.Mix64(lo ^ plain.Mix64(hi)), hi
	default:
		w0 := binary.LittleEndian.Uint64(k[0:8])
		w1 := binary.LittleEndian.Uint64(k[8:16])
		w2 := binary.LittleEndian.Uint64(k[16:24])
		w3 := binary.LittleEndian.Uint64(k[24:32])
		fp := plain.Mix64(w0 ^ plain.Mix64(w1^plain.Mix64(w2^plain.Mix64(w3))))
		id := plain.Mix64(w3 ^ plain.Mix64(w2^plain.Mix64(w1^w0)))
		return fp, id
	}
}

func serializePlain(s *plain.Sketch) []byte {
	buf := make([]byte, s.M*wireBytesPerCell)
	for i := 0; i < s.M; i++ {
		off := i * wireBytesPerCell
		binary.LittleEndian.PutUint64(buf[off:off+8], uint64(s.Count[i]))
		binary.LittleEndian.PutUint64(buf[off+8:off+16], s.FPXor[i])
		binary.LittleEndian.PutUint64(buf[off+16:off+24], s.IDXor[i])
		binary.LittleEndian.PutUint64(buf[off+24:off+32], s.ChkXor[i])
	}
	return buf
}

func deserializePlain(buf []byte, m int, seed uint64) *plain.Sketch {
	s := plain.New(m, seed)
	for i := 0; i < m; i++ {
		off := i * wireBytesPerCell
		s.Count[i] = int64(binary.LittleEndian.Uint64(buf[off : off+8]))
		s.FPXor[i] = binary.LittleEndian.Uint64(buf[off+8 : off+16])
		s.IDXor[i] = binary.LittleEndian.Uint64(buf[off+16 : off+24])
		s.ChkXor[i] = binary.LittleEndian.Uint64(buf[off+24 : off+32])
	}
	return s
}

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

func main() {
	workloadPath := flag.String("workload", "", "canonical OCELOT01 workload path")
	mode := flag.String("mode", "self_sizing", "mode (self_sizing)")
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

	type fpID struct {
		fp uint64
		id uint64
	}
	aPairs := make([]fpID, len(w.A))
	bPairs := make([]fpID, len(w.B))
	mapA := make(map[fpID]Key, len(w.A))
	mapB := make(map[fpID]Key, len(w.B))
	collision := false
	for i, r := range w.A {
		fp, id := keyToFPID(r.Key, kb)
		p := fpID{fp, id}
		aPairs[i] = p
		if old, ok := mapA[p]; ok && !bytes.Equal(old[:kb], r.Key[:kb]) {
			collision = true
		}
		mapA[p] = r.Key
	}
	for i, r := range w.B {
		fp, id := keyToFPID(r.Key, kb)
		p := fpID{fp, id}
		bPairs[i] = p
		if old, ok := mapB[p]; ok && !bytes.Equal(old[:kb], r.Key[:kb]) {
			collision = true
		}
		if old, ok := mapA[p]; ok && !bytes.Equal(old[:kb], r.Key[:kb]) {
			collision = true
		}
		mapB[p] = r.Key
	}

	shortBits := uint32(kb * 8)
	if shortBits > 128 {
		shortBits = 128
	}

	var outLines []string
	totalIters := *warmup + *reps
	for iter := uint(0); iter < totalIters; iter++ {
		runtime.GC()
		var ms1 runtime.MemStats

		rec := JsonlRecord{
			Schema:         1,
			RunID:          *runID,
			Implementation: "self_sizing",
			Revision:       "8224a813e3253f82c38954f6d3afb51184e9d47f",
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
			ShortIDBits:    shortBits,
		}
		if iter >= *warmup {
			rec.Repetition = uint32(iter - *warmup)
		}

		if collision {
			rec.Status = "collision_detected"
			rec.Verification = "failed"
			rec.PeakRSSBytes = peakRSS()
			if iter >= *warmup {
				b, _ := json.Marshal(rec)
				outLines = append(outLines, string(b))
			}
			continue
		}

		runRound := func(m int, seed uint64) plain.DecodeResult {
			t0 := time.Now()
			sa := plain.New(m, seed)
			for _, p := range aPairs {
				sa.Insert(p.fp, p.id)
			}
			t1 := time.Now()
			sb := plain.New(m, seed)
			for _, p := range bPairs {
				sb.Insert(p.fp, p.id)
			}
			t2 := time.Now()
			wire := serializePlain(sa)
			t3 := time.Now()
			rx := deserializePlain(wire, m, seed)
			t4 := time.Now()
			diff, _ := plain.Subtract(rx, sb)
			res := diff.Decode()
			t5 := time.Now()

			rec.BuildANs += t1.Sub(t0).Nanoseconds()
			rec.BuildBNs += t2.Sub(t1).Nanoseconds()
			rec.SerializeNs += t3.Sub(t2).Nanoseconds()
			rec.DeserializeNs += t4.Sub(t3).Nanoseconds()
			rec.DecodeNs += t5.Sub(t4).Nanoseconds()
			rec.CellsGenerated += uint64(m)
			rec.CellUpdates += sa.Updates + sb.Updates
			rec.CellsTransmitted += uint64(m)
			rec.CellsConsumed += uint64(m)
			rec.BytesAToB += uint64(len(wire))
			rec.RoundTrips++
			return res
		}

		res := runRound(defaultM1, defaultSeed1)
		if !res.Success {
			rec.Extensions++
			rec.BytesBToA += 16 // sized M2 request
			m2 := int(math.Ceil(defaultAlpha * math.Max(res.DHat, float64(defaultM1))))
			if m2 < defaultM1*2 {
				m2 = defaultM1 * 2
			}
			seed := defaultSeed2
			for attempt := 0; attempt < 6; attempt++ {
				res = runRound(m2, seed)
				if res.Success {
					break
				}
				rec.Extensions++
				rec.BytesBToA += 16
				m2 = int(math.Ceil(float64(m2) * 1.6))
				seed = plain.Mix64(seed ^ uint64(attempt+1))
			}
		}

		var gotA, gotB []Key
		mapped := res.Success
		if mapped {
			tv0 := time.Now()
			gotA = make([]Key, 0, len(res.Plus))
			for _, r := range res.Plus {
				k, ok := mapA[fpID{r.FP, r.ID}]
				if !ok {
					mapped = false
					break
				}
				gotA = append(gotA, k)
			}
			if mapped {
				gotB = make([]Key, 0, len(res.Minus))
				for _, r := range res.Minus {
					k, ok := mapB[fpID{r.FP, r.ID}]
					if !ok {
						mapped = false
						break
					}
					gotB = append(gotB, k)
				}
			}
			rec.VerifyNs = time.Since(tv0).Nanoseconds()
		}

		runtime.ReadMemStats(&ms1)
		peakHeap := ms1.HeapInuse
		rec.AllocatorPeakBytes = &peakHeap
		rec.PeakRSSBytes = peakRSS()

		if mapped && equalKeyLists(gotA, wantA, kb) && equalKeyLists(gotB, wantB, kb) {
			rec.Status = "ok"
			rec.Verification = "exact_match"
		} else if !res.Success {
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
