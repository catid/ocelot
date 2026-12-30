#[path = "../../../common/rust_common.rs"]
mod common;

use common::{
    JsonlRecord, KeyBytes, compute_truth, dist_name, emit_jsonl, equal_key_lists, hostname,
    parse_cli, peak_rss_bytes, read_workload, siphash24,
};
use riblt::{CodedSymbol, Local, RatelessIBLT, Remote, Symbol, UnmanagedRatelessIBLT};
use std::collections::HashSet;
use std::time::Instant;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
struct FixSym<const N: usize>([u8; N]);

impl<const N: usize> Symbol for FixSym<N> {
    const BYTE_ARRAY_LENGTH: usize = N;

    fn encode_to_bytes(&self) -> Vec<u8> {
        self.0.to_vec()
    }

    fn decode_from_bytes(bytes: &Vec<u8>) -> Self {
        let mut arr = [0u8; N];
        arr.copy_from_slice(&bytes[..N]);
        FixSym(arr)
    }

    fn hash_(&self) -> u64 {
        siphash24(&self.0, 123, 456)
    }
}

fn ser_cs<const N: usize>(buf: &mut [u8], cs: &CodedSymbol<FixSym<N>>) {
    buf[..N].copy_from_slice(&cs.sum[..N]);
    buf[N..N + 8].copy_from_slice(&cs.hash.to_le_bytes());
    buf[N + 8..N + 16].copy_from_slice(&cs.count.to_le_bytes());
}

fn deser_cs<const N: usize>(buf: &[u8]) -> CodedSymbol<FixSym<N>> {
    let mut cs = CodedSymbol::<FixSym<N>>::new();
    cs.sum.copy_from_slice(&buf[..N]);
    cs.hash = u64::from_le_bytes(buf[N..N + 8].try_into().unwrap());
    cs.count = i64::from_le_bytes(buf[N + 8..N + 16].try_into().unwrap());
    cs
}

fn run_typed<const N: usize>(
    w: &common::Workload,
    mode: &str,
    rec: &mut JsonlRecord,
) -> (Vec<KeyBytes>, Vec<KeyBytes>, bool) {
    let to_sym = |k: &KeyBytes| -> FixSym<N> {
        let mut a = [0u8; N];
        a.copy_from_slice(&k[..N]);
        FixSym(a)
    };
    let from_sym = |s: &FixSym<N>| -> KeyBytes {
        let mut k = [0u8; 32];
        k[..N].copy_from_slice(&s.0);
        k
    };

    let a_vec: Vec<FixSym<N>> = w.a.iter().map(|r| to_sym(&r.key)).collect();
    let b_vec: Vec<FixSym<N>> = w.b.iter().map(|r| to_sym(&r.key)).collect();
    let cell_wire_bytes = N + 16;

    let t0 = Instant::now();
    let set_a: HashSet<FixSym<N>> = a_vec.iter().copied().collect();
    let mut iblt_a = RatelessIBLT::new(set_a);
    let t1 = Instant::now();
    let set_b: HashSet<FixSym<N>> = b_vec.iter().copied().collect();
    let mut iblt_b = RatelessIBLT::new(set_b);
    let t2 = Instant::now();
    rec.build_a_ns = (t1 - t0).as_nanos() as u64;
    rec.build_b_ns = (t2 - t1).as_nanos() as u64;

    if mode == "block" {
        let mut m = ((rec.d.max(1) as f64) * 1.8).ceil() as usize + 16;
        let mut got_a = Vec::new();
        let mut got_b = Vec::new();
        for attempt in 0..6 {
            if attempt > 0 {
                rec.extensions += 1;
                rec.bytes_b_to_a += 8;
                m *= 2;
            }
            let te0 = Instant::now();
            let mut syms = Vec::with_capacity(m);
            for i in 0..m {
                syms.push(iblt_a.get_coded_symbol(i));
            }
            let te1 = Instant::now();

            let mut wire = vec![0u8; m * cell_wire_bytes];
            for (i, cs) in syms.iter().enumerate() {
                ser_cs(&mut wire[i * cell_wire_bytes..(i + 1) * cell_wire_bytes], cs);
            }
            let te2 = Instant::now();

            let mut remote_copy: UnmanagedRatelessIBLT<FixSym<N>> = UnmanagedRatelessIBLT::new();
            for i in 0..m {
                let cs = deser_cs::<N>(&wire[i * cell_wire_bytes..(i + 1) * cell_wire_bytes]);
                remote_copy.add_coded_symbol(&cs);
            }
            let te3 = Instant::now();

            let mut collapsed = iblt_b.collapse(&remote_copy);
            let peeled = collapsed.peel_all_symbols();
            let te4 = Instant::now();

            rec.encode_ns += (te1 - te0).as_nanos() as u64;
            rec.serialize_ns += (te2 - te1).as_nanos() as u64;
            rec.deserialize_ns += (te3 - te2).as_nanos() as u64;
            rec.decode_ns += (te4 - te3).as_nanos() as u64;
            rec.cells_generated = m as u64;
            rec.cells_transmitted += m as u64;
            rec.cells_consumed += m as u64;
            rec.bytes_a_to_b += wire.len() as u64;
            rec.round_trips += 1;

            if collapsed.is_empty() {
                got_a.clear();
                got_b.clear();
                for item in peeled {
                    match item {
                        Remote(s) => got_a.push(from_sym(&s)),
                        Local(s) => got_b.push(from_sym(&s)),
                        _ => {}
                    }
                }
                return (got_a, got_b, true);
            }
        }
        return (got_a, got_b, false);
    }

    // progressive_prefix: batch peel checks every 32 cells
    let batch = 32usize;
    let max_cells = (8 * rec.d.max(1) + 256) as usize;
    let mut remote_copy: UnmanagedRatelessIBLT<FixSym<N>> = UnmanagedRatelessIBLT::new();
    let mut wire_chunk = vec![0u8; batch * cell_wire_bytes];
    let mut produced = 0usize;

    while produced < max_cells {
        let te0 = Instant::now();
        let mut syms = Vec::with_capacity(batch);
        for i in produced..(produced + batch) {
            syms.push(iblt_a.get_coded_symbol(i));
        }
        let te1 = Instant::now();

        for (i, cs) in syms.iter().enumerate() {
            ser_cs(&mut wire_chunk[i * cell_wire_bytes..(i + 1) * cell_wire_bytes], cs);
        }
        let te2 = Instant::now();

        for i in 0..batch {
            let cs = deser_cs::<N>(&wire_chunk[i * cell_wire_bytes..(i + 1) * cell_wire_bytes]);
            remote_copy.add_coded_symbol(&cs);
        }
        let te3 = Instant::now();
        produced += batch;

        let mut collapsed = iblt_b.collapse(&remote_copy);
        let peeled = collapsed.peel_all_symbols();
        let te4 = Instant::now();

        rec.encode_ns += (te1 - te0).as_nanos() as u64;
        rec.serialize_ns += (te2 - te1).as_nanos() as u64;
        rec.deserialize_ns += (te3 - te2).as_nanos() as u64;
        rec.decode_ns += (te4 - te3).as_nanos() as u64;

        if collapsed.is_empty() {
            rec.cells_generated = produced as u64;
            rec.cells_transmitted = produced as u64;
            rec.cells_consumed = produced as u64;
            rec.bytes_a_to_b = (produced * cell_wire_bytes) as u64;
            rec.bytes_b_to_a = 8;
            rec.round_trips = 1;
            let mut got_a = Vec::new();
            let mut got_b = Vec::new();
            for item in peeled {
                match item {
                    Remote(s) => got_a.push(from_sym(&s)),
                    Local(s) => got_b.push(from_sym(&s)),
                    _ => {}
                }
            }
            return (got_a, got_b, true);
        }
    }

    rec.cells_generated = produced as u64;
    rec.cells_transmitted = produced as u64;
    rec.cells_consumed = produced as u64;
    rec.bytes_a_to_b = (produced * cell_wire_bytes) as u64;
    rec.round_trips = 1;
    (Vec::new(), Vec::new(), false)
}

fn main() {
    let cli = parse_cli("progressive_prefix").unwrap_or_else(|e| {
        eprintln!("cli error: {e}");
        std::process::exit(2);
    });
    let w = read_workload(&cli.workload_path).unwrap_or_else(|e| {
        eprintln!("workload error: {e}");
        std::process::exit(1);
    });
    let (want_a, want_b) = compute_truth(&w);
    let kb = w.header.key_bytes as usize;
    let d_true = want_a.len() + want_b.len();

    let mut records = Vec::new();
    let total_iters = cli.warmup + cli.repetitions;
    for iter in 0..total_iters {
        let mut rec = JsonlRecord {
            run_id: cli.run_id.clone(),
            implementation: "riblt_rust".to_string(),
            revision: "e71c26b48bbc8eac917e24b63d0c11f5cd076681".to_string(),
            mode: cli.mode.clone(),
            profile: cli.profile.clone(),
            host: hostname(),
            threads: 1,
            trial: cli.trial,
            repetition: iter.saturating_sub(cli.warmup),
            seed: w.header.trial_seed,
            workload_sha256: w.sha256_hex.clone(),
            distribution: dist_name(w.header.distribution_id).to_string(),
            n_a: w.a.len() as u64,
            n_b: w.b.len() as u64,
            d: d_true as u64,
            key_bytes: kb as u32,
            short_id_bits: (kb * 8) as u32,
            build_a_ns: 0,
            build_b_ns: 0,
            encode_ns: 0,
            serialize_ns: 0,
            deserialize_ns: 0,
            decode_ns: 0,
            verify_ns: 0,
            insert_ns: None,
            delete_ns: None,
            insert_count: 0,
            delete_count: 0,
            cells_generated: 0,
            cell_updates: 0,
            cells_transmitted: 0,
            cells_consumed: 0,
            bytes_a_to_b: 0,
            bytes_b_to_a: 0,
            application_bytes: 0,
            round_trips: 0,
            extensions: 0,
            fallbacks: 0,
            peak_rss_bytes: 0,
            status: "ok".to_string(),
            verification: "exact_match".to_string(),
        };

        let (got_a, got_b, ok) = match kb {
            4 => run_typed::<4>(&w, &cli.mode, &mut rec),
            8 => run_typed::<8>(&w, &cli.mode, &mut rec),
            16 => run_typed::<16>(&w, &cli.mode, &mut rec),
            32 => run_typed::<32>(&w, &cli.mode, &mut rec),
            _ => panic!("unsupported key_bytes {kb}"),
        };
        rec.peak_rss_bytes = peak_rss_bytes();
        if ok && equal_key_lists(got_a, &want_a, kb) && equal_key_lists(got_b, &want_b, kb) {
            rec.status = "ok".to_string();
            rec.verification = "exact_match".to_string();
        } else if !ok {
            rec.status = "decode_failed".to_string();
            rec.verification = "failed".to_string();
        } else {
            rec.status = "silent_mismatch".to_string();
            rec.verification = "mismatch".to_string();
        }

        if iter >= cli.warmup {
            records.push(rec);
        }
    }

    emit_jsonl(&cli.output_path, &records).unwrap_or_else(|e| {
        eprintln!("output error: {e}");
        std::process::exit(1);
    });
}
