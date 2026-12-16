#[path = "../../../common/rust_common.rs"]
mod common;

use bulksketch::{
    BackendRequest, DecodeLimits, DecodeOutcome, DecodePlan, DecodeRequest, DecodeScratch,
    Decoder, Gf64, InsertScratch, MutableSketch, ParseLimits, ShapeLimits, SketchShape,
    SketchView, decode_into,
};
use common::{
    JsonlRecord, KeyBytes, compute_truth, dist_name, emit_jsonl, equal_key_lists, hostname, mix64,
    parse_cli, peak_rss_bytes, read_workload, siphash24,
};
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Instant;

fn project_u64(k: &KeyBytes, kb: usize, salt0: u64, salt1: u64) -> u64 {
    let raw = match kb {
        4 => u32::from_le_bytes(k[0..4].try_into().unwrap()) as u64,
        8 => u64::from_le_bytes(k[0..8].try_into().unwrap()),
        _ => siphash24(&k[..kb], salt0, salt1),
    };
    if raw == 0 { 1 } else { raw }
}

fn main() {
    let cli = parse_cli("bucket16_oracle").unwrap_or_else(|e| {
        eprintln!("cli error: {e}");
        std::process::exit(2);
    });
    let w = read_workload(&cli.workload_path).unwrap_or_else(|e| {
        eprintln!("workload error: {e}");
        std::process::exit(1);
    });
    let (want_a, want_b) = compute_truth(&w);
    let kb = w.header.key_bytes as usize;
    let salt0 = mix64(w.header.trial_seed ^ 0x5555_5555_5555_5555);
    let salt1 = mix64(w.header.trial_seed ^ 0x6666_6666_6666_6666);

    let mut ids_a = Vec::with_capacity(w.a.len());
    let mut ids_b = Vec::with_capacity(w.b.len());
    let mut map_a: HashMap<u64, KeyBytes> = HashMap::with_capacity(w.a.len());
    let mut map_b: HashMap<u64, KeyBytes> = HashMap::with_capacity(w.b.len());
    let mut collision = false;

    for r in &w.a {
        let id = project_u64(&r.key, kb, salt0, salt1);
        ids_a.push(id);
        if let Some(prev) = map_a.insert(id, r.key) {
            if prev[..kb] != r.key[..kb] {
                collision = true;
            }
        }
    }
    for r in &w.b {
        let id = project_u64(&r.key, kb, salt0, salt1);
        ids_b.push(id);
        if let Some(prev) = map_b.insert(id, r.key) {
            if prev[..kb] != r.key[..kb] {
                collision = true;
            }
        }
        if let Some(prev) = map_a.get(&id) {
            if prev[..kb] != r.key[..kb] {
                collision = true;
            }
        }
    }

    let d_true = want_a.len() + want_b.len();
    let (buckets, cap_per_bucket): (usize, usize) = match cli.mode.as_str() {
        "bucket16_oracle" => {
            let b = 16usize;
            let mean = (d_true as f64) / (b as f64);
            let cap = ((mean + 3.5 * mean.sqrt() + 4.0).ceil() as usize).max(6);
            (b, cap)
        }
        "bucket16_fixed" => (16usize, 16usize),
        "single_oracle" => (1usize, d_true.max(2)),
        other => {
            eprintln!("unknown bulksketch mode: {other}");
            std::process::exit(2);
        }
    };

    let caps_usize = vec![cap_per_bucket; buckets];
    let caps_u16 = vec![cap_per_bucket as u16; buckets];
    let caps_opt = vec![Some(cap_per_bucket); buckets];
    let total_words = buckets * cap_per_bucket;
    let max_wire = total_words * 8 + 4096;

    let shape = Arc::new(
        SketchShape::<Gf64>::new(
            &caps_usize,
            &ShapeLimits {
                max_wire_bytes: max_wire,
                max_buckets: buckets,
                max_capacity_per_bucket: cap_per_bucket,
                max_total_syndrome_words: total_words,
            },
        )
        .expect("SketchShape"),
    );
    let parse_limits = ParseLimits {
        max_wire_bytes: max_wire,
        max_buckets: buckets,
        max_capacity_per_bucket: cap_per_bucket,
        max_total_syndrome_words: total_words,
    };
    let plan = DecodePlan::v3();
    let (max_work, layout) = plan
        .complete_bound(&caps_u16, &caps_opt, cap_per_bucket, 0)
        .expect("complete_bound");
    let decode_limits = DecodeLimits {
        max_output_per_bucket: cap_per_bucket,
        max_candidate_inputs: 0,
        max_work,
        max_scratch_bytes: layout.total_bytes(),
    };

    let mut records = Vec::new();
    let total_iters = cli.warmup + cli.repetitions;
    for iter in 0..total_iters {
        let mut rec = JsonlRecord {
            run_id: cli.run_id.clone(),
            implementation: "bulksketch".to_string(),
            revision: "e17aa97fcedd657e9244c1dd8bbebe53348a03d6".to_string(),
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
            short_id_bits: if kb == 4 { 32 } else { 64 },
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
            cells_generated: total_words as u64,
            cell_updates: 0,
            cells_transmitted: total_words as u64,
            cells_consumed: total_words as u64,
            bytes_a_to_b: 0,
            bytes_b_to_a: 0,
            application_bytes: 0,
            round_trips: 1,
            extensions: 0,
            fallbacks: 0,
            peak_rss_bytes: 0,
            status: "ok".to_string(),
            verification: "exact_match".to_string(),
        };

        if collision {
            rec.status = "collision_detected".to_string();
            rec.verification = "failed".to_string();
            rec.peak_rss_bytes = peak_rss_bytes();
            if iter >= cli.warmup {
                records.push(rec);
            }
            continue;
        }

        let t0 = Instant::now();
        let mut sa = MutableSketch::new(Arc::clone(&shape), BackendRequest::Auto).unwrap();
        let mut scratch_a = InsertScratch::new(ids_a.len().max(1), buckets).unwrap();
        sa.toggle_batch(&ids_a, &mut scratch_a).unwrap();
        let fa = sa.freeze();
        let t1 = Instant::now();

        let mut sb = MutableSketch::new(Arc::clone(&shape), BackendRequest::Auto).unwrap();
        let mut scratch_b = InsertScratch::new(ids_b.len().max(1), buckets).unwrap();
        sb.toggle_batch(&ids_b, &mut scratch_b).unwrap();
        let fb = sb.freeze();
        let t2 = Instant::now();

        let wire = fa.encoded_v1().unwrap().to_vec();
        let t3 = Instant::now();

        let remote = SketchView::parse(&wire, &parse_limits).unwrap();
        let t4 = Instant::now();

        let decoder = Decoder::new(BackendRequest::Auto, w.header.trial_seed | 1).unwrap();
        let mut dec_scratch = DecodeScratch::new(&layout).unwrap();
        let report = decode_into(
            DecodeRequest {
                local: &fb,
                remote,
                candidates: &[],
                plan: &plan,
                limits: &decode_limits,
            },
            &decoder,
            &mut dec_scratch,
        )
        .unwrap();

        let mut sym_diff = BTreeSet::new();
        let mut failed_buckets = Vec::new();
        for b in 0..report.bucket_count() {
            match report.outcome(b) {
                Some(DecodeOutcome::Equal) => {}
                Some(DecodeOutcome::Decoded { ids }) => sym_diff.extend(ids.iter().copied()),
                Some(DecodeOutcome::Failed { .. }) => failed_buckets.push(b),
                None => {}
            }
        }
        let t5 = Instant::now();

        rec.build_a_ns = (t1 - t0).as_nanos() as u64;
        rec.build_b_ns = (t2 - t1).as_nanos() as u64;
        rec.serialize_ns = (t3 - t2).as_nanos() as u64;
        rec.deserialize_ns = (t4 - t3).as_nanos() as u64;
        rec.decode_ns = (t5 - t4).as_nanos() as u64;
        rec.bytes_a_to_b = wire.len() as u64;

        // Per-bucket fallback for any overloaded bucket (exact examples/buckets.rs protocol)
        if !failed_buckets.is_empty() {
            let tf0 = Instant::now();
            rec.fallbacks = failed_buckets.len() as u64;
            rec.round_trips += 1;
            rec.bytes_b_to_a += 4 + 2 * (failed_buckets.len() as u64);
            for &bucket in &failed_buckets {
                let pa: BTreeSet<u64> = ids_a
                    .iter()
                    .copied()
                    .filter(|&id| shape.bucket_for(id) == bucket)
                    .collect();
                let pb: BTreeSet<u64> = ids_b
                    .iter()
                    .copied()
                    .filter(|&id| shape.bucket_for(id) == bucket)
                    .collect();
                rec.bytes_a_to_b += 8 + (pa.len() as u64) * (kb as u64);
                sym_diff.extend(pa.symmetric_difference(&pb).copied());
            }
            rec.decode_ns += tf0.elapsed().as_nanos() as u64;
        }

        let tv0 = Instant::now();
        let mut got_a = Vec::new();
        let mut got_b = Vec::new();
        let mut ok = true;
        for id in sym_diff {
            match (map_a.get(&id), map_b.get(&id)) {
                (Some(k), None) => got_a.push(*k),
                (None, Some(k)) => got_b.push(*k),
                _ => {
                    ok = false;
                    break;
                }
            }
        }
        rec.verify_ns = tv0.elapsed().as_nanos() as u64;
        rec.peak_rss_bytes = peak_rss_bytes();

        if ok && equal_key_lists(got_a, &want_a, kb) && equal_key_lists(got_b, &want_b, kb) {
            rec.status = "ok".to_string();
            rec.verification = "exact_match".to_string();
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
