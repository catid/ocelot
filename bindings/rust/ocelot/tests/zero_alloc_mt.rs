use ocelot::{
    frame_bytes_bound, Config, DecodeProgress, Decoder, Encoder, MtScratch, Profile, V2Config,
    V2Encoder, V2Profile,
};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

struct CountingAlloc;

static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::Relaxed);
        ALLOC_BYTES.fetch_add(layout.size(), Ordering::Relaxed);
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

fn reset_counters() {
    ALLOC_COUNT.store(0, Ordering::SeqCst);
    ALLOC_BYTES.store(0, Ordering::SeqCst);
}

fn subcase_p0_11_encoder_zero_alloc_and_reuse() {
    let cfg = Config::new(Profile::Pair3_21B, 8, 256, 64, 32)
        .unwrap()
        .with_session_id([0x44; 16]);
    let one_key = 42u64.to_le_bytes();
    let two_keys: Vec<u8> = [7u64, 9u64]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    let batch: Vec<u8> = (1u64..=64)
        .flat_map(|i| i.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes())
        .collect();

    // 1. 0-key & 1-key ingest_batch_mt must perform ZERO Rust heap allocations (0 B MT scratch!)
    let mut enc = Encoder::new(cfg).unwrap();
    reset_counters();
    enc.ingest_batch_mt(&[], 4).unwrap();
    assert_eq!(ALLOC_COUNT.load(Ordering::SeqCst), 0);
    assert_eq!(ALLOC_BYTES.load(Ordering::SeqCst), 0);

    enc.ingest_batch_mt(&one_key, 4).unwrap();
    assert_eq!(ALLOC_COUNT.load(Ordering::SeqCst), 0);
    assert_eq!(ALLOC_BYTES.load(Ordering::SeqCst), 0);

    // 1-thread multi-key ingest_batch_mt also allocates 0 B of MT scratch
    enc.ingest_batch_mt(&batch, 1).unwrap();
    assert_eq!(ALLOC_COUNT.load(Ordering::SeqCst), 0);
    assert_eq!(ALLOC_BYTES.load(Ordering::SeqCst), 0);

    // 2. Steady-state ingest_batch_mt_with_scratch performs strictly 0 heap allocations across 10 runs
    let mut scratch = MtScratch::new(cfg, 4).unwrap();
    enc.reset(cfg, false).unwrap();
    reset_counters();
    for _ in 0..10 {
        enc.reset(cfg, false).unwrap();
        enc.ingest_batch_mt_with_scratch(&batch, 4, &mut scratch)
            .unwrap();
    }
    assert_eq!(ALLOC_COUNT.load(Ordering::SeqCst), 0);
    assert_eq!(ALLOC_BYTES.load(Ordering::SeqCst), 0);

    // 3. 2 keys with 4 threads (eff_threads = 2) also performs 0 allocations & reconciles cleanly
    enc.reset(cfg, false).unwrap();
    reset_counters();
    enc.ingest_batch_mt_with_scratch(&two_keys, 4, &mut scratch)
        .unwrap();
    assert_eq!(ALLOC_COUNT.load(Ordering::SeqCst), 0);

    let cap = frame_bytes_bound(Profile::Pair3_21B, cfg.flags(), 0, 32).unwrap();
    let mut frame = vec![0u8; cap];
    let n = enc.emit_cells(0, 32, &mut frame).unwrap();
    let mut dec = Decoder::new(cfg).unwrap();
    dec.ingest_local_batch(&[]).unwrap();
    dec.ingest_remote_frame(&frame[..n]).unwrap();
    assert_eq!(dec.peel_all().unwrap(), DecodeProgress::Solved);
    assert_eq!(dec.extract_diff().unwrap().remote_keys().count(), 2);

    // 4. reset(64 -> 32 cells) + default ingest_batch_mt & external cfg32 MtScratch succeed cleanly
    let cfg32 = Config::new(Profile::Pair3_21B, 8, 256, 32, 16)
        .unwrap()
        .with_session_id([0x32; 16]);
    enc.reset(cfg32, false).unwrap();
    enc.ingest_batch_mt(&batch, 4).unwrap();
    let mut scratch32 = MtScratch::new(cfg32, 4).unwrap();
    enc.reset(cfg32, false).unwrap();
    enc.ingest_batch_mt_with_scratch(&batch, 4, &mut scratch32)
        .unwrap();
}

fn subcase_decoder_and_v2_131k_parallel_zero_alloc_and_boundaries() {
    let st_cfg = Config::new(Profile::Pair3_21B, 8, 0, 256, 64)
        .unwrap()
        .with_session_id([0x77; 16]);
    let big_keys: Vec<u8> = (1u64..=131_072)
        .flat_map(|i| i.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes())
        .collect();
    let small_keys = &big_keys[..64 * 8];
    let one_key = &big_keys[..8];

    let mut dec = Decoder::new(st_cfg).unwrap();
    let mut dec_scr4 = MtScratch::new_for_decoder(st_cfg, 4).unwrap();
    let mut dec_scr2 = MtScratch::new_for_decoder(st_cfg, 2).unwrap();

    // Warm genuine 131,072-key parallel dispatch & cached scratch
    dec.ingest_local_batch_mt(&big_keys, 4).unwrap();
    dec.reset(st_cfg, false).unwrap();
    dec.ingest_local_batch_mt_with_scratch(&big_keys, 4, &mut dec_scr4)
        .unwrap();

    // 1a. Cached 131,072-key parallel path: 0 allocs AND +4 worker dispatches
    let disp0 = ocelot::total_mt_dispatches();
    reset_counters();
    for _ in 0..4 {
        dec.reset(st_cfg, false).unwrap();
        dec.ingest_local_batch_mt(&big_keys, 4).unwrap();
    }
    let dec_cached_allocs = ALLOC_COUNT.load(Ordering::SeqCst);
    let dec_cached_bytes = ALLOC_BYTES.load(Ordering::SeqCst);
    let disp1 = ocelot::total_mt_dispatches();
    assert_eq!(dec_cached_allocs, 0);
    assert_eq!(dec_cached_bytes, 0);
    assert_eq!(disp1 - disp0, 4);

    // 1b. Explicit 131,072-key parallel path (measured separately from shortcut!): 0 allocs AND +4 dispatches
    reset_counters();
    for _ in 0..4 {
        dec.reset(st_cfg, false).unwrap();
        dec.ingest_local_batch_mt_with_scratch(&big_keys, 4, &mut dec_scr4)
            .unwrap();
    }
    let dec_explicit_allocs = ALLOC_COUNT.load(Ordering::SeqCst);
    let dec_explicit_bytes = ALLOC_BYTES.load(Ordering::SeqCst);
    let disp2 = ocelot::total_mt_dispatches();
    assert_eq!(dec_explicit_allocs, 0);
    assert_eq!(dec_explicit_bytes, 0);
    assert_eq!(disp2 - disp1, 4);

    // 1c. Separate Decoder small-batch shortcut (1 key / 1 thread): 0 allocs AND +0 dispatches
    reset_counters();
    for _ in 0..4 {
        dec.reset(st_cfg, false).unwrap();
        dec.ingest_local_batch_mt_with_scratch(one_key, 4, &mut dec_scr4)
            .unwrap();
        dec.ingest_local_batch_mt_with_scratch(small_keys, 1, &mut dec_scr4)
            .unwrap();
    }
    let dec_shortcut_allocs = ALLOC_COUNT.load(Ordering::SeqCst);
    let dec_shortcut_bytes = ALLOC_BYTES.load(Ordering::SeqCst);
    let disp3 = ocelot::total_mt_dispatches();
    assert_eq!(dec_shortcut_allocs, 0);
    assert_eq!(dec_shortcut_bytes, 0);
    assert_eq!(disp3 - disp2, 0);

    // 1d. Exact serial == parallel directional reconciliation parity on 131,072 keys
    let rem_extra = 0xDEAD_0001u64.to_le_bytes();
    let loc_extra = 0xBEEF_0002u64.to_le_bytes();
    let mut enc131 = Encoder::new(st_cfg).unwrap();
    enc131.ingest_batch_mt(&big_keys, 4).unwrap();
    enc131.ingest_batch(&rem_extra).unwrap();
    let cap131 = ocelot::frame_bytes_bound(Profile::Pair3_21B, st_cfg.flags(), 0, 256).unwrap();
    let mut frm131_buf = vec![0u8; cap131];
    let n131 = enc131.emit_cells(0, 256, &mut frm131_buf).unwrap();
    let frm131 = &frm131_buf[..n131];

    let mut dec_1t = Decoder::new(st_cfg).unwrap();
    dec_1t.ingest_local_batch(&big_keys).unwrap();
    dec_1t.ingest_local_batch(&loc_extra).unwrap();
    dec_1t.ingest_remote_frame(frm131).unwrap();
    assert_eq!(dec_1t.peel_all().unwrap(), DecodeProgress::Solved);
    let diff_1t = dec_1t.extract_diff().unwrap();

    for explicit in [false, true] {
        dec.reset(st_cfg, false).unwrap();
        if explicit {
            dec.ingest_local_batch_mt_with_scratch(&big_keys, 4, &mut dec_scr4)
                .unwrap();
        } else {
            dec.ingest_local_batch_mt(&big_keys, 4).unwrap();
        }
        dec.ingest_local_batch(&loc_extra).unwrap();
        dec.ingest_remote_frame(frm131).unwrap();
        assert_eq!(dec.peel_all().unwrap(), DecodeProgress::Solved);
        let diff_mt = dec.extract_diff().unwrap();
        assert_eq!(diff_mt.only_remote, diff_1t.only_remote);
        assert_eq!(diff_mt.only_local, diff_1t.only_local);
        assert_eq!(
            dec.ingest_local_batch_mt(&[], 4).unwrap_err().code(),
            ocelot_sys::OCELOT_BAD_STATE
        );
        assert_eq!(
            dec.ingest_local_batch_mt_with_scratch(&small_keys[..32], 4, &mut dec_scr2)
                .unwrap_err()
                .code(),
            ocelot_sys::OCELOT_BAD_STATE
        );
    }

    // Non-stateless max_keys != 0 rejected across 1T & 4T on both MT methods
    let idx_cfg = Config::new(Profile::Pair3_21B, 8, 64, 128, 32).unwrap();
    let mut idx_dec = Decoder::new(idx_cfg).unwrap();
    for nt in [1u32, 2, 4] {
        assert_eq!(
            idx_dec
                .ingest_local_batch_mt(&small_keys[..16], nt)
                .unwrap_err()
                .code(),
            ocelot_sys::OCELOT_INVALID_INPUT
        );
        assert_eq!(
            idx_dec
                .ingest_local_batch_mt_with_scratch(&small_keys[..16], nt, &mut dec_scr2)
                .unwrap_err()
                .code(),
            ocelot_sys::OCELOT_INVALID_INPUT
        );
    }

    // Effective-thread & worker-capacity scratch checks (R5-P2-12):
    // - 2 keys with 8 threads succeeds on 2-thread scratch (req_threads = 2 <= max_threads = 2)
    // - 8 keys with 4 threads on a large-byte 2-worker scratch rejects with OCELOT_BUFFER_TOO_SMALL!
    let big_cell_cfg = Config::new(Profile::Pair3_21B, 8, 0, 2048, 64).unwrap();
    let mut dec_scr_big2 = MtScratch::new_for_decoder(big_cell_cfg, 2).unwrap();
    dec.reset(st_cfg, false).unwrap();
    dec.ingest_local_batch_mt_with_scratch(&small_keys[..16], 8, &mut dec_scr2)
        .unwrap();
    assert_eq!(
        dec.ingest_local_batch_mt_with_scratch(&small_keys[..64], 4, &mut dec_scr_big2)
            .unwrap_err()
            .code(),
        ocelot_sys::OCELOT_BUFFER_TOO_SMALL
    );
    assert_eq!(
        dec.ingest_local_batch_mt_with_scratch(&small_keys[..32], 4, &mut dec_scr2)
            .unwrap_err()
            .code(),
        ocelot_sys::OCELOT_BUFFER_TOO_SMALL
    );

    // 2. V2Encoder MT zero-alloc on full 131,072-key workload (R5-P2-11: separated cached, explicit, shortcut)
    let v2_cfg = V2Config::new(V2Profile::T3Indexed46, 8, 0, 64).unwrap();
    let mut v2_enc = V2Encoder::new(v2_cfg).unwrap();
    let mut v2_scr4 = MtScratch::new_v2(v2_cfg, 4).unwrap();
    let mut v2_scr2 = MtScratch::new_v2(v2_cfg, 2).unwrap();
    let v2_par_keys = &big_keys[..];

    v2_enc.ingest_batch_mt(v2_par_keys, 4).unwrap();
    v2_enc.reset(None).unwrap();
    v2_enc
        .ingest_batch_mt_with_scratch(v2_par_keys, 4, &mut v2_scr4)
        .unwrap();

    // 2a. V2 cached 131,072-key parallel: 0 allocs AND +6 dispatches
    let v2_d0 = ocelot::total_mt_dispatches();
    reset_counters();
    for _ in 0..6 {
        v2_enc.reset(None).unwrap();
        v2_enc.ingest_batch_mt(v2_par_keys, 4).unwrap();
    }
    let v2_cached_allocs = ALLOC_COUNT.load(Ordering::SeqCst);
    let v2_cached_bytes = ALLOC_BYTES.load(Ordering::SeqCst);
    let v2_d1 = ocelot::total_mt_dispatches();
    assert_eq!(v2_cached_allocs, 0);
    assert_eq!(v2_cached_bytes, 0);
    assert_eq!(v2_d1 - v2_d0, 6);

    // 2b. V2 explicit 131,072-key parallel: 0 allocs AND +6 dispatches
    reset_counters();
    for _ in 0..6 {
        v2_enc.reset(None).unwrap();
        v2_enc
            .ingest_batch_mt_with_scratch(v2_par_keys, 4, &mut v2_scr4)
            .unwrap();
    }
    let v2_explicit_allocs = ALLOC_COUNT.load(Ordering::SeqCst);
    let v2_explicit_bytes = ALLOC_BYTES.load(Ordering::SeqCst);
    let v2_d2 = ocelot::total_mt_dispatches();
    assert_eq!(v2_explicit_allocs, 0);
    assert_eq!(v2_explicit_bytes, 0);
    assert_eq!(v2_d2 - v2_d1, 6);

    // 2c. V2 small-batch shortcut (1 key / 1 thread): 0 allocs AND +0 dispatches
    reset_counters();
    for _ in 0..6 {
        v2_enc.reset(None).unwrap();
        v2_enc
            .ingest_batch_mt_with_scratch(one_key, 4, &mut v2_scr4)
            .unwrap();
        v2_enc
            .ingest_batch_mt_with_scratch(small_keys, 1, &mut v2_scr4)
            .unwrap();
    }
    let v2_shortcut_allocs = ALLOC_COUNT.load(Ordering::SeqCst);
    let v2_shortcut_bytes = ALLOC_BYTES.load(Ordering::SeqCst);
    let v2_d3 = ocelot::total_mt_dispatches();
    assert_eq!(v2_shortcut_allocs, 0);
    assert_eq!(v2_shortcut_bytes, 0);
    assert_eq!(v2_d3 - v2_d2, 0);

    // 2d. Exact V2 1T == MT directional reconciliation parity on 131,072 keys
    let mut v2_1t = V2Encoder::new(v2_cfg).unwrap();
    v2_1t.ingest_batch(v2_par_keys).unwrap();
    v2_1t.ingest_batch(&rem_extra).unwrap();
    let v2_frm_1t = v2_1t
        .emit_flight1(ocelot_sys::OCELOT_V2_TIER_AUTO)
        .unwrap();
    let v2_dec_cfg = V2Config::new(V2Profile::T3Indexed46, 8, 262_144, 64).unwrap();
    for explicit in [false, true] {
        v2_enc.reset(None).unwrap();
        if explicit {
            v2_enc
                .ingest_batch_mt_with_scratch(v2_par_keys, 4, &mut v2_scr4)
                .unwrap();
        } else {
            v2_enc.ingest_batch_mt(v2_par_keys, 4).unwrap();
        }
        v2_enc.ingest_batch(&rem_extra).unwrap();
        let v2_frm_mt = v2_enc
            .emit_flight1(ocelot_sys::OCELOT_V2_TIER_AUTO)
            .unwrap();
        assert_eq!(v2_frm_mt, v2_frm_1t);
        let mut v2_dec = ocelot::V2Decoder::new(v2_dec_cfg).unwrap();
        v2_dec.ingest_local_batch(v2_par_keys).unwrap();
        v2_dec.ingest_local_batch(&loc_extra).unwrap();
        assert!(matches!(
            v2_dec.process_frame(&v2_frm_mt).unwrap(),
            ocelot::V2ProcessOutcome::Solved
        ));
        let vd = v2_dec.extract_diff().unwrap();
        assert_eq!(vd.only_remote.as_slice(), &rem_extra);
        assert_eq!(vd.only_local.as_slice(), &loc_extra);
    }

    for kc in [0usize, 1, 2] {
        let sl = &small_keys[..kc * 8];
        assert_eq!(
            v2_enc.ingest_batch_mt(sl, 0).unwrap_err().code(),
            ocelot_sys::OCELOT_INVALID_SIZE
        );
        assert_eq!(
            v2_enc.ingest_batch_mt(sl, 1025).unwrap_err().code(),
            ocelot_sys::OCELOT_INVALID_SIZE
        );
        assert_eq!(
            v2_enc
                .ingest_batch_mt_with_scratch(sl, 0, &mut v2_scr2)
                .unwrap_err()
                .code(),
            ocelot_sys::OCELOT_INVALID_SIZE
        );
        assert_eq!(
            v2_enc
                .ingest_batch_mt_with_scratch(sl, 1025, &mut v2_scr2)
                .unwrap_err()
                .code(),
            ocelot_sys::OCELOT_INVALID_SIZE
        );
        v2_enc.ingest_batch_mt(sl, 1).unwrap();
        v2_enc.ingest_batch_mt(sl, 1024).unwrap();
    }
    v2_enc
        .ingest_batch_mt_with_scratch(&small_keys[..16], 1024, &mut v2_scr2)
        .unwrap();

    println!(
        "ZERO_ALLOC_MT_RECEIPT: dec_explicit={}/{}B(disp+{}) dec_cached={}/{}B(disp+{}) v2_explicit={}/{}B(disp+{}) v2_cached={}/{}B(disp+{}) shortcuts=({}/{}B@disp+{},{}/{}B@disp+{})",
        dec_explicit_allocs,
        dec_explicit_bytes,
        disp2 - disp1,
        dec_cached_allocs,
        dec_cached_bytes,
        disp1 - disp0,
        v2_explicit_allocs,
        v2_explicit_bytes,
        v2_d2 - v2_d1,
        v2_cached_allocs,
        v2_cached_bytes,
        v2_d1 - v2_d0,
        dec_shortcut_allocs,
        dec_shortcut_bytes,
        disp3 - disp2,
        v2_shortcut_allocs,
        v2_shortcut_bytes,
        v2_d3 - v2_d2
    );
}

#[test]
fn zero_alloc_mt_isolated_suite() {
    /* R5-P1-09: Single #[test] entry point so default parallel `cargo test --workspace --release`
     * spawns zero concurrent libtest threads in this process while CountingAlloc is active! */
    subcase_p0_11_encoder_zero_alloc_and_reuse();
    subcase_decoder_and_v2_131k_parallel_zero_alloc_and_boundaries();
}
