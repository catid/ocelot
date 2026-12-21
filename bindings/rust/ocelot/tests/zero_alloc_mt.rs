use ocelot::{
    stream_frame_bytes_bound, StreamConfig, DecodeProgress, StreamDecoder, StreamEncoder, MtScratch, StreamProfile, SyncConfig,
    SyncDecoder, SyncEncoder, SyncMtScratch, SyncProfile,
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
    let cfg = StreamConfig::new(StreamProfile::Pair3_21B, 8, 256, 64, 32)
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
    let mut enc = StreamEncoder::new(cfg).unwrap();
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

    let cap = stream_frame_bytes_bound(StreamProfile::Pair3_21B, cfg.flags(), 0, 32).unwrap();
    let mut frame = vec![0u8; cap];
    let n = enc.emit_cells(0, 32, &mut frame).unwrap();
    let mut dec = StreamDecoder::new(cfg).unwrap();
    dec.ingest_local_batch(&[]).unwrap();
    dec.ingest_remote_frame(&frame[..n]).unwrap();
    assert_eq!(dec.peel_all().unwrap(), DecodeProgress::Solved);
    assert_eq!(dec.extract_diff().unwrap().remote_keys().count(), 2);

    // 4. reset(64 -> 32 cells) + default ingest_batch_mt & external cfg32 MtScratch succeed cleanly
    let cfg32 = StreamConfig::new(StreamProfile::Pair3_21B, 8, 256, 32, 16)
        .unwrap()
        .with_session_id([0x32; 16]);
    enc.reset(cfg32, false).unwrap();
    enc.ingest_batch_mt(&batch, 4).unwrap();
    let mut scratch32 = MtScratch::new(cfg32, 4).unwrap();
    enc.reset(cfg32, false).unwrap();
    enc.ingest_batch_mt_with_scratch(&batch, 4, &mut scratch32)
        .unwrap();
}

fn subcase_decoder_and_sync_131k_parallel_zero_alloc_and_boundaries() {
    let st_cfg = StreamConfig::new(StreamProfile::Pair3_21B, 8, 0, 256, 64)
        .unwrap()
        .with_session_id([0x77; 16]);
    let big_keys: Vec<u8> = (1u64..=131_072)
        .flat_map(|i| i.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes())
        .collect();
    let small_keys = &big_keys[..64 * 8];
    let one_key = &big_keys[..8];

    let mut dec = StreamDecoder::new(st_cfg).unwrap();
    let mut dec_scr4 = MtScratch::new_stream_decoder(st_cfg, 4).unwrap();
    let mut dec_scr2 = MtScratch::new_stream_decoder(st_cfg, 2).unwrap();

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

    // 1c. Separate StreamDecoder small-batch shortcut (1 key / 1 thread): 0 allocs AND +0 dispatches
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
    let mut enc131 = StreamEncoder::new(st_cfg).unwrap();
    enc131.ingest_batch_mt(&big_keys, 4).unwrap();
    enc131.ingest_batch(&rem_extra).unwrap();
    let cap131 = ocelot::stream_frame_bytes_bound(StreamProfile::Pair3_21B, st_cfg.flags(), 0, 256).unwrap();
    let mut frm131_buf = vec![0u8; cap131];
    let n131 = enc131.emit_cells(0, 256, &mut frm131_buf).unwrap();
    let frm131 = &frm131_buf[..n131];

    let mut dec_1t = StreamDecoder::new(st_cfg).unwrap();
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
    let idx_cfg = StreamConfig::new(StreamProfile::Pair3_21B, 8, 64, 128, 32).unwrap();
    let mut idx_dec = StreamDecoder::new(idx_cfg).unwrap();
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
    let big_cell_cfg = StreamConfig::new(StreamProfile::Pair3_21B, 8, 0, 2048, 64).unwrap();
    let mut dec_scr_big2 = MtScratch::new_stream_decoder(big_cell_cfg, 2).unwrap();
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

    // 2. Wave 2 SyncEncoder + SyncDecoder MT zero-alloc across ingest, emit_frame_into, decode_mt_with_scratch & extract_diff_into
    let sync_cfg = SyncConfig::new(SyncProfile::Gold, 8, 0, 64)
        .unwrap()
        .with_mtu_bytes(1408);
    let mut sync_enc = SyncEncoder::new(sync_cfg).unwrap();
    let mut sync_dec = SyncDecoder::new(sync_cfg).unwrap();
    let mut sync_scr4 = SyncMtScratch::new_sync_bidirectional(sync_cfg, 4).unwrap();
    let mut sync_scr2 = SyncMtScratch::new_sync(sync_cfg, 2).unwrap();
    let sync_par_keys = &big_keys[..];
    let mut frame_buf = vec![0u8; sync_cfg.frame_bytes_bound().unwrap()];
    let mut out_rem_buf = vec![0u8; 64 * 8];
    let mut out_loc_buf = vec![0u8; 64 * 8];

    // Warm internal & explicit scratch
    sync_enc.ingest_batch_mt(sync_par_keys, 4).unwrap();
    sync_enc.reset(None).unwrap();
    sync_enc
        .ingest_batch_mt_with_scratch(sync_par_keys, 4, &mut sync_scr4)
        .unwrap();

    // 2a. Sync cached 131,072-key parallel: 0 allocs AND >0 dispatches
    let sync_d0 = ocelot::total_mt_dispatches();
    reset_counters();
    for _ in 0..4 {
        sync_enc.reset(None).unwrap();
        sync_enc.ingest_batch_mt(sync_par_keys, 4).unwrap();
    }
    let sync_cached_allocs = ALLOC_COUNT.load(Ordering::SeqCst);
    let sync_cached_bytes = ALLOC_BYTES.load(Ordering::SeqCst);
    let sync_d1 = ocelot::total_mt_dispatches();
    assert_eq!(sync_cached_allocs, 0);
    assert_eq!(sync_cached_bytes, 0);
    assert!(sync_d1 > sync_d0);

    // 2b. Full warmed end-to-end Sync round-trip (ingest_mt + emit_frame_into + ingest_local_mt + decode_mt + extract_diff_into): 0 allocs!
    reset_counters();
    for _ in 0..4 {
        sync_enc.reset(None).unwrap();
        sync_dec.reset(None).unwrap();
        sync_enc
            .ingest_batch_mt_with_scratch(sync_par_keys, 4, &mut sync_scr4)
            .unwrap();
        sync_enc.ingest_batch(&rem_extra).unwrap();
        sync_dec
            .ingest_local_batch_mt_with_scratch(sync_par_keys, 4, &mut sync_scr4)
            .unwrap();
        sync_dec.ingest_local_batch(&loc_extra).unwrap();
        let mut solved = false;
        for _ in 0..32 {
            let n = sync_enc.emit_frame_into(&mut frame_buf).unwrap();
            sync_dec.ingest_frame(&frame_buf[..n]).unwrap();
            if sync_dec
                .decode_mt_with_scratch(None, 4, &mut sync_scr4)
                .unwrap()
                == DecodeProgress::Solved
            {
                solved = true;
                break;
            }
        }
        assert!(solved);
        let (rn, ln) = sync_dec
            .extract_diff_into(&mut out_rem_buf, &mut out_loc_buf)
            .unwrap();
        assert_eq!(&out_rem_buf[..rn * 8], &rem_extra[..]);
        assert_eq!(&out_loc_buf[..ln * 8], &loc_extra[..]);
    }
    let sync_explicit_allocs = ALLOC_COUNT.load(Ordering::SeqCst);
    let sync_explicit_bytes = ALLOC_BYTES.load(Ordering::SeqCst);
    let sync_d2 = ocelot::total_mt_dispatches();
    assert_eq!(sync_explicit_allocs, 0);
    assert_eq!(sync_explicit_bytes, 0);
    assert!(sync_d2 > sync_d1);

    // 2b_stateful (R2-SC1-P2-03): Isolated stateful (Owned & Borrowed) SyncDecoder local MT ingestion
    // across BOTH cached and explicit scratch paths: 0 heap allocations AND worker dispatch increments!
    let mut sorted_stateful_arr: Vec<[u8; 8]> = (0u64..2540)
        .map(|i| ((i + 1).wrapping_mul(0x9E3779B97F4A7C15)).to_le_bytes())
        .collect();
    sorted_stateful_arr.sort();
    let sorted_stateful_flat: Vec<u8> = sorted_stateful_arr.iter().flat_map(|k| *k).collect();

    for borrow_mode in [false, true] {
        let mut st_flags = 0u32;
        if borrow_mode {
            st_flags |= ocelot::OCELOT_SYNC_FLAG_BORROW_SORTED;
        }
        let st_cfg = SyncConfig::new(SyncProfile::Gold, 8, 3000, 64)
            .unwrap()
            .with_flags(st_flags)
            .with_mtu_bytes(1408);
        let mut st_dec_cached = SyncDecoder::new(st_cfg).unwrap();
        let mut st_dec_explicit = SyncDecoder::new(st_cfg).unwrap();
        let mut st_scr4 = SyncMtScratch::new_sync_decoder(st_cfg, 4).unwrap();

        // Warm cached & explicit scratch pools
        st_dec_cached
            .ingest_local_batch_mt(&sorted_stateful_flat, 4)
            .unwrap();
        st_dec_explicit
            .ingest_local_batch_mt_with_scratch(&sorted_stateful_flat, 4, &mut st_scr4)
            .unwrap();

        let dc0 = ocelot::total_mt_dispatches();
        reset_counters();
        for _ in 0..4 {
            st_dec_cached.reset(None).unwrap();
            st_dec_cached
                .ingest_local_batch_mt(&sorted_stateful_flat, 4)
                .unwrap();
        }
        let st_cached_allocs = ALLOC_COUNT.load(Ordering::SeqCst);
        let st_cached_bytes = ALLOC_BYTES.load(Ordering::SeqCst);
        let dc1 = ocelot::total_mt_dispatches();
        assert_eq!(st_cached_allocs, 0);
        assert_eq!(st_cached_bytes, 0);
        assert!(dc1 >= dc0 + 4);

        let de0 = ocelot::total_mt_dispatches();
        reset_counters();
        for _ in 0..4 {
            st_dec_explicit.reset(None).unwrap();
            st_dec_explicit
                .ingest_local_batch_mt_with_scratch(&sorted_stateful_flat, 4, &mut st_scr4)
                .unwrap();
        }
        let st_explicit_allocs = ALLOC_COUNT.load(Ordering::SeqCst);
        let st_explicit_bytes = ALLOC_BYTES.load(Ordering::SeqCst);
        let de1 = ocelot::total_mt_dispatches();
        assert_eq!(st_explicit_allocs, 0);
        assert_eq!(st_explicit_bytes, 0);
        assert!(de1 >= de0 + 4);
    }

    // 2c. Sync small-batch shortcut (1 key / 1 thread): 0 allocs AND +0 dispatches
    let sync_d2_pre = ocelot::total_mt_dispatches();
    reset_counters();
    for _ in 0..4 {
        sync_enc.reset(None).unwrap();
        sync_enc
            .ingest_batch_mt_with_scratch(one_key, 4, &mut sync_scr4)
            .unwrap();
        sync_enc
            .ingest_batch_mt_with_scratch(small_keys, 1, &mut sync_scr4)
            .unwrap();
    }
    let sync_shortcut_allocs = ALLOC_COUNT.load(Ordering::SeqCst);
    let sync_shortcut_bytes = ALLOC_BYTES.load(Ordering::SeqCst);
    let sync_d3 = ocelot::total_mt_dispatches();
    assert_eq!(sync_shortcut_allocs, 0);
    assert_eq!(sync_shortcut_bytes, 0);
    assert_eq!(sync_d3 - sync_d2_pre, 0);

    // 2d. Exact Sync 1T == MT wire parity + boundary checks (0 and >8 threads rejected)
    let mut sync_1t = SyncEncoder::new(sync_cfg).unwrap();
    sync_1t.ingest_batch(sync_par_keys).unwrap();
    sync_1t.ingest_batch(&rem_extra).unwrap();
    let f_1t = sync_1t.emit_frame().unwrap();
    sync_enc.reset(None).unwrap();
    sync_enc
        .ingest_batch_mt_with_scratch(sync_par_keys, 4, &mut sync_scr4)
        .unwrap();
    sync_enc.ingest_batch(&rem_extra).unwrap();
    let f_mt = sync_enc.emit_frame().unwrap();
    assert_eq!(f_1t, f_mt);

    assert_eq!(
        sync_enc.ingest_batch_mt(one_key, 0).unwrap_err().code(),
        ocelot_sys::OCELOT_INVALID_INPUT
    );
    assert_eq!(
        sync_enc.ingest_batch_mt(one_key, 9).unwrap_err().code(),
        ocelot_sys::OCELOT_INVALID_INPUT
    );
    assert_eq!(
        sync_enc
            .ingest_batch_mt_with_scratch(sync_par_keys, 4, &mut sync_scr2)
            .unwrap_err()
            .code(),
        ocelot_sys::OCELOT_BUFFER_TOO_SMALL
    );

    println!(
        "ZERO_ALLOC_MT_RECEIPT: dec_explicit={}/{}B dec_cached={}/{}B sync_e2e_explicit={}/{}B sync_cached={}/{}B shortcuts=({}/{}B,{}/{}B)",
        dec_explicit_allocs,
        dec_explicit_bytes,
        dec_cached_allocs,
        dec_cached_bytes,
        sync_explicit_allocs,
        sync_explicit_bytes,
        sync_cached_allocs,
        sync_cached_bytes,
        dec_shortcut_allocs,
        dec_shortcut_bytes,
        sync_shortcut_allocs,
        sync_shortcut_bytes,
    );
}

#[test]
fn zero_alloc_mt_isolated_suite() {
    subcase_p0_11_encoder_zero_alloc_and_reuse();
    subcase_decoder_and_sync_131k_parallel_zero_alloc_and_boundaries();
}
