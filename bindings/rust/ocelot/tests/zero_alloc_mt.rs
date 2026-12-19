use ocelot::{frame_bytes_bound, Config, DecodeProgress, Decoder, Encoder, MtScratch, Profile, V2Config, V2Encoder, V2Profile};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

struct CountingAlloc;

static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);
/* Global allocator counter is process-wide: serialize tests in this binary under default multi-threaded cargo test */
static SERIAL_GUARD: std::sync::Mutex<()> = std::sync::Mutex::new(());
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

#[test]
fn p0_11_zero_alloc_short_circuit_and_steady_state_mt_reuse() {
    let _serial = SERIAL_GUARD.lock().unwrap_or_else(|e| e.into_inner());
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
    enc.ingest_batch_mt_with_scratch(&batch, 4, &mut scratch32).unwrap();
}


#[test]
fn r3_p2_14_and_p2_17_decoder_and_v2_parallel_zero_alloc_and_boundaries() {
    let _serial = SERIAL_GUARD.lock().unwrap_or_else(|e| e.into_inner());
    let st_cfg = Config::new(Profile::Pair3_21B, 8, 0, 256, 64)
        .unwrap()
        .with_session_id([0x77; 16]);
    let big_keys: Vec<u8> = (1u64..=131_072)
        .flat_map(|i| i.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes())
        .collect();
    let small_keys = &big_keys[..64 * 8];

    let mut dec = Decoder::new(st_cfg).unwrap();
    let mut dec_scr4 = MtScratch::new_for_decoder(st_cfg, 4).unwrap();
    let mut dec_scr2 = MtScratch::new_for_decoder(st_cfg, 2).unwrap();

    // Warm genuine >= 131,072-key parallel dispatch & cached scratch
    dec.ingest_local_batch_mt(&big_keys, 4).unwrap();

    reset_counters();
    for _ in 0..4 {
        dec.reset(st_cfg, false).unwrap();
        dec.ingest_local_batch_mt(&big_keys, 4).unwrap();
        dec.ingest_local_batch_mt_with_scratch(small_keys, 4, &mut dec_scr4)
            .unwrap();
    }
    assert_eq!(ALLOC_COUNT.load(Ordering::SeqCst), 0);
    assert_eq!(ALLOC_BYTES.load(Ordering::SeqCst), 0);

    // Non-stateless max_keys != 0 rejected across 1T & 4T on both MT methods
    let idx_cfg = Config::new(Profile::Pair3_21B, 8, 64, 128, 32).unwrap();
    let mut idx_dec = Decoder::new(idx_cfg).unwrap();
    for nt in [1u32, 2, 4] {
        assert_eq!(
            idx_dec.ingest_local_batch_mt(&small_keys[..16], nt).unwrap_err().code(),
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

    // Effective-thread scratch check: 2 keys with 8 threads succeeds on 2-thread scratch
    dec.reset(st_cfg, false).unwrap();
    dec.ingest_local_batch_mt_with_scratch(&small_keys[..16], 8, &mut dec_scr2)
        .unwrap();
    assert_eq!(
        dec.ingest_local_batch_mt_with_scratch(&small_keys[..32], 4, &mut dec_scr2)
            .unwrap_err()
            .code(),
        ocelot_sys::OCELOT_BUFFER_TOO_SMALL
    );

    // V2Encoder MT zero-alloc + {0, 1, 1024, 1025} x {0, 1, 2} boundary matrix
    let v2_cfg = V2Config::new(V2Profile::T3Indexed46, 8, 0, 64).unwrap();
    let mut v2_enc = V2Encoder::new(v2_cfg).unwrap();
    let mut v2_scr4 = MtScratch::new_v2(v2_cfg, 4).unwrap();
    let mut v2_scr2 = MtScratch::new_v2(v2_cfg, 2).unwrap();

    v2_enc.ingest_batch_mt(small_keys, 4).unwrap();
    reset_counters();
    for _ in 0..8 {
        v2_enc.reset(None).unwrap();
        v2_enc.ingest_batch_mt(small_keys, 4).unwrap();
        v2_enc.ingest_batch_mt_with_scratch(small_keys, 4, &mut v2_scr4).unwrap();
    }
    assert_eq!(ALLOC_COUNT.load(Ordering::SeqCst), 0);
    assert_eq!(ALLOC_BYTES.load(Ordering::SeqCst), 0);

    for kc in [0usize, 1, 2] {
        let sl = &small_keys[..kc * 8];
        assert_eq!(v2_enc.ingest_batch_mt(sl, 0).unwrap_err().code(), ocelot_sys::OCELOT_INVALID_SIZE);
        assert_eq!(v2_enc.ingest_batch_mt(sl, 1025).unwrap_err().code(), ocelot_sys::OCELOT_INVALID_SIZE);
        assert_eq!(v2_enc.ingest_batch_mt_with_scratch(sl, 0, &mut v2_scr2).unwrap_err().code(), ocelot_sys::OCELOT_INVALID_SIZE);
        assert_eq!(v2_enc.ingest_batch_mt_with_scratch(sl, 1025, &mut v2_scr2).unwrap_err().code(), ocelot_sys::OCELOT_INVALID_SIZE);
        v2_enc.ingest_batch_mt(sl, 1).unwrap();
        v2_enc.ingest_batch_mt(sl, 1024).unwrap();
    }
    v2_enc.ingest_batch_mt_with_scratch(&small_keys[..16], 1024, &mut v2_scr2).unwrap();
}
