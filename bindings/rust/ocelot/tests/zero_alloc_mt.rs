use ocelot::{frame_bytes_bound, Config, DecodeProgress, Decoder, Encoder, MtScratch, Profile};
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

#[test]
fn p0_11_zero_alloc_short_circuit_and_steady_state_mt_reuse() {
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
