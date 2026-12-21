use ocelot::{
    total_mt_dispatches, CellKind, MtScratch, Orientation, Progress, Storage, StreamConfig,
    StreamDecoder, StreamEncoder, SyncConfig, SyncDecoder, SyncEncoder,
};
use std::alloc::{GlobalAlloc, Layout, System};
use std::sync::atomic::{AtomicUsize, Ordering};

struct CountingAlloc;

static ALLOC_COUNT: AtomicUsize = AtomicUsize::new(0);
static ALLOC_BYTES: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::SeqCst);
        ALLOC_BYTES.fetch_add(layout.size(), Ordering::SeqCst);
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::SeqCst);
        ALLOC_BYTES.fetch_add(layout.size(), Ordering::SeqCst);
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        unsafe { System.dealloc(ptr, layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        ALLOC_COUNT.fetch_add(1, Ordering::SeqCst);
        ALLOC_BYTES.fetch_add(new_size, Ordering::SeqCst);
        unsafe { System.realloc(ptr, layout, new_size) }
    }
}

#[global_allocator]
static GLOBAL: CountingAlloc = CountingAlloc;

fn reset_counters() {
    ALLOC_COUNT.store(0, Ordering::SeqCst);
    ALLOC_BYTES.store(0, Ordering::SeqCst);
}

#[test]
fn zero_alloc_mt_stream_and_sync_hot_loops() {
    // 1. StreamEncoder + StreamDecoder 4T with reusable MtScratch (including stateful 32-shard receiver!)
    let stream_cfg = StreamConfig::new(8, CellKind::Pair3, 16384, 256, 128)
        .unwrap()
        .with_session_id([0x42; 16]);
    let stream_plan = stream_cfg.plan(4).unwrap();
    let mut enc_scr = MtScratch::new_stream_encoder(&stream_cfg, 4).unwrap();
    let mut dec_scr = MtScratch::new_stream_decoder(&stream_cfg, 4).unwrap();

    let mut rem_keys = Vec::with_capacity(8200 * 8);
    let mut loc_keys = Vec::with_capacity(8200 * 8);
    for i in 0u64..8192 {
        let k = (i + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes();
        rem_keys.extend_from_slice(&k);
        loc_keys.extend_from_slice(&k);
    }
    for i in 0u64..6 {
        rem_keys.extend_from_slice(&(0xAA00_0000u64 + i).to_le_bytes());
    }
    for i in 0u64..4 {
        loc_keys.extend_from_slice(&(0xBB00_0000u64 + i).to_le_bytes());
    }

    let mut frame = vec![0u8; stream_plan.frame_bytes(0, 128).unwrap()];
    let mut out_r = vec![0u8; 16 * 8];
    let mut out_l = vec![0u8; 16 * 8];

    {
        let mut enc = StreamEncoder::with_scratch(stream_cfg, 4, &mut enc_scr).unwrap();
        let mut dec = StreamDecoder::with_scratch(stream_cfg, 4, &mut dec_scr).unwrap();
        // Warmup run
        enc.ingest_batch(&rem_keys).unwrap();
        dec.ingest_local_batch(&loc_keys).unwrap();

        let d0 = total_mt_dispatches();
        reset_counters();
        for _ in 0..4 {
            enc.reset(None, false).unwrap();
            dec.reset(None, false).unwrap();
            enc.ingest_batch(&rem_keys).unwrap();
            dec.ingest_local_batch(&loc_keys).unwrap();
            let flen = enc.emit_cells(0, 128, &mut frame).unwrap();
            dec.ingest_frame(&frame[..flen]).unwrap();
            assert_eq!(
                dec.poll(u32::MAX, true).unwrap(),
                Progress::Verified {
                    remote_count: 6,
                    local_count: 4
                }
            );
            let _view = dec.diff_view().unwrap();
            let cnt = dec.extract_diff_into(&mut out_r, &mut out_l).unwrap();
            assert_eq!(cnt.remote_count, 6);
            assert_eq!(cnt.local_count, 4);
        }
        assert_eq!(ALLOC_COUNT.load(Ordering::SeqCst), 0);
        assert_eq!(ALLOC_BYTES.load(Ordering::SeqCst), 0);
        assert!(total_mt_dispatches() >= d0 + 8);
    }

    // 2. SyncEncoder + SyncDecoder 4T (OwnedIndex AND SortedView) zero-alloc steady-state loop
    let exporter = [0x7Eu8; 32];
    let sync_enc_cfg = SyncConfig::authenticated(
        8,
        Orientation::MemberIndex,
        Storage::None,
        0,
        2500,
        [0x55; 16],
        exporter,
    )
    .unwrap();
    let sync_dec_cfg = sync_enc_cfg.with_storage(Storage::OwnedIndex, 16384);
    let mut s_enc_scr = MtScratch::new_sync_encoder(&sync_enc_cfg, 4).unwrap();
    let mut s_dec_scr = MtScratch::new_sync_decoder(&sync_dec_cfg, 4).unwrap();
    let mut s_frame = vec![0u8; sync_enc_cfg.plan(4).unwrap().max_frame_bytes()];

    {
        let mut s_enc = SyncEncoder::with_scratch(sync_enc_cfg, 4, &mut s_enc_scr).unwrap();
        let mut s_dec = SyncDecoder::with_scratch(sync_dec_cfg, 4, &mut s_dec_scr).unwrap();
        s_enc.ingest_batch(&rem_keys).unwrap();
        s_dec.ingest_local_batch(&loc_keys).unwrap();

        let d0 = total_mt_dispatches();
        reset_counters();
        for _ in 0..3 {
            s_enc.reset(None).unwrap();
            s_dec.reset(None).unwrap();
            s_enc.ingest_batch(&rem_keys).unwrap();
            s_dec.ingest_local_batch(&loc_keys).unwrap();
            loop {
                let n = s_enc.emit_frame_into(&mut s_frame).unwrap();
                s_dec.ingest_frame(&s_frame[..n]).unwrap();
                if s_dec.poll().unwrap().is_verified() {
                    break;
                }
            }
            let view = s_dec.diff_view().unwrap();
            assert_eq!(view.remote_only.count(), 6);
            assert_eq!(view.local_only.count(), 4);
            let cnt = s_dec.extract_diff_into(&mut out_r, &mut out_l).unwrap();
            assert_eq!(cnt.remote_count, 6);
            assert_eq!(cnt.local_count, 4);
        }
        assert_eq!(ALLOC_COUNT.load(Ordering::SeqCst), 0);
        assert_eq!(ALLOC_BYTES.load(Ordering::SeqCst), 0);
        assert!(total_mt_dispatches() >= d0 + 6);
    }

    // 3. SyncEncoder + SyncDecoder 4T (Storage::SortedView + Orientation::Mod4) zero-alloc steady-state loop
    let mut loc_sorted_chunks: Vec<[u8; 8]> = loc_keys
        .chunks_exact(8)
        .map(|c| c.try_into().unwrap())
        .collect();
    loc_sorted_chunks.sort();
    let mut loc_sorted = Vec::with_capacity(loc_keys.len());
    for k in &loc_sorted_chunks {
        loc_sorted.extend_from_slice(k);
    }
    let sv_enc_cfg = SyncConfig::authenticated(
        8,
        Orientation::Mod4,
        Storage::None,
        0,
        2500,
        [0x66; 16],
        exporter,
    )
    .unwrap();
    let sv_dec_cfg = sv_enc_cfg.with_storage(Storage::SortedView, 0);
    let mut sv_enc_scr = MtScratch::new_sync_encoder(&sv_enc_cfg, 4).unwrap();
    let mut sv_dec_scr = MtScratch::new_sync_decoder(&sv_dec_cfg, 4).unwrap();
    let mut sv_frame = vec![0u8; sv_enc_cfg.plan(4).unwrap().max_frame_bytes()];

    {
        let mut sv_enc = SyncEncoder::with_scratch(sv_enc_cfg, 4, &mut sv_enc_scr).unwrap();
        let mut sv_dec = SyncDecoder::with_scratch(sv_dec_cfg, 4, &mut sv_dec_scr).unwrap();
        sv_enc.ingest_batch(&rem_keys).unwrap();
        sv_dec.set_sorted_local(&loc_sorted).unwrap();

        let d0 = total_mt_dispatches();
        reset_counters();
        for _ in 0..3 {
            sv_enc.reset(None).unwrap();
            sv_dec.reset(None).unwrap();
            sv_enc.ingest_batch(&rem_keys).unwrap();
            sv_dec.set_sorted_local(&loc_sorted).unwrap();
            loop {
                let n = sv_enc.emit_frame_into(&mut sv_frame).unwrap();
                sv_dec.ingest_frame(&sv_frame[..n]).unwrap();
                if sv_dec.poll().unwrap().is_verified() {
                    break;
                }
            }
            let view = sv_dec.diff_view().unwrap();
            assert_eq!(view.remote_only.count(), 6);
            assert_eq!(view.local_only.count(), 4);
            let cnt = sv_dec.extract_diff_into(&mut out_r, &mut out_l).unwrap();
            assert_eq!(cnt.remote_count, 6);
            assert_eq!(cnt.local_count, 4);
        }
        assert_eq!(ALLOC_COUNT.load(Ordering::SeqCst), 0);
        assert_eq!(ALLOC_BYTES.load(Ordering::SeqCst), 0);
        assert!(total_mt_dispatches() >= d0 + 6);
    }
}
