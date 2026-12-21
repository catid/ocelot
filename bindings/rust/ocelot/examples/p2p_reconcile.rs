//! Runnable P2P set-reconciliation demo showing 1-RTT Packet-0 PinSketch,
//! streaming rateless `PAIR3` continuation frames, and one-way `OCSY` rateless sync.

use ocelot::{
    active_isa, api_version, CellKind, Isa, Orientation, Progress, Storage, StreamConfig,
    StreamDecoder, StreamEncoder, SyncConfig, SyncDecoder, SyncEncoder, OCELOT_STREAM_PACKET0_CELLS,
};

fn u64s_to_bytes(vals: &[u64]) -> Vec<u8> {
    let mut out = Vec::with_capacity(vals.len() * 8);
    for &v in vals {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!(
        "Ocelot Rust demo (ABI v{}, active ISA: {:?})",
        api_version(),
        active_isa(Isa::Auto)?
    );

    // 1. Small diff (d = 10): 1-RTT Packet-0 PinSketch solve
    let mut peer_a = Vec::new();
    let mut peer_b = Vec::new();
    for i in 0u64..1000 {
        let id = 0x1000_0000_0000_0000u64.wrapping_add(i.wrapping_mul(0x9E37_79B9_7F4A_7C15));
        peer_a.push(id);
        peer_b.push(id);
    }
    for i in 0u64..6 {
        peer_a.push(0xAAAA_0000_0000_0001u64 + i);
    }
    for i in 0u64..4 {
        peer_b.push(0xBBBB_0000_0000_0001u64 + i);
    }

    let cfg = StreamConfig::new(8, CellKind::Pair3, 2048, 512, 512)?
        .with_pinsketch_d32(true)
        .with_session_id([0x42; 16]);
    let plan = cfg.plan(1)?;

    let mut enc = StreamEncoder::new(cfg)?;
    let mut dec = StreamDecoder::new(cfg)?;
    enc.ingest_batch(&u64s_to_bytes(&peer_a))?;
    dec.ingest_local_batch(&u64s_to_bytes(&peer_b))?;

    let pkt0_cap = plan.frame_bytes(0, OCELOT_STREAM_PACKET0_CELLS)?;
    let mut pkt0 = vec![0u8; pkt0_cap];
    let pkt0_len = enc.emit_cells(0, OCELOT_STREAM_PACKET0_CELLS, &mut pkt0)?;
    dec.ingest_frame(&pkt0[..pkt0_len])?;
    assert_eq!(
        dec.poll(u32::MAX, true)?,
        Progress::Verified {
            remote_count: 6,
            local_count: 4
        }
    );
    let view = dec.diff_view()?;
    println!(
        "  [1-RTT Packet-0] |A\\B|={}, |B\\A|={} in {} wire bytes",
        view.remote_only.count(),
        view.local_only.count(),
        pkt0_len
    );

    // 2. Large diff (d = 210): 4-thread streaming PAIR3 continuation frames
    for i in 0u64..100 {
        peer_a.push(0xCCCC_0000_0000_0001u64 + i);
        peer_b.push(0xDDDD_0000_0000_0001u64 + i);
    }
    let cfg2 = StreamConfig::new(8, CellKind::Pair3, 2048, 512, 512)?.with_session_id([0x77; 16]);
    let plan2 = cfg2.plan(4)?;
    let mut enc_mt = StreamEncoder::with_threads(cfg2, 4)?;
    let mut dec_mt = StreamDecoder::with_threads(cfg2, 4)?;
    enc_mt.ingest_batch(&u64s_to_bytes(&peer_a))?;
    dec_mt.ingest_local_batch(&u64s_to_bytes(&peer_b))?;

    let mut total_bytes = 0usize;
    let mut start = 0u32;
    let chunk = 32u32;
    loop {
        let cap = plan2.frame_bytes(start, chunk)?;
        let mut buf = vec![0u8; cap];
        let n = enc_mt.emit_cells(start, chunk, &mut buf)?;
        total_bytes += n;
        dec_mt.ingest_frame(&buf[..n])?;
        if dec_mt.poll(u32::MAX, true)?.is_verified() {
            break;
        }
        start += chunk;
    }
    let diff2 = dec_mt.extract_diff()?;
    let c2 = diff2.counts();
    println!(
        "  [Streaming PAIR3] |A\\B|={}, |B\\A|={} in {} wire bytes ({:.2} B/diff)",
        c2.remote_count,
        c2.local_count,
        total_bytes,
        (total_bytes as f64) / ((c2.remote_count + c2.local_count) as f64)
    );

    // 3. One-way rateless OCSY synchronization with zero-copy diff_view
    let exporter = [0x5Au8; 32];
    let enc_sync_cfg = SyncConfig::authenticated(
        8,
        Orientation::MemberIndex,
        Storage::None,
        0,
        512,
        [0x99; 16],
        exporter,
    )?
    .with_mtu_bytes(1200);
    let dec_sync_cfg = enc_sync_cfg.with_storage(Storage::OwnedIndex, 4096);
    let mut s_enc = SyncEncoder::with_threads(enc_sync_cfg, 4)?;
    let mut s_dec = SyncDecoder::with_threads(dec_sync_cfg, 4)?;
    s_enc.ingest_batch(&u64s_to_bytes(&peer_a))?;
    s_dec.ingest_local_batch(&u64s_to_bytes(&peer_b))?;
    let mut mtu_buf = vec![0u8; s_enc.max_frame_bytes()];
    let mut sync_bytes = 0usize;
    loop {
        let n = s_enc.emit_frame_into(&mut mtu_buf)?;
        sync_bytes += n;
        s_dec.ingest_frame(&mtu_buf[..n])?;
        if s_dec.poll()?.is_verified() {
            break;
        }
    }
    let s_view = s_dec.diff_view()?;
    println!(
        "  [Rateless OCSY] |A\\B|={}, |B\\A|={} in {} wire bytes ({:.2} B/diff)",
        s_view.remote_only.count(),
        s_view.local_only.count(),
        sync_bytes,
        (sync_bytes as f64) / ((s_view.remote_only.count() + s_view.local_only.count()) as f64)
    );
    Ok(())
}
