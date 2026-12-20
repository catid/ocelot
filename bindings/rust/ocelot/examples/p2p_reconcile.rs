//! Runnable P2P set-reconciliation demo showing both 1-RTT Packet-0 PinSketch
//! and streaming rateless `PAIR3_21B` continuation frames.

use ocelot::{
    SyncConfig, SyncDecoder, SyncEncoder,
    active_isa, api_version, stream_frame_bytes_bound, StreamConfig, DecodeProgress, StreamDecoder, StreamEncoder, Isa,
    StreamProfile, OCELOT_STREAM_FLAG_PINSKETCH_D32, OCELOT_STREAM_FLAG_PRF_AES128_MMO, OCELOT_STREAM_PACKET0_CELLS,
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

    let cfg = StreamConfig::new(StreamProfile::Pair3_21B, 8, 2048, 512, 512)?
        .with_flags(OCELOT_STREAM_FLAG_PINSKETCH_D32 | OCELOT_STREAM_FLAG_PRF_AES128_MMO)
        .with_session_id([0x42; 16]);

    let mut enc = StreamEncoder::new(cfg)?;
    let mut dec = StreamDecoder::new(cfg)?;
    enc.ingest_batch(&u64s_to_bytes(&peer_a))?;
    dec.ingest_local_batch(&u64s_to_bytes(&peer_b))?;

    let pkt0_cap = stream_frame_bytes_bound(StreamProfile::Pair3_21B, cfg.flags(), 0, OCELOT_STREAM_PACKET0_CELLS)?;
    let mut pkt0 = vec![0u8; pkt0_cap];
    let pkt0_len = enc.emit_packet0(&mut pkt0)?;
    dec.ingest_remote_frame(&pkt0[..pkt0_len])?;
    assert_eq!(dec.try_packet0()?, DecodeProgress::Solved);
    let diff = dec.extract_diff()?;
    println!(
        "  [1-RTT Packet-0] |A\\B|={}, |B\\A|={} in {} wire bytes",
        diff.remote_keys().count(),
        diff.local_keys().count(),
        pkt0_len
    );

    // 2. Large diff (d = 210): streaming PAIR3_21B continuation frames
    for i in 0u64..100 {
        peer_a.push(0xCCCC_0000_0000_0001u64 + i);
        peer_b.push(0xDDDD_0000_0000_0001u64 + i);
    }
    let cfg2 = StreamConfig::new(StreamProfile::Pair3_21B, 8, 2048, 512, 512)?
        .with_flags(OCELOT_STREAM_FLAG_PRF_AES128_MMO)
        .with_session_id([0x77; 16]);
    enc.reset(cfg2, false)?;
    dec.reset(cfg2, false)?;
    enc.ingest_batch_mt(&u64s_to_bytes(&peer_a), 4)?;
    dec.ingest_local_batch(&u64s_to_bytes(&peer_b))?;

    let mut total_bytes = 0usize;
    let mut start = 0u32;
    let chunk = 32u32;
    loop {
        let cap = stream_frame_bytes_bound(StreamProfile::Pair3_21B, cfg2.flags(), start, chunk)?;
        let mut buf = vec![0u8; cap];
        let n = enc.emit_cells(start, chunk, &mut buf)?;
        total_bytes += n;
        dec.ingest_remote_frame(&buf[..n])?;
        if dec.step_peel(u32::MAX)? == DecodeProgress::Solved {
            break;
        }
        start += chunk;
    }
    let diff2 = dec.extract_diff()?;
    println!(
        "  [Streaming PAIR3_21B] |A\\B|={}, |B\\A|={} in {} wire bytes ({:.2} B/diff)",
        diff2.remote_keys().count(),
        diff2.local_keys().count(),
        total_bytes,
        (total_bytes as f64) / ((diff2.remote_keys().count() + diff2.local_keys().count()) as f64)
    );

    // 3. One-way rateless OCSY 1.0 synchronization with reusable MTU frame & output slices
    let sync_cfg = SyncConfig::gold(8, 0, 512)?
        .with_mtu_bytes(1200)
        .with_session_id([0x99; 16]);
    let mut s_enc = SyncEncoder::new(sync_cfg)?;
    let mut s_dec = SyncDecoder::new(sync_cfg)?;
    s_enc.ingest_batch(&u64s_to_bytes(&peer_a))?;
    s_dec.ingest_local_batch(&u64s_to_bytes(&peer_b))?;
    let mut mtu_buf = vec![0u8; sync_cfg.frame_bytes_bound()?];
    let mut sync_bytes = 0usize;
    loop {
        let n = s_enc.emit_frame_into(&mut mtu_buf)?;
        sync_bytes += n;
        s_dec.ingest_frame(&mtu_buf[..n])?;
        if s_dec.decode(None)? == DecodeProgress::Solved {
            break;
        }
    }
    let (rn, ln) = s_dec.diff_counts()?;
    println!(
        "  [Rateless OCSY 1.0] |A\\B|={}, |B\\A|={} in {} wire bytes ({:.2} B/diff)",
        rn,
        ln,
        sync_bytes,
        (sync_bytes as f64) / ((rn + ln) as f64)
    );
    Ok(())
}
