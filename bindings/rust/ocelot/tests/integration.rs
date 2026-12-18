use ocelot::{
    active_isa, api_version, frame_bytes_bound, recommended_max_diff, workspace_alignment, Config,
    DecodeProgress, Decoder, Encoder, Isa, Profile, WireHeader, OCELOT_API_VERSION,
    OCELOT_FLAG_PINSKETCH_D32, OCELOT_FLAG_PRF_AES128_MMO, OCELOT_FLAG_S3_ESCAPE,
    OCELOT_PACKET0_CELLS, OCELOT_WIRE_MAGIC_ANCHOR,
};

fn assert_send<T: Send>() {}

#[test]
fn abi_diagnostics_and_send_bounds() {
    assert_send::<Encoder>();
    assert_send::<Decoder>();
    assert_eq!(api_version(), OCELOT_API_VERSION);
    assert_eq!(workspace_alignment(), 64);
    assert_eq!(active_isa(Isa::Scalar).unwrap(), Isa::Scalar);
    assert!(recommended_max_diff(10_000, 8, Profile::Pair3_21B) > 0);
}

#[test]
fn wire_header_roundtrip_and_pinsketch_ws() {
    let cfg = Config::new(Profile::Pair3_21B, 8, 512, 256, 128)
        .unwrap()
        .with_flags(OCELOT_FLAG_PINSKETCH_D32)
        .with_session_id([0xAB; 16]);
    let (ew, dw) = cfg.pinsketch_workspace_bytes().unwrap();
    assert!(ew > 0 && dw > 0);

    let hdr = WireHeader {
        raw: ocelot_sys::ocelot_wire_header_t {
            magic: OCELOT_WIRE_MAGIC_ANCHOR,
            version_major: 1,
            version_minor: 0,
            profile: Profile::Pair3_21B as u8,
            flags: OCELOT_FLAG_PINSKETCH_D32 as u8,
            cell_start: 0,
            cell_count: 16,
            session_id: [0xAB; 16],
            vtc_sum128: [0xCD; 16],
        },
    };
    let mut wire = [0u8; 64];
    let n = hdr.encode(&mut wire).unwrap();
    assert_eq!(n, 48);
    let (decoded, consumed) = WireHeader::decode(&wire[..n]).unwrap();
    assert_eq!(consumed, 48);
    assert_eq!(decoded, hdr);
}

#[test]
fn mt_merge_live_ops_and_key256() {
    let mut keys_a = Vec::with_capacity(600 * 32);
    let mut keys_b = Vec::with_capacity(600 * 32);
    for i in 0u64..550 {
        let mut k = [0u8; 32];
        k[0..8].copy_from_slice(&i.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes());
        k[8..16].copy_from_slice(&(i ^ 0x55AA_55AA_1234_5678).to_le_bytes());
        keys_a.extend_from_slice(&k);
        keys_b.extend_from_slice(&k);
    }
    let mut want_a = Vec::new();
    let mut want_b = Vec::new();
    for i in 0u64..25 {
        let mut ka = [0xAA; 32];
        ka[0..8].copy_from_slice(&i.to_le_bytes());
        keys_a.extend_from_slice(&ka);
        want_a.push(ka);
        let mut kb = [0xBB; 32];
        kb[0..8].copy_from_slice(&i.to_le_bytes());
        keys_b.extend_from_slice(&kb);
        want_b.push(kb);
    }

    let cfg = Config::new(Profile::Key256Pair3, 32, 1024, 512, 256)
        .unwrap()
        .with_flags(OCELOT_FLAG_PRF_AES128_MMO)
        .with_session_id([0x33; 16]);

    // Compare 1T vs 4T vs merge_partial bit-for-bit
    let mut e1 = Encoder::new(cfg).unwrap();
    let mut e4 = Encoder::new(cfg).unwrap();
    let mut em0 = Encoder::new(cfg).unwrap();
    let mut em1 = Encoder::new(cfg).unwrap();

    e1.ingest_batch(&keys_a).unwrap();
    e4.ingest_batch_mt(&keys_a, 4).unwrap();
    let half = (keys_a.len() / 32 / 2) * 32;
    em0.ingest_batch(&keys_a[..half]).unwrap();
    em1.ingest_batch(&keys_a[half..]).unwrap();
    em0.merge_partial(&em1).unwrap();

    // Live add + remove cancellation
    let temp_key = [0xEE; 32];
    e1.add_key(&temp_key).unwrap();
    e1.remove_key(&temp_key).unwrap();

    let cap = frame_bytes_bound(Profile::Key256Pair3, cfg.flags(), 0, 128).unwrap();
    let (mut f1, mut f4, mut fm) = (vec![0u8; cap], vec![0u8; cap], vec![0u8; cap]);
    let w1 = e1.emit_cells(0, 128, &mut f1).unwrap();
    let w4 = e4.emit_cells(0, 128, &mut f4).unwrap();
    let wm = em0.emit_cells(0, 128, &mut fm).unwrap();
    assert_eq!(w1, w4);
    assert_eq!(w1, wm);
    assert_eq!(&f1[..w1], &f4[..w4]);
    assert_eq!(&f1[..w1], &fm[..wm]);

    // Full decode check
    let mut dec = Decoder::new(cfg).unwrap();
    dec.ingest_local_batch(&keys_b).unwrap();
    dec.ingest_remote_frame(&f1[..w1]).unwrap();
    assert_eq!(dec.step_peel(u32::MAX).unwrap(), DecodeProgress::Solved);
    let diff = dec.extract_diff().unwrap();
    let got_a: Vec<[u8; 32]> = diff.remote_keys().map(|s| s.try_into().unwrap()).collect();
    let got_b: Vec<[u8; 32]> = diff.local_keys().map(|s| s.try_into().unwrap()).collect();
    want_a.sort();
    want_b.sort();
    assert_eq!(got_a, want_a);
    assert_eq!(got_b, want_b);
}

#[test]
fn singleton_s3_escape_and_error_guards() {
    let cfg = Config::new(Profile::Singleton13B, 8, 256, 128, 64)
        .unwrap()
        .with_flags(OCELOT_FLAG_S3_ESCAPE)
        .with_session_id([0x19; 16]);
    let mut enc = Encoder::new(cfg).unwrap();
    let mut dec = Decoder::new(cfg).unwrap();

    // Bad slice length rejected cleanly without FFI UB
    assert!(enc.ingest_batch(&[1u8; 7]).is_err());
    assert!(enc.add_key(&[1u8; 4]).is_err());
    assert!(dec.ingest_local_batch(&[1u8; 3]).is_err());

    let a_key = 0x1111_2222_3333_4444u64.to_le_bytes();
    let b_key = 0x5555_6666_7777_8888u64.to_le_bytes();
    enc.ingest_batch(&a_key).unwrap();
    dec.ingest_local_batch(&b_key).unwrap();

    let cap = frame_bytes_bound(Profile::Singleton13B, cfg.flags(), 0, OCELOT_PACKET0_CELLS).unwrap();
    let mut buf = vec![0u8; cap];
    let n = enc.emit_cells(0, OCELOT_PACKET0_CELLS, &mut buf).unwrap();
    dec.ingest_remote_frame(&buf[..n]).unwrap();
    let prog = dec.step_peel(u32::MAX).unwrap();
    if prog == DecodeProgress::Stalled {
        assert_eq!(dec.try_s3_escape().unwrap(), DecodeProgress::Solved);
    } else {
        assert_eq!(prog, DecodeProgress::Solved);
    }
    let diff = dec.extract_diff().unwrap();
    assert_eq!(diff.only_remote, a_key);
    assert_eq!(diff.only_local, b_key);
}

#[test]
fn mt_scratch_reuse_and_default_flag_parity() {
    // P1-25: Config::new inherits C default OCELOT_FLAG_S3_ESCAPE
    let cfg = Config::new(Profile::Pair3_21B, 8, 1024, 256, 128)
        .unwrap()
        .with_session_id([0x5A; 16]);
    assert_eq!(cfg.flags(), OCELOT_FLAG_S3_ESCAPE);

    // P0-11: Reusable caller-owned MtScratch & internal reserve_mt_scratch
    let mut scratch = ocelot::MtScratch::new(cfg, 4).unwrap();
    assert_eq!(scratch.max_threads(), 4);
    assert!(scratch.byte_len() >= cfg.encoder_mt_scratch_bytes(4).unwrap());

    let mut keys = Vec::with_capacity(200 * 8);
    for i in 1u64..=200 {
        keys.extend_from_slice(&i.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes());
    }

    let mut e1 = Encoder::new(cfg).unwrap();
    let mut e2 = Encoder::new(cfg).unwrap();
    e1.ingest_batch_mt_with_scratch(&keys, 4, &mut scratch)
        .unwrap();
    e2.reserve_mt_scratch(4).unwrap();
    e2.ingest_batch_mt(&keys, 4).unwrap();
    // Repeated MT ingest after reset reuses cached scratch with zero new allocations
    e2.reset(cfg, false).unwrap();
    e2.ingest_batch_mt(&keys, 4).unwrap();

    let cap = frame_bytes_bound(Profile::Pair3_21B, cfg.flags(), 0, 64).unwrap();
    let (mut f1, mut f2) = (vec![0u8; cap], vec![0u8; cap]);
    let w1 = e1.emit_cells(0, 64, &mut f1).unwrap();
    let w2 = e2.emit_cells(0, 64, &mut f2).unwrap();
    assert_eq!(&f1[..w1], &f2[..w2]);

    // Undersized MtScratch rejected cleanly
    let mut tiny_scratch = ocelot::MtScratch::new(cfg, 1).unwrap();
    assert!(e1
        .ingest_batch_mt_with_scratch(&keys, 4, &mut tiny_scratch)
        .is_err());

    // Empty remote frame returns OCELOT_INCOMPLETE (15) consistently
    let mut dec = Decoder::new(cfg).unwrap();
    let err = dec.ingest_remote_frame(&[]).unwrap_err();
    assert_eq!(err.code(), ocelot_sys::OCELOT_INCOMPLETE);
}


#[test]
fn c8_stateful_mt_scratch_bytes_255x_reduction() {
    let cfg = Config::new(Profile::Pair3_21B, 8, 1_000_000, 2048, 1024).unwrap();
    let ws = cfg.encoder_workspace_bytes().unwrap();
    assert!(ws > 15_000_000);
    assert_eq!(cfg.encoder_mt_scratch_bytes(1).unwrap(), 0);
    let mt8 = cfg.encoder_mt_scratch_bytes(8).unwrap();
    assert_eq!(mt8, 518784);
    let scratch = ocelot::MtScratch::new(cfg, 8).unwrap();
    assert_eq!(scratch.byte_len(), mt8);
}


#[test]
fn r4_terminal_statuses_bounded_resumption_and_extraction() {
    let cfg = Config::new(Profile::Pair3_21B, 8, 64, 64, 32).unwrap();
    let mut enc = Encoder::new(cfg).unwrap();
    let mut dec = Decoder::new(cfg).unwrap();

    let mut rem = Vec::with_capacity(12 * 8);
    for i in 0..12u64 {
        rem.extend_from_slice(&(0x7700u64 + i).to_le_bytes());
    }
    enc.ingest_batch(&rem).unwrap();
    let mut frame = vec![0u8; 4096];
    let n = enc.emit_cells(0, 64, &mut frame).unwrap();
    dec.ingest_remote_frame(&frame[..n]).unwrap();

    let mut steps = 0usize;
    loop {
        steps += 1;
        match dec.step_peel(1).unwrap() {
            DecodeProgress::Solved => break,
            DecodeProgress::MoreWork => assert!(steps < 512),
            other => panic!("unexpected progress: {:?}", other),
        }
    }
    assert!(steps >= 2);
    let diff = dec.extract_diff().unwrap();
    assert_eq!(diff.only_remote.len(), 12 * 8);
    assert!(diff.only_local.is_empty());

    // Terminal OCELOT_EXHAUSTED (19) on 1-cell singleton frame with 4 keys
    let ex_cfg = Config::new(Profile::Singleton16B, 8, 0, 1, 8)
        .unwrap()
        .with_flags(ocelot_sys::OCELOT_FLAG_PINSKETCH_D32);
    let mut ex_enc = Encoder::new(ex_cfg).unwrap();
    ex_enc.ingest_batch(&rem[..4 * 8]).unwrap();
    let wn = ex_enc.emit_cells(0, 1, &mut frame).unwrap();
    let mut ex_dec = Decoder::new(ex_cfg).unwrap();
    ex_dec.ingest_remote_frame(&frame[..wn]).unwrap();
    let err = ex_dec.peel_all().unwrap_err();
    assert_eq!(err.code(), ocelot_sys::OCELOT_EXHAUSTED);

    // Forced DecodeProgress::Stalled (OCELOT_STALLED == 21) on try_packet0 and peel_all [Nit-16]
    let st_cfg = Config::new(Profile::Singleton16B, 8, 0, 96, 8)
        .unwrap()
        .with_flags(ocelot_sys::OCELOT_FLAG_PINSKETCH_D32);
    let mut st_enc = Encoder::new(st_cfg).unwrap();
    let mut many_keys = Vec::with_capacity(2048 * 8);
    for i in 0..2048u64 {
        many_keys.extend_from_slice(&(0x77_0000u64 + i * 11u64).to_le_bytes());
    }
    st_enc.ingest_batch(&many_keys).unwrap();
    let st_cap = frame_bytes_bound(Profile::Singleton16B, st_cfg.flags(), 0, 48).unwrap();
    let (mut st_f0, mut st_f1) = (vec![0u8; st_cap], vec![0u8; st_cap]);
    let n0 = st_enc.emit_cells(0, 48, &mut st_f0).unwrap();
    let n1 = st_enc.emit_cells(48, 48, &mut st_f1).unwrap();
    let mut st_dec = Decoder::new(st_cfg).unwrap();
    st_dec.ingest_remote_frame(&st_f0[..n0]).unwrap();
    st_dec.ingest_remote_frame(&st_f1[..n1]).unwrap();
    assert_eq!(st_dec.try_packet0().unwrap(), DecodeProgress::Stalled);
    assert_eq!(st_dec.peel_all().unwrap(), DecodeProgress::Stalled);

    // Explicit zero-fill checks on 16B continuation wire header decode & reset(keep_keys=false) [Nit-16]
    let cont_in = WireHeader {
        raw: ocelot_sys::ocelot_wire_header_t {
            magic: ocelot_sys::OCELOT_WIRE_MAGIC_CONT,
            version_major: 1,
            version_minor: 0,
            profile: Profile::Pair3_21B as u8,
            flags: OCELOT_FLAG_PINSKETCH_D32 as u8,
            cell_start: 16,
            cell_count: 4,
            session_id: [0xAA; 16],
            vtc_sum128: [0xBB; 16],
        },
    };
    let mut cont_wire = [0xFFu8; 32];
    let cn = cont_in.encode(&mut cont_wire).unwrap();
    assert_eq!(cn, ocelot_sys::OCELOT_WIRE_CONT_HEADER_BYTES);
    let (cont_out, c_consumed) = WireHeader::decode(&cont_wire[..cn]).unwrap();
    assert_eq!(c_consumed, ocelot_sys::OCELOT_WIRE_CONT_HEADER_BYTES);
    assert_eq!(cont_out.raw.version_major, 1);
    assert_eq!(cont_out.raw.version_minor, 0);
    assert_eq!(cont_out.raw.flags, OCELOT_FLAG_PINSKETCH_D32 as u8);
    assert_eq!(&cont_out.raw.session_id[..4], &[0xAAu8; 4]);
    assert_eq!(&cont_out.raw.session_id[4..], &[0u8; 12]);
    assert_eq!(cont_out.raw.vtc_sum128, [0u8; 16]);

    enc.reset(cfg, false).unwrap();
    let mut empty_frame = vec![0xFFu8; 4096];
    let en = enc.emit_cells(0, 4, &mut empty_frame).unwrap();
    let (ehdr, eh_bytes) = WireHeader::decode(&empty_frame[..en]).unwrap();
    assert_eq!(ehdr.raw.vtc_sum128, [0u8; 16]);
    assert!(empty_frame[eh_bytes..en].iter().all(|&b| b == 0));
}
