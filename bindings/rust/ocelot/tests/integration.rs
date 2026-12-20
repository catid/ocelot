use ocelot::{
    active_isa, api_version, stream_frame_bytes_bound, stream_recommended_max_diff, workspace_alignment, StreamConfig,
    DecodeProgress, StreamDecoder, StreamEncoder, Isa, StreamProfile, StreamWireHeader, OCELOT_API_VERSION,
    OCELOT_STREAM_FLAG_PINSKETCH_D32, OCELOT_STREAM_FLAG_PRF_AES128_MMO, OCELOT_STREAM_FLAG_S3_ESCAPE,
    OCELOT_STREAM_PACKET0_CELLS, OCELOT_STREAM_WIRE_MAGIC_ANCHOR,
};

fn assert_send<T: Send>() {}

#[test]
fn abi_diagnostics_and_send_bounds() {
    assert_send::<StreamEncoder>();
    assert_send::<StreamDecoder>();
    assert_eq!(api_version(), OCELOT_API_VERSION);
    assert_eq!(workspace_alignment(), 64);
    assert_eq!(active_isa(Isa::Scalar).unwrap(), Isa::Scalar);
    assert!(stream_recommended_max_diff(10_000, 8, StreamProfile::Pair3_21B) > 0);
}

#[test]
fn wire_header_roundtrip_and_pinsketch_ws() {
    let cfg = StreamConfig::new(StreamProfile::Pair3_21B, 8, 512, 256, 128)
        .unwrap()
        .with_flags(OCELOT_STREAM_FLAG_PINSKETCH_D32)
        .with_session_id([0xAB; 16]);
    let (ew, dw) = cfg.pinsketch_workspace_bytes().unwrap();
    assert!(ew > 0 && dw > 0);

    let hdr = StreamWireHeader {
        raw: ocelot_sys::ocelot_stream_wire_header_t {
            magic: OCELOT_STREAM_WIRE_MAGIC_ANCHOR,
            version_major: 1,
            version_minor: 0,
            profile: StreamProfile::Pair3_21B as u8,
            flags: OCELOT_STREAM_FLAG_PINSKETCH_D32 as u8,
            cell_start: 0,
            cell_count: 16,
            session_id: [0xAB; 16],
            vtc_sum128: [0xCD; 16],
        },
    };
    let mut wire = [0u8; 64];
    let n = hdr.encode(&mut wire).unwrap();
    assert_eq!(n, 48);
    let (decoded, consumed) = StreamWireHeader::decode(&wire[..n]).unwrap();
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

    let cfg = StreamConfig::new(StreamProfile::Key256Pair3, 32, 1024, 512, 256)
        .unwrap()
        .with_flags(OCELOT_STREAM_FLAG_PRF_AES128_MMO)
        .with_session_id([0x33; 16]);

    // Compare 1T vs 4T vs merge_partial bit-for-bit
    let mut e1 = StreamEncoder::new(cfg).unwrap();
    let mut e4 = StreamEncoder::new(cfg).unwrap();
    let mut em0 = StreamEncoder::new(cfg).unwrap();
    let mut em1 = StreamEncoder::new(cfg).unwrap();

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

    let cap = stream_frame_bytes_bound(StreamProfile::Key256Pair3, cfg.flags(), 0, 128).unwrap();
    let (mut f1, mut f4, mut fm) = (vec![0u8; cap], vec![0u8; cap], vec![0u8; cap]);
    let w1 = e1.emit_cells(0, 128, &mut f1).unwrap();
    let w4 = e4.emit_cells(0, 128, &mut f4).unwrap();
    let wm = em0.emit_cells(0, 128, &mut fm).unwrap();
    assert_eq!(w1, w4);
    assert_eq!(w1, wm);
    assert_eq!(&f1[..w1], &f4[..w4]);
    assert_eq!(&f1[..w1], &fm[..wm]);

    // Full decode check
    let mut dec = StreamDecoder::new(cfg).unwrap();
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
    let cfg = StreamConfig::new(StreamProfile::Singleton13B, 8, 256, 128, 64)
        .unwrap()
        .with_flags(OCELOT_STREAM_FLAG_S3_ESCAPE)
        .with_session_id([0x19; 16]);
    let mut enc = StreamEncoder::new(cfg).unwrap();
    let mut dec = StreamDecoder::new(cfg).unwrap();

    // Bad slice length rejected cleanly without FFI UB
    assert!(enc.ingest_batch(&[1u8; 7]).is_err());
    assert!(enc.add_key(&[1u8; 4]).is_err());
    assert!(dec.ingest_local_batch(&[1u8; 3]).is_err());

    let a_key = 0x1111_2222_3333_4444u64.to_le_bytes();
    let b_key = 0x5555_6666_7777_8888u64.to_le_bytes();
    enc.ingest_batch(&a_key).unwrap();
    dec.ingest_local_batch(&b_key).unwrap();

    let cap = stream_frame_bytes_bound(StreamProfile::Singleton13B, cfg.flags(), 0, OCELOT_STREAM_PACKET0_CELLS).unwrap();
    let mut buf = vec![0u8; cap];
    let n = enc.emit_cells(0, OCELOT_STREAM_PACKET0_CELLS, &mut buf).unwrap();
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
    // P1-25: StreamConfig::new inherits C default OCELOT_STREAM_FLAG_S3_ESCAPE
    let cfg = StreamConfig::new(StreamProfile::Pair3_21B, 8, 1024, 256, 128)
        .unwrap()
        .with_session_id([0x5A; 16]);
    assert_eq!(cfg.flags(), OCELOT_STREAM_FLAG_S3_ESCAPE);

    // P0-11: Reusable caller-owned MtScratch & internal reserve_mt_scratch
    let mut scratch = ocelot::MtScratch::new(cfg, 4).unwrap();
    assert_eq!(scratch.max_threads(), 4);
    assert!(scratch.byte_len() >= cfg.encoder_mt_scratch_bytes(4).unwrap());

    let mut keys = Vec::with_capacity(200 * 8);
    for i in 1u64..=200 {
        keys.extend_from_slice(&i.wrapping_mul(0x9E37_79B9_7F4A_7C15).to_le_bytes());
    }

    let mut e1 = StreamEncoder::new(cfg).unwrap();
    let mut e2 = StreamEncoder::new(cfg).unwrap();
    e1.ingest_batch_mt_with_scratch(&keys, 4, &mut scratch)
        .unwrap();
    e2.reserve_mt_scratch(4).unwrap();
    e2.ingest_batch_mt(&keys, 4).unwrap();
    // Repeated MT ingest after reset reuses cached scratch with zero new allocations
    e2.reset(cfg, false).unwrap();
    e2.ingest_batch_mt(&keys, 4).unwrap();

    let cap = stream_frame_bytes_bound(StreamProfile::Pair3_21B, cfg.flags(), 0, 64).unwrap();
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
    let mut dec = StreamDecoder::new(cfg).unwrap();
    let err = dec.ingest_remote_frame(&[]).unwrap_err();
    assert_eq!(err.code(), ocelot_sys::OCELOT_INCOMPLETE);
}


#[test]
fn c8_stateful_mt_scratch_bytes_255x_reduction() {
    let cfg = StreamConfig::new(StreamProfile::Pair3_21B, 8, 1_000_000, 2048, 1024).unwrap();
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
    let cfg = StreamConfig::new(StreamProfile::Pair3_21B, 8, 64, 64, 32).unwrap();
    let mut enc = StreamEncoder::new(cfg).unwrap();
    let mut dec = StreamDecoder::new(cfg).unwrap();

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
    let ex_cfg = StreamConfig::new(StreamProfile::Singleton16B, 8, 0, 1, 8)
        .unwrap()
        .with_flags(ocelot_sys::OCELOT_STREAM_FLAG_PINSKETCH_D32);
    let mut ex_enc = StreamEncoder::new(ex_cfg).unwrap();
    ex_enc.ingest_batch(&rem[..4 * 8]).unwrap();
    let wn = ex_enc.emit_cells(0, 1, &mut frame).unwrap();
    let mut ex_dec = StreamDecoder::new(ex_cfg).unwrap();
    ex_dec.ingest_remote_frame(&frame[..wn]).unwrap();
    let err = ex_dec.peel_all().unwrap_err();
    assert_eq!(err.code(), ocelot_sys::OCELOT_EXHAUSTED);

    // Forced DecodeProgress::Stalled (OCELOT_STALLED == 21) on try_packet0 and peel_all [Nit-16]
    let st_cfg = StreamConfig::new(StreamProfile::Singleton16B, 8, 0, 96, 8)
        .unwrap()
        .with_flags(ocelot_sys::OCELOT_STREAM_FLAG_PINSKETCH_D32);
    let mut st_enc = StreamEncoder::new(st_cfg).unwrap();
    let mut many_keys = Vec::with_capacity(2048 * 8);
    for i in 0..2048u64 {
        many_keys.extend_from_slice(&(0x77_0000u64 + i * 11u64).to_le_bytes());
    }
    st_enc.ingest_batch(&many_keys).unwrap();
    let st_cap = stream_frame_bytes_bound(StreamProfile::Singleton16B, st_cfg.flags(), 0, 48).unwrap();
    let (mut st_f0, mut st_f1) = (vec![0u8; st_cap], vec![0u8; st_cap]);
    let n0 = st_enc.emit_cells(0, 48, &mut st_f0).unwrap();
    let n1 = st_enc.emit_cells(48, 48, &mut st_f1).unwrap();
    let mut st_dec = StreamDecoder::new(st_cfg).unwrap();
    st_dec.ingest_remote_frame(&st_f0[..n0]).unwrap();
    st_dec.ingest_remote_frame(&st_f1[..n1]).unwrap();
    assert_eq!(st_dec.try_packet0().unwrap(), DecodeProgress::Stalled);
    assert_eq!(st_dec.peel_all().unwrap(), DecodeProgress::Stalled);

    // Explicit zero-fill checks on 16B continuation wire header decode & reset(keep_keys=false) [Nit-16]
    let cont_in = StreamWireHeader {
        raw: ocelot_sys::ocelot_stream_wire_header_t {
            magic: ocelot_sys::OCELOT_STREAM_WIRE_MAGIC_CONT,
            version_major: 1,
            version_minor: 0,
            profile: StreamProfile::Pair3_21B as u8,
            flags: OCELOT_STREAM_FLAG_PINSKETCH_D32 as u8,
            cell_start: 16,
            cell_count: 4,
            session_id: [0xAA; 16],
            vtc_sum128: [0xBB; 16],
        },
    };
    let mut cont_wire = [0xFFu8; 32];
    let cn = cont_in.encode(&mut cont_wire).unwrap();
    assert_eq!(cn, ocelot_sys::OCELOT_STREAM_WIRE_CONT_HEADER_BYTES);
    let (cont_out, c_consumed) = StreamWireHeader::decode(&cont_wire[..cn]).unwrap();
    assert_eq!(c_consumed, ocelot_sys::OCELOT_STREAM_WIRE_CONT_HEADER_BYTES);
    assert_eq!(cont_out.raw.version_major, 1);
    assert_eq!(cont_out.raw.version_minor, 0);
    assert_eq!(cont_out.raw.flags, OCELOT_STREAM_FLAG_PINSKETCH_D32 as u8);
    assert_eq!(&cont_out.raw.session_id[..4], &[0xAAu8; 4]);
    assert_eq!(&cont_out.raw.session_id[4..], &[0u8; 12]);
    assert_eq!(cont_out.raw.vtc_sum128, [0u8; 16]);

    enc.reset(cfg, false).unwrap();
    let mut empty_frame = vec![0xFFu8; 4096];
    let en = enc.emit_cells(0, 4, &mut empty_frame).unwrap();
    let (ehdr, eh_bytes) = StreamWireHeader::decode(&empty_frame[..en]).unwrap();
    assert_eq!(ehdr.raw.vtc_sum128, [0u8; 16]);
    assert!(empty_frame[eh_bytes..en].iter().all(|&b| b == 0));
}


#[test]
fn ocelot_sync_rateless_modes_merge_g24_and_tamper_guards() {
    use ocelot::{
        stream_burst_interleave32_frame, stream_schedule_tx_frame, DecodeProgress, MtScratch,
        StreamConfig, StreamDecoder, StreamEncoder, StreamProfile, SyncConfig, SyncDecoder,
        SyncEncoder, SyncMtScratch, SyncProfile, SyncWireHeader, OCELOT_SYNC_FLAG_BORROW_SORTED,
        OCELOT_SYNC_FLAG_G24, OCELOT_SYNC_WIRE_MAGIC, OCELOT_SYNC_WIRE_MAJOR,
        OCELOT_SYNC_WIRE_MINOR,
    };

    let sid = [0x42u8; 16];
    let exporter = [0xA5u8; 32];

    for &kb in &[8u32, 16, 32] {
        let kbu = kb as usize;
        // Build shared (48), remote-only (14), local-only (9)
        let mut rem_keys = Vec::new();
        let mut loc_keys = Vec::new();
        let mut exp_rem = Vec::new();
        let mut exp_loc = Vec::new();
        let make_rec = |dom: u64, idx: u64| -> Vec<u8> {
            let mut v = vec![0u8; kbu];
            for w in 0..(kbu / 8) {
                let mut z = (dom << 48) ^ (idx << 8) ^ (w as u64) ^ 0x9E37_79B9_7F4A_7C15;
                z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
                z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
                z ^= z >> 31;
                v[w * 8..(w + 1) * 8].copy_from_slice(&z.to_le_bytes());
            }
            v
        };
        for i in 0..48u64 {
            let r = make_rec(1, i);
            rem_keys.extend_from_slice(&r);
            loc_keys.extend_from_slice(&r);
        }
        for i in 0..14u64 {
            let r = make_rec(2, i);
            rem_keys.extend_from_slice(&r);
            exp_rem.extend_from_slice(&r);
        }
        for i in 0..9u64 {
            let r = make_rec(3, i);
            loc_keys.extend_from_slice(&r);
            exp_loc.extend_from_slice(&r);
        }
        let sort_flat = |buf: &mut [u8]| {
            let mut recs: Vec<Vec<u8>> = buf.chunks_exact(kbu).map(|c| c.to_vec()).collect();
            recs.sort();
            for (i, r) in recs.into_iter().enumerate() {
                buf[i * kbu..(i + 1) * kbu].copy_from_slice(&r);
            }
        };
        sort_flat(&mut loc_keys);
        sort_flat(&mut exp_rem);
        sort_flat(&mut exp_loc);

        // Mode 0: owned stateful, Mode 1: borrowed sorted stateful, Mode 2: stateless mod-4 (+ G24)
        for mode in 0..3u32 {
            let flags = (if mode == 1 {
                OCELOT_SYNC_FLAG_BORROW_SORTED
            } else {
                0
            }) | (if mode == 2 { OCELOT_SYNC_FLAG_G24 } else { 0 });
            let max_keys = if mode == 2 { 0 } else { 128 };
            let cfg = SyncConfig::new(SyncProfile::Gold, kb, max_keys, 64)
                .unwrap()
                .with_flags(flags)
                .with_mtu_bytes(256)
                .with_session_id(sid)
                .with_channel_exporter(exporter);

            let mut enc = SyncEncoder::new(cfg).unwrap();
            let mut enc2 = SyncEncoder::new(cfg).unwrap();
            let mut dec = SyncDecoder::new(cfg).unwrap();
            let mut scr = SyncMtScratch::new_sync_bidirectional(cfg, 2).unwrap();

            // Split remote keys across 2 encoders and merge_partial!
            let split_b = 30 * kbu;
            enc.ingest_batch(&rem_keys[..split_b]).unwrap();
            enc2.ingest_batch(&rem_keys[split_b..]).unwrap();
            enc.merge_partial(&enc2).unwrap();

            dec.ingest_local_batch_mt_with_scratch(&loc_keys, 2, &mut scr)
                .unwrap();

            let mut fbuf = vec![0u8; cfg.frame_bytes_bound().unwrap()];
            let mut prog = DecodeProgress::NeedMore;
            let mut seq = 0u16;
            while prog == DecodeProgress::NeedMore {
                let flen = enc.emit_frame_into(&mut fbuf).unwrap();
                let wh = SyncWireHeader::decode(&fbuf[..flen]).unwrap();
                assert_eq!(wh.raw.magic, OCELOT_SYNC_WIRE_MAGIC);
                assert_eq!(wh.raw.version_major, OCELOT_SYNC_WIRE_MAJOR);
                assert_eq!(wh.raw.version_minor, OCELOT_SYNC_WIRE_MINOR);
                assert_eq!(wh.raw.frame_seq, seq);
                seq += 1;
                dec.ingest_frame(&fbuf[..flen]).unwrap();
                let borrowed = if mode == 1 {
                    Some(loc_keys.as_slice())
                } else {
                    None
                };
                prog = dec.decode_mt_with_scratch(borrowed, 2, &mut scr).unwrap();
            }
            assert_eq!(prog, DecodeProgress::Solved);
            let diff = dec.extract_diff().unwrap();
            assert_eq!(diff.only_remote, exp_rem);
            assert_eq!(diff.only_local, exp_loc);
        }
    }

    // Tampered frame & out-of-order rejection + zero-output-mutation check
    let t_cfg = SyncConfig::gold(8, 0, 32)
        .unwrap()
        .with_mtu_bytes(128)
        .with_session_id(sid);
    let mut t_enc = SyncEncoder::new(t_cfg).unwrap();
    let mut t_dec = SyncDecoder::new(t_cfg).unwrap();
    t_enc.ingest_batch(&12345u64.to_le_bytes()).unwrap();
    let mut f0 = t_enc.emit_frame().unwrap();
    let f1 = t_enc.emit_frame().unwrap();
    assert!(t_dec.ingest_frame(&f1).is_err());
    t_dec.reset(Some(&t_cfg)).unwrap();
    f0[18] ^= 0x04; // corrupt Frame-0 DualVtc128
    t_dec.ingest_frame(&f0).unwrap();
    let mut can_r = [0xAAu8; 16];
    let mut can_l = [0x55u8; 16];
    assert_ne!(t_dec.decode(None), Ok(DecodeProgress::Solved));
    assert!(t_dec.extract_diff_into(&mut can_r, &mut can_l).is_err());
    assert_eq!(can_r, [0xAAu8; 16]);
    assert_eq!(can_l, [0x55u8; 16]);

    // Verify 8 additive OCELOT_1.0 streaming / MT-receiver / gated-peel functions remain intact
    assert_eq!(stream_burst_interleave32_frame(2), 9);
    assert_eq!(stream_schedule_tx_frame(4, 4, true), 0);
    let stream_cfg = StreamConfig::new(StreamProfile::Pair3_21B, 8, 0, 256, 64).unwrap();
    let mut dec_scr = MtScratch::new_stream_decoder(stream_cfg, 2).unwrap();
    let mut stream_enc = StreamEncoder::new(stream_cfg).unwrap();
    let mut stream_dec = StreamDecoder::new(stream_cfg).unwrap();
    let mut k16 = Vec::new();
    k16.extend_from_slice(&0x1001u64.to_le_bytes());
    k16.extend_from_slice(&0x2002u64.to_le_bytes());
    stream_enc.ingest_batch(&k16).unwrap();
    stream_dec
        .ingest_local_batch_mt_with_scratch(&k16[..8], 2, &mut dec_scr)
        .unwrap();
    stream_dec.set_peel_gate(250).unwrap();
    assert!(!stream_dec.has_anchor());
    let mut frm_buf = vec![0u8; 4096];
    let fn_bytes = stream_enc.emit_cells(0, 32, &mut frm_buf).unwrap();
    stream_dec.ingest_remote_frame(&frm_buf[..fn_bytes]).unwrap();
    assert!(stream_dec.has_anchor());
    assert_eq!(stream_dec.contiguous_prefix_cells(), 32);
    assert_eq!(
        stream_dec.step_peel_gated(u32::MAX, true).unwrap(),
        DecodeProgress::Solved
    );
}
