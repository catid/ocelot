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
fn ocelot_sync_all_profiles_and_lookup_callback() {
    use ocelot::{
        SyncConfig, SyncDecoder, SyncEncoder, SyncProcessOutcome, SyncProfile, SyncWireHeader,
        OCELOT_SYNC_FLAG_JR_IRS, OCELOT_SYNC_FLAG_TWO_FLIGHT, OCELOT_SYNC_TIER_AUTO,
        OCELOT_SYNC_WIRE_MAGIC, OCELOT_SYNC_WIRE_MAJOR, OCELOT_SYNC_WIRE_MINOR,
    };
    use std::collections::HashMap;

    let sid = [0x42u8; 16];
    let exp = [0x99u8; 32];

    for prof in [
        SyncProfile::Slpb8,
        SyncProfile::Indexed46,
        SyncProfile::Cyclic32,
        SyncProfile::Lookup32,
    ] {
        let kb: u32 = match prof {
            SyncProfile::Cyclic32 | SyncProfile::Lookup32 => 32,
            _ => 8,
        };
        for two_fl in [false, true] {
            let use_cb = prof == SyncProfile::Lookup32 && two_fl;
            let flags = OCELOT_SYNC_FLAG_JR_IRS | if two_fl { OCELOT_SYNC_FLAG_TWO_FLIGHT } else { 0 };
            let cfg = SyncConfig::new(prof, kb, if use_cb { 0 } else { 256 }, 128)
                .unwrap()
                .with_flags(flags)
                .with_session_id(sid)
                .with_channel_exporter(exp);

            let make_key = |tag: u64| -> Vec<u8> {
                let mut v = Vec::with_capacity(kb as usize);
                v.extend_from_slice(&(0xCAFE_0000_0000_0000u64 ^ tag.wrapping_mul(0x9E37_79B9_7F4A_7C15)).to_le_bytes());
                if kb == 32 {
                    v.extend_from_slice(&tag.wrapping_mul(0xBF58_476D_1CE4_E5B9).to_le_bytes());
                    v.extend_from_slice(&tag.wrapping_mul(0x94D0_49BB_1331_11EB).to_le_bytes());
                    v.extend_from_slice(&(tag ^ 0xFEDC_BA98_7654_3210).to_le_bytes());
                }
                v
            };

            let shared: Vec<Vec<u8>> = (0..38u64).map(|i| make_key(100 + i)).collect();
            let mut only_rem: Vec<Vec<u8>> = (0..16u64).map(|i| make_key(600 + i)).collect();
            let mut only_loc: Vec<Vec<u8>> = (0..13u64).map(|i| make_key(900 + i)).collect();
            only_rem.sort();
            only_loc.sort();

            let mut rem_blob = Vec::new();
            for k in shared.iter().chain(only_rem.iter()) {
                rem_blob.extend_from_slice(k);
            }
            let mut loc_blob = Vec::new();
            let mut by_h0: HashMap<u64, Vec<[u8; 32]>> = HashMap::new();
            for k in shared.iter().chain(only_loc.iter()) {
                loc_blob.extend_from_slice(k);
                if kb == 32 {
                    let h0 = u64::from_le_bytes(k[0..8].try_into().unwrap());
                    let arr: [u8; 32] = k.as_slice().try_into().unwrap();
                    by_h0.entry(h0).or_default().push(arr);
                }
            }

            let mut enc = SyncEncoder::new(cfg).unwrap();
            let mut enc2 = SyncEncoder::new(cfg).unwrap();
            let mut dec = SyncDecoder::new(cfg).unwrap();
            if use_cb {
                dec.set_lookup(move |h0| by_h0.get(&h0).cloned().unwrap_or_default())
                    .unwrap();
            }

            let split = 25 * (kb as usize);
            enc.ingest_batch_mt(&rem_blob[..split], 2).unwrap();
            enc2.ingest_batch(&rem_blob[split..]).unwrap();
            enc.merge_partial(&enc2).unwrap();
            dec.ingest_local_batch(&loc_blob).unwrap();

            let f1 = enc.emit_flight1(OCELOT_SYNC_TIER_AUTO).unwrap();
            let wh = SyncWireHeader::decode(&f1).unwrap();
            assert_eq!(wh.raw.magic, OCELOT_SYNC_WIRE_MAGIC);
            assert_eq!(wh.raw.version_major, OCELOT_SYNC_WIRE_MAJOR);
            assert_eq!(wh.raw.version_major, 1);
            assert_eq!(wh.raw.version_minor, OCELOT_SYNC_WIRE_MINOR);
            assert_eq!(wh.raw.sender_count, 54);

            let mut outcome = dec.process_frame(&f1).unwrap();
            let mut rounds = 0usize;
            while let SyncProcessOutcome::NeedMore(req) = outcome {
                assert_eq!(req.len(), 16);
                let f2 = enc.respond(&req).unwrap();
                outcome = dec.process_frame(&f2).unwrap();
                rounds += 1;
                assert!(rounds <= 1);
            }
            assert_eq!(outcome, SyncProcessOutcome::Solved);

            assert_eq!(dec.diff_counts().unwrap(), (16, 13));
            let diff = dec.extract_diff().unwrap();
            let got_rem: Vec<&[u8]> = diff.remote_keys().collect();
            let got_loc: Vec<&[u8]> = diff.local_keys().collect();
            let exp_rem: Vec<&[u8]> = only_rem.iter().map(Vec::as_slice).collect();
            let exp_loc: Vec<&[u8]> = only_loc.iter().map(Vec::as_slice).collect();
            assert_eq!(got_rem, exp_rem);
            assert_eq!(got_loc, exp_loc);
        }
    }

    // Verify Rust panic inside T5C lookup closure is caught across FFI and resumed safely in Rust
    let p_cfg = SyncConfig::new(SyncProfile::Lookup32, 32, 0, 64)
        .unwrap()
        .with_session_id(sid);
    let mut k_rem = Vec::new();
    let mut k_loc = Vec::new();
    for i in 0..20u64 {
        let mut k = [0u8; 32];
        k[0..8].copy_from_slice(&(1000 + i).to_le_bytes());
        k_rem.extend_from_slice(&k);
    }
    for i in 0..30u64 {
        let mut k = [0u8; 32];
        k[0..8].copy_from_slice(&(1000 + i).to_le_bytes());
        k_loc.extend_from_slice(&k);
    }
    let mut p_enc = SyncEncoder::new(p_cfg).unwrap();
    let mut p_dec = SyncDecoder::new(p_cfg).unwrap();
    p_dec
        .set_lookup(|_h0| -> Vec<[u8; 32]> {
            panic!("simulated_t5c_cold_db_panic");
        })
        .unwrap();
    p_enc.ingest_batch(&k_rem).unwrap();
    p_dec.ingest_local_batch(&k_loc).unwrap();
    let f1 = p_enc.emit_flight1(OCELOT_SYNC_TIER_AUTO).unwrap();
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = p_dec.process_frame(&f1);
    }));
    assert!(caught.is_err());
}


#[test]
fn sync_version_callback_reset_empty_and_collision_hardening() {
    use ocelot::*;

    assert_eq!(ocelot_sys::OCELOT_VERSION_MAJOR, 1);
    assert_eq!(ocelot_sys::OCELOT_VERSION_MINOR, 0);
    assert_eq!(ocelot_sys::OCELOT_VERSION_PATCH, 0);
    assert_eq!(ocelot_sys::OCELOT_API_VERSION, 1);
    assert_eq!(ocelot_sys::OCELOT_SYNC_WIRE_MAJOR, 1);
    assert_eq!(ocelot_sys::OCELOT_SYNC_WIRE_MINOR, 0);
    assert_eq!(OCELOT_SYNC_WIRE_MAJOR, 1);

    let sid = [7u8; 16];

    // 0. Verify OCSY 01 00 is accepted and OCSY 02 00 is rejected with OCELOT_UNSUPPORTED_VERSION
    {
        let v_cfg = SyncConfig::new(SyncProfile::Slpb8, 8, 0, 16).unwrap().with_session_id(sid);
        let mut v_enc = SyncEncoder::new(v_cfg).unwrap();
        let mut v_dec = SyncDecoder::new(v_cfg).unwrap();
        let mut f1 = v_enc.emit_flight1(OCELOT_SYNC_TIER_AUTO).unwrap();
        assert_eq!(&f1[0..6], &[b'O', b'C', b'S', b'Y', 1, 0]);
        let wh_ok = SyncWireHeader::decode(&f1).unwrap();
        assert_eq!(wh_ok.raw.version_major, 1);
        f1[4] = 2;
        assert_eq!(SyncWireHeader::decode(&f1).unwrap_err().code(), ocelot_sys::OCELOT_UNSUPPORTED_VERSION);
        assert_eq!(v_dec.process_frame(&f1).unwrap_err().code(), ocelot_sys::OCELOT_UNSUPPORTED_VERSION);
    }

    // 1. set_lookup rejected on non-T5C profiles (R1-P0-05)
    for (prof, kb, mk) in [
        (SyncProfile::Slpb8, 8, 0),
        (SyncProfile::Indexed46, 8, 64),
        (SyncProfile::Cyclic32, 32, 0),
    ] {
        let cfg = SyncConfig::new(prof, kb, mk, 24).unwrap().with_session_id(sid);
        let mut dec = SyncDecoder::new(cfg).unwrap();
        let err = dec.set_lookup(|_h0| Vec::new()).unwrap_err();
        assert_eq!(err.code(), ocelot_sys::OCELOT_UNSUPPORTED_PROFILE);
    }

    // 2. Uniform empty-input statuses (OCELOT_INCOMPLETE) & 0/1025 thread validation (R1-P2-16)
    let tf_cfg = SyncConfig::new(SyncProfile::Slpb8, 8, 0, 64)
        .unwrap()
        .with_flags(OCELOT_SYNC_FLAG_TWO_FLIGHT)
        .with_session_id(sid);
    assert_eq!(SyncWireHeader::decode(&[]).unwrap_err().code(), ocelot_sys::OCELOT_INCOMPLETE);
    let mut enc_e = SyncEncoder::new(tf_cfg).unwrap();
    let mut dec_e = SyncDecoder::new(tf_cfg).unwrap();
    assert_eq!(dec_e.process_frame(&[]).unwrap_err().code(), ocelot_sys::OCELOT_INCOMPLETE);
    assert_eq!(enc_e.respond(&[]).unwrap_err().code(), ocelot_sys::OCELOT_INCOMPLETE);
    assert_eq!(enc_e.ingest_batch_mt(&[], 0).unwrap_err().code(), ocelot_sys::OCELOT_INVALID_SIZE);
    assert_eq!(enc_e.ingest_batch_mt(&[], 1025).unwrap_err().code(), ocelot_sys::OCELOT_INVALID_SIZE);

    // 3. T5C opposite-side (1,1) & (2,2) collision recovery + reset clears / bad-candidate rejected
    let mk32 = |w0: u64, w1: u64, w2: u64, w3: u64| -> [u8; 32] {
        let mut b = [0u8; 32];
        b[0..8].copy_from_slice(&w0.to_le_bytes());
        b[8..16].copy_from_slice(&w1.to_le_bytes());
        b[16..24].copy_from_slice(&w2.to_le_bytes());
        b[24..32].copy_from_slice(&w3.to_le_bytes());
        b
    };
    let t5c_cfg = SyncConfig::new(SyncProfile::Lookup32, 32, 0, 64)
        .unwrap()
        .with_session_id(sid);
    {
        let mut r11 = [
            mk32(0x1234_5678_9ABC_DEF0, 1, 2, 3),
            mk32(0x0102_0304_0506_0708, 7, 8, 9),
        ];
        let mut l11 = vec![
            mk32(0x1234_5678_9ABC_DEF0, 4, 5, 6),
            mk32(0xA1A2_A3A4_A5A6_A7A8, 9, 8, 7),
        ];
        r11.sort();
        l11.sort();
        let rb11: Vec<u8> = r11.iter().flat_map(|k| *k).collect();
        let lb11: Vec<u8> = l11.iter().flat_map(|k| *k).collect();
        let mut e11 = SyncEncoder::new(t5c_cfg).unwrap();
        let mut d11 = SyncDecoder::new(t5c_cfg).unwrap();
        e11.ingest_batch(&rb11).unwrap();
        let f11 = e11.emit_flight1(OCELOT_SYNC_TIER_AUTO).unwrap();
        let l11_cb = l11.clone();
        d11.set_lookup(move |h0| {
            l11_cb.iter().copied().filter(|k| u64::from_le_bytes(k[0..8].try_into().unwrap()) == h0).collect()
        }).unwrap();
        d11.ingest_local_batch(&lb11).unwrap();
        assert_eq!(d11.process_frame(&f11).unwrap(), SyncProcessOutcome::Solved);
        let df11 = d11.extract_diff().unwrap();
        assert_eq!(df11.only_remote, rb11);
        assert_eq!(df11.only_local, lb11);
    }

    let mut rem_keys = [
        mk32(0xFEED_FACE_CAFE_BEEF, 10, 20, 30),
        mk32(0xFEED_FACE_CAFE_BEEF, 40, 50, 60),
        mk32(0x3333_4444_5555_6666, 70, 80, 90),
    ];
    let mut loc_keys = vec![
        mk32(0xFEED_FACE_CAFE_BEEF, 11, 22, 33),
        mk32(0xFEED_FACE_CAFE_BEEF, 44, 55, 66),
        mk32(0x7777_8888_9999_AAAA, 77, 88, 99),
    ];
    rem_keys.sort();
    loc_keys.sort();
    let rem_blob: Vec<u8> = rem_keys.iter().flat_map(|k| *k).collect();
    let loc_blob: Vec<u8> = loc_keys.iter().flat_map(|k| *k).collect();

    let mut enc = SyncEncoder::new(t5c_cfg).unwrap();
    let mut dec = SyncDecoder::new(t5c_cfg).unwrap();
    enc.ingest_batch(&rem_blob).unwrap();
    let f1 = enc.emit_flight1(OCELOT_SYNC_TIER_AUTO).unwrap();

    let loc_for_cb = loc_keys.clone();
    dec.set_lookup(move |h0| {
        loc_for_cb
            .iter()
            .copied()
            .filter(|k| u64::from_le_bytes(k[0..8].try_into().unwrap()) == h0)
            .collect()
    })
    .unwrap();
    dec.ingest_local_batch(&loc_blob).unwrap();
    assert_eq!(dec.process_frame(&f1).unwrap(), SyncProcessOutcome::Solved);
    let diff = dec.extract_diff().unwrap();
    assert_eq!(diff.only_remote, rem_blob);
    assert_eq!(diff.only_local, loc_blob);

    // Successful reset(None) must clear callback
    dec.reset(None).unwrap();
    dec.ingest_local_batch(&loc_blob).unwrap();
    assert!(dec.process_frame(&f1).is_err());

    // Malformed candidate prefix must return OCELOT_BAD_STATE (R5-P1-06)
    dec.reset(Some(t5c_cfg)).unwrap();
    dec.set_lookup(|h0| vec![{
        let mut b = [0u8; 32];
        b[0..8].copy_from_slice(&(h0 ^ 1).to_le_bytes());
        b
    }])
    .unwrap();
    dec.ingest_local_batch(&loc_blob).unwrap();
    assert_eq!(dec.process_frame(&f1).unwrap_err().code(), ocelot_sys::OCELOT_BAD_STATE);
}


// Compile-time static assertions: SyncEncoder & SyncDecoder are Send and strictly !Sync (R2-P2-19)
const _: () = {
    const fn assert_send<T: Send>() {}
    assert_send::<ocelot::SyncEncoder>();
    assert_send::<ocelot::SyncDecoder>();
};

trait AmbiguousIfSync<A> {
    fn check() {}
}
impl<T: ?Sized> AmbiguousIfSync<()> for T {}
struct IsSyncTag;
impl<T: ?Sized + Sync> AmbiguousIfSync<IsSyncTag> for T {}
const _: () = {
    let _ = <ocelot::SyncEncoder as AmbiguousIfSync<_>>::check;
    let _ = <ocelot::SyncDecoder as AmbiguousIfSync<_>>::check;
};

#[test]
fn sync_lifecycle_retirement_excessive_traits_and_additive_apis() {
    use ocelot::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Instant;

    struct DropObserver(Arc<AtomicUsize>);
    impl Drop for DropObserver {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::SeqCst);
        }
    }

    let sid = [0x63u8; 16];
    let mk32 = |w0: u64, w1: u64, w2: u64, w3: u64| -> [u8; 32] {
        let mut b = [0u8; 32];
        b[0..8].copy_from_slice(&w0.to_le_bytes());
        b[8..16].copy_from_slice(&w1.to_le_bytes());
        b[16..24].copy_from_slice(&w2.to_le_bytes());
        b[24..32].copy_from_slice(&w3.to_le_bytes());
        b
    };

    let t5c_cfg = SyncConfig::new(SyncProfile::Lookup32, 32, 0, 64)
        .unwrap()
        .with_session_id(sid);
    let mut enc = SyncEncoder::new(t5c_cfg).unwrap();
    let r_key = mk32(0x1122_3344_5566_7788, 1, 2, 3);
    enc.ingest_batch(&r_key).unwrap();
    let f1 = enc.emit_flight1(OCELOT_SYNC_TIER_AUTO).unwrap();

    // 1. R2-P1-09: Panic or bad candidate during remote-only verification MUST NOT commit reconciliation!
    let mut dec = SyncDecoder::new(t5c_cfg).unwrap();
    dec.set_lookup(|_h0| panic!("db_failure_during_remote_verify"))
        .unwrap();
    let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let _ = dec.process_frame(&f1);
    }));
    assert!(caught.is_err());
    assert_eq!(dec.diff_counts().unwrap_err().code(), ocelot_sys::OCELOT_BAD_STATE);
    assert_eq!(dec.extract_diff().unwrap_err().code(), ocelot_sys::OCELOT_BAD_STATE);

    dec.reset(None).unwrap();
    dec.set_lookup(|h0| vec![{
        let mut b = [0u8; 32];
        b[0..8].copy_from_slice(&(h0 ^ 1).to_le_bytes());
        b
    }])
    .unwrap();
    assert_eq!(dec.process_frame(&f1).unwrap_err().code(), ocelot_sys::OCELOT_BAD_STATE);
    assert_eq!(dec.diff_counts().unwrap_err().code(), ocelot_sys::OCELOT_BAD_STATE);

    // 2. R2-P2-19: Failed reset MUST preserve installed callback; replacement, clear_lookup, reset(None), reset(Some) retire owners!
    dec.reset(None).unwrap();
    let drops = Arc::new(AtomicUsize::new(0));
    let calls = Arc::new(AtomicUsize::new(0));
    {
        let obs = DropObserver(drops.clone());
        let calls_c = calls.clone();
        dec.set_lookup(move |_h0| {
            let _keep = &obs;
            calls_c.fetch_add(1, Ordering::SeqCst);
            Vec::new()
        })
        .unwrap();
    }
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    // Construct an oversized config exceeding current workspace so reset(Some(big_cfg)) fails!
    let big_cfg = SyncConfig::new(SyncProfile::Lookup32, 32, 4096, 996)
        .unwrap()
        .with_session_id(sid);
    assert!(dec.reset(Some(big_cfg)).is_err());
    assert_eq!(drops.load(Ordering::SeqCst), 0);
    assert_eq!(dec.process_frame(&f1).unwrap(), SyncProcessOutcome::Solved);
    assert!(calls.load(Ordering::SeqCst) >= 1);
    // R2-P2-17: Post-reconciled empty ingest_local_batch MUST return OCELOT_BAD_STATE
    assert_eq!(dec.ingest_local_batch(&[]).unwrap_err().code(), ocelot_sys::OCELOT_BAD_STATE);

    // Replacement retires previous closure immediately
    {
        let obs2 = DropObserver(drops.clone());
        dec.set_lookup(move |_h0| {
            let _keep = &obs2;
            Vec::new()
        })
        .unwrap();
    }
    assert_eq!(drops.load(Ordering::SeqCst), 1);
    dec.clear_lookup().unwrap();
    assert_eq!(drops.load(Ordering::SeqCst), 2);
    {
        let obs3 = DropObserver(drops.clone());
        dec.set_lookup(move |_h0| {
            let _keep = &obs3;
            Vec::new()
        })
        .unwrap();
    }
    dec.reset(None).unwrap();
    assert_eq!(drops.load(Ordering::SeqCst), 3);
    {
        let obs4 = DropObserver(drops.clone());
        dec.set_lookup(move |_h0| {
            let _keep = &obs4;
            Vec::new()
        })
        .unwrap();
    }
    dec.reset(Some(t5c_cfg)).unwrap();
    assert_eq!(drops.load(Ordering::SeqCst), 4);

    // 3. R2-P2-18: 100,000-candidate callback return bounded to <= 8 inspections in O(1)
    let mut huge = vec![[0u8; 32]; 100_000];
    for (i, slot) in huge.iter_mut().take(8).enumerate() {
        *slot = mk32(0x1122_3344_5566_7788, 100 + i as u64, 2, 3);
    }
    // Index 8 has mismatched prefix; bounded prefix scan (<= 8) MUST NOT inspect huge[8..]!
    huge[8] = mk32(0xDEAD_BEEF_DEAD_BEEF, 9, 9, 9);
    dec.set_lookup(move |h0| {
        if h0 == 0x1122_3344_5566_7788 {
            huge.clone()
        } else {
            Vec::new()
        }
    })
    .unwrap();
    let t0 = Instant::now();
    assert_eq!(dec.process_frame(&f1).unwrap(), SyncProcessOutcome::Solved);
    assert!(t0.elapsed().as_millis() < 250);

    // 4. R2-P2-17 & R2-P2-19: Valid 1024-thread boundary + explicit-scratch precedence
    let s_cfg = SyncConfig::new(SyncProfile::Slpb8, 8, 0, 64).unwrap().with_session_id(sid);
    let mut s_enc = SyncEncoder::new(s_cfg).unwrap();
    s_enc.ingest_batch_mt(&[], 1024).unwrap();
    s_enc.ingest_batch_mt(&42u64.to_le_bytes(), 1024).unwrap();
    let mut small_sync_scr = MtScratch::new_sync(s_cfg, 2).unwrap();
    assert_eq!(
        s_enc.ingest_batch_mt_with_scratch(&[], 4, &mut small_sync_scr).unwrap_err().code(),
        ocelot_sys::OCELOT_BUFFER_TOO_SMALL
    );

    // 5. Verify 8 additive OCELOT_1.0 streaming / MT-receiver / gated-peel functions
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
