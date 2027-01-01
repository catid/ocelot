use purrfec_ocelot::{
    active_isa, api_version, stream_burst_interleave32_frame, stream_estimated_wire_crossover,
    stream_schedule_tx_frame, workspace_alignment, AlignedBuf,
    CountWidth, DiffCounts, Isa, MtScratch, Orientation, Prf, Progress, Schedule, Storage,
    StreamConfig, StreamDecoder, StreamEncoder, StreamWireHeader, SyncConfig, SyncDecoder,
    SyncEncoder, SyncWireHeader, ThreadPool, OCELOT_API_VERSION,
    OCELOT_STREAM_WIRE_CONT_HEADER_BYTES, OCELOT_STREAM_WIRE_HEADER_BYTES,
    OCELOT_STREAM_WIRE_MAGIC_ANCHOR, OCELOT_STREAM_WIRE_MAGIC_CONT, OCELOT_SYNC_DEFAULT_MTU,
};
use purrfec_ocelot_sys as sys;
use std::fs;
use std::path::PathBuf;

fn assert_send<T: Send>() {}

fn decode_hex(s: &str) -> Vec<u8> {
    if s == "-" || s.is_empty() {
        return Vec::new();
    }
    assert!(s.len().checked_rem(2) == Some(0), "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("valid hex"))
        .collect()
}

fn u64s_to_le(vals: &[u64]) -> Vec<u8> {
    let mut out = Vec::with_capacity(vals.len() * 8);
    for &v in vals {
        out.extend_from_slice(&v.to_le_bytes());
    }
    out
}

#[test]
fn abi_diagnostics_and_send_bounds() {
    assert_send::<StreamEncoder<'static>>();
    assert_send::<StreamDecoder<'static>>();
    assert_send::<SyncEncoder<'static>>();
    assert_send::<SyncDecoder<'static>>();
    assert_send::<MtScratch>();
    assert_send::<AlignedBuf>();
    assert_eq!(api_version(), OCELOT_API_VERSION);
    assert_eq!(workspace_alignment(), 64);
    assert_eq!(active_isa(Isa::Scalar).unwrap(), Isa::Scalar);
    assert!(stream_estimated_wire_crossover(10_000, 8) > 0);
    assert_eq!(stream_burst_interleave32_frame(0), 0);
    assert_eq!(stream_schedule_tx_frame(0, 4, true), 0);
}

#[test]
fn aligned_buf_zero_initialization_on_grow() {
    let mut buf = AlignedBuf::new_zeroed(16).unwrap();
    assert!(buf.as_slice().iter().all(|&b| b == 0));
    buf.as_mut_slice().fill(0xAB);
    buf.resize_zeroed(8).unwrap();
    buf.resize_zeroed(32).unwrap();
    assert!(buf.as_slice()[..8].iter().all(|&b| b == 0xAB));
    assert!(buf.as_slice()[8..32].iter().all(|&b| b == 0));
    buf.resize_zeroed(512).unwrap();
    assert!(buf.as_slice()[..8].iter().all(|&b| b == 0xAB));
    assert!(buf.as_slice()[8..512].iter().all(|&b| b == 0));
}

#[test]
fn stream_wire_header_20b_cont_and_benign_duplicate_datagrams() {
    let hdr_anchor = StreamWireHeader {
        magic: OCELOT_STREAM_WIRE_MAGIC_ANCHOR,
        version_major: 1,
        version_minor: 0,
        profile: 0x01,
        flags: 0x04,
        cell_start: 0,
        cell_count: 16,
        session_id: [0x11; 16],
        vtc_sum128: [0x22; 16],
    };
    let mut buf = [0u8; 64];
    let n0 = hdr_anchor.encode(&mut buf).unwrap();
    assert_eq!(n0, OCELOT_STREAM_WIRE_HEADER_BYTES);
    let (dec0, c0) = StreamWireHeader::decode(&buf[..n0]).unwrap();
    assert_eq!(c0, 48);
    assert_eq!(dec0, hdr_anchor);

    let mut cont_sid = [0u8; 16];
    cont_sid[..8].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
    let hdr_cont = StreamWireHeader {
        magic: OCELOT_STREAM_WIRE_MAGIC_CONT,
        version_major: 1,
        version_minor: 0,
        profile: 0x01,
        flags: 0x04,
        cell_start: 16,
        cell_count: 8,
        session_id: cont_sid,
        vtc_sum128: [0; 16],
    };
    let nc = hdr_cont.encode(&mut buf).unwrap();
    assert_eq!(nc, OCELOT_STREAM_WIRE_CONT_HEADER_BYTES);
    assert_eq!(nc, 20);
    let (decc, cc) = StreamWireHeader::decode(&buf[..nc]).unwrap();
    assert_eq!(cc, 20);
    assert_eq!(&decc.session_id[..8], &[1, 2, 3, 4, 5, 6, 7, 8]);

    // Benign duplicate stream datagram retransmission + 8-byte continuation tag mismatch rejection
    let cfg = StreamConfig::new(8, 64, 64, 16)
        .unwrap()
        .with_session_id([
            0x10, 0x20, 0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xA0, 0xB0, 0xC0, 0xD0, 0xE0,
            0xF0, 0x01,
        ]);
    let plan = cfg.plan(1).unwrap();
    let mut enc = StreamEncoder::new(cfg).unwrap();
    let mut dec = StreamDecoder::new(cfg).unwrap();
    let rem = u64s_to_le(&[101, 202, 303, 404]);
    let loc = u64s_to_le(&[101, 505]);
    enc.ingest_batch(&rem).unwrap();
    dec.ingest_local_batch(&loc).unwrap();

    let mut f0 = vec![0u8; plan.frame_bytes(0, 8).unwrap()];
    let mut f1 = vec![0u8; plan.frame_bytes(8, 8).unwrap()];
    let l0 = enc.emit_cells(0, 8, &mut f0).unwrap();
    let l1 = enc.emit_cells(8, 8, &mut f1).unwrap();

    // Flip byte 7 of continuation 8-byte session tag (offset 12 + 7 = 19) -> SESSION_MISMATCH!
    let mut bad_f1 = f1[..l1].to_vec();
    bad_f1[19] ^= 0x01;
    assert_eq!(
        dec.ingest_frame(&bad_f1).unwrap_err().code(),
        sys::OCELOT_SESSION_MISMATCH
    );

    // Ingest f0 twice and f1 twice (benign UDP retransmission!)
    dec.ingest_frame(&f0[..l0]).unwrap();
    dec.ingest_frame(&f0[..l0]).unwrap();
    dec.ingest_frame(&f1[..l1]).unwrap();
    dec.ingest_frame(&f1[..l1]).unwrap();
    assert_eq!(
        dec.poll(u32::MAX, true).unwrap(),
        Progress::Verified {
            remote_count: 3,
            local_count: 1
        }
    );

    let view = dec.diff_view().unwrap();
    assert_eq!(view.remote_only.count(), 3);
    assert_eq!(view.local_only.count(), 1);
    let mut out_r = [0u8; 24];
    let mut out_l = [0u8; 8];
    let counts = dec.extract_diff_into(&mut out_r, &mut out_l).unwrap();
    assert_eq!(
        counts,
        DiffCounts {
            remote_count: 3,
            local_count: 1
        }
    );
    assert_eq!(&out_r, view.remote_only.as_bytes());
    assert_eq!(&out_l, view.local_only.as_bytes());
}

#[test]
fn stream_orthogonal_profiles_schedules_and_stateful_mt_receiver() {
    for &(kb, cw, sched, prf) in &[
        (4u8, CountWidth::Packed8, Schedule::Auto, Prf::Aes128Mmo),
        (8u8, CountWidth::Packed8Tag24, Schedule::Beta120, Prf::SipHash24),
        (8u8, CountWidth::Aligned32, Schedule::Harmonic, Prf::Aes128Mmo),
        (16u8, CountWidth::Packed8, Schedule::Beta162, Prf::Aes128Mmo),
        (32u8, CountWidth::Packed8, Schedule::Auto, Prf::Aes128Mmo),
    ] {
        let cfg = StreamConfig::new(kb, 4096, 256, 64)
            .unwrap()
            .with_count_width(cw)
            .with_schedule(sched)
            .with_prf(prf)
            .with_session_id([kb; 16]);
        let plan = cfg.plan(4).unwrap();
        // Stateful 4T encoder AND stateful 4T decoder (32-shard SipHash arena index!)
        let mut enc = StreamEncoder::with_threads(cfg, 4).unwrap();
        let mut dec = StreamDecoder::with_threads(cfg, 4).unwrap();

        let kb_u = kb as usize;
        let mut rem_keys = vec![0u8; 2500 * kb_u];
        let mut loc_keys = vec![0u8; 2498 * kb_u];
        for i in 0..2495usize {
            let v = ((i as u64) + 1).wrapping_mul(0x9E37_79B9_7F4A_7C15);
            rem_keys[i * kb_u..i * kb_u + 4].copy_from_slice(&(v as u32).to_le_bytes());
            loc_keys[i * kb_u..i * kb_u + 4].copy_from_slice(&(v as u32).to_le_bytes());
        }
        for i in 0..5usize {
            let v = 0xAA00_0000u32 + (i as u32);
            rem_keys[(2495 + i) * kb_u..(2495 + i) * kb_u + 4].copy_from_slice(&v.to_le_bytes());
        }
        for i in 0..3usize {
            let v = 0xBB00_0000u32 + (i as u32);
            loc_keys[(2495 + i) * kb_u..(2495 + i) * kb_u + 4].copy_from_slice(&v.to_le_bytes());
        }

        enc.ingest_batch(&rem_keys).unwrap();
        dec.ingest_local_batch(&loc_keys).unwrap();
        let mut frame = vec![0u8; plan.frame_bytes(0, 128).unwrap()];
        let flen = enc.emit_cells(0, 128, &mut frame).unwrap();
        dec.ingest_frame(&frame[..flen]).unwrap();
        assert_eq!(
            dec.poll(u32::MAX, true).unwrap(),
            Progress::Verified {
                remote_count: 5,
                local_count: 3
            }
        );
    }
}

#[test]
fn thread_pool_fail_closed_and_exact_active_worker_wakeups() {
    // O-7: Partial worker spawn failure MUST fail closed with OCELOT_CAPACITY
    let err = match ThreadPool::__new_with_fail_at(4, 2) {
        Ok(_) => panic!("expected ThreadPool::__new_with_fail_at to fail with OCELOT_CAPACITY"),
        Err(e) => e,
    };
    assert_eq!(err.code(), sys::OCELOT_CAPACITY);

    // O-18: An 8-thread pool dispatching a 2-thread job MUST wake strictly 1 auxiliary worker (not 7!)
    let pool8 = ThreadPool::new(8).unwrap();
    let cfg = SyncConfig::public_session(
        8,
        Orientation::MemberIndex,
        Storage::None,
        0,
        1024,
        [0x51; 16],
    )
    .unwrap();
    let plan2 = cfg.plan(2).unwrap();
    let mut scr = MtScratch::with_pool(pool8.clone(), plan2.encoder_scratch_bytes()).unwrap();
    let mut enc2 = SyncEncoder::with_scratch(cfg, 2, &mut scr).unwrap();
    let keys = u64s_to_le(&(1u64..=4096).collect::<Vec<_>>());
    let d_before = pool8.dispatches();
    let w_before = pool8.worker_wakeups();
    enc2.ingest_batch(&keys).unwrap();
    let _f = enc2.emit_frame().unwrap();
    let d_delta = pool8.dispatches() - d_before;
    let w_delta = pool8.worker_wakeups() - w_before;
    // O-18 exact invariant: every 2T dispatch on an 8T pool wakes strictly (2 - 1) = 1 auxiliary worker (not 7)!
    assert!(d_delta >= 1, "expected >= 1 MT dispatch, got {d_delta}");
    assert_eq!(
        w_delta, d_delta,
        "expected strictly 1 auxiliary wakeup per 2T dispatch on 8T pool (dispatches={d_delta}, wakeups={w_delta})"
    );
}

#[test]
fn sync_security_empty_slice_mtu0_sorted_view_and_heterogeneous_multicast() {
    // O-6 / O-31: All-zero session_id rejected; missing exporter without public_session rejected
    assert_eq!(
        SyncConfig::public_session(8, Orientation::Mod4, Storage::None, 0, 1024, [0u8; 16])
            .unwrap_err()
            .code(),
        sys::OCELOT_INVALID_INPUT
    );
    let mut missing_opt_in = SyncConfig {
        key_bytes: 8,
        orientation: Orientation::Mod4,
        storage: Storage::None,
        head_moments: 12,
        isa: Isa::Auto,
        public_session: false,
        mtu_bytes: 0, // O-10: mtu_bytes == 0 normalizes to 1408
        max_keys: 0,
        max_diff: 1024,
        session_id: [0x33; 16],
        exporter: None,
    };
    assert_eq!(missing_opt_in.effective_mtu_bytes(), OCELOT_SYNC_DEFAULT_MTU);
    assert_eq!(
        missing_opt_in.plan(1).unwrap_err().code(),
        sys::OCELOT_INVALID_INPUT
    );
    missing_opt_in.public_session = true;
    assert_eq!(missing_opt_in.plan(1).unwrap().max_frame_bytes(), 1408);

    // O-10 + O-20(b) + O-31: 1-to-3 heterogeneous multicast (sender max_diff=100k -> receivers {1024, 10k, 100k})
    // including empty slice (&[]) ingest, OwnedIndex, lifetime-bound SortedView, and stateless!
    let exporter = [0xA7u8; 32];
    let sid = [0x88u8; 16];
    let enc_cfg = SyncConfig::authenticated(
        8,
        Orientation::MemberIndex,
        Storage::None,
        0,
        100_000,
        sid,
        exporter,
    )
    .unwrap()
    .with_mtu_bytes(0);
    let mut enc = SyncEncoder::new(enc_cfg).unwrap();
    enc.ingest_batch(&[]).unwrap(); // O-10: empty slice passes null cleanly

    let shared: Vec<[u8; 8]> = (0u64..400)
        .map(|i| (0x1000_0000u64 + i * 17).to_le_bytes())
        .collect();
    let rem_only: Vec<[u8; 8]> = (0u64..120)
        .map(|i| (0x9000_0000u64 + i * 23).to_le_bytes())
        .collect();
    let loc_only: Vec<[u8; 8]> = (0u64..80)
        .map(|i| (0x5000_0000u64 + i * 19).to_le_bytes())
        .collect();

    let mut rem_all = Vec::with_capacity((shared.len() + rem_only.len()) * 8);
    for k in shared.iter().chain(rem_only.iter()) {
        rem_all.extend_from_slice(k);
    }
    let mut loc_vec: Vec<[u8; 8]> = shared.iter().chain(loc_only.iter()).copied().collect();
    loc_vec.sort(); // unsigned bytewise lexicographic order!
    let loc_sorted_flat: Vec<u8> = loc_vec.iter().flat_map(|k| *k).collect();

    enc.ingest_batch(&rem_all).unwrap();

    let rx1_cfg = enc_cfg
        .with_max_diff(1024)
        .with_storage(Storage::SortedView, 0);
    let rx2_cfg = enc_cfg
        .with_max_diff(10_000)
        .with_storage(Storage::OwnedIndex, 1024);
    let rx3_cfg = enc_cfg
        .with_max_diff(100_000)
        .with_storage(Storage::SortedView, 0);

    let mut rx1 = SyncDecoder::new(rx1_cfg).unwrap();
    let mut rx2 = SyncDecoder::new(rx2_cfg).unwrap();
    let mut rx3 = SyncDecoder::new(rx3_cfg).unwrap();

    // Unsorted slice MUST fail closed with OCELOT_INVALID_INPUT (swap entire 8-byte keys!)
    let mut unsorted = loc_sorted_flat[..16].to_vec();
    let (first_key, second_key) = unsorted.split_at_mut(8);
    first_key.swap_with_slice(second_key);
    assert!(unsorted[..8] > unsorted[8..16]);
    assert_eq!(
        rx1.set_sorted_local(&unsorted).unwrap_err().code(),
        sys::OCELOT_INVALID_INPUT
    );
    rx1.reset(None).unwrap();
    rx1.set_sorted_local(&loc_sorted_flat).unwrap();
    rx2.ingest_local_batch(&[]).unwrap();
    rx2.ingest_local_batch(&loc_sorted_flat).unwrap();
    rx3.set_sorted_local(&loc_sorted_flat).unwrap();

    let mut done = [false; 3];
    for _ in 0..32 {
        let fr = enc.emit_frame().unwrap();
        if !done[0] {
            rx1.ingest_frame(&fr).unwrap();
            done[0] = rx1.poll().unwrap().is_verified();
        }
        if !done[1] {
            rx2.ingest_frame(&fr).unwrap();
            done[1] = rx2.poll().unwrap().is_verified();
        }
        if !done[2] {
            rx3.ingest_frame(&fr).unwrap();
            done[2] = rx3.poll().unwrap().is_verified();
        }
        if done.iter().all(|&x| x) {
            break;
        }
    }
    assert_eq!(done, [true, true, true]);
    let v1 = rx1.diff_view().unwrap();
    let v2 = rx2.diff_view().unwrap();
    let v3 = rx3.diff_view().unwrap();
    assert_eq!(v1.remote_only.count(), 120);
    assert_eq!(v1.local_only.count(), 80);
    assert_eq!(v1.remote_only.as_bytes(), v2.remote_only.as_bytes());
    assert_eq!(v1.remote_only.as_bytes(), v3.remote_only.as_bytes());
    assert_eq!(v1.local_only.as_bytes(), v2.local_only.as_bytes());
    assert_eq!(v1.local_only.as_bytes(), v3.local_only.as_bytes());
}

#[test]
fn ocsy_4lang_kat_parity() {
    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let kat_path = manifest.join("../../../tests/vectors/ocsy_4lang_kats.txt");
    let content = fs::read_to_string(&kat_path).expect("read ocsy_4lang_kats.txt");

    let mut pos_cnt = 0usize;
    let mut neg_hdr_cnt = 0usize;
    let mut neg_dec_cnt = 0usize;

    for raw_line in content.lines() {
        let line = raw_line.trim_end();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let cols: Vec<&str> = line.split('\t').collect();
        match cols[0] {
            "POS" => {
                assert_eq!(cols.len(), 15, "POS column count");
                pos_cnt += 1;
                let name = cols[1];
                let kb: u8 = cols[2].parse().unwrap();
                let mode: u32 = cols[3].parse().unwrap();
                let g24: u32 = cols[4].parse().unwrap();
                let max_keys: u32 = cols[5].parse().unwrap();
                let max_diff: u32 = cols[6].parse().unwrap();
                let mtu: u16 = cols[7].parse().unwrap();
                let sid_vec = decode_hex(cols[8]);
                let mut sid = [0u8; 16];
                sid.copy_from_slice(&sid_vec);
                let exp_vec = decode_hex(cols[9]);
                let rem_keys = decode_hex(cols[10]);
                let loc_keys = decode_hex(cols[11]);
                let frames: Vec<Vec<u8>> = cols[12].split(',').map(decode_hex).collect();
                let exp_rem = decode_hex(cols[13]);
                let exp_loc = decode_hex(cols[14]);

                let orient = if mode == 2 {
                    Orientation::Mod4
                } else {
                    Orientation::MemberIndex
                };
                let dec_storage = match mode {
                    0 => Storage::OwnedIndex,
                    1 => Storage::SortedView,
                    2 => Storage::None,
                    other => panic!("unexpected mode {other}"),
                };

                let enc_cfg = if exp_vec.is_empty() {
                    SyncConfig::public_session(kb, orient, Storage::None, 0, max_diff, sid).unwrap()
                } else {
                    let mut exp = [0u8; 32];
                    exp.copy_from_slice(&exp_vec);
                    SyncConfig::authenticated(kb, orient, Storage::None, 0, max_diff, sid, exp)
                        .unwrap()
                }
                .with_head_moments(if g24 != 0 { 24 } else { 12 })
                .with_mtu_bytes(mtu);

                let dec_cfg = enc_cfg.with_storage(
                    dec_storage,
                    if dec_storage == Storage::OwnedIndex {
                        max_keys
                    } else {
                        0
                    },
                );

                let mut enc = SyncEncoder::new(enc_cfg).unwrap();
                enc.ingest_batch(&rem_keys).unwrap();
                for (fi, exp_fr) in frames.iter().enumerate() {
                    let got_fr = enc.emit_frame().unwrap();
                    assert_eq!(&got_fr, exp_fr, "POS {name} frame {fi} wire mismatch");
                }

                let mut dec = SyncDecoder::new(dec_cfg).unwrap();
                if mode == 1 {
                    dec.set_sorted_local(&loc_keys).unwrap();
                } else {
                    dec.ingest_local_batch(&loc_keys).unwrap();
                }
                let mut solved = false;
                for (fi, fr) in frames.iter().enumerate() {
                    let hdr = SyncWireHeader::decode(fr).unwrap();
                    assert_eq!(hdr.frame_seq as usize, fi);
                    dec.ingest_frame(fr).unwrap();
                    let prog = dec.poll().unwrap();
                    if fi + 1 < frames.len() {
                        assert_eq!(prog, Progress::NeedInput, "POS {name} frame {fi}");
                    } else {
                        assert!(prog.is_verified(), "POS {name} final frame");
                        solved = true;
                    }
                }
                assert!(solved);
                let view = dec.diff_view().unwrap();
                assert_eq!(view.remote_only.as_bytes(), exp_rem.as_slice(), "POS {name} rem");
                assert_eq!(view.local_only.as_bytes(), exp_loc.as_slice(), "POS {name} loc");
            }
            "NEG_HDR" => {
                assert_eq!(cols.len(), 3, "NEG_HDR column count");
                neg_hdr_cnt += 1;
                let frame = decode_hex(cols[2]);
                assert!(SyncWireHeader::decode(&frame).is_err(), "NEG_HDR {}", cols[1]);
            }
            "NEG_DEC" => {
                assert_eq!(cols.len(), 11, "NEG_DEC column count");
                neg_dec_cnt += 1;
                let name = cols[1];
                let kb: u8 = cols[2].parse().unwrap();
                let mode: u32 = cols[3].parse().unwrap();
                let g24: u32 = cols[4].parse().unwrap();
                let max_keys: u32 = cols[5].parse().unwrap();
                let max_diff: u32 = cols[6].parse().unwrap();
                let mtu: u16 = cols[7].parse().unwrap();
                let sid_vec = decode_hex(cols[8]);
                let mut sid = [0u8; 16];
                sid.copy_from_slice(&sid_vec);
                let phase = cols[9];
                let frames: Vec<Vec<u8>> = cols[10].split(',').map(decode_hex).collect();

                let orient = if mode == 2 {
                    Orientation::Mod4
                } else {
                    Orientation::MemberIndex
                };
                let dec_storage = match mode {
                    0 => Storage::OwnedIndex,
                    1 => Storage::SortedView,
                    2 => Storage::None,
                    other => panic!("unexpected mode {other}"),
                };

                let cfg = SyncConfig::public_session(
                    kb,
                    orient,
                    dec_storage,
                    if dec_storage == Storage::OwnedIndex {
                        max_keys
                    } else {
                        0
                    },
                    max_diff,
                    sid,
                )
                .unwrap()
                .with_head_moments(if g24 != 0 { 24 } else { 12 })
                .with_mtu_bytes(mtu);

                let mut dec = SyncDecoder::new(cfg).unwrap();
                if mode == 1 {
                    dec.set_sorted_local(&[]).unwrap();
                }
                if phase == "ingest" {
                    assert!(dec.ingest_frame(&frames[0]).is_err(), "NEG_DEC {name}");
                } else {
                    let mut final_err: Option<i32> = None;
                    for fr in &frames {
                        if let Err(e) = dec.ingest_frame(fr) {
                            final_err = Some(e.code());
                            break;
                        }
                        match dec.poll() {
                            Ok(Progress::NeedInput) => {}
                            Ok(other) => panic!("NEG_DEC {name} unexpectedly succeeded: {other:?}"),
                            Err(e) => {
                                final_err = Some(e.code());
                                break;
                            }
                        }
                    }
                    let code = final_err.unwrap_or_else(|| panic!("NEG_DEC {name} did not error"));
                    if name == "neg_dec_capacity_exceeded" {
                        assert_eq!(code, sys::OCELOT_CAPACITY);
                    }
                    if name == "neg_dec_tampered_vtc128" {
                        assert_eq!(code, sys::OCELOT_CORRUPT);
                    }
                }
            }
            other => panic!("unknown KAT record kind {other}"),
        }
    }

    assert_eq!(pos_cnt, 18);
    assert_eq!(neg_hdr_cnt, 6);
    assert_eq!(neg_dec_cnt, 4);
}

#[test]
fn empty_frame_status_consistency() {
    assert_eq!(
        StreamWireHeader::decode(&[]).unwrap_err().code(),
        sys::OCELOT_INCOMPLETE
    );
    assert_eq!(
        SyncWireHeader::decode(&[]).unwrap_err().code(),
        sys::OCELOT_INCOMPLETE
    );
    let scfg = StreamConfig::new(8, 0, 256, 32)
        .unwrap()
        .with_session_id([0x42; 16]);
    let mut sdec = StreamDecoder::new(scfg).unwrap();
    assert_eq!(
        sdec.ingest_frame(&[]).unwrap_err().code(),
        sys::OCELOT_INCOMPLETE
    );
    let ycfg = SyncConfig::public_session(8, Orientation::Mod4, Storage::None, 0, 128, [0x43; 16])
        .unwrap();
    let mut ydec = SyncDecoder::new(ycfg).unwrap();
    assert_eq!(
        ydec.ingest_frame(&[]).unwrap_err().code(),
        sys::OCELOT_CORRUPT
    );
}

#[test]
fn concurrent_shared_threadpool_dispatch_safety() {
    let pool = ThreadPool::new(4).unwrap();
    let exporter = [0x9Au8; 32];
    let mut handles = Vec::new();
    for worker_id in 0u64..4u64 {
        let pool_c = pool.clone();
        handles.push(std::thread::spawn(move || {
            let sid = [0x30u8.wrapping_add(worker_id as u8); 16];
            let mut rem = Vec::with_capacity(600 * 8);
            let mut loc = Vec::with_capacity(600 * 8);
            for i in 0u64..580u64 {
                let k = (worker_id << 40) | (i * 13 + 7);
                rem.extend_from_slice(&k.to_le_bytes());
                loc.extend_from_slice(&k.to_le_bytes());
            }
            for i in 0u64..12u64 {
                let kr = (worker_id << 40) | (1_000_000 + i * 17);
                let kl = (worker_id << 40) | (2_000_000 + i * 19);
                rem.extend_from_slice(&kr.to_le_bytes());
                loc.extend_from_slice(&kl.to_le_bytes());
            }

            let y_enc_cfg = SyncConfig::authenticated(
                8,
                Orientation::Mod4,
                Storage::None,
                0,
                128,
                sid,
                exporter,
            )
            .unwrap();
            let y_dec_cfg = y_enc_cfg.with_storage(Storage::OwnedIndex, 1024);
            let y_plan = y_dec_cfg.plan(4).unwrap();
            let mut y_escr =
                MtScratch::with_pool(pool_c.clone(), y_plan.encoder_scratch_bytes()).unwrap();
            let mut y_dscr =
                MtScratch::with_pool(pool_c.clone(), y_plan.decoder_scratch_bytes()).unwrap();
            let mut y_enc = SyncEncoder::with_scratch(y_enc_cfg, 4, &mut y_escr).unwrap();
            let mut y_dec = SyncDecoder::with_scratch(y_dec_cfg, 4, &mut y_dscr).unwrap();

            let s_cfg = StreamConfig::new(8, 0, 256, 64)
                .unwrap()
                .with_session_id(sid)
                .with_exporter(exporter);
            let s_plan = s_cfg.plan(4).unwrap();
            let mut s_escr =
                MtScratch::with_pool(pool_c.clone(), s_plan.encoder_scratch_bytes()).unwrap();
            let mut s_dscr = MtScratch::with_pool(pool_c, s_plan.decoder_scratch_bytes()).unwrap();
            let mut s_enc = StreamEncoder::with_scratch(s_cfg, 4, &mut s_escr).unwrap();
            let mut s_dec = StreamDecoder::with_scratch(s_cfg, 4, &mut s_dscr).unwrap();
            let mut s_buf = vec![0u8; s_plan.frame_bytes(0, 128).unwrap()];

            for _ in 0..8 {
                y_enc.reset(None).unwrap();
                y_dec.reset(None).unwrap();
                y_enc.ingest_batch(&rem).unwrap();
                y_dec.ingest_local_batch(&loc).unwrap();
                let mut ok = false;
                for _ in 0..32 {
                    let fr = y_enc.emit_frame().unwrap();
                    y_dec.ingest_frame(&fr).unwrap();
                    if y_dec.poll().unwrap().is_verified() {
                        ok = true;
                        break;
                    }
                }
                assert!(ok);
                let v = y_dec.diff_view().unwrap();
                assert_eq!(v.remote_only.count(), 12);
                assert_eq!(v.local_only.count(), 12);

                s_enc.reset(None, false).unwrap();
                s_dec.reset(None, false).unwrap();
                s_enc.ingest_batch(&rem).unwrap();
                s_dec.ingest_local_batch(&loc).unwrap();
                let n = s_enc.emit_cells(0, 128, &mut s_buf).unwrap();
                s_dec.ingest_frame(&s_buf[..n]).unwrap();
                assert!(s_dec.poll(u32::MAX, true).unwrap().is_verified());
                let sv = s_dec.diff_view().unwrap();
                assert_eq!(sv.remote_only.count(), 12);
                assert_eq!(sv.local_only.count(), 12);
            }
        }));
    }
    for h in handles {
        h.join().unwrap();
    }
}


#[test]
fn test_kv_map_varlen_and_multiset_v2() {
    use purrfec_ocelot::{KvBatch, KvConfig, KvDecoder, KvDiffOp, KvEncoder, KvMode, KvValueKind, Progress};

    let sid = [0x42u8; 16];
    let exp = [0x99u8; 32];
    let cfg = KvConfig::new(16, KvMode::Map, KvValueKind::Varlen, 64, 128, 32, sid, exp);
    let mut enc = KvEncoder::new(&cfg).expect("kv enc");
    let mut dec = KvDecoder::new(&cfg).expect("kv dec");

    let k_shared = [0x01u8; 16];
    let v_shared = b"unchanged-inline-val".as_slice();
    let k_ins = [0x02u8; 16];
    let v_ins = b"brand-new-inline-val".as_slice();
    let k_del = [0x03u8; 16];
    let v_del = b"deleted-local-val".as_slice();
    let k_mut = [0x04u8; 16];
    let v_mut_a = b"mutated-remote-A-value".as_slice();
    let v_mut_b = b"mutated-local-B-value".as_slice();
    let k_big = [0x05u8; 16];
    let v_big = vec![0xABu8; 160]; // > 64 B -> InsertOversize!

    let mut rem_keys = Vec::new();
    let mut rem_vals = Vec::new();
    let mut rem_offs = Vec::new();
    let mut rem_lens = Vec::new();
    for (k, v) in [
        (&k_shared[..], v_shared),
        (&k_ins[..], v_ins),
        (&k_mut[..], v_mut_a),
        (&k_big[..], v_big.as_slice()),
    ] {
        rem_keys.extend_from_slice(k);
        rem_offs.push(rem_vals.len() as u32);
        rem_lens.push(v.len() as u32);
        rem_vals.extend_from_slice(v);
    }
    enc.ingest_batch(&KvBatch {
        keys: &rem_keys,
        values: Some(&rem_vals),
        value_offsets: Some(&rem_offs),
        value_lengths: Some(&rem_lens),
        multiplicities: None,
        count: 4,
        value_stride: 0,
    })
    .expect("kv rem ingest");

    let mut loc_keys = Vec::new();
    let mut loc_vals = Vec::new();
    let mut loc_offs = Vec::new();
    let mut loc_lens = Vec::new();
    for (k, v) in [
        (&k_shared[..], v_shared),
        (&k_del[..], v_del),
        (&k_mut[..], v_mut_b),
    ] {
        loc_keys.extend_from_slice(k);
        loc_offs.push(loc_vals.len() as u32);
        loc_lens.push(v.len() as u32);
        loc_vals.extend_from_slice(v);
    }
    dec.ingest_local_batch(&KvBatch {
        keys: &loc_keys,
        values: Some(&loc_vals),
        value_offsets: Some(&loc_offs),
        value_lengths: Some(&loc_lens),
        multiplicities: None,
        count: 3,
        value_stride: 0,
    })
    .expect("kv loc ingest");

    let frame = enc.emit_cells(0, enc.plan().resolved_max_cells()).expect("kv emit");
    dec.ingest_frame(&frame).expect("kv ingest frame");
    assert!(dec.poll(u32::MAX).expect("kv poll").is_verified());

    let entries = dec.entries().expect("kv entries");
    assert_eq!(entries.len(), 4);
    assert!(entries.iter().any(|e| e.key == k_ins && e.op == KvDiffOp::Insert && e.value == v_ins));
    assert!(entries.iter().any(|e| e.key == k_del && e.op == KvDiffOp::Delete));
    assert!(entries.iter().any(|e| e.key == k_mut && e.op == KvDiffOp::Mutate && e.value == v_mut_a));
    assert!(entries.iter().any(|e| e.key == k_big && e.op == KvDiffOp::InsertOversize && e.value_bytes == 160));

    // Multiset F_{2^61-1} signed multiplicities
    let ms_cfg = KvConfig::new(8, KvMode::Multiset, KvValueKind::Fixed, 0, 64, 16, sid, exp);
    let mut ms_enc = KvEncoder::new(&ms_cfg).expect("ms enc");
    let mut ms_dec = KvDecoder::new(&ms_cfg).expect("ms dec");
    ms_enc.upsert(&100u64.to_le_bytes(), None, 310).expect("ms upsert A");
    ms_dec
        .ingest_local_batch(&KvBatch {
            keys: &100u64.to_le_bytes(),
            values: None,
            value_offsets: None,
            value_lengths: None,
            multiplicities: Some(&[10]),
            count: 1,
            value_stride: 0,
        })
        .expect("ms loc");
    let ms_frame = ms_enc.emit_cells(0, ms_enc.plan().resolved_max_cells()).expect("ms emit");
    ms_dec.ingest_frame(&ms_frame).expect("ms ingest");
    assert!(matches!(ms_dec.poll(u32::MAX).expect("ms poll"), Progress::Verified { .. }));
    let ms_entries = ms_dec.entries().expect("ms entries");
    assert_eq!(ms_entries.len(), 1);
    assert_eq!(ms_entries[0].op, KvDiffOp::MultisetDelta);
    assert_eq!(ms_entries[0].delta_multiplicity, 300);
}

#[test]
fn test_page_sync_patch_1rtt_and_oneway_0rtt_v2() {
    use purrfec_ocelot::{PageActionOp, PageConfig, PageMode, PageSync};

    let sid = [0x77u8; 16];
    let exp = [0x33u8; 32];
    let pnos = [10u32, 20u32, 30u32];
    let mut rep_pages = vec![0x11u8; 3 * 4096];
    for (i, b) in rep_pages.iter_mut().enumerate() {
        *b = ((i * 37 + 13) & 0xFF) as u8;
    }
    let mut prim_pages = rep_pages.clone();
    // Mutate 2 sub-blocks of page 20 (index 1)
    for b in &mut prim_pages[4096 + 3 * 64..4096 + 5 * 64] {
        *b ^= 0xA5;
    }

    // 1.0-RTT PATCH_1RTT
    let cfg1 = PageConfig::new(4096, PageMode::Patch1Rtt, 1, 16, 8, sid, exp);
    let mut prim1 = PageSync::new(&cfg1).expect("prim1");
    let mut rep1 = PageSync::new(&cfg1).expect("rep1");
    prim1.ingest_contiguous_pages(&pnos, &prim_pages, 4096).expect("ing p1");
    rep1.ingest_contiguous_pages(&pnos, &rep_pages, 4096).expect("ing r1");
    let sk1 = rep1.emit_sketch(0, rep1.plan().resolved_max_cells()).expect("sk1");
    let patch = prim1.build_patch(&[sk1.as_slice()], &pnos, &prim_pages).expect("patch");
    let res1 = rep1.apply(&patch, &pnos, &rep_pages).expect("apply1");
    assert_eq!(res1.healed_count, 1);
    assert_eq!(res1.actions[0].page_no, 20);
    assert_eq!(res1.actions[0].op, PageActionOp::Healed);
    assert_eq!(res1.actions[0].healed_page.as_deref(), Some(&prim_pages[4096..8192]));

    // 0.5-RTT ONEWAY_0RTT
    let cfg0 = PageConfig::new(4096, PageMode::Oneway0Rtt, 4, 16, 8, sid, exp);
    let mut prim0 = PageSync::new(&cfg0).expect("prim0");
    let mut rep0 = PageSync::new(&cfg0).expect("rep0");
    prim0.ingest_contiguous_pages(&pnos, &prim_pages, 4096).expect("ing p0");
    rep0.ingest_contiguous_pages(&pnos, &rep_pages, 4096).expect("ing r0");
    let sk0 = prim0.emit_sketch(0, prim0.plan().resolved_max_cells()).expect("sk0");
    let res0 = rep0.apply(&sk0, &pnos, &rep_pages).expect("apply0");
    assert_eq!(res0.healed_count, 1);
    assert_eq!(res0.actions[0].healed_page.as_deref(), Some(&prim_pages[4096..8192]));
}

#[test]
fn test_c_header_rust_enum_status_and_78_exports_parity() {
    use std::collections::BTreeSet;
    use std::fs;
    use std::path::PathBuf;

    let manifest = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let repo = manifest.join("../../..");
    let hdr = fs::read_to_string(repo.join("include/ocelot.h")).expect("read ocelot.h");
    let sys_rs = fs::read_to_string(manifest.join("../ocelot-sys/src/lib.rs")).expect("read ocelot-sys");

    // Extract all OCELOT_API function names from include/ocelot.h
    let mut c_apis = BTreeSet::new();
    for chunk in hdr.split("OCELOT_API ") {
        if let Some(paren) = chunk.find('(') {
            let head = &chunk[..paren];
            if let Some(tok) = head.split_whitespace().last() {
                let sym = tok.trim_start_matches('*');
                if sym.starts_with("ocelot_") {
                    c_apis.insert(sym.to_string());
                }
            }
        }
    }
    assert_eq!(c_apis.len(), 80, "Expected 80 OCELOT_API exports in include/ocelot.h");

    // Extract all `pub fn ocelot_*` declarations in ocelot-sys/src/lib.rs
    let mut rs_apis = BTreeSet::new();
    for line in sys_rs.lines() {
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("pub fn ") {
            if let Some(paren) = rest.find('(') {
                let sym = rest[..paren].trim();
                if sym.starts_with("ocelot_") {
                    rs_apis.insert(sym.to_string());
                }
            }
        }
    }
    assert_eq!(c_apis, rs_apis, "ocelot-sys extern fn set must match include/ocelot.h 80 exports");

    // Verify status & v2 enum numeric values against ocelot_sys
    assert_eq!(purrfec_ocelot::api_version(), 2);
    assert_eq!(purrfec_ocelot_sys::OCELOT_OK, 0);
    assert_eq!(purrfec_ocelot_sys::OCELOT_STALLED, 21);
    assert_eq!(purrfec_ocelot::KvMode::Map as i32, purrfec_ocelot_sys::OCELOT_KV_MODE_MAP);
    assert_eq!(purrfec_ocelot::KvMode::Multiset as i32, purrfec_ocelot_sys::OCELOT_KV_MODE_MULTISET);
    assert_eq!(purrfec_ocelot::KvDiffOp::MultisetDelta as i32, 5);
    assert_eq!(purrfec_ocelot::PageMode::Patch1Rtt as i32, 0);
    assert_eq!(purrfec_ocelot::PageMode::Oneway0Rtt as i32, 1);
    assert_eq!(purrfec_ocelot::PageActionOp::NeedsFullFetch as i32, 2);
}


#[test]
fn test_round3_kv_fixed_value_lengths_and_page_lookup() {
    use purrfec_ocelot::*;

    let sid = [0x55u8; 16];
    let exp = [0xAAu8; 32];
    let fcfg = KvConfig::new(8, KvMode::Map, KvValueKind::Fixed, 16, 16, 8, sid, exp);
    let mut enc = KvEncoder::new(&fcfg).expect("fixed enc");
    let mut dec = KvDecoder::new(&fcfg).expect("fixed dec");
    let bad_batch = KvBatch {
        keys: &[1u8; 8],
        values: Some(&[2u8; 16]),
        value_offsets: None,
        value_lengths: Some(&[8u32]),
        multiplicities: None,
        count: 1,
        value_stride: 16,
    };
    assert_eq!(enc.ingest_batch(&bad_batch).unwrap_err().code(), purrfec_ocelot_sys::OCELOT_INVALID_INPUT);
    assert_eq!(dec.ingest_local_batch(&bad_batch).unwrap_err().code(), purrfec_ocelot_sys::OCELOT_INVALID_INPUT);

    // Unsorted page table [30, 10, 20] + sorted page table [10, 20, 30]
    let pcfg = PageConfig::new(4096, PageMode::Patch1Rtt, 1, 16, 4, sid, exp);
    let mut p_sync = PageSync::new(&pcfg).expect("psync");
    let mut r_sync = PageSync::new(&pcfg).expect("rsync");
    let pnos_unsorted = [30u32, 10u32, 20u32];
    let mut p_pages = vec![0x33u8; 3 * 4096];
    let r_pages = p_pages.clone();
    p_pages[2 * 4096 + 9] ^= 0x7F;
    p_sync.ingest_contiguous_pages(&pnos_unsorted, &p_pages, 4096).expect("ing p");
    r_sync.ingest_contiguous_pages(&pnos_unsorted, &r_pages, 4096).expect("ing r");
    let sk = r_sync.emit_sketch(0, r_sync.plan().resolved_max_cells()).expect("sk");
    let patch = p_sync.build_patch(&[&sk], &pnos_unsorted, &p_pages).expect("patch");
    let res = r_sync.apply(&patch, &pnos_unsorted, &r_pages).expect("apply");
    assert_eq!(res.healed_count, 1);
    assert_eq!(res.actions[0].page_no, 20);
    assert_eq!(res.actions[0].healed_page.as_deref(), Some(&p_pages[2 * 4096..3 * 4096]));
}


#[test]
fn test_round5_rust_commitments_public_session_digest_only_and_overflow() {
    use purrfec_ocelot::*;

    // 1. Re-exported v2.0/v2.1 constants & version check
    assert_eq!(OCELOT_VERSION_MAJOR, 2);
    assert_eq!(OCELOT_VERSION_MINOR, 2);
    assert_eq!(OCELOT_STREAM_FLAG_COMMITMENT, 0x0004);
    assert_eq!(OCELOT_KV_FLAG_PUBLIC_SESSION, 0x0004);
    assert_eq!(OCELOT_KV_FLAG_COMMITMENT, 0x0008);
    assert_eq!(OCELOT_PAGE_FLAG_PUBLIC_SESSION, 0x04);
    assert_eq!(OCELOT_PAGE_FLAG_DIGEST_ONLY, 0x08);
    assert_eq!(stream_auto_max_cells(16, Schedule::Auto), 86);
    assert_eq!(stream_auto_max_cells(16, Schedule::Beta120), 156);

    // 2. Stream max_cells == 0 + peel_gate_x100 + stateful & stateless commitment()
    let sid = [0x91u8; 16];
    let exp = [0x42u8; 32];
    let scfg = StreamConfig::new(8, 32, 0, 16)
        .expect("max_cells=0 stream cfg")
        .with_session_id(sid)
        .with_exporter(exp)
        .with_peel_gate_x100(115);
    let mut senc = StreamEncoder::new(scfg).expect("senc");
    let mut rem_keys = Vec::new();
    for k in [10u64, 20, 30, 40] {
        rem_keys.extend_from_slice(&k.to_le_bytes());
    }
    senc.ingest_batch(&rem_keys).expect("senc ingest");
    let cmt_stateful = senc.commitment().expect("stateful cmt");

    // Stateless without track_commitment -> OCELOT_BAD_STATE; with track_commitment -> matches!
    let st_cfg_no = StreamConfig::new(8, 0, 0, 16).unwrap().with_session_id(sid).with_exporter(exp);
    let mut st_enc_no = StreamEncoder::new(st_cfg_no).unwrap();
    st_enc_no.ingest_batch(&rem_keys).unwrap();
    assert_eq!(st_enc_no.commitment().unwrap_err().code(), purrfec_ocelot_sys::OCELOT_BAD_STATE);

    let st_cfg_yes = st_cfg_no.with_track_commitment(true);
    let mut st_enc_yes = StreamEncoder::new(st_cfg_yes).unwrap();
    st_enc_yes.ingest_batch(&rem_keys).unwrap();
    assert_eq!(st_enc_yes.commitment().unwrap(), cmt_stateful);

    let sdcfg = scfg.with_remote_commitment(cmt_stateful);
    let mut sdec = StreamDecoder::new(sdcfg).expect("sdec");
    let mut loc_keys = Vec::new();
    for k in [10u64, 20, 99] {
        loc_keys.extend_from_slice(&k.to_le_bytes());
    }
    sdec.ingest_local_batch(&loc_keys).unwrap();
    let mut sbuf = vec![0u8; senc.plan().frame_bytes(0, 32).unwrap()];
    let sw = senc.emit_cells(0, 32, &mut sbuf).unwrap();
    sdec.ingest_frame(&sbuf[..sw]).unwrap();
    assert!(sdec.poll(u32::MAX, true).unwrap().is_verified());

    // Tampered commitment -> OCELOT_CORRUPT
    let mut bad_cmt = cmt_stateful;
    bad_cmt[0] ^= 1;
    sdec.reset(Some(scfg.with_remote_commitment(bad_cmt)), true).unwrap();
    sdec.ingest_frame(&sbuf[..sw]).unwrap();
    assert_eq!(sdec.poll(u32::MAX, true).unwrap_err().code(), purrfec_ocelot_sys::OCELOT_CORRUPT);

    // 3. KV PUBLIC_SESSION fail-closed, merge_partial, commitment(), decode_kv_wire_header, KvDecoder::reset
    let mut kcfg = KvConfig::new(8, KvMode::Map, KvValueKind::Fixed, 16, 0, 16, sid, exp);
    kcfg.exporter = None;
    assert_eq!(kcfg.plan(1).unwrap_err().code(), purrfec_ocelot_sys::OCELOT_INVALID_INPUT);
    kcfg.flags = OCELOT_KV_FLAG_PUBLIC_SESSION | OCELOT_KV_FLAG_COMMITMENT;

    let mut ke1 = KvEncoder::new(&kcfg).unwrap();
    let mut ke2 = KvEncoder::new(&kcfg).unwrap();
    ke1.ingest_batch(&KvBatch {
        keys: &1u64.to_le_bytes(),
        values: Some(&[0x11u8; 16]),
        value_offsets: None,
        value_lengths: None,
        multiplicities: None,
        count: 1,
        value_stride: 16,
    }).unwrap();
    ke2.ingest_batch(&KvBatch {
        keys: &2u64.to_le_bytes(),
        values: Some(&[0x22u8; 16]),
        value_offsets: None,
        value_lengths: None,
        multiplicities: None,
        count: 1,
        value_stride: 16,
    }).unwrap();
    ke1.merge_partial(&ke2).unwrap();
    let kcmt = ke1.commitment().unwrap();

    let kf0 = ke1.emit_cells(0, 16).unwrap();
    let kf1 = ke1.emit_cells(16, 16).unwrap();
    let (wh0, n0) = decode_kv_wire_header(&kf0).unwrap();
    let (wh1, n1) = KvWireHeader::decode(&kf1).unwrap();
    assert_eq!((wh0.magic, n0, wh0.cell_start, wh0.cell_count), (OCELOT_KV_WIRE_MAGIC_ANCHOR, 48, 0, 16));
    assert_eq!((wh1.magic, n1, wh1.cell_start, wh1.cell_count), (OCELOT_KV_WIRE_MAGIC_CONT, 20, 16, 16));

    let mut kdcfg = kcfg;
    kdcfg.max_records = 32;
    kdcfg.remote_commitment = Some(kcmt);
    let mut kdec = KvDecoder::new(&kdcfg).unwrap();
    kdec.ingest_frame(&kf0).unwrap();
    kdec.ingest_frame(&kf1).unwrap();
    assert!(kdec.poll(u32::MAX).unwrap().is_verified());
    assert_eq!(kdec.entries().unwrap().len(), 2);

    // KvDecoder::reset with tampered commitment fails closed with OCELOT_CORRUPT
    let mut bad_kcmt = kcmt;
    bad_kcmt[0] ^= 0xFF;
    kdcfg.remote_commitment = Some(bad_kcmt);
    kdec.reset(Some(&kdcfg), false).unwrap();
    kdec.ingest_frame(&kf0).unwrap();
    kdec.ingest_frame(&kf1).unwrap();
    assert_eq!(kdec.poll(u32::MAX).unwrap_err().code(), purrfec_ocelot_sys::OCELOT_CORRUPT);

    // 4. Multiset signed i32 delta overflow -> OCELOT_CAPACITY
    let mut mcfg = KvConfig::new(8, KvMode::Multiset, KvValueKind::Fixed, 0, 0, 8, sid, exp);
    mcfg.exporter = None;
    mcfg.flags = OCELOT_KV_FLAG_PUBLIC_SESSION;
    mcfg.max_cells = 16;
    let mut menc = KvEncoder::new(&mcfg).unwrap();
    let mut mdec = KvDecoder::new(&mcfg).unwrap();
    menc.ingest_batch(&KvBatch {
        keys: &7u64.to_le_bytes(),
        values: None,
        value_offsets: None,
        value_lengths: None,
        multiplicities: Some(&[i32::MAX]),
        count: 1,
        value_stride: 0,
    }).unwrap();
    mdec.ingest_local_batch(&KvBatch {
        keys: &7u64.to_le_bytes(),
        values: None,
        value_offsets: None,
        value_lengths: None,
        multiplicities: Some(&[-10]),
        count: 1,
        value_stride: 0,
    }).unwrap();
    let mfr = menc.emit_cells(0, 16).unwrap();
    mdec.ingest_frame(&mfr).unwrap();
    assert_eq!(mdec.poll(u32::MAX).unwrap_err().code(), purrfec_ocelot_sys::OCELOT_CAPACITY);

    // 5. Page PUBLIC_SESSION fail-closed, OCELOT_PAGE_FLAG_DIGEST_ONLY (44 B cells), and PageSync::reset
    let mut pcfg = PageConfig::new(4096, PageMode::Patch1Rtt, 1, 16, 8, sid, exp);
    pcfg.exporter = None;
    assert_eq!(pcfg.plan(1).unwrap_err().code(), purrfec_ocelot_sys::OCELOT_INVALID_INPUT);
    pcfg.flags = OCELOT_PAGE_FLAG_PUBLIC_SESSION | OCELOT_PAGE_FLAG_DIGEST_ONLY;
    assert_eq!(pcfg.plan(1).unwrap().sketch_cell_bytes(), 44);

    let mut pa = PageSync::new(&pcfg).unwrap();
    let mut pb = PageSync::new(&pcfg).unwrap();
    let pnos = [1u32, 2u32];
    let mut pgs_a = vec![0x22u8; 2 * 4096];
    let pgs_b = pgs_a.clone();
    pgs_a[17] ^= 0x99;
    pa.ingest_contiguous_pages(&pnos, &pgs_a, 4096).unwrap();
    pb.ingest_contiguous_pages(&pnos, &pgs_b, 4096).unwrap();

    // Rotate session via PageSync::reset(keep_pages = true)
    let mut pcfg2 = pcfg;
    pcfg2.session_id[0] ^= 0x33;
    pa.reset(Some(&pcfg2), true).unwrap();
    pb.reset(Some(&pcfg2), true).unwrap();
    let sk = pb.emit_sketch(0, pb.plan().resolved_max_cells()).unwrap();
    let patch = pa.build_patch(&[&sk], &pnos, &pgs_a).unwrap();
    let pres = pb.apply(&patch, &pnos, &pgs_b).unwrap();
    assert_eq!(pres.healed_count, 1);
    assert_eq!(pres.actions[0].healed_page.as_deref(), Some(&pgs_a[..4096]));
}

#[test]
fn test_round6_adversarial_regressions() {
    use purrfec_ocelot::*;
    let sid = [0x66u8; 16];
    let exp = [0x77u8; 32];

    // 1. PageSync::emit_sketch(0, u32::MAX) must return INVALID_SIZE without 618 GB OOM abort
    let pcfg = PageConfig::new(4096, PageMode::Patch1Rtt, 1, 16, 4, sid, exp);
    let mut ps = PageSync::new(&pcfg).unwrap();
    assert_eq!(
        ps.emit_sketch(0, u32::MAX).unwrap_err().code(),
        purrfec_ocelot_sys::OCELOT_INVALID_SIZE
    );
    assert_eq!(
        ps.emit_sketch(u32::MAX, 1).unwrap_err().code(),
        purrfec_ocelot_sys::OCELOT_INVALID_SIZE
    );
    assert_eq!(
        ps.emit_sketch(0, 0).unwrap_err().code(),
        purrfec_ocelot_sys::OCELOT_INVALID_SIZE
    );

    // 2. KvBatch empty slices (`Some(&[])`) must never pass dangling FFI pointers
    let kcfg = KvConfig::new(8, KvMode::Map, KvValueKind::Varlen, 16, 16, 8, sid, exp);
    let mut ke = KvEncoder::new(&kcfg).unwrap();
    let mut kd = KvDecoder::new(&kcfg).unwrap();
    let empty_batch = KvBatch {
        keys: &[],
        values: Some(&[]),
        value_offsets: Some(&[]),
        value_lengths: Some(&[]),
        multiplicities: Some(&[]),
        count: 0,
        value_stride: 0,
    };
    ke.ingest_batch(&empty_batch).unwrap();
    kd.ingest_local_batch(&empty_batch).unwrap();

    let k1 = [1u8, 0, 0, 0, 0, 0, 0, 0];
    let zero_val_batch = KvBatch {
        keys: &k1,
        values: Some(&[]),
        value_offsets: None,
        value_lengths: Some(&[0]),
        multiplicities: None,
        count: 1,
        value_stride: 0,
    };
    ke.ingest_batch(&zero_val_batch).unwrap();
    let frame = ke.emit_cells(0, ke.plan().resolved_max_cells()).unwrap();
    kd.ingest_frame(&frame).unwrap();
    let prog = kd.poll(u32::MAX).unwrap();
    assert!(prog.is_verified());
    let entries = kd.entries().unwrap();
    assert_eq!(entries.len(), 1);
    assert_eq!(entries[0].value_bytes, 0);
}
