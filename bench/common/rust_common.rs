#![allow(dead_code)]

use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::Path;

pub type KeyBytes = [u8; 32];

#[derive(Clone, Copy, Debug)]
pub struct WorkloadHeader {
    pub format_version: u16,
    pub distribution_id: u8,
    pub key_bytes: u8,
    pub flags: u32,
    pub trial_seed: u64,
    pub count_a: u64,
    pub count_b: u64,
    pub ground_truth_d: u64,
    pub churn_count: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct Record {
    pub timestamp: u64,
    pub key: KeyBytes,
}

#[derive(Clone, Debug)]
pub struct Workload {
    pub header: WorkloadHeader,
    pub sha256_hex: String,
    pub a: Vec<Record>,
    pub b: Vec<Record>,
}

pub struct CliArgs {
    pub workload_path: String,
    pub mode: String,
    pub profile: String,
    pub run_id: String,
    pub output_path: String,
    pub threads: u32,
    pub warmup: u32,
    pub repetitions: u32,
    pub trial: u64,
}

pub fn parse_cli(default_mode: &str) -> Result<CliArgs, String> {
    let args: Vec<String> = env::args().collect();
    let mut cli = CliArgs {
        workload_path: String::new(),
        mode: default_mode.to_string(),
        profile: "custom".to_string(),
        run_id: "phase0-selfcheck".to_string(),
        output_path: "-".to_string(),
        threads: 1,
        warmup: 1,
        repetitions: 1,
        trial: 0,
    };
    let mut i = 1;
    while i < args.len() {
        let flag = args[i].as_str();
        let next = |i: &mut usize, name: &str| -> Result<String, String> {
            *i += 1;
            if *i >= args.len() {
                return Err(format!("missing value for {name}"));
            }
            Ok(args[*i].clone())
        };
        match flag {
            "--workload" => cli.workload_path = next(&mut i, "--workload")?,
            "--mode" => cli.mode = next(&mut i, "--mode")?,
            "--profile" => cli.profile = next(&mut i, "--profile")?,
            "--run-id" => cli.run_id = next(&mut i, "--run-id")?,
            "--output" => cli.output_path = next(&mut i, "--output")?,
            "--transcript" => {
                let _ = next(&mut i, "--transcript")?;
            }
            "--threads" => {
                cli.threads = next(&mut i, "--threads")?
                    .parse()
                    .map_err(|_| "bad --threads")?
            }
            "--warmup" => {
                cli.warmup = next(&mut i, "--warmup")?
                    .parse()
                    .map_err(|_| "bad --warmup")?
            }
            "--repetitions" => {
                cli.repetitions = next(&mut i, "--repetitions")?
                    .parse()
                    .map_err(|_| "bad --repetitions")?
            }
            "--trial" | "--trial-start" => {
                cli.trial = next(&mut i, "--trial")?
                    .parse()
                    .map_err(|_| "bad --trial")?
            }
            "--trial-count" => {
                let _ = next(&mut i, "--trial-count")?;
            }
            _ => return Err(format!("unknown flag: {flag}")),
        }
        i += 1;
    }
    if cli.workload_path.is_empty() {
        return Err("--workload <path> is required".to_string());
    }
    Ok(cli)
}

pub fn dist_name(id: u8) -> &'static str {
    match id {
        1 => "uniform",
        2 => "recent_tail",
        3 => "10_hist_holes",
        4 => "one_sided",
        5 => "bimodal",
        6 => "10_writer_bursts",
        7 => "churn",
        _ => "unknown",
    }
}

// Pure-std FIPS 180-4 SHA-256 (zero crates.io dependencies)
pub fn sha256_hex(data: &[u8]) -> String {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];
    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];
    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut msg = Vec::with_capacity(((data.len() + 9 + 63) / 64) * 64);
    msg.extend_from_slice(data);
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_be_bytes());

    for chunk in msg.chunks_exact(64) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes(chunk[i * 4..i * 4 + 4].try_into().unwrap());
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }
    let mut out = String::with_capacity(64);
    for word in h {
        out.push_str(&format!("{word:08x}"));
    }
    out
}

pub fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
    z ^ (z >> 31)
}

pub fn siphash24(data: &[u8], k0: u64, k1: u64) -> u64 {
    let mut v0 = 0x736f6d6570736575u64 ^ k0;
    let mut v1 = 0x646f72616e646f6du64 ^ k1;
    let mut v2 = 0x6c7967656e657261u64 ^ k0;
    let mut v3 = 0x7465646279746573u64 ^ k1;
    let round = |v0: &mut u64, v1: &mut u64, v2: &mut u64, v3: &mut u64| {
        *v0 = v0.wrapping_add(*v1);
        *v1 = v1.rotate_left(13) ^ *v0;
        *v0 = v0.rotate_left(32);
        *v2 = v2.wrapping_add(*v3);
        *v3 = v3.rotate_left(16) ^ *v2;
        *v0 = v0.wrapping_add(*v3);
        *v3 = v3.rotate_left(21) ^ *v0;
        *v2 = v2.wrapping_add(*v1);
        *v1 = v1.rotate_left(17) ^ *v2;
        *v2 = v2.rotate_left(32);
    };
    let blocks = data.len() / 8;
    for i in 0..blocks {
        let m = u64::from_le_bytes(data[i * 8..i * 8 + 8].try_into().unwrap());
        v3 ^= m;
        round(&mut v0, &mut v1, &mut v2, &mut v3);
        round(&mut v0, &mut v1, &mut v2, &mut v3);
        v0 ^= m;
    }
    let mut b = ((data.len() & 0xff) as u64) << 56;
    let tail = &data[blocks * 8..];
    for (idx, &byte) in tail.iter().enumerate() {
        b |= (byte as u64) << (8 * idx);
    }
    v3 ^= b;
    round(&mut v0, &mut v1, &mut v2, &mut v3);
    round(&mut v0, &mut v1, &mut v2, &mut v3);
    v0 ^= b;
    v2 ^= 0xff;
    for _ in 0..4 {
        round(&mut v0, &mut v1, &mut v2, &mut v3);
    }
    v0 ^ v1 ^ v2 ^ v3
}

pub fn read_workload(path: &str) -> Result<Workload, String> {
    let raw = fs::read(Path::new(path)).map_err(|e| format!("read {path}: {e}"))?;
    if raw.len() < 64 || &raw[..8] != b"OCELOT01" {
        return Err(format!("invalid OCELOT01 workload: {path}"));
    }
    let sha = sha256_hex(&raw);
    let header = WorkloadHeader {
        format_version: u16::from_le_bytes(raw[8..10].try_into().unwrap()),
        distribution_id: raw[10],
        key_bytes: raw[11],
        flags: u32::from_le_bytes(raw[12..16].try_into().unwrap()),
        trial_seed: u64::from_le_bytes(raw[16..24].try_into().unwrap()),
        count_a: u64::from_le_bytes(raw[24..32].try_into().unwrap()),
        count_b: u64::from_le_bytes(raw[32..40].try_into().unwrap()),
        ground_truth_d: u64::from_le_bytes(raw[40..48].try_into().unwrap()),
        churn_count: u64::from_le_bytes(raw[48..56].try_into().unwrap()),
    };
    let kb = header.key_bytes as usize;
    let mut off = 64usize;
    let mut a = Vec::with_capacity(header.count_a as usize);
    for _ in 0..header.count_a {
        let ts = u64::from_le_bytes(raw[off..off + 8].try_into().unwrap());
        off += 8;
        let mut key = [0u8; 32];
        key[..kb].copy_from_slice(&raw[off..off + kb]);
        off += kb;
        a.push(Record { timestamp: ts, key });
    }
    let mut b = Vec::with_capacity(header.count_b as usize);
    for _ in 0..header.count_b {
        let ts = u64::from_le_bytes(raw[off..off + 8].try_into().unwrap());
        off += 8;
        let mut key = [0u8; 32];
        key[..kb].copy_from_slice(&raw[off..off + kb]);
        off += kb;
        b.push(Record { timestamp: ts, key });
    }
    Ok(Workload {
        header,
        sha256_hex: sha,
        a,
        b,
    })
}

pub fn compute_truth(w: &Workload) -> (Vec<KeyBytes>, Vec<KeyBytes>) {
    let kb = w.header.key_bytes as usize;
    let mut ka: Vec<KeyBytes> = w.a.iter().map(|r| r.key).collect();
    let mut kbs: Vec<KeyBytes> = w.b.iter().map(|r| r.key).collect();
    ka.sort_unstable_by(|x, y| x[..kb].cmp(&y[..kb]));
    kbs.sort_unstable_by(|x, y| x[..kb].cmp(&y[..kb]));
    let (mut a_only, mut b_only) = (Vec::new(), Vec::new());
    let (mut i, mut j) = (0usize, 0usize);
    while i < ka.len() && j < kbs.len() {
        match ka[i][..kb].cmp(&kbs[j][..kb]) {
            std::cmp::Ordering::Less => {
                a_only.push(ka[i]);
                i += 1;
            }
            std::cmp::Ordering::Greater => {
                b_only.push(kbs[j]);
                j += 1;
            }
            std::cmp::Ordering::Equal => {
                i += 1;
                j += 1;
            }
        }
    }
    a_only.extend_from_slice(&ka[i..]);
    b_only.extend_from_slice(&kbs[j..]);
    (a_only, b_only)
}

pub fn equal_key_lists(mut got: Vec<KeyBytes>, want: &[KeyBytes], kb: usize) -> bool {
    got.sort_unstable_by(|x, y| x[..kb].cmp(&y[..kb]));
    got.dedup_by(|x, y| x[..kb] == y[..kb]);
    if got.len() != want.len() {
        return false;
    }
    got.iter().zip(want.iter()).all(|(x, y)| x[..kb] == y[..kb])
}

pub fn peak_rss_bytes() -> u64 {
    if let Ok(status) = fs::read_to_string("/proc/self/status") {
        for line in status.lines() {
            if let Some(rest) = line.strip_prefix("VmHWM:") {
                if let Some(tok) = rest.split_whitespace().next() {
                    if let Ok(kb) = tok.parse::<u64>() {
                        return kb * 1024;
                    }
                }
            }
        }
    }
    0
}

pub fn hostname() -> String {
    fs::read_to_string("/etc/hostname")
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|_| "unknown".to_string())
}

pub struct JsonlRecord {
    pub run_id: String,
    pub implementation: String,
    pub revision: String,
    pub mode: String,
    pub profile: String,
    pub host: String,
    pub threads: u32,
    pub trial: u64,
    pub repetition: u32,
    pub seed: u64,
    pub workload_sha256: String,
    pub distribution: String,
    pub n_a: u64,
    pub n_b: u64,
    pub d: u64,
    pub key_bytes: u32,
    pub short_id_bits: u32,
    pub build_a_ns: u64,
    pub build_b_ns: u64,
    pub encode_ns: u64,
    pub serialize_ns: u64,
    pub deserialize_ns: u64,
    pub decode_ns: u64,
    pub verify_ns: u64,
    pub insert_ns: Option<u64>,
    pub delete_ns: Option<u64>,
    pub insert_count: u64,
    pub delete_count: u64,
    pub cells_generated: u64,
    pub cell_updates: u64,
    pub cells_transmitted: u64,
    pub cells_consumed: u64,
    pub bytes_a_to_b: u64,
    pub bytes_b_to_a: u64,
    pub application_bytes: u64,
    pub round_trips: u64,
    pub extensions: u64,
    pub fallbacks: u64,
    pub peak_rss_bytes: u64,
    pub status: String,
    pub verification: String,
}

fn json_esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    out.push('"');
    out
}

impl JsonlRecord {
    pub fn to_json_line(&self) -> String {
        let opt = |v: Option<u64>| match v {
            Some(x) => x.to_string(),
            None => "null".to_string(),
        };
        let arch = if cfg!(target_arch = "x86_64") {
            "x86_64"
        } else if cfg!(target_arch = "aarch64") {
            "aarch64"
        } else {
            "unknown"
        };
        format!(
            concat!(
                "{{\"schema\":1,\"run_id\":{},\"implementation\":{},\"revision\":{},\"mode\":{},",
                "\"profile\":{},\"host\":{},\"architecture\":{},\"threads\":{},\"trial\":{},",
                "\"repetition\":{},\"seed_hex\":\"0x{:016x}\",\"workload_sha256\":{},",
                "\"distribution\":{},\"n_a\":{},\"n_b\":{},\"d\":{},\"key_bytes\":{},",
                "\"short_id_bits\":{},\"build_a_ns\":{},\"build_b_ns\":{},\"encode_ns\":{},",
                "\"serialize_ns\":{},\"deserialize_ns\":{},\"decode_ns\":{},\"verify_ns\":{},",
                "\"insert_ns\":{},\"delete_ns\":{},\"insert_count\":{},\"delete_count\":{},",
                "\"cells_generated\":{},\"cell_updates\":{},\"cells_transmitted\":{},",
                "\"cells_consumed\":{},\"bytes_a_to_b\":{},\"bytes_b_to_a\":{},",
                "\"application_bytes\":{},\"round_trips\":{},\"extensions\":{},\"fallbacks\":{},",
                "\"peak_rss_bytes\":{},\"allocator_peak_bytes\":null,\"hot_allocations\":null,",
                "\"status\":{},\"verification\":{},\"transcript_id\":null}}"
            ),
            json_esc(&self.run_id),
            json_esc(&self.implementation),
            json_esc(&self.revision),
            json_esc(&self.mode),
            json_esc(&self.profile),
            json_esc(&self.host),
            json_esc(arch),
            self.threads,
            self.trial,
            self.repetition,
            self.seed,
            json_esc(&self.workload_sha256),
            json_esc(&self.distribution),
            self.n_a,
            self.n_b,
            self.d,
            self.key_bytes,
            self.short_id_bits,
            self.build_a_ns,
            self.build_b_ns,
            self.encode_ns,
            self.serialize_ns,
            self.deserialize_ns,
            self.decode_ns,
            self.verify_ns,
            opt(self.insert_ns),
            opt(self.delete_ns),
            self.insert_count,
            self.delete_count,
            self.cells_generated,
            self.cell_updates,
            self.cells_transmitted,
            self.cells_consumed,
            self.bytes_a_to_b,
            self.bytes_b_to_a,
            self.application_bytes,
            self.round_trips,
            self.extensions,
            self.fallbacks,
            self.peak_rss_bytes,
            json_esc(&self.status),
            json_esc(&self.verification),
        )
    }
}

pub fn emit_jsonl(output_path: &str, recs: &[JsonlRecord]) -> Result<(), String> {
    if output_path == "-" || output_path.is_empty() {
        for r in recs {
            println!("{}", r.to_json_line());
        }
        return Ok(());
    }
    let mut f = OpenOptions::new()
        .create(true)
        .append(true)
        .open(output_path)
        .map_err(|e| format!("open {output_path}: {e}"))?;
    for r in recs {
        writeln!(f, "{}", r.to_json_line()).map_err(|e| format!("write {output_path}: {e}"))?;
    }
    Ok(())
}
