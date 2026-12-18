# Ocelot — Apple Silicon (`arm/macbook`) Optimization Report & Next-Swarm Handoff

Base commit: `c88024b` (`main`)
Code commit on `arm/macbook`: `342275b` (`Optimize Apple Silicon kernels and fix Darwin ARM64 ISA isolation & audit gates`)

---

## 1. Tested Hardware, Toolchain & Verified Runtime SIMD Dispatch

### 1.1 Dual-Machine Apple Silicon Testbed

| Property | Local Machine (Apple M5 Max) | Remote Machine `scenefit` (Apple M4 Max) |
|---|---|---|
| Model | MacBook Pro (`Mac17,6`) | Mac Studio (`Mac16,9`) |
| SoC & Cores | **Apple M5 Max** — 18 cores (6 Super + 12 Performance, 18 logical) | **Apple M4 Max** — 16 cores (12 Performance + 4 Efficiency, 16 logical) |
| Memory & Cache Line | 128 GB unified RAM, **128 B** coherence line | 64 GB unified RAM, **128 B** coherence line (P-core 192 KB L1I / 128 KB L1D / 16 MB L2; E-core 128 KB L1I / 64 KB L1D / 4 MB L2) |
| OS & Kernel | macOS 27.2.1 (`26B131`), `Darwin 27.2.0 RELEASE_ARM64_T6050 arm64` | macOS 26.5.2 (`25F84`), `Darwin 25.5.0 RELEASE_ARM64_T6041 arm64` |
| C/C++ Compiler | Apple `clang`/`clang++` 21.0.0 (`clang-2100.1.1.101`, Xcode SDK 26.5) | Apple `clang`/`clang++` 21.0.0 (`clang-2100.1.1.101`, Xcode 26.6) |
| Build & Crypto | CMake 4.2.3, Ninja 1.13.2, Homebrew `openssl@3` | CMake 4.5.1, Ninja 1.13.2, Homebrew `openssl@3` (3.5.10) |
| Bindings Tested | Rust 1.95.0, Go 1.27.1 (`darwin/arm64`), Python 3.12.9 | C/C++ core, Mach-O gates & Python 3.11.15 |

### 1.2 Darwin `sysctlbyname` Feature Matrix & Active Ocelot Backend

| Feature / Query | M5 Max | M4 Max | Notes for Darwin Dispatchers |
|---|---:|---:|---|
| `hw.optional.arm.AdvSIMD` | `1` | `1` | Canonical ARM64 AdvSIMD key on macOS 26/27 |
| `hw.optional.neon` | `1` | `1` | Legacy Darwin NEON alias (present) |
| `hw.optional.AdvSIMD` | *(absent)* | *(absent)* | Unqualified key does **not** exist on macOS 26/27 — never rely on it alone |
| `hw.optional.arm.FEAT_PMULL` | `1` | `1` | Carryless `PMULL`/`PMULL2` ($`\mathbb{F}_{2^{64}}`$ `0x1B` kernels) |
| `hw.optional.arm.FEAT_AES` | `1` | `1` | Hardware `AESE`/`AESMC` (`AES-128-MMO` PRF 1) |
| `hw.optional.arm.FEAT_SHA3` | `1` | `1` | `EOR3`, `RAX1`, `XAR`, `BCAX` available for future gated TU |
| `hw.optional.arm.FEAT_CRC32` | `1` | `1` | Hardware CRC32 |
| `hw.optional.arm.FEAT_DotProd` / `FEAT_I8MM` | `1` / `1` | `1` / `1` | Int8 dot-product & matrix multiply |
| `hw.optional.arm.FEAT_LSE` / `FEAT_LSE2` | `1` / `1` | `1` / `1` | 128-bit atomic loads/stores & LSE atomics |
| `hw.optional.arm.FEAT_SME` / `FEAT_SME2` | `1` / `1` | `1` / `1` | `sme_max_svl_b = 64` (512-bit SVL); M5 Max also has `FEAT_SME2p1 = 1` |
| `ocelot_active_isa(OCELOT_ISA_AUTO)` | **`8` (`NEON_PMULL`)** | **`8` (`NEON_PMULL`)** | Selects accelerated `NEON_PMULL` + hardware `AES` kernel table (**zero scalar or baseline fallback**) |

- **Negative `sysctlbyname` mock verification (both machines):** Injecting query failure, neither feature, `FEAT_PMULL`-only, or `FEAT_AES`-only cleanly falls back to `NEON_V80` (`7`) under `AUTO` and rejects forced `NEON_PMULL`; enabling both selects `NEON_PMULL` (`8`).
- **Cross-ISA golden-vector & wire parity:** Forced `SCALAR` (`1`), `NEON_V80` (`7`), and `NEON_PMULL` (`8`) pass all 9 kernel-slot KATs (`test_simd_kats`) and produce bit-identical serialized wire digests across `336` deterministic `1T`/`4T` profile/key-size/PRF/schedule configurations (`1,008` baseline comparisons, **`0` mismatches**).

---

## 2. Summary of Commit 1 (`342275b`) Fixes, Optimizations & Verification Status

### 2.1 Code, Build & Tooling Improvements Landed in Commit 1

1. **Critical Darwin AppleClang ISA Isolation Fix (`CMakeLists.txt`, `bindings/go/build_native.sh`, `bindings/python/setup.py`, `bindings/rust/ocelot-sys/build.rs`):**
   - AppleClang on arm64 macOS inherits host Apple CPU features even when per-TU `-march=armv8-a+...` flags are supplied, leaking `XAR` (`FEAT_SHA3`) and `LDADD`/`LDAPR` (`FEAT_LSE`) into baseline `ARMv8.0-A` TUs.
   - Prepending `-mcpu=generic -mtune=apple-m1` ahead of per-object ISA flags enforces strict `ARMv8.0-A` instruction isolation across all baseline/scalar/NEONv8.0 objects while preserving Apple Silicon scheduling and confining `AESE`/`AESMC`/`PMULL64` strictly to `ocelot_kernels_neon_pmull.cpp`.
2. **8-Key Interleaved `PMULL` PinSketch Syndrome Accumulation (`src/kernels/ocelot_kernels_neon_pmull.cpp`):**
   - `neon_pmull_gf64_pinsketch_accum_d32` now interleaves four independent 2-lane odd-power `vmull_p64` chains (processing 8 keys per outer iteration) and folds XOR reductions per syndrome, saturating Apple Silicon's multi-pipe carryless multipliers (**2.35× faster** on M5 Max, **2.34× faster** on M4 Max).
3. **Exact 64-Bit Prefix Fastpath for Q24 Skip Sampler + Disjoint Buffer Aliasing (`src/internal/ocelot_q24_tables.hpp`, `src/kernels/ocelot_generic_ingest_impl.hpp`, `src/core/ocelot_peel_decoder.cpp`, `tests/test_scalar_core.cpp`):**
   - Added `next_cell_q24_small` on 64-bit ARM for the dominant prefix $`\text{idx} \lt 32768`$ and $`\text{clz} \lt 16`$, where the scaled product fits without overflow in native `uint64_t` while folding the next-index offset identically to the full 128-bit fixed-point rounding path.
   - Annotated `__restrict` on `io_cells` in direct scatter (provably disjoint from private stack staging buffers) and verified bit-exact parity across all 110,592 `(schedule, e < 16, m < 256)` boundary cases.
4. **Certified 64-Bit Upper-Bound Fastpath for Exact HARMONIC Sampling (`src/core/ocelot_sampler.hpp`, `tests/test_scalar_core.cpp`):**
   - Derives a 64-bit integer quotient upper bound from the high 32-bit word of the PRNG state and certifies the candidate with an exact full-width 128-bit multiplication check (falling back to full 128-bit division only on uncertified boundary cases). Preserves exact integer telescoping wire decisions (**+22–29% faster** HARMONIC walk).
5. **NEON Shift-Insert + Scalar-Interleaved SipHash-2-4-128 Schedule (`src/kernels/ocelot_kernels_neon_pmull.cpp`):**
   - Uses `vsliq_n_u64`/`vshrq_n_u64` (`vsriq_n_u64`) rotations on two independent NEON lanes interleaved with an integer-register stream across Apple Silicon's parallel SIMD and scalar ALU pipes, recovering the cost of stripping illegal `XAR` instructions and delivering **+8.7% to +19.2%** net SipHash sender build gains.
6. **Native ARM64 Mach-O & Darwin LLVM IR Gate Support (`scripts/audit_isa.py`, `scripts/verify_perf_gates.py`):**
   - Extended `audit_isa.py` to support ARM64 Mach-O objects, static archives, `.dylib` export verification (`31` C99 exports), symbol-tier disassembly of linked Mach-O binaries, and zero-argument default invocation while preserving Linux ELF checks.
   - Extended `verify_perf_gates.py --check-source` to parse Darwin Clang's lowered LLVM IR / debug metadata, Darwin Itanium mangling of `uint64_t`/`size_t`, and ARM64 floating-point instruction detection (**zero performance floors loosened and zero benchmark grid rows removed**).
7. **Binding Portability & Rebuild Hygiene (`bindings/python/tests/test_ocelot.py`, `bindings/rust/ocelot-sys/build.rs`):**
   - Fixed Linux/x86-only symbol and disassembly assumptions in Python's test suite for Darwin Mach-O/ARM64, and added `cargo:rerun-if-changed` on prebuilt static archives in `ocelot-sys/build.rs` so replacing `build/libocelot.a` reliably triggers Rust crate relinking.

### 2.2 Verification Matrix Summary

| Gate / Suite | Apple M5 Max | `scenefit` Apple M4 Max | Details |
|---|---|---|---|
| Release Ninja build (`-j4`, static + `.dylib`, PGO OFF) | **PASS** | **PASS** | `-fno-exceptions -fno-rtti -fno-lto` verified |
| `ctest --test-dir build --output-on-failure -j4` | **5/5 PASS** (`4.59 s`) | **5/5 PASS** (`4.85 s`) | `test_c99_abi`, `reconcile_demo`, `test_scalar_core`, `test_simd_kats`, `test_adversarial_fuzz` |
| Standalone `1,000,000`-trial adversarial fuzz | **PASS** | **PASS** | `380,714` exact reconciliations, `619,286` safe rejects, **`0` false reconciliations**, **`0` hot allocations** |
| `scripts/audit_isa.py --hooks-off --require-shared --check-linked-elfs` | **PASS** | **PASS** | `9` objects + `5` linked Mach-Os; `0` ISA leaks, `0` Q spills, stack $`\le 12288`$ B, exact `31` C99 exports, `0` FP insns |
| `scripts/verify_perf_gates.py --check-source . --build-dir build` | **PASS** | **PASS** | All `31` ABI roots, `14` algorithms, `9` indirect kernel slots & getters reachable; `206/206` `--self-test` PASS |
| Rust (`bindings/rust`), Go (`bindings/go`), Python (`bindings/python`) | **PASS** | *(tested on M5)* | Rust `8/8` (incl. 0-alloc test), Go `-race` + `cgocheck=2` + `go vet`, Python `41/41` + disassembly audit of all 27 binding `.o` files |

---

## 3. Before vs. After Locked Benchmarks (M5 Max & `scenefit` M4 Max)

### 3.1 Methodology
- Every benchmark run acquired the host-wide `/tmp/purrfec_bench.lock` `flock` mutex (`<= 2 min` per hold) using `ocelot-bench-ocelot` with deterministic uniform workloads (`trial 0`, `2` warmups/process).
- Alternating 6-process order (`base1, after1, after2, base2, base3, after3`) yielding `93` timed samples/version at $`N = 4096`$, `33` at $`N = 100000`$, and `21` at $`N = 1000000`$.
- Speedup is $`100 \times (t_{\text{before}} / t_{\text{after}} - 1)`$. `4T` parallelizes sender sketch construction while the benchmark adapter builds the receiver sketch on `1T`.
- **Wire bytes, transmitted cells, extensions, and round trips are bit-for-bit identical before and after** (`0` hot allocations, `0` fallbacks). At $`N = 10^6, d = 10^3`$ (`8 B` keys): `PAIR3` wire cost is `14.824 B/diff` (AES) / `15.176 B/diff` (SipHash) vs `16.0 B/diff` cap; `SINGLETON+S3` is `18.864 B/diff` (AES) / `18.192 B/diff` (SipHash) vs `22.5 B/diff` cap.

### 3.2 Local Apple M5 Max (`15/15` Configurations Improved)

| ID | N | d | Key | Mode | T | Wire B/diff | Sender ms (Before → After) | Sender Mkeys/s | Sender Gain | Receiver ms (1T) | Decode ms | Total ms (Before → After) | Total Gain |
|---:|---:|---:|---:|:---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 0 | 4,096 | 16 | 4 B | `pair3_pkt0_sip` | 1 | 40.000 | `0.377 → 0.219` | `10.88 → 18.72` | **+72.1%** | `0.414 → 0.257` | `0.041 → 0.039` | `0.833 → 0.517` | **+61.2%** |
| 1 | 4,096 | 32 | 8 B | `pair3_pkt0_aes` | 1 | 20.000 | `0.338 → 0.187` | `12.13 → 21.95` | **+80.9%** | `0.371 → 0.222` | `0.099 → 0.095` | `0.810 → 0.503` | **+60.9%** |
| 2 | 100k | 100 | 16 B | `singleton_s3_sip` | 1 | 40.560 | `6.793 → 5.971` | `14.72 → 16.75` | **+13.8%** | `6.720 → 5.984` | `0.033 → 0.032` | `13.576 → 11.985` | **+13.3%** |
| 3 | 100k | 100 | 32 B | `pair3_aes` | 4 | 56.400 | `2.010 → 1.321` | `49.74 → 75.68` | **+52.1%** | `6.220 → 5.098` | `0.051 → 0.041` | `8.249 → 6.517` | **+26.6%** |
| 4 | 100k | 1k | 8 B | `pair3_harmonic_aes` | 1 | 15.880 | `23.460 → 18.139` | `4.26 → 5.51` | **+29.3%** | `23.062 → 18.159` | `0.506 → 0.452` | `47.236 → 36.723` | **+28.6%** |
| 5 | 100k | 10k | 8 B | `pair3_aes` | 1 | 13.768 | `9.606 → 7.845` | `10.41 → 12.75` | **+22.4%** | `9.692 → 7.907` | `3.982 → 3.704` | `23.354 → 19.538` | **+19.5%** |
| 6 | 100k | 10k | 32 B | `singleton_s3_sip` | 4 | 53.735 | `12.217 → 10.909` | `8.19 → 9.17` | **+12.0%** | `41.994 → 39.859` | `4.305 → 4.202` | `59.069 → 55.259` | **+6.9%** |
| **7** | **1M** | **1k** | **8 B** | **`pair3_aes`** | **1** | **14.824** | **`43.423 → 37.838`** | **`23.03 → 26.43`** | **+14.8%** | `43.542 → 37.829` | `0.308 → 0.299` | **`87.220 → 75.547`** | **+15.5%** |
| **8** | **1M** | **1k** | **8 B** | **`pair3_aes`** | **4** | **14.824** | **`11.688 → 10.326`** | **`85.56 → 96.84`** | **+13.2%** | `45.842 → 40.185` | `0.319 → 0.309` | **`58.092 → 50.762`** | **+14.4%** |
| 9 | 1M | 1k | 8 B | `singleton_s3_aes` | 1 | 18.864 | `44.758 → 37.692` | `22.34 → 26.53` | **+18.7%** | `45.305 → 38.041` | `0.176 → 0.167` | `91.913 → 76.012` | **+20.9%** |
| 10 | 1M | 1k | 8 B | `singleton_s3_aes` | 4 | 18.864 | `12.160 → 10.193` | `82.24 → 98.11` | **+19.3%** | `46.916 → 39.577` | `0.181 → 0.172` | `58.995 → 50.024` | **+17.9%** |
| 11 | 1M | 1k | 8 B | `pair3_sip` | 1 | 15.176 | `56.543 → 50.682` | `17.69 → 19.73` | **+11.6%** | `57.048 → 50.455` | `0.322 → 0.320` | `114.519 → 102.174` | **+12.1%** |
| 12 | 1M | 1k | 8 B | `pair3_sip` | 4 | 15.176 | `15.067 → 13.868` | `66.37 → 72.11` | **+8.7%** | `59.844 → 53.020` | `0.330 → 0.327` | `75.674 → 67.743` | **+11.7%** |
| 13 | 1M | 1k | 8 B | `singleton_s3_sip` | 1 | 18.192 | `57.167 → 50.467` | `17.49 → 19.82` | **+13.3%** | `57.842 → 50.828` | `0.204 → 0.198` | `115.151 → 101.506` | **+13.4%** |
| 14 | 1M | 1k | 8 B | `singleton_s3_sip` | 4 | 18.192 | `15.742 → 13.580` | `63.52 → 73.64` | **+15.9%** | `60.510 → 53.031` | `0.209 → 0.203` | `76.396 → 66.596` | **+14.7%** |

### 3.3 Remote `scenefit` Apple M4 Max (`15/15` Configurations Improved)

| ID | N | d | Key | Mode | T | Wire B/diff | Sender ms (Before → After) | Sender Mkeys/s | Sender Gain | Receiver ms (1T) | Decode ms | Total ms (Before → After) | Total Gain |
|---:|---:|---:|---:|:---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 0 | 4,096 | 16 | 4 B | `pair3_pkt0_sip` | 1 | 40.000 | `0.351 → 0.231` | `11.66 → 17.74` | **+52.1%** | `0.392 → 0.273` | `0.038 → 0.042` | `0.781 → 0.544` | **+43.6%** |
| 1 | 4,096 | 32 | 8 B | `pair3_pkt0_aes` | 1 | 20.000 | `0.315 → 0.189` | `13.01 → 21.65` | **+66.4%** | `0.348 → 0.230` | `0.092 → 0.101` | `0.758 → 0.520` | **+45.9%** |
| 2 | 100k | 100 | 16 B | `singleton_s3_sip` | 1 | 40.560 | `6.624 → 6.108` | `15.10 → 16.37` | **+8.4%** | `6.653 → 6.161` | `0.022 → 0.025` | `13.298 → 12.295` | **+8.2%** |
| 3 | 100k | 100 | 32 B | `pair3_aes` | 4 | 56.400 | `1.568 → 1.366` | `63.80 → 73.18` | **+14.7%** | `6.277 → 5.447` | `0.033 → 0.033` | `7.875 → 6.857` | **+14.8%** |
| 4 | 100k | 1k | 8 B | `pair3_harmonic_aes` | 1 | 15.880 | `21.880 → 18.074` | `4.57 → 5.53` | **+21.1%** | `21.864 → 18.003` | `0.479 → 0.447` | `44.156 → 36.513` | **+20.9%** |
| 5 | 100k | 10k | 8 B | `pair3_aes` | 1 | 13.768 | `9.435 → 8.145` | `10.60 → 12.28` | **+15.8%** | `9.556 → 8.272` | `3.785 → 3.716` | `22.818 → 20.192` | **+13.0%** |
| 6 | 100k | 10k | 32 B | `singleton_s3_sip` | 4 | 53.735 | `10.903 → 10.561` | `9.17 → 9.47` | **+3.2%** | `42.887 → 41.462` | `4.443 → 4.422` | `58.557 → 56.622` | **+3.4%** |
| **7** | **1M** | **1k** | **8 B** | **`pair3_aes`** | **1** | **14.824** | **`45.515 → 38.854`** | **`21.97 → 25.74`** | **+17.1%** | `45.269 → 38.994` | `0.300 → 0.298` | **`90.636 → 77.956`** | **+16.3%** |
| **8** | **1M** | **1k** | **8 B** | **`pair3_aes`** | **4** | **14.824** | **`12.099 → 10.269`** | **`82.65 → 97.38`** | **+17.8%** | `48.402 → 41.269` | `0.308 → 0.298` | **`60.777 → 51.810`** | **+17.3%** |
| 9 | 1M | 1k | 8 B | `singleton_s3_aes` | 1 | 18.864 | `47.117 → 38.137` | `21.22 → 26.22` | **+23.5%** | `46.650 → 38.474` | `0.170 → 0.167` | `93.873 → 76.648` | **+22.5%** |
| 10 | 1M | 1k | 8 B | `singleton_s3_aes` | 4 | 18.864 | `12.385 → 10.138` | `80.74 → 98.63` | **+22.2%** | `49.587 → 40.740` | `0.167 → 0.160` | `62.150 → 51.047` | **+21.8%** |
| 11 | 1M | 1k | 8 B | `pair3_sip` | 1 | 15.176 | `59.578 → 51.176` | `16.78 → 19.54` | **+16.4%** | `60.507 → 51.501` | `0.326 → 0.315` | `120.545 → 102.839` | **+17.2%** |
| 12 | 1M | 1k | 8 B | `pair3_sip` | 4 | 15.176 | `15.767 → 13.849` | `63.42 → 72.21` | **+13.8%** | `63.564 → 55.682` | `0.323 → 0.317` | `79.697 → 69.855` | **+14.1%** |
| 13 | 1M | 1k | 8 B | `singleton_s3_sip` | 1 | 18.192 | `60.497 → 50.748` | `16.53 → 19.71` | **+19.2%** | `60.606 → 51.024` | `0.202 → 0.193` | `121.335 → 101.867` | **+19.1%** |
| 14 | 1M | 1k | 8 B | `singleton_s3_sip` | 4 | 18.192 | `15.983 → 13.740` | `62.57 → 72.78` | **+16.3%** | `63.393 → 55.351` | `0.197 → 0.203` | `79.589 → 69.299` | **+14.8%** |

### 3.4 Isolated Kernel Microbenchmarks & Extended Packet-0 Warmup Check

| Kernel / Check | M5 Max (Before → After) | M5 Speedup | M4 Max (Before → After) | M4 Speedup |
|---|---:|---:|---:|---:|
| PinSketch odd-syndrome accumulation (`ns/key`) | `37.739 → 16.060` | **2.35×** | `37.026 → 15.811` | **2.34×** |
| HARMONIC skip walk (`ns/key`) | `215.800 → 167.339` | **1.29×** | `201.984 → 153.757` | **1.31×** |
| PAIR3 AES direct ingest (`ns/key`) | `42.571 → 37.030` | **1.15×** | `43.881 → 37.587` | **1.17×** |
| SipHash-2-4-128 + VTC (`ns/key`, now ISA-clean) | `15.001 → 14.928` | `1.00×` | `14.785 → 14.862` | `0.99×` |
| AES-128-MMO + VTC (`ns/key`, untouched) | `2.288 → 2.292` | `1.00×` | `2.325 → 2.357` | `0.99×` |
| $`\mathbb{F}_{2^{64}}`$ cube (`ns/key`, untouched) | `0.754 → 0.750` | `1.00×` | `0.811 → 0.810` | `1.00×` |
| Extended 362-sample `pair3_pkt0_sip` decode (`µs`) | `40.042 → 41.604` | *(noise)* | `42.375 → 42.042` | `1.01×` |
| Extended 362-sample `pair3_pkt0_aes` decode (`µs`) | `98.834 → 97.417` | `1.01×` | `102.583 → 100.750` | `1.02×` |

---

## 4. Candidates Tested & Reverted / Excluded (Dead Ends to Avoid)

1. **Enforcing `-mcpu=generic` ISA isolation *without* rescheduling SipHash — REJECTED:**
   - Stripping AppleClang's leaked `FEAT_SHA3` (`XAR`) instructions without rescheduling NEON/scalar SipHash regressed SipHash build throughput noticeably. Only pair strict ARMv8.0/PMULL isolation with the interleaved NEON shift-insert + scalar stream schedule (or a dedicated runtime-gated `FEAT_SHA3` TU).
2. **Wider SipHash loop unrolling beyond `2 NEON + 1 scalar` — REVERTED:**
   - Tested on both M5 Max and M4 Max; extra unrolling increased register pressure without improving end-to-end build medians.
3. **Removing existing compiler barriers in kernel loops — REVERTED:**
   - Allowing AppleClang to over-schedule across barrier boundaries degraded instruction scheduling and regressed throughput on A/B runs.
4. **Expanded precomputed Q24 product tables — REVERTED:**
   - Enlarging the Q24 lookup table increased L1D cache pressure against the `512`-cell radix-slab buffers and failed to beat the arithmetic 64-bit `next_cell_q24_small` fastpath (`idx < 32768`, `clz < 16`).
5. **Unconditionally enabling `+sha3` (`EOR3`/`XAR`/`RAX1`) inside `ocelot_kernels_neon_pmull.cpp` — EXCLUDED:**
   - `NEON_PMULL` (`ISA 8`) only gates on `FEAT_PMULL && FEAT_AES`; ARMv8.0/v8.1 CPUs with Crypto (`PMULL`+`AES`) but without ARMv8.2 `FEAT_SHA3` (e.g., Cortex-A53/A57/A72/Graviton2) would `SIGILL`. `FEAT_SHA3` must live in its own runtime-gated TU.
6. **Blanket `alignas(128)` replacement on public arena structures — EXCLUDED:**
   - `include/ocelot.h` freezes a 64-byte caller workspace alignment contract, and the MT worker descriptor already occupies `384 B` (`3 × 128 B` Apple cache lines) with a single completion exchange per worker batch. Any 128 B alignment optimization must use internal front-padding inside the existing workspace budget rather than raising caller alignment requirements.

---

## 5. Prioritized Algorithmic & Apple Silicon Roadmap for the Next Swarm

### Priority 1 — Parallel Receiver Sketch Construction (`MT` Decode / Reconcile Path)
- **Bottleneck:** At $`N = 10^6, d = 10^3`$ (`PAIR3 AES 4T`), sender sketch build is now **`10.33 ms`** (M5) / **`10.27 ms`** (M4), while single-threaded receiver sketch build takes **`40.19 ms`** (M5) / **`41.27 ms`** (M4) — **`~79%` of total end-to-end reconciliation time** (`50.76 ms` / `51.81 ms`).
- **Actionable design:** Partition receiver key ingestion across worker-private `512`-cell radix-slab sketches (mirroring the lock-free `MT` sender builder) and perform deterministic tree reduction over cells (XOR on key/GF sums, modular odd-forced checksum combine, and wrapping $`\mathbb{Z}/2^{128}\mathbb{Z}`$ addition on Verify-Then-Commit accumulators) before subtracting the sender sketch. Must honor the frozen `31`-symbol ABI, caller-supplied workspace bounds, and zero-mutation-on-failure VTC semantics.

### Priority 2 — Runtime-Gated `ARM64_SHA3` (`+crypto+sha3`) Kernel Translation Unit
- **Opportunity:** Both M4 Max and M5 Max expose `hw.optional.arm.FEAT_SHA3 = 1` (and Linux exposes `HWCAP_SHA3`). AppleClang's accidental `XAR` emission proved that hardware rotate-XOR fusion measurably accelerates SipHash-2-4-128.
- **Actionable design:** Add an isolated `src/kernels/ocelot_kernels_neon_sha3.cpp` compiled with `-mcpu=generic -mtune=apple-m1 -march=armv8.2-a+crypto+sha3` and dispatched internally when `FEAT_PMULL && FEAT_AES && FEAT_SHA3` are all verified at runtime (preserving the public `OCELOT_ISA_*` enum values or sub-dispatching behind `NEON_PMULL`):
  - Use `vxarq_u64` (`XAR`) and `vrax1q_u64` (`RAX1`) in 4-way/8-way vectorized SipHash-2-4-128 (`PRF 0`).
  - Use `veor3q_u64` (`EOR3`) to collapse 3-way XOR chains in `PAIR3` cell updates, `PinSketch` odd-syndrome reductions, and multi-worker sketch merges.
  - Add negative `sysctlbyname`/`getauxval` tests and register the new TU tier in `scripts/audit_isa.py` and `scripts/verify_perf_gates.py`.

### Priority 3 — 2-to-4-Cursor Interleaved Skip-Sampler & 512-Cell L1D Slab Scatter
- **Opportunity:** Direct key ingestion after PRF hashing executes a serial per-key dependency chain (`SplitMix64` step → `clz64` → `next_cell_q24_small` multiply/shift → irregular `512`-cell slab load-modify-store).
- **Actionable design:** Maintain 2–4 independent key cursors concurrently in GPRs so `SplitMix64` + `clz64` + Q24 index arithmetic for key $`i + 1`$ overlaps L1D slab scatter for key $`i`$ across Apple M4/M5's wide out-of-order integer and load/store pipes. Verify zero Q/GPR stack spills across all four key widths (`4 B`, `8 B`, `16 B`, `32 B`).

### Priority 4 — Batched $`\mathbb{F}_{2^{64}}`$ (`0x1B`) Inversion & Degree-2 Peeling at High $`d`$
- **Opportunity:** At $`d = 10000`$ (rows 5 & 6), peeling/decode takes `3.70–4.42 ms` (`~19%` of `1T` total time).
- **Actionable design:** Batch independent $`\mathbb{F}_{2^{64}}`$ inversions during degree-2 component recovery using Montgomery's simultaneous-inversion trick (`3(m - 1)` `vmull_p64` multiplications + 1 inversion per batch of `m` components) and interleave trace/Artin-Schreier evaluations across pairs of residual 2-cores while keeping deterministic candidate acceptance and Verify-Then-Commit ordering unchanged.

### Priority 5 — Internal 128-Byte Cache-Line Padding & Apple Hybrid-Core Scheduling
- **128 B coherence alignment:** Reserve 64 B slack inside internal arena headers so hot per-worker radix-slab buffers and atomic work-stealing/cursor lines align to **128-byte** Apple Silicon coherence granules without changing the public 64-byte arena alignment requirement.
- **Hybrid core awareness (`Super`/`P` vs `E` cores):** On macOS (`sysctlbyname("hw.perflevel0.physicalcpu")` + ` hw.perflevel1.physicalcpu`), cap default worker thread counts or chunk sizes to avoid straggler stalls on Efficiency cores (`4 E` cores on M4 Max), and optionally elevate worker QoS (`pthread_set_qos_class_self_np(QOS_CLASS_USER_INITIATED, 0)`) in benchmark/pool harnesses.

### Priority 6 — `FEAT_SME2` (`SVL = 512b`) Dense Sketch Merge & High-$`d`$ Syndrome Kernels
- **Architectural fit note:** `FEAT_DotProd` and `FEAT_I8MM` compute integer sum-of-products over $`\mathbb{Z}`$, so they do not directly accelerate characteristic-2 $`\mathbb{F}_{2^{64}}`$ (`0x1B`) carryless arithmetic (where `PMULL` + `EOR3` dominate), though `FEAT_CRC32` remains useful only for non-cryptographic auxiliary bucket diagnostics (never wire checksums per `AGENTS.md`).
- **`SME2` target:** Both M4 Max and M5 Max support `FEAT_SME2` (`64 B` vectors, multi-vector `EOR` and `ZA` array storage). The highest-leverage `SME2` entry point is **dense multi-sketch reduction** (merging `8–18` worker cell arrays and $`\mathbb{Z}/2^{128}\mathbb{Z}`$ VTC accumulators in high-thread-count `MT` builds) and large-capacity syndrome buffer sweeps where contiguous buffer size ($`\ge 32\text{ KiB}`$) amortizes `smstart sm` / `smstop sm` transition latency.

### Priority 7 — Release & Pillar-0 Pre-Merge Checklist for `main`
Before merging `arm/macbook` into `main`:
1. Run the pinned-core Linux `9980X` benchmark grid (`results/*.csv`) and matched Go/Rust `RIBLT` competitor comparison (`scripts/verify_perf_gates.py` full CSV mode).
2. Re-verify Linux x86-64/ARM64 ELF `@@OCELOT_1.0` symbol versioning via `scripts/audit_isa.py --hooks-off --require-shared --check-linked-elfs`.
3. If updating `README.md`, `BENCHMARKS.md`, `docs/charts/*.png`, or `docs/math/*.md`, regenerate charts via `python3 -B -W error::UserWarning bench/scripts/plot_benchmarks.py` and pass `python3 -B bench/scripts/verify_github_math.py README.md BENCHMARKS.md math.md math_details.md code_math.md docs/math` (`exit == 0`).

---

## 6. Intel / x86_64 Follow-Up Findings

Read-only cross-platform audit findings for Intel / `x86_64` builds and runtime dispatch:

1. **[P0] CMake Windows MSVC x64 Build Breakage & Missing MSVC CPUID ABI Gates (`CMakeLists.txt:112-131`, `src/core/ocelot_dispatch.cpp:110-199, 277-290`, `bindings/python/setup.py:39-62`):**
   - `CMakeLists.txt:112-131` unconditionally passes GCC/Clang SIMD flags (`-mssse3`, `-mavx2`, `-mavx512f`, `-mpclmul`, etc.) on `x86_64|AMD64` with no `MSVC` `/arch:AVX2` or `/arch:AVX512` branch (unlike `bindings/python/setup.py:39-62`, which already maps MSVC `/arch:` flags).
   - `src/core/ocelot_dispatch.cpp:110-199` uses GCC/Clang `__atomic_*` builtins unconditionally (unavailable on native MSVC `cl.exe` without `clang-cl` or `_Interlocked*` / `std::atomic_ref`), and the MSVC `__cpuid` path at `src/core/ocelot_dispatch.cpp:277-290` omits `FMA`, `F16C`, `MOVBE`, and `AVX512CD` CPUID checks that MSVC's `/arch:AVX2` and `/arch:AVX512` codegen implicitly assume.
2. **[P0] Intel Skylake-X & Cascade Lake Xeon AVX-512 Lockout (`CMakeLists.txt:125-127`, `src/core/ocelot_dispatch.cpp:284-286, 341-343`):**
   - `ocelot_k_avx512` (`CMakeLists.txt:125-127`) compiles with `-mvpclmulqdq`, and `src/core/ocelot_dispatch.cpp:284-286, 341-343` requires `has_vpclmul` to enable `kCapAvx512Vpclmul` (`AVX512`).
   - **Intel Skylake-X and Cascade Lake Xeons** support `AVX-512F/BW/VL/DQ` + 128-bit `PCLMULQDQ` *without* `VPCLMULQDQ` (introduced in Ice Lake), locking them completely out of 512-bit `AVX512` (`vpternlogq`, 8-way SipHash, 512-bit cell XORs) down to `AVX2`. Splitting `AVX512` (`AVX512F/BW/VL/DQ + PCLMULQDQ`) from `VPCLMULQDQ` (or keeping `VPCLMULQDQ` exclusive to the Ice Lake+ `AVX512_GFNI_VAES` tier at `CMakeLists.txt:129-131`) restores full 512-bit execution on Skylake-X / Cascade Lake.
3. **[P1] Intel `x86_64` macOS `audit_isa.py` Linked-Binary Check (`scripts/audit_isa.py:2107-2135`):**
   - Linux `x86_64` ELF auditing is unaffected, but on Intel `x86_64` macOS (or cross-compiled `-DCMAKE_OSX_ARCHITECTURES=x86_64`), `macho` at `scripts/audit_isa.py:2107` only tests `is_arm64_macho(so_path)`. Consequently neither `is_arm64_macho` nor `b"\x7fELF"` matches at `scripts/audit_isa.py:2110-2115`, failing `--check-linked-elfs` with `0 linked ELF binaries were discovered` (`:2119`). Extending Mach-O detection to `CPU_TYPE_X86_64` (`objdump --macho -d`) makes `--check-linked-elfs` universal across both Apple Silicon and Intel macOS.
4. **[P1] Unlocking `arm/macbook` 64-Bit Skip-Sampler Fastpaths on `x86_64` (`src/internal/ocelot_q24_tables.hpp:252-262`, `src/core/ocelot_peel_decoder.cpp:1335-1339`, `src/kernels/ocelot_generic_ingest_impl.hpp:130-134`, `src/core/ocelot_sampler.hpp:96-107`):**
   - Commit `342275b`'s `next_cell_q24_small` ($`\text{idx} \lt 32768, \text{clz} \lt 16`$ 64-bit Q24 prefix fastpath at `src/internal/ocelot_q24_tables.hpp:252`, called from `src/core/ocelot_peel_decoder.cpp:1335` and `src/kernels/ocelot_generic_ingest_impl.hpp:130`) and the certified 64-bit upper-bound `HARMONIC` fastpath (`src/core/ocelot_sampler.hpp:96`) are currently guarded by `#if defined(__APPLE__) && defined(__aarch64__)`.
   - Widening those preprocessor guards to all 64-bit targets (`defined(__x86_64__) || defined(_M_X64) || defined(__aarch64__) || defined(_M_ARM64)`) eliminates 128-by-64 `divq` in `HARMONIC` and 128-bit `mulq` in Q24 direct scatter/peeling on Intel and AMD `x86_64` as well.
5. **[P2] 256-Bit `AVX2 + VPCLMULQDQ` Coverage on Non-AVX512 x86 CPUs (`CMakeLists.txt:117-123`, `src/core/ocelot_dispatch.cpp:279-283, 336-340`):**
   - `ocelot_k_avx2` (`CMakeLists.txt:117-119`) restricts carryless multiplication to 128-bit `PCLMULQDQ` (`-mno-vpclmulqdq -mno-vaes`), while `ocelot_k_avx2_gfni` (`CMakeLists.txt:121-123`, gated at `src/core/ocelot_dispatch.cpp:281, 338`) requires `GFNI && VPCLMULQDQ && VAES`. Modern Intel 12th–15th Gen client CPUs (Alder/Raptor/Arrow/Lunar Lake) ship all three (`GFNI + VPCLMULQDQ + VAES`) and hit `ocelot_k_avx2_gfni`, whereas any CPU/VM exposing `AVX2 + VPCLMULQDQ` without `GFNI` falls back to 128-bit `PCLMULQDQ` in `ocelot_k_avx2`.
6. **[P2] Intel Hybrid P+E Core Scheduling (`Alder` / `Raptor` / `Arrow Lake` on Linux & Windows):**
   - Like Apple `M4 Max` (`12P + 4E`), Intel 12th–15th Gen hybrid CPUs mix high-throughput P-cores with lower-clocked E-cores, and Ocelot currently has no Linux (`/sys/devices/cpu_core/cpus`, `/sys/devices/cpu_atom/cpus`, `CPUID` leaf `0x1A`) or Windows (`GetLogicalProcessorInformationEx` `EfficiencyClass`) hybrid-topology awareness. Equal static work partitioning in `MT` builds incurs E-core straggler stalls; prefer P-core worker pinning or dynamic chunk work-stealing across both Intel and Apple hybrid SoCs.
7. **[P2] Intel AVX-512 Frequency Licensing (ZMM Downclocking) on Small Packets (`src/core/ocelot_dispatch.cpp:280-290, 337-347`):**
   - On Skylake-X, Cascade Lake, and Ice Lake Xeons, short 512-bit ZMM bursts (such as `Packet-0` `PinSketch` at small $`N`$ or $`d \le 32`$, `64 B–4 KB`) can trigger AVX-512 L2 license downclocking where 256-bit `AVX2_GFNI` (`YMM` `VPCLMULQDQ` + `VAES` + `GFNI`) avoids core frequency transitions. Benchmark small-$`N`$ `AVX2_GFNI` vs `AVX512_GFNI_VAES` crossover thresholds on Ice Lake / Sapphire Rapids.
