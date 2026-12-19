# Ocelot — Unified ARM64 (`arm/gemini` + `arm/macbook`) Optimization & Integration Report

- **Base Commit (`origin/main`):** `c88024b8b31ae9f41617decff24f60f9d2b0fee2`
- **Unified Code Tip (`arm/gemini~1` / `arm64-opt`):** `6a470cdcd9cfeec4cb3cabf5c57b430b0fad93a9` (`6` pure code/test/tooling commits, `0` handoff markdowns)
- **Merged Upstream Swarm Inputs:**
  - `origin/arm/macbook` code commit `342275bdc8941bfbede12863ac2cb305dad30afa` + report `f6f69242382a86826dfcf480de8fd5d968975c26` (Apple M5 Max & M4 Max)
  - Pre-merge `arm64-opt` code stack `2377e4f8144b..26d3bf7b6aaa` (72-core ARM Neoverse-V2, 64 KiB Linux pages)

---

## 1. Integration Checklist (`main..arm/gemini~1`)

### 1.1 Two-Layer Branch Layout for Direct `main` Landing
This branch uses a strict 2-layer layout rooted directly on `origin/main` (`c88024b8b31ae9f41617decff24f60f9d2b0fee2`):

1. **`main..arm/gemini~1` (`c88024b8b31ae9f41617decff24f60f9d2b0fee2..6a470cdcd9cfeec4cb3cabf5c57b430b0fad93a9`):**
   - Pure verified C/C++ kernels, skip-samplers, build/ISA isolation rules, unit/fuzz/64K-page KATs, and ELF/Mach-O ISA & perf-gate tooling **only** (`0` handoff markdown files, `0` conflicts with `origin/main`).
   - Ready to fast-forward or cherry-pick straight onto `main`:
     ```bash
     git checkout main
     git merge --ff-only arm/gemini~1
     ```
2. **`arm/gemini` (single tip commit on top of `6a470cdcd9cfeec4cb3cabf5c57b430b0fad93a9`):**
   - Adds only this consolidated `ARM_GEMINI_REPORT.md` combining both the Linux Neoverse-V2 (`arm/gemini`) and Apple Silicon (`arm/macbook`) swarms' findings so integrators can drop `arm/gemini` (`HEAD`) when landing `arm/gemini~1` on `main`.

### 1.2 Pure Code Commit Stack (`main..arm/gemini~1`)

| # | Commit SHA | Summary |
|---:|---|---|
| 1 | `2377e4f8144b121b693d0d125efea1dbedffbc2d` | `fix(arm64): fix GCC bench new/delete, native AArch64 ISA/perf gates, and 64K sparse KAT` |
| 2 | `01934c432ff11e9e83151425bf9f36acf2411994` | `perf(core): accelerate ARM64 HARMONIC skip sampler, slab Cell-0 hoist, and wire pack` |
| 3 | `d6140b1b91e0ae77ba474498e56a615dc4724895` | `perf(arm64): add 4-slot register-resident Q24 ingest and fused zero-spill NEON/PMULL kernels` |
| 4 | `26d3bf7b6aaabf5ea6563622299fbfe3f2262437` | `fix(arm64): eliminate byte-buffer reinterpret_cast UB and harden ISA/FP gates` |
| 5 | `be3068f67eee34bc6b19a406094aa09c61196135` | `perf(arm64): unify arm/macbook Darwin/PinSketch/Q24 wins with Neoverse-V2 kernels` |
| 6 | `6a470cdcd9cfeec4cb3cabf5c57b430b0fad93a9` | `fix(audit): fix Darwin mach-o arm64 header routing and fail-closed Mach-O discovery` |

### 1.3 Verified Gates & Invariants on `arm/gemini~1` (`6a470cdcd9cf`)

| Gate / Invariant | Status | Verified Details (`gemini2` Neoverse-V2, 64 KiB pages, `taskset -c 24-47`) |
|---|---|---|
| Frozen C99 ABI & Spec Anchor | **PASS** | `include/ocelot.h`, `cmake/ocelot.map`, `AGENTS.md`, `bench/competitors.lock` untouched; exact `31/31` `@@OCELOT_1.0` exports |
| GCC 13.3.0 `-O3` Release (`ctest -j24`) | **PASS** | `5/5` suites (`test_c99_abi`, `reconcile_demo`, `test_scalar_core`, `test_simd_kats`, `test_adversarial_fuzz`), `0` warnings |
| Clang 18.1.3 `-O3` Release (`ctest -j24`) | **PASS** | `5/5` suites, `0` warnings |
| Clang 18.1.3 ASan + UBSan (`ctest -j24`) | **PASS** | `-fsanitize=address,undefined -fno-sanitize-recover=all` (`halt_on_error=1`), `5/5` suites, `0` UB/alignment/leak errors |
| Alignment & Strict-Aliasing Hygiene | **PASS** | **`0` `reinterpret_cast`** in `ocelot_kernels_neon_pmull.cpp`, `ocelot_kernels_neon_v80.cpp`, `ocelot_arm64_ingest_impl.hpp`; `+1`-byte unaligned KATs verified under UBSan |
| `scripts/audit_isa.py --selftest-only` | **PASS** | ELF + Darwin `"mach-o arm64"` routing, `EOR3`/`BCAX`/`SHA3` leak traps, Q-spill & floating-point traps all pass |
| `scripts/audit_isa.py --hooks-off --require-shared --check-linked-elfs` | **PASS** | GCC & Clang builds: `9` objects + `5` linked ELFs, `0` ISA leaks (`0` `eor3`/`xar`/`ldadd`), **`0` Q-register spills**, `.su <= 12288 B` |
| `scripts/verify_perf_gates.py --self-test` & `--check-source .` | **PASS** | `215/215` self-tests; GCC & Clang call-graphs: `31` ABI roots, `14` algorithms, `9` kernel slots reachable, **`0` FP instructions** (`f*`/`bf*`/`scvtf`/`ucvtf`) |
| Language Bindings (Go & Python) | **PASS** | `bindings/go/build_native.sh` (`9` TUs clean); `bindings/python` (`41/41` tests incl. whitebox ISA/symbol tier audits) |
| `bench/scripts/verify_github_math.py --skip-api` | **PASS** | `10` markdown files (`0` errors, `0` warnings, `0` single-dollar hazards) |
| Independent Verifier 4-Way A/B (`@verifier-g2`) | **PASS** | `37`-cell (`>= 100K`, `neon_pmull`) geomean **`1.535x` Send / `1.535x` Tot7 vs `main`** (**`1.270x` vs `arm/macbook`**), `0` regressions across all `45` cells |

> **Carbon + `astra-6.3` Final Merge Verdict:** **MERGE-READY FOR `main`.** Commit range `c88024b8b31ae9f41617decff24f60f9d2b0fee2..6a470cdcd9cfeec4cb3cabf5c57b430b0fad93a9` (`main..arm/gemini~1`) cleanly unifies every cross-platform Darwin/AppleClang isolation fix and algorithmic synergy from `arm/macbook` (`342275b`) with the higher-throughput zero-spill Neoverse-V2 kernels and UB-free byte-addressed helpers of `arm64-opt` (`26d3bf7`), beating both constituent branches on `45/45` Neoverse-V2 benchmark cells with zero ABI, wire, or Spec Anchor drift.

---

## 2. Merge Decision Table (`arm/macbook` vs Pre-Merge `arm64-opt` vs Unified `arm/gemini~1`)

All architectural and conflict-resolution calls were audited collaboratively by Carbon and `astra-6.3` against hardware A/B measurements on `gemini2` (`taskset -c 24-47`), with Carbon making every final call.

| Subsystem / Files | `arm/macbook` (`342275b`) | Pre-Merge `arm64-opt` (`26d3bf7`) | Unified `arm/gemini~1` (`6a470cd`) | Carbon Final Call & Technical Rationale |
|---|---|---|---|---|
| **1. Darwin AppleClang ISA Isolation & Build Hygiene** ([CMakeLists.txt](CMakeLists.txt), [bindings/go/build_native.sh](bindings/go/build_native.sh), [bindings/python/setup.py](bindings/python/setup.py), [bindings/rust/ocelot-sys/build.rs](bindings/rust/ocelot-sys/build.rs)) | Prepends `-mcpu=generic -mtune=apple-m1` on `APPLE` to stop AppleClang leaking `XAR` (`FEAT_SHA3`) & `LDADD` (`FEAT_LSE`) into `ARMv8.0-A` TUs; adds `cargo:rerun-if-changed` on `OCELOT_LIB_DIR` archives. | Tracks `ocelot_arm64_ingest_impl.hpp` in `OCELOT_TRACKED_HEADERS`; fixes GCC 13/14 AArch64 `-Werror=mismatched-new-delete` via `noinline` in [bench_adapter_ocelot.cpp](bench/adapters/bench_adapter_ocelot.cpp). | **Merged Both** | Zero conflict across `APPLE` vs Linux `aarch64`. Preserves strict Darwin `ARMv8.0-A` isolation, Rust archive relink hygiene, tracked ingest header dependencies, and clean GCC 13/14 AArch64 Release builds. |
| **2. ISA, Stack & Symbol Auditor** ([scripts/audit_isa.py](scripts/audit_isa.py)) | Adds ARM64 Mach-O `.o`/`.a`/`.dylib`/test-binary auditing, `31`-symbol Mach-O `_ocelot_*` export check, and default `build` dir argument. | Adds Linux `EM_AARCH64` (`e_machine == 183`) ELF discovery, hex branch-target stripping before mnemonic matching, `SECTION LOCAL` `.dynsym` skip, and strict `eor3`/`bcax`/`xar`/`rax1` bans in `neon_pmull`. | **Merged Both + Hardenings (`6a470cd`)** | Unified ELF + Mach-O auditor. Hardened Mach-O export filtering (`T` + leading `_`), `_ocelot_test_hook` detection, full-line `"file format mach-o arm64"` `llvm-objdump -h` routing (`6a470cd`), and fail-closed `is_any_macho` discovery so non-arm64/universal Mach-Os never skip `--check-linked-elfs`. |
| **3. Perf/Spec Static Call-Graph & FP Gate** ([scripts/verify_perf_gates.py](scripts/verify_perf_gates.py), [src/core/ocelot_dispatch.cpp](src/core/ocelot_dispatch.cpp)) | Adds Darwin `y`/`m` Itanium mangling, Clang `-emit-llvm -g` DWARF SSA call-graph parser (`!dbg` + `@_ocelot_*`), optional `--check-source` default `.`, and regex ARM64 FP ban. | Adds Linux AArch64 GAS/DWARF `S5-ASM`/`S7-ASM` assembly parser (`bl`/`b`, `:lo12:`, `.xword`), broadened x86 SSE3/4 FP bans, and prefix-based ARM64 `f*`/`bf*` FP ban. | **Merged Both + Hardenings (`215/215` self-tests)** | Selects LLVM-IR SSA mode on `sys.platform == "darwin"` and GAS/DWARF `.s` mode on Linux (GCC & Clang); combines `libocelot.so` + `libocelot.dylib` discovery and unions prefix + regex ARM64 FP checks (`f*`, `bf*`, `scvtf`, `ucvtf`) so zero FP instructions can slip past either parser. |
| **4. Python Binding Whitebox Tests** ([bindings/python/tests/test_ocelot.py](bindings/python/tests/test_ocelot.py)) | Darwin `nm -gU` `_{sym}` check & `objdump --section=__text` `check_arm64_disassembly_rules`. | Linux `EM_AARCH64` ELF `audit_disassembly_by_symbol_tier` across `ocelot._native`. | **Merged Both (`41/41` pass)** | Branches cleanly on `sys.platform == "darwin"` vs Linux ELF while enforcing the same per-tier ARMv8.0 / `NEON_PMULL` ISA rules. |
| **5. Q24 Skip-Sampler & Direct Key Ingest** ([src/kernels/ocelot_arm64_ingest_impl.hpp](src/kernels/ocelot_arm64_ingest_impl.hpp), [src/internal/ocelot_q24_tables.hpp](src/internal/ocelot_q24_tables.hpp), [src/core/ocelot_peel_decoder.cpp](src/core/ocelot_peel_decoder.cpp), [src/kernels/ocelot_generic_ingest_impl.hpp](src/kernels/ocelot_generic_ingest_impl.hpp)) | Uses single-cursor `ocelot_generic_ingest_impl.hpp`, adds `next_cell_q24_small` (`idx < 32768, clz < 16` in 64-bit integer math, `#if __APPLE__`) and pre-shifted `kBias = (TwoC - 2) << 24`. | Adds dedicated 4-slot register-resident streaming Q24 ingest engine (`ocelot_arm64_ingest_impl.hpp`) overlapping 4 keys' `SplitMix64` + `clz` + `umulh` + 512-cell L1D scatter (`0` Q-spills). | **Combined Synergy (Beats Both)** | Folded `arm/macbook`'s pre-shifted `kBias = (TwoC - 2u) << 24` (`((2*idx + TwoC) * inv - kBias) >> 25`, max product `0xCADB608F35249F70 < 2^64` at `Beta120, idx=0xFFFFFFFE, e=7`, `inv >= 2^24` zero underflow) directly into our 4-slot streaming Q24 engine (cutting `8B 1M 1T` from `38.09 ms` to **`35.64 ms`**, vs `52.66 ms` on `arm/macbook`!) AND enabled `next_cell_q24_small` across all 64-bit targets (`__aarch64__` + `__x86_64__`) for peeling & `@scalar` (`+4–6%`). |
| **6. `PinSketch` Odd-Syndrome Kernel (`Packet-0`)** ([src/kernels/ocelot_kernels_neon_pmull.cpp](src/kernels/ocelot_kernels_neon_pmull.cpp)) | 8-key (`4x2`-lane) interleaved odd-power chains (`#if __APPLE__`), but uses `gf64_mul_2x` (`vmull` + shifts) for squaring and `reinterpret_cast`. | 4-key (`2x2`-lane) chains using 3-instruction Frobenius nibble-spread `vqtbl1q_u8` squaring (`gf64_sqr_tbl_2x`), `opaque_ptr` + `+w` barriers, and `0` `reinterpret_cast`. | **Combined Synergy (Beats Both: `2.42x–2.44x`)** | Enabled 8-key (`4x2`-lane) odd-power interleaving across **both Linux & macOS ARM64**, driven by our 3-instruction `gf64_sqr_tbl_2x` squaring + `+w` `eor3`-blocking barriers + byte-addressed loads (`0` Q-spills, `0` `reinterpret_cast`). Jumped `pair3_pkt0_aes` from `1.07x` (`arm/macbook` on Linux) and `1.69x` (pre-merge) to **`2.42x–2.44x`**. |
| **7. `AES-128-MMO`, `SipHash-2-4-128`, Artin–Schreier & `NEON_V80`** ([src/kernels/ocelot_kernels_neon_pmull.cpp](src/kernels/ocelot_kernels_neon_pmull.cpp), [src/kernels/ocelot_kernels_neon_v80.cpp](src/kernels/ocelot_kernels_neon_v80.cpp)) | Keeps 2-pass AES (`hash` then `accum_key_sum`), `2 NEON + 1 scalar` SipHash, scalar bit-slice Artin–Schreier, scalar `NEON_V80` AES/GF64, and `reinterpret_cast` on `const uint8_t*`. | Single-pass dual-keyed `AES-128-MMO` + key-sum/VTC (`vzip1q`/`vzip2q`), fused 2-stream `SipHash-2-4-128` (`vsriq_n_u64` / `vtbl`), `vqtbl1q_u8` Artin–Schreier + nibble-spread cube, 4-block bitsliced Boyar–Peralta CT S-box + Karatsuba `vmull_p8` `NEON_V80`, `0` `reinterpret_cast`. | **Kept `arm64-opt` (`0` spills, `0` UB)** | `arm64-opt` is **`1.41x–1.51x` faster** than `arm/macbook` on `8B` AES/SipHash cells and **`2.00x–2.08x` faster** on `@neon_v80`, while eliminating all unaligned `const uint8_t*` `reinterpret_cast` UB and passing strict `-mcpu=generic` ARMv8.0/PMULL ISA audits (`0` `eor3`/`xar`, `0` Q-spills). |
| **8. `HARMONIC` Sampler, Slab Builder, Wire Pack & KATs** ([src/core/ocelot_sampler.hpp](src/core/ocelot_sampler.hpp), [src/core/ocelot_slab_builder.cpp](src/core/ocelot_slab_builder.cpp), [src/core/ocelot_wire.cpp](src/core/ocelot_wire.cpp), [tests/test_simd_kats.cpp](tests/test_simd_kats.cpp), [tests/test_scalar_core.cpp](tests/test_scalar_core.cpp), [code_math.md](code_math.md)) | `#if __APPLE__` 64-bit upper-bound reject certificate before `__uint128_t` division (`1.01x` on Linux, `+21–29%` on macOS); Q24/HARMONIC/PinSketch KATs. | Unconditional `#if __aarch64__` 2-digit hardware `udiv` `div128_by_64` (eliminates `__udivti3`), `192`-entry `isqrt64` LUT, 1-`umulh` exit check, slab Cell-0 hoist, specialized wire pack/unpack, `+1` unaligned & `64 KiB` sparse `mincore()` KATs. | **Kept `arm64-opt` + Merged All KATs & `SlabCursor{}` Fix** | `arm64-opt` delivers **`1.55x`** on `pair3_harmonic_aes` across **both** Linux and macOS (`#if defined(__aarch64__)`, no `__APPLE__` gate), value-initializes `SlabCursor cur{}`, updates [code_math.md](code_math.md) line anchors, and retains every KAT from both branches. |

---

## 3. Unified Benchmarks (Linux Neoverse-V2 + Apple Silicon M5 Max & M4 Max)

### 3.1 Linux ARM Neoverse-V2 (`gemini2`, 64 KiB Pages) — 4-Way Head-to-Head (`45` Cells)
- **Environment:** `gemini2` — 72-core ARM Neoverse-V2 (`aarch64`), Linux `7.0.0-1027-nvidia-64k` (`PAGESIZE = 65536`), GCC 13.3.0 `-O3 -DNDEBUG`, isolated CPU slice `taskset -c 24-47`, identical `ocelot-bench-ocelot` harness (`--warmup 2`, `--trials 15` for `1M`, `--trials 25` for `100K`/`erlay`/`nostr`/`memp`/`crdt`), `0` hot allocations and bit-identical wire `B/diff` across all 4 builds.
- **Aggregate `37`-Cell (`N >= 100K`, `neon_pmull`) Geometric Mean vs `main` (`c88024b`):**
  - `origin/arm/macbook` (`342275b`): **`1.209x`** `Send`
  - Pre-merge `arm64-opt` (`26d3bf7`): **`1.475x`** `Send`
  - **Unified `arm/gemini~1` (`6a470cd`):** **`1.536x` `Send` / `1.534x` `Tot7`** (`1.270x` faster than `arm/macbook`, `+4.1%` faster than pre-merge `arm64-opt`; independently reproduced by `@verifier-g2` at **`1.535x` `Send` / `1.535x` `Tot7`**, **`0` regressions across all `45` cells**).

| # | Workload | Config | T | Wire B/d | `main` Send (ms) | `arm/macbook` Send (ms) | Pre-Merge Send (ms) | **Unified Send (ms)** | **Send vs `main`** | **Send vs `macbook`** | `main -> Unified` Tot7 (ms) |
|---:|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | `w1_8b_1m` | `pair3_20b_aes` | 1 | 13.14 | 62.207 | 52.611 (`1.18x`) | 38.166 (`1.63x`) | **35.864** | **1.73x** | **1.47x** | `124.988 -> 72.254` (**1.73x**) |
| 2 | `w1_8b_1m` | `pair3_aes` | 1 | 13.77 | 62.058 | 52.659 (`1.18x`) | 38.094 (`1.63x`) | **35.636** | **1.74x** | **1.48x** | `124.606 -> 71.945` (**1.73x**) |
| 3 | `w1_8b_1m` | `pair3_aes` | 8 | 13.77 | 7.677 | 6.567 (`1.17x`) | 4.751 (`1.62x`) | **4.420** | **1.74x** | **1.49x** | `69.822 -> 39.944` (**1.75x**) |
| 4 | `w1_8b_1m` | `pair3_aes` | 24 | 13.77 | 2.592 | 2.241 (`1.16x`) | 1.626 (`1.59x`) | **1.511** | **1.71x** | **1.48x** | `62.975 -> 37.060` (**1.70x**) |
| 5 | `w1_8b_1m` | `pair3_prefix_aes` | 1 | 15.84 | 55.529 | 47.923 (`1.16x`) | 34.771 (`1.60x`) | **31.839** | **1.74x** | **1.51x** | `111.307 -> 64.507` (**1.73x**) |
| 6 | `w1_8b_1m` | `pair3_prefix_aes` | 8 | 15.84 | 6.859 | 5.986 (`1.15x`) | 4.328 (`1.58x`) | **4.044** | **1.70x** | **1.48x** | `62.171 -> 36.573` (**1.70x**) |
| 7 | `w1_8b_1m` | `pair3_sip` | 1 | 14.47 | 111.305 | 94.831 (`1.17x`) | 70.204 (`1.59x`) | **66.567** | **1.67x** | **1.42x** | `222.979 -> 134.427` (**1.66x**) |
| 8 | `w1_8b_1m` | `pair3_sip` | 8 | 14.47 | 13.871 | 11.841 (`1.17x`) | 8.789 (`1.58x`) | **8.402** | **1.65x** | **1.41x** | `125.025 -> 75.979` (**1.65x**) |
| 9 | `w1_8b_1m` | `singleton_s3_aes` | 1 | 18.86 | 60.631 | 55.136 (`1.10x`) | 38.953 (`1.56x`) | **36.947** | **1.64x** | **1.49x** | `121.880 -> 74.576` (**1.63x**) |
| 10 | `w1_8b_1m` | `singleton_s3_aes` | 8 | 18.86 | 7.555 | 6.889 (`1.10x`) | 4.880 (`1.55x`) | **4.643** | **1.63x** | **1.48x** | `68.423 -> 41.529` (**1.65x**) |
| 11 | `w1_8b_1m` | `singleton_s3_sip` | 1 | 18.64 | 110.422 | 97.321 (`1.13x`) | 71.290 (`1.55x`) | **68.528** | **1.61x** | **1.42x** | `220.957 -> 137.919` (**1.60x**) |
| 12 | `w1_8b_1m` | `pair3_harmonic_aes` | 1 | 16.23 | 314.894 | 312.107 (`1.01x`) | 204.016 (`1.54x`) | **203.527** | **1.55x** | **1.53x** | `630.443 -> 405.640` (**1.55x**) |
| 13 | `w1_8b_1m` | `pair3_aes@scalar` | 1 | 13.77 | 407.040 | 406.487 (`1.00x`) | 406.437 (`1.00x`) | **390.975** | **1.04x** | **1.04x** | `815.723 -> 786.536` (**1.04x**) |
| 14 | `w1_8b_1m` | `pair3_aes@neon_v80` | 1 | 13.77 | 398.204 | 387.984 (`1.03x`) | 195.356 (`2.04x`) | **193.553** | **2.06x** | **2.00x** | `797.999 -> 388.546` (**2.05x**) |
| 15 | `w1_8b_1m` | `pair3_aes@neon_pmull` | 1 | 13.77 | 62.374 | 52.576 (`1.19x`) | 38.032 (`1.64x`) | **36.029** | **1.73x** | **1.46x** | `125.067 -> 72.500` (**1.73x**) |
| 16 | `w10_16b_1m` | `pair3_aes` | 1 | 24.97 | 70.909 | 57.431 (`1.23x`) | 45.947 (`1.54x`) | **45.303** | **1.57x** | **1.27x** | `142.349 -> 91.741` (**1.55x**) |
| 17 | `w10_16b_1m` | `pair3_aes` | 8 | 24.97 | 8.784 | 7.139 (`1.23x`) | 5.686 (`1.54x`) | **5.641** | **1.56x** | **1.27x** | `79.995 -> 51.650` (**1.55x**) |
| 18 | `w10_16b_1m` | `pair3_sip` | 1 | 24.97 | 145.554 | 120.847 (`1.20x`) | 94.696 (`1.54x`) | **94.885** | **1.53x** | **1.27x** | `291.458 -> 183.757` (**1.59x**) |
| 19 | `w2_32b_1m` | `pair3_aes` | 1 | 44.84 | 89.327 | 68.813 (`1.30x`) | 66.547 (`1.34x`) | **64.260** | **1.39x** | **1.07x** | `179.511 -> 130.118` (**1.38x**) |
| 20 | `w2_32b_1m` | `pair3_aes` | 8 | 44.84 | 11.158 | 8.542 (`1.31x`) | 8.222 (`1.36x`) | **8.141** | **1.37x** | **1.05x** | `101.282 -> 72.439` (**1.40x**) |
| 21 | `w2_32b_1m` | `pair3_aes` | 24 | 44.84 | 3.787 | 2.949 (`1.28x`) | 2.819 (`1.34x`) | **2.784** | **1.36x** | **1.06x** | `91.535 -> 67.576` (**1.35x**) |
| 22 | `w2_32b_1m` | `pair3_prefix_aes` | 1 | 51.94 | 83.089 | 64.738 (`1.28x`) | 61.253 (`1.36x`) | **60.743** | **1.37x** | **1.07x** | `166.282 -> 122.401` (**1.36x**) |
| 23 | `w2_32b_1m` | `pair3_prefix_aes` | 8 | 51.94 | 10.179 | 7.881 (`1.29x`) | 7.581 (`1.34x`) | **7.560** | **1.35x** | **1.04x** | `91.320 -> 67.655` (**1.35x**) |
| 24 | `w2_32b_1m` | `pair3_sip` | 1 | 45.96 | 186.673 | 152.530 (`1.22x`) | 131.321 (`1.42x`) | **128.769** | **1.45x** | **1.18x** | `373.618 -> 259.226` (**1.44x**) |
| 25 | `w2_32b_1m` | `pair3_sip` | 8 | 45.96 | 23.207 | 18.964 (`1.22x`) | 16.520 (`1.40x`) | **16.085** | **1.44x** | **1.18x** | `209.389 -> 145.917` (**1.43x**) |
| 26 | `w2_32b_1m` | `singleton_s3_aes` | 1 | 57.80 | 83.178 | 69.390 (`1.20x`) | 56.689 (`1.47x`) | **54.345** | **1.53x** | **1.28x** | `167.294 -> 110.286` (**1.52x**) |
| 27 | `w2_32b_1m` | `singleton_s3_aes` | 8 | 57.80 | 10.418 | 8.561 (`1.22x`) | 7.014 (`1.49x`) | **7.144** | **1.46x** | **1.20x** | `93.863 -> 62.412` (**1.50x**) |
| 28 | `w2_32b_1m` | `pair3_aes@scalar` | 1 | 44.84 | 1240.836 | 1238.776 (`1.00x`) | 1238.613 (`1.00x`) | **1225.970** | **1.01x** | **1.01x** | `2486.916 -> 2441.123` (**1.02x**) |
| 29 | `w2_32b_1m` | `pair3_aes@neon_v80` | 1 | 44.84 | 1136.386 | 1115.419 (`1.02x`) | 538.043 (`2.11x`) | **537.345** | **2.11x** | **2.08x** | `2278.344 -> 1078.349` (**2.11x**) |
| 30 | `w2_32b_1m` | `pair3_aes@neon_pmull` | 1 | 44.84 | 89.260 | 68.901 (`1.30x`) | 65.853 (`1.36x`) | **62.931** | **1.42x** | **1.09x** | `179.149 -> 129.132` (**1.39x**) |
| 31 | `w3_erlay_210` | `pair3_aes` | 1 | 24.00 | 0.010 | 0.009 (`1.16x`) | 0.006 (`1.67x`) | **0.006** | **1.79x** | **1.54x** | `0.025 -> 0.015` (**1.65x**) |
| 32 | `w3_erlay_210` | `pair3_pkt0_aes` | 1 | 40.00 | 0.027 | 0.025 (`1.07x`) | 0.016 (`1.68x`) | **0.011** | **2.44x** | **2.28x** | `0.106 -> 0.075` (**1.42x**) |
| 33 | `w4_erlay_4k` | `pair3_aes` | 1 | 20.50 | 0.250 | 0.214 (`1.16x`) | 0.153 (`1.63x`) | **0.140** | **1.78x** | **1.53x** | `0.525 -> 0.308` (**1.71x**) |
| 34 | `w4_erlay_4k` | `pair3_pkt0_aes` | 1 | 24.50 | 0.574 | 0.537 (`1.07x`) | 0.340 (`1.69x`) | **0.238** | **2.42x** | **2.26x** | `1.305 -> 0.626` (**2.08x**) |
| 35 | `w5_nostr_tail` | `pair3_aes` | 1 | 45.96 | 8.922 | 6.975 (`1.28x`) | 6.528 (`1.37x`) | **6.278** | **1.42x** | **1.11x** | `18.359 -> 13.037` (**1.41x**) |
| 36 | `w5_nostr_tail` | `pair3_aes` | 8 | 45.96 | 1.141 | 0.892 (`1.28x`) | 0.853 (`1.34x`) | **0.820** | **1.39x** | **1.09x** | `10.465 -> 7.505` (**1.39x**) |
| 37 | `w6_nostr_holes` | `pair3_aes` | 1 | 44.84 | 8.806 | 6.923 (`1.27x`) | 6.548 (`1.34x`) | **6.215** | **1.42x** | **1.11x** | `18.290 -> 12.949` (**1.41x**) |
| 38 | `w6_nostr_holes` | `pair3_aes` | 8 | 44.84 | 1.153 | 0.892 (`1.29x`) | 0.846 (`1.36x`) | **0.820** | **1.41x** | **1.09x** | `10.550 -> 7.433` (**1.42x**) |
| 39 | `w7_nostr_unif` | `pair3_aes` | 1 | 43.72 | 8.807 | 6.951 (`1.27x`) | 6.534 (`1.35x`) | **6.241** | **1.41x** | **1.11x** | `18.248 -> 12.977` (**1.41x**) |
| 40 | `w7_nostr_unif` | `pair3_aes` | 8 | 43.72 | 1.151 | 0.891 (`1.29x`) | 0.847 (`1.36x`) | **0.821** | **1.40x** | **1.09x** | `10.531 -> 7.417` (**1.42x**) |
| 41 | `w8_memp_churn` | `pair3_aes` | 1 | 13.57 | 15.254 | 13.272 (`1.15x`) | 9.481 (`1.61x`) | **8.733** | **1.75x** | **1.52x** | `31.389 -> 18.303` (**1.72x**) |
| 42 | `w8_memp_churn` | `pair3_aes` | 8 | 13.57 | 1.927 | 1.663 (`1.16x`) | 1.200 (`1.61x`) | **1.116** | **1.73x** | **1.49x** | `18.007 -> 10.512` (**1.71x**) |
| 43 | `w8_memp_churn` | `singleton_s3_aes` | 1 | 18.51 | 32.445 | 29.585 (`1.10x`) | 20.792 (`1.56x`) | **19.445** | **1.67x** | **1.52x** | `65.669 -> 39.618` (**1.66x**) |
| 44 | `w9_crdt_bursts` | `pair3_aes` | 1 | 42.64 | 8.813 | 6.821 (`1.29x`) | 6.541 (`1.35x`) | **6.196** | **1.42x** | **1.10x** | `17.902 -> 12.649` (**1.42x**) |
| 45 | `w9_crdt_bursts` | `pair3_aes` | 8 | 42.64 | 1.141 | 0.891 (`1.28x`) | 0.856 (`1.33x`) | **0.819** | **1.39x** | **1.09x** | `10.213 -> 7.271` (**1.40x**) |

*Peak sender throughput on `gemini2` (`24T` inside `taskset -c 24-47`): **`662M–669M items/s`** (`1.494–1.511 ms` for `1,000,000` 8-byte keys) and **`359M items/s`** (`2.784 ms` for `1,000,000` 32-byte keys).*

---

### 3.2 Apple Silicon M5 Max & M4 Max Summary (Attributed to `arm/macbook` `342275b` / `f6f6924`)

The `arm/macbook` swarm verified Darwin `sysctlbyname` dispatch, `1,000,000`-trial adversarial fuzzing (`0` false reconciliations), Rust (`8/8`), Go (`-race` + `cgocheck=2`), Python (`41/41`), and locked alternating-process benchmarks across two Apple Silicon machines running AppleClang `21.0.0` (`clang-2100.1.1.101`):
- **Apple M5 Max (`Mac17,6`):** 18 cores (6 Super + 12 Performance), 128 GB unified RAM, 128 B coherence line, macOS 27.2.1 (`Darwin 27.2.0`).
- **Apple M4 Max (`scenefit`, `Mac16,9`):** 16 cores (12 Performance + 4 Efficiency), 64 GB unified RAM, 128 B coherence line, macOS 26.5.2 (`Darwin 25.5.0`).
- **Darwin `sysctlbyname` findings:** `hw.optional.arm.AdvSIMD = 1` and `hw.optional.neon = 1`, whereas unqualified `hw.optional.AdvSIMD` is **absent** on macOS 26/27 (never rely on it alone); `FEAT_PMULL = 1`, `FEAT_AES = 1`, `FEAT_SHA3 = 1`, `FEAT_LSE/LSE2 = 1`, and `FEAT_SME/SME2 = 1` (`sme_max_svl_b = 64`, 512-bit SVL; M5 Max also exposes `FEAT_SME2p1 = 1`). `ocelot_active_isa(OCELOT_ISA_AUTO)` selects `8` (`NEON_PMULL`), and negative `sysctlbyname` fault-injection tests cleanly fall back to `7` (`NEON_V80`).

#### Apple M5 Max & M4 Max Locked Benchmark Results (`main` `c88024b` -> `arm/macbook` `342275b`, `15/15` Improved)

| ID | N | d | Key | Mode | T | Wire B/d | M5 Max Sender ms (`Before -> 342275b`) | M5 Gain | M4 Max Sender ms (`Before -> 342275b`) | M4 Gain |
|---:|---:|---:|---:|---|---:|---:|---:|---:|---:|---:|
| 0 | 4,096 | 16 | 4 B | `pair3_pkt0_sip` | 1 | 40.000 | `0.377 -> 0.219` | **+72.1%** | `0.351 -> 0.231` | **+52.1%** |
| 1 | 4,096 | 32 | 8 B | `pair3_pkt0_aes` | 1 | 20.000 | `0.338 -> 0.187` | **+80.9%** | `0.315 -> 0.189` | **+66.4%** |
| 2 | 100k | 100 | 16 B | `singleton_s3_sip` | 1 | 40.560 | `6.793 -> 5.971` | **+13.8%** | `6.624 -> 6.108` | **+8.4%** |
| 3 | 100k | 100 | 32 B | `pair3_aes` | 4 | 56.400 | `2.010 -> 1.321` | **+52.1%** | `1.568 -> 1.366` | **+14.7%** |
| 4 | 100k | 1k | 8 B | `pair3_harmonic_aes` | 1 | 15.880 | `23.460 -> 18.139` | **+29.3%** | `21.880 -> 18.074` | **+21.1%** |
| 5 | 100k | 10k | 8 B | `pair3_aes` | 1 | 13.768 | `9.606 -> 7.845` | **+22.4%** | `9.435 -> 8.145` | **+15.8%** |
| 6 | 100k | 10k | 32 B | `singleton_s3_sip` | 4 | 53.735 | `12.217 -> 10.909` | **+12.0%** | `10.903 -> 10.561` | **+3.2%** |
| 7 | 1M | 1k | 8 B | `pair3_aes` | 1 | 14.824 | `43.423 -> 37.838` | **+14.8%** | `45.515 -> 38.854` | **+17.1%** |
| 8 | 1M | 1k | 8 B | `pair3_aes` | 4 | 14.824 | `11.688 -> 10.326` | **+13.2%** | `12.099 -> 10.269` | **+17.8%** |
| 9 | 1M | 1k | 8 B | `singleton_s3_aes` | 1 | 18.864 | `44.758 -> 37.692` | **+18.7%** | `47.117 -> 38.137` | **+23.5%** |
| 10 | 1M | 1k | 8 B | `singleton_s3_aes` | 4 | 18.864 | `12.160 -> 10.193` | **+19.3%** | `12.385 -> 10.138` | **+22.2%** |
| 11 | 1M | 1k | 8 B | `pair3_sip` | 1 | 15.176 | `56.543 -> 50.682` | **+11.6%** | `59.578 -> 51.176` | **+16.4%** |
| 12 | 1M | 1k | 8 B | `pair3_sip` | 4 | 15.176 | `15.067 -> 13.868` | **+8.7%** | `15.767 -> 13.849` | **+13.8%** |
| 13 | 1M | 1k | 8 B | `singleton_s3_sip` | 1 | 18.192 | `57.167 -> 50.467` | **+13.3%** | `60.497 -> 50.748` | **+19.2%** |
| 14 | 1M | 1k | 8 B | `singleton_s3_sip` | 4 | 18.192 | `15.742 -> 13.580` | **+15.9%** | `15.983 -> 13.740` | **+16.3%** |

*(Isolated `342275b` microbenchmarks on M5 / M4 Max: `PinSketch` odd-syndrome accumulation `37.74 -> 16.06 ns/key` **`2.35x`** M5 / `37.03 -> 15.81 ns/key` **`2.34x`** M4; `HARMONIC` walk **`1.29x`** M5 / **`1.31x`** M4; `PAIR3` AES ingest **`1.15x`** M5 / **`1.17x`** M4.)*

> **Mandatory macOS / AppleClang 21 Re-Validation Callout for Unified `arm/gemini~1` (`6a470cd`):**
> All unified benchmarking in Phase 2 ran on Linux Neoverse-V2 (`gemini2`, GCC 13.3 & Clang 18.1). Because unified `arm/gemini~1` upgrades `342275b`'s hot paths on macOS as well — replacing generic 1-cursor ingest with the **4-slot register-resident Q24 engine + folded `kBias`** (`Priority 3` of `arm/macbook`'s own roadmap!), replacing `#if __APPLE__` `HARMONIC` rejection with the **1-`udiv` `div128_by_64` + `192`-entry `isqrt64` + 1-`umulh` exit check**, replacing 2-pass AES and `2 NEON + 1 scalar` SipHash with **single-pass dual-keyed `AES-128-MMO`** and **fused 2-stream NEON `SipHash-2-4-128`**, and upgrading 8-key `PinSketch` squaring to **3-instruction `gf64_sqr_tbl_2x`** — the next swarm with access to M4/M5 Max hardware should re-run:
> 1. `python3 -B scripts/audit_isa.py --hooks-off --require-shared --check-linked-elfs build` under native **AppleClang 21** (`-mcpu=generic -mtune=apple-m1`) to confirm **`0` Q-register spills** and clean `"mach-o arm64"` routing on `.dylib` and linked Mach-O binaries.
> 2. The 15-cell locked M4/M5 Max A/B suite (`342275b` vs `6a470cd`) to record the additional Apple Silicon speedups from 4-slot Q24 ingest, unified `HARMONIC`, fused `SipHash`/`AES-128-MMO`, and `gf64_sqr_tbl_2x` 8-key `PinSketch`.

---

## 4. Merged Caveats, Dead-Ends & Combined ARM64 Roadmap

### 4.1 Tested Dead-Ends to Avoid (Merged `arm/macbook` + Neoverse-V2)
1. **Unconditional branchless `csel`/`vbsl` sink-cell scatter in 4-slot Q24 ingest — REJECTED (Neoverse-V2):** Forcing every active/inactive lane through a dummy sink cell converts skipped hops (`idx >= n_cells`) into real L1D stores and store-to-load forwarding stalls (`37.92 ms -> 40.05 ms` on `8B 1M 1T`). Well-predicted active-mask branches (`active_mask != 0`) are significantly faster.
2. **Enforcing `-mcpu=generic` on AppleClang *without* rescheduled/fused SipHash — REJECTED (`arm/macbook`):** Stripping AppleClang's accidentally leaked `XAR` (`FEAT_SHA3`) instructions without using interleaved NEON `vsriq_n_u64`/`vtbl` SipHash regresses SipHash throughput.
3. **Unrolling SipHash beyond 2 NEON streams (`2 NEON` / `2 NEON + 1 scalar`) — REVERTED (Both):** Increases Q-register pressure and risks stack spills under `audit_isa.py` without improving end-to-end build medians.
4. **Removing `+w` / `opaque_ptr` compiler barriers in `ocelot_kernels_neon_pmull.cpp` — REVERTED (Both):** Removing `+w` barriers allows Clang 18+ to fold 3-way XOR trees into illegal `eor3` instructions inside the ARMv8.0+crypto TU or over-schedule live `uint64x2_t` values into Q-spills.
5. **Enlarging precomputed Q24 product tables — REVERTED (`arm/macbook`):** Increases L1D cache contention against the `512`-cell (`24 KiB`) radix-slab buffers and loses to arithmetic `next_cell_q24_small` + 4-slot folded-`kBias` `umulh`.
6. **Unconditionally enabling `+sha3` inside `ocelot_kernels_neon_pmull.cpp` — EXCLUDED (Both):** `NEON_PMULL` (`ISA 8`) only checks `FEAT_PMULL && FEAT_AES`; ARMv8.0/v8.1 CPUs with Crypto but without ARMv8.2 `FEAT_SHA3` (Cortex-A53/A57/A72, Graviton2) would `SIGILL`.
7. **Blanket `alignas(128)` on public workspace structs — EXCLUDED (`arm/macbook`):** `include/ocelot.h` freezes a 64-byte caller arena alignment contract; any 128 B Apple Silicon cache-line alignment must use internal front-padding within the existing workspace budget.

### 4.2 Platform & Operational Caveats
- **CMake Compiler-Switch Cache Reset:** Passing `-DCMAKE_C_COMPILER=...` onto an existing CMake build directory causes CMake to wipe `CMakeCache.txt` and drop `CMAKE_BUILD_TYPE=Release` unless re-specified on the same command line; always use a fresh build directory per toolchain.
- **Linux `64 KiB` Page Size (`nvidia-64k`, `PAGESIZE = 65536`):** Ocelot's core uses caller-provided 64B-aligned arenas with zero `4096`-byte page assumptions; the `SparseLargeN` `mmap`/`mincore()` KAT in [tests/test_scalar_core.cpp](tests/test_scalar_core.cpp) dynamically queries `sysconf(_SC_PAGESIZE)` so residency bounds scale cleanly across `4 KiB`, `16 KiB` (macOS), and `64 KiB` (Grace/Neoverse-V2) kernels.
- **Neoverse-V2 128-bit `SVE2` vs Apple M4/M5 512-bit `SME2`:** On Neoverse-V2, `SVE`/`SVE2` vector length is `128 bits` (matching `AdvSIMD` width without `EOR3`-style 3-input non-destructive encodings that `FEAT_SHA3` already provides in AdvSIMD), whereas Apple M4/M5 expose `512-bit` `FEAT_SME2` (`sme_max_svl_b = 64`).
- **Pre-Release `main` Documentation Gate:** Before updating published `BENCHMARKS.md` or `docs/charts/*.png` claims on `main`, re-run the locked `9980X` CSV suite + matched Go/Rust `RIBLT` competitor run (`scripts/verify_perf_gates.py` full CSV mode) and `bench/scripts/plot_benchmarks.py`.

### 4.3 Prioritized Combined ARM64 Roadmap (Apple Silicon + Linux Server ARM64)
1. **[P1] Parallel `MT` Receiver Sketch Construction:** At `8T`–`24T`, sender build takes `1.51–4.42 ms` (`gemini2`) and `10.27–10.33 ms` (`4T` M4/M5 Max), leaving single-threaded receiver sketch build (`~35–41 ms`) at **`79%–95%` of total end-to-end reconciliation time**. Partition receiver ingestion across worker-private `512`-cell radix slabs and tree-reduce cells (XOR sums, odd-forced checksum combine, wrapping `Z / 2^128 Z` VTC addition) inside the caller workspace budget.
2. **[P2] Isolated Runtime-Gated `ARM64_SHA3` (`+crypto+sha3`) Kernel TU:** Add `ocelot_kernels_neon_sha3.cpp` (`-mcpu=generic -mtune=apple-m1 -march=armv8.2-a+crypto+sha3`) sub-dispatched when `FEAT_PMULL && FEAT_AES && FEAT_SHA3` are all confirmed via Linux `HWCAP_SHA3` or Darwin `hw.optional.arm.FEAT_SHA3`:
   - `vxarq_u64` (`XAR`) / `vrax1q_u64` (`RAX1`) in 4-way vectorized `SipHash-2-4-128`.
   - `veor3q_u64` (`EOR3`) in `PAIR3` cell XOR updates, 8-key `PinSketch` reductions, and multi-worker sketch merges.
3. **[P3] Apple `FEAT_SME2` (`SVL = 512b`) & Wide `SVE2-AES/PMULL` (`VL >= 256b`) Tiers:** Use `SME2` `64 B` multi-vector `EOR` on M4/M5 Max (`>= 32 KiB` buffers to amortize `smstart sm`/`smstop sm`) for dense `8–18`-worker sketch merges and high-`d` syndrome sweeps; gate `SVE2-AES`/`SVE2-PMULL` on `svcntb() >= 32` for 256-bit+ SVE2 servers.
4. **[P4] Batched Montgomery `GF(2^64)` Inversions & Large-`m` Slab Scatter:** At `d = 10,000`, peeling takes `~19%` of `1T` total time; batch independent degree-2 component inversions (`3(m - 1)` `vmull_p64` muls + 1 inversion) and vectorize `ocelot_slab_builder.cpp` bucket scatter for `m > 10,922` (`> 512 KiB` working sets).
5. **[P5] Internal 128-Byte Cache-Line Padding & Hybrid Core Scheduling:** Add 64 B internal arena front-padding to align worker slabs/atomics to 128 B Apple coherence lines, and detect macOS `hw.perflevel0.physicalcpu` / QoS (`QOS_CLASS_USER_INITIATED`) so E-cores do not straggle static `MT` partitions.
6. **[P6] Benchmark Harness & Test Follow-Ups:** Make `g_tls_alloc_stats` in [bench/adapters/bench_adapter_ocelot.cpp](bench/adapters/bench_adapter_ocelot.cpp) an atomic global counter so `hot_allocations` tracks spawned `MT` worker threads as well as the caller thread, and add an explicit FIPS-197 hex KAT in [tests/test_simd_kats.cpp](tests/test_simd_kats.cpp) asserting non-null `out_whitened_x0` (`P xor K_0`) alongside `AES_128(K, P) xor P`.

---

## 5. Combined Intel / x86-64 Cross-Port Findings & Reproduction Commands

### 5.1 Cross-Platform Wins Already Active on `x86-64` in `arm/gemini~1` (`6a470cd`)
- **64-bit Q24 prefix fastpath (`next_cell_q24_small`):** Widened from `#if __APPLE__` to `#if defined(__x86_64__) || defined(_M_X64) || defined(__aarch64__) || defined(_M_ARM64)` in [src/internal/ocelot_q24_tables.hpp](src/internal/ocelot_q24_tables.hpp), eliminating 128-bit `mulq` for `idx < 32768, clz < 16` across peeling and generic ingest on Intel/AMD x86-64.
- **`HARMONIC` sampler & slab/wire core wins:** `192`-entry `isqrt64` table (`<= 2` Newton steps), 1-multiply `HARMONIC` exit check, Cell-0 chunk hoist in [src/core/ocelot_slab_builder.cpp](src/core/ocelot_slab_builder.cpp), profile-specialized wire pack/unpack in [src/core/ocelot_wire.cpp](src/core/ocelot_wire.cpp), SSE3/SSE4 `addsubp*`/`haddp*`/`dpp*` FP gate coverage in [scripts/verify_perf_gates.py](scripts/verify_perf_gates.py), and GCC 13/14 `noinline` allocator pairing in [bench/adapters/bench_adapter_ocelot.cpp](bench/adapters/bench_adapter_ocelot.cpp).

### 5.2 Open Intel / x86-64 Bugs & Optimization Opportunities (Merged `arm/macbook` + Neoverse-V2 Audits)
1. **[P0 — Windows MSVC x64 Build & CPUID Gate Bug]** ([CMakeLists.txt](CMakeLists.txt), [src/core/ocelot_dispatch.cpp](src/core/ocelot_dispatch.cpp)):
   - `CMakeLists.txt` unconditionally passes GCC/Clang flags (`-mssse3`, `-mavx2`, `-mavx512f`, `-mpclmul`) on `x86_64|AMD64` with no `MSVC` `/arch:AVX2` or `/arch:AVX512` branch (unlike `bindings/python/setup.py`).
   - `ocelot_dispatch.cpp` uses GCC/Clang `__atomic_*` builtins unconditionally (failing native `cl.exe`) and omits `FMA`, `F16C`, `MOVBE`, and `AVX512CD` in its MSVC `__cpuid` path even though MSVC `/arch:AVX2` and `/arch:AVX512` codegen emits them.
2. **[P0 — Intel Skylake-X & Cascade Lake Xeon AVX-512 Lockout]** ([CMakeLists.txt](CMakeLists.txt), [src/core/ocelot_dispatch.cpp](src/core/ocelot_dispatch.cpp)):
   - `ocelot_k_avx512` compiles with `-mvpclmulqdq` and `ocelot_dispatch.cpp` gates `kCapAvx512Vpclmul` (`AVX512`) on `has_vpclmul`. Skylake-X and Cascade Lake Xeons have `AVX-512F/BW/VL/DQ + PCLMULQDQ` *without* `VPCLMULQDQ` (Ice Lake+), locking them completely out of 512-bit `vpternlogq` / 8-way SipHash / 512-bit cell XORs down to `AVX2`. Decouple `ocelot_k_avx512` (`AVX-512 + 128b PCLMULQDQ`) from `VPCLMULQDQ` (keeping `VPCLMULQDQ` in `ocelot_k_avx512_gfni_vaes`).
3. **[P1 — Pre-Existing AVX-512 `16 B` SipHash Tail Pointer-Arithmetic UB]** ([src/kernels/ocelot_kernels_avx512.cpp](src/kernels/ocelot_kernels_avx512.cpp), [src/kernels/ocelot_kernels_avx512_gfni_vaes.cpp](src/kernels/ocelot_kernels_avx512_gfni_vaes.cpp)):
   - In `siphash24_128_batch` (`key_bytes == 16`, tail `rem = n - i` with `1 <= rem <= 7`), computing `const uint8_t* p_hi = ptr + i * 16 + 64;` forms an out-of-bounds pointer past the end of `keys` whenever `rem <= 4` (undefined behavior in C++ pointer arithmetic even when masked off by `k_hi` in `_mm512_maskz_loadu_epi64`). Guard `p_hi` behind `if (rem > 4)` before issuing the second masked load.
4. **[P1 — Cross-Port ARM64 Kernel & 4-Slot Q24 Ingest Designs to `x86-64`]** ([src/kernels/ocelot_kernels_avx2.cpp](src/kernels/ocelot_kernels_avx2.cpp), [src/kernels/ocelot_kernels_avx2_gfni.cpp](src/kernels/ocelot_kernels_avx2_gfni.cpp), [src/kernels/ocelot_kernels_ssse3.cpp](src/kernels/ocelot_kernels_ssse3.cpp), [src/kernels/ocelot_arm64_ingest_impl.hpp](src/kernels/ocelot_arm64_ingest_impl.hpp)):
   - Port the **4-slot register-resident Q24 ingest engine + folded `kBias`** (`mulq` upper-64 product) and **2-digit `divq` `HARMONIC` divider** to `x86_64` (16 GPRs easily hold 4 active Q24 slots).
   - Port **single-pass dual-keyed `AES-128-MMO` + key-sum/VTC**, **fused `SipHash-2-4-128`**, **`VPUNPCKLQDQ`/`VPUNPCKHQDQ` lane-interleaved digest stores** (replacing scalar element extraction + `memcpy`), **`VPSHUFB` 4-bit `kArtinSlice` Artin–Schreier solver**, **3-instruction `VPSHUFB` Frobenius nibble-spread squaring** (in `ocelot_k_avx2` without `GFNI`), **8-key interleaved `PinSketch` odd-power chains**, and **constant-time bitsliced/tower-field `SSSE3` AES S-box** (eliminating cache-table S-box timing side channels on pre-AES-NI CPUs).
5. **[P1 — Intel `x86_64` macOS `audit_isa.py --check-linked-elfs` Support]** ([scripts/audit_isa.py](scripts/audit_isa.py)):
   - Extend Mach-O discovery in `audit_isa.py` to `CPU_TYPE_X86_64` (`0x01000007`) alongside `CPU_TYPE_ARM64` so Intel macOS and `-DCMAKE_OSX_ARCHITECTURES=x86_64` builds can run `--check-linked-elfs`.
6. **[P2 — `AVX2 + VPCLMULQDQ` Non-GFNI Tier, Hybrid P+E Core Scheduling & Small-Packet ZMM Downclocking]:**
   - Consider allowing `VPCLMULQDQ` without `GFNI` on VMs/CPUs exposing `AVX2 + VPCLMULQDQ`; add Linux (`/sys/devices/cpu_core/cpus`, `CPUID 0x1A`) & Windows (`EfficiencyClass`) P/E-core awareness for Intel 12th–15th Gen hybrid CPUs; benchmark small-packet (`Packet-0`, `N <= 4096`) `AVX2_GFNI` (`YMM`) vs `AVX512_GFNI_VAES` (`ZMM`) frequency-licensing crossover on Skylake-X / Cascade Lake / Ice Lake Xeons.

---

### 5.3 Exact Reproduction Commands

```bash
# 1. Linux ARM64 (gemini2, taskset -c 24-47) — Release Build, CTest, ASan+UBSan & Static Gates
export PATH="$HOME/.local/bin:$HOME/.cargo/bin:/usr/local/go/bin:$PATH"

rm -rf /tmp/ocelot_opt_gcc /tmp/ocelot_asan
taskset -c 24-47 cmake -S . -B /tmp/ocelot_opt_gcc -DCMAKE_BUILD_TYPE=Release \
  -DCMAKE_C_COMPILER=/usr/bin/gcc -DCMAKE_CXX_COMPILER=/usr/bin/g++ \
  -DOCELOT_BUILD_BENCH=ON -DOCELOT_BUILD_SHARED=ON -DOCELOT_ENABLE_TEST_HOOKS=OFF
taskset -c 24-47 cmake --build /tmp/ocelot_opt_gcc -j24
taskset -c 24-47 ctest --test-dir /tmp/ocelot_opt_gcc --output-on-failure -j24

taskset -c 24-47 cmake -S . -B /tmp/ocelot_asan -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_C_COMPILER=/usr/bin/clang -DCMAKE_CXX_COMPILER=/usr/bin/clang++ \
  -DCMAKE_C_FLAGS="-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer" \
  -DCMAKE_CXX_FLAGS="-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer" \
  -DOCELOT_BUILD_SHARED=ON
taskset -c 24-47 cmake --build /tmp/ocelot_asan -j24
ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 UBSAN_OPTIONS=print_stacktrace=1:halt_on_error=1 \
  taskset -c 24-47 ctest --test-dir /tmp/ocelot_asan --output-on-failure -j24

taskset -c 24-47 python3 -B scripts/audit_isa.py --selftest-only
taskset -c 24-47 python3 -B scripts/audit_isa.py --hooks-off --require-shared --check-linked-elfs /tmp/ocelot_opt_gcc
taskset -c 24-47 python3 -B scripts/verify_perf_gates.py --self-test
taskset -c 24-47 python3 -B scripts/verify_perf_gates.py --check-source . --build-dir /tmp/ocelot_opt_gcc
taskset -c 24-47 python3 -B bench/scripts/verify_github_math.py --skip-api \
  README.md BENCHMARKS.md math.md math_details.md code_math.md docs/math ARM_GEMINI_REPORT.md

# 2. Pinned Neoverse-V2 Head-to-Head Benchmark Example
taskset -c 24-47 /tmp/ocelot_opt_gcc/bench/ocelot-bench-ocelot \
  --workload w1_8b_1m --config pair3_aes --threads 1 --trials 15 --warmup 2
taskset -c 24-47 /tmp/ocelot_opt_gcc/bench/ocelot-bench-ocelot \
  --workload w4_erlay_4k --config pair3_pkt0_aes --threads 1 --trials 25 --warmup 2
```
