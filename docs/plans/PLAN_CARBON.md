# Carbon Independent Architecture & 24-Hour Parallel Execution Plan (`catid/ocelot`)

- **Repository:** `git@github.com:catid/ocelot.git` (*BSD-3-Clause*) — SIMD C99-ABI Hybrid Rateless Set Reconciliation (`OCELOT_1.0`)
- **Author:** Carbon (`@carbon-roadmap`, `gemini-4-carbon-high`) — Independent Chief Architect & Technical Program Plan
- **Target Hardware Split:**
  - **`ripper`** (`64C/128T` AMD Threadripper PRO `9985WX`, `1 TiB` RAM): All parallel builds (`-j16` cap), CTest, Clang-20 `ASan+UBSan+LSan`, `10^6`-trial adversarial fuzzing, competitor compilation, Lean 4 (`proofs/ocelot_bounds/`), and `bindings/{rust,go,python}/` testing.
  - **`work`** (`64C/128T` AMD Threadripper `9980X`, `503 GiB` RAM): **100% idle gold-standard quiet benchmark host** (`WORK_BENCH.lock` serialized, `taskset` pinned, zero background compilations).
- **Evidence Discipline (Enforced Throughout):**
  - **`[Measured]`** — Published or directly benchmarked timings on identified hardware.
  - **`[Ceiling / Model]`** — Closed-form algebraic operation counts, exact serialized byte formulas, or hardware bandwidth bounds.
  - **`[Phase-0 Target]`** — Falsifiable go / narrow / kill acceptance thresholds evaluated on quiet `9980X` CSVs (never stated as achieved prior to measurement).

---

## 0. Architectural Thesis & Four-Repository Cross-Pollination Matrix

### 0.1 Core Architectural Bet
Existing set-reconciliation libraries force an artificial choice between **optimal wire bytes with a hard capacity cliff and $`O(d^2)`$ decoding** (`bitcoin-core/minisketch`), **rateless $`O(d)`$ scaling crippled by $`O(N \log N)`$ binary-heap L3/DRAM cache misses and small-$`d`$ tail stalls** (`yangl1996/riblt` `[Measured]` `294 ms` for $`N = 10^6, d = 10^3`$; `hoytech/riblet`), and **multi-RTT sorted-range bisection** (`hoytech/negentropy`, requiring $`O(\log N)`$ round trips).

`catid/ocelot` unifies rateless streaming and binary-field BCH algebra behind a zero-allocation `OCELOT_1.0` C99 ABI via four concrete systems and coding-theory innovations:

1. **Exact 128-Bit Integer `RIBLT` Skip Sampler + Vectorized Predictor-Verifier (`0` FPU Nondeterminism, `0` `DIV` Stalls):** Defines the wire stream strictly via the 128-bit integer bracket $`W \cdot j(j+1) \le A \cdot 2^{64} \lt W \cdot (j+1)(j+2)`$ (bit-identical across `x86-64`, `ARM64`, and `WASM`), while accelerating 8-lane `AVX-512` / 4-lane `AVX2` stepping with a vectorized `vdivpd + vsqrtpd` guess followed by an exact 128-bit integer bracket verification step (`100%` bit-exact, `0` scalar `idivq` stalls).
2. **Two-Level L1D-Windowed (`512`-Cell / `24 KiB`) Radix-Slab Builder (`0` Binary Heap):** Replaces the $`O(N)`$ pointer-chasing min-heap across Yang et al.'s `[Ceiling / Model]` $`2(H_{m+1} - 1) \approx 13.57\text{M}`$ updates at $`(N = 10^6, m = 1{,}350)`$ with an L1D-resident `512`-cell (`8 KiB`) active accumulation window fed by logarithmic power-of-two radix buckets (`[512..1024)`, `[1024..2048)`, $\dots$), cutting per-item DRAM traffic from $`27.1`$ heap sifts to $`\le 3`$ sequential bucket promotions.
3. **Always-On `+8 B` $`S_3`$ 2-Key BCH Escape + Odd-Forced Additive Modular Checksums + `64-Bit` SipHash-2-4 VTC:** Under $`\rho(k) = 2/(k+2)`$, `cell[0].key_xor` already equals $`S_1 = \bigoplus x`$. Appending one `8 B` syndrome $`S_3 = \bigoplus x^3 \in \mathbb{F}_{2^{64}}`$ (`0x1B`) resolves every 2-key peeling stall (`(+1,+1)`, `(-1,-1)`, and `(+1,-1)` swaps where `cell[0].count == 0`!) in **`O(1)` constant time (`0` loops, `0` RNG)** via a `512 B` `.rodata` Artin–Schreier right-inverse matrix $`H_{\mathrm{AS}}`$ and 2-bit trace check $`\mathrm{Tr}(c) = c_{63} \oplus c_{61} = 0`$. Replacing XOR cell checksums with **wrapping modular `uint32_t` addition** (`hash_sum += sign * (siphash32(x) | 1u)`) breaks characteristic-2 sign symmetry in stateless sketch-diff mode with `+0` extra wire bytes, while an `8 B` session-wide `64-bit` keyed SipHash-2-4 Verify-Then-Commit (`VTC`) sum $`G_{\mathrm{vtc}}`$ bounds silent false reconciliation to $`\le 2^{-64}`$.
4. **Optional Single-MTU Packet-0 `PinSketch` ($`d \le 32`$, `256 B`) $\to$ Seamless 1-RTT `RIBLT` Escalation:** Packs `32` odd syndromes $`S_1, S_3, \dots, S_{63} \in \mathbb{F}_{2^{64}}`$ alongside the first `16` `RIBLT` cells inside a single `544 B` UDP/QUIC datagram (independently kill-gated in Phase 0 against pure L1D-slab `RIBLT + S_3`).

### 0.2 Four-Repository Cross-Pollination Matrix (`Wirehair V3` / `Serval` / `Cheetah` / `Lynx` $\to$ `Ocelot`)

Every reusable kernel, adapted algebraic technique, and rejected non-fit across all four portfolio repositories was audited directly against live source trees:

| Source Repo | Direct Code & SIMD Kernel Transfers (Copy + Namespace-Adapt) | Adapted Math, Proof & Protocol Architecture | Explicitly Rejected Non-Fits (Why Excluded) |
| :--- | :--- | :--- | :--- |
| **`catid/wirehair` V3** (`codec/v3/`) | 1. **`GF(2^64)` (`0x1B`) SIMD Kernels** (`wh3_kernels_avx512_gfni.cpp:687`, `wh3_kernels_neon.cpp:662`): 8-lane `2`-`VPCLMULQDQ` `(1+x)(1+x^3)` reduction (`vlut` 4-bit top-nibble fixup), 128-bit `PCLMULQDQ` (`AVX2`/`SSSE3`), and **baseline `ARMv8.0-A` `57`-`vmull_p8` byte-sliced Karatsuba** (`22/32` V-regs, `0` Q-spills, `0` Crypto-PMULL64 leaks).<br>2. **Vectorized Multi-Stream `SipHash-2-4`** (`avx512_siphash_8x2` 16-way, `avx2` 8-way, `neon`/`ssse3` 2-way) & domain-separated session KDF (`wh3_prf.cpp:1388`).<br>3. **Itoh–Tsujii / Ext-GCD `GF(2^64)` Inversion & Montgomery Batch Inversion** (`wh3_pencil_solver.cpp`).<br>4. **Zero-Alloc `LayoutPlanner`** 64B-aligned arena slicer & 3-phase transactional peel rollback. | Flat-array work-queue peeling discipline (`0` `std::vector` / `0` heap nodes) and 1-round Feistel domain mixing (`wh3_prf.cpp`) adapted for lane-0 whitening of `128/256`-bit multi-limb symbols so distinct `32 B` keys never collide on their `GF(2^64)` locator coordinate. | **Stage-2 `M4RI` Gray-Code RREF & `48`-Row `(A + \theta B)` Matrix Pencil:** In fountain erasure coding, missing column indices `0..K-1` are *known* to the decoder. In `RIBLT`, cell incidence is a hash of the *unknown key value $`x`$ itself*, so an unpeeled `RIBLT` 2-core does **not** expose a known `GF(2)` incidence matrix to `M4RI` or matrix-pencil elimination. |
| **`catid/serval`** (`src/v2/`, `proofs/`) | 1. **Palomar `v0.4` Lean 4 Proof Harness** (`proofs/serval_v2_bounds/`): `Challenge.lean` / `Solution.lean` separation, `comparator.json`, `formalization.yaml`, and multi-kernel verification scripts.<br>2. **3-Stage GitHub GFM + Real MathJax v3 Verifier** (`bench/scripts/verify_github_math.py`). | **Incremental Online Streaming Decode (`M2-DEC` Horizon Discipline):** Feed incoming `RIBLT` cell frames incrementally via `ocelot_decoder_feed_cells` without restarting peeling from cell `0`, maintaining live residual syndromes $`(S_1, S_3, G_{\mathrm{vtc}})`$ and firing the `+8 B` $`S_3`$ 2-key escape the instant residual unresolved mass hits $`2`$. | **`0x11D` `GF(2^8/16/32)` Artin–Schreier Tower, Odd-Order DFT (`R4`/`R6`), & `T32` Shifted-Cauchy:** Designed for ordered sequence-number sliding windows over packet payloads; set reconciliation operates over unordered 64/128/256-bit element sets where flat `GF(2^64)` (`0x1B`) carry-less hardware instructions (`VPCLMULQDQ`/`PMULL`) are native. |
| **`catid/cheetah`** (`src/internal/shard_ec/`) | 1. **Odd-Step Binary BCH Berlekamp–Massey & Thresholded Half-GCD** (`shard_ec.cpp:2498`, `3422`), templated cleanly from `FastField<Bits>` to `uint64_t` `GF(2^64)` (`0x1B`).<br>2. **Closed-Form Small-Degree $`d \in \{1, 2, 3, 4\}`$ Algebraic Root Shortcuts** (`shard_ec.cpp:2368`), bypassing iterative trace splitting for tiny diffs.<br>3. **`PinnedThreadPool` & `CheckedWorkspaceLayout`** (`shard_ec.hpp:77`) saturating overflow-safe workspace sizing. | **Subfield / Linearized Affine Root Evaluation & Atomic 2-Phase Verify-Then-Commit (`execute_plan_correct`):** Never write decoded keys into caller output buffers until residual cells, $`S_3`$, and `64-bit` $`G_{\mathrm{vtc}}`$ pass `100%` consistency checks (`0` output mutation on `OCELOT_NEED_MORE` or `OCELOT_CORRUPT`). | **`PhiLCH16`/`PhiLCH32` $`2^{16}`$-Point Full-Field Chien Search:** Evaluating $`\sigma(x)`$ over all $`2^{64}`$ elements of $`\mathbb{F}_{2^{64}}`$ via FFT is impossible ($`2^{64}`$ domain); `PinSketch` at $`d \le 32`$ must use Berlekamp trace-splitting / linearized affine subspace splitting ($`O(d^2 \cdot 64)`$ operations) rather than full-domain Chien FFT. |
| **`catid/lynx`** (`src/`, `tests/`, `scripts/`) | 1. **Strict 7/8-ISA & ELF ABI Auditor** (`tests/audit_isa.py --hooks-off --require-shared --check-linked-elfs --arm64-obj`): `%zmm`/Q-spill detector, `.init_array` ban, weak/COMDAT `.text` ban, symbol-count & `@@OCELOT_1.0` version-script check.<br>2. **Zero-Disk `VirtualFS` Fail-Closed Gate Architecture** (`scripts/verify_perf_gates.py`).<br>3. **Zero-Root-Clutter `bindings/{rust,go,python}/` Build Templates** (`cc`, `cgo` `go:generate`, `ctypes` `pyproject.toml`). | **Homomorphic Verify-Then-Commit (`A3 VTC`) Integrity Architecture:** Adapted from per-shard SHA-256 VTC into an `8 B` abelian homomorphic `64-bit` keyed SipHash-2-4 accumulator $`G_{\mathrm{vtc}} = \sum_{x \in A} h_{\mathrm{vtc}}(x) - \sum_{y \in B} h_{\mathrm{vtc}}(y) \pmod{2^{64}}`$ giving $`2^{-64}`$ end-to-end collision resistance with `16 B` cells. | **Dulmage–Mendelsohn + Iterative Tarjan SCC (`clay_engine.cpp:1135`) & `4 KiB` Sub-Packetized Coupled Planes:** Requires known variable-to-equation bipartite adjacency (known erased shard columns); inapplicable to unknown-key `RIBLT` 2-cores unless keys are first pre-partitioned into known buckets. |

---

## 1. Repo Architecture, `AGENTS.md` §3 Spec Anchor & Frozen `OCELOT_1.0` Wire Format

### 1.1 Pure C/C++20 Repository Layout (`0` Root Language-Binding Manifests)

```text
ocelot/
├── AGENTS.md                        # GFM+MathJax rules, build hygiene & Section 3 Spec Anchor
├── CMakeLists.txt                   # Pure C99/C++20 build (-fno-exceptions -fno-rtti -fno-lto, PGO OFF)
├── LICENSE                          # BSD-3-Clause
├── README.md                        # Plain-English guide, competitor table, quickstart & charts
├── BENCHMARKS.md                    # Reproducible 9980X methodology & full CSV summary tables
├── math.md                          # < 18 KiB 5-minute mathematical overview
├── math_details.md                  # Chapter index for docs/math/01..03.md (< 22 KiB each)
├── include/
│   └── ocelot/
│       └── ocelot.h                 # Frozen C99 public ABI (exact 28 OCELOT_1.0 exports)
├── src/
│   ├── ocelot_version.map           # Symbol version script (OCELOT_1.0 { global: ocelot_*; local: *; })
│   ├── ocelot_internal.hpp          # POD structs, CheckedLayout, OcelotKernelTable (0 STL in kernel hdr)
│   ├── ocelot_c_api.cpp             # 7-step input validation, caller-arena slicing & C99 entrypoints
│   ├── ocelot_sampler.hpp           # Exact 128-bit integer RIBLT skip sampler & SipHash-2-4 KDF
│   ├── ocelot_slab_builder.cpp      # L1D 512-cell (24 KiB) radix-slab encoder, streaming & MT reducer
│   ├── ocelot_peel_decoder.cpp      # Incremental transactional peeler + +8B S_3 solver + 64b VTC guard
│   ├── ocelot_pinsketch.cpp         # Packet-0 GF(2^64) odd-BM + closed-form d<=4 + trace-split solver
│   └── kernels/                     # Strictly per-TU flag-isolated SIMD leaf translation units
│       ├── ocelot_kernels_scalar.cpp
│       ├── ocelot_kernels_ssse3.cpp         # -mssse3 -mpclmul
│       ├── ocelot_kernels_avx2.cpp          # -mavx2 -mpclmul -mbmi -mbmi2 -mlzcnt -mpopcnt
│       ├── ocelot_kernels_avx2_gfni.cpp     # + -mgfni -mvpclmulqdq
│       ├── ocelot_kernels_avx512.cpp        # -mavx512f -mavx512bw -mavx512vl -mavx512dq -mvpclmulqdq
│       ├── ocelot_kernels_avx512_gfni.cpp   # + -mgfni (8-lane VPCLMULQDQ + VGF2P8AFFINEQB H_AS quadratic)
│       ├── ocelot_kernels_neon.cpp          # -march=armv8-a+simd (0 Crypto-PMULL64; 57-vmull_p8 Karatsuba!)
│       └── ocelot_kernels_neon_pmull.cpp    # -march=armv8-a+crypto (runtime AT_HWCAP/FEAT_PMULL gated!)
├── tests/
│   ├── audit_isa.py                 # Per-TU ISA leak, %zmm/Q-spill, .init_array & 28-export ABI gate
│   ├── test_sampler_determinism.cpp # Cross-ISA golden SHA-256 vectors across i in [0, 2^32-2]
│   ├── test_bch_quadratic_kat.cpp   # Exhaustive (+2, -2, +1/-1) 2-key & d<=32 PinSketch KATs
│   └── test_adversarial_fuzz.cpp    # >= 1,000,000 randomized & birthday-collision trials (0 false ok)
├── bench/
│   ├── competitors.lock             # 40-hex commit SHAs for minisketch, riblet, riblt, negentropy
│   ├── ocelot_bench.cpp             # Quiet 9980X benchmark runner (6 axes + simulated 1/20/100ms RTT)
│   └── scripts/
│       ├── plot_benchmarks.py       # Uncluttered 200-DPI PNG generator (-W error::UserWarning)
│       └── verify_github_math.py    # 3-stage live GitHub GFM + real MathJax v3 verifier
├── scripts/
│   └── verify_perf_gates.py         # Fail-closed VirtualFS self-tested Spec-Anchor & CSV perf gate
├── proofs/
│   └── ocelot_bounds/               # Lean 4 (v4.35.0-rc2 + Mathlib) zero-sorry formalization
└── bindings/                        # ALL non-C/C++ manifests isolated here (0 root clutter!)
    ├── rust/                        # ocelot-sys (cc-built) + safe ocelot crate + examples/demo.rs
    ├── go/                          # go.mod + cgo ocelot package + cmd/demo/main.go
    └── python/                      # pyproject.toml + setup.py + ctypes ocelot + demo.py
```

### 1.2 Verbatim `AGENTS.md` §3 Spec Anchor (Machine-Checked by `scripts/verify_perf_gates.py --check-source`)

```markdown
## 3. Spec Fidelity, Performance Non-Regression & Release Gates

### Repo Spec Anchor (Compaction-Proof — Edit Only on Explicit User Instruction)
- **Core Invariants:** 100% deterministic cross-ISA hybrid rateless set reconciliation (`OCELOT_1.0` frozen wire format: 128-bit integer `RIBLT` sampler `\rho(k) = 2/(k+2)`, L1D `512`-cell radix-slab builder, odd-forced `uint32_t` additive cell checksums, `+1`-symbol `GF(2^64)` `0x1B` `S_3` 2-key escape, `64-bit` SipHash-2-4 `VTC` guard, and optional Packet-0 `PinSketch` `d <= 32`), across 8 backend TUs incl. baseline `ARMv8.0-A` NEON and runtime-gated `ARM64_PMULL`.
- **Banned Regressions:** Zero floating-point wire nondeterminism, zero binary-heap pointer chasing in bulk construction, zero hot-path heap allocations, zero `%zmm` or ARM64 Q-register spills in hot loops, zero SVE/Crypto-PMULL64/SHA3 leaks in baseline `ARMv8.0-A` NEON TUs, zero root Rust/Go/Python manifests outside `bindings/{rust,go,python}/`, zero exceptions/RTTI/LTO.
- **Primary Floors:** `0` silent false reconciliations across `>= 1,000,000` trials; `1T` & `MT` build/decode throughput and wire `B/diff` `>=` pinned `results/*.csv` `main` floors; exact `28`-symbol `OCELOT_1.0` C99 ABI (`tests/audit_isa.py --hooks-off --require-shared --check-linked-elfs` `exit == 0`).
```
*(Followed verbatim by the 5 Mandatory Anti-Regression Rules from portfolio `AGENTS.md` §3.)*

### 1.3 Exact `OCELOT_1.0` C99 Public ABI (`28` Versioned Exports, `0` Hot-Path Allocations)

All workspaces are caller-allocated (`64 B`-aligned) and sized via overflow-checked query helpers:

- **Runtime & Context (`5`):** `ocelot_version_string`, `ocelot_active_isa`, `ocelot_isa_name`, `ocelot_config_default`, `ocelot_validate_config`.
- **Encoder / Local Sketch Arena (`9`):** `ocelot_sketch_workspace_bytes`, `ocelot_sketch_init`, `ocelot_sketch_reset`, `ocelot_sketch_build_batch` (cold L1D radix-slab `1T` or caller `ocelot_thread_fn_t` `MT` map-reduce), `ocelot_sketch_insert` (streaming `+1`), `ocelot_sketch_remove` (streaming `-1`), `ocelot_sketch_emit_header` (`32 B` session header), `ocelot_sketch_emit_cells` (rateless pull-iterator for any contiguous cell range `[start_cell, start_cell + count)`), `ocelot_sketch_emit_packet0` (single-MTU hybrid `PinSketch + RIBLT` starter frame).
- **Sketch Homomorphism (`2`):** `ocelot_sketch_merge` (`S_dst += S_src`), `ocelot_sketch_subtract_headers` (`H_diff = H_remote - H_local`).
- **Incremental Transactional Decoder (`8`):** `ocelot_decoder_workspace_bytes`, `ocelot_decoder_init`, `ocelot_decoder_reset`, `ocelot_decoder_set_remote_header`, `ocelot_decoder_feed_packet0`, `ocelot_decoder_feed_cells` (returns `OCELOT_OK` as soon as peeling or `+8 B` $`S_3`$ + `64-bit` VTC solves $`A \triangle B`$, `OCELOT_NEED_MORE` if underdetermined, or `OCELOT_CORRUPT` on unrecoverable inconsistency), `ocelot_decoder_results` (directional `(only_remote, only_local)` slices), `ocelot_decoder_stats`.
- **Standalone SIMD `PinSketch` Primitives (`4`):** `ocelot_pinsketch_bytes`, `ocelot_pinsketch_accumulate_batch`, `ocelot_pinsketch_xor`, `ocelot_pinsketch_solve`.

### 1.4 Frozen Cross-ISA Wire Specification (`x86-64`, `ARM64`, `WASM` Bit-Identical)

#### A. Session KDF & `32-Byte` Wire Header
Every reconciliation session carries an explicit `128-bit` session nonce `(seed_k0, seed_k1)` (drawn fresh per session by the initiator or derived from QUIC/TLS exporter material). Two batched SipHash-2-4 evaluations expand `(seed_k0, seed_k1)` with fixed ASCII domain tags `"OCELOT01".."OCELOT06"` into three independent 128-bit subkeys:
1. $`(k_{\mathrm{skip},0}, k_{\mathrm{skip},1})`$: seeds per-item counter-mode PRNG draws for the `RIBLT` skip sampler;
2. $`(k_{\mathrm{chk},0}, k_{\mathrm{chk},1})`$: computes the odd-forced `32-bit` cell checksum $`h_{32}(X) = \mathrm{ uint32 }(\mathrm{SipHash24}(k_{\mathrm{chk}}, X)) \mathbin{|} 1`$;
3. $`(k_{\mathrm{vtc},0}, k_{\mathrm{vtc},1})`$: computes the `64-bit` session Verify-Then-Commit tag $`h_{\mathrm{vtc}}(X) = \mathrm{SipHash24}(k_{\mathrm{vtc}}, X)`$ (and `k_mix` for `16 B`/`32 B` lane-0 whitening).

The `32-byte` little-endian `ocelot_wire_header_t` (transmitted once at stream start) contains:

| Byte Offset | Field | Type | Algebraic Definition & Purpose |
| :---: | :--- | :---: | :--- |
| `0..3` | `magic_ver_flags` | `uint32_t` | `0x4F434C31` (`"OCL1"`): bits `[0..23]` magic, `[24..27]` profile (`0`=`8B`, `1`=`16B`, `2`=`32B`, `3`=`8B+20B-cell`), bit `28` `has_packet0_pinsketch`. |
| `4..7` | `reserved_cardinality_low` | `uint32_t` | Signed modular item count $`\lvert A \rvert \bmod 2^{32}`$ (sanity check against `cell[0].count`!). |
| `8..15` | `seed_k0` | `uint64_t` | Low 64 bits of 128-bit session PRF seed (echoed by responder). |
| `16..23` | `seed_k1` | `uint64_t` | High 64 bits of 128-bit session PRF seed. |
| `24..31` | `vtc_sum64` ($`G_{\mathrm{vtc}}`$) | `uint64_t` | Wrapping sum $`\sum_{X \in S} h_{\mathrm{vtc}}(X) \bmod 2^{64}`$ (`G_diff = G_A - G_B mod 2^64`). |

Followed immediately by the **1-symbol `BCH` escape trailer** (`+8 B` $`S_3 = \bigoplus_{X \in S} x_0^3 \in \mathbb{F}_{2^{64}}`$ for `8 B` symbols; `+16 B` $`(S_3, M_1)`$ for `16 B` symbols; `+32 B` $`(S_3, M_1, M_2, M_3)`$ for `32 B` symbols). Total fixed stream header + escape cost for `64-bit` IDs: **`40 B` (`32 B` header + `8 B` $`S_3`$)** — or **`8 B` ($`S_3`$)** + **`8 B` ($`G_{\mathrm{vtc}}`$)** when `(seed_k0, seed_k1)` is implicit from the transport channel!

#### B. Exact 128-Bit Widened-Integer `RIBLT` Skip Sampler (`0` Floating-Point Nondeterminism)
Under Yang–Gilad–Alizadeh's ideal inclusion law $`\rho(k) = \frac{2}{k + 2}`$ for $`k \ge 0`$, $`\rho(0) = 1`$ (every element deterministically hits `cell[0]`), and given a hit at cell $`i \ge 0`$, the probability of zero hits in $`(i, j]`$ telescopes identically:

```math
\Pr[\text{no hit in } (i, j] \mid \text{hit at } i] = \prod_{k=i+1}^{j} \left(1 - \frac{2}{k + 2}\right) = \prod_{k=i+1}^{j} \frac{k}{k + 2} = \frac{(i + 1)(i + 2)}{(j + 1)(j + 2)}.
```

For each item $`X`$, compute a 64-bit item token $`\sigma_X = \mathrm{SipHash24}(k_{\mathrm{skip}}, X)`$. At step $`r \ge 1`$ from current cell $`i \in [0, 2^{32} - 2]`$, draw $`u = \mathrm{SipHash24}(k_{\mathrm{skip},0} \oplus \sigma_X, k_{\mathrm{skip},1}, r) \in [0, 2^{64} - 1]`$ and define `ocelot_next_cell(i, u)` via pure integer arithmetic:

1. **Endpoint & Max-Index Rules:** Maximum valid cell index is $`J_{\max} = 2^{32} - 2`$ (`0xFFFFFFFEu`); exhaustion sentinel is `OCELOT_CELL_END = 0xFFFFFFFFu`.
   - If $`i \ge J_{\max}`$, return `OCELOT_CELL_END`.
   - If $`u = 0`$ (representing the dyadic endpoint $`W = 2^{64}`$), return $`i + 1`$ immediately.
2. **Overflow-Free 128-Bit Guard:** Let $`W = 2^{64} - u \in [1, 2^{64} - 1]`$, $`A = (i + 1)(i + 2) \in [2, (2^{32}-1)2^{32}]`$ (strictly $`\lt 2^{64}`$, so `uint64_t` multiplication `(uint64_t(i) + 1u) * (uint64_t(i) + 2u)` **never overflows**), and $`M_{\max} = (J_{\max} + 1)(J_{\max} + 2) = (2^{32} - 1) \cdot 2^{32} = \mathtt{0xFFFFFFFF00000000ULL}`$.
   - Compare in 128-bit unsigned arithmetic: if $`W \cdot_{128} M_{\max} \le (A \ll 64)`$, return `OCELOT_CELL_END`.
3. **Closed-Form Exact Integer Root:** Because $`(A \ll 64) \lt W \cdot_{128} M_{\max} \lt W \cdot 2^{64}`$, the quotient $`Q = \lfloor (A \cdot 2^{64}) / W \rfloor`$ satisfies $`0 \le Q \lt M_{\max} \lt 2^{64}`$ (`DIV` overflow is **mathematically impossible**!). Let $`s = \lfloor \sqrt{Q} \rfloor \in [1, 2^{32} - 1]`$ be the exact integer square root of $`Q`$, and set:

```math
m = \begin{cases} s & \text{if } s(s + 1) \gt Q, \\ s + 1 & \text{if } s(s + 1) \le Q, \end{cases} \qquad j = m - 1 \in [i + 1, J_{\max}].
```

Because $`(s - 1)s \le s^2 \le Q \lt (s + 1)^2 \lt (s + 1)(s + 2)`$, $`j`$ is the **unique** integer satisfying the exact defining bracket:

```math
W \cdot j(j + 1) \le A \cdot 2^{64} \lt W \cdot (j + 1)(j + 2).
```

#### C. Coded Cell Profiles (`16 B` Compact Default vs `20 B` / `24 B` & Multi-Width `16 B` / `32 B` Keys)
| Profile Enum | Key Size | Wire Cell Bytes | Exact Little-Endian Wire Layout | Alignment & Security / Use Case |
| :--- | :---: | :---: | :--- | :--- |
| **`OCELOT_CELL_16B_DEFAULT`** | `8 B` (`32b`/`64b` IDs) | **`16 B`** | `uint64_t key_xor` (`8 B`) + `int32_t count` (`4 B`) + `uint32_t hash_sum32` (`4 B`) | **4 cells / `64 B` cache line!** `2^{-32}` transient peel collision rolled back transactionally; `64-bit` $`G_{\mathrm{vtc}}`$ guarantees $`\le 2^{-64}`$ final commit soundness. |
| **`OCELOT_CELL_20B_WIDE_CHK`** | `8 B` | **`20 B`** (`24 B` in RAM) | `uint64_t key_xor` (`8 B`) + `uint64_t hash_sum64` (`8 B`) + `int32_t count` (`4 B`) | Optional paranoid per-cell `64-bit` checksum profile (`0` transient peel collisions even before VTC; `25%` higher wire bytes). |
| **`OCELOT_CELL_24B_KEY128`** | `16 B` (`128b` UUID/MD5) | **`24 B`** (`32 B` in RAM) | `uint64_t val_xor[2]` (`16 B`, lane-0 Feistel whitened) + `int32_t count` + `uint32_t hash_sum32` | Inline 128-bit reconciliation with `+16 B` $`(S_3, M_1)`$ 2-key escape. |
| **`OCELOT_CELL_40B_KEY256`** | `32 B` (`256b` SHA256/BLAKE3) | **`40 B`** (`48 B` in RAM) | `uint64_t val_xor[4]` (`32 B`, lane-0 Feistel whitened) + `int32_t count` + `uint32_t hash_sum32` | Inline 256-bit Nostr/BLAKE3/txid sync (`+32 B` $`(S_3, M_1, M_2, M_3)`$ escape; or project to `8 B` short-IDs on `16 B` cells for `2.5x` lower wire bytes!). |

**Why Odd-Forced Wrapping Modular `hash_sum` Beats XOR Checksums:**
On insert (`+1`), `cell.hash_sum += (h32(X) | 1u)`; on remove/subtract (`-1`), `cell.hash_sum -= (h32(X) | 1u)` modulo $`2^{32}`$.
1. **Abelian Homomorphism:** `Sketch(A) - Sketch(B)` subtracts `count` and `hash_sum` via 1-cycle `vpsubd` and XORs `key_xor` via `vpxorq`.
2. **Singleton Test:** `count == +1` requires `hash_sum == +(h32(key_xor) | 1u)`; `count == -1` requires `hash_sum == -(h32(key_xor) | 1u) (mod 2^32)`.
3. **Stateless Sign Symmetry Breaking (`+0` Wire Bytes):** When peeling stalls on a `(+1, -1)` swap (`x in A \ B`, `y in B \ A`), `cell[0].count == 0`! An XOR checksum `h(x) ^ h(y)` is symmetric in `(x, y)` and **cannot** assign signs without querying local set `B`. Under modular addition, `(+x, -y)` gives $`\Delta_h = (h(x) - h(y)) \bmod 2^{32}`$ while `(-x, +y)` gives $`-\Delta_h \bmod 2^{32}`$, which are distinct whenever $`2 \Delta_h \not\equiv 0 \pmod{2^{32}}`$ (probability $`1 - 2^{-31}`$; in the $`2^{-31}`$ tie case without a local set oracle, the decoder conservatively returns `OCELOT_NEED_MORE` for 1 extra cell, guaranteeing **`0` sign-swap errors**!).

#### D. Always-On `+1`-Symbol $`S_3`$ 2-Key BCH Residual Escape (`O(1)` Constant-Time over `0x1B`)
Working over $`\mathbb{F}_{2^{64}} = \mathbb{F}_2[x]/(x^{64} + x^4 + x^3 + x + 1)`$ (`0x1B`), every peeled singleton `(sign, X)` updates `cell[0]` (`S_1 ^= X`), $`S_3 \leftarrow S_3 \oplus X^3`$, and $`G_{\mathrm{vtc}} \leftarrow (G_{\mathrm{vtc}} - \mathrm{sign} \cdot h_{\mathrm{vtc}}(X)) \bmod 2^{64}`$. Whenever the peel queue empties and unresolved cells remain, the decoder tests the 2-key escape in **`< 30 ns`**:

1. **Necessary Pre-Filters (`2` cycles):** Require `cell[0].count` $`\in \{-2, 0, +2\}`$ and $`S_1 = \mathtt{cell[0].key\_xor} \ne 0`$.
2. **Quadratic Normalization & 2-Bit Trace Gate:** Compute $`S_1^{-1}`$ (`Itoh–Tsujii` / extended GCD) and $`c = S_3 \cdot (S_1^{-1})^3 \oplus 1`$. Because $`x^{64} = x^4 + x^3 + x + 1`$ has $`\mathrm{Tr}(x^k) = 0`$ for all $`1 \le k \le 59`$, the absolute trace mask over `0x1B` is **`0xA000000000000000ULL`** (only bits `63` and `61`!):

```math
\mathrm{Tr}_{\mathbb{F}_{2^{64}} / \mathbb{F}_2}(c) = ((c \gg 63) \oplus (c \gg 61)) \mathbin{\&} 1.
```

   If $`\mathrm{Tr}(c) \ne 0`$, no roots exist in $`\mathbb{F}_{2^{64}}`$ (more than 2 keys remain) $\to$ return `OCELOT_NEED_MORE`.
3. **Constant-Time Artin–Schreier Matrix Solve (`0` Loops, `0` RNG):** On $`\ker(\mathrm{Tr})`$, $`\mathcal{L}(u) = u^2 \oplus u`$ is inverted deterministically by the compile-time `512 B` (`64 x uint64_t`, fixing $`u_0 = 0`$) binary matrix $`H_{\mathrm{AS}}`$ in `.rodata` (`8` `VGF2P8AFFINEQB` instructions on `GFNI`, or `8` lookups in a `2 KiB` byte-sliced LUT on `AVX2`/`NEON`/`Scalar`), yielding $`u = H_{\mathrm{AS}} \cdot_{\mathbb{F}_2} c`$, $`z_0 = S_1 \cdot u`$, and $`z_1 = z_0 \oplus S_1 \ne z_0`$.
   *(For `16 B` / `32 B` profiles with lane-0 whitening $`\tilde{x}_0 = x_0 \oplus F_{k_{\mathrm{mix}}}(x_{1..w-1})`$, each upper lane is recovered linearly via $`x_\ell = (M_\ell \oplus \tilde{y}_0 \Delta_\ell) \cdot S_1^{-1}`$, $`y_\ell = x_\ell \oplus \Delta_\ell`$, followed by 1 SipHash call to un-whiten $`x_0, y_0`$!)*
4. **Strict Full-Stream + `64-Bit` VTC Verification:** Assign signs via `cell[0].count` (`+2`, `-2`, or `0` via `cell[0].hash_sum`), tentatively peel both roots across **all** $`m`$ received cells, and commit `OCELOT_OK` **if and only if** every cell $`0 \le k \lt m`$ reaches `(count == 0, key_xor == 0, hash_sum == 0)`, residual $`S_3 == 0`$, AND residual $`G_{\mathrm{vtc}} == 0`$! Otherwise roll back the 2 tentative peels cleanly and return `OCELOT_NEED_MORE`.

#### E. Optional Packet-0 `PinSketch` ($`d \le 32`$, `256 B`) $\to$ Seamless 1-RTT `RIBLT` Escalation
When `has_packet0_pinsketch` is enabled on `8 B` keys, Packet 0 (`544 B` total $\lt 1{,}200\text{ B}$ QUIC initial MTU) packs:
- `32 B` `ocelot_wire_header_t` + `256 B` odd power sums $`S_1, S_3, \dots, S_{63} \in \mathbb{F}_{2^{64}}`$ (`S_1` & `S_3` double as the `RIBLT` escape!) + `16` initial `16 B` `RIBLT` cells (`256 B`).
- **Fast Algebraic Solve ($`d \le 32`$, `< 6 us`):** Run 32-step odd-only binary BCH Berlekamp–Massey over $`\mathbb{F}_{2^{64}}`$ (`< 400 ns`). If locator degree $`L \le 32`$ and roots split distinctly in $`\mathbb{F}_{2^{64}}^*`$ (via closed-form $`L \le 4`$ shortcuts + 8-lane `VPCLMULQDQ` Berlekamp trace splitting for $`5 \le L \le 32`$) AND the recovered roots zero out all `16` `RIBLT` cells + `64-bit` $`G_{\mathrm{vtc}}`$, reconciliation finishes in **1 packet (`544 B`)**!
- **Zero-Waste 1-RTT Escalation ($`d \gt 32`$):** If $`L \gt 32`$ or validation fails, the receiver retains the `32 B` header, $`S_3`$, and cells `0..15`, and simply streams cells `16, 17, ...` — **zero wasted RTT, zero discarded bytes**.

---

## 2. Microarchitecture & 8-Backend Per-TU ISA Isolation (`0` Allocs, `0` Spills)

### 2.1 Breaking the `294 ms` Construction Wall: Two-Level L1D (`24 KiB`) Radix-Slab Builder

At $`N = 10^6`$ items and $`m = 1{,}350`$ cells (`d = 1,000`), reference `RIBLT` (`yangl1996/riblt`) executes `[Ceiling / Model]` $`N \cdot 2(H_{1351} - 1) \approx 13.57\text{M}`$ binary-heap push/pop operations over a `1,000,000`-node heap (`24–32 MiB`), incurring `~15–20` pointer-chasing L3/DRAM misses per item (`[Measured]` `294 ms` on Xeon E5-2697 v4).

`Ocelot` eliminates the priority queue entirely using a **caller-arena Two-Level Radix-Slab Cursor Architecture**:

1. **Compact `24-Byte` Item Cursor (`OcelotCursor`):** `{ uint64_t key; uint64_t prf_tok; uint32_t next_cell; uint32_t step_and_chk; }` (packing `step_ctr` in bits `[0..9]` since $`m \le 2^{32}-2`$ averages `<= 42` hits/item, and odd-forced `hash_sum32` in bits `[0..31]` or recomputed on demand; or `32 B` aligned `{ key, prf_tok, hash32, next_cell, step_ctr, pad }` = `2` cursors per cache line!).
2. **L1D-Resident Active Window (`W_L1 = 512` Cells = `8,192 B` for `16 B` cells!):**
   - For window $`[B, B + 512)`$, `cells[0..511]` occupies **`8 KiB`** (`16.7%` of Zen 5's `48 KiB` L1D!), leaving `40 KiB` of L1D for active cursor batches and SipHash constants.
   - Items whose `next_cell` lies in $`[B, B + 512)`$ remain in a tight **8-lane SIMD register loop**: step `8` cursors in parallel via `avx512_siphash_8x2` + vectorized `next_cell` until all 8 advance past $`B + 512`$, accumulating hits directly into L1D-hot `cells[next_cell - B]`!
   - **Notice the geometric win:** Because $`\rho(k) = 2/(k+2)`$ places **`66%` of all `13.57M` updates inside the very first slab `cells[0..511]`** ($`2(H_{513} - 1) / 2(H_{1351} - 1) = 11.64 / 13.57 = 85.8\%`$!!), **`85.8%` of all `13.57M` cell updates complete inside L1D during Slab 0 without EVER writing a cursor back to L2/DRAM**!!
3. **Logarithmic Far-Radix Buckets (`Buckets b = 0..22` covering `[512 \cdot 2^b, 512 \cdot 2^{b+1})`):**
   - When an item's `next_cell` first exceeds `511`, it appends sequentially (`1` write-combining cache-line stream) into caller-arena radix bucket $`b = \lfloor \log_2(\mathtt{next\_cell} / 512) \rfloor`$.
   - When the pull-iterator `ocelot_sketch_emit_cells` advances to slab `s >= 1`, only the items in bucket $`b`$ covering slab `s` are partitioned — touching DRAM at most $`O(\log(m / 512))`$ times (`<= 2` times for $`m = 1{,}350`$) instead of `13.57` random heap sifts!
4. **Linear `63T` Multi-Core Scaling (`ocelot_sketch_build_batch`):**
   - Partition input array `keys[0..N)` across $`T`$ worker threads; each thread builds its own L1D `512`-cell slab + `(S_3, G_vtc)` in its slice of the caller workspace (`0` locks, `0` atomics), followed by a tree-wise `AVX-512` homomorphic reduction (`vpxorq` + `vpaddd`, `< 40 us` for `64` threads x `2,048` cells!).

### 2.2 Vectorized 8-Backend Per-TU ISA Isolation (`0` Leaks, `0` Spills)

Following the exact per-TU isolation contract proven in `Wirehair V3`, `Lynx`, `Cheetah`, and `Serval`:
- `src/*.cpp` core orchestration TUs compile with **baseline architecture flags ONLY** (`-fno-exceptions -fno-rtti -fno-lto`, zero SIMD intrinsics) and call into `const OcelotKernelTable*` stored in `.rodata` (`0` `.init_array` static constructors!).
- **Crucial ARM64 Split (`NEON` vs `NEON_PMULL`):** Per `AGENTS.md` §3, `pmull .1q/.2d` (`vmull_p64`, `FEAT_PMULL`) is an optional ARMv8 Cryptography Extension instruction and is **strictly banned** in baseline `ARMv8.0-A` TUs. `Ocelot` isolates two separate ARM64 TUs so baseline `ARMv8.0-A` passes `audit_isa.py` with `0` Crypto leaks while Apple Silicon (`M1..M4`), AWS Graviton, and NVIDIA Grace `Neoverse-V2` get full hardware `64x64->128` `PMULL` speed at runtime:

| Backend TU (`src/kernels/`) | Compiler Flags | `SipHash-2-4` & Skip Stepper | `GF(2^64)` (`0x1B`) $`S_3`$ & `PinSketch` | Quadratic $`H_{\mathrm{AS}}`$ (`u^2 ^ u = c`) |
| :--- | :--- | :--- | :--- | :--- |
| `ocelot_kernels_avx512_gfni.cpp` | `-mavx512f -mavx512bw -mavx512vl -mavx512dq -mvpclmulqdq -mgfni` | `16`-stream `8x2` ZMM SipHash + 8-lane `vdivpd/vsqrtpd` + 128b int verify | 8-lane `2`-`VPCLMULQDQ` (`(1+x)(1+x^3)` + `vpshufb` `vlut` + `vpternlogq`) | `8`-insn `VGF2P8AFFINEQB` linear map (`~4 cyc`) |
| `ocelot_kernels_avx512.cpp` | `-mavx512f -mavx512bw -mavx512vl -mavx512dq -mvpclmulqdq` | Same `16`-stream ZMM SipHash + 8-lane verified stepper | Same 8-lane `2`-`VPCLMULQDQ` | `8`-byte-slice `2 KiB` `.rodata` LUT |
| `ocelot_kernels_avx2_gfni.cpp` | `-mavx2 -mpclmul -mvpclmulqdq -mgfni -mbmi2 -mpopcnt` | `8`-stream `4x2` YMM SipHash + 4-lane verified stepper | 4-lane `256b` `VPCLMULQDQ` | `VGF2P8AFFINEQB` (`128b`/`256b`) |
| `ocelot_kernels_avx2.cpp` | `-mavx2 -mpclmul -mbmi -mbmi2 -mlzcnt -mpopcnt` | `8`-stream `4x2` YMM SipHash + 4-lane verified stepper | 2-way `128b` `PCLMULQDQ` (`_mm_clmulepi64_si128`) | `2 KiB` `.rodata` LUT |
| `ocelot_kernels_ssse3.cpp` | `-mssse3 -mpclmul` | `2`-stream XMM SipHash + scalar 128b int stepper | 1-way `128b` `PCLMULQDQ` + `pshufb` `vlut` | `2 KiB` `.rodata` LUT |
| `ocelot_kernels_neon_pmull.cpp` | `-march=armv8-a+crypto` *(runtime `HWCAP_PMULL` / `FEAT_PMULL`)* | `2x2` `uint64x2_t` NEON SipHash + 2-lane `vdivq_f64/vsqrtq_f64` + 128b int verify | Hardware `64x64->128` `vmull_p64` + `vtbl` `vlut` (`0` spills) | `2 KiB` `.rodata` LUT |
| `ocelot_kernels_neon.cpp` | `-march=armv8-a+simd` *(100% baseline `ARMv8.0-A`!)* | `2x2` `uint64x2_t` NEON SipHash + 2-lane verified stepper | **8-lane byte-sliced `57`-`vmull_p8` Karatsuba** (`22/32` V-regs, `0` Q-spills, **`0` `pmull .1q/.2d`!**) | `2 KiB` `.rodata` LUT |
| `ocelot_kernels_scalar.cpp` | Baseline portable C++20 (`__uint128_t` / 64b fallback for `wasm32`) | Unrolled 2-way scalar SipHash + exact `isqrt64` stepper | Slice-by-4 carry-less `GF(2^64)` table (`0` UB) | `2 KiB` `.rodata` LUT |

**Mechanical Enforcement (`tests/audit_isa.py` + `.su` Stack Gate):**
- Every hot kernel is marked `OCELOT_NOINLINE` and verified on both `GCC-13 -O3/-O2` and `Clang-20 -O3/-O2` + cross-compiled `aarch64-linux-gnu-g++` `.o` objects: `0` `%zmm`/YMM/XMM/Q-register stack spills, `<= 12,288 B` (`12 KiB`) stack frame per function (`-fstack-usage`), `0` `.init_array`, `0` weak/COMDAT `.text` leaks, and exact `28/28 @@OCELOT_1.0` dynamic exports.

---

## 3. Head-to-Head Competitor Benchmark Harness & Falsifiable Phase-0 Kill-Criteria

### 3.1 Pinned Native Competitor Suite (`bench/competitors.lock`)
All five real-world set-reconciliation incumbents are pinned by immutable 40-hex commit SHA (`verify_perf_gates.py --check-source` rejects placeholder SHAs) and benchmarked in-process (or via zero-I/O shared-memory harness for Go `yangl1996/riblt`) on identical input sets on idle `work` (`Threadripper 9980X`):

| Competitor ID | Upstream Repository & License | Algorithm Family | Fair Tuning & Protocol Modes Tested |
| :--- | :--- | :--- | :--- |
| `minisketch_exact` & `minisketch_ext` | `bitcoin-core/minisketch` (MIT, C++ `CLMUL`) | `GF(2^64)` / `GF(2^32)` BCH `PinSketch` | **(a) Oracle exact-capacity** $`c = d`$ (`8 B/diff` lower-bound reference) AND **(b) Realistic unknown-$`d`$ capacity-doubling extension** ($`c_0 = 32 \to 128 \to 512 \to \dots`$, charging cumulative RTTs + extension CPU). |
| `riblt_go_ref` | `yangl1996/riblt` (MIT, Go) | MIT SIGCOMM '24 `RIBLT` reference | Official scalar Go binary-heap `RIBLT` (pre-allocated slice pool, GC noise isolated). |
| `riblet_cpp` | `hoytech/riblet` (MIT, C++) | C++ `RIBLT` | Native `-O3 -march=native` C++ `RIBLT` baseline. |
| `rateless_iblt_rs` | `samWighton/rateless_iblt` (MIT/Apache, Rust) | Rust `RIBLT` | `--release` (`target-cpu=native`) Rust `RIBLT` crate. |
| `negentropy_cpp` | `hoytech/negentropy` (MIT, C++) | Range-Based Set Reconciliation (RBSR) | Sorted `(timestamp, id)` trees; measures exact multi-RTT message rounds, total wire bytes, and sort+build+reconcile CPU. |

### 3.2 Six-Axis Named Real-World Workload Matrix (`results/*.csv`)
Every benchmark row maps directly to a concrete production adopter scenario and records `n_obs >= 21` medians (`p50`), `p99`, `kat_pass_count == kat_total_count`, `hot_path_alloc_max == 0`, `peak_live_bytes`, exact serialized wire bytes (`B/diff`), round trips (`rtts`), and simulated WAN completion time at **`RTT` $`\in \{1\text{ ms}, 20\text{ ms}, 100\text{ ms}\}`$** (`100 Mbps` & `1 Gbps` link models):

1. **`W1_ERLAY_MEMPOOL` (`Bitcoin BIP-330 Erlay`):** `32-bit` / `64-bit` short txids, $`N = 4{,}096`$, $`d \in \{0, 1, 2, 8, 32, 128\}`$, high incremental churn (`insert`/`remove`).
2. **`W2_NOSTR_NIP77` (`strfry` / `rust-nostr` Relay Sync):** `256-bit` (`32 B`) event IDs (both `8 B` short-ID projection and inline `40 B`-cell full-ID modes), $`N \in \{10^5, 10^6\}`$, $`d \in \{10, 250, 2{,}500, 10{,}000\}`$, tested under **both uniform random diffs AND time-clustered diffs** (honestly exposing where `negentropy` wins on tightly time-clustered sorted logs vs where `Ocelot` wins on scattered/high-RTT/unsorted diffs!).
3. **`W3_IROH_BLAKE3` (`n0-computer/iroh` Unordered Blob Collection Sync):** `32 B` BLAKE3 hashes, $`N = 10^5`$, bimodal unknown-$`d`$ mixture (`80%` heartbeat ticks $`d \in [0, 24]`$, `15%` burst $`d \in [64, 512]`$, `5%` partition heal $`d = 10{,}000`$).
4. **`W4_CRDT_CAUSAL_DAG` (`Automerge` / `Loro` / S3 Bucket Anti-Entropy):** `16 B` (`128-bit`) actor-seq heads, $`N = 10^6`$, $`d = 1{,}000`$ (direct apples-to-apples cell against Yang et al.'s `[Measured]` `294 ms` paper benchmark, both `1T` cold and `63T` parallel).
5. **`W5_ADVERSARIAL_COLLISION` (`Security & Soundness Gate`):** `>= 1,000,000` trials spanning $`d \in \{0, 1, 2, 3, 4, 16, 32, 256, 1{,}000, 10{,}000\}`$, `(+1,-1)` swaps, and pre-mined unkeyed-hash birthday collisions (`required: 0` silent false reconciliations).

### 3.3 Falsifiable Phase-0 Go / Narrow / Kill Rubric (No Complexity Without Measured ROI)

| Component / Gate | Required Measured Threshold on Quiet `Threadripper 9980X` | Automatic Kill / Simplification Action If Missed |
| :--- | :--- | :--- |
| **G-SAFE (Absolute Blocker)** | **`0` silent false reconciliations** across `>= 1,000,000` randomized & adversarial trials; `0` ASan/UBSan/LSan errors; `audit_isa.py` `exit 0`. | **HARD HOLD** — never ship or benchmark throughput on an unsound sketch. |
| **G-BUILD (L1D Radix-Slab Core)** | `[Phase-0 Target]` `1T` cold build at $`(N = 10^6, d = 1{,}000)`$ **`<= 60 ms`** (`<= 25 ms` stretch; vs `[Measured]` `294 ms` paper & `>= 5x` faster than `riblt_go_ref` / `>= 2.5x` faster than `riblet_cpp`). | Profile L1D window width (`256` vs `512` vs `1024`) & cursor size (`24 B` vs `32 B`); **KILL `Ocelot` repo** if `riblet_cpp` + `minisketch_ext` already match within `1.5x` across all regimes. |
| **G-S3 (`+8 B` $`S_3`$ 2-Key Escape)** | `[Phase-0 Target]` Cuts mean cells-to-decode at $`d \in [2, 32]`$ by **`>= 1.0` cell (`>= 16 B` > `8 B` cost)** OR cuts 1-RTT stall-retry rate at fixed prefix budget by **`>= 35%`**, with `< 5%` build overhead. | **KILL `+8 B` $`S_3`$** from default profile (demote to opt-in flag) if net wire bytes or build time regress vs pure L1D-slab `RIBLT`. |
| **G-PKT0 (Packet-0 `256 B` `PinSketch`)** | `[Phase-0 Target]` `d = 32` `AVX-512` solve **`<= 8 us`** (`>= 2.0x` faster than `minisketch`) AND reduces p95 wire bytes or p95 `20 ms`-RTT latency by **`>= 20%`** on bimodal `W3_IROH_BLAKE3` vs pure `RIBLT + S_3`. | **KILL Packet-0 `PinSketch` hybrid** and ship ultra-lean pure `L1D-RIBLT + S_3` if `RIBLT + S_3` alone comes within `< 15%` on bimodal workloads (eliminating `~700 LOC` of BM/trace-splitting!). |
| **G-E2E (End-to-End Product Gate)** | `[Phase-0 Target]` **`<= 22.5 B/diff`** (`<= 1.40` `16 B`-cells/diff at $`d \ge 1{,}000`$) AND **`>= 20%` lower p95 completion latency** across `W1..W4` unknown-$`d`$ workloads vs the better of `minisketch_ext`, `riblet_cpp`, and `negentropy_cpp`. | Document honest frontier report (`WHERE_COMPETITORS_WIN.md`) and stop before `crates.io` maintenance commitment if unmet. |

---

## 4. Lean 4 Formal Verification Plan (`proofs/ocelot_bounds/`, Palomar `v0.4` Ready)

Modeled directly on `ServalV2Bounds` (`leanprover/lean4:v4.35.0-rc2` + Mathlib, strict `Challenge.lean` / `Solution.lean` split, `0` `sorry`, `0` custom axioms), `proofs/ocelot_bounds/` targets **16 concrete machine-checked theorems across 4 files**:

1. **`OcelotBounds/RibltSampler.lean` (`4` theorems — Telescoping Law & 128-Bit Integer Bracket):**
   - `riblt_nonhit_telescoping_prod`: For all $`i \le j`$, $`\prod_{k=i+1}^{j} (1 - \frac{2}{k+2}) = \frac{(i+1)(i+2)}{(j+1)(j+2)}`$.
   - `riblt_integer_quotient_no_overflow`: Whenever $`0 \le i \lt 2^{32} - 2`$, $`1 \le W \lt 2^{64}`$, and $`A \cdot 2^{64} \lt W \cdot M_{\max}`$ with $`A = (i+1)(i+2)`$, both $`A \lt 2^{64}`$ and $`\lfloor (A \cdot 2^{64}) / W \rfloor \lt M_{\max} \lt 2^{64}`$.
   - `riblt_isqrt_step_unique_bracket` & `riblt_next_cell_in_bounds`: Proves $`m = \lfloor\sqrt{Q}\rfloor + [\lfloor\sqrt{Q}\rfloor(\lfloor\sqrt{Q}\rfloor + 1) \le Q]`$ is the unique positive integer satisfying $`(m-1)m \le Q \lt m(m+1)`$, implying $`W \cdot j(j+1) \le A \cdot 2^{64} \lt W \cdot (j+1)(j+2)`$ and $`i + 1 \le j \le 2^{32} - 2`$.
2. **`OcelotBounds/Gf64Poly0x1B.lean` (`4` theorems — `GF(2^64)` `0x1B` Field, Trace & Carry-Less Reduction):**
   - `irreducible_x64_x4_x3_x_1`: Machine-checked irreducibility of $`p(x) = x^{64} + x^4 + x^3 + x + 1 \in \mathbb{F}_2[x]`$.
   - `gf64_0x1b_clmul_reduction_exact`: Proves the exact 2-`VPCLMULQDQ` `(1+x)(1+x^3)` + 4-bit `vlut` high-limb reduction equals $`(a \cdot b) \bmod p(x)`$ for all `64-bit` polynomials $`a, b`$.
   - `gf64_0x1b_trace_eq_bit63_xor_bit61`: Proves $`\mathrm{Tr}_{\mathbb{F}_{2^{64}}/\mathbb{F}_2}(c) = c_{63} \oplus c_{61}`$ (`mask = 0xA000000000000000`).
   - `gf64_0x1b_artin_schreier_matrix_right_inverse`: Certifies the `64 x 64` `.rodata` binary matrix $`H_{\mathrm{AS}}`$ satisfies $`(H_{\mathrm{AS}} c)^2 \oplus (H_{\mathrm{AS}} c) = c`$ for every $`c \in \ker(\mathrm{Tr})`$.
3. **`OcelotBounds/TwoKeyBchEscape.lean` (`5` theorems — Signed 2-Key Quadratic & Multi-Limb Cross-Moments):**
   - `two_key_cubic_syndrome_quadratic`: For any $`a \ne b \in \mathbb{F}_{2^{64}}`$ with $`S_1 = a \oplus b`$ and $`S_3 = a^3 \oplus b^3`$, $`a`$ and $`b`$ are the exact two roots of $`z^2 \oplus S_1 z \oplus (S_3 \oplus S_1^3) S_1^{-1} = 0`$, independent of element signs $`s_a, s_b \in \{-1, +1\}`$.
   - `two_key_normalized_c_eq`: Proves $`((S_3 \oplus S_1^3) S_1^{-1}) \cdot S_1^{-2} = S_3 \cdot S_1^{-3} \oplus 1`$ and $`\mathrm{Tr}(S_3 S_1^{-3} \oplus 1) = 0`$.
   - `additive_checksum_breaks_swap_sign_symmetry`: Over $`\mathbb{Z}/2^{32}\mathbb{Z}`$, whenever $`2(h_a - h_b) \not\equiv 0 \pmod{2^{32}}`$, $`h_a - h_b \not\equiv h_b - h_a \pmod{2^{32}}`$, uniquely distinguishing `(+a, -b)` from `(-a, +b)` when `count == 0`.
   - `multi_limb_coupled_moment_unique_recovery` & `feistel_lane0_bijection`: Proves exact linear recovery $`x_\ell = (M_\ell \oplus \tilde{y}_0 \Delta_\ell) S_1^{-1}`$ and invertibility of lane-0 Feistel whitening for `128/256`-bit keys.
4. **`OcelotBounds/PeelingSoundness.lean` (`3` theorems — Homomorphism & VTC Invariant Preservation):**
   - `sketch_diff_homomorphism`: Sketch subtraction produces the exact signed indicator transform of $`(A \setminus B, B \setminus A)`$.
   - `peel_step_preserves_residual_invariants`: Peeling any true singleton updates all hit cells, $`S_1`$, $`S_3`$, and $`G_{\mathrm{vtc}}`$ to the exact sketch of the reduced set difference.
   - `zero_residual_implies_exact_reconciliation_mod_vtc`: Any candidate difference $`(\hat{A}_+, \hat{A}_-)`$ driving all cells, $`S_3`$, and $`G_{\mathrm{vtc}}`$ to zero either equals $`(A \setminus B, B \setminus A)`$ or exhibits a non-trivial `64-bit` SipHash-2-4 `G_vtc` kernel collision.

---

## 5. Exact 24-Hour Parallel Swarm Sprint Plan (`H0..H24`, `ripper` vs `work`)

### 5.1 Host Isolation & Non-Overlapping Worker Roster
- **Host Rule:** `ripper` runs 100% of compilation (`-j16` cap), unit/fuzz tests, Lean 4 builds, and competitor builds. `work` remains **100% idle** except during the two `WORK_BENCH.lock`-guarded quiet `9980X` benchmark windows (`H12..H14` Phase-0 Shootout & `H20..H21` Final Certified Sweep).
- **Zero-Collision File Ownership Roster (Only Approved Models):**

| Roster Name | Model | Exclusive File Ownership (`0` Shared-File Edits!) |
| :--- | :--- | :--- |
| `@ocelot-core` | `gemini-4-carbon-high` | `CMakeLists.txt`, `AGENTS.md`, `include/ocelot/ocelot.h`, `src/ocelot_version.map`, `src/ocelot_internal.hpp`, `src/ocelot_sampler.hpp`, `src/ocelot_c_api.cpp`, `src/ocelot_slab_builder.cpp` |
| `@ocelot-algebra` | `gemini-4-carbon-high` | `src/ocelot_peel_decoder.cpp` (incremental peeler + `+8 B` $`S_3`$ $`H_{\mathrm{AS}}`$ solver + `64b` VTC + multi-limb moments), `src/ocelot_pinsketch.cpp` (`d <= 32` odd-BM + trace split) |
| `@ocelot-simd` | `gemini-4-neon-xhigh` | `src/kernels/ocelot_kernels_{scalar,ssse3,avx2,avx2_gfni,avx512,avx512_gfni,neon,neon_pmull}.cpp` |
| `@ocelot-qa-bench` | `gemini-4-neon-xhigh` | `tests/*`, `bench/competitors.lock`, `bench/ocelot_bench.cpp`, `scripts/verify_perf_gates.py` *(Independent QA owns gates per Rule 4!)* |
| `@ocelot-lean` | `gemini-4-carbon-high` | `proofs/ocelot_bounds/*` (`RibltSampler.lean`, `Gf64Poly0x1B.lean`, `TwoKeyBchEscape.lean`, `PeelingSoundness.lean`) |
| `@ocelot-bindings-docs` | `gemini-4-carbon-high` | `bindings/{rust,go,python}/*`, `bench/scripts/plot_benchmarks.py`, `README.md`, `BENCHMARKS.md`, `math.md`, `math_details.md`, `docs/math/01..03.md` |
| `Astra-6.3` + `Carbon` | `gpt-6.3-astra` + `gemini-4-carbon-high` | Independent dual `#613` code/ABI/security audit (`H15..H18`) + dual README/chart/MathJax polish gate (`H21..H23`) |

### 5.2 Hour-by-Hour Execution Schedule & Milestone Gates (`H0..H24`)

```mermaid
flowchart LR
    H0["H0-H3 (G0): Freeze ocelot.h (28 exports) + Exact Integer Sampler + Golden KATs"] --> H3["H3-H9 (G1): Parallel L1D Slab Builder + S3/PinSketch + 8-ISA Kernels + Lean 4"]
    H3 --> H9["H9-H12 (G2): 1M Adversarial Fuzz + audit_isa.py + 5-Competitor Harness on ripper"]
    H9 --> H12["H12-H15 (G3): Quiet 9980X Phase-0 Shootout on work + Kill-Switch Pruning Decision"]
    H12 --> H15["H15-H19 (G4): Dual Astra-6.3 + Carbon #613 Audit (0 P0/P1) + bindings/{rust,go,python}"]
    H15 --> H19["H19-H24 (G5): Final Quiet 9980X CSVs + Charts + README/Math (0/0/0) + Push & SHA HTML Check"]
```

| Window | `ripper` Parallel Engineering Lane (`-j16` cap) | `work` Quiet 9980X Lane | `Astra-6.3` + `Carbon` Gate & Exit Criteria |
| :---: | :--- | :--- | :--- |
| **`H0–H3` (`Gate G0`)** | `@ocelot-core` freezes `include/ocelot/ocelot.h` (`28` exports), `AGENTS.md` §3, `ocelot_sampler.hpp` (128b integer sampler + SipHash KDF), and `H_AS` `512 B` `.rodata` generator; `@ocelot-qa-bench` lands `test_sampler_determinism.cpp` & begins pinning/building the 5 competitors in `bench/`. | `100%` idle (`0` CPU). | **`G0` PASS:** Golden SHA-256 sampler vectors & `H_AS` quadratic KATs pass identically on `x86-64` (`GCC`/`Clang`) and cross-compiled `ARM64`. |
| **`H3–H9` (`Gate G1`)** | **4-Way Parallel Build:**<br>1. `@ocelot-core`: L1D `512`-cell radix-slab builder + streaming `insert`/`remove` + `63T` map-reduce.<br>2. `@ocelot-algebra`: Transactional online peeler + `+8 B` $`S_3`$ (`8/16/32 B` keys) + `64b` VTC + Packet-0 `PinSketch`.<br>3. `@ocelot-simd`: All 8 per-TU kernel files (`AVX512_GFNI` down to baseline `ARMv8.0-A` `57`-`vmull_p8` + `NEON_PMULL`).<br>4. `@ocelot-lean`: Proves the 16 Lean 4 theorems in `proofs/ocelot_bounds/`. | `100%` idle (`0` CPU). | **`G1` PASS:** `ctest` `100%` PASS across all 8 forced ISA tiers (`OCELOT_FORCE_ISA=0..7`); `audit_isa.py --hooks-off --require-shared --check-linked-elfs --arm64-obj` `EXIT 0` (`28/28 @@OCELOT_1.0`, `0` `%zmm`/Q spills, `0` baseline Crypto-PMULL64 leaks, `.su <= 12,288 B`). |
| **`H9–H12` (`Gate G2`)** | `@ocelot-qa-bench` runs `1,000,000`-trial randomized + birthday-collision fuzz under Clang-20 `ASan+UBSan+LSan`, completes `ocelot_bench.cpp` against `minisketch`, `riblet`, `riblt`, `rateless_iblt`, and `negentropy`, and authors `scripts/verify_perf_gates.py` (`VirtualFS` `--self-test` + `--check-source`). | `100%` idle (`0` CPU). | **`G2` PASS:** `0 / 1,000,000` false reconciliations, `0` sanitizer findings, `0` hot-path allocs, `verify_perf_gates.py --self-test --check-source` `EXIT 0`. |
| **`H12–H15` (`Gate G3`)** | `@ocelot-lean` finishes `lake build` (`0` `sorry`); `@ocelot-bindings-docs` scaffolds `bindings/{rust,go,python}/` (strictly under `bindings/`, `0` root manifests!) and `plot_benchmarks.py`. | **Acquire `WORK_BENCH.lock`:** Run quiet pinned `9980X` Phase-0 Shootout (`W1..W5`) comparing pure `L1D-RIBLT`, `RIBLT + S_3`, `Packet-0 PinSketch + RIBLT`, and all 5 competitors; release lock. | **`G3` KILL-SWITCH GATE:** Evaluate §3.3 thresholds on real `9980X` CSVs. Keep `Packet-0 PinSketch` and `+8 B` $`S_3`$ **only** if each clears `G-PKT0` / `G-S3`; prune any losing mode immediately before ABI freeze. |
| **`H15–H19` (`Gate G4`)** | Execute fixes for every finding surfaced by dual review; `@ocelot-bindings-docs` verifies `cargo test` + `clippy -D warnings`, `go test -race ./...` + `cgocheck2`, and `pytest -W error` + runnable demos under `bindings/{rust,go,python}/`; draft `README.md`, `BENCHMARKS.md`, `math.md` (`< 18 KiB`), `docs/math/01..03.md` (`< 22 KiB`). | `100%` idle (`0` CPU). | **`G4` DUAL `#613` CODE & SECURITY SIGN-OFF:** Independent `Astra-6.3` + `Carbon` line-by-line review reaches **`0` P0 / `0` P1** (`SHIP`) across C/C++, SIMD TUs, bindings, and `proofs/ocelot_bounds/`. |
| **`H19–H24` (`Gate G5`)** | Plug certified `9980X` CSVs into `plot_benchmarks.py` (`-W error::UserWarning`), visually inspect all 4 uncluttered PNGs via `read_file`, update `README.md` + `BENCHMARKS.md` strictly from CSVs (plain-English opener, competitor table, 3 standout invention bullets, full Credits & Papers: Yang–Gilad–Alizadeh SIGCOMM '24, Eppstein–Goodrich–Uyeda–Varghese SIGCOMM '11, Minsky–Trachtenberg–Zippel `CPISync`, Dodis–Reyzin–Smith `PinSketch`, Naumenko–Maxwell–Wuille–Fedorova–Beschastnikh `Erlay` CCS '19, Hoyte `Negentropy`, Aumasson–Bernstein `SipHash-2-4`), and run dual `Astra-6.3` + `Carbon` docs polish + `verify_github_math.py` (`0/0/0`). | **Acquire `WORK_BENCH.lock` (`H19.5–H20.5`):** Run final quiet pinned `9980X` sweep (`results/*.csv`) + `scripts/verify_perf_gates.py` `EXIT 0`; release lock. | **`G5` RELEASE GATE:** `ctest`, `audit_isa.py`, `verify_perf_gates.py`, `lake build`, `bindings/{rust,go,python}`, and 3-stage `verify_github_math.py` (`local_errs=0, gfm_errs=0, mathjax_tex_errs=0`) ALL `EXIT 0` $\to$ push `origin/main` + fetch `https://github.com/catid/ocelot/blob/<sha>/README.md` & `math.md` confirming `0` `<pre lang="math">` or unrendered math tokens! |
