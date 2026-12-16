# `catid/ocelot` — Independent `gpt-6.3-astra` (`persistent`) Architectural Blueprint & 24-Hour Parallel Swarm Sprint Plan

- **Repository:** `catid/ocelot` (`git@github.com:catid/ocelot.git`) — BSD-3-Clause SIMD C99-ABI Hybrid Rateless Set Reconciliation (`RIBLT` + always-on `+8 B` $`S_3`$ 2-key BCH residual escape + optional Packet-0 `VPCLMULQDQ`/`PMULL` `PinSketch` -> 1-RTT `RIBLT` escalation over $`\mathbb{F}_{2^{64}}`$ `0x1B`)
- **Authoring Engine:** `gpt-6.3-astra` (`model_reasoning_effort=persistent`, strictly read-only audit against `/tmp/wave3_plan/ocelot_refs/` and all four sibling codebases: `Wirehair V3`, `Serval`, `Cheetah`, and `Lynx`)
- **Evidence Discipline:** Every quantitative figure is tagged as **`[Measured]`**, **`[Ceiling / Model]`**, or **`[Phase-0 Target]`**.
- **Repository Root Policy:** 100% pure C/C++20 repository root (`CMakeLists.txt`, `include/ocelot.h`, `src/`, `tests/`, `bench/`, `proofs/`, `scripts/`, `docs/`). All language bindings & demos live strictly under `bindings/{rust,go,python}/` (zero root `Cargo.toml`, `go.mod`, or `pyproject.toml`).

## Table of Contents

1. [Executive Architecture & Spec Anchor (`AGENTS.md` §3)](#1-executive-architecture--spec-anchor-agentsmd-3)
2. [Frozen Cross-ISA Wire Format (`OCELOT_1.0`), Integer `RIBLT` Sampler, Verification Bounds & Keyed PRF Shootout](#2-frozen-cross-isa-wire-format-ocelot_10-integer-riblt-sampler--verification-bounds)
   - [2.4 Keyed Hash & Digest Function Comparison (`SipHash-2-4` vs `AES-128`, `SipHash-1-3`, `HighwayHash`, `BLAKE3`, `Chaskey-12`, `CLMUL`, `rapidhash`)](#24-keyed-hash--digest-function-comparison-siphash-2-4-vs-modern-alternatives)
3. [Exact Algebra & Edge Cases of Two-Tier Residual Escape (`+8 B` $`S_3`$ & Packet-0 `PinSketch`)](#3-exact-algebra--edge-cases-of-two-tier-residual-escape)
4. [Zero-Alloc C99 Public ABI (`include/ocelot.h` & `OCELOT_1.0` Symbol Map)](#4-zero-alloc-c99-public-abi-includeoceloth--ocelot_10-symbol-map)
5. [Microarchitecture: L1D-Windowed Radix-Slab `RIBLT` Builder & Streaming Decoder](#5-microarchitecture-l1d-windowed-radix-slab-riblt-builder--streaming-decoder)
6. [7-ISA Kernel Architecture & Strict ISA Isolation (`audit_isa.py`)](#6-7-isa-kernel-architecture--strict-isa-isolation-audit_isapy)
7. [Competitor Benchmark Harness, Workload Matrix & Falsifiable Phase-0 Shootout Gates](#7-competitor-benchmark-harness-workload-matrix--falsifiable-phase-0-shootout-gates)
8. [Cross-Pollination Audit (`Wirehair V3` / `Serval` / `Cheetah` / `Lynx` -> `Ocelot`)](#8-cross-pollination-audit-wirehair-v3--serval--cheetah--lynx---ocelot)
9. [Lean 4 Formal Verification Plan (`proofs/ocelot_bounds/`)](#9-lean-4-formal-verification-plan-proofsocelot_bounds)
10. [Polyglot Bindings & Runnable Demos (`bindings/{rust,go,python}/`)](#10-polyglot-bindings--runnable-demos-strictly-under-bindingsrustgopython)
11. [Documentation, Uncluttered Charts & Mandatory `0/0/0` Verification Gates](#11-documentation-uncluttered-charts--mandatory-000-verification-gates)
12. [Hour-by-Hour 24-Hour Parallel Swarm Sprint Plan (Hours 0–24)](#12-hour-by-hour-24-hour-parallel-swarm-sprint-plan-hours-024)

---


## 1. Executive Architecture & Spec Anchor (AGENTS.md §3)

**`catid/ocelot` — SIMD set reconciliation that streams until the difference is solved.**

Ocelot is a BSD-3-Clause, C++20 library with a stable C99 ABI for reconciling two immutable sets of `uint64_t` identifiers when their symmetric difference $`d=\lvert A\triangle B\rvert`$ is unknown. It discovers which keys each participant lacks, leaving object transfer and application-level conflict resolution to the caller.

The architecture combines three complementary mechanisms.

| Component | Architectural responsibility | `[Ceiling / Model]` Wire cost |
|---|---|---:|
| **Rateless `RIBLT`** | Deterministic integer sampling, heap-free L1D radix-slab construction and incremental signed peeling | `16 B` or `24 B` per coded cell |
| **Always-on two-key BCH escape** | Reuse the universal `cell[0]` key XOR as $`S_1`$ and maintain the additional cubic syndrome $`S_3`$ | `+8 B` per reconciliation |
| **Optional Packet-0 `PinSketch`** | Solve small differences algebraically with SIMD odd-power syndromes, then continue the existing `RIBLT` stream when necessary | `+256 B` for capacity $`d\le32`$ |

Both algebraic paths use the same polynomial basis.

```math
\mathbb F_{2^{64}}
=
\mathbb F_2[T]/(T^{64}+T^4+T^3+T+1).
```

The low reduction word is `0x1B`. Bit zero represents the constant coefficient. Scalar multiplication, `PCLMULQDQ`, `VPCLMULQDQ`, ARM64 `PMULL` and portable SIMD implementations must produce identical field elements.

**[Measured]** Yang, Gilad and Alizadeh report a `294 ms` construction time for one million identifiers and one thousand differences on a single Xeon E5-2697 v4 core. This is a published reference point. Ocelot's competitive speedup gate requires matched hardware.

**[Ceiling / Model]** At $`N=10^6`$ and $`m=1,350`$ coded cells, the ideal sampler produces

```math
\mathbb E[U(N,m)]
=
N\sum_{k=0}^{m-1}\frac{2}{k+2}
=
2N(H_{m+1}-1)
\approx13.57\times10^6
```

cell updates. This makes the skip generator, cursor scheduling and L1D accumulation the primary construction optimization targets.

**[Phase-0 Target]** Use `512`-cell windows with a `24 KiB` hot slab budget, caller-sized arenas, SIMD-batched cursor advancement and sequential radix redistribution. Eliminate the binary-heap priority queue from bulk construction. Preserve the same sampler and checksum semantics in incremental insert/delete maintenance.

The optional Packet-0 path transmits the first eight coded cells alongside the algebraic sketch. A successful small-difference solve completes from that packet. Otherwise, the receiver retains those cells and requests the next contiguous range, permitting **one additional RTT for escalation**. Measure the actual completion time of larger reconciliations, including every subsequent dependency.

### 1.1 Pure C/C++20 Repository Architecture

The native library owns the repository root, public ABI, build system and wire implementation. Every language binding calls the same native implementation.

```text
ocelot/
├── .github/
│   └── workflows/
│       └── ci.yml
├── .gitignore
├── AGENTS.md
├── CMakeLists.txt
├── LICENSE
├── THIRD_PARTY_NOTICES.md
├── README.md
├── BENCHMARKS.md
├── math.md
├── math_details.md
├── code_math.md
├── include/
│   ├── ocelot.h
│   └── ocelot/
│       └── ocelot.h
├── src/
│   ├── ocelot_version.map
│   ├── ocelot_internal.hpp
│   ├── ocelot_c_api.cpp
│   ├── ocelot_dispatch.cpp
│   ├── ocelot_wire.cpp
│   ├── ocelot_sampler.hpp
│   ├── ocelot_slab_builder.cpp
│   ├── ocelot_peel_decoder.cpp
│   ├── ocelot_bch_escape.cpp
│   ├── ocelot_pinsketch.cpp
│   ├── ocelot_verify.cpp
│   └── kernels/
│       ├── ocelot_kernels_scalar.cpp
│       ├── ocelot_kernels_ssse3.cpp
│       ├── ocelot_kernels_avx2.cpp
│       ├── ocelot_kernels_avx512.cpp
│       ├── ocelot_kernels_neon.cpp
│       ├── ocelot_kernels_neon_pmull.cpp
│       └── ocelot_kernels_wasm_simd128.cpp
├── examples/
│   └── reconcile_demo.c
├── tests/
│   ├── audit_isa.py
│   ├── test_c99_abi.c
│   ├── test_sampler_determinism.cpp
│   ├── test_wire.cpp
│   ├── test_gf64.cpp
│   ├── test_bch_escape.cpp
│   ├── test_pinsketch.cpp
│   ├── test_reconciliation.cpp
│   ├── test_adversarial_fuzz.cpp
│   └── golden/
│       └── ocelot_v1/
├── bench/
│   ├── competitors.lock
│   ├── ocelot_bench.cpp
│   └── scripts/
│       ├── plot_benchmarks.py
│       └── verify_github_math.py
├── proofs/
│   └── ocelot_bounds/
│       ├── lean-toolchain
│       ├── lakefile.toml
│       ├── README.md
│       ├── comparator.json
│       ├── OcelotBounds/
│       │   ├── Sampler.lean
│       │   ├── Peeling.lean
│       │   ├── BchEscape.lean
│       │   ├── PinSketch.lean
│       │   └── Summary.lean
│       └── scripts/
│           ├── check-lean-sources.py
│           └── check-axioms.py
├── scripts/
│   ├── verify_perf_gates.py
│   └── verify_bindings.py
├── results/
├── docs/
│   ├── plans/
│   ├── charts/
│   ├── math/
│   ├── WIRE_FORMAT.md
│   ├── ALGORITHMIC_OPTIMIZATIONS.md
│   └── FUNDAMENTAL_ALGORITHMS.md
└── bindings/
    ├── rust/
    │   ├── Cargo.toml
    │   ├── Cargo.lock
    │   ├── ocelot-sys/
    │   │   ├── Cargo.toml
    │   │   ├── build.rs
    │   │   └── src/lib.rs
    │   ├── src/lib.rs
    │   ├── examples/p2p_sync_demo.rs
    │   └── tests/
    ├── go/
    │   ├── go.mod
    │   ├── go.sum
    │   ├── ocelot.go
    │   ├── ocelot_test.go
    │   ├── benchmark_test.go
    │   └── cmd/sync_demo/main.go
    └── python/
        ├── pyproject.toml
        ├── ocelot/
        │   ├── __init__.py
        │   └── _ffi.py
        ├── examples/reconcile_demo.py
        └── tests/
            ├── test_reconcile.py
            └── smoke_matrix.py
```

`include/ocelot.h` is the canonical C99 declaration source. The installed `include/ocelot/ocelot.h` forwarding header supports namespaced includes without duplicating declarations.

**[Phase-0 Target]** Enforce zero root-level `Cargo.toml`, `go.mod`, `pyproject.toml` or `setup.py` files, including symbolic links. Python benchmark, verification and proof-maintenance scripts remain ordinary development utilities. Python bindings and demos reside exclusively under `bindings/python/`.

Build each ISA implementation as a private C++20 object library with independently scoped compiler flags. Keep exceptions, RTTI and LTO disabled in the native codec. Keep PGO disabled by default. Additional GFNI and vector carry-less multiplication specializations require independently checked CPU capabilities and isolated compilation units.

### 1.2 Verbatim `AGENTS.md` §3 Repo Spec Anchor

Install the following block in `AGENTS.md` before the first implementation sprint. The performance verifier must check the actual production implementation against this anchor.

```markdown
## 3. Spec Fidelity, Performance Non-Regression & Release Gates

### Repo Spec Anchor (Compaction-Proof — Edit Only on Explicit User Instruction)

- **Core Invariants** — BSD-3-Clause C++20 implementation with a frozen C99 ABI and `OCELOT_1.0` little-endian wire contract. Reconcile immutable sets of unique `uint64_t` keys, including zero. Preserve deterministic widened-integer RIBLT sampling with rho(k) = 2/(k+2), universal cell zero, heap-free 512-cell L1D radix slabs, checked caller-owned arenas, signed peeling, full snapshot verification, always-on +8 B S3 two-key BCH escape and optional 256 B Packet-0 PinSketch with capacity 32. Use the GF(2^64) polynomial basis with reduction word `0x1B`. Preserve the `COMPACT_16B` and `AUTH_24B` profiles and identical results across every supported backend.
- **Banned Regressions** — No floating-point wire decisions, binary-heap bulk builder, hidden hot-path allocation, unchecked count or size arithmetic, ambiguous directional success, speculative caller-output mutation, silent false reconciliation, ABI drift, unsupported ISA dispatch, optional instruction leakage into baseline objects, exceptions, RTTI or LTO. No root-level Rust, Go or Python package manifests. Keep all language bindings and demos under `bindings/{rust,go,python}/`.
- **Primary Floors** — [Phase-0 Target] Zero silent mismatches in at least 1,000,000 randomized and crafted trials. Zero cross-ISA golden-vector mismatches. On the 9980X, require 1T median cold construction <= 100 ms at N = 1,000,000, d = 1,000 and m = 1,350, with >= 5x the coded-cell throughput of each matched Go and Rust RIBLT reference. Require mean compact-profile expansion <= 1.50 cells/diff and total application cost <= 24 B/diff at every declared large-d operating point. Require >= 20% lower workload p95 completion latency or >= 10% fewer application bytes at matched one-RTT latency against the strongest qualifying competitors. Preserve pinned 1T and MT construction/decode throughput, incremental latency, tail behavior, workspace and wire floors.

### Mandatory Anti-Regression Rules (No Exceptions)

1. **Machine-Checked Spec Anchor** — Keep this block synchronized with `scripts/verify_perf_gates.py --check-source .`. Require zero banned symbols, zero dead kernel-table slots and a verified production caller for every advertised fast path. Inspect the compiled implementation and its reachable dispatch paths.
2. **Fail-Closed Pre-Push Gates** — Require successful CTest, independent differential reconciliation, forced-ISA golden vectors, malformed-frame tests, sanitizer coverage, allocation checks, C99 ABI and linked-binary ISA audits, proof checks, binding smoke tests and the complete performance matrix. Run `python3 -B scripts/verify_perf_gates.py --selftest-only` and `python3 -B scripts/verify_perf_gates.py results/candidate.csv --baseline-csv results/main-pinned.csv --strict-coverage --release-mode --check-source .`. The first independently accepted Phase-0 run establishes the pinned baseline. Reject missing coverage, invalid provenance, self-comparison, unverified results and nonzero exits. Require GFM, real MathJax v3 and local-link verification with `local_errs=0, gfm_errs=0, mathjax_tex_errs=0`. Verify rendered documentation against the pushed SHA.
3. **Preserve Core Operating Points** — [Phase-0 Target] Require throughput >= 0.95x pinned main and median/p95/p99 latency <= 1.05x pinned main on every matched timing row. Require L99 >= 0.70x L10 for fixed-work throughput. Allow no tolerance for deterministic wire bytes, correctness, ABI or allocation invariants. Compare against immutable pinned floors. Never accumulate per-commit tolerances, replace real-key benchmarks with symbolic simulations or sacrifice core workloads for extreme-scale results.
4. **Separation of Powers & Self-Activating Pillar 0 Review** — Engine authors may run the harness. Independent QA owns benchmark identity, coverage and floor changes. Never delete difficult rows, loosen thresholds or re-pair cold and warm metrics. Every review must begin with Pillar 0, even when omitted from the review brief. Verify Spec Anchor fidelity in production hot paths and require full-matrix `verify_perf_gates.py` success. Any unapproved drift, missing gate or failing primary row is an automatic `P0 HOLD`.
5. **Hard Stop-and-Ask on Tradeoffs** — Secondary goals including RAM reductions, smaller binaries, additional ISAs, wider keys and new algebraic shortcuts cannot override primary floors. If a tradeoff appears unavoidable, STOP unpushed and present the exact before/after table, affected workloads, failed gates and alternatives to the user. Require explicit approval before weakening any invariant or floor. Record approved changes with `User-Approved-Tradeoff: <delta>` in the commit message. This rule overrides instructions to push merely to finish a sprint.
```

**[Phase-0 Target]** The `24`-hour sprint should establish the scalar wire oracle, differential correctness harness, first SIMD construction measurements and executable gates. The hybrid earns its release status through the component ablations and competitive workload tests in §7.

## 2. Frozen Cross-ISA Wire Format (OCELOT_1.0), Integer RIBLT Sampler & Verification Bounds

### 2.1 Frozen OCELOT_1.0 Wire Framing & Coded Cell Layouts

**Freeze one mathematical protocol across all ISAs.** Runtime dispatch selects an implementation of that protocol. Every backend must generate the same key mapping, syndrome words, checksums, serialized cells and directional reconciliation result.

#### 2.1.1 Exact frame header

**[Ceiling / Model]** Every frame begins with the following fixed `96 B` header. All multibyte integers use little-endian encoding. Signed integers use two's-complement representation. Byte ranges are inclusive.

| Byte offsets | Width | Field | Frozen encoding |
|---|---:|---|---|
| `0..9` | `10 B` | `magic` | ASCII `OCELOT_1.0`, hex `4F 43 45 4C 4F 54 5F 31 2E 30`, without a terminator |
| `10` | `1 B` | `version_major` | `0x01` |
| `11` | `1 B` | `version_minor` | `0x00` |
| `12` | `1 B` | `profile` | Serialized `ocelot_profile_t` value |
| `13` | `1 B` | `flags` | Feature-presence bitmask |
| `14..15` | `2 B` | `header_bytes` | `uint16_t`, exactly `96` |
| `16..31` | `16 B` | `session_id` | Fresh session salt or authenticated session-key identifier |
| `32..35` | `4 B` | `cell_start` | First absolute coded-cell index |
| `36..39` | `4 B` | `cell_count` | Number of consecutive coded cells |
| `40..47` | `8 B` | `frame_bytes` | Exact total serialized frame length |
| `48..55` | `8 B` | `anchor_key_xor` | Complete sender snapshot $`S_1`$ |
| `56..59` | `4 B` | `anchor_count` | Signed `int32_t` sender snapshot cardinality |
| `60..63` | `4 B` | `reserved` | All zero |
| `64..79` | `16 B` | `anchor_checksum` | Full `cell[0]` checksum, with canonical zero padding in compact mode |
| `80..95` | `16 B` | `snapshot_guard` | Independently keyed full-width snapshot verification accumulator |

The `profile` field uses explicitly assigned wire values.

```c
typedef enum ocelot_profile_t {
    OCELOT_PROFILE_COMPACT_16B = 0x01,
    OCELOT_PROFILE_AUTH_24B    = 0x02
} ocelot_profile_t;

#define OCELOT_FLAG_S3_ESCAPE      0x01u
#define OCELOT_FLAG_PINSKETCH_D32  0x02u
#define OCELOT_CELL_END            UINT32_C(0xffffffff)
#define OCELOT_MAX_CELL            UINT32_C(0xfffffffe)
```

Only the assigned numeric profile value is serialized. The host compiler's enum size, structure padding and field alignment have no wire significance.

#### 2.1.2 Frame ordering and optional payloads

**[Ceiling / Model]** Define $`e`$ as the presence bit for the separate $`S_3`$ trailer, $`p`$ as the Packet-0 `PinSketch` presence bit, $`n`$ as `cell_count`, and $`w`$ as the selected coded-cell width.

```math
B_{\mathrm{frame}}=96+256p+wn+8e.
```

| Component | Starting byte offset | Length |
|---|---:|---:|
| Fixed header | `0` | `96 B` |
| Optional Packet-0 `PinSketch` | `96` | $`256p`$ bytes |
| Consecutive coded cells | $`96+256p`$ | $`wn`$ bytes |
| Optional $`S_3`$ trailer | $`96+256p+wn`$ | $`8e`$ bytes |

The production wire contract has three valid frame forms.

| Frame | `cell_start` | `cell_count` | Flags | Semantics |
|---|---:|---:|---:|---|
| Ordinary first frame | `0` | At least `1` | `0x01` | Start rateless reconciliation with the mandatory cubic syndrome |
| Hybrid Packet-0 | `0` | Exactly `8` | `0x03` | Supply the capacity-32 algebraic sketch, initial cells and cubic syndrome |
| Continuation | Previous exclusive end | At least `1` | `0x00` | Extend the existing reconciliation without repeating either optional payload |

The $`S_3`$ escape is always enabled in the production session. Its separate trailer appears exactly once. Packet-0 carries the full standalone odd-syndrome array as well, so its duplicated $`S_3`$ word must match the trailer exactly.

The pure `RIBLT` and `PinSketch`-without-escape ablations used in benchmarks remain explicitly identified experimental configurations.

**[Ceiling / Model]** Packet-0 occupies

```math
\begin{aligned}
B_{\mathrm{compact}}&=96+256+8\cdot16+8=488\ \mathrm B,\\
B_{\mathrm{auth}}&=96+256+8\cdot24+8=552\ \mathrm B.
\end{aligned}
```

The Packet-0 payload contains `32` consecutive little-endian `uint64_t` field elements in the order

```math
S_1,S_3,S_5,\ldots,S_{63},
\qquad
S_r(A)=\bigoplus_{x\in A}x^r.
```

The receiver checks the transmitted $`S_1`$ against `anchor_key_xor` and $`S_3`$ against the separate trailer before attempting a solve.

All continuation frames repeat the immutable snapshot anchor and session identity. Their starting indices must exactly match the decoder's next expected index. Transport adapters may reorder or deduplicate frames before feeding this ordered interface.

**[Ceiling / Model]** For $`m=1,350`$ cells and $`f`$ transmitted frames, the complete sender-side framing cost is

```math
B_{\mathrm{sender}}=wm+96f+8+256p.
```

| Encoding | Coded cells | Separate $`S_3`$ | Header | Total for one ordinary frame |
|---|---:|---:|---:|---:|
| `COMPACT_16B` | `21,600 B` | `8 B` | `96 B` | `21,704 B` |
| `AUTH_24B` | `32,400 B` | `8 B` | `96 B` | `32,504 B` |
| Exact-capacity `minisketch` reference | `8,000 B` | — | Protocol-dependent | `8,000 B` before framing |

For example, using a `1,200 B` application-frame limit, ordinary compact reconciliation requires `20` frames and `23,528 B`. Hybrid Packet-0 followed by compact continuations requires `21` frames and `23,880 B`. Requests, acknowledgments, retransmissions and external authentication remain additional charges in the complete application-byte gate.

#### 2.1.3 Session material and domain separation

Let $`K_S`$ denote the effective `128`-bit session key.

- **`COMPACT_16B`** uses the fresh `16 B` session salt directly as $`K_S`$ for the public-salt operating mode.
- **`AUTH_24B`** carries an opaque `16 B` session identifier. Resolve it through an authenticated handshake. Derive $`K_S`$ using HKDF-SHA-256 with the identifier as salt, the authenticated `32 B` channel-exporter material as input keying material, ASCII `OCELOT_1.0/AUTH` as `info`, and output length `16 B`. Reject an unknown or expired identifier.

Define $`F_K(m)`$ as the reference `SipHash-2-4-128` extended-output function, serialized as two little-endian words. Derive three independent-purpose subkeys using the following exact eight-byte ASCII messages without terminators.

| Domain | `COMPACT_16B` | `AUTH_24B` |
|---|---|---|
| Sampler initialization $`K_M`$ | `OCL1/MAP` | `OCL1/MAP` |
| Cell checksum $`K_C`$ | `OCL1/C16` | `OCL1/C24` |
| Snapshot verification $`K_V`$ | `OCL1/V16` | `OCL1/V24` |

For each domain, compute $`K_{\mathrm{domain}}=F_{K_S}(\mathrm{tag})`$ once per session.

For an identifier $`x`$, let $`E(x)=\operatorname{LE64}(x)`$. Use the profile's full-width SipHash construction from §2.4.

```math
\begin{aligned}
H(x)&=\operatorname{SipHash}_{K_C}(E(x)),\\
V(x)&=\operatorname{SipHash}_{K_V}(E(x)),\\
G_V(A)&=\bigoplus_{x\in A}V(x).
\end{aligned}
```

`anchor_checksum` carries the complete XOR of $`H(x)`$. `snapshot_guard` carries $`G_V(A)`$. Compact mode stores each `64`-bit value in the first eight bytes of its field and requires the remaining eight bytes to be zero. Authentication mode stores both complete `64`-bit output words.

**[Ceiling / Model]** Each input key requires one sampler-seed evaluation, one cell-digest evaluation and one independent snapshot-verification evaluation. Perform them in the same input pass and charge all three in cold-build measurements. The standalone digest comparison in §2.4 isolates the cost of the cell-digest construction.

#### 2.1.4 Exact coded-cell profiles

For cell index $`i`$, let $`h_i(x)\in\{0,1\}`$ denote whether the deterministic sampler places $`x`$ in that cell.

The full sender-side cell accumulator is

```math
\begin{aligned}
X_i(A)&=\bigoplus_{\substack{x\in A\\h_i(x)=1}}x,\\
C_i(A)&=\bigoplus_{\substack{x\in A\\h_i(x)=1}}H(x),\\
N_i(A)&=\sum_{x\in A}h_i(x).
\end{aligned}
```

To reconcile remote set $`A`$ against local set $`B`$, XOR the key and checksum components and subtract the signed counts.

```math
\begin{aligned}
X_i&=X_i(A)\oplus X_i(B),\\
C_i&=C_i(A)\oplus C_i(B),\\
N_i&=N_i(A)-N_i(B).
\end{aligned}
```

The implementation retains full-width checksum accumulators during construction. Serialization projects each ordinary cell onto the specified low checksum bits. The receiver performs ordinary-cell comparisons at the transmitted width and retains the separately supplied full `cell[0]` checksum.

##### `OCELOT_PROFILE_COMPACT_16B` — default

**[Ceiling / Model]** Freeze the `8 + 4 + 4` layout.

| Cell byte offsets | Width | Encoding |
|---|---:|---|
| `0..7` | `8 B` | `uint64_t key_xor` |
| `8..11` | `4 B` | Low `32` bits of the XOR of `SipHash-2-4-64` outputs |
| `12..15` | `4 B` | Signed `int32_t count` |

The full `64`-bit `SipHash-2-4` digest remains available in the construction accumulator and frame-level `cell[0]` anchor.

The alternative checksum/count splits have materially different operating limits.

| `[Ceiling / Model]` Split after `key_xor` | Random false-singleton probability | Maximum nonnegative sender count | Supports $`N=10^6`$ |
|---|---:|---:|---|
| `4 B` checksum + `4 B` count | $`2^{-32}`$ | `2,147,483,647` | Yes |
| `6 B` checksum + `2 B` count | $`2^{-48}`$ | `32,767` | No |
| `5 B` checksum + `3 B` count | $`2^{-40}`$ | `8,388,607` | Yes, with a reduced maximum set size |

Every key enters `cell[0]`. Consequently, the maximum sender count is the maximum supported snapshot cardinality. Even a reconciliation with $`d=0`$ must encode the complete snapshot count.

**Decision — use signed `int32_t` counts.** The `48`-bit checksum alternative fails the primary million-key workload. The `40`-bit alternative introduces packed signed arithmetic and excludes the ten-million-key construction sweep. Independent snapshot verification supplies the stronger final acceptance bound.

##### `OCELOT_PROFILE_AUTH_24B` — extended verification

**[Ceiling / Model]** Freeze the `8 + 12 + 4` layout.

| Cell byte offsets | Width | Encoding |
|---|---:|---|
| `0..7` | `8 B` | `uint64_t key_xor` |
| `8..15` | `8 B` | First little-endian word of the XOR of `SipHash-2-4-128` outputs |
| `16..19` | `4 B` | Low `32` bits of the second XORed output word |
| `20..23` | `4 B` | Signed `int32_t count` |

Use the reference `SipHash-x-2-4` extended-output construction specified in §2.4.6. Preserve the complete `128`-bit result in the internal accumulator and frame-level anchor.

Both profiles support

```math
0\le\lvert A\rvert,\lvert B\rvert\le2^{31}-1,
\qquad
-(2^{31}-1)\le N_i\le2^{31}-1.
```

**Alignment contract.** The compact stride is `16 B`. The authentication stride is `24 B`, preserving eight-byte alignment relative to an aligned buffer base. Both payload origins are multiples of `16 B`. Accept unaligned external buffers through explicit little-endian loads and stores. Never reinterpret network bytes as a packed native structure.

#### 2.1.5 Two-key BCH residual escape

Since $`\rho(0)=1`$, the universal cell supplies the residual first syndrome. Maintain the cubic syndrome separately as keys are peeled.

```math
S_1=a\oplus b,\qquad S_3=a^3\oplus b^3.
```

For two distinct residual keys, $`S_1\ne0`$. Characteristic-two expansion gives

```math
S_1^3=S_3\oplus abS_1,
\qquad
ab=\frac{S_3\oplus S_1^3}{S_1}.
```

Recover the candidate roots of

```math
Z^2\oplus S_1Z\oplus\frac{S_3\oplus S_1^3}{S_1}=0.
```

Normalize by $`S_1`$ and apply the Artin–Schreier trace-solvability test before root extraction. Reconstruct the two directions from trusted local membership, regenerate both incidence sequences and verify the entire residual transactionally.

Queue exhaustion permits a quadratic attempt. It does not establish the residual cardinality. A failed hypothesis must leave the existing decoder state available for further rateless input.

### 2.2 Exact Cross-ISA Deterministic Integer RIBLT Skip Sampler

#### 2.2.1 Telescoping non-hit law

**[Ceiling / Model]** The ideal RIBLT inclusion probability is

```math
\rho(k)=\frac{2}{k+2},\qquad k\ge0.
```

Every key hits cell zero. Under the independent ideal inclusion model, conditional on a hit at $`i`$, the probability of no further hit through $`j\ge i`$ is

```math
\begin{aligned}
\Pr[\text{no hit in }(i,j]\mid\text{hit at }i]
&=\prod_{k=i+1}^{j}\left(1-\frac{2}{k+2}\right)\\
&=\prod_{k=i+1}^{j}\frac{k}{k+2}\\
&=\frac{(i+1)(i+2)}{(j+1)(j+2)}.
\end{aligned}
```

Define

```math
P(k)=(k+1)(k+2).
```

If $`J_{\mathrm{next}}`$ denotes the next hit, its conditional cumulative distribution is

```math
\Pr[J_{\mathrm{next}}\le j\mid i]
=
1-\frac{P(i)}{P(j)}.
```

The wire sampler inverts this distribution using a single unsigned `64`-bit draw and exact widened-integer comparisons.

#### 2.2.2 Per-key seed and PRNG transition

Initialize each key cursor with

```math
\begin{aligned}
i_0&=0,\\
s_0&=\operatorname{LE64}^{-1}
\left(\operatorname{SipHash\text{-}2\text{-}4\text{-}64}_{K_M}
(E(x))\right).
\end{aligned}
```

The sampler always uses its own `64`-bit SipHash output, including in `AUTH_24B`. No checksum bits participate in routing.

Use the following fixed SplitMix64 transition. The Weyl increment and both multiplications use unsigned arithmetic modulo $`2^{64}`$. Only this explicitly defined PRNG arithmetic wraps.

```cpp
static inline uint64_t ocelot_draw64(uint64_t& state) noexcept
{
    state += UINT64_C(0x9e3779b97f4a7c15);

    uint64_t z = state;
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return z ^ (z >> 31);
}
```

A zero seed is valid. Emit the initial hit at index zero without consuming a PRNG word. Consume exactly one word for each subsequent nonterminal skip attempt, including an attempt that reaches exhaustion. A cursor already at the maximum index or exhaustion sentinel consumes no further words.

Frame boundaries, SIMD batch widths, radix-slab boundaries, worker assignments and decoder resumptions must preserve the exact cursor state.

#### 2.2.3 Integer inverse and endpoint convention

**[Ceiling / Model]** Freeze the following constants.

```math
\begin{aligned}
U&=2^{64},\\
J&=2^{32}-2,\\
M&=P(J)=(2^{32}-1)2^{32}\\
 &=\mathtt{0xFFFFFFFF00000000}.
\end{aligned}
```

`0xFFFFFFFE` is the maximum valid cell index. `0xFFFFFFFF` represents exhaustion exclusively.

For a draw $`u\in\{0,\ldots,U-1\}`$, define

```math
W=U-u,\qquad N=P(i)U.
```

Select the smallest $`j\gt i`$ satisfying

```math
\frac{u}{U}\lt1-\frac{P(i)}{P(j)}.
```

Clearing denominators gives the exact integer condition

```math
WP(j)\gt N.
```

The selected cell therefore satisfies the unique quadratic bracket

```math
Wj(j+1)\le N\lt W(j+1)(j+2).
```

The strict inequality fixes all boundary ties across implementations.

1. **Exhausted cursor.** If $`i\ge J`$, return `OCELOT_CELL_END`.
2. **Upper complementary endpoint.** If $`u=0`$, then $`W=2^{64}`$. Return $`i+1`$ immediately, before attempting to represent $`W`$ in a `uint64_t`.
3. **Maximum-index guard.** For nonzero $`u`$, compute $`W`$ exactly in `uint64_t`. If $`WM\le N`$, no permitted successor satisfies the bracket. Return `OCELOT_CELL_END`.
4. **Bounded quotient.** Compute $`Q=\lfloor N/W\rfloor`$ using unsigned widened division.
5. **Exact quadratic inversion.** Compute $`s=\lfloor\sqrt Q\rfloor`$ and select

```math
j=
\begin{cases}
s,&s(s+1)\le Q,\\
s-1,&s(s+1)\gt Q.
\end{cases}
```

This follows immediately from

```math
(s-1)s\le s^2\le Q\lt(s+1)^2\lt(s+1)(s+2).
```

#### 2.2.4 Normative scalar reference implementation

The following implementation defines the bit-exact wire behavior. Optimized implementations may replace its division and square-root routines while preserving the same output for every input.

```cpp
using u128 = __uint128_t;

static inline uint64_t ocelot_isqrt128(u128 q) noexcept
{
    uint64_t root = 0;

    for (int bit = 63; bit >= 0; --bit) {
        const uint64_t candidate =
            root | (UINT64_C(1) << bit);

        if (u128(candidate) * candidate <= q)
            root = candidate;
    }

    return root;
}

static inline uint32_t ocelot_next_cell(
    uint32_t i,
    uint64_t u) noexcept
{
    constexpr uint32_t max_cell = UINT32_C(0xfffffffe);
    constexpr uint32_t end_cell = UINT32_C(0xffffffff);
    constexpr uint64_t max_p =
        UINT64_C(0xffffffff00000000);

    if (i >= max_cell)
        return end_cell;

    if (u == 0)
        return i + UINT32_C(1);

    const uint64_t a = uint64_t(i) + 1;
    const uint64_t p = a * (a + 1);
    const uint64_t w = (UINT64_MAX - u) + 1;

    const u128 n = u128(p) << 64;

    if (u128(w) * max_p <= n)
        return end_cell;

    const u128 q = n / w;
    const uint64_t s = ocelot_isqrt128(q);

    const uint64_t j =
        u128(s) * (s + 1) <= q ? s : s - 1;

    return static_cast<uint32_t>(j);
}

static inline uint32_t ocelot_advance_cursor(
    uint32_t i,
    uint64_t& state) noexcept
{
    if (i >= UINT32_C(0xfffffffe))
        return UINT32_C(0xffffffff);

    return ocelot_next_cell(i, ocelot_draw64(state));
}
```

The restoring square-root implementation processes candidate bits from most significant to least significant. After each iteration, the retained prefix is the greatest possible prefix whose square does not exceed the input. At termination, it satisfies

```math
s^2\le Q\lt(s+1)^2.
```

The guarded sampler permits an immediate optimization. Since $`Q\lt2^{64}`$, its specialized square-root loop may start at bit `31`.

#### 2.2.5 Overflow proof and cross-ISA determinism

**[Ceiling / Model]** For every nonterminal cursor and nonzero draw,

```math
\begin{aligned}
0&\le i\lt J,\\
2&\le P(i)\lt M\lt2^{64},\\
1&\le W\le2^{64}-1,\\
N&=P(i)2^{64}\lt2^{128},\\
WM&\lt2^{128}.
\end{aligned}
```

The maximum-index guard establishes

```math
N\lt WM
\implies
P(i)\le Q\lt M\lt2^{64}.
```

Consequently,

```math
\begin{aligned}
1&\le s\le2^{32}-1,\\
s(s+1)&\le(2^{32}-1)2^{32}=M,\\
i+1&\le j\le J.
\end{aligned}
```

Every narrowing conversion is justified. The quotient fits in `64` bits, including on a target using a hardware `128/64` division instruction with a `64`-bit quotient register.

| Target | Exact implementation strategy |
|---|---|
| x86-64 | Unsigned widened multiply, high/low product comparisons, guarded `128/64` division and integer square root |
| ARM64 | `MUL`/`UMULH`, explicit product limbs, exact normalized division and integer square root |
| WASM | `i64` arithmetic with `32`-bit partial products, explicit carry propagation and portable unsigned divide/compare helpers |

A compiler-provided `__uint128_t` implementation is acceptable wherever it preserves these semantics. A portable two-limb implementation must pass the same boundary vectors.

**No floating-point operations are permitted in the wire sampler.** This includes reciprocal-square-root estimates, implicit integer-to-double conversions, FMA-dependent corrections and compiler-specific fast-math paths. Integer predictors are acceptable when an exact final bracket check and deterministic correction establish the canonical result.

An induction over cursor steps establishes cross-ISA equality. Equal session material and key bytes produce equal initial states. Equal unsigned PRNG transitions produce equal draws. The integer bracket admits exactly one successor, so all implementations remain synchronized through exhaustion.

#### 2.2.6 Finite-grid probability and known-answer vectors

**[Ceiling / Model]** A single `64`-bit draw cannot represent every rational probability exactly. For the frozen comparison convention, a uniform draw gives

```math
\Pr_{\mathrm{grid}}[J_{\mathrm{next}}\gt j\mid i]
=
\frac{\left\lfloor UP(i)/P(j)\right\rfloor}{U}.
```

Thus the pointwise survival-function discrepancy satisfies

```math
0\le
\frac{P(i)}{P(j)}
-
\Pr_{\mathrm{grid}}[J_{\mathrm{next}}\gt j\mid i]
\lt2^{-64}.
```

This is an exact characterization of the finite wire sampler. The telescoping distribution remains the ideal analytical model. Neither result establishes statistical independence of successive deterministic PRNG outputs.

The following endpoint vectors are mandatory.

| `[Ceiling / Model]` Current index | Draw `u` | Expected successor |
|---:|---|---:|
| `0` | `0x0000000000000000` | `1` |
| `0` | `0x8000000000000000` | `1` |
| `0` | `0xAAAAAAAAAAAAAAAA` | `1` |
| `0` | `0xAAAAAAAAAAAAAAAB` | `2` |
| `0` | `0xFFFFFFFFFFFFFFFD` | `3506826111` |
| `0` | `0xFFFFFFFFFFFFFFFE` | `OCELOT_CELL_END` |
| `0` | `0xFFFFFFFFFFFFFFFF` | `OCELOT_CELL_END` |
| `4294967293` | `0x00000001FFFFFFFF` | `4294967294` |
| `4294967293` | `0x0000000200000000` | `OCELOT_CELL_END` |
| `4294967294` | Any | `OCELOT_CELL_END` |

**[Measured]** A local arbitrary-precision reference check compared the proposed floor-square-root implementation against independent binary search over the defining quadratic inequality. All `100,096` sampled and boundary-directed cases agreed.

The following additional vectors were independently checked using the local reference SipHash implementations and integer sampler.

```text
Effective session key bytes
000102030405060708090a0b0c0d0e0f

Input identifier bytes
0001020304050607

Derived K_M bytes
1c0a718026cfe35691039aaba80b174c

Initial sampler state
0xb53940f821c3ad6b

First PRNG draw
0xb491dbb766cc1223

First twelve hit indices
0, 2, 9, 13, 37, 452, 515, 1053, 1392, 1482, 2780, 7042
```

For the same effective session key and singleton input, the complete serialized `cell[0]` records and cubic syndrome are

```text
COMPACT_16B
0001020304050607cd53134301000000

AUTH_24B
000102030405060742750058fe5862082436f13b01000000

S3 trailer
689247288570cdb8
```

**[Phase-0 Target]** Replay these vectors through every production backend, including scalar tails, unaligned inputs, partial vectors, resumed cursors and independently constructed frame partitions. The local reference checks establish expected values. Native cross-ISA qualification remains a release gate.

### 2.3 Silent False-Reconciliation Bounds & Edge-Case Validation (0 / 10^6 Gate)

#### 2.3.1 Random false-singleton probability

Let $`A`$ denote the remote snapshot, $`B`$ the local snapshot and $`\Delta=A\triangle B`$. Define the direction of a recovered key by

```math
\sigma_x=
\begin{cases}
+1,&x\in A\setminus B,\\
-1,&x\in B\setminus A.
\end{cases}
```

A cell qualifies as a tentative singleton only when all of the following conditions hold.

1. Its signed count is exactly `+1` or `-1`.
2. Its key XOR supplies a candidate identifier $`x`$.
3. Regenerating the sampler confirms that $`x`$ belongs to this cell.
4. Its transmitted checksum matches the corresponding projection of $`H(x)`$.
5. Its direction agrees with the immutable local membership lookup.
6. The candidate has not already been recovered.

For a false singleton with actual support $`R`$, the checksum condition is equivalent to

```math
\bigoplus_{y\in R\triangle\{x\}}
\operatorname{trunc}_t H(y)=0.
```

When $`R\triangle\{x\}`$ is nonempty and independent of an ideal random digest function, the probability is $`2^{-t}`$.

**[Ceiling / Model]**

| Profile | Transmitted checksum $`t`$ | Full digest $`b`$ | False-singleton probability | Full-width fixed-support collision |
|---|---:|---:|---:|---:|
| `COMPACT_16B` | `32` | `64` | $`2^{-32}\approx2.3283\times10^{-10}`$ | $`2^{-64}\approx5.4210\times10^{-20}`$ |
| `AUTH_24B` | `96` | `128` | $`2^{-96}\approx1.2622\times10^{-29}`$ | $`2^{-128}\approx2.9387\times10^{-39}`$ |

The compact checksum is intentionally a tentative purity filter. An accepted directional reconciliation requires substantially more evidence.

#### 2.3.2 Cumulative false-peel exposure

**[Ceiling / Model]** For $`q_{\mathrm{peel}}`$ fixed, nontrivial purity tests, the union bound gives

```math
\Pr[\text{at least one false peel}]
\le
\min\left(1,q_{\mathrm{peel}}2^{-t}\right).
```

For the simplified case of one exposure per recovered key,

```math
\Pr[\text{false peel across }d\text{ keys}]
\le d\,2^{-t}.
```

| $`d`$ | `COMPACT_16B` | `AUTH_24B` |
|---:|---:|---:|
| `32` | $`7.45\times10^{-9}`$ | $`4.04\times10^{-28}`$ |
| `1,000` | $`2.33\times10^{-7}`$ | $`1.26\times10^{-26}`$ |
| `10,000` | $`2.33\times10^{-6}`$ | $`1.26\times10^{-25}`$ |
| `1,000,000` | $`2.33\times10^{-4}`$ | $`1.26\times10^{-23}`$ |

A real work queue may encounter more than $`d`$ candidate cells. Count actual purity tests and avoid retesting unchanged cell versions.

Let $`\deg_m(x)`$ denote the number of sampled incidences of key $`x`$ in the received prefix. Before the first incorrect peel, a queue that tests each initial cell and each subsequent cell mutation at most once satisfies

```math
q_{\mathrm{peel}}
\le
m+\sum_{x\in\Delta}\deg_m(x).
```

Under ideal routing,

```math
\mathbb E[q_{\mathrm{peel}}]
\le
m+2d(H_{m+1}-1).
```

**[Ceiling / Model]** At $`d=1,000`$ and $`m=1,350`$, this gives approximately `14,922` potential tests. The corresponding modeled false-peel bounds are approximately $`3.48\times10^{-6}`$ for compact mode and $`1.89\times10^{-25}`$ for authentication mode.

Apply this first-error analysis only when the collision-free scheduling path is independent of checksum randomness. Routing, queue priorities and candidate enumeration must not consume digest bits as random choices.

#### 2.3.3 Verify-Then-Commit and the silent-error bound

A provisional peel, quadratic solve, Packet-0 solve or empty-difference hypothesis must pass the same final verification procedure.

1. **Stage candidates privately.** Preserve caller output and the ability to continue from the accepted prefix.
2. **Verify uniqueness and direction.** Classify each recovered identifier through trusted local membership.
3. **Regenerate incidences.** Replay every candidate through the exact session sampler.
4. **Verify every active cell.** Require zero residual key XOR, transmitted checksum and signed count across the entire accepted prefix.
5. **Verify the complete `cell[0]` anchor.** Compare the full checksum, key XOR and signed cardinality against the independently maintained snapshot difference.
6. **Verify the algebraic residual.** Require zero residual $`S_3`$ and, when present, zero residual for every Packet-0 syndrome.
7. **Verify the independent snapshot guard.** Compare the complete $`G_V`$ difference in constant time, including the apparent empty-difference path.
8. **Publish atomically.** Preflight both result capacities and perform non-failing copies only after every required check succeeds.

For candidate support $`\widehat\Delta`$, the snapshot verification equation is

```math
G_V(A)\oplus G_V(B)
=
\bigoplus_{x\in\widehat\Delta}V(x).
```

An incorrect support leaves a nonempty error set

```math
E=\Delta\triangle\widehat\Delta.
```

It passes the guard exactly when

```math
\bigoplus_{x\in E}V(x)=0.
```

**[Ceiling / Model]** Under an independent ideal verification function with $`b`$ output bits, a fixed incorrect support passes with probability $`2^{-b}`$. Keep $`K_V`$ and its accumulator out of hypothesis generation. For $`q_V`$ candidate verifications independent of that domain,

```math
\Pr[\text{silent false reconciliation}]
\le
\min\left(1,q_V\,2^{-b}\right).
```

Use deterministic hypothesis ordering and expose only the overall verification result. A failed verification may request additional cells. It must never reveal partial guard values or steer a search through the verification bits.

**[Ceiling / Model]** With at most one ordinary completion check and one quadratic completion check per accepted prefix, plus one Packet-0 attempt,

```math
q_V\le2m+1.
```

At $`m=1,350`$, the independent guard alone yields

```math
\begin{aligned}
\Pr_{\mathrm{compact}}
&\le2701\cdot2^{-64}
\approx1.46\times10^{-16},\\
\Pr_{\mathrm{auth}}
&\le2701\cdot2^{-128}
\approx7.94\times10^{-36}.
\end{aligned}
```

These modeled bounds already place compact-mode silent errors far below $`10^{-12}`$ at the primary operating point.

Both profiles also retain `32` checksum bits beyond the ordinary cell projection. If those bits remain completely withheld from candidate generation, the independent ideal-function model permits a further compact-profile bound.

```math
\Pr_{\mathrm{compact}}
\le q_V\,2^{-(32+64)}.
```

Even over the complete legal cell-index domain,

```math
q_V\lt2^{33}
\implies
\Pr_{\mathrm{compact}}\lt2^{-63}
\approx1.08\times10^{-19}.
```

This stronger bound uses the withheld high checksum bits and the independent verification domain. Repeated checks of the same checksum bits provide no additional independent entropy.

The key XOR, signed counts, $`S_3`$ and regenerated residual cells supply important deterministic rejection constraints. Their probabilities must not be multiplied together without a separate independence argument.

#### 2.3.4 Concrete compact-profile false-peel regression vector

**[Measured]** A local reference calculation produced the following example using the effective session key `000102030405060708090a0b0c0d0e0f` and the domain tags from §2.1.3.

```text
Remote set A       = {12246, 12247}
Local set B        = {45372}
True difference    = {12246, 12247, 45372}
Residual count     = +1
Residual key XOR   = 45373

Residual full H    = 0xc711ddbcbeaa6da1
H(45373)           = 0xa258914ebeaa6da1
Matching low H32   = 0xbeaa6da1
```

A decoder examining only the compact `cell[0]` count, key XOR and transmitted checksum would accept the incorrect singleton `45373`. The candidate also has a plausible positive direction because it is absent from the local set.

After tentatively removing it, the independent rejection evidence is

```text
Full checksum residual    = 0x65494cf200000000
Snapshot guard residual   = 0x624c186f8a8b0d77
Cubic syndrome residual   = 0x000000004154caae
```

Each residual independently demonstrates that this particular candidate is incorrect.

**[Phase-0 Target]** Preserve this fixture under `tests/golden/ocelot_v1/`. Require every backend to reject the tentative completion, preserve caller output and continue reconciliation correctly when additional cells arrive.

#### 2.3.5 Random-input assumptions and authenticated operation

The preceding probability estimates apply to immutable inputs chosen independently of fresh session randomness, with independently modeled digest domains and controlled candidate enumeration.

A public session salt alone cannot prevent adaptive construction of XOR dependencies. Section 2.4 analyzes this limitation for SipHash and alternative digest constructions over $`\mathbb F_2`$.

The protocol must distinguish three operating conditions.

| Operating condition | Required protection | Guarantee boundary |
|---|---|---|
| Trusted, nonadaptive snapshots | Fresh unpredictable salt and full Verify-Then-Commit procedure | Modeled accidental false-reconciliation bounds |
| Untrusted transport | Authenticated channel or authenticated frame envelope binding session, profile, range and payload | Detect modification, substitution and replay |
| Adversarial snapshot selection | Authenticated snapshot commitment before revealing fresh sampling material, followed by verification of the reconstructed snapshot | Bind reconciliation to the committed input under the external commitment assumptions |

For authenticated deployments, define a canonical snapshot commitment over the unsigned ascending sequence of distinct identifiers.

```math
D(A)=\operatorname{BLAKE3}_{256}
\left(
\mathrm{tag}\mathbin{\|}
\operatorname{LE64}(\lvert A\rvert)
\mathbin{\|}
E(a_1)\mathbin{\|}\cdots\mathbin{\|}E(a_n)
\right).
```

Use ASCII `OCELOT_1.0/snapshot` without a terminator as `tag`. Authenticate the commitment and bind it to the handshake, participant identity, session identifier and negotiated profile. Verify the reconstructed remote set against that commitment before publishing an authenticated result.

The external commitment and transport authentication costs belong in the end-to-end benchmark transcript. The XOR-based `snapshot_guard` remains an efficient cancellable reconciliation check. It supplies no standalone message-authentication guarantee against a malicious participant.

#### 2.3.6 Deterministic edge-case behavior

| Condition | Required handling |
|---|---|
| **Key `0`** | Accept it as a valid identifier. Hash and sample it normally. Never use the key value as an empty-cell sentinel. |
| **Zero in a BCH or PinSketch solution** | Recover nonzero roots first, then resolve zero membership using residual count parity and complete verification. |
| **Duplicate input keys** | Reject duplicate insertions and duplicate keys in batch input. Enforce ordinary set semantics through a checked caller-owned membership index or validated unique input. Never silently apply XOR cancellation to a multiset. |
| **Removal of a missing key** | Reject before mutating any sketch accumulator. |
| **Maximum snapshot cardinality** | Reject a snapshot exceeding `INT32_MAX` before constructing or serializing cells. |
| **Signed overflow or underflow** | Perform count arithmetic in `int64_t`, validate the supported range and narrow only after validation. Reject `INT32_MIN` as an impossible valid residual. |
| **Opposite-direction pair** | A zero signed count may contain two different keys. Use trusted membership to assign the signs and verify every regenerated cell. |
| **Singular quadratic** | When $`S_1=0`$, skip division and the two-distinct-key escape. Continue peeling or request more cells. |
| **Repeated or inconsistent roots** | Reject the speculative algebraic solution, restore private state and continue rateless decoding. |
| **Over-capacity Packet-0** | Treat an unsuccessful or inconsistent capacity-32 solve as a request for more coded cells. Preserve the original prefix and session. |
| **Truncated frame** | An incremental transport parser waits for the declared complete frame. Reject an incomplete final frame at end of input. Do not apply partial cells. |
| **Malformed frame** | Reject unknown magic, version, profile, flags, invalid reserved bytes, noncanonical padding, inconsistent lengths, incorrect anchors or invalid ranges before decoder mutation. |
| **Duplicate, overlapping or out-of-order ranges** | Reject at the ordered decoder boundary. A transport adapter may reorder or deduplicate before delivery. |
| **Session or snapshot change** | Reject continuation under a different session, profile or immutable snapshot anchor. Require explicit reset. |
| **Exhausted index domain** | Return exhaustion or an unresolved status. Never wrap to cell zero or reinterpret the sentinel as data. |
| **Zero difference** | Accept an empty result only after validating the complete anchor, every supplied cell, $`S_3`$, optional Packet-0 syndromes and independent snapshot guard. |

Positive power sums cannot observe the presence of identifier zero. Let $`r`$ denote the number of distinct nonzero residual roots and $`N_0`$ the signed residual count in cell zero. Since plus and minus one have identical parity, the missing zero-key indicator under set semantics is

```math
z=(N_0-r)\bmod2,\qquad z\in\{0,1\}.
```

Append zero to the provisional support exactly when $`z=1`$. Check membership, direction, capacity and all residuals afterward. A standalone algebraic API without an equivalent side channel must explicitly exclude zero or return an unresolved result.

**[Ceiling / Model]** Frame admission must enforce

```math
\begin{aligned}
0&\le\mathrm{cell\_start}\le2^{32}-2,\\
1&\le\mathrm{cell\_count},\\
\mathrm{cell\_start}+\mathrm{cell\_count}
&\le2^{32}-1.
\end{aligned}
```

Evaluate the addition in `uint64_t`. Check the complete frame-size expression against the declared length, available input, `SIZE_MAX` and caller workspace capacity before pointer arithmetic.

#### 2.3.7 Mandatory zero-silent-error gate

**[Phase-0 Target]** Require at least `1,000,000` independent test fixtures, split into at least `500,000` randomized and `500,000` crafted cases. Replay every fixture across both wire profiles and every supported backend.

The mandatory difference-size sweep includes

```math
d\in\{0,1,2,4,8,16,31,32,33,64,256,1000,10000\}.
```

Cover balanced and one-sided differences, mixed-sign two-key stalls, zero keys, colliding truncated digests, zero residual syndromes, repeated roots, malformed lengths, session substitutions, count boundaries, sampler saturation and arbitrary valid frame partitions.

The independent oracle constructs both directional differences directly from the original sets.

```math
\begin{aligned}
D_+&=A\setminus B,\\
D_-&=B\setminus A.
\end{aligned}
```

Every `OCELOT_OK` result must match both oracle sets exactly. Record unresolved, rejected and resource-limited cases separately. An implementation that always returns `OCELOT_NEED_MORE` cannot qualify through a zero-error statistic.

| `[Phase-0 Target]` Acceptance metric | Required result |
|---|---:|
| Silent false reconciliations | `0` |
| Incorrect directional assignments | `0` |
| Cross-ISA sampler or wire mismatches | `0` |
| Caller-output mutations on failure | `0` |
| Accepted malformed or inconsistent frames | `0` |
| Hot-path heap allocations | `0` |
| Successful valid, sufficiently provisioned oracle fixtures | `100%` |

**[Ceiling / Model]** Even a hypothetical campaign of one million independent, identically distributed Bernoulli trials with zero observed failures would provide only the following one-sided `95%` upper confidence limit.

```math
p_{95}
=
1-0.05^{1/10^6}
\approx2.996\times10^{-6}.
```

The mixed randomized and crafted campaign is a regression and implementation-correctness gate. The much smaller modeled silent-error probabilities derive from the independent digest domains, verification invariants and explicit threat assumptions.

**Release rule — any silent mismatch is a `P0 HOLD`.** Preserve the failing fixture, minimize it, identify the violated invariant, repair the implementation and rerun the complete qualification matrix before accepting performance results.

### 2.4 Keyed Hash & Digest Function Comparison: SipHash-2-4 vs Modern Alternatives

**Recommendation — retain `SipHash-2-4` for `OCELOT_1.0`.** Use its standard 64-bit output for `OCELOT_PROFILE_COMPACT_16B` and its 128-bit extended-output variant for `OCELOT_PROFILE_AUTH_24B`. Benchmark hardware AES as the strongest alternative before freezing the wire format.

**[Ceiling / Model]** Replacing SIMD `SipHash-2-4` with `SipHash-1-3` saves approximately **0.35–0.39 ms** per million keys. Hardware AES could save **0.70–0.78 ms** for the compact profile. Neither changes the fundamental XOR-cancellation property of RIBLT checksums.

The larger optimization opportunity lies in the geometric sampler and cell-update loop.

#### 2.4.1 Existing Wirehair V3 implementation

The reference implementation already provides a substantially optimized starting point.

- `codec/v3/wh3_prf.cpp:1343–1366` implements `wh3_siphash24_u64()` for exactly one little-endian `uint64_t` message.
- `kernels/wh3_kernels_avx512.cpp:606–693` implements eight independent messages per ZMM vector, interleaving two independent batches for 16 keys per main-loop iteration. It uses native `VPROLQ` rotations and ternary XOR.
- `kernels/wh3_kernels_avx2.cpp:614–683` implements four independent messages using byte shuffles, shifts and OR operations.
- `kernels/wh3_kernels_neon.cpp:877–946` implements two independent messages using baseline NEON instructions without requiring Crypto, SHA3 or SVE.
- Scalar, SSSE3 and GFNI kernel variants provide additional implementation references. WASM SIMD128 requires a new implementation.

**[Ceiling / Model]** An eight-byte message still requires a separate length block. The exact SipRound counts are therefore

```math
\begin{aligned}
R_{\text{SipHash-2-4}} &= 2+2+4=8,\\
R_{\text{SipHash-1-3}} &= 1+1+3=5,\\
R_{\text{SipHash-2-4-128}} &= 2+2+4+4=12.
\end{aligned}
```

A comparison against scalar, variable-length SipHash would substantially overstate the potential improvement available to Ocelot.

#### 2.4.2 XOR-linearity and collision robustness

The property discussed in [yangl1996/riblt issue #3](https://github.com/yangl1996/riblt/issues/3) concerns the algebra of the **checksum accumulator**. It applies even when the individual digest function is cryptographically strong.

For a cell containing a set of keys $`S`$, the checksum is

```math
C(S)=\bigoplus_{x\in S}H_K(x).
```

**[Ceiling / Model]** Suppose $`H_K`$ produces $`b`$ bits and the key or salt $`K`$ is public before the input keys are selected. For any $`b+1`$ distinct keys, construct the binary matrix

```math
M=
\begin{bmatrix}
H_K(x_1)&H_K(x_2)&\cdots&H_K(x_{b+1})
\end{bmatrix}
\in\mathbb F_2^{b\times(b+1)}.
```

By rank-nullity,

```math
\begin{aligned}
\operatorname{rank}(M)&\le b,\\
\dim\ker(M)&\ge1,\\
\exists\,v\ne0:\quad
\bigoplus_{i:\,v_i=1}H_K(x_i)&=0.
\end{aligned}
```

A nonempty zero-XOR subset therefore always exists and can be found by binary Gaussian elimination in $`O(b^3)`$ bit operations.

- A 64-bit digest admits this dependency among any 65 distinct inputs.
- A 128-bit digest admits it among any 129 distinct inputs.
- Concatenating additional XOR-accumulated fields increases the dimension and corresponding dependency threshold.

This result holds for SipHash, AES, BLAKE3 and even an ideal random function. It establishes a checksum dependency. Additional constraints on cell placement, signed counts and key XORs still determine whether a particular reconciliation fails.

##### Layer 1 — Protocol and accumulator design

**Use fresh, unpredictable session material.** Derive the digest key and sampler parameters from a fresh handshake, ideally after both participants have committed to their input sets.

For a fixed nonempty subset chosen independently of a fresh ideal keyed function, the modeled probability of a zero checksum is

```math
\Pr[C(S)=0]=2^{-b}.
```

**[Ceiling / Model]** For 1,350 fixed, nontrivial checksum tests, the union bound gives

```math
\begin{aligned}
1350\cdot2^{-64}&\approx7.32\times10^{-17},\\
1350\cdot2^{-128}&\approx3.97\times10^{-36}.
\end{aligned}
```

These bounds require that the tested subsets be independent of the digest randomness. Adaptive peeling and digest-derived routing require additional analysis. A public salt cannot prevent adaptive input selection after that salt becomes known.

Alternative accumulator designs offer different tradeoffs.

- **XOR checksum.** Fast, reversible, SIMD-friendly and compatible with binary BCH syndromes.
- **Additive checksum modulo $`2^{64}`$.** Uses the same eight bytes and supports signed insertion and removal. Integer carries eliminate the direct binary-linear dependency argument, although modular subset-sum collisions remain possible.
- **LtHash-style checksum.** Uses multiple modular accumulator coordinates to provide stronger multiset-hashing properties at substantially higher storage and computation cost.

**[Ceiling / Model]** An illustrative LtHash configuration with 1,024 coordinates of 16 bits requires 2,048 bytes per checksum. At 1,350 cells, the checksums alone occupy 2.64 MiB, defeating the L1D-resident design.

Retain XOR checksums for the reconciliation core. Authenticate the reconciliation transcript separately when active manipulation is within the threat model. The optional $`S_3`$ BCH syndrome supplies additional algebraic decoding information without supplying independent authentication.

##### Layer 2 — Per-key digest quality

Nonlinear keyed constructions such as SipHash, AES feed-forward, keyed BLAKE3 and Chaskey avoid an additional, particularly damaging form of algebraic cancellation.

Consider a one-word Carter-Wegman hash over $`\mathbb F_{2^{64}}`$ or $`\mathbb F_{2^{128}}`$ with a fixed linear embedding $`E`$.

```math
H_{a,c}(x)=aE(x)\oplus c.
```

Field multiplication by a fixed coefficient is linear over $`\mathbb F_2`$. Consequently,

```math
\bigoplus_{i=1}^{n}H_{a,c}(x_i)
=
aE\left(\bigoplus_{i=1}^{n}x_i\right)
\oplus
\begin{cases}
0 & n\text{ even},\\
c & n\text{ odd}.
\end{cases}
```

For odd cardinality, the accumulated digest is exactly the digest of the accumulated key XOR. Such a checksum provides no independent singleton validation. Refreshing $`a`$ and $`c`$ does not repair this identity.

**Reject raw affine CLMUL hashes as RIBLT XOR checksums.** This restriction concerns the construction, not the carryless-multiply instruction itself. Nonlinear constructions incorporating CLMUL can be evaluated independently.

`rapidhash` provides inexpensive nonlinear mixing for trusted clusters. Its seed does not provide cryptographic PRF guarantees.

#### 2.4.3 Amdahl's Law for the cold build

**[Phase-0 Target]** Single-threaded cold construction on an AMD Ryzen Threadripper 9980X at an effective 4.5–5.0 GHz.

```math
\begin{aligned}
N &= 10^6\text{ keys},\\
d &= 10^3\text{ differences},\\
m &= 1350\text{ cells},\\
U &\approx13.57\times10^6\text{ cell updates},\\
U/N &\approx13.57,\\
T_{\text{build}}&=15\text{–}22\text{ ms}.
\end{aligned}
```

The implementation must distinguish two operations with substantially different execution frequencies.

1. **Once per input key.** Compute the keyed checksum and initialize the sampler state. This executes one million times.
2. **Once per geometric step.** Advance the sampler PRNG, calculate the next cell index and accumulate the cell fields in the L1D radix slab. This executes approximately 13.57 million times.

The sampler should use a cheap deterministic state transition inside the skip loop. Evaluating SipHash or AES for every geometric step would fundamentally change the cost model.

**[Ceiling / Model]** Let $`c_h`$ denote amortized digest cycles per key, $`c_s`$ denote cycles per sampler step and cell update, and $`f`$ denote effective frequency in GHz.

```math
T_{\text{build}}
=
T_{\text{other}}
+
\frac{c_h+13.57c_s}{f}
\quad\text{ms}.
```

For a replacement digest costing $`c_i`$ cycles per key, with all other work held constant,

```math
\begin{aligned}
T_{\text{hash},i}&=\frac{c_i}{f}\text{ ms},\\
\Delta T_i&=\frac{c_{\text{SipHash}}-c_i}{f}\text{ ms},\\
\text{Saving}_i&=
100\frac{\Delta T_i}{T_{\text{build}}}\%.
\end{aligned}
```

Equivalently, with hash fraction $`p`$ and hash throughput improvement $`s`$, Amdahl's Law gives

```math
\operatorname{Speedup}_{\text{build}}
=
\frac{1}{(1-p)+p/s}.
```

At a modeled `SipHash-2-4` cost of five cycles per key, the entire compact-profile hash phase consumes **1.000–1.111 ms**, representing **4.55–7.41%** of the cold build.

That is the maximum available saving from eliminating this digest computation altogether under the model.

#### 2.4.4 Master comparison

**[Ceiling / Model]** All cycle counts below are explicit engineering estimates for batched, independent eight-byte messages with precomputed per-session constants. The source inspection establishes round counts and SIMD layouts. No matched hardware benchmark results are available for designation as `[Measured]`.

The model assumes sustained execution of three simple vector operations per cycle on native targets and two on the WASM host, with separate throughput assumptions for hardware cryptographic instructions and multiplication. Estimates are rounded upward to quarter-cycle increments. Actual throughput depends on instruction scheduling, register pressure, processor generation and JIT quality.

Where two lines appear, the first represents a 64-bit digest and the second a 128-bit digest. A shared value applies to both widths. Savings compare against the corresponding 64-bit or 128-bit SipHash baseline using the same 15–22 ms reference budget. Negative savings indicate additional build time.

| Digest | XOR / keyed robustness | Zen 5 AVX-512 cyc/key | AVX2 cyc/key | ARM64 + Crypto cyc/key | Baseline ARMv8.0-A NEON cyc/key | WASM SIMD128 cyc/key | Hash ms @ $`N=10^6`$ | End-to-end ms saved vs SipHash-2-4 (% of 15–22 ms) | Verdict |
|---|---|---:|---:|---:|---:|---:|---:|---|---|
| **SipHash-2-4**<br>64 / 128-bit | Nonlinear keyed PRF, established short-message design | **5.00**<br>7.50 | 14.00<br>21.00 | 30.75<br>46.00 | 30.75<br>46.00 | 42.00<br>63.00 | 1.000–1.111<br>1.500–1.667 | **Baseline** | **Default for both profiles** |
| SipHash-1-3 | Nonlinear keyed PRF with reduced security margin | 3.25 | 9.00 | 19.75 | 19.75 | 27.00 | 0.650–0.722 | +0.350–0.389 (+1.59–2.59%) | Small portable improvement |
| AES-128 feed-forward<br>64 / 128-bit | Strong nonlinear keyed construction with hardware acceleration | **1.50** | 6.00 | 6.00 | 72.00 | 108.00 | 0.300–0.333 | +0.700–0.778 (+3.18–5.19%)<br>+1.200–1.333 (+5.45–8.89%) | **Best hardware challenger** |
| HighwayHash-64<br>HighwayHash-128 | Nonlinear keyed SIMD hash, multiply and shuffle based | 12.00<br>16.75 | 24.00<br>33.50 | 48.00<br>66.75 | 48.00<br>66.75 | 72.00<br>100.00 | 2.400–2.667<br>3.350–3.722 | −1.400 to −1.556 (6.36–10.37% slower)<br>−1.850 to −2.056 (8.41–13.70% slower) | Expensive short-message finalization |
| BLAKE3 keyed, one block<br>64 / 128-bit | Strong cryptographic keyed hash with extensible output | 14.50 | 38.00<br>38.25 | 76.00<br>76.25 | 76.00<br>76.25 | 114.00<br>114.25 | 2.900–3.222 | −1.900 to −2.111 (8.64–14.07% slower)<br>−1.400 to −1.556 (6.36–10.37% slower) | Prefer for transcript hashing |
| Chaskey-12<br>64 / 128-bit | Nonlinear keyed ARX MAC, native 128-bit state | 7.25 | 20.50 | 20.50 | 20.50 | 30.50<br>30.75 | 1.450–1.611 | −0.450 to −0.500 (2.05–3.33% slower)<br>+0.050–0.056 (+0.23–0.37%) | Interesting portable ARM candidate |
| CLMUL Carter-Wegman<br>GF64 / GF128 | **Affine over binary vectors**, structurally redundant with key XOR | 1.00 | 4.00 | 4.00 | 42.75<br>64.00 | 64.00<br>96.00 | 0.200–0.222 | +0.800–0.889 (+3.64–5.93%)<br>+1.300–1.444 (+5.91–9.63%) | **Reject for XOR checksums** |
| `rapidhash` | Fast seeded non-cryptographic mixing, no adversarial PRF guarantee | 3.00 | 3.00 | 5.00 | 5.00 | 17.00 | 0.600–0.667 | +0.400–0.444 (+1.82–2.96%) | Trusted internal deployments only |

##### Throughput model and short-message specialization

**[Ceiling / Model]** The following assumptions make the comparison reproducible and replaceable with measured results during Phase 0.

For the ordinary SIMD kernels, let $`I`$ denote the modeled vector operation count, $`L`$ the number of independent messages processed and $`\rho`$ the assumed vector execution rate.

```math
c_{\text{SIMD}}
=
\frac{1}{4}
\left\lceil
\frac{4I}{L\rho}
\right\rceil.
```

- **SipHash-2-4 and SipHash-1-3.** The Wirehair AVX-512 implementation uses four additions, four XORs and six rotations per SipRound. Including message injection and final folding gives $`8\cdot14+7=119`$ vector operations across eight keys for SipHash-2-4, and $`5\cdot14+7=77`$ for SipHash-1-3. AVX2, baseline NEON and WASM use modeled round costs of 20, 22 and 20 operations respectively because several rotations require multiple instructions.
- **AES-128.** Encode the key as $`X=\operatorname{LE64}(x)\mathbin{\|}0^{64}`$ and compute the Davies–Meyer-style feed-forward digest $`D=\operatorname{AES}_K(X)\oplus X`$. Use ten AES rounds with a pre-expanded key. The optimistic VAES model assumes two four-block ZMM round instructions per cycle plus 0.25 cycles per key for surrounding operations. The AVX2 column assumes separately available AES-NI. The ARM Crypto model assumes two effective AES round pairs per cycle plus one cycle for surrounding operations.
- **HighwayHash-64/128.** An eight-byte message requires a partial-packet update followed by four or six finalization updates. Budget 14 vector operations per update plus two folding operations, with two independent 256-bit states per AVX-512 vector. Baseline NEON and WASM require two 128-bit halves per state. HighwayHash uses integer multiplication and byte permutations in addition to XOR and addition.
- **BLAKE3 keyed.** Process one padded block with message length eight, counter zero and the `KEYED_HASH`, `CHUNK_START`, `CHUNK_END` and `ROOT` flags. The compression function executes seven rounds of eight G functions. Exploit the fourteen constant-zero message words. Model 16-way AVX-512, eight-way AVX2, four-way NEON and four-way WASM SIMD128 execution.
- **Chaskey-12.** Use the specified 128-bit keyed construction with incomplete-block padding and the appropriate final subkey. Budget twelve rounds at 14 AVX-512 or 20 AVX2/NEON/WASM operations per round. The table uses eight-way AVX-512, four-way AVX2, four-way NEON and four-way WASM batches. A fully transposed 32-bit implementation could exploit additional x86 lanes and deserves separate benchmarking.
- **CLMUL Carter-Wegman.** Assume a sparse reduction polynomial and a hardware budget of approximately three carryless products plus folding operations per key, using `VPCLMULQDQ`, `PCLMULQDQ` or `PMULL`. The software estimate uses a constant-time 64-step masked accumulation with four or six vector operations per bit across two independent keys.
- **`rapidhash`.** Model the short-input mixing path with two widened integer products. The budget assumes one cycle per product on x86, two on ARM and eight for decomposed multiplication on WASM, plus one cycle of surrounding work.

These are throughput estimates for independent keys. Single-message latency can be substantially higher.

#### 2.4.5 Cross-ISA determinism and the AES portability cost

`OCELOT_1.0` must produce identical digests, sampler sequences and serialized cells across all seven implementation targets. Runtime dispatch may change the implementation while preserving the algorithm and every output bit.

This imposes a significant cost on AES-based designs.

**[Phase-0 Target]** The optimistic AES performance hypothesis is approximately 1–2 cycles per key with hardware acceleration and 15–35 cycles per key with a constant-time bitsliced fallback. Even that optimistic scenario represents a 7.5–35× throughput difference between implementations.

**[Ceiling / Model]** The hardware target requires careful qualification.

- **Zen 5 VAES-512.** Four AES blocks per vector make 1–2 amortized cycles per key a reasonable aggressive benchmark target.
- **AES-NI.** Each 128-bit AES instruction handles one block. Ten rounds require sufficient independent inputs to hide instruction latency.
- **ARM64 Crypto.** A complete AES-128 encryption requires ten `AESE` operations, nine `AESMC` operations and final key combination. Achieving 1–2 cycles per key would require exceptionally high aggregate round throughput. The comparison uses six cycles per key as an optimistic planning point.
- **Baseline ARMv8.0-A NEON and WASM SIMD128.** Neither target can rely on hardware AES instructions. A constant-time fallback requires a Boolean-circuit S-box, state transposition and the AES linear transformations.

An illustrative bitsliced implementation processing eight AES blocks in parallel, with 112 Boolean operations per S-box layer, 48 additional vector operations per round and 128 operations for transposition and packing, gives

```math
\begin{aligned}
I_{\text{AES software}}
&=\frac{10(112+48)+128}{8}\\
&=216\text{ vector operations per key},\\
c_{\text{NEON}}&\approx216/3=72,\\
c_{\text{WASM}}&\approx216/2=108.
\end{aligned}
```

The proposed 15–35 cycle software target therefore needs experimental validation. It should not be assumed when selecting the wire algorithm.

SipHash, Chaskey and BLAKE3 use portable ARX operations. HighwayHash additionally requires integer multiplication and shuffles. All four families avoid AES S-box implementations, secret-indexed lookup tables and mandatory Crypto extensions.

The existing Wirehair SipHash kernels provide the smallest implementation change and a straightforward scalar correctness reference.

#### 2.4.6 Wire-format recommendation

**[Phase-0 Target]** Adopt the following digest constructions before freezing `OCELOT_1.0`.

- **`OCELOT_PROFILE_COMPACT_16B` — `SipHash-2-4-64`.** Use the standard 128-bit SipHash key, eight-byte little-endian message, standard length block and `0xFF` finalization constant. Retain the complete 64-bit output.
- **`OCELOT_PROFILE_AUTH_24B` — `SipHash-2-4-128` (`SipHash-x-2-4`).** Use the reference extended-output construction with `v1 ^= 0xEE` during initialization, `v2 ^= 0xEE` before the first finalization and `v1 ^= 0xDD` before the second finalization. Serialize both 64-bit output words in little-endian order.

The extended-output variant requires twelve SipRounds per key and avoids evaluating two complete independent SipHash-2-4 instances. Its 128-bit output should not be interpreted as a standalone 128-bit authentication guarantee for a malleable XOR accumulator.

Derive domain-separated session material for digest generation and sampler initialization. Perform both operations in the same input pass. Keep the sampler's initial state independent of the checksum wherever the protocol relies on independently distributed verification bits. Charge any additional keyed evaluation explicitly in the performance model.

**[Phase-0 Target]** Require the following known-answer vectors on every backend, using key bytes `000102030405060708090a0b0c0d0e0f` and message bytes `0001020304050607`.

- `SipHash-2-4-64` serialized output `6224939a79f5f593`
- `SipHash-2-4-128` serialized output `3b62a9ba6258f5610f83e264f31497b4`

Verify scalar tails, unaligned input, partial SIMD batches, cross-ISA sampler sequences and complete serialized reconciliation cells. Include the optional $`+8\,\mathrm B`$ $`S_3`$ escape and Packet-0 PinSketch in end-to-end interoperability tests.

#### 2.4.7 Optimization priority and decision gate

**[Ceiling / Model]** The modeled compact-profile savings on the 9980X are

```math
\begin{aligned}
\Delta T_{\text{SipHash-1-3}}
&=\frac{5-3.25}{f}
=0.350\text{–}0.389\text{ ms},\\
\Delta T_{\text{VAES}}
&=\frac{5-1.50}{f}
=0.700\text{–}0.778\text{ ms},\\
\Delta T_{\text{one cycle per cell update}}
&=\frac{13.57}{f}
=2.714\text{–}3.016\text{ ms}.
\end{aligned}
```

Saving just **0.258 cycles per cell update** matches the entire modeled benefit of replacing compact-profile SipHash-2-4 with VAES.

For the authentication profile, hardware AES has a stronger case. Its modeled saving of 1.200–1.333 ms represents 5.45–8.89% of the reference cold-build budget, contingent on acceptable software performance across the remaining targets.

**[Phase-0 Target]** Reconsider the default only if a competing construction demonstrates all of the following before wire-format freeze.

1. At least **5% measured improvement** in median single-threaded cold-build time on the 9980X at $`N=10^6`$, $`d=10^3`$.
2. No more than **2% end-to-end regression** on baseline ARMv8.0-A NEON and WASM SIMD128.
3. Bit-identical outputs across every supported backend, including scalar fallback.
4. Equivalent per-key digest robustness, constant-time secret-key processing and unchanged reconciliation behavior.

Measure standalone digest throughput and complete cold builds separately, using pinned threads, recorded effective clock frequency, identical input sets and repeated paired trials.

**Final decision — keep SIMD `SipHash-2-4` for both default profiles.** Prototype VAES-128 for the authentication profile and Chaskey-12 for portable 32-bit-lane SIMD. Prioritize geometric skip generation, sampler state transitions and L1D cell accumulation for the largest expected end-to-end improvement.

## 3. Exact Algebra & Edge Cases of Two-Tier Residual Escape

The decoder first exhausts ordinary singleton peeling. Tier 1 then tests whether the remaining difference consists of exactly two distinct keys. The optional Tier 2 handles larger algebraic residuals. Both tiers share the same field arithmetic, immutable snapshot anchors, directional membership checks and Verify-Then-Commit procedure from §2.3.

**Queue exhaustion establishes a decoding opportunity. It does not establish residual cardinality.** Every algebraic solution remains provisional until the complete reconciliation passes verification.

### 3.1 Canonical Field $`\mathbb{F}_{2^{64}}`$ (`0x1B`)

#### 3.1.1 Frozen polynomial and bit representation

**[Ceiling / Model]** Freeze the same polynomial basis used by Wirehair V3 in `codec/v3/wh3_kernels.hpp`, specifically `WH3_GF64_POLY`, `gf64_mul_theta`, `gf64_mul_ref` and `gf64_inv_ref`.

```math
\begin{aligned}
P(x)&=x^{64}+x^4+x^3+x+1,\\
\mathbb F_{2^{64}}&=\mathbb F_2[x]/(P(x)),\\
\theta&=x\bmod P(x),\\
\theta^{64}&=\theta^4+\theta^3+\theta+1.
\end{aligned}
```

The complete modulus is `0x1000000000000001B`. Its low reduction word is `0x1B`.

A `uint64_t` represents the field element

```math
u=\sum_{i=0}^{63}u_i\theta^i,
\qquad
u_i=(u\gg i)\mathbin{\&}1.
```

Bit zero is the coefficient of $`\theta^0`$. Bit `63` is the coefficient of $`\theta^{63}`$. Wire serialization uses the little-endian integer representation defined in §2.1. No bit reflection, reciprocal polynomial or basis conversion is permitted.

| `uint64_t` word | Field element |
|---|---|
| `0x0000000000000000` | $`0`$ |
| `0x0000000000000001` | $`1`$ |
| `0x0000000000000002` | $`\theta`$ |
| `0x8000000000000000` | $`\theta^{63}`$ |
| `0x000000000000001b` | $`\theta^{64}`$ |

**[Measured] Irreducibility certificate.** A local polynomial-arithmetic reference check reproduced both conditions of Rabin's irreducibility test. Since the only prime divisor of the extension degree is $`2`$, the required checks are

```math
\begin{aligned}
x^{2^{64}}&\equiv x\pmod {P(x)},\\
\gcd\left(x^{2^{32}}\oplus x,P(x)\right)&=1.
\end{aligned}
```

The intermediate residue $`x^{2^{32}}\bmod P(x)`$ is `0x5c62236777028505`. Preserve this value as a field-generation regression vector.

#### 3.1.2 Multiplication, squaring, cubing and inversion

Field addition and subtraction are both XOR. Multiplication is carry-less polynomial multiplication followed by reduction modulo $`P(x)`$.

Multiplication by $`\theta`$ requires one left shift and a conditional XOR of `0x1B`. The portable fixed-iteration arithmetic oracle is

```cpp
constexpr uint64_t gf64_mul_theta(uint64_t a) noexcept {
    const uint64_t hi = a >> 63;
    return (a << 1) ^ ((uint64_t{0} - hi) & 0x1bULL);
}

constexpr uint64_t gf64_mul(uint64_t a, uint64_t b) noexcept {
    uint64_t r = 0;
    for (unsigned i = 0; i < 64; ++i) {
        r ^= a & (uint64_t{0} - (b & 1ULL));
        a = gf64_mul_theta(a);
        b >>= 1;
    }
    return r;
}

constexpr uint64_t gf64_square(uint64_t a) noexcept {
    return gf64_mul(a, a);
}

constexpr uint64_t gf64_cube(uint64_t a) noexcept {
    return gf64_mul(gf64_square(a), a);
}
```

Optimized backends may use carry-less multiplication, dedicated polynomial squaring or precomputed linear reduction maps. Every result must agree bit-for-bit with the portable oracle.

Squaring is the binary-linear Frobenius map

```math
\operatorname{sq}(a)
=a^2
=\left(\bigoplus_{i=0}^{63}a_i\theta^{2i}\right)\bmod P.
```

For nonzero $`a`$, inversion follows from the multiplicative group order.

```math
a^{-1}=a^{2^{64}-2}.
```

**[Ceiling / Model]** Use the Wirehair V3 Itoh–Tsujii addition chain. Define $`A_j=a^{2^j-1}`$ and construct each successive term through

```math
A_{j+k}=A_j^{2^k}A_k.
```

The complete chain is

```math
\begin{aligned}
A_1&=a,\\
A_2&=A_1^2A_1,\\
A_4&=A_2^{2^2}A_2,\\
A_8&=A_4^{2^4}A_4,\\
A_{16}&=A_8^{2^8}A_8,\\
A_{32}&=A_{16}^{2^{16}}A_{16},\\
A_{48}&=A_{32}^{2^{16}}A_{16},\\
A_{56}&=A_{48}^{2^8}A_8,\\
A_{60}&=A_{56}^{2^4}A_4,\\
A_{62}&=A_{60}^{2^2}A_2,\\
A_{63}&=A_{62}^2A_1,\\
a^{-1}&=A_{63}^2.
\end{aligned}
```

The explicit chain consumes `63` squarings and `10` general field multiplications. Treat inversion of zero as an invalid operation at the decoder boundary. A low-level arithmetic helper returning zero for zero input must never authorize division by zero.

**[Measured]** The local reference implementation reproduced the §2.2.6 cubic syndrome vector.

| Input key | Field cube | Little-endian trailer |
|---|---|---|
| `0x0706050403020100` | `0xb8cd708528479268` | `689247288570cdb8` |

**[Phase-0 Target]** Require exact agreement across every enabled backend for multiplication, squaring, cubing, inversion, trace, quadratic solving and serialized syndrome generation. Include zero, one, every individual basis bit, all-ones words and randomized full-width operands.

### 3.2 Tier 1: Always-On +8 B $`S_3`$ 2-Key BCH Residual Escape

#### 3.2.1 One global syndrome per reconciliation

**[Ceiling / Model]** The frozen sampler has $`\rho(0)=1`$. Every key therefore contributes to `cell[0]`, making `cell[0].key_xor` the first power-sum syndrome without additional wire bytes.

Maintain one additional field element for the complete snapshot $`S`$.

```math
S_3(S)=\sum_{x\in S}x^3
=\bigoplus_{x\in S}x^3
\in\mathbb F_{2^{64}}.
```

The production wire cost is **`+8 B` once per reconciliation**, independently of snapshot cardinality, difference size and continuation count. Follow the first-frame trailer ordering from §2.1.2.

| Operation | Cubic accumulator update |
|---|---|
| Insert a previously absent key $`x`$ | $`S_3\gets S_3\oplus x^3`$ |
| Remove an existing key $`x`$ | $`S_3\gets S_3\oplus x^3`$ |
| Reconcile remote $`A`$ against local $`B`$ | $`S_3\gets S_3(A)\oplus S_3(B)`$ |
| Peel a verified provisional key $`x`$ of either direction | $`S_3\gets S_3\oplus x^3`$ |
| Roll back a provisional peel | XOR the same cube again or restore the saved accumulator |
| Append continuation cells | Preserve the current residual syndrome |

Compute the cube once per key during snapshot construction or maintenance. Repeated incidence updates reuse that contribution.

Let $`\Delta=A\triangle B`$, let $`D`$ contain the keys already peeled, and let $`R=\Delta\setminus D`$ denote the true residual along a correct peeling path. Write $`d=\lvert R\rvert`$ throughout this subsection.

```math
\begin{aligned}
S_1&=X_0=\bigoplus_{x\in R}x,\\
S_3&=S_3(A)\oplus S_3(B)\oplus\bigoplus_{x\in D}x^3,\\
N_0&=\sum_{x\in R}\sigma(x),\\
\sigma(x)&=
\begin{cases}
+1,&x\in A\setminus B,\\
-1,&x\in B\setminus A.
\end{cases}
\end{aligned}
```

Here $`X_0`$ is `cell[0].key_xor`, and $`N_0`$ is `cell[0].count`. The residual full-width checksum $`C_0`$ is maintained from `anchor_checksum`, the corresponding local snapshot accumulator and the provisional peel log.

The algebraic syndromes are direction-independent because $`-x=x`$ in characteristic two. Signed counts and trusted local membership retain the directional information.

#### 3.2.2 Exact two-key quadratic reduction

Assume provisionally that $`R=\{a,b\}`$ with $`a\ne b`$. Then

```math
S_1=a\oplus b\ne0,
\qquad
S_3=a^3\oplus b^3.
```

Expansion in characteristic two gives

```math
\begin{aligned}
S_1^3
&=(a\oplus b)^3\\
&=a^3\oplus a^2b\oplus ab^2\oplus b^3\\
&=S_3\oplus ab(a\oplus b)\\
&=S_3\oplus abS_1.
\end{aligned}
```

Consequently,

```math
\boxed{ab=\frac{S_3\oplus S_1^3}{S_1}}.
```

The two unknown keys are the roots of

```math
(z\oplus a)(z\oplus b)
=z^2\oplus S_1z\oplus ab
=0.
```

Substitute $`w=z/S_1`$ and divide by $`S_1^2`$.

```math
\begin{aligned}
w^2\oplus w&=\beta,\\
\beta&=\frac{ab}{S_1^2}\\
&=\frac{S_3\oplus S_1^3}{S_1^3}\\
&=\frac{S_3}{S_1^3}\oplus1.
\end{aligned}
```

This is a fixed Artin–Schreier equation. If $`w`$ is a solution, then $`w\oplus1`$ is the other solution.

```math
\boxed{
a=S_1w,\qquad b=a\oplus S_1.
}
```

**[Ceiling / Model]** The normalized implementation avoids explicitly constructing $`ab`$. Compute $`S_1^3`$, invert that nonzero cube, multiply by $`S_3`$, XOR one, solve the binary-linear equation and multiply the resulting root by $`S_1`$. The arithmetic preceding verification costs one inversion, one squaring, three general field multiplications and the fixed linear solve.

No general polynomial factorization or root enumeration is required.

#### 3.2.3 Even-degree Artin–Schreier solvability

Define the absolute trace and Artin–Schreier map

```math
\begin{aligned}
\operatorname{Tr}(u)&=\bigoplus_{j=0}^{63}u^{2^j},\\
L(w)&=w^2\oplus w.
\end{aligned}
```

Both maps are $`\mathbb F_2`$-linear. Since $`u^{2^{64}}=u`$,

```math
\operatorname{Tr}(u^2)=\operatorname{Tr}(u).
```

Therefore

```math
\operatorname{Tr}(L(w))
=\operatorname{Tr}(w^2)\oplus\operatorname{Tr}(w)
=0.
```

The kernel of $`L`$ is exactly $`\{0,1\}`$ because

```math
w^2\oplus w=w(w\oplus1)=0.
```

**[Ceiling / Model]** The kernel has binary dimension one, so $`L`$ has rank `63`. The absolute trace is a nonzero binary-linear functional, as demonstrated by the explicit mask below. Its kernel also has dimension `63`. Hence

```math
\operatorname{im}L=\ker\operatorname{Tr}.
```

The quadratic has exactly two solutions when $`\operatorname{Tr}(\beta)=0`$ and no solutions when $`\operatorname{Tr}(\beta)=1`$.

##### Why the odd-degree Half-Trace formula fails

For odd extension degree $`m`$, define

```math
\operatorname{HT}_m(\beta)
=\bigoplus_{k=0}^{(m-1)/2}\beta^{2^{2k}}.
```

Squaring shifts each Frobenius exponent by one. Combining the even and odd exponents gives

```math
\begin{aligned}
L(\operatorname{HT}_m(\beta))
&=\bigoplus_{j=0}^{m}\beta^{2^j}\\
&=\operatorname{Tr}_m(\beta)\oplus\beta.
\end{aligned}
```

For trace-zero inputs this yields the desired right inverse.

At $`m=64`$, the upper limit $`(m-1)/2`$ is nonintegral. Truncating it produces

```math
\widetilde H(\beta)
=\bigoplus_{k=0}^{31}\beta^{2^{2k}}.
```

Its image under $`L`$ is

```math
\begin{aligned}
L(\widetilde H(\beta))
&=\bigoplus_{k=0}^{31}
\left(\beta^{2^{2k}}\oplus\beta^{2^{2k+1}}\right)\\
&=\bigoplus_{j=0}^{63}\beta^{2^j}\\
&=\operatorname{Tr}_{64}(\beta).
\end{aligned}
```

Every trace-zero input consequently maps to zero. In particular, $`\operatorname{Tr}_{64}(1)=0`$, yet this truncated Half-Trace returns zero for $`\beta=1`$, which fails $`w^2\oplus w=1`$.

**Do not use the odd-degree Half-Trace shortcut for this field.**

#### 3.2.4 Exact `0x1B` absolute-trace mask

Write the modulus as

```math
P(x)=x^{64}+\sum_{j=1}^{64}c_jx^{64-j}.
```

Its only nonzero lower coefficients are

```math
c_{60}=c_{61}=c_{63}=c_{64}=1.
```

Let $`p_i=\operatorname{Tr}(\theta^i)`$. The conjugates of $`\theta`$ are the roots of $`P`$, so Newton's power-sum identities give, for $`1\le i\le63`$,

```math
p_i=
\left(\bigoplus_{k=1}^{i-1}c_kp_{i-k}\right)
\oplus((i\bmod2)c_i).
```

Also, $`p_0=64\bmod2=0`$. The coefficient pattern implies

```math
p_i=
\begin{cases}
1,&i\in\{61,63\},\\
0,&\text{otherwise}.
\end{cases}
```

By linearity,

```math
\begin{aligned}
T_{\mathrm{mask}}
&=2^{61}+2^{63}\\
&=\mathtt{0xa000000000000000},\\
\operatorname{Tr}(\beta)
&=\operatorname{popcount}
\left(\beta\mathbin{\&}T_{\mathrm{mask}}\right)\bmod2\\
&=\beta_{61}\oplus\beta_{63}.
\end{aligned}
```

The portable implementation needs only two shifts and a parity extraction.

```cpp
constexpr unsigned gf64_trace(uint64_t beta) noexcept {
    return static_cast<unsigned>(
        ((beta >> 61) ^ (beta >> 63)) & 1ULL);
}
```

**[Measured]** Directly summing all `64` Frobenius conjugates of each of the `64` polynomial-basis elements independently reproduced `0xa000000000000000`.

| Input | Absolute trace | Quadratic solvability |
|---|---:|---|
| `0x0000000000000000` | `0` | Solvable |
| `0x0000000000000001` | `0` | Solvable |
| `0x2000000000000000` | `1` | Reject |
| `0x8000000000000000` | `1` | Reject |
| `0xa000000000000000` | `0` | Solvable |

#### 3.2.5 Exact linear right-inverse table `H[64]`

**[Ceiling / Model]** Select the unique solution whose polynomial constant coefficient is zero. This fixes the ambiguity between $`w`$ and $`w\oplus1`$.

Define

```math
\begin{aligned}
V&=\{w\in\mathbb F_{2^{64}}:w_0=0\},\\
e_i&=\theta^i,\\
\pi(u)&=u\oplus\operatorname{Tr}(u)e_{63}.
\end{aligned}
```

Because $`\operatorname{Tr}(e_{63})=1`$, the projection $`\pi`$ maps every input into the trace-zero subspace and leaves every already-solvable input unchanged.

The restriction $`L|_V`$ is bijective onto $`\ker\operatorname{Tr}`$. Freeze the table by

```math
H[i]=(L|_V)^{-1}(\pi(e_i)),
\qquad 0\le i\lt64.
```

Equivalently, generate the binary matrix with columns $`L(e_1),\ldots,L(e_{63})`$ and solve the `64` projected right-hand sides by binary Gaussian elimination. The constant coefficient of every solution is fixed to zero.

This projection is essential. The individual basis elements $`e_{61}`$ and $`e_{63}`$ have trace one and cannot individually have Artin–Schreier preimages. With the chosen projection,

```math
\begin{aligned}
L(H[61])&=e_{61}\oplus e_{63},\\
H[63]&=0.
\end{aligned}
```

**[Measured]** The following complete table was generated and checked against the `0x1B` polynomial arithmetic oracle. The entries are ordered by input bit position, starting at bit zero.

```cpp
inline constexpr uint64_t H[64] = {
    0x19c9369f278adc02, 0x84b2b22ab2383ee4,
    0x84b2b22ab2383ee6, 0x9d7b84b495b3e3f6,
    0x84b2b22ab2383ee2, 0x37c470b49213f790,
    0x9d7b84b495b3e3fe, 0x0001000a0105137c,
    0x84b2b22ab2383ef2, 0x368e964a8edce1fc,
    0x37c470b49213f7b0, 0x19c9368e278fdf4c,
    0x9d7b84b495b3e3be, 0x2e4da23cbc7d4570,
    0x0001000a010513fc, 0x84f35772bac24232,
    0x84b2b22ab2383ff2, 0x37c570ba9314e4fc,
    0x368e964a8edce3fc, 0xb377c390213cdb0e,
    0x37c470b49213f3b0, 0x85ed5a3aa99c24f2,
    0x19c9368e278fd74c, 0xaabff0000780000e,
    0x9d7b84b495b3f3be, 0x84b6b3dab03038f2,
    0x2e4da23cbc7d6570, 0x000511ea03494ffc,
    0x0001000a010553fc, 0xae0c0220343c6c0e,
    0x84f35772bac2c232, 0x800000008000000e,
    0x84b2b22ab2393ff2, 0xb376c29c202bc97e,
    0x37c570ba9316e4fc, 0x9c3062488879e6ce,
    0x368e964a8ed8e3fc, 0x0041e42c08e47e70,
    0xb377c3902134db0e, 0x85b9b108a60f56ce,
    0x37c470b49203f3b0, 0x19dd3b6e21f3cb4c,
    0x85ed5a3aa9bc24f2, 0x198ddf682c428ac0,
    0x19c9368e27cfd74c, 0x04b7c68431ca84b0,
    0xaabff0000700000e, 0x8040655489ffefbe,
    0x9d7b84b494b3f3be, 0x18c1354e32bfa74c,
    0x84b6b3dab23038f2, 0xaaf613cc0f74627e,
    0x2e4da23cb87d6570, 0x3248b3d6b3342a8c,
    0x000511ea0b494ffc, 0xb60813c00e70700e,
    0x0001000a110553fc, 0x1e0d022a05393ffc,
    0xae0c0220143c6c0e, 0x0e0c0220143c6c00,
    0x84f35772fac2c232, 0xc041e55948fbfdce,
    0x800000000000000e, 0x0000000000000000,
};

static_assert(sizeof(H) == 512);
```

For an arbitrary input $`\beta`$, evaluate

```math
w=\bigoplus_{i=0}^{63}\beta_iH[i].
```

Linearity gives the complete correctness proof.

```math
\begin{aligned}
L(w)
&=\bigoplus_{i=0}^{63}\beta_iL(H[i])\\
&=\bigoplus_{i=0}^{63}\beta_i\pi(e_i)\\
&=\pi(\beta)\\
&=\beta\oplus\operatorname{Tr}(\beta)e_{63}.
\end{aligned}
```

Thus $`L(w)=\beta`$ exactly when the trace is zero.

The fixed-access reference solver is

```cpp
inline bool gf64_solve_artin_schreier(
    uint64_t beta, uint64_t& result) noexcept {
    uint64_t w = 0;

    for (unsigned i = 0; i < 64; ++i) {
        const uint64_t bit = (beta >> i) & 1ULL;
        w ^= H[i] & (uint64_t{0} - bit);
    }

    const uint64_t bad =
        uint64_t{gf64_trace(beta)} |
        (gf64_square(w) ^ w ^ beta);

    const uint64_t valid = static_cast<uint64_t>(bad == 0);
    result = w & (uint64_t{0} - valid);
    return valid != 0;
}
```

**[Ceiling / Model]** The solver requires `512 B` of read-only constants, `64` fixed-position masked XOR contributions and one final field-equation check. It is $`O(1)`$ for the frozen field width, with no input-dependent table addresses or iteration count.

An optional nibble implementation can precombine the columns into two `8×16` banks, one bank for each `32`-bit half of the input. Each entry is the XOR of the selected four basis columns. The complete expanded representation occupies `2,048 B`. A constant-time implementation must use fixed-access selection or register-resident shuffles.

Keep the explicit $`w^2\oplus w=\beta`$ verification in every backend.

**[Measured]** Local reference checks established all of the following.

| Check | Result |
|---|---:|
| Binary rank of $`L`$ | `63` |
| Projected basis-column identities | `64 / 64` |
| Canonical solutions with constant coefficient zero | `64 / 64` |
| Two-bit right-hand-side solvability checks | `2,016 / 2,016` |
| Distinct randomized pair recoveries | `1,024 / 1,024` |
| Zero paired with each nonzero basis element | `64 / 64` |

A compact end-to-end arithmetic vector is $`a=2`$, $`b=3`$.

```math
\begin{aligned}
S_1&=1,\\
S_3&=7,\\
\beta&=6,\\
w&=H[1]\oplus H[2]=2,\\
\{S_1w,S_1w\oplus S_1\}&=\{2,3\}.
\end{aligned}
```

#### 3.2.6 Exhaustive residual edge cases

##### Zero first syndrome

For two distinct field elements, $`a\oplus b=0`$ would imply $`a=b`$. Consequently, $`S_1=0`$ immediately excludes a valid two-distinct-key residual.

Never invert $`S_1`$ or $`S_1^3`$ on this path.

The signed universal count supplies a second invariant.

```math
N_0\equiv d\pmod2.
```

This holds because both possible signs are congruent to one modulo two.

| Residual observation | Required action |
|---|---|
| $`S_1=0`$ and $`N_0`$ odd | Exclude a pair. Test an ordinary singleton with key zero when eligible, or continue decoding the larger odd residual. |
| $`S_1=0`$ and $`N_0`$ even but nonzero | Exclude an empty residual and a distinct pair. A valid residual has at least four keys. |
| $`S_1=0`$, $`N_0=0`$, $`S_3\ne0`$ | Reject the empty hypothesis. An even canceling residual remains. |
| $`S_1=0`$, $`N_0=0`$, $`S_3=0`$, but any residual cell is nonzero | Reject the empty hypothesis and retain the prefix. |
| All residual cells and syndromes are zero | Run the complete empty-difference Verify-Then-Commit path, including the full anchor and independent `snapshot_guard`. |
| $`S_1\ne0`$ but $`N_0\notin\{-2,0,+2\}`$ | Exclude a two-key residual without invoking the quadratic solver. |

The cubic syndrome provides an additional exact exclusion for four distinct keys whose first syndrome vanishes.

Suppose $`R=\{a,b,c,a\oplus b\oplus c\}`$. Then

```math
S_3=(a\oplus b)(a\oplus c)(b\oplus c).
```

Every factor is nonzero when the keys are distinct. Therefore a four-key residual with $`S_1=0`$ necessarily has $`S_3\ne0`$.

For example, $`\{0,1,2,3\}`$ has $`S_1=0`$ and $`S_3=6`$. Its signed count can also be zero.

Larger residuals can cancel multiple syndromes simultaneously. The empty-difference path always requires the independent snapshot verification from §2.3.

##### Key zero

Zero is a valid `uint64_t` identifier. It contributes nothing to a positive power sum, but it contributes normally to the sampler, signed count, cell checksum and snapshot guard.

For $`R=\{0,b\}`$ with $`b\ne0`$,

```math
\begin{aligned}
S_1&=b,\\
S_3&=b^3,\\
ab&=0,\\
\beta&=\frac{b^3}{b^3}\oplus1=0,\\
w^2\oplus w&=0,\\
w&\in\{0,1\}.
\end{aligned}
```

The canonical table returns $`w=0`$, giving

```math
\boxed{\{a,b\}=\{0,S_1\}}.
```

No reserved identifier or identifier remapping is necessary.

The same zero-key convention applies to the optional Packet-0 PinSketch. All positive odd-power syndromes omit the contribution of zero. If the candidate nonzero support contains $`r`$ distinct keys, the proposed zero-membership bit is

```math
z_0=(N_0\bmod2)\oplus(r\bmod2).
```

Include zero exactly once when $`z_0=1`$, then verify its membership, direction, checksum and full incidence sequence. Apply this parity rule to the same residual snapshot used for the syndrome solve.

In particular, a singleton $`\{b\}`$ and a pair $`\{0,b\}`$ have identical positive power sums. Their count parities differ. Preserve that distinction across both tiers.

##### Singular, inconsistent and oversized hypotheses

| Condition | Required handling |
|---|---|
| $`\operatorname{Tr}(\beta)=1`$ | Reject the pair hypothesis. |
| Computed $`w`$ fails $`w^2\oplus w=\beta`$ | Reject and record an arithmetic-verification failure. |
| Recovered roots are equal | Reject the repeated-root hypothesis. |
| Either root already appears in the provisional peel log | Reject duplicate recovery. |
| Recomputed $`a\oplus b`$ or $`a^3\oplus b^3`$ disagrees | Reject the candidate support. |
| Candidate directions disagree with trusted local membership | Reject the assignment. |
| Any predicted cell, anchor, optional syndrome or snapshot guard disagrees | Reject the hypothesis transactionally. |
| No unique verified assignment remains | Continue rateless decoding with the previously accepted prefix. |

Enforce the set-input rules from §2.3 before constructing sketches. Duplicate keys cannot be repaired by interpreting XOR cancellation as valid multiset behavior.

#### 3.2.7 Exact sign disambiguation and transactional verification

The quadratic solver recovers an unordered support. It does not determine which keys belong to the sender.

For an ordered candidate pair $`(a,b)`$, enumerate the assignments allowed by `cell[0].count`.

| `cell[0].count` | Candidate assignments | Trusted local membership |
|---:|---|---|
| `+2` | $`(+a,+b)`$ | Both keys absent from $`B`$ |
| `-2` | $`(-a,-b)`$ | Both keys present in $`B`$ |
| `0` | $`(+a,-b)`$ and $`(-a,+b)`$ | Exactly one key present in $`B`$ |
| Any other value | None | Reject the pair hypothesis |

When the count is zero, **evaluate both ordered sign assignments**. Each assignment must independently satisfy the complete verification predicate.

For the candidate signs $`\sigma_a,\sigma_b\in\{-1,+1\}`$, regenerate the exact sampler incidences $`h_i(a)`$ and $`h_i(b)`$ from the frozen session material. Define the predicted residual at each cell index $`i`$.

```math
\begin{aligned}
\widehat X_i
&=h_i(a)a\oplus h_i(b)b,\\
\widehat C_i
&=h_i(a)H(a)\oplus h_i(b)H(b),\\
\widehat N_i
&=\sigma_ah_i(a)+\sigma_bh_i(b).
\end{aligned}
```

Here $`H(x)`$ denotes the §2.1.3 keyed cell checksum. The binary incidence factors select either the corresponding word or zero.

Verify every assignment in private scratch.

1. **Check membership and uniqueness.** Require each positive key to be absent from the immutable local snapshot and each negative key to be present. Reject duplicate keys and intersections with the provisional peel log.
2. **Check `cell[0]`.** Require matching `key_xor`, signed `count` and full residual `anchor_checksum`.
3. **Check all nonzero residual cells.** Require matching key XOR, transmitted checksum projection and signed count across the complete active RIBLT window.
4. **Check zero residual cells as well.** Reject any regenerated incidence contribution that creates a nonzero value in a previously zero cell. Cover the entire accepted prefix, including retained earlier windows.
5. **Check every algebraic accumulator.** Remove the two proposed keys and require zero residual $`S_3`$ and zero residual for every optional Packet-0 syndrome.
6. **Check the independent snapshot guard.** Apply the complete §2.3.3 verification procedure to the combined provisional peel log and quadratic candidate.
7. **Require exactly one passing assignment.** Reject when neither or both assignments pass. Publish caller-visible output only after successful capacity preflight and atomic commit.

Use widened signed arithmetic for predicted and residual counts. Never mutate the accepted prefix, caller output or continuation state during hypothesis evaluation.

##### Why mixed signs require trusted membership

The `cell[0]` checksum is an XOR accumulator. Both mixed-sign assignments produce

```math
\widehat C_0=H(a)\oplus H(b).
```

For a genuine two-key stopping set, the observed incidence columns are also identical.

```math
h_i(a)=h_i(b)
```

Consequently,

```math
(+1)h_i(a)+(-1)h_i(b)
=(-1)h_i(a)+(+1)h_i(b)
=0
```

throughout the stalled prefix.

Both assignments therefore reproduce the same cell counts, key XORs, checksums and power sums. Rechecking those aggregates cannot supply an additional directional bit.

**Trusted local membership resolves the ambiguity exactly.** For a valid mixed-sign pair, precisely one root belongs to $`B`$. If membership is unavailable or inconsistent, reject the directional hypothesis and preserve the rateless continuation path.

This rule permits zero ambiguous-sign accepts. The remaining probability of accepting an incorrect candidate support is governed by the independent verification bounds in §2.3. Finite-width checksum collisions remain subject to those bounds.

**[Phase-0 Target]** Require zero silent false reconciliations in at least `1,000,000` randomized and crafted trials. Include both mixed-sign orderings, identical incidence columns, deliberate checksum collisions, zero-key pairs, corrupt syndromes, false singleton histories and residuals exceeding the quadratic capacity.

#### 3.2.8 Two-key stopping sets and exact tail-cell savings

##### Mechanics of a two-key stopping set

Represent each remaining key as a hyperedge incident on its sampled cells. Once all other keys have peeled, a residual pair stalls precisely when its observed incidence columns coincide.

```math
E_n=
\bigcap_{i=0}^{n-1}\{h_i(a)=h_i(b)\}.
```

Each active cell then contains either zero or two residual keys. There is no degree-one cell to seed another peel.

These coincident two-edge stopping sets are the residual RIBLT two-cycles. The two edges need only coincide over the observed prefix. Future cells can separate them.

A single separating cell satisfies

```math
h_i(a)\oplus h_i(b)=1.
```

It reveals one key as a singleton. Removing that key leaves the other key as a singleton in the universal cell.

Tier 1 removes this dependency on a future separating cell. Given the correct residual support size, valid session state and trusted local membership, the quadratic solve recovers both keys from the existing prefix.

##### Prefix stall probability

**[Ceiling / Model]** Under the independent ideal inclusion model from §2.2, write

```math
\rho_i=\frac{2}{i+2}.
```

For two independent distinct keys, the probability that cell $`i`$ fails to separate them is

```math
\begin{aligned}
q_i
&=(1-\rho_i)^2+\rho_i^2\\
&=\frac{i^2+4}{(i+2)^2}.
\end{aligned}
```

The complementary separation probability is

```math
1-q_i=2\rho_i(1-\rho_i)
=\frac{4i}{(i+2)^2}.
```

Cell zero never separates a pair because $`q_0=1`$.

After receiving $`n`$ cells with absolute indices $`0,\ldots,n-1`$, the fixed-pair stall probability is exactly

```math
\begin{aligned}
Q_n
&=\Pr(E_n)\\
&=\prod_{i=1}^{n-1}\frac{i^2+4}{(i+2)^2}\\
&=\frac{4}{n^2(n+1)^2}
\prod_{i=1}^{n-1}\left(1+\frac{4}{i^2}\right).
\end{aligned}
```

Euler's product for the hyperbolic sine gives

```math
\prod_{i=1}^{\infty}\left(1+\frac{4}{i^2}\right)
=\frac{\sinh(2\pi)}{2\pi}.
```

Therefore

```math
Q_n\sim\frac{2\sinh(2\pi)}{\pi n^4}.
```

For an initial difference containing $`d_{\mathrm{initial}}`$ distinct keys, the expected number of coincident observed pairs and the corresponding union bound are

```math
\begin{aligned}
\mathbb E[\text{coincident pairs}]
&=\binom{d_{\mathrm{initial}}}{2}Q_n,\\
\Pr[\text{at least one coincident pair}]
&\le\min\left(1,\binom{d_{\mathrm{initial}}}{2}Q_n\right).
\end{aligned}
```

A coincident pair may coexist with a larger undecodable core. The probability of reaching an isolated two-key residual can therefore be substantially smaller than this bound.

##### Exact expected additional cells

**[Ceiling / Model]** Condition on a genuine isolated pair stalled after $`n`$ cells. Let $`K_n`$ be the number of additional cells required by ordinary peeling, including the first separating cell.

For $`r\ge0`$,

```math
\Pr[K_n\gt r\mid E_n]
=\prod_{i=n}^{n+r-1}q_i
=\frac{Q_{n+r}}{Q_n}.
```

The tail-sum identity gives the exact conditional expectation

```math
\boxed{
\mathbb E[K_n\mid E_n]
=\sum_{r=0}^{\infty}\frac{Q_{n+r}}{Q_n}.
}
```

Equivalently, define $`F_n=\mathbb E[K_n\mid E_n]`$. Then

```math
F_n=1+q_nF_{n+1},
\qquad
F_n\sim\frac n3.
```

Tier 1 reduces the additional separating-cell requirement to zero for a successfully verified pair. Its conditional expected useful-cell saving is therefore $`F_n`$.

For sessions starting with exactly two differing keys, the unconditional expected useful-cell saving at a fixed initial prefix is $`Q_nF_n`$.

| `[Ceiling / Model]` Received cells $`n`$ | Fixed-pair stall probability $`Q_n`$ | Additional useful cells saved given a stall | Mean useful cells saved per initial two-key session |
|---:|---:|---:|---:|
| `1` | $`1`$ | `2.209034` | `2.209034` |
| `2` | $`0.555556`$ | `2.176261` | `1.209034` |
| `4` | $`0.144444`$ | `2.601004` | `0.375701` |
| `8` | $`0.0194223`$ | `3.801448` | `0.073833` |
| `16` | $`0.00178129`$ | `6.400526` | `0.011401` |
| `64` | $`9.24831\times10^{-6}`$ | `22.350041` | `0.000206700` |
| `512` | $`2.45149\times10^{-9}`$ | `171.668751` | $`4.20845\times10^{-7}`$ |
| `1,350` | $`5.10900\times10^{-11}`$ | `451.000790` | $`2.30416\times10^{-8}`$ |

**[Ceiling / Model]** At $`d_{\mathrm{initial}}=1,000`$ and $`n=1,350`$, the union bound for any coincident pair is approximately $`2.552\times10^{-5}`$. The escape addresses a rare but potentially long tail at this operating point.

These values use independent ideal inclusions. The production sampler uses the deterministic finite-grid construction in §2.2. Measure its observed stopping-set distribution separately, including correlated or deliberately constructed inputs.

##### Exact expected RTT and transmitted-cell savings

**[Ceiling / Model]** Let the receiver request additional contiguous suffixes according to a deterministic cumulative prefix schedule

```math
n_0=n,\qquad n_{j+1}=n_j+g_j,
```

where $`g_j`$ is the next requested cell count. Assume each continuation requires one sequential request-response dependency and no additional cells are already in flight.

The probability of requiring continuation $`j`$, conditioned on the initial pair stall, is $`Q_{n_j}/Q_n`$.

Consequently, the exact conditional expected savings from a successful Tier 1 solve are

```math
\boxed{
\begin{aligned}
\mathbb E[\Delta\mathrm{RTT}\mid E_n]
&=\sum_{j=0}^{\infty}\frac{Q_{n_j}}{Q_n},\\
\mathbb E[\Delta C_{\mathrm{sent}}\mid E_n]
&=\sum_{j=0}^{\infty}g_j\frac{Q_{n_j}}{Q_n}.
\end{aligned}
}
```

For fixed continuation size $`g`$,

```math
\begin{aligned}
\mathbb E[\Delta\mathrm{RTT}\mid E_n]
&=\sum_{j=0}^{\infty}\frac{Q_{n+jg}}{Q_n},\\
\mathbb E[\Delta C_{\mathrm{sent}}\mid E_n]
&=g\,\mathbb E[\Delta\mathrm{RTT}\mid E_n].
\end{aligned}
```

For cumulative doubling, substitute $`n_j=2^jn`$ and $`g_j=2^jn`$.

Finite transport budgets truncate the sums at the allowed continuation limit. Pipelining and speculative sends reduce the number of avoidable dependencies and bytes.

**[Ceiling / Model]** For an ordinary eight-cell initial frame followed by eight-cell continuations, with the independent Packet-0 algebraic path disabled for this ablation,

```math
\begin{aligned}
Q_8&=\frac{99905}{5143824}\approx0.0194223,\\
\mathbb E[\Delta\mathrm{RTT}\mid E_8]&\approx1.125979,\\
\mathbb E[\Delta C_{\mathrm{sent}}\mid E_8]&\approx9.007833.
\end{aligned}
```

At a sequential `50 ms` RTT, the conditional network-latency saving is approximately `56.30 ms`, excluding solver CPU time and serialization latency.

Across all initial two-key sessions in this model, the expected savings are approximately `0.021869` RTT and `0.174953` transmitted cells per session.

##### Net wire-cost accounting

**[Ceiling / Model]** Let $`w`$ be the coded-cell width and assume each avoided continuation fits in one §2.1 frame with a `96 B` header. For fixed continuation size $`g`$, the expected sender-side byte saving per initial two-key session is

```math
\mathbb E[\Delta B]
=
Q_n(96+wg)
\mathbb E[\Delta\mathrm{RTT}\mid E_n]
-8.
```

The final term charges the mandatory cubic trailer to every reconciliation.

For $`n=g=8`$, this gives

| `[Ceiling / Model]` Profile | Expected avoided continuation bytes | Always-on trailer | Net mean sender-byte saving |
|---|---:|---:|---:|
| `COMPACT_16B` | `4.899 B` | `8 B` | `−3.101 B` |
| `AUTH_24B` | `6.298 B` | `8 B` | `−1.702 B` |

This example illustrates the trade-off directly. The escape eliminates an additional network dependency whenever it resolves a genuine stalled pair, while its unconditional byte cost can exceed the corresponding mean continuation-byte saving.

Account separately for request headers, acknowledgments, transport fragmentation, speculative delivery and additional authentication. When Packet-0 already resolves a difference, credit that completion once.

#### 3.2.9 Phase-0 validation and acceptance gates

**[Phase-0 Target]** Run paired trials with identical snapshots, session keys, incidence sequences, frame boundaries and continuation policies. Compare ordinary RIBLT against RIBLT with the always-on cubic syndrome. Disable the optional larger algebraic solve during this isolated ablation.

| Gate | Required result |
|---|---|
| Field certificate | Exact modulus, irreducibility residues and all basis-vector identities |
| Trace and solver | Exact trace mask, rank `63`, all `64` projected table identities and zero root-equation mismatches |
| Genuine isolated two-key stalls | `100%` recovery with zero additional coded cells and zero additional request RTTs |
| Directional correctness | Both same-sign cases and both mixed-sign orderings recovered exactly |
| Zero-key compatibility | Exact recovery of every tested pair containing zero, including mixed signs |
| Singular inputs | Zero attempted divisions by zero |
| Invalid or ambiguous candidates | Zero caller-visible mutations and zero ambiguous directional accepts |
| Silent reconciliation errors | `0 / 1,000,000` or better across randomized and crafted trials |
| Cross-ISA behavior | Zero field, syndrome, candidate-set, direction or serialized-byte mismatches |
| Retry accounting | Report conditional and unconditional avoided cells, transmitted bytes and sequential RTTs separately |
| Performance accounting | Report cubic maintenance cost, solve cost, complete verification cost and end-to-end p50/p95/p99 completion latency |

Stratify results by initial difference size, prefix length, sign distribution, zero-key presence and observed residual cardinality. Include planted coincident-column pairs for reliable conditional measurements and independently sampled workloads for unbiased prevalence estimates.

Record larger stopping cores separately. A global $`S_3`$ trailer enables exact two-key residual recovery. It does not turn every coded cell into a pair decoder or guarantee earlier completion for arbitrary larger residuals.

### 3.3 Tier 2: Optional Packet-0 PinSketch (d <= 32, 256 B) -> 1-RTT RIBLT Escalation

**Objective.** Complete small reconciliations algebraically from the first response while preserving the entire rateless reconciliation prefix for larger differences. Both paths operate on the same immutable snapshots, session keys, sampler and verification accumulators.

#### 3.3.1 Packet-0 wire budget and syndrome sharing

**[Ceiling / Model]** Let $`A`$ denote the remote snapshot, $`B`$ the local snapshot, $`\Delta=A\triangle B`$ and $`d=\lvert\Delta\rvert`$. Set the optional algebraic capacity to $`t=32`$.

Transmit the odd power sums over $`\mathbb F_{2^{64}}`$ in ascending exponent order.

```math
S_j(A)=\bigoplus_{x\in A}x^j,
\qquad
j\in\{1,3,5,\ldots,63\}.
```

The receiver XORs the corresponding local syndromes to obtain

```math
S_j=S_j(A)\oplus S_j(B)
=\bigoplus_{x\in\Delta}x^j.
```

**[Ceiling / Model]** The complete logical sketch occupies $`32\cdot8=256`$ bytes. At full capacity, its raw syndrome density is exactly

```math
\frac{256\ \mathrm B}{32\ \mathrm{differences}}
=8\ \mathrm{B/difference}.
```

Tier 1 and Tier 2 share the same accumulators.

- $`S_1=\text{cell}[0].\text{key\_xor}`$ comes directly from universal cell zero.
- $`S_3`$ is the always-on cubic syndrome maintained for the two-key BCH escape.
- Only $`S_5,S_7,\ldots,S_{63}`$ require additional syndrome accumulators.

**[Ceiling / Model]** This gives **zero duplicated syndrome computation or accumulator storage** and exactly $`30\cdot8=240`$ bytes of additional algebraic state.

##### Frozen OCELOT_1.0 framing

**[Ceiling / Model]** Apply §2.1.2 exactly. Hybrid Packet-0 uses `cell_start = 0`, `cell_count = 8` and `flags = 0x03`. It carries the complete standalone syndrome array, eight consecutive coded cells and the mandatory cubic trailer.

| Component | `COMPACT_16B` | `AUTH_24B` |
|---|---:|---:|
| Fixed frame header | `96 B` | `96 B` |
| Odd-syndrome array | `256 B` | `256 B` |
| Starter cells `cell[0..7]` | `128 B` | `192 B` |
| Separate Tier-1 cubic trailer | `8 B` | `8 B` |
| **Complete framed Packet-0** | **`488 B`** | **`552 B`** |
| **Remaining within `1,200 B`** | **`712 B`** | **`648 B`** |
| **Framed bytes per difference at capacity** | **`15.25 B`** | **`17.25 B`** |

The remaining budget accommodates QUIC framing, packet protection and other transport charges. Both profiles fit comfortably inside one `1,200 B` QUIC UDP datagram. Report actual transport bytes separately from serialized Ocelot frame bytes.

**Wire-sharing constraint.** The frozen §2.1.2 encoding explicitly repeats $`S_1`$ and $`S_3`$ in its standalone array. Require exact equality with the corresponding anchor and trailer fields before decoding. Literal zero duplication on the wire requires a coordinated framing revision.

**[Ceiling / Model]** A fully deduplicated encoding would reconstruct `cell[0]` from the existing full header anchor, obtain $`S_1`$ from that anchor, obtain $`S_3`$ from the existing trailer and serialize only the remaining thirty syndromes and seven ordinary cells.

```math
\begin{aligned}
B_{\mathrm{compact,shared}}
&=96+240+7\cdot16+8=456\ \mathrm B,\\
B_{\mathrm{auth,shared}}
&=96+240+7\cdot24+8=512\ \mathrm B.
\end{aligned}
```

This preserves all eight logical starter cells and all thirty-two logical syndromes. Assign a distinct negotiated encoding before adopting this representation. Preserve the frozen `0x03` interpretation for interoperability.

#### 3.3.2 One-RTT completion and seamless rateless escalation

**[Ceiling / Model]** Assume an established QUIC session and an initial reconciliation request. The sender constructs Packet-0 and retains its rateless encoder cursor immediately after `cell[7]`.

| Condition | Receiver action | Request/response dependency |
|---|---|---|
| $`d\le32`$, successful verification | Publish both directional differences | `1 RTT` total |
| Algebraic candidate fails verification | Retain `cell[0..7]`, resume signed peeling and request the continuation beginning at `cell[8]` | `1` additional RTT for the next requested range |
| Continuation already in flight | Consume the next contiguous cells immediately | `0` additional escalation requests |
| Further peeling stall | Extend the same rateless stream | Charge each actual subsequent dependency |

The decoder preserves the original prefix while attempting algebraic recovery in private scratch space. Failed algebraic candidates never modify live residual cells, the sampler cursor or caller-visible output.

**[Ceiling / Model]** Escalation wastes **zero starter cells, zero retransmitted syndrome arrays and zero restart RTTs**. Request-driven escalation still incurs the next request/response RTT. Continuations use `flags = 0x00` and retain the immutable session identity and snapshot anchor.

#### 3.3.3 Exact GF(2^64) syndrome construction

**[Ceiling / Model]** Use the same polynomial basis as Tier 1.

```math
\mathbb F_{2^{64}}
=
\mathbb F_2[T]/(T^{64}+T^4+T^3+T+1).
```

The reduction word is `0x1B`. Bit zero represents the constant coefficient. Addition is XOR, multiplication is carry-less polynomial multiplication followed by reduction, and every serialized field element is little-endian.

For each identifier $`x`$, compute $`u=x^2`$ once and generate the odd powers by recurrence.

```math
p_0=x,\qquad
p_{i+1}=p_i u,\qquad
S_{2i+1}\gets S_{2i+1}\oplus p_i.
```

**[Ceiling / Model]** A direct construction requires one field squaring and thirty-one field multiplications per identifier. Reusing Tier 1's $`x^3`$ computation leaves thirty additional multiplications.

Batch independent identifiers across SIMD lanes, maintain lane-private syndrome accumulators and XOR-reduce the lanes after each batch. Insertions and deletions apply the identical XOR update. Unsupported backends use the scalar polynomial-basis oracle.

Recover every even syndrome locally using the characteristic-two Frobenius identity.

```math
S_{2j}
=
\left(\bigoplus_{x\in\Delta}x^j\right)^2
=S_j^2,
\qquad 1\le j\le32.
```

**[Ceiling / Model]** The transmitted thirty-two odd words therefore determine the complete sequence $`S_1,\ldots,S_{64}`$ without additional wire bytes.

#### 3.3.4 Odd-step Berlekamp–Massey and the key equation

Separate the nonzero support from the possible zero identifier.

```math
\Delta^\times=\Delta\setminus\{0\},
\qquad
k=\lvert\Delta^\times\rvert.
```

Define the connection polynomial and syndrome generating polynomial.

```math
\begin{aligned}
\Lambda(Z)
&=\prod_{r\in\Delta^\times}(1+rZ),\\
S(Z)
&=\sum_{j=1}^{64}S_jZ^{j-1}.
\end{aligned}
```

The logarithmic derivative supplies the exact binary BCH key equation.

```math
\frac{\Lambda'(Z)}{\Lambda(Z)}
=
\sum_{r\in\Delta^\times}\frac{r}{1+rZ}
\equiv S(Z)\pmod{Z^{64}}.
```

Consequently,

```math
\boxed{\Lambda(Z)S(Z)\equiv\Lambda'(Z)\pmod{Z^{64}}}.
```

Use odd-step Berlekamp–Massey with normalized constant coefficient $`\Lambda(0)=1`$. Binary unit multiplicities imply $`S_{2j}=S_j^2`$, making the intervening even-index discrepancies identically zero after the preceding correction.

**[Ceiling / Model]** The following scalar reference performs thirty-two discrepancy iterations. `C` is the current connection polynomial, `B` the saved correction polynomial, `L` the current recurrence order, `b` the previous nonzero pivot and `m` the correction displacement.

```text
C = 1
B = 1
L = 0
b = 1
m = 1

for j = 1, 3, 5, ..., 63:
    delta = S[j]
    for i = 1, ..., L:
        delta ^= gf_mul(C[i], S[j - i])

    if delta != 0:
        old_C = C
        C ^= gf_div(delta, b) * Z^m * B

        if 2 * L < j:
            B = old_C
            b = delta
            L = j - L
            m = 0

    if L > 32:
        return ESCALATE

    m += 2

return C, L
```

Preserve the complete syndrome history. Apply checked coefficient-buffer bounds before each shifted update. Verify the resulting polynomial against the complete key equation, including the reconstructed even syndromes.

**[Ceiling / Model]** The key-equation stage requires $`O(t^2)`$ field operations and $`O(t)`$ scratch at capacity $`t`$, giving $`O(d^2)`$ work at full occupancy. Use the small fixed-capacity BM kernel for the production $`t=32`$ path.

**[Phase-0 Target]** If extended PinSketch capacities are enabled, benchmark Cheetah's iterative Half-GCD reconstruction against odd-step BM beginning around $`d=64\text{–}128`$. Determine the exact crossover independently per ISA, including polynomial multiplication, basis conversion and scratch costs.

**[Ceiling / Model]** The existing `FRONTIER_MATH_ASTRA.md` §1.3 arithmetic models place the first winning power-of-two capacities at $`512`$ and $`1,024`$ under their respective assumptions. The proposed $`64\text{–}128`$ crossover remains a measurement hypothesis. Keep Half-GCD outside the production capacity-32 decoder.

#### 3.3.5 Locator validation and exact zero-key recovery

Before root extraction, require

```math
\begin{aligned}
0&\le L=\deg\Lambda\le32,\\
\Lambda(0)&=1,\\
\gcd(\Lambda,\Lambda')&=1,\\
\Lambda S&\equiv\Lambda'\pmod{Z^{64}}.
\end{aligned}
```

Reverse the connection polynomial to obtain the monic polynomial whose roots are the identifiers themselves.

```math
P(X)=X^L\Lambda(X^{-1})
=\prod_{r\in\Delta^\times}(X+r).
```

**[Ceiling / Model]** For positive degree, verify complete splitting over the base field using sixty-four modular Frobenius squarings.

```math
X^{2^{64}}\equiv X\pmod{P(X)}.
```

Require exactly $`L`$ distinct nonzero roots. The constant polynomial $`P=1`$ represents an empty nonzero support.

##### Recovering identifier zero

Every positive power of zero vanishes. Consequently, power sums alone cannot distinguish a support $`D`$ from $`D\cup\{0\}`$.

Universal cell zero resolves this ambiguity. Let

```math
N_0=\text{cell}[0].\text{count}
=\lvert A\rvert-\lvert B\rvert.
```

Since addition and subtraction have identical parity,

```math
N_0\equiv\lvert A\triangle B\rvert\pmod2.
```

The exact recovery rule is

```math
\boxed{
\text{has\_zero}
=
(N_0\bmod2)\oplus(L\bmod2)
}.
```

Implement the low-bit extraction using an unsigned conversion of the checked signed count.

```cpp
const bool has_zero =
    ((static_cast<uint32_t>(count0) ^ L) & 1u) != 0u;

if (L + static_cast<uint32_t>(has_zero) > 32u)
    return OCELOT_NEED_MORE;
```

Append zero exactly once when `has_zero` is true. Determine its direction using local membership, regenerate its sampler incidences and include its complete checksums $`H(0)`$ and $`V(0)`$ in verification. Neither checksum is assumed to vanish.

**[Ceiling / Model]** This supports the complete `uint64_t` universe, including $`\Delta=\varnothing`$, $`\Delta=\{0\}`$ and a capacity-32 difference containing zero.

#### 3.3.6 Closed-form degree-one through degree-four solvers

Port the characteristic-two formulas from Cheetah's `src/internal/shard_ec/shard_ec.cpp` to Ocelot's polynomial-basis field. Regenerate field-specific constants and linear maps over $`\mathbb F_{2^{64}}`$. Cheetah's narrower tower-field tables cannot be reused directly.

All formulas below use field arithmetic. Normalize each factor to monic form and verify all returned roots by substitution.

##### Degree one

For $`X+a=0`$, return $`x=a`$.

##### Degree two — Artin–Schreier inversion

For $`X^2+bX+c=0`$, require $`b\ne0`$ for distinct roots. Substitute $`X=bt`$.

```math
t^2+t=\tau,\qquad \tau=\frac{c}{b^2}.
```

A solution exists precisely when the absolute trace vanishes.

```math
\operatorname{Tr}(\tau)
=\sum_{i=0}^{63}\tau^{2^i}=0.
```

**[Ceiling / Model]** Precompute a deterministic inverse of the binary linear map $`t\mapsto t^2+t`$ restricted to the subspace with coefficient bit zero cleared. Its image is the trace-zero subspace of dimension $`63`$.

Return

```math
x_0=bt,\qquad x_1=x_0+b.
```

Verify $`t^2+t=\tau`$ before accepting either root.

##### Degree three — depressed cubic and checked cube root

For $`X^3+aX^2+bX+c=0`$, substitute $`X=Y+a`$.

```math
Y^3+pY+q=0,\qquad
p=a^2+b,\qquad q=ab+c.
```

Reject $`q=0`$ because the depressed polynomial then contains a repeated root.

For $`p\ne0`$, solve the quadratic resolvent

```math
U^2+qU+p^3=0.
```

Choose a nonzero solution $`U`$. For $`p=0`$, take $`U=q`$ directly.

**[Ceiling / Model]** Since $`2^{64}-1`$ is divisible by three exactly once, the cube subgroup admits the following checked cube-root exponent.

```math
e_3=\frac{2^{64}+2}{9}
=2049638230412172402.
```

Compute $`u=U^{e_3}`$, require $`u^3=U`$ and set $`v=p/u`$.

Let $`\zeta`$ be a primitive cube root of unity satisfying $`\zeta^2+\zeta+1=0`$.

**[Measured]** The polynomial-basis arithmetic reference verifies `0x19C9369F278ADC02` as a valid $`\zeta`$ under reduction word `0x1B`.

Return the three roots

```math
\begin{aligned}
x_0&=a+u+v,\\
x_1&=a+\zeta u+\zeta^2v,\\
x_2&=a+\zeta^2u+\zeta v.
\end{aligned}
```

Require pairwise distinctness and exact substitution into the original cubic.

##### Degree four — characteristic-two Ferrari reduction

For

```math
f(X)=X^4+aX^3+bX^2+cX+d_0,
```

reduce to $`Z^4+pZ^2+qZ+r=0`$.

When $`a=0`$, take $`Z=X`$ and $`(p,q,r)=(b,c,d_0)`$.

When $`a\ne0`$, select the unique critical point

```math
h=\sqrt{c/a}=(c/a)^{2^{63}},
\qquad
D=f(h)=h^4+bh^2+d_0.
```

Reject $`D=0`$ because $`f(h)=f'(h)=0`$. Substitute $`X=h+Z^{-1}`$ and normalize.

```math
p=\frac{b+ah}{D},
\qquad
q=\frac{a}{D},
\qquad
r=\frac1D.
```

Require $`q\ne0`$. Solve the cubic resolvent

```math
\delta^3+p\delta+q=0.
```

Choose a nonzero root $`\delta`$, then solve

```math
W^2+\frac{q}{\delta}W+r=0
```

for $`w_0,w_1`$. The quartic factors exactly as

```math
Z^4+pZ^2+qZ+r
=
(Z^2+\delta Z+w_0)
(Z^2+\delta Z+w_1).
```

Solve both quadratic factors and undo the reciprocal substitution when applicable.

**[Ceiling / Model]** The reciprocal branch can batch-invert its four nonzero roots with one inversion and nine field multiplications. Require four distinct roots satisfying the original quartic.

#### 3.3.7 Deterministic trace-splitting Cantor–Zassenhaus

For each remaining monic factor $`f`$ of degree exceeding four, use characteristic-two trace splitting with a bounded explicit factor stack.

Given $`c\in\mathbb F_{2^{64}}^\times`$, compute

```math
T_c(X)=\sum_{i=0}^{63}(cX)^{2^i}\bmod f(X).
```

Use modular squaring and XOR accumulation. Form

```math
g(X)=\gcd(f(X),T_c(X)).
```

Accept a split exactly when

```math
0\lt\deg g\lt\deg f.
```

Divide $`f`$ by $`g`$, require zero remainder and push both monic factors onto the explicit stack. Dispatch factors of degree at most four to the closed-form solvers.

**[Ceiling / Model]** Follow Cheetah's deterministic acceleration strategy.

1. Attempt up to `32` reproducible, nonzero SplitMix64-derived coefficients.
2. If those trials fail, enumerate the complete binary polynomial basis using `UINT64_C(1) << i` for $`i=0,\ldots,63`$.
3. Reject any inconsistent factor, failed exact division or exhausted scratch allocation.

The basis escape guarantees termination for every valid square-free, completely split factor. For any distinct roots $`r,s`$,

```math
r+s\ne0.
```

The absolute-trace pairing

```math
(c,x)\longmapsto\operatorname{Tr}(cx)
```

is nondegenerate. Therefore some basis vector $`c`$ satisfies

```math
\operatorname{Tr}(c(r+s))=1.
```

That coefficient places $`r`$ and $`s`$ in different trace classes and produces a proper factor.

**[Ceiling / Model]** The escape requires at most sixty-four basis trials per unresolved factor. Capacity $`32`$ permits at most thirty-one successful binary splits. No probabilistic retry loop, full-universe Chien search or hot-path heap allocation is required.

Sort the recovered identifiers as unsigned `uint64_t` values and reject duplicates, unexpected zero roots or a mismatch between root count and locator degree.

#### 3.3.8 Signed reconstruction and strict cross-validation

An algebraic root is a provisional identifier. Publication requires the complete §2.3.3 Verify-Then-Commit procedure.

Let $`\widehat\Delta`$ contain the recovered nonzero roots and the parity-derived zero identifier, if present. Assign each direction through trusted membership in the immutable local set.

```math
\sigma(x)=
\begin{cases}
+1,&x\notin B,\\
-1,&x\in B.
\end{cases}
```

Thus positive identifiers belong to $`A\setminus B`$ and negative identifiers belong to $`B\setminus A`$. Validate these assignments against the signed counts of the universal anchor and every starter cell.

For each candidate, regenerate the exact §2.2 session sampler incidences $`h_i(x)`$ and profile-specific full `SipHash-2-4` digest $`H(x)`$.

```math
\begin{aligned}
\widehat X_i
&=\bigoplus_{\substack{x\in\widehat\Delta\\h_i(x)=1}}x,\\
\widehat C_i
&=\bigoplus_{\substack{x\in\widehat\Delta\\h_i(x)=1}}H(x),\\
\widehat N_i
&=\sum_{x\in\widehat\Delta}\sigma(x)h_i(x).
\end{aligned}
```

**[Ceiling / Model]** Require every condition in the following table before accepting the candidate.

| Verification | `COMPACT_16B` | `AUTH_24B` |
|---|---|---|
| Candidate cardinality | At most `32` distinct keys | At most `32` distinct keys |
| Universal `cell[0].key_xor` | Exact `64` bits | Exact `64` bits |
| Universal `cell[0].count` | Exact signed count | Exact signed count |
| Full `anchor_checksum` difference | `64` bits | `128` bits |
| Every starter `key_xor` | `64` bits | `64` bits |
| Every starter checksum | Transmitted low `32` bits | Transmitted `96` bits |
| Every starter count | Exact signed `int32_t` | Exact signed `int32_t` |
| Regenerated odd syndromes | All `32` words | All `32` words |
| Independent `snapshot_guard` difference | `64` bits | `128` bits |

For every $`i\in\{0,\ldots,7\}`$, require

```math
\widehat X_i=X_i,\qquad
\widehat N_i=N_i,\qquad
\pi_w(\widehat C_i)=C_i^{\mathrm{wire}},
```

where $`\pi_w`$ is the profile's ordinary-cell checksum projection.

Additionally require the complete anchor equations

```math
\begin{aligned}
\bigoplus_{x\in\widehat\Delta}x
&=X_0,\\
\bigoplus_{x\in\widehat\Delta}H(x)
&=C_0^{\mathrm{full}},\\
\sum_{x\in\widehat\Delta}\sigma(x)
&=N_0.
\end{aligned}
```

Finally, regenerate every algebraic syndrome and evaluate the independent snapshot guard.

```math
\begin{aligned}
\bigoplus_{x\in\widehat\Delta}x^{2j+1}
&=S_{2j+1},
&&0\le j\le31,\\
\bigoplus_{x\in\widehat\Delta}V(x)
&=G_V(A)\oplus G_V(B).
\end{aligned}
```

Keep the independently domain-separated $`V`$ accumulator outside candidate generation. Compare the complete guard in constant time.

Only after all checks succeed may the decoder preflight output capacities and atomically publish both directional differences. A well-formed but inconsistent algebraic candidate triggers ordinary rateless continuation. Malformed framing, invalid session identity and resource exhaustion retain their distinct API error classifications.

#### 3.3.9 Overflow rejection and the critical d = 33 boundary

**[Ceiling / Model]** A capacity-32 BM result alone cannot establish $`d\le32`$. An overloaded syndrome sequence can yield a plausible low-degree locator. Degree, splitting, parity, signed counts, regenerated cells and independent snapshot verification collectively determine acceptance.

##### Deterministic rejection at exactly 33 differences

Suppose the true support has $`d=33`$ and an incorrect candidate $`\widehat\Delta`$ passes the capacity and signed-count checks.

Count parity forces the candidate cardinality to be odd.

```math
\lvert\widehat\Delta\rvert\le31.
```

Define the nonzero error support

```math
E=(\Delta\triangle\widehat\Delta)\setminus\{0\},
\qquad m=\lvert E\rvert.
```

**[Ceiling / Model]** The two supports can differ in at most $`33+31=64`$ nonzero identifiers.

Equality of all transmitted odd syndromes and their Frobenius-derived even syndromes implies

```math
\bigoplus_{x\in E}x^j=0,
\qquad 1\le j\le64.
```

For distinct nonzero elements $`e_1,\ldots,e_m`$, consider the power matrix

```math
M_{j,i}=e_i^j,
\qquad 1\le i,j\le m.
```

Its determinant is

```math
\det M
=
\left(\prod_{i=1}^{m}e_i\right)
\prod_{1\le i\lt j\le m}(e_j+e_i)
\ne0.
```

The matrix is invertible, contradicting $`M\mathbf1=0`$ whenever $`m\gt0`$. If $`m=0`$, the supports can differ only by zero, which the count parity check already resolves.

**[Ceiling / Model]** Therefore every valid $`d=33`$ input is rejected by the capacity-32 algebraic path deterministically, including balanced-direction cases and inputs containing identifier zero. This guarantee requires no hash-collision assumption.

##### Larger overflows

For larger differences, apply the same deterministic verification procedure. Fixed-size sketches cannot provide unconditional injectivity over arbitrary larger supports.

**[Ceiling / Model]** Under the independent ideal snapshot-verification model of §2.3, a fixed incorrect candidate generated independently of $`K_V`$ passes the final guard with probability bounded by

```math
\Pr[\text{false acceptance}]
\le
\begin{cases}
2^{-64},&\texttt{COMPACT\_16B},\\
2^{-128},&\texttt{AUTH\_24B}.
\end{cases}
```

For $`q_V`$ independent-domain candidate verifications, retain the union bound

```math
\Pr[\text{silent false reconciliation}]
\le\min(1,q_V2^{-b}).
```

The anchor, signed counts, regenerated syndromes and starter cells provide additional rejection constraints. Avoid multiplying their probabilities without an independence proof. Public-salt compact operation retains the adversarial limitations established in §2.3.

On any failed candidate, discard the private algebraic result and continue peeling from the preserved starter prefix.

#### 3.3.10 Mandatory zero-silent-error gate — 0 / 10^6

**[Measured]** Local polynomial-basis reference checks recovered the expected locator across sixty-six in-capacity fixtures covering every difference size from zero through thirty-two, including zero-key variants. Seventy-three independent quadratic, cubic and quartic factor checks also passed. These arithmetic checks establish regression vectors for the production implementation.

**[Measured]** The following local reference fixtures exercise the critical zero-key ambiguity and overloaded empty-sketch case. Ranges are inclusive.

| Remote set $`A`$ | Local set $`B`$ | $`d`$ | $`N_0`$ | BM degree | Required behavior |
|---|---|---:|---:|---:|---|
| `1..16` | `17..32` | `32` | `0` | `32` | Recover and verify |
| `0..16` | `17..32` | `33` | `+1` | `32` | Parity adds zero, reject overflow |
| `17..32` | `0..16` | `33` | `-1` | `32` | Parity adds zero, reject overflow |
| `0..63` | `64..127` | `128` | `0` | `0` | Reject apparent empty support through full verification |

The first three fixtures have identical odd-power syndrome arrays. The final fixture has all thirty-two odd syndromes equal to zero despite a nonempty difference, making it a mandatory regression against premature empty-result acceptance.

**[Phase-0 Target]** Execute at least `1,000,000` independent end-to-end fixtures, with at least `500,000` randomized and `500,000` crafted cases. Replay every fixture against both wire profiles, every supported ISA backend and the scalar oracle.

The mandatory difference sweep includes

```math
d\in\{0,1,2,3,4,8,16,30,31,32,33,34,63,64,65,128,256,1000,10000\}.
```

Exercise the following failure classes.

- Zero as the only difference, zero in either direction and zero at the capacity boundary.
- Balanced, heavily asymmetric and entirely one-sided differences.
- Leading zero syndromes, repeated-root locators, nonsplitting factors and invalid reciprocal roots.
- Forced exhaustion of the initial trace-splitting trials followed by deterministic basis escape.
- Truncated checksum collisions, corrupted anchor words and individually corrupted starter cells.
- Overloaded sketches producing plausible low-degree candidates or apparently empty supports.
- Failed algebraic attempts followed by successful continuation from exactly `cell[8]`.
- Arbitrary valid continuation partitions, insufficient output capacities and exhausted caller-owned scratch.

| `[Phase-0 Target]` Release criterion | Required result |
|---|---:|
| Silent false reconciliations | **`0 / 1,000,000`** |
| Incorrect directional assignments | `0` |
| Accepted capacity-32 solves with $`d=33`$ | `0` |
| Accepted incorrect over-capacity candidates | `0` |
| Valid in-capacity fixtures solved from Packet-0 | `100%` |
| Lost or regenerated starter prefixes during escalation | `0` |
| Cross-ISA syndrome, locator and wire mismatches | `0` |
| Caller-visible output mutations on failure | `0` |
| Hot-path heap allocations | `0` |

**[Phase-0 Target]** Record algebraic construction time, BM time, root-finding time, verification time, complete Packet-0 bytes, continuation bytes, completion RTTs and escalation frequency separately. Compare against the identical rateless implementation with Tier 2 disabled.

**Release decision.** Enable the optional Packet-0 path only after satisfying the correctness gate and demonstrating a measured improvement in complete small-difference reconciliation latency while preserving the larger-difference rateless continuation guarantees.

## 4. Zero-Alloc C99 Public ABI (include/ocelot.h & OCELOT_1.0 Symbol Map)

### 4.1 ABI Design Invariants (`OCELOT_1.0`)

**Freeze the C99 declaration surface, workspace ownership model, status values and ELF export manifest together.** Every native application and language binding uses the same implementation of the protocol defined in §2.

Follow the caller-owned arena architecture of `wirehair-v3-pencil/codec/v3/wh3_c_api.cpp`, including its checked layout planner, opaque handles, explicit structure-version validation, runtime kernel selection and transactional output handling.

#### 4.1.1 Public header and compilation boundary

**[Ceiling / Model]** Freeze the following ABI contract.

| Property | Required implementation |
|---|---|
| Canonical public header | `include/ocelot.h`, independently compilable as strict C99 |
| Namespaced installation | `include/ocelot/ocelot.h` forwards to `<ocelot.h>` |
| Implementation | Private C++20 translation units |
| Public linkage | `extern "C"` under C++ |
| Public dependencies | `<stddef.h>` and `<stdint.h>` |
| Native compiler flags | `-fno-exceptions -fno-rtti -fno-lto` |
| ELF visibility | `-fvisibility=hidden -fvisibility-inlines-hidden` with explicit public visibility annotations |
| Workspace alignment | `64 B` |
| Hot-path heap allocations | `0` |
| Public enum width | `4 B` on every supported ABI |
| Public ELF functions | Exactly `28` default-versioned `@@OCELOT_1.0` exports |

Keep C++ classes, references, templates, STL containers, virtual dispatch, compiler-specific vector types and implementation-dependent bitfields behind the C boundary.

The public header exposes no packed native wire structures. Serialization uses explicit little-endian loads and stores, including on hosts whose native byte order differs from the wire format.

#### 4.1.2 Caller-owned arenas and placement initialization

Both `ocelot_encoder_init` and `ocelot_decoder_init` implement placement `init_in_place` semantics.

1. Validate the configuration, ABI version, reserved fields, profile, feature mask and requested ISA.
2. Execute the checked workspace layout planner with a null base to determine the complete required size.
3. Validate the supplied arena's alignment, capacity, address range and overlap with live inputs and output parameters.
4. Bind the validated layout to the caller's storage and construct the private handle in place.
5. Publish the opaque handle after initialization succeeds.

The sizing query and initializer must execute the same layout planner. Every multiplication, addition, alignment adjustment and conversion to `size_t` must be checked before forming a pointer.

| Arena | Storage included in the sizing query |
|---|---|
| Encoder | Handle, membership index, per-key sampler state, radix buckets, slab accumulators, snapshot anchors, incremental-update state and optional Packet-0 syndromes |
| Decoder | Handle, trusted local membership, local construction state, accepted cells, residual arrays, peel queue, queued-state bits, recovered-key cursors, rollback journal, directional results and verification scratch |
| PinSketch | Optional encoder syndrome accumulation and decoder syndrome, recurrence, factorization and verification scratch |

The PinSketch sizing query reports the contributions already included in the corresponding encoder and decoder requirements. Callers must not add these contributions a second time.

**[Ceiling / Model]** Round the arena requirement and each independently aligned SIMD storage region to a multiple of `64 B`. For an offset $`o`$ whose addition has passed overflow validation,

```math
\operatorname{align64}(o)
=
(o+63)\mathbin{\&}\mathord{\sim}63.
```

Maintain natural alignment for typed caller arrays. Accept arbitrary byte alignment for external wire buffers.

The library never owns the arena. Handles remain valid while the underlying storage remains live, stationary and exclusively assigned to that handle. The caller may reclaim the storage after all operations finish. Arena-resident implementation objects must require no external resource destruction.

Optional convenience constructors belong in application helpers and language bindings. They may allocate the aligned arena during initialization. The frozen native ABI requires no allocating constructor or matching library deallocator.

**[Phase-0 Target]** Require `hot_alloc == 0` across initialization with supplied storage, batch construction, incremental maintenance, merging, serialization, frame admission, peeling, both algebraic solvers, final verification, extraction and workspace reuse. Prohibit allocating `new`, `malloc`, `calloc`, `realloc`, lazily allocated thread-local scratch and dynamically growing containers throughout these operations.

#### 4.1.3 Ownership, concurrency and snapshot consistency

| Operation | Concurrency and lifetime contract |
|---|---|
| Configuration and sizing | Reentrant. Read immutable configuration and write exclusively owned output parameters. |
| Independent handles | May execute concurrently in disjoint arenas. |
| Batch ingestion and incremental updates | One exclusive writer per encoder. Input key arrays are borrowed for the duration of the call. |
| Parallel construction | Each worker owns its encoder and arena. Workers may build independent key partitions concurrently. |
| Partial merge | Exclusive destination and immutable source. Distinct destination merges may proceed concurrently. |
| Frame emission | Exclusive access to the encoder's streaming cursor. The first successful emission seals the snapshot. |
| Decoder mutation | One exclusive writer per decoder. Wire buffers may be reused immediately after admission returns. |
| Verified result inspection | Concurrent read-only queries are permitted while the verified decoder remains unchanged. |
| Reset and arena reclamation | Require exclusive access and completion of every outstanding operation. |

`ocelot_encoder_merge_partial` performs a lock-free reduction between independently constructed partial sketches. The caller schedules a reduction tree with disjoint destinations at each level. Concurrent writes to the same destination are outside the contract.

All partial encoders must represent compatible construction states under the same session material, profile, feature mask and sampler definition. Validate disjoint key membership, destination capacity and count arithmetic before committing the merge.

Combine key XORs, checksum accumulators, snapshot guards and field syndromes by XOR. Add cardinalities and cell counts using widened signed arithmetic. Merge the membership and sampler state needed for subsequent streaming construction.

**[Phase-0 Target]** Require byte-identical output for serial construction and every supported parallel partition and reduction order.

An encoder accepts live insertions and removals before snapshot sealing. Once emission begins, reject mutations until an explicit reset establishes the next snapshot. Applications that must continue accepting writes during reconciliation use separate working and sealed arenas.

#### 4.1.4 Exact status and failure semantics

Every fallible operation returns `ocelot_status_t`. Status handling is independent of `errno`, exceptions and mutable global error strings.

| Status | Meaning and required caller action |
|---|---|
| `OCELOT_OK` | Operation completed successfully. For a reconciliation attempt, the complete result passed Verify-Then-Commit. |
| `OCELOT_ACCEPTED` | A complete remote frame was admitted. Reconciliation remains pending. |
| `OCELOT_MORE_WORK` | The peel budget expired with runnable work remaining. Resume peeling. |
| `OCELOT_STALLED` | The peel queue is empty and the residual remains unresolved. Attempt the cubic escape. |
| `OCELOT_NEED_MORE` | The current hypothesis did not establish a verified solution. Preserve the accepted prefix and continue rateless reconciliation. |
| `OCELOT_INVALID_INPUT` | Invalid pointer, prohibited overlap, invalid option or inconsistent argument combination. |
| `OCELOT_INVALID_SIZE` | Invalid structure size, arithmetic overflow, impossible length or unsupported numeric range. |
| `OCELOT_UNSUPPORTED_VERSION` | Unsupported public configuration or wire version. |
| `OCELOT_UNSUPPORTED_PROFILE` | Unassigned protocol profile. |
| `OCELOT_RESERVED_NONZERO` | A required-zero configuration or wire field contains nonzero data. |
| `OCELOT_BUFFER_TOO_SMALL` | Supplied arena, destination frame or result array is too small. Retry with sufficient storage. |
| `OCELOT_UNALIGNED_ARENA` | Arena base violates the workspace alignment requirement. |
| `OCELOT_CAPACITY` | A configured key, cell or recovered-difference capacity has been reached. Reprovision if necessary. |
| `OCELOT_DUPLICATE_KEY` | Duplicate batch key, repeated insertion or overlapping merge partition. |
| `OCELOT_MISSING_KEY` | Removal requested for an absent identifier. |
| `OCELOT_BAD_STATE` | Operation is illegal in the current handle state. |
| `OCELOT_UNSUPPORTED_ISA` | Unassigned ISA selector or unavailable dispatch configuration. |
| `OCELOT_UNSUPPORTED_FLAGS` | Unknown feature bits or an illegal production feature combination. |
| `OCELOT_INCOMPLETE` | Additional transport bytes are required before the header or complete frame can be admitted. |
| `OCELOT_CORRUPT` | Malformed encoding, inconsistent declared length, invalid anchor or contradictory mandatory wire evidence. |
| `OCELOT_OUT_OF_ORDER` | Duplicate, overlapping, skipped or otherwise noncontiguous cell range. |
| `OCELOT_SESSION_MISMATCH` | Session identity, negotiated profile or immutable snapshot anchor changed. |
| `OCELOT_EXHAUSTED` | The legal cell-index domain is exhausted without a verified solution. |

**Transactional failure contract.** Validate output-pointer overlap before writing any output parameter. Failed operations leave caller result arrays, frame destinations, output lengths and previously published handles unchanged.

A rejected batch, merge or frame must leave the previously committed logical state intact. A failed speculative peel or algebraic hypothesis must restore the affected residuals, queue membership, sampler cursors, syndrome words and candidate records.

Progress statuses may advance private decoder state. They never authorize publication of provisional differences.

### 4.2 Complete `include/ocelot.h` Public Declarations

**[Ceiling / Model]** The following header defines the complete `OCELOT_1.0` declaration surface. Profile values, feature bits and cell sentinels reproduce §2.1.1 exactly.

```c
#ifndef OCELOT_H
#define OCELOT_H

#include <stddef.h>
#include <stdint.h>

#if defined(OCELOT_STATIC)
# define OCELOT_API extern
#elif defined(_WIN32) && defined(OCELOT_DLL)
# if defined(OCELOT_BUILDING)
#  define OCELOT_API __declspec(dllexport)
# else
#  define OCELOT_API __declspec(dllimport)
# endif
#elif defined(OCELOT_BUILDING) && (defined(__GNUC__) || defined(__clang__))
# define OCELOT_API __attribute__((visibility("default")))
#else
# define OCELOT_API extern
#endif

#ifdef __cplusplus
extern "C" {
#endif

/* Version and storage constants */

#define OCELOT_VERSION_MAJOR       1u
#define OCELOT_VERSION_MINOR       0u
#define OCELOT_VERSION_PATCH       0u
#define OCELOT_API_VERSION         1u
#define OCELOT_WIRE_MAGIC          "OCELOT_1.0"
#define OCELOT_WIRE_MAJOR          1u
#define OCELOT_WIRE_MINOR          0u
#define OCELOT_WIRE_HEADER_BYTES   96u
#define OCELOT_WORKSPACE_ALIGNMENT 64u
#define OCELOT_PACKET0_CELLS       8u
#define OCELOT_PINSKETCH_BYTES     256u

/* Stable result values */

typedef enum ocelot_status_t {
    OCELOT_OK                  = 0,
    OCELOT_NEED_MORE           = 1,
    OCELOT_INVALID_INPUT       = 2,
    OCELOT_INVALID_SIZE        = 3,
    OCELOT_UNSUPPORTED_VERSION = 4,
    OCELOT_UNSUPPORTED_PROFILE = 5,
    OCELOT_RESERVED_NONZERO    = 6,
    OCELOT_BUFFER_TOO_SMALL    = 7,
    OCELOT_UNALIGNED_ARENA     = 8,
    OCELOT_CAPACITY            = 9,
    OCELOT_DUPLICATE_KEY       = 10,
    OCELOT_MISSING_KEY         = 11,
    OCELOT_BAD_STATE           = 12,
    OCELOT_UNSUPPORTED_ISA     = 13,
    OCELOT_UNSUPPORTED_FLAGS   = 14,
    OCELOT_INCOMPLETE          = 15,
    OCELOT_CORRUPT             = 16,
    OCELOT_OUT_OF_ORDER        = 17,
    OCELOT_SESSION_MISMATCH    = 18,
    OCELOT_EXHAUSTED           = 19,
    OCELOT_ACCEPTED            = 20,
    OCELOT_MORE_WORK           = 21,
    OCELOT_STALLED             = 22,
    OCELOT_STATUS_PADDING      = 0x7fffffff
} ocelot_status_t;

/* Frozen wire profiles and feature bits */

typedef enum ocelot_profile_t {
    OCELOT_PROFILE_COMPACT_16B = 0x01,
    OCELOT_PROFILE_AUTH_24B    = 0x02
} ocelot_profile_t;

#define OCELOT_FLAG_S3_ESCAPE      0x01u
#define OCELOT_FLAG_PINSKETCH_D32  0x02u
#define OCELOT_CELL_END            UINT32_C(0xffffffff)
#define OCELOT_MAX_CELL            UINT32_C(0xfffffffe)

/* Local execution policy. Never serialized. */

typedef enum ocelot_isa_t {
    OCELOT_ISA_AUTO         = 0,
    OCELOT_ISA_SCALAR       = 1,
    OCELOT_ISA_SSSE3        = 2,
    OCELOT_ISA_AVX2         = 3,
    OCELOT_ISA_AVX2_GFNI    = 4,
    OCELOT_ISA_AVX512       = 5,
    OCELOT_ISA_AVX512_GFNI  = 6,
    OCELOT_ISA_NEON         = 7,
    OCELOT_ISA_NEON_PMULL   = 8,
    OCELOT_ISA_WASM_SIMD128 = 9,
    OCELOT_ISA_PADDING      = 0x7fffffff
} ocelot_isa_t;

/* Opaque, caller-owned arena handles */

typedef struct ocelot_encoder_t ocelot_encoder_t;
typedef struct ocelot_decoder_t ocelot_decoder_t;

/* Session configuration and provisioned capacities */

typedef struct ocelot_config_t {
    uint32_t struct_bytes;
    uint32_t api_version;
    ocelot_profile_t profile;
    uint32_t flags;
    ocelot_isa_t isa_override;
    uint32_t max_keys;
    uint32_t max_cells;
    uint32_t max_diff;
    uint8_t session_id[16];
    uint8_t channel_exporter[32];
    uint8_t remote_commitment[32];
    uint32_t exporter_bytes;
    uint32_t commitment_bytes;
    uint32_t reserved[2];
} ocelot_config_t;

/* Verified remote-minus-local difference */

typedef struct ocelot_diff_item_t {
    uint64_t key;
    int32_t sign;
    uint32_t reserved;
} ocelot_diff_item_t;

/* Decoded host representation of the fixed wire header */

typedef struct ocelot_wire_header_t {
    uint8_t magic[10];
    uint8_t version_major, version_minor;
    uint8_t profile, flags;
    uint16_t header_bytes;
    uint8_t session_id[16];
    uint32_t cell_start, cell_count;
    uint64_t frame_bytes, anchor_key_xor;
    int32_t anchor_count;
    uint32_t reserved;
    uint8_t anchor_checksum[16];
    uint8_t snapshot_guard[16];
} ocelot_wire_header_t;

/* Strict-C99 compile-time ABI width checks */

typedef char ocelot_abi_check[
    (sizeof(ocelot_status_t) == 4 && sizeof(ocelot_profile_t) == 4 &&
     sizeof(ocelot_isa_t) == 4 && sizeof(ocelot_config_t) == 128 &&
     sizeof(ocelot_diff_item_t) == 16 && sizeof(ocelot_wire_header_t) == 96)
    ? 1 : -1];

/* Version, diagnostics and configuration */

OCELOT_API uint32_t ocelot_api_version(void);

OCELOT_API const char *ocelot_status_string(
    ocelot_status_t status);

OCELOT_API ocelot_status_t ocelot_active_isa(
    ocelot_isa_t isa_override,
    ocelot_isa_t *isa_out);

OCELOT_API ocelot_status_t ocelot_config_init(
    ocelot_config_t *config_out,
    size_t config_bytes);

/* Checked workspace requirements */

OCELOT_API size_t ocelot_workspace_alignment(void);

OCELOT_API ocelot_status_t ocelot_encoder_workspace_bytes(
    const ocelot_config_t *config,
    size_t *bytes_out);

OCELOT_API ocelot_status_t ocelot_decoder_workspace_bytes(
    const ocelot_config_t *config,
    size_t *bytes_out);

OCELOT_API ocelot_status_t ocelot_pinsketch_workspace_bytes(
    const ocelot_config_t *config,
    size_t *encoder_bytes_out,
    size_t *decoder_bytes_out);

/* Encoder placement initialization and reuse */

OCELOT_API ocelot_status_t ocelot_encoder_init(
    const ocelot_config_t *config,
    void *arena,
    size_t arena_bytes,
    ocelot_encoder_t **encoder_out);

OCELOT_API ocelot_status_t ocelot_encoder_reset(
    ocelot_encoder_t *encoder,
    const ocelot_config_t *config,
    uint32_t keep_keys);

/* Bulk construction and incremental maintenance */

OCELOT_API ocelot_status_t ocelot_encoder_ingest_batch(
    ocelot_encoder_t *encoder,
    const uint64_t *keys,
    size_t key_count);

OCELOT_API ocelot_status_t ocelot_encoder_add_key(
    ocelot_encoder_t *encoder,
    uint64_t key);

OCELOT_API ocelot_status_t ocelot_encoder_remove_key(
    ocelot_encoder_t *encoder,
    uint64_t key);

OCELOT_API ocelot_status_t ocelot_encoder_merge_partial(
    ocelot_encoder_t *dst,
    const ocelot_encoder_t *src);

/* Complete wire-frame emission */

OCELOT_API ocelot_status_t ocelot_encoder_emit_cells(
    ocelot_encoder_t *encoder,
    uint32_t cell_start,
    uint32_t cell_count,
    void *dst,
    size_t dst_bytes,
    size_t *written_out);

OCELOT_API ocelot_status_t ocelot_encoder_emit_packet0(
    ocelot_encoder_t *encoder,
    void *dst,
    size_t dst_bytes,
    size_t *written_out);

/* Decoder placement initialization and reuse */

OCELOT_API ocelot_status_t ocelot_decoder_init(
    const ocelot_config_t *config,
    void *arena,
    size_t arena_bytes,
    ocelot_decoder_t **decoder_out);

OCELOT_API ocelot_status_t ocelot_decoder_reset(
    ocelot_decoder_t *decoder,
    const ocelot_config_t *config,
    uint32_t keep_keys);

/* Local construction and ordered remote-frame admission */

OCELOT_API ocelot_status_t ocelot_decoder_ingest_local_batch(
    ocelot_decoder_t *decoder,
    const uint64_t *keys,
    size_t key_count);

OCELOT_API ocelot_status_t ocelot_decoder_ingest_remote_frame(
    ocelot_decoder_t *decoder,
    const void *frame,
    size_t frame_bytes);

/* Resumable reconciliation attempts */

OCELOT_API ocelot_status_t ocelot_decoder_try_packet0(
    ocelot_decoder_t *decoder);

OCELOT_API ocelot_status_t ocelot_decoder_step_peel(
    ocelot_decoder_t *decoder,
    uint32_t pop_budget);

OCELOT_API ocelot_status_t ocelot_decoder_try_s3_escape(
    ocelot_decoder_t *decoder);

/* Verified directional result access */

OCELOT_API ocelot_status_t ocelot_decoder_diff_counts(
    const ocelot_decoder_t *decoder,
    size_t *remote_count_out,
    size_t *local_count_out);

OCELOT_API ocelot_status_t ocelot_decoder_extract_diff(
    const ocelot_decoder_t *decoder,
    ocelot_diff_item_t *only_remote,
    size_t remote_capacity,
    ocelot_diff_item_t *only_local,
    size_t local_capacity);

/* Wire serialization, inspection and exact frame sizing */

OCELOT_API ocelot_status_t ocelot_wire_header_encode(
    const ocelot_wire_header_t *header,
    void *dst,
    size_t dst_bytes);

OCELOT_API ocelot_status_t ocelot_wire_header_decode(
    const void *src,
    size_t src_bytes,
    ocelot_wire_header_t *header_out);

OCELOT_API ocelot_status_t ocelot_frame_bytes_bound(
    ocelot_profile_t profile,
    uint32_t flags,
    uint32_t cell_start,
    uint32_t cell_count,
    size_t *bytes_out);

#ifdef __cplusplus
}
#endif

#endif /* OCELOT_H */
```

#### 4.2.1 Frozen host layouts and configuration validation

**[Ceiling / Model]** Enforce these layouts through the C99 ABI test and matching C++ `static_assert(sizeof(...))` and `static_assert(offsetof(...))` checks in the implementation.

| Public type | Size | Required field offsets |
|---|---:|---|
| `ocelot_status_t` | `4 B` | Stable numeric values |
| `ocelot_profile_t` | `4 B` | Serialize the assigned profile value into the single wire byte |
| `ocelot_isa_t` | `4 B` | Local execution selector |
| `ocelot_config_t` | `128 B` | `session_id=32`, `channel_exporter=48`, `remote_commitment=80`, `exporter_bytes=112`, `reserved=120` |
| `ocelot_diff_item_t` | `16 B` | `key=0`, `sign=8`, `reserved=12` |
| `ocelot_wire_header_t` | `96 B` | `cell_start=32`, `frame_bytes=40`, `anchor_count=56`, `anchor_checksum=64`, `snapshot_guard=80` |

Reject incompatible short-enum compilation. Never serialize an enum through its native object representation.

`ocelot_config_init` requires `config_bytes == sizeof(ocelot_config_t)`. It initializes the full structure deterministically, sets `struct_bytes`, `api_version`, `OCELOT_PROFILE_COMPACT_16B`, `OCELOT_FLAG_S3_ESCAPE` and `OCELOT_ISA_AUTO`, and zeroes remaining fields. The caller supplies session material and explicit provisioning limits.

| Configuration field | Contract |
|---|---|
| `max_keys` | Maximum cardinality of the locally maintained set. Must fit `INT32_MAX`. |
| `max_cells` | Maximum retained or generated coded-cell prefix. Must be positive and fit the legal cell-index domain. |
| `max_diff` | Maximum total recovered support across both directions. This is a storage bound, independent of the unknown actual difference. |
| `flags` | Negotiated first-frame features. Production accepts the ordinary and hybrid combinations defined in §2.1.2. |
| `session_id` | Fresh compact-profile session salt or authenticated session-key identifier. |
| `channel_exporter` | Authenticated channel-exporter material used by the §2.1.3 derivation. Never transmitted on the Ocelot wire. |
| `remote_commitment` | Externally authenticated canonical remote snapshot commitment defined in §2.3.5 when commitment verification is required. |
| `reserved` | All zero. |

**[Ceiling / Model]** Compact mode requires `exporter_bytes == 0`. Authentication mode requires `exporter_bytes == 32`. Commitment verification accepts `commitment_bytes == 32`, with `0` selecting operation without an external snapshot commitment. Unused material must be zeroed.

Authenticated reconciliation against adversarially selected snapshots requires the authenticated commitment and successful verification of the reconstructed remote set before publication. The caller remains responsible for authenticated session establishment, identifier validity and transport protection.

Copy the normalized configuration and derived session state into the arena. Do not retain a pointer to the caller's configuration object. Clear superseded secret material during reset. Applications must securely clear secret-bearing arenas before returning them to an untrusted allocator.

#### 4.2.2 Runtime ISA detection and override

`ocelot_active_isa` runs the same resolver used by encoder and decoder initialization. It writes the actual selected backend to `isa_out`.

- `OCELOT_ISA_AUTO` selects the best compiled and executable backend.
- `OCELOT_ISA_SCALAR` selects the portable reference implementation.
- Explicit recognized overrides select the requested implementation when all required hardware, operating-system and build capabilities are available. Follow Wirehair's safe scalar fallback convention for unavailable compiled or hardware capabilities.
- Reject unassigned selector values, including the enum padding sentinel.

Check `PCLMULQDQ`, `VPCLMULQDQ`, GFNI, AVX operating-system state and ARM64 `PMULL` independently wherever the selected implementation requires them.

Bind the resolved immutable kernel table to each handle during initialization. Preserve a portable scalar implementation on every supported platform.

The benchmark and binding harnesses translate `OCELOT_FORCE_ISA` into the configuration override and compare the requested selector with `ocelot_active_isa` before execution. An unexpected scalar fallback fails forced-backend coverage.

**[Phase-0 Target]** Require zero unsupported instruction executions and zero wire, syndrome, sampler or directional-result mismatches between supported implementations.

#### 4.2.3 Encoder lifecycle and incremental maintenance

The ordinary encoder lifecycle is

```text
config_init
    → encoder_workspace_bytes
    → encoder_init
    → ingest_batch / add_key / remove_key / merge_partial
    → emit_cells
    → emit_cells ...
    → encoder_reset
```

The hybrid lifecycle substitutes `emit_packet0` for the first `emit_cells` call.

`ocelot_encoder_ingest_batch` accepts successive batches of unique identifiers. Empty batches are valid. A null key-array pointer is permitted only with a zero key count.

Every successful insertion or removal updates the complete maintained state.

- Checked membership and snapshot cardinality.
- Universal-cell key XOR and full-width cell checksum.
- Independent snapshot guard.
- Cubic syndrome.
- Optional Packet-0 odd-power syndromes.
- Materialized coded cells and the sampler state required to extend the prefix.

Removing an identifier regenerates its exact deterministic incidence sequence. Reject missing keys, duplicate insertions and invalid cardinalities before modifying any accumulator.

`ocelot_encoder_merge_partial` preserves its source and incorporates the complete source state into its destination. Reject self-merge, incompatible session material, overlapping arenas, overlapping key sets and insufficient destination capacity.

**[Ceiling / Model]** Both reset functions accept `keep_keys == 0` to discard membership and `keep_keys == 1` to retain the existing local set. Reject other values. Reset must validate that the replacement configuration fits the existing arena before changing the handle.

A retained-key reset under changed session material rebuilds every session-dependent accumulator and cursor from the retained identifiers. Decoder reset always discards remote frames, provisional candidates, verification state and published results.

#### 4.2.4 Wire emission, inspection and frame admission

`ocelot_frame_bytes_bound` computes the exact serialized length of a structurally valid frame. Validate the feature mask, profile and index range before calculating the length.

**[Ceiling / Model]** With coded-cell width $`w`$, cell count $`n`$, cubic-trailer presence $`e`$ and Packet-0 presence $`p`$,

```math
B_{\mathrm{frame}}=96+256p+wn+8e.
```

| Frame form | `cell_start` | `cell_count` | Wire flags | Compact bytes | Authentication bytes |
|---|---:|---:|---:|---:|---:|
| Ordinary first frame | `0` | $`n\ge1`$ | `0x01` | $`104+16n`$ | $`104+24n`$ |
| Hybrid Packet-0 | `0` | `8` | `0x03` | `488` | `552` |
| Continuation | Previous exclusive end | $`n\ge1`$ | `0x00` | $`96+16n`$ | $`96+24n`$ |

Evaluate the exclusive end in `uint64_t` and enforce the §2.3.6 bounds before narrowing or forming payload pointers.

`ocelot_encoder_emit_cells` emits a complete ordinary first frame or continuation frame. `ocelot_encoder_emit_packet0` emits the complete hybrid first frame, including the standalone odd-syndrome array, initial coded cells and separate cubic trailer.

Preflight the complete destination capacity before serialization. Advance the encoder cursor and publish `written_out` only after successful frame construction.

`ocelot_wire_header_encode` validates and serializes the fixed header. `ocelot_wire_header_decode` inspects the fixed header without requiring the complete payload. It validates magic, version, profile, feature combination, canonical padding, reserved bytes, cardinality, index range and declared frame length.

The ordered decoder admits exactly one complete frame per `ocelot_decoder_ingest_remote_frame` call. Before mutation it additionally verifies the supplied buffer length, arena capacity, session identity, immutable anchor, expected next index and all mandatory redundant evidence.

Reject an inconsistent Packet-0 first syndrome, duplicated cubic syndrome or universal-cell projection. A truncated transport buffer produces `OCELOT_INCOMPLETE`; the transport adapter must reject an unfinished frame at end of input.

#### 4.2.5 Streaming decoder and algebraic escalation

The decoder retains its accepted prefix throughout reconciliation. Admit Packet-0 through `ocelot_decoder_ingest_remote_frame` exactly once. `ocelot_decoder_try_packet0` operates on the already admitted state.

```mermaid
flowchart TD
    A["Initialize decoder and ingest local set"] --> B["Admit complete remote frame"]
    B --> C{"Hybrid first frame?"}
    C -->|Yes| D["Try Packet-0 PinSketch"]
    C -->|No| E["Resume signed peeling"]
    D -->|Verified| V["Verified result"]
    D -->|Need more| E
    E -->|More work| E
    E -->|Verified| V
    E -->|Stalled| F["Try two-key S3 escape"]
    F -->|Verified| V
    F -->|Need more| G["Request next contiguous range"]
    G --> B
    V --> H["Query both result counts"]
    H --> I["Extract both directional arrays"]
```

`ocelot_decoder_step_peel` accepts a positive `pop_budget` measured in queue entries examined. Revalidate each candidate when popped. Preserve the queue and all resumable cursors when the budget expires.

`ocelot_decoder_try_s3_escape` examines the stalled residual. Queue exhaustion alone cannot establish that exactly two identifiers remain. Apply the quadratic solver from §2.1.5 and the complete verification procedure from §2.3.3 before accepting a solution.

An unsuccessful algebraic attempt leaves the original accepted prefix available for further rateless input. Preserve the initial Packet-0 cells and their continuation cursor. Never feed the same frame twice to obtain fallback behavior.

**[Ceiling / Model]** Permit at most one ordinary completion verification and one quadratic completion verification per accepted prefix, plus one Packet-0 completion verification per session.

```math
q_V\le2m+1.
```

Record which hypotheses have already been tested at each prefix. Repeated API calls without new evidence must not increase the verification budget.

Return `OCELOT_CAPACITY` when workspace provisioning prevents further progress. Return `OCELOT_EXHAUSTED` when the legal index domain has been consumed and no remaining hypothesis can establish a solution.

#### 4.2.6 Directional extraction and Verify-Then-Commit

The decoder always reconciles remote set $`A`$ against trusted local set $`B`$.

| Output array | Mathematical set | `sign` | Application interpretation |
|---|---|---:|---|
| `only_remote` | $`A\setminus B`$ | `+1` | Identifiers missing locally |
| `only_local` | $`B\setminus A`$ | `-1` | Identifiers missing remotely |

Each array contains unique identifiers in ascending unsigned order. Every `reserved` field is zero. Identifier zero is a valid result in either direction.

`ocelot_decoder_diff_counts` returns the exact required element counts after verification. `ocelot_decoder_extract_diff` accepts capacities in elements and preflights both arrays before performing either copy. A null destination is valid for a direction whose required count and supplied capacity are both zero.

The following conditions are mandatory before making any result accessible.

1. Every recovered identifier has a unique, membership-consistent direction.
2. Regenerated incidences cancel every accepted residual cell.
3. The complete universal-cell key XOR, full checksum and signed count verify.
4. The cubic syndrome and every supplied Packet-0 syndrome verify.
5. The independent snapshot guard matches in constant time.
6. Any required authenticated snapshot commitment matches the reconstructed remote set.
7. Both caller output capacities pass validation before publication.

A verified empty difference follows the same procedure. Both result-access functions return `OCELOT_BAD_STATE` before successful verification.

**[Phase-0 Target]** Require zero caller-output mutations on insufficient capacity, malformed input, unresolved decoding, rejected speculative hypotheses and failed verification. Exercise asymmetric output capacities and retry extraction against the same verified decoder.

### 4.3 Frozen `OCELOT_1.0` Linker Version Script & Exact Symbol Count

**[Ceiling / Model]** Freeze exactly **`28` exported C functions** under the `OCELOT_1.0` ELF version node.

| API family | Export count |
|---|---:|
| Version, diagnostics, ISA selection and configuration | `4` |
| Workspace sizing and alignment | `4` |
| Encoder construction, maintenance, merging and emission | `8` |
| Decoder lifecycle, reconciliation and extraction | `9` |
| Wire header and frame sizing | `3` |
| **Total** | **`28`** |

#### 4.3.1 Exact `cmake/ocelot.map`

Use `cmake/ocelot.map` as the canonical linker version script. Replace the preliminary `src/ocelot_version.map` location in the repository layout with this path. Maintain a single authoritative export manifest.

```text
OCELOT_1.0 {
    global:
        ocelot_api_version;
        ocelot_status_string;
        ocelot_active_isa;
        ocelot_config_init;

        ocelot_workspace_alignment;
        ocelot_encoder_workspace_bytes;
        ocelot_decoder_workspace_bytes;
        ocelot_pinsketch_workspace_bytes;

        ocelot_encoder_init;
        ocelot_encoder_reset;
        ocelot_encoder_ingest_batch;
        ocelot_encoder_add_key;
        ocelot_encoder_remove_key;
        ocelot_encoder_merge_partial;
        ocelot_encoder_emit_cells;
        ocelot_encoder_emit_packet0;

        ocelot_decoder_init;
        ocelot_decoder_reset;
        ocelot_decoder_ingest_local_batch;
        ocelot_decoder_ingest_remote_frame;
        ocelot_decoder_try_packet0;
        ocelot_decoder_step_peel;
        ocelot_decoder_try_s3_escape;
        ocelot_decoder_diff_counts;
        ocelot_decoder_extract_diff;

        ocelot_wire_header_encode;
        ocelot_wire_header_decode;
        ocelot_frame_bytes_bound;
    local:
        *;
};
```

The explicit global list prevents newly introduced helpers, experimental entry points and test interfaces from silently expanding the ABI. Prohibit wildcard global exports such as `ocelot_*`.

#### 4.3.2 CMake integration

Apply the visibility policy and native compilation restrictions to the shared-library target and every contributing C++ object library. Keep ISA-specific compilation flags scoped to their respective kernel targets.

```cmake
target_compile_definitions(ocelot_shared PRIVATE
    OCELOT_BUILDING
    OCELOT_DLL
)

set_target_properties(ocelot_shared PROPERTIES
    OUTPUT_NAME ocelot
    VERSION 1.0.0
    SOVERSION 1
    CXX_STANDARD 20
    CXX_STANDARD_REQUIRED YES
    CXX_EXTENSIONS NO
    CXX_VISIBILITY_PRESET hidden
    VISIBILITY_INLINES_HIDDEN YES
    INTERPROCEDURAL_OPTIMIZATION FALSE
)

if(CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(ocelot_shared PRIVATE
        -fno-exceptions
        -fno-rtti
        -fno-lto
        -fvisibility=hidden
        -fvisibility-inlines-hidden
    )

    target_link_options(ocelot_shared PRIVATE -fno-lto)
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    set(OCELOT_VERSION_SCRIPT
        "${CMAKE_CURRENT_SOURCE_DIR}/cmake/ocelot.map")

    target_link_options(ocelot_shared PRIVATE
        "LINKER:--version-script=${OCELOT_VERSION_SCRIPT}"
        "LINKER:--no-undefined-version"
        "LINKER:-z,defs"
    )

    set_property(TARGET ocelot_shared APPEND PROPERTY
        LINK_DEPENDS "${OCELOT_VERSION_SCRIPT}")
endif()
```

Compile the public wrapper translation unit with `OCELOT_BUILDING` wherever it enters the shared library. Define `OCELOT_STATIC` for static-library consumers. Keep test-hook implementations out of release object libraries.

Non-ELF platforms must enforce the same public function set using their corresponding export mechanisms.

#### 4.3.3 Mandatory linked-binary ABI audit

Use `scripts/audit_isa.py` as the canonical release auditor. Any `tests/audit_isa.py` compatibility entry point forwards to the same implementation.

```bash
python3 -B scripts/audit_isa.py --hooks-off --require-shared --check-linked-elfs
```

The auditor must inspect actual linked release artifacts, including the unstripped shared-library build used to establish symbol provenance.

**[Phase-0 Target]** Require every condition below for release qualification.

| Audit | Required result |
|---|---|
| Public C declarations | Exactly `28` unique function declarations |
| Version-script globals | Exactly `28` explicit names |
| Defined public dynamic functions | Exactly `28` |
| Default symbol versions | All `28` resolve as `@@OCELOT_1.0` |
| Header, map and linked-symbol set differences | `0` |
| Public C++ mangled symbol leaks | `0` |
| Unexpected public data, weak or indirect-function exports | `0` |
| Unversioned public API aliases | `0` |
| Release test-hook definitions | `0` |
| Unsupported ISA leakage into baseline code | `0` |
| Auditor exit status | `0` |

Inspect `.dynsym`, `.gnu.version` and `.gnu.version_d` using `readelf` or equivalent ELF parsing. Count defined public functions separately from undefined imports, the null symbol and any absolute version-node metadata.

Reject unexpected exports even when the expected function count remains unchanged. Inspect the full pre-strip symbol table and contributing object files for test hooks so the `local: *;` rule cannot conceal a release-build configuration error.

Compile a strict C99 consumer that references every declared function. Link it against the staged shared library and verify configuration layout, selected backend, workspace alignment, status values, wire golden vectors and directional extraction.

**[Measured]** The declaration set passed local strict-C99 and C++20 compilation checks with GCC `13.3` and Clang `18.1`. The public layout checks also passed Clang cross-target compilation for `i686`, `AArch64`, `wasm32` and Windows `x86-64`. An incompatible `-fshort-enums` build failed the intended header width check.

**[Measured]** A local C99 consumer produced exactly `28` matching function references. Clang/LLD stub-library links using the frozen version script produced exactly `28` default-versioned dynamic functions on `x86-64`, `i686`, `AArch64` and big-endian `PowerPC64`. Deliberately introduced C++ and test-hook probe symbols remained absent from the dynamic export surface. A missing version-script definition correctly failed linking.

These declaration and linker probes establish the proposed ABI's internal consistency. Production allocation behavior, hook exclusion, dispatch isolation and linked-library correctness remain mandatory implementation gates.

**Freeze rule.** Preserve all existing function signatures, numeric status assignments, configuration layouts, profile values, feature bits and symbol versions throughout the `OCELOT_1.0` lifetime. Any incompatible change requires a separately reviewed ABI version and explicit compatibility strategy.

## 5. Microarchitecture: L1D-Windowed Radix-Slab RIBLT Builder & Streaming Decoder

### 5.1 Root-Cause Bottleneck of Existing `RIBLT` Implementations

**[Measured]** Yang, Gilad and Alizadeh report **`294 ms`** for single-threaded construction with eight-byte identifiers at $`N=10^6`$ and $`d=1,000`$ on an Intel Xeon E5-2697 v4 in *Practical Rateless Set Reconciliation*, SIGCOMM 2024, §5.2.

**[Ceiling / Model]** At the representative operating point $`m=1,350`$, the ideal inclusion law from §2.2 gives

```math
\begin{aligned}
\mu_m
&=\sum_{k=0}^{m-1}\frac{2}{k+2}
=2(H_{m+1}-1),\\
\mu_{1350}&\approx13.572372,\\
\mathbb E[U(N,m)]&=N\mu_m
\approx13,572,372.
\end{aligned}
```

The published construction time therefore corresponds to approximately `294 ns/key` or **`21.66 ns/cell update`**, including initialization, scheduling, sampling and accumulation.

Three implementation costs explain why this relatively modest arithmetic workload deserves a different traversal order.

| Bottleneck | Existing implementation | Microarchitectural consequence |
|---|---|---|
| Global event ordering | Go `yangl1996/riblt`, `encoder.go` `mappingHeap` and `fixHead`. Heap-based Rust ports use equivalent priority ordering. | Each cursor advancement can require a dependent sequence of child comparisons, record movements and source-index lookups. |
| Scalar floating-point sampling | Go `mapping.go` uses `math.Sqrt` and `math.Ceil`. Rust `samWighton/rateless_iblt` uses the corresponding `f64::sqrt` mapping. | Conversion, square root, division and rounding extend the dependency chain between successive hits of the same identifier. |
| Repeated source traversal | The audited Rust `samWighton/rateless_iblt` extension path clones and re-iterates its input iterator. | Incremental extension can revisit identifiers whose pending hits lie beyond the requested range. |

The direct Rust heap translation `Intersubjective/riblt-rust` provides a separate heap-based comparison. Benchmark the actual scheduling path of each pinned implementation and attribute heap operations only where they occur.

**[Ceiling / Model]** An $`O(N)`$ binary heap containing one million `16 B` mapping records occupies `16 MB` before accounting for source keys, checksums and PRNG states. Its maximum depth is approximately `20` levels. Upper levels typically remain cached, while deeper levels and indirect source-state accesses compete for L2, L3 and DRAM capacity.

A dependent access that reaches DRAM can expose approximately `60–100 ns` of latency. Charging that penalty to every incidence would predict `814–1,357 ms`, exceeding the published result. Cache hits, early sift termination and overlapping memory operations matter. Hardware counters must establish the actual stall distribution.

The fundamental opportunity is that **cell updates commute**. The encoder needs every contribution to a requested cell before publishing it. It has no mathematical requirement to globally sort every intermediate hit across all identifiers.

**[Phase-0 Target]** Replace global event ordering with destination-local accumulation, SIMD cursor advancement and sequential redistribution. Require **zero binary-heap sift-downs and zero dynamic allocations** throughout construction and extension.

### 5.2 L1D-Windowed (`512`-Cell) Heap-Free Radix-Slab Builder

#### 5.2.1 Internal accumulator layout

Retain the complete checksum throughout construction, as required by §2.1.4. Use widened signed counts internally and narrow to the frozen `int32_t` representation only after range validation.

**[Ceiling / Model]** The following native layouts define the accumulator strides.

```cpp
struct alignas(8) CompactCell {
    uint64_t key_xor;
    uint64_t hash_xor;
    int64_t  count;
};

struct alignas(32) AuthCell {
    uint64_t key_xor;
    uint64_t hash_xor_lo;
    uint64_t hash_xor_hi;
    int64_t  count;
};

static_assert(sizeof(CompactCell) == 24);
static_assert(sizeof(AuthCell) == 32);
```

The compact layout packs the three naturally aligned words without padding. An alternative `alignas(32)` compact layout adds a reserved eight-byte word to eliminate cache-line splits.

| `[Ceiling / Model]` Representation | Native stride | `512` cells | Cells crossing a `64 B` cache line | Serialized stride |
|---|---:|---:|---:|---:|
| Compact, tightly packed | `24 B` | `12,288 B` = `12 KiB` | `25%` | `16 B` |
| Compact, padded and aligned | `32 B` | `16,384 B` = `16 KiB` | `0%` | `16 B` |
| Authentication, aligned | `32 B` | `16,384 B` = `16 KiB` | `0%` | `24 B` |

**Decision — implement both compact accumulator strides.** Start with `24 B` for compact construction and benchmark the aligned alternative under identical input ordering. Keep the authentication accumulator at `32 B`.

Serialization projects the compact checksum to its low `32` bits and the authentication checksum to its low `96` bits. The full-width `cell[0]` checksum remains available for the immutable snapshot anchor.

#### 5.2.2 Exact hot working set

**[Ceiling / Model]** Reserve the following per-worker scratch region in addition to the active accumulator window.

| Component | Reserved bytes |
|---|---:|
| Active cursor tile, `64` records at maximum `40 B` stride | `2,560` |
| Near-ring tails, far-bucket tags and tails, detached drain lists | `2,560` |
| Integer inverse-square-root predictor table | `1,536` |
| Optional `32`-word `PinSketch` accumulator | `256` |
| Session constants, anchors, scalar tails, counters and temporary storage | `1,280` |
| **Total scratch** | **`8,192`** |

The fixed hot working set consequently occupies **`20 KiB` compact** or **`24 KiB` aligned/authentication**.

| `[Ceiling / Model]` Architecture | Representative L1D capacity | `20 KiB` footprint | `24 KiB` footprint | Remaining capacity at `24 KiB` |
|---|---:|---:|---:|---:|
| AMD Zen 5 | `48 KiB` | `41.7%` | `50.0%` | `24 KiB` |
| Apple Silicon | `64–128 KiB` | `15.6–31.3%` | `18.8–37.5%` | `40–104 KiB` |
| ARMv8 | `32–64 KiB` | `31.3–62.5%` | `37.5–75.0%` | `8–40 KiB` |

These figures describe the intended resident working set. Streaming source records, bucket-tail writes, stack traffic and cache-set conflicts consume additional capacity. Measure L1D replacement rates on each backend.

#### 5.2.3 Contiguous cursor slabs

Store one pending incidence per nonexhausted key. Carry the full checksum with the cursor so later windows require neither indirect source-key fetches nor repeated SipHash evaluations.

**[Ceiling / Model]** Use the following cursor records.

```cpp
struct alignas(8) CompactCursor {
    uint64_t key;
    uint64_t hash;
    uint64_t state;
    uint32_t next_cell;
    uint32_t member_id;
};

struct alignas(8) AuthCursor {
    uint64_t key;
    uint64_t hash_lo;
    uint64_t hash_hi;
    uint64_t state;
    uint32_t next_cell;
    uint32_t member_id;
};

static_assert(sizeof(CompactCursor) == 32);
static_assert(sizeof(AuthCursor) == 40);
```

`state` is the SplitMix64 state **after generating the saved pending hit**. The initial pending hit is cell zero with the unadvanced sampler seed. `member_id` identifies the stable membership entry used by optional live maintenance.

Partition the caller-owned cursor region into contiguous pages containing `64` records each. A separate page directory contains four `uint32_t` fields per page.

| Field | Purpose |
|---|---|
| `next` | Next page in the circular bucket list |
| `prev` | Previous page for constant-time unlinking |
| `owner` | Bucket identifier |
| `used` | Number of occupied records |

Each bucket stores its tail page index. The head follows the tail through `next`. A partially occupied page may occur only at the tail of a bucket.

Drain complete pages into the active cursor tile, release their page indices to the arena's internal free list and append surviving records to their destination buckets. Recycle fixed-capacity pages without invoking an allocator.

This layout preserves sequential access within each page, amortizes linked-list traversal across complete cursor batches and permits constant-time removal from a materialized live sketch.

#### 5.2.4 Active window and geometric far-bucket ring

**[Ceiling / Model]** Let $`W=512`$, let $`t`$ denote the current absolute window number and define

```math
\begin{aligned}
w_{\mathrm{base}}&=512t,\\
J&=2^{32}-2,\\
\mathcal W_t&=
[w_{\mathrm{base}},
\min(w_{\mathrm{base}}+512,J+1)).
\end{aligned}
```

The near ring contains `512` accumulator slots and `512` pending-list tails. A valid hit $`j`$ inside the active window uses

```math
\operatorname{slot}(j)=j\mathbin{\&}511.
```

When constructing an entire window, consume all hits of each active cursor directly in registers until its next destination leaves the window. The near pending lists handle requested prefixes that terminate partway through a window.

Future hits enter geometrically spaced radix buckets.

| `[Ceiling / Model]` Tier | Offset from current `w_base` at insertion | Width |
|---:|---|---:|
| Near | `+0..+511` | `512` |
| `0` | `+512..+1,023` | `512` |
| `1` | `+1,024..+2,047` | `1,024` |
| `2` | `+2,048..+4,095` | `2,048` |
| `3` | `+4,096..+8,191` | `4,096` |
| $`b`$ | $`[512\cdot2^b,512\cdot2^{b+1})`$ | $`512\cdot2^b`$ |
| `22` | `+2,147,483,648` through the remaining valid domain | At most $`2^{31}`$ |

Clip every interval to the maximum legal absolute index. Reserve `0xFFFFFFFF` exclusively for exhausted cursors.

**Exact ring implementation.** For a pending hit in a future window, compute

```math
\begin{aligned}
q&=\left\lfloor j/512\right\rfloor,\\
\delta&=q-t,\qquad \delta\gt0,\\
b&=\lfloor\log_2\delta\rfloor,\\
a&=\left\lfloor q/2^b\right\rfloor,\\
r&=a\mathbin{\&}1.
\end{aligned}
```

Each of the `23` far tiers owns two physical bucket slots, indexed by $`r`$, with the absolute block tag $`a`$ stored alongside the tail.

The two-slot construction follows from

```math
2^b\le q-t\lt2^{b+1}
\implies
a\in
\left\{
\left\lfloor t/2^b\right\rfloor+1,
\left\lfloor t/2^b\right\rfloor+2
\right\}.
```

At window $`t=a2^b`$, detach the corresponding tagged list before accepting new insertions. Every record in that list is now due or belongs to a strictly lower tier. Reclassify it exactly once during that drain.

This avoids scanning all outstanding cursors whenever the window advances. Empty intervals can be skipped directly to the next tagged block boundary while emitting canonical zero cells.

```text
begin_window(t, requested_end):
    determine the valid exclusive window end
    detach all far lists whose absolute block begins at t

    for each detached page:
        load its records into the cursor tile
        recycle the source page
        process independent cursor batches

    drain any near lists covered by the newly requested range
    commit only the newly completed accumulator slots

process_cursor(cursor, limit):
    while cursor.next_cell is below limit:
        accumulate key, full checksum and count
        advance using the exact Section 2.2 sampler

    if cursor is exhausted:
        retire its pending record
    else if cursor remains inside the active window:
        append to its exact near slot
    else:
        append to its tagged far bucket
```

All endpoint arithmetic uses widened unsigned intermediates. Reclassification never invokes the PRNG.

**[Measured]** A local reference implementation of this ring matched direct sequential incidence generation, including saved PRNG states, over `55,373` hits for `4,096` initial states through cell prefix `1,350`. A separate boundary run matched `2,849` hits for `64` initial states through the complete legal index domain. Both runs checked single-pass and partitioned generation.

The §2.2.6 golden seed provides a useful partial-window regression vector.

```text
Initial state                 0xb53940f821c3ad6b
Hits below prefix 1350        0, 2, 9, 13, 37, 452, 515, 1053
Pending hit                   1392
Active window base            1024
Near slot                     368
Saved PRNG state              0xa6f50ec41c178e13
Following hit                 1482
```

Resumption must consume `1392` before requesting another PRNG word.

#### 5.2.5 Exact arena capacity and peak RAM

**[Ceiling / Model]** The directory reserves space for `512` near lists, `46` far lists, `23` simultaneously detached far lists and one detached near list. This gives a conservative maximum of `582` independently occupied lists.

With dense pages and a single partial tail per list, reserve

```math
\begin{aligned}
R(x)&=64\left\lceil x/64\right\rceil,\\
L(N)&=\left\lceil N/64\right\rceil+582.
\end{aligned}
```

Let $`s`$ denote the internal accumulator stride and $`c`$ the cursor stride. For a retained prefix of $`m`$ cells, the exact reserved cold-builder arena is

```math
\begin{aligned}
A_{\mathrm{cold}}(N,m;s,c)
={}&8192+512s+R(ms)\\
&+R(16L(N))+64cL(N).
\end{aligned}
```

The live builder adds one direct `uint32_t` cursor locator per membership entry.

```math
A_{\mathrm{live}}=A_{\mathrm{cold}}+R(4N).
```

**[Ceiling / Model] Exact reserved peak bytes, `1T`, $`m=1,350`$.**

| Keys | Profile | Cursor pages | Cold arena | Live arena | Cold arena + input keys + one ordinary frame |
|---:|---|---:|---:|---:|---:|
| `1,000,000` | `COMPACT_16B` | `16,207` | `33,504,192` | `37,504,192` | `41,525,896` |
| `1,000,000` | `AUTH_24B` | `16,207` | `41,817,024` | `45,817,024` | `49,849,528` |
| `10,000,000` | `COMPACT_16B` | `156,832` | `323,754,176` | `363,754,176` | `403,775,880` |
| `10,000,000` | `AUTH_24B` | `156,832` | `404,067,008` | `444,067,008` | `484,099,512` |

The table uses $`(s,c)=(24,32)`$ for compact mode and $`(32,40)`$ for authentication mode. The final column includes the original `8N` input bytes and the §2.1 ordinary frame of `96 + wm + 8` bytes. The caller's existing membership database, transport buffers beyond that frame and operating-system bookkeeping are separate.

The page reserve is a worst-case capacity guarantee. Initialize unused page indices lazily to avoid clearing the entire reserve during short builds.

**[Phase-0 Target]** Perform checked workspace sizing before touching caller storage. Reject insufficient capacity, invalid alignment, arithmetic overflow and unsupported snapshot cardinalities without partial mutation. Instrument both reserved bytes and actual high-water usage.

### 5.3 SIMD Geometric Skip Stepping & End-to-End Cycle Budget

#### 5.3.1 Vectorize independent cursors

The sampler generates position-dependent skips governed by the telescoping law in §2.2. Each cursor has a serial dependency between successive hits. Different cursors advance independently.

**[Ceiling / Model]** The first window captures most of the primary workload.

| Prefix | Expected cumulative hits/key | Fraction of the `1,350`-cell workload |
|---:|---:|---:|
| `8` | `3.65794` | `26.95%` |
| `512` | `11.63693` | `85.74%` |
| `1,024` | `13.02030` | `95.93%` |
| `1,350` | `13.57237` | `100%` |

Consequently, approximately **`11.64 million`** updates can execute inside the first accumulator window before most cursors require their first external checkpoint.

| Stage | AVX-512 | AVX2 | ARM64 NEON | WASM SIMD128 |
|---|---|---|---|---|
| SipHash-2-4 batching | `8` keys | `4` keys | `4` keys in two vectors | `4` keys in two vectors |
| SplitMix64 stepping | `8` cursors | `4` cursors | `4` logical cursors | `4` logical cursors |
| Integer skip prediction | Masked vector arithmetic | Vector arithmetic and lane masks | Paired integer vectors | Paired integer vectors |
| Exact exceptional-lane correction | Widened scalar or limb arithmetic | Widened scalar or limb arithmetic | `MUL`/`UMULH` or limbs | Explicit partial products |
| $`\mathrm{GF}(2^{64})`$ accumulation | `VPCLMULQDQ` when available | Separately dispatched carry-less multiplication | `PMULL` when available | Portable polynomial arithmetic |
| Destination mutation | Conflict-safe scalar L1D updates | Scalar L1D updates | Scalar L1D updates | Scalar L1D updates |

These widths describe independent identifiers in a logical batch. A `128`-bit vector contains two `uint64_t` lanes. Baseline AVX2, NEON and WASM implementations must synthesize unavailable multiplication or shift operations using supported instructions.

Interleave independent batches to hide multiplication latency. Refill inactive lanes from the current cursor tile and preserve the complete pending state of every departing lane.

**Avoid ordinary vector scatter for accumulating cells.** Multiple lanes frequently select the same destination. An unchecked gather-XOR-scatter sequence can silently discard contributions.

Use scalar read-modify-write operations for irregular destinations and register-local accumulators for the hottest cells. Reduce these private accumulators into the window before publication.

**[Ceiling / Model]** Cells zero, one and two receive respectively $`N`$, $`2N/3`$ and $`N/2`$ expected contributions. Together they represent approximately `15.96%` of the primary workload. Register accumulation removes much of the most contentious destination traffic.

#### 5.3.2 Branchless integer skip prediction with exact certification

The normative widened division and integer square root in §2.2 remain the correctness oracle. The optimized common path uses a small integer interpolation table and certifies its proposed successor using the original quadratic inequality.

**[Ceiling / Model]** For a nonzero draw, define

```math
\begin{aligned}
W_u&=2^{64}-u,\\
h&=\left\lfloor W_u/2^{32}\right\rfloor,\\
P(i)&=(i+1)(i+2),\\
V_i&=P(i)2^{32}.
\end{aligned}
```

For $`h\ne0`$, normalize the high word using an even leading-zero shift.

```math
\begin{aligned}
e&=2\left\lfloor
\operatorname{clz}_{32}(h)/2
\right\rfloor,\\
z&=h2^e,\\
k&=\left\lfloor z/2^{24}\right\rfloor,\\
r&=z-k2^{24}.
\end{aligned}
```

Here $`64\le k\le255`$. Precompute the integer endpoints

```math
G_k=
\left\lceil\sqrt{\frac{2^{56}}{k}}\right\rceil,
\qquad 64\le k\le256.
```

Store each pair $`(G_k,G_k-G_{k+1})`$ as two `uint32_t` words. The `192` interpolation segments occupy exactly `1,536 B`.

Compute a Q24 predictor and apply one masked downward correction.

```math
\begin{aligned}
g&=G_k-
\left\lfloor
\frac{(G_k-G_{k+1})r}{2^{24}}
\right\rfloor,\\
c&=
\left\lfloor
\frac{(2i+3)g2^{e/2}-2^{24}}{2^{25}}
\right\rfloor,\\
j&=c-\mathbf{1}\{hc(c+1)\gt V_i\}.
\end{aligned}
```

Restrict this fast path to $`i\le65,533`$ and $`i\lt c\le65,534`$. Mask invalid lanes before evaluating the bounded products.

The following inexpensive certificate proves that the predicted successor satisfies the exact §2.2 bracket.

```math
\boxed{
j\gt i,\qquad
(h+1)j(j+1)\le V_i
\lt h(j+1)(j+2)
}
```

Indeed,

```math
h2^{32}\le W_u\lt(h+1)2^{32}.
```

The certificate therefore implies

```math
W_u j(j+1)
\le P(i)2^{64}
\lt W_u(j+1)(j+2).
```

Under the fast-path bounds, both consecutive-index products fit in `32` bits and the certificate products fit in `64` bits. Implement the left product as $`hL+L`$, where $`L=j(j+1)`$, to handle the maximum high word safely.

The interpolation quality affects throughput only. An uncertified prediction, zero high word or out-of-range index transfers to the exact widened-integer routine using the **same original draw**. Preserve the special zero-draw and exhaustion rules from §2.2.

No floating-point instruction participates in prediction, correction or certification.

**[Measured]** A local arithmetic reference check used the §2.2.6 mapping key and identifiers `0..999999`, advancing every cursor through the `1,350`-cell prefix.

| Reference-check result | Value |
|---|---:|
| Total sampled transitions | `13,573,211` |
| Certified integer predictions | `13,567,426` |
| Exact fallback transitions | `5,785` |
| Fallback fraction | `0.04262%` |
| Certified results differing from the widened oracle | **`0`** |

An additional `138,649` boundary-directed cases exercised interpolation endpoints, quadratic thresholds and large indices without a certified mismatch. These checks establish arithmetic behavior for the tested inputs. Native SIMD throughput and cross-ISA qualification remain Phase-0 work.

#### 5.3.3 Batched field arithmetic

Compute the cubic syndrome alongside key initialization using the §2.1 polynomial basis.

```math
\begin{aligned}
q&=x^2,\\
S_3&\gets S_3\oplus xq.
\end{aligned}
```

For optional Packet-0 `PinSketch`, reuse the square and advance the odd-power sequence.

```math
\begin{aligned}
p_0&=x,\\
p_{r+1}&=p_rq,\\
S_{2r+1}&\gets S_{2r+1}\oplus p_r,
\qquad 0\le r\le31.
\end{aligned}
```

Process independent keys in parallel and accumulate lane-local syndrome words. XOR-reduce them at the end of a batch or worker slice.

**[Ceiling / Model]** The straightforward capacity-32 recurrence costs one field square and `31` field multiplications per identifier. The mandatory cubic path already accounts for the square and first multiplication. Enabling the complete sketch adds `30` field multiplications per key, plus the additional syndrome XORs.

Hardware carry-less multiplication, specialized squaring and interleaved reductions should be benchmarked separately from the portable implementation. Keep every backend bit-identical under reduction word `0x1B`.

#### 5.3.4 Single-threaded construction budget

**[Phase-0 Target]** On the Zen 5 Threadripper 9980X, require median cold construction of the ordinary compact profile in **$`\le100\,\mathrm{ms}`$** at $`N=10^6`$, $`d=1,000`$ and $`m=1,350`$. Pursue **`15–22 ms`** as the stretch objective.

**[Ceiling / Model]** Use the effective frequency range `4.5–5.0 GHz` from §2.4. Charge three domain-separated keyed evaluations per identifier.

| Per-key operation | Instruction or work basis | Budget, cycles/key |
|---|---|---:|
| Mapping seed, cell digest and independent guard | Three compact SipHash-2-4 evaluations, approximately `357` vector operations per eight keys under the §2.4 model | `15` |
| Mandatory $`S_3`$ | Field square, multiplication, reduction and XOR | `5` |
| Input and cursor movement | Key loads, page drains, checkpoint stores, redistribution and page metadata | `40` |
| Remaining setup and publication | Session setup, initialization, final reductions, projection and serialization | `4` |
| **Total per key** | | **`64`** |

| Per-incidence operation | Instruction or work basis | Budget, cycles/update |
|---|---|---:|
| SplitMix64 transition | One addition, three shifts, three XORs and two low-word multiplications per vector | `2` |
| Integer successor | Normalization, table lookup, interpolation, correction and exact certificate | `10` |
| L1D accumulation | Key/checksum XOR, signed count update and conflict-safe addressing | `5` |
| SIMD scheduling | Lane masks, refill, extraction and boundary classification | `5` |
| Exceptional work | Exact fallback, partial batches and residual branch costs | `2` |
| **Total per update** | | **`24`** |

These are engineering allocations for a prospective implementation. They include explicit allowances for dependencies and memory scheduling beyond ideal vector instruction throughput.

Let $`c_k`$ denote cycles per input key, $`c_u`$ cycles per incidence and $`f`$ the effective frequency in GHz. At one million keys,

```math
\begin{aligned}
T_{\mathrm{build,ms}}
&=\frac{c_k+\mu_m c_u}{f},\\
&=\frac{64+13.572372\cdot24}{f},\\
&=\frac{389.737}{f}.
\end{aligned}
```

| `[Ceiling / Model]` Effective clock | Total cycles | Modeled cold build | Remaining budget to `100 ms` |
|---|---:|---:|---:|
| `4.5 GHz` | `389.74 M` | `86.61 ms` | `13.39 ms` |
| `5.0 GHz` | `389.74 M` | `77.95 ms` | `22.05 ms` |

The ordinary build includes the sampler seed, independent snapshot guard, full cell digest, mandatory cubic syndrome, retained checkpoints and serialization. Use validated unique inputs under the §2.3 contract. Charge any required input validation in the corresponding application benchmark.

Authentication mode increases the modeled keyed-evaluation cost to $`5+7.5+7.5=20`$ cycles/key and increases cursor traffic. The optional full `PinSketch` recurrence requires its own end-to-end timing row.

**Stretch-budget sensitivity.** Assume sufficiently efficient cursor movement and overlap to reduce the per-key component to `32` cycles. The remaining incidence budget becomes

```math
c_u\le
\frac{T_{\mathrm{target,ms}}f-32}{13.572372}.
```

| `[Phase-0 Target]` Cold latency | `4.5 GHz` available cycles/update | `5.0 GHz` available cycles/update |
|---|---:|---:|
| `22 ms` | `4.94` | `5.75` |
| `15 ms` | `2.62` | `3.17` |

Reaching this stretch range requires aggressive overlap of independent cursor batches, register accumulation of hot cells, high SIMD occupancy and exceptionally efficient checkpoint traffic. The lower endpoint is particularly demanding for scalar destination updates.

**[Ceiling / Model]** Saving one cycle per incidence saves `2.71–3.02 ms` at the primary operating point. This corroborates §2.4's decision to prioritize the sampler and accumulation loop.

**[Phase-0 Target]** Report retired instructions, effective clock, cycles/key, cycles/update, SIMD occupancy, predictor fallback rate, branch misses, L1D replacements, LLC misses and memory-controller traffic. Require the independent `≥5×` coded-cell-throughput gate against each matched Go and Rust reference. The historical Xeon measurement supplies context for that comparison.

### 5.4 Dual-Mode Live Incremental Insert/Delete Maintenance

#### 5.4.1 Bulk cold streaming build

Initialize the encoder from a validated snapshot, derive the session subkeys and scan identifiers in contiguous batches.

For each key:

1. Compute its mapping seed, full cell checksum and independent verification digest.
2. XOR its verification digest and algebraic contributions into the worker-local accumulators.
3. Incorporate its universal cell-zero contribution.
4. Generate subsequent incidences inside the requested window.
5. Save the first unconsumed hit and associated PRNG state in the appropriate bucket.

Produce only requested cells. A Packet-0 build can stop after its initial eight cells while retaining every pending cursor needed for escalation.

**[Ceiling / Model]** The expected number of new incidences when extending an existing prefix from $`p`$ to $`m`$ is

```math
\mathbb E[U_{\mathrm{extend}}]
=
2N(H_{m+1}-H_{p+1}).
```

Previously completed cells and algebraic accumulators remain intact.

#### 5.4.2 Live materialized-prefix updates

Expose `ocelot_encoder_add_key` and `ocelot_encoder_remove_key` over a mutable encoder with a materialized prefix $`[0,p)`$.

Let $`\sigma=+1`$ for insertion and $`\sigma=-1`$ for removal. For each incidence of $`x`$ below the prefix boundary, apply

```math
\begin{aligned}
X_i&\gets X_i\oplus x,\\
C_i&\gets C_i\oplus H(x),\\
N_i&\gets N_i+\sigma.
\end{aligned}
```

Apply the global updates exactly once per membership change.

```math
\begin{aligned}
G_V&\gets G_V\oplus V(x),\\
S_3&\gets S_3\oplus x^3,\\
S_{2r+1}&\gets S_{2r+1}\oplus x^{2r+1}
\quad\text{when PinSketch is enabled}.
\end{aligned}
```

The XOR accumulators use identical operations for insertion and removal. Only signed counts and membership ownership distinguish their directions.

| Operation | `[Ceiling / Model]` Expected work |
|---|---|
| Update materialized RIBLT prefix | $`2(H_{p+1}-1)=O(\log p)`$ cell incidences |
| Update full snapshot guard | $`O(1)`$ |
| Update mandatory cubic syndrome | $`O(1)`$ |
| Update fixed-capacity `PinSketch` | $`O(32)=O(1)`$ with respect to $`N`$ and $`p`$ |
| Insert or unlink saved cursor | $`O(1)`$ using the direct locator and page directory |

The incidence bound is an expectation under the ideal mapping law. An individual identifier can hit every cell in a finite prefix.

For insertion, retain the first pending hit at or beyond $`p`$. For removal, regenerate the key's existing prefix incidences, locate its saved cursor through `member_id`, fill the vacated record with the bucket's last occupied cursor and update the moved cursor's locator. Recycle any emptied page. Exhausted keys retain a membership entry with an invalid cursor locator.

Preflight duplicate insertion, absent-key removal, snapshot cardinality, locator validity and workspace capacity before mutation. The caller-owned membership index supplies stable identifiers and trusted set semantics.

#### 5.4.3 Lazy extension and snapshot ownership

When a caller requests additional cells, resume the existing near and far queues. Do not rescan all identifiers or recompute their keyed digests.

A materialized prefix belongs to one session, profile and snapshot generation. Once a reconciliation starts transmitting frames, freeze that generation. Concurrent application writes require a separate mutable generation or caller-managed snapshot isolation.

Changing sampling or checksum keys requires reconstruction of the corresponding session-dependent state. The field syndromes remain reusable when the underlying set and field representation are unchanged.

**[Phase-0 Target]** Differentially compare cold reconstruction, arbitrary insert/delete sequences and lazy extension after every operation. Require identical serialized prefixes, anchors, syndromes and subsequent incidence sequences.

### 5.5 Lock-Free Multi-Threaded (`MT`) Scaling (`1T -> 8T -> 32T -> 63T`)

#### 5.5.1 Worker-local construction

Partition the input into contiguous disjoint slices.

```math
\mathcal K_t=
\left[
\left\lfloor\frac{tN}{T}\right\rfloor,
\left\lfloor\frac{(t+1)N}{T}\right\rfloor
\right),
\qquad 0\le t\lt T.
```

Each worker owns its entire construction state.

- Private accumulator window, cursor tile, radix pages and bucket directory.
- Private retained prefix.
- Private full snapshot guard and cubic syndrome.
- Private optional `PinSketch` accumulator.
- Separate cache-line-aligned counters and completion flags.

**[Phase-0 Target]** Require zero locks, zero contested atomic cell updates and zero false sharing on `64 B` cache lines. Use caller-managed worker execution, first-touch placement and release/acquire completion signaling at phase boundaries.

The construction kernel has no inter-worker dependency. Publication waits for all contributing slices to complete.

#### 5.5.2 Parallel homomorphic reduction

Assign disjoint ranges of output cells to reduction workers. For each destination, combine the corresponding records from all worker prefixes.

```math
\begin{aligned}
X_i&=\bigoplus_{t=0}^{T-1}X_{i,t},\\
C_i&=\bigoplus_{t=0}^{T-1}C_{i,t},\\
N_i&=\sum_{t=0}^{T-1}N_{i,t},\\
S_r&=\bigoplus_{t=0}^{T-1}S_{r,t},\\
G_V&=\bigoplus_{t=0}^{T-1}G_{V,t}.
\end{aligned}
```

Implement the reduction with SIMD XOR and widened integer addition. Validate counts before narrowing to the wire representation.

Partition output on multiples of eight cells. This gives `192 B` strips for compact accumulators and `256 B` strips for aligned accumulators, both exact multiples of a `64 B` cache line. Assign the final partial strip to one worker.

Reduce the global syndromes and snapshot guard through privately owned intermediate records. Use a single serialization owner or independently aligned output ranges.

**[Ceiling / Model]** Construction performs approximately $`N\mu_m/T`$ incidences per worker. Reduction performs $`(T-1)m`$ cell combinations across the entire job, with $`O(Tm)`$ aggregate work.

#### 5.5.3 Compute-bound and DRAM-bandwidth-bound regimes

The radix builder replaces sparse heap traffic with substantially more predictable cursor streams. The external cursor traffic still limits scaling once aggregate demand approaches available memory bandwidth.

**[Ceiling / Model]** Under ideal independent routing, the probability that an identifier has at least one incidence in $`[a,b)`$ is

```math
P_{\mathrm{active}}(a,b)
=
1-\frac{a(a+1)}{b(b+1)}.
```

For the primary operating point,

```math
\begin{aligned}
P_{\mathrm{active}}(512,1024)&\approx0.749756,\\
P_{\mathrm{active}}(1024,2048)&\approx0.749878.
\end{aligned}
```

The second probability includes records redistributed when the coarse block beginning at `1,024` becomes due, including pending hits beyond the requested prefix.

Accounting for the initial cursor write and subsequent page reads and rewrites gives the approximate compact logical traffic

```math
\begin{aligned}
D_{\mathrm{logical}}
&\approx8N+
32N\left[
1+2(0.749756+0.749878)
\right]\\
&\approx136\,\mathrm{MB}.
\end{aligned}
```

**[Measured]** The local million-key reference run produced `750,225` first-tier drains and `750,062` records in the next due block. Applying the cursor-transfer model to those counts gives `136,018,368 B` of logical key and cursor traffic, excluding page metadata.

Physical DRAM traffic depends on cache residency, write allocation, eviction, page initialization and NUMA placement. Measure it independently.

For effective per-worker frequency $`f_T`$, total compute cost $`C`$, physical DRAM bytes $`D_{\mathrm{DRAM}}(T)`$ and sustained socket bandwidth $`B_T`$, use the following lower-bound model with consistent units.

```math
T_{\mathrm{MT}}
\ge
\max\left(
\frac{C}{Tf_T},
\frac{D_{\mathrm{DRAM}}(T)}{B_T}
\right)
+
T_{\mathrm{reduce}}+
T_{\mathrm{sync}}.
```

**[Ceiling / Model]** Holding the §5.3 compute budget and effective clock at `4.5 GHz` gives the following ideal scaling envelope.

| Workers | Ideal compute time | Reduction cell combinations | Compact worker arenas | Bandwidth required if all `136 MB` reach DRAM |
|---:|---:|---:|---:|---:|
| `1T` | `86.608 ms` | `0` | `33,504,192 B` | `1.57 GB/s` |
| `8T` | `10.826 ms` | `9,450` | `42,297,856 B` | `12.56 GB/s` |
| `32T` | `2.707 ms` | `41,850` | `72,431,616 B` | `50.25 GB/s` |
| `63T` | `1.375 ms` | `83,700` | `111,392,064 B` | `98.93 GB/s` |

Worker arena totals include independently reserved radix-page capacity. The final shared output prefix and synchronization records require additional aligned storage.

**[Ceiling / Model]** At an illustrative sustained socket bandwidth of `120 GB/s`, transferring `136 MB` imposes a `1.13 ms` bandwidth floor. Increasing physical traffic to `204 MB` through write allocation and eviction raises the floor to `1.70 ms`, exceeding the modeled `63T` compute time.

The faster the single-threaded kernel becomes, the earlier bandwidth saturation occurs. A `20 ms` single-threaded build generating `136 MB` of DRAM traffic would reach the same illustrative bandwidth ceiling at approximately `18` workers.

**[Phase-0 Target]** Benchmark `1T`, one-CCD `8T`, distributed `32T` and full-socket `63T` construction on the quiet 9980X. Reserve the remaining physical core for orchestration and measurement. Record effective clocks, CCD placement, memory-controller traffic, per-worker incidence counts, reduction latency and synchronization overhead.

Publish both strong-scaling efficiency and throughput per byte transferred. Establish the actual compute-to-bandwidth crossover from measured results.

### 5.6 Zero-Alloc Streaming Peel Decoder

#### 5.6.1 Caller-owned state and singleton queue

The decoder retains the accepted prefix, provisional peeling state and pending incidences of recovered identifiers across frame arrivals.

**[Ceiling / Model]** For configured cell capacity $`M`$ and directional candidate capacity $`D`$, preallocate the following structures.

| Structure | Capacity or logical storage | Purpose |
|---|---:|---|
| Immutable received-minus-local cells | $`M`$ records | Transactional replay and independent verification |
| Mutable residual cells | $`M`$ records | Incremental peeling |
| Verification scratch | $`M`$ records | Candidate replay without damaging the accepted state |
| Singleton ring | $`4M`$ bytes | `uint32_t` cell indices |
| Pending bitmap | $`\lceil M/8\rceil`$ bytes | At most one queued entry per cell |
| Provisional recovered-key records | $`D`$ records | Key, direction, digest and pending sampler cursor |
| Candidate membership index | Caller-sized for $`D`$ keys | Duplicate rejection, including key zero |
| Algebraic scratch | Fixed configured capacity | Quadratic escape and optional Packet-0 solve |

At $`M=1,350`$, the singleton ring and bitmap require exactly `5,569 B` before alignment.

Use monotonic queue sequence counters or an explicit occupancy counter to distinguish full and empty states. Revalidate a cell when dequeuing because other successful peels may have invalidated its earlier singleton status.

#### 5.6.2 SIMD subtraction and signed peeling

Validate the complete incoming frame according to §2.1 before mutating decoder state. Check session identity, profile, snapshot anchors, flags, payload lengths, ordered range and workspace capacity.

Generate or retrieve the corresponding local prefix under identical session material. Subtract remote set $`A`$ and local set $`B`$ using SIMD over contiguous cell batches.

```math
\begin{aligned}
X_i&=X_i(A)\oplus X_i(B),\\
C_i&=C_i(A)\oplus C_i(B),\\
N_i&=N_i(A)-N_i(B).
\end{aligned}
```

Compare ordinary checksums at their transmitted widths. Retain the independent full-width anchor and snapshot guard separately.

Before testing new cells for purity, cancel the contributions of all previously peeled identifiers whose saved pending hits enter the new range.

A candidate cell must satisfy

```math
\begin{aligned}
N_i&\in\{-1,+1\},\\
x&=X_i,\\
C_i&=\operatorname{project}(H(x)).
\end{aligned}
```

Require the candidate's regenerated mapping to include the triggering cell. Confirm the proposed sign against trusted local membership and reject duplicate candidates.

| Signed residual count | Provisional direction |
|---:|---|
| `+1` | Remote-only, $`x\in A\setminus B`$ |
| `-1` | Local-only, $`x\in B\setminus A`$ |
| `0` | Potentially empty or a mixed-sign residual |
| Other | Continue peeling or await additional incidences |

For an accepted provisional candidate with sign $`\sigma`$, regenerate its incidence sequence and remove its contribution from every affected received cell.

```math
\begin{aligned}
X_i&\gets X_i\oplus x,\\
C_i&\gets C_i\oplus\operatorname{project}(H(x)),\\
N_i&\gets N_i-\sigma.
\end{aligned}
```

Update the residual cubic syndrome and optional odd-power syndromes exactly once per recovered identifier. Preserve its first unconsumed hit for future chunks.

```text
while singleton_ring is nonempty:
    pop an index and clear its pending bit
    reread the current residual cell

    reject stale or impure candidates
    validate direction and sampled incidence
    stage the recovered identifier privately

    for each incidence inside the accepted prefix:
        cancel its signed contribution
        enqueue a newly eligible cell if absent from the ring

    update residual syndromes
    retain the candidate's pending cursor
```

Local subtraction and bulk residual scans are SIMD-friendly. Irregular cancellation and queue mutation use conflict-safe scalar operations.

**[Ceiling / Model]** In the ordinary successful peeling path, the expected incidence work after local construction is

```math
O\left(m+2d(H_{m+1}-1)\right)
=
O(m+d\log m).
```

Track rollback, repeated verification and algebraic attempts separately. Repeated rescanning of an entire prefix can otherwise dominate highly fragmented streams.

#### 5.6.3 Automatic `+8 B` cubic escape on peel stall

The production protocol delivers $`S_3`$ in the first frame. Queue exhaustion triggers a local algebraic attempt using that existing trailer. No additional syndrome request or RTT is necessary.

Maintain

```math
\begin{aligned}
R_1&=X_0,\\
R_3&=S_3(A)\oplus S_3(B)
\oplus\bigoplus_{x\in P}x^3,
\end{aligned}
```

where $`P`$ is the provisionally peeled support.

Apply the following deterministic sequence when the ring becomes empty.

1. **Ordinary completion.** If all residual cells appear empty, attempt the complete §2.3 Verify-Then-Commit procedure.
2. **Eligibility.** For a possible two-key residual, require $`R_1\ne0`$ and residual anchor count in $`\{-2,0,+2\}`$.
3. **Quadratic construction.** Compute the candidate product and normalized Artin–Schreier coefficient.
4. **Root extraction.** Test trace solvability and recover two distinct roots.
5. **Directional classification.** Use trusted membership to determine their signs.
6. **Transactional verification.** Replay both candidates against immutable evidence and the existing provisional support.
7. **Continuation.** On failure, discard the speculative roots and retain the accepted prefix.

The required field equations are

```math
\begin{aligned}
ab&=\frac{R_3\oplus R_1^3}{R_1},\\
c&=\frac{R_3\oplus R_1^3}{R_1^3},\\
y^2\oplus y&=c,\\
a&=R_1y,\\
b&=a\oplus R_1.
\end{aligned}
```

A zero signed count remains eligible for an opposite-direction pair. A zero root remains a valid identifier. When $`R_1=0`$, skip division and request further cells if ordinary completion fails.

**[Phase-0 Target]** Invoke the cubic escape automatically at most once per accepted prefix. Preserve the §2.3 verification-exposure bound and never infer residual cardinality solely from queue exhaustion.

#### 5.6.4 Seamless continuation and transactional recovery

For an accepted prefix of length $`p`$ followed by a valid continuation ending at $`m`$, maintain the invariant

```math
R_i=
\operatorname{cell}_i(A)
-
\operatorname{cell}_i(B)
-
\sum_{x\in P}\sigma_x
\operatorname{cell}_i(\{x\}),
\qquad 0\le i\lt m,
```

where subtraction denotes XOR of key and checksum fields together with signed count subtraction.

Use the saved cursors of provisional keys to cancel their contributions only in the newly admitted range $`[p,m)`$. Preserve unchanged residual cells, queue membership and previous sampler state.

If a speculative quadratic or Packet-0 solution fails, discard its private scratch. If an ordinary completion exposes an inconsistent provisional peel, restore the affected working state from immutable evidence and prioritize newly available singleton evidence on the next accepted prefix. Never use snapshot-guard bits to choose candidates.

**[Measured]** The compact false-singleton fixture from §2.3.4 supplies a concrete continuation regression.

| Accepted evidence | Reference behavior |
|---|---|
| Cell `0` only | Count `+1` and the truncated checksum suggest incorrect key `45373`. Full verification rejects it. |
| Additional cells `1..2` | Cell `2` identifies remote-only key `12246`. |
| After removing `12246` | Cell `1` identifies remote-only key `12247`. |
| After removing `12247` | Cell `0` identifies local-only key `45372`. |
| Final residual | All three supplied cells reduce to zero. |

A local reference replay confirmed this recovery sequence. Retain it as a mandatory streaming regression alongside the original false-peel rejection fixture.

For hybrid Packet-0, validate the duplicated $`S_1`$ and $`S_3`$ words before attempting the capacity-32 solve. Preserve the initial eight cells on failure and continue at absolute cell index `8`.

Every successful path must independently regenerate the complete candidate support, validate all accepted cells, check the full snapshot anchor, verify the residual syndromes, compare the snapshot guard in constant time and preflight both directional output capacities. Apply the authenticated snapshot commitment check when required by §2.3.

**[Phase-0 Target]** Require zero hot-path allocations, zero speculative caller-output mutation, zero duplicate recovered keys, zero cross-ISA discrepancies and zero silent reconciliation failures. The decoder must accept arbitrary valid frame partitions, resume without rebuilding the local snapshot and return an explicit unresolved or exhaustion status whenever complete verification remains impossible.

## 6. 7-ISA Kernel Architecture & Strict ISA Isolation (audit_isa.py)

### 6.1 Dispatch Architecture (OcelotKernelTable) & Runtime ISA Detection

**[Phase-0 Target]** Adopt Wirehair V3's per-translation-unit (TU) kernel isolation architecture. Compile each ISA backend independently, expose an immutable function-pointer table, and resolve the table once during encoder or decoder initialization.

Every backend implements the same frozen §2 arithmetic, digest construction, sampler transition and cell semantics. The selected ISA affects execution cost exclusively. It never enters the wire format, session derivation, serialized checkpoints or reconciliation decisions.

#### 6.1.1 Complete production kernel table

Place the internal dispatch contract in `src/ocelot_kernels.hpp`. Use standard-layout structures, fixed-width integers, pointers and `noexcept` function signatures. Keep SIMD types, intrinsic headers, inline implementations and ISA-specific constants inside their respective translation units.

**[Phase-0 Target]** The complete production table contains eight independently callable batch primitives.

```cpp
#include <stddef.h>
#include <stdint.h>
#include "ocelot.h"

namespace ocelot {

struct OcelotCellInput {
    const uint64_t* key_xor;
    const uint64_t* hash_lo;
    const uint64_t* hash_hi;   // nullptr for COMPACT_16B
    const int64_t*  count;
};

struct OcelotCellOutput {
    uint64_t* key_xor;
    uint64_t* hash_lo;
    uint64_t* hash_hi;         // nullptr for COMPACT_16B
    int64_t*  count;
};

struct OcelotKernelTable {
    const char*  name;
    ocelot_isa_t isa_id;

    // 1. SipHash-2-4-64
    void (*siphash24_64_batch)(
        uint64_t k0,
        uint64_t k1,
        const uint64_t* keys,
        uint64_t* hashes,
        size_t n) noexcept;

    // 2. SipHash-2-4-128 (SipHash-x-2-4)
    void (*siphash24_128_batch)(
        uint64_t k0,
        uint64_t k1,
        const uint64_t* keys,
        uint64_t* hashes_lo,
        uint64_t* hashes_hi,
        size_t n) noexcept;

    // 3. Pairwise GF(2^64) multiplication modulo 0x1B
    void (*gf64_mul_batch)(
        const uint64_t* a,
        const uint64_t* b,
        uint64_t* products,
        size_t n) noexcept;

    // 4. GF(2^64) cube and incremental S_3 accumulation
    void (*gf64_cube_xor_batch)(
        const uint64_t* keys,
        uint64_t* cubes,       // optional materialized cubes
        uint64_t* s3,
        size_t n) noexcept;

    // 5. PinSketch odd-syndrome accumulation
    void (*pinsketch_odd_xor_batch)(
        const uint64_t* keys,
        uint64_t* odd,
        uint32_t capacity,
        size_t n) noexcept;

    // 6. Cell subtraction and initial candidate extraction
    void (*cell_sub_scan_batch)(
        OcelotCellInput local,
        OcelotCellInput remote,
        OcelotCellOutput diff,
        uint64_t* candidate_masks,
        size_t n) noexcept;

    // 7. Candidate rescan after incremental cancellation
    void (*cell_scan_batch)(
        const int64_t* counts,
        uint64_t* candidate_masks,
        size_t n) noexcept;

    // 8. Advance independent geometric sampler cursors
    void (*skip_step_batch)(
        uint64_t* states,
        uint32_t* cells,
        size_t n) noexcept;
};

const OcelotKernelTable* select_ocelot_kernels(
    ocelot_isa_t isa_override) noexcept;

const OcelotKernelTable* get_ocelot_kernels_scalar() noexcept;
const OcelotKernelTable* get_ocelot_kernels_ssse3() noexcept;
const OcelotKernelTable* get_ocelot_kernels_avx2() noexcept;
const OcelotKernelTable* get_ocelot_kernels_avx512() noexcept;
const OcelotKernelTable* get_ocelot_kernels_neon_v80() noexcept;
const OcelotKernelTable* get_ocelot_kernels_neon_pmull() noexcept;
const OcelotKernelTable* get_ocelot_kernels_wasm() noexcept;

} // namespace ocelot
```

Each ISA TU owns its private helpers and a constant-initialized `OcelotKernelTable`. Its sole production entry point is the corresponding `get_ocelot_kernels_*()` getter. The baseline dispatcher references only compiled backends.

Follow Wirehair V3's isolation discipline throughout.

- No dynamically initialized kernel tables, function-local initialization guards or startup-time SIMD execution.
- No ISA-specific inline definitions in shared headers that could escape through weak symbols or COMDAT folding.
- No allocation, exceptions, mutable global dispatch state or feature detection inside a batch kernel.
- No cross-TU inlining of specialized instructions into baseline code.
- Every production slot has a real encoder, decoder or sketch call site. Private differential-test helpers remain outside the production table.

The §5 accumulator and cursor layouts remain unchanged. Small structure-of-arrays views expose contiguous fields to the kernels. Deinterleave native records or validated wire cells into reusable caller-owned tiles where necessary, and include that conversion cost in end-to-end measurements.

**[Phase-0 Target]** All kernels accept arbitrary batch lengths, including zero. Require natural alignment for typed pointers, impose no additional SIMD alignment requirement, and prohibit reads or writes beyond the active range. Handle incomplete vectors through masked operations, bounded temporary tiles or private scalar cleanup.

#### 6.1.2 Bit-exact primitive contracts

**Keyed hashing.** Both hash slots consume the canonical eight-byte little-endian identifier representation from §2.4. Broadcast the session key across independent message lanes. Compress the identifier block and the standard `0x0800000000000000` length block using the prescribed SipHash compression rounds.

| `[Phase-0 Target]` Construction | Initialization adjustment | First finalization | Extended finalization | SipRounds per identifier |
|---|---|---|---|---:|
| `SipHash-2-4-64` | Standard initialization | `v2 ^= 0xFF` | None | 8 |
| `SipHash-2-4-128` | `v1 ^= 0xEE` | `v2 ^= 0xEE` | `v1 ^= 0xDD` | 12 |

For `SipHash-x-2-4`, emit the XOR of the four state words after the first finalization, continue from that same state through the extended finalization, and emit the second output word. Serialize the low output word first.

Retain complete hash outputs in the construction accumulators. Apply the ordinary-cell checksum projection at the §2 serialization and comparison boundaries. Use the independent mapping key for `SipHash-2-4-64` sampler initialization, including under `AUTH_24B`.

**[Measured]** Independent local scalar evaluation reproduced the §2.4 known-answer vectors for key bytes `000102030405060708090a0b0c0d0e0f` and message bytes `0001020304050607`.

| Construction | Serialized output |
|---|---|
| `SipHash-2-4-64` | `6224939a79f5f593` |
| `SipHash-2-4-128` | `3b62a9ba6258f5610f83e264f31497b4` |

**Field multiplication and cubic accumulation.** Every backend uses the same polynomial basis, with bit zero representing the constant coefficient.

```math
\mathbb F_{2^{64}}
=
\mathbb F_2[z]/(z^{64}+z^4+z^3+z+1),
\qquad
z^{64}\equiv\mathtt{0x1B}.
```

`gf64_mul_batch` computes independent pairwise products. `gf64_cube_xor_batch` computes the square and cube of each identifier, optionally stores the cubes, and XORs the batch reduction into the existing accumulator.

```math
q_i=x_i^2,\qquad
c_i=x_iq_i,\qquad
S_3\gets S_3\oplus\bigoplus_{i=0}^{n-1}c_i.
```

Insertion and deletion use the same field contribution because addition and subtraction coincide in characteristic two.

**PinSketch.** Evaluate the odd syndromes through a shared square and an iterative polynomial multiplication chain.

```math
\begin{aligned}
q_i&=x_i^2,\\
p_{i,0}&=x_i,\\
p_{i,r+1}&=p_{i,r}q_i,\\
S_{2r+1}&\gets S_{2r+1}
\oplus\bigoplus_{i=0}^{n-1}p_{i,r},
\qquad 0\le r\lt t.
\end{aligned}
```

**[Ceiling / Model]** At capacity $`t=32`$, `odd[0..31]` represents $`S_1,S_3,\dots,S_{63}`$. The direct recurrence requires one field square and `31` field multiplications per identifier. Reuse `odd[1]` for the cubic escape whenever the complete sketch is enabled, avoiding duplicate cubic evaluation.

Keep partial syndrome accumulators lane-local and XOR-reduce them at batch boundaries. Tile the syndrome outputs when the complete accumulator set would exceed the available register file.

**Cell subtraction and candidate extraction.** The kernel contract is `diff = local - remote`.

```math
\begin{aligned}
X_i^{D}&=X_i^{L}\oplus X_i^{R},\\
C_i^{D}&=C_i^{L}\oplus C_i^{R},\\
N_i^{D}&=N_i^{L}-N_i^{R},\\
b_i&=[\,N_i^{D}=1\,]\lor[\,N_i^{D}=-1\,].
\end{aligned}
```

The decoder adapter negates the resulting count once when entering the §5.6 remote-minus-local peeling convention. XOR fields and candidate masks are invariant under this sign conversion.

**[Phase-0 Target]** Validate and widen incoming counts before subtraction. Normalize ordinary checksums to their transmitted widths, with the low `32` bits retained for compact cells and the low `96` bits retained for authentication cells. Keep the complete snapshot anchor separate.

Pack candidate bits in increasing cell order.

```math
M_k=\sum_{\substack{0\le j\lt64\\64k+j\lt n}}
b_{64k+j}\,2^j.
```

The caller supplies $`\lceil n/64\rceil`$ output words. Clear unused bits in the final word. Rescan affected counts after cancelling previously peeled keys from newly received cells.

The resulting bitmask identifies candidates only. The decoder must still verify the projected checksum, regenerated incidence, expected membership direction and duplicate status before accepting a peel.

**Geometric skip stepping.** `skip_step_batch` advances independent §2.2 cursors in place. Each lane owns its complete SplitMix64 state and current cell index.

**[Phase-0 Target]** Preserve the following transition rules across every backend.

- The initial incidence at cell zero consumes no random word.
- Each subsequent nonterminal attempt consumes exactly one SplitMix64 word, including an attempt that reaches exhaustion.
- A cursor at `0xFFFFFFFE` advances to `0xFFFFFFFF` without another draw.
- Exhausted cursors remain exhausted without modifying their PRNG state.
- A failed SIMD prediction reuses the original draw during exact correction.

For a nonzero draw $`u`$, certify the proposed successor using the §2.2 integer bracket.

```math
\begin{aligned}
W&=2^{64}-u,\\
P(i)&=(i+1)(i+2),\\
Wj(j+1)&\le P(i)2^{64}
\lt W(j+1)(j+2),
\qquad j\gt i.
\end{aligned}
```

Use the §5.3 bounded integer predictor for common lanes and the normative widened arithmetic for exceptional lanes. Preserve the explicit zero-draw and exhaustion cases. Floating-point approximations cannot determine the final successor.

#### 6.1.3 Deterministic runtime ISA detection

Compile `src/ocelot_dispatch.cpp` for the platform baseline. Resolve the intersection of compiled implementations, hardware features and operating-system execution support before calling any specialized getter.

**[Phase-0 Target]** Use the following deterministic automatic preference order.

| Platform | Highest-priority eligible backend | Subsequent choices |
|---|---|---|
| x86-64 | `avx512_vpclmul` | `avx2_pclmul` → `ssse3_pclmul` → `scalar` |
| ARM64 | `neon_pmull` | `neon_v80` → `scalar` |
| WebAssembly | `wasm_simd128` | `scalar` |
| Other supported targets | `scalar` | — |

**x86-64.** Query the maximum basic CPUID leaf first. Use `__cpuid_count` on GCC/Clang and equivalent compiler intrinsics on MSVC.

| `[Phase-0 Target]` Feature | CPUID location |
|---|---|
| `PCLMULQDQ` | Leaf `1`, `ECX[1]` |
| `SSSE3` | Leaf `1`, `ECX[9]` |
| `SSE4.1` | Leaf `1`, `ECX[19]` |
| `XSAVE` | Leaf `1`, `ECX[26]` |
| `OSXSAVE` | Leaf `1`, `ECX[27]` |
| `AVX` | Leaf `1`, `ECX[28]` |
| `AVX2` | Leaf `7`, subleaf `0`, `EBX[5]` |
| `AVX-512F` | Leaf `7`, subleaf `0`, `EBX[16]` |
| `AVX-512DQ` | Leaf `7`, subleaf `0`, `EBX[17]` |
| `AVX-512BW` | Leaf `7`, subleaf `0`, `EBX[30]` |
| `AVX-512VL` | Leaf `7`, subleaf `0`, `EBX[31]` |
| `VPCLMULQDQ` | Leaf `7`, subleaf `0`, `ECX[10]` |

Execute `xgetbv(0)` only after establishing `XSAVE`, `OSXSAVE` and `AVX` support.

```cpp
const bool can_read_xcr0 = xsave && osxsave && avx;
const uint64_t xcr0 = can_read_xcr0 ? read_xcr0() : 0;

const bool ymm_enabled =
    can_read_xcr0 && (xcr0 & 0x06u) == 0x06u;

const bool zmm_enabled =
    can_read_xcr0 && (xcr0 & 0xE6u) == 0xE6u;

const bool ssse3_ok =
    ssse3 && sse41 && pclmul;

const bool avx2_ok =
    ymm_enabled && avx2 && pclmul;

const bool avx512_ok =
    zmm_enabled && avx512f && avx512bw &&
    avx512dq && avx512vl && vpclmul;
```

The AVX-512 state mask covers XMM, YMM, opmask, upper ZMM and high ZMM register state. Enforce any additional instruction dependencies actually present in the compiled TU, including cleanup paths. Keep the capability predicates synchronized with the instruction audit.

**ARM64.** On Linux and Android, obtain `getauxval(AT_HWCAP)` and test `HWCAP_ASIMD` and `HWCAP_PMULL` independently. On Darwin, use `sysctlbyname` with the platform's Advanced SIMD capability and `hw.optional.arm.FEAT_PMULL`. Treat an unavailable optional capability query conservatively.

The baseline NEON implementation requires Advanced SIMD. The native polynomial multiplication implementation additionally requires `PMULL`. Processor names, vendor strings, AES support and benchmark timing are insufficient substitutes for the required capability tests.

**WebAssembly.** Select the compiled backend using `__wasm_simd128__`. Distribute separate scalar and SIMD128 modules where engine compatibility requires it. The host performs SIMD capability selection before module validation and instantiation. A scalar dispatch branch inside a SIMD-containing module cannot rescue an engine that rejects the module during validation.

#### 6.1.4 Public overrides and differential testing

Use the public §4 `ocelot_config_t::isa_override` selector and `ocelot_active_isa()` query. Preserve this interface in ordinary release builds so applications and benchmark harnesses can reproduce backend-specific behavior without private control symbols.

| `ocelot_isa_t` selector | Kernel table |
|---|---|
| `OCELOT_ISA_AUTO` | Highest-priority eligible table |
| `OCELOT_ISA_SCALAR` | `scalar` |
| `OCELOT_ISA_SSSE3` | `ssse3_pclmul` |
| `OCELOT_ISA_AVX2` | `avx2_pclmul` |
| `OCELOT_ISA_AVX512` | `avx512_vpclmul` |
| `OCELOT_ISA_NEON` | `neon_v80` |
| `OCELOT_ISA_NEON_PMULL` | `neon_pmull` |
| `OCELOT_ISA_WASM_SIMD128` | `wasm_simd128` |

**[Phase-0 Target]** Keep exactly seven production implementations. Any retained §4 GFNI selector values remain recognized, unavailable compatibility values under the standard scalar fallback policy. They have no dedicated kernel table.

Follow Wirehair V3's safe override behavior.

- Select the requested backend when compiled and executable.
- Return the scalar table for a recognized but unavailable backend.
- Reject unassigned selector values and the enum padding sentinel with `OCELOT_UNSUPPORTED_ISA`.
- Report the actual selected `isa_id` through `ocelot_active_isa()`.
- Require the differential harness to compare the requested and actual ISA before crediting backend coverage.

Bind the selected immutable table to each initialized handle. Independent handles may execute different implementations concurrently without process-global overrides or synchronization.

The `--hooks-off` release configuration removes private leaf-test entry points and associated test tables. Public ISA selection remains available and obeys the same hardware safety checks as automatic dispatch.

### 6.2 Per-TU Kernel Design Across All 7 ISA Tiers

**[Phase-0 Target]** Implement the following kernel matrix. Lane widths describe independent `uint64_t` values processed together. They are architectural design widths, with throughput subject to benchmarking.

| Backend | Translation unit | SipHash lanes | Cell lanes | Field multiplication |
|---|---|---:|---:|---|
| `scalar` | `src/kernels/ocelot_scalar.cpp` | 1 | 1 | 4-bit Horner LUT |
| `ssse3_pclmul` | `src/kernels/ocelot_ssse3.cpp` | 2 | 2 | Legacy 128-bit `PCLMULQDQ` |
| `avx2_pclmul` | `src/kernels/ocelot_avx2.cpp` | 4 | 4 | Legacy 128-bit `PCLMULQDQ` plus 256-bit reduction |
| `avx512_vpclmul` | `src/kernels/ocelot_avx512.cpp` | 8 | 8 | 512-bit `VPCLMULQDQ` |
| `neon_v80` | `src/kernels/ocelot_neon_v80.cpp` | 2 or 4 | 2 or 4 | Byte-sliced `vmull_p8` Karatsuba |
| `neon_pmull` | `src/kernels/ocelot_neon_pmull.cpp` | 2 or 4 | 2 or 4 | Native `vmull_p64` |
| `wasm_simd128` | `src/kernels/ocelot_wasm.cpp` | 2 | 2 | Nibble-LUT polynomial arithmetic |

#### Shared polynomial reduction identity

A carry-less product produces low and high polynomial words $`L`$ and $`H`$.

```math
A(z)B(z)=L(z)+z^{64}H(z).
```

Define the low-word fold and overflow correction.

```math
\begin{aligned}
F(H)&=H\oplus(H\ll1)\oplus(H\ll3)\oplus(H\ll4),\\
U&=(H\gg63)\oplus(H\gg61)\oplus(H\gg60),\\
R&=L\oplus F(H)\oplus F(U).
\end{aligned}
```

All left shifts in $`F`$ retain the low word. The second fold accounts for coefficients crossing the field boundary during the first reduction.

**[Ceiling / Model]** A carry-less product of two `64`-bit operands has degree at most `126`, so the highest bit of $`H`$ is zero. The factorization

```math
1+z+z^3+z^4=(1+z)(1+z^3)
```

permits Wirehair V3's compact shuffle-based reduction.

```cpp
static constexpr uint8_t kCorrection[16] = {
    0x00, 0x1B, 0x2D, 0x36,
    0x5A, 0x41, 0x77, 0x6C,
    0, 0, 0, 0, 0, 0, 0, 0
};

const uint64_t q = H ^ (H << 1);
const uint64_t r =
    L ^ q ^ (q << 3) ^ kCorrection[H >> 60];
```

The correction index occupies the low byte of each lane. A byte shuffle broadcasts the corresponding correction into that byte while the remaining bytes receive zero.

**[Measured]** Independent local polynomial long division matched both reduction identities across all `4,096` monomial operand pairs and all eight reachable correction indices.

| Input $`x`$ | Field square $`x^2`$ | Field cube $`x^3`$ |
|---|---|---|
| `0x8000000000000000` | `0xC00000000000005A` | `0xA0000000000003B8` |
| `0xFFFFFFFFFFFFFFFF` | `0x5555555555555513` | `0x3333333333333145` |
| `0x0123456789ABCDEF` | `0x405A2833E1FB8992` | `0xDB5DD622259E63CC` |

These arithmetic vectors provide initial differential fixtures for every implementation. They establish reference results independently of backend throughput measurements.

#### 6.2.1 `scalar` — Portable C++20 reference

**File** — `src/kernels/ocelot_scalar.cpp`

**[Phase-0 Target]** Implement every production primitive in portable C++20 with zero SIMD intrinsics. Disable loop and SLP auto-vectorization for this TU and keep optional architecture extensions out of its compilation flags.

Use Wirehair V3's four-bit Horner multiplication with the `0x1B` reduction table.

```cpp
static constexpr uint8_t kRed4[16] = {
    0x00, 0x1B, 0x36, 0x2D,
    0x6C, 0x77, 0x5A, 0x41,
    0xD8, 0xC3, 0xEE, 0xF5,
    0xB4, 0xAF, 0x82, 0x99
};

static uint64_t gf64_xt(uint64_t a) noexcept
{
    const uint64_t mask = uint64_t(0) - (a >> 63);
    return (a << 1) ^ (mask & UINT64_C(0x1B));
}

static uint64_t gf64_mul(uint64_t a, uint64_t b) noexcept
{
    const uint64_t b1 = b;
    const uint64_t b2 = gf64_xt(b1);
    const uint64_t b4 = gf64_xt(b2);
    const uint64_t b8 = gf64_xt(b4);

    const uint64_t t[16] = {
        0, b1, b2, b2 ^ b1,
        b4, b4 ^ b1, b4 ^ b2, b4 ^ b2 ^ b1,
        b8, b8 ^ b1, b8 ^ b2, b8 ^ b2 ^ b1,
        b8 ^ b4, b8 ^ b4 ^ b1,
        b8 ^ b4 ^ b2, b8 ^ b4 ^ b2 ^ b1
    };

    uint64_t acc = t[a >> 60];

    for (int shift = 56; shift >= 0; shift -= 4) {
        acc = (acc << 4)
            ^ uint64_t(kRed4[acc >> 60])
            ^ t[(a >> shift) & 15u];
    }

    return acc;
}
```

**[Ceiling / Model]** The leading nibble initializes the accumulator. The remaining `15` Horner iterations each advance by four polynomial coefficients. Reuse the multiplicand table across a batch whenever the second operand is constant.

Implement SipHash with unsigned additions, rotations and XORs. Evaluate signed singleton candidates through explicit comparisons against `+1` and `-1`, avoiding signed absolute-value overflow. Use the normative §2.2 integer sampler with portable widened arithmetic or explicit limbs.

The scalar implementation serves as the executable reconciliation reference for every optimized backend.

#### 6.2.2 `ssse3_pclmul` — Legacy x86-64 polynomial acceleration

**File** — `src/kernels/ocelot_ssse3.cpp`

**[Phase-0 Target]** Require `SSSE3 + SSE4.1 + PCLMULQDQ`. Keep this TU executable without AVX operating-system state.

- Evaluate two independent SipHash messages using `paddq`, `pxor`, packed shifts and fixed byte shuffles.
- Use `_mm_clmulepi64_si128` with selectors `0x00` and `0x11` for pairwise low- and high-lane products.
- Separate product halves with unpack operations and apply the shared `0x1B` reduction through `_mm_shuffle_epi8`.
- Subtract widened counts with `psubq`, XOR the key and checksum words, compare against both singleton signs with `pcmpeqq`, and extract the lane mask.
- Synthesize the low-word SplitMix64 products from supported partial multiplications. Route exceptional skip lanes through the exact integer correction path.

**[Phase-0 Target]** Permit legacy SSE-family encodings only. Exclude VEX, EVEX, AVX, GFNI and optional extensions outside this tier's declared feature set.

#### 6.2.3 `avx2_pclmul` — Four-way x86-64 with legacy carry-less multiplication

**File** — `src/kernels/ocelot_avx2.cpp`

**[Phase-0 Target]** Use AVX2 integer vectors and exclusively legacy 128-bit `PCLMULQDQ` for polynomial products. Require zero `VPCLMULQDQ` instructions at every vector width and zero EVEX encodings.

**SipHash.** Maintain `v0`, `v1`, `v2` and `v3` as independent `__m256i` state vectors. Broadcast the session material and process four identifiers per batch. Implement the byte-aligned rotations through shuffles and the remaining rotations through packed shifts and ORs.

**Field multiplication.** Adapt Wirehair V3's AVX2 reduction to pairwise Ocelot operands.

1. Split each operand vector into low and high XMM halves.
2. Issue independent legacy carry-less products for the corresponding operand lanes.
3. Reassemble the low and high product words into YMM vectors.
4. Compute the factorized shift-XOR reduction.
5. Apply the replicated correction table using `VPSHUFB`.

**[Ceiling / Model]** A complete four-lane field multiplication requires four independent `PCLMULQDQ` products followed by one vectorized reduction sequence.

**Encoding constraint.** Compiling an XMM intrinsic inside an AVX2 TU can introduce a VEX-encoded instruction even when wide polynomial multiplication is disabled.

**[Measured]** Local GCC `13.3.0` compiled `_mm_clmulepi64_si128` under `-mavx2 -mpclmul -mno-vpclmulqdq` into `vpclmulqdq` with XMM operands. An explicit legacy instruction wrapper emitted `pclmulqdq`.

Use encoding-controlled private helpers where the compiler cannot guarantee the required instruction form.

```cpp
static inline __m128i legacy_clmul_00(
    __m128i a, __m128i b) noexcept
{
    __asm__("pclmulqdq $0x00, %1, %0"
            : "+x"(a)
            : "x"(b));
    return a;
}

static inline __m128i legacy_clmul_11(
    __m128i a, __m128i b) noexcept
{
    __asm__("pclmulqdq $0x11, %1, %0"
            : "+x"(a)
            : "x"(b));
    return a;
}
```

These examples use GCC/Clang AT&T assembly syntax. Provide an equivalent encoding-controlled implementation for other supported toolchains. Group legacy products together and benchmark transition overhead on older x86 microarchitectures.

**Cell operations.** Process four widened counts with `vpsubq`, compare against both singleton signs using `vpcmpeqq`, combine the comparison results and extract the four-bit mask through `vmovmskpd`. XOR the corresponding key and checksum vectors in the same pass.

**Skip stepping.** Implement four independent SplitMix64 transitions. AVX2 lacks packed low-64-bit integer multiplication, so synthesize it from `vpmuludq` partial products.

```math
ab\bmod 2^{64}
=
a_0b_0+
\bigl((a_0b_1+a_1b_0)\ll32\bigr)
\bmod 2^{64},
```

where $`a_0,a_1,b_0,b_1`$ are the low and high `32`-bit halves. Use the §5.3 integer prediction and certification path without introducing AVX-512 instructions.

#### 6.2.4 `avx512_vpclmul` — Eight-way native polynomial multiplication

**File** — `src/kernels/ocelot_avx512.cpp`

**[Phase-0 Target]** Require `AVX-512F/BW/DQ/VL + VPCLMULQDQ` and complete operating-system ZMM state support.

Use native wide polynomial products throughout the field arithmetic path. Wirehair V3's existing AVX-512 kernel assembles its products from XMM operations. Ocelot's separately gated tier can exploit `_mm512_clmulepi64_epi128` directly.

**[Ceiling / Model]** Each 512-bit carry-less multiply instruction executes four independent polynomial products within its 128-bit sublanes. Two instructions cover all eight input lanes.

```cpp
const __m512i even =
    _mm512_clmulepi64_epi128(a, b, 0x00);

const __m512i odd =
    _mm512_clmulepi64_epi128(a, b, 0x11);

const __m512i lo = _mm512_unpacklo_epi64(even, odd);
const __m512i hi = _mm512_unpackhi_epi64(even, odd);
```

The unpack operations restore the original identifier order separately for the low and high product halves.

Reduce with packed shifts and XORs, combining three-input XOR expressions through `VPTERNLOGQ` with immediate `0x96`.

```cpp
const __m512i q = _mm512_xor_si512(
    hi, _mm512_slli_epi64(hi, 1));

const __m512i d = _mm512_srli_epi64(hi, 60);
const __m512i correction = _mm512_shuffle_epi8(lut, d);

const __m512i t = _mm512_ternarylogic_epi64(
    lo, correction, q, 0x96);

const __m512i result = _mm512_xor_si512(
    t, _mm512_slli_epi64(q, 3));
```

Replicate `kCorrection` into each 128-bit shuffle domain of `lut`. Benchmark this formulation against the equivalent shift-only overflow correction.

**SipHash.** Evaluate eight independent messages per state vector using `VPADDQ`, `VPXORQ` and `VPROLQ`. Share the compression schedule between the ordinary and extended-output variants while preserving their distinct initialization and finalization constants.

**Cell operations.** Fuse eight-way subtraction, key/checksum XOR and candidate extraction.

```cpp
const __m512i count = _mm512_sub_epi64(local, remote);
const __m512i magnitude = _mm512_abs_epi64(count);

const __mmask8 candidates = _mm512_cmpeq_epi64_mask(
    magnitude, _mm512_set1_epi64(1));
```

The intended instruction sequence uses `VPSUBQ`, `VPABSQ`, `VPCMPEQQ` and `KMOVB` or equivalent mask-register handling. Accumulate successive masks directly into the output bitmap. Use masked loads and stores for bounded tails, clearing candidate bits outside the active lane mask.

**Skip stepping.** Use `VPMULLQ` for SplitMix64, vectorized integer prediction for common successors and mask-selected exact correction for exceptional lanes. Preserve per-cursor state when refilling or compacting the active batch.

#### 6.2.5 `neon_v80` — Baseline ARMv8.0-A without Crypto extensions

**File** — `src/kernels/ocelot_neon_v80.cpp`

**[Phase-0 Target]** Compile for baseline `ARMv8.0-A + Advanced SIMD`. Require zero 64-bit polynomial multiplication, Crypto, SHA3, SVE or SVE2 instruction leaks.

Reuse Wirehair V3's byte-sliced `vmull_p8` Karatsuba architecture for $`\mathrm{GF}(2^{64})`$ multiplication modulo `0x1B`.

The distinction between the permitted and prohibited polynomial instructions is essential.

| Instruction form | Baseline `neon_v80` |
|---|---|
| `PMULL` producing `.8H` from `.8B` operands | Permitted baseline byte multiplication |
| `PMULL2` producing `.8H` from upper byte operands | Permitted baseline byte multiplication |
| `PMULL` producing `.1Q` from `.1D` operands | Prohibited Crypto multiplication |
| `PMULL2` producing `.1Q` from `.2D` operands | Prohibited Crypto multiplication |

Transpose independent field elements into byte planes using `UZP` and `ZIP`. For pairwise multiplication, transpose both input vectors. When multiplying by a common scalar, broadcast its coefficient bytes as in Wirehair V3.

Split each field element into low and high polynomial halves.

```math
\begin{aligned}
A&=A_0+z^{32}A_1,\\
B&=B_0+z^{32}B_1,\\
L&=A_0B_0,\\
H&=A_1B_1,\\
T&=(A_0\oplus A_1)(B_0\oplus B_1),\\
AB&=L\oplus z^{32}(T\oplus L\oplus H)
    \oplus z^{64}H.
\end{aligned}
```

**[Ceiling / Model]** The Wirehair V3 schedule processes eight independent field elements per byte-sliced batch.

| Stage | `vmull_p8` operations |
|---|---:|
| Low-half polynomial product | 16 |
| High-half polynomial product | 16 |
| Karatsuba cross product | 16 |
| High-byte reduction by `0x1B` | 8 |
| Final overflow reduction | 1 |
| **Total** | **57** |

Reuse the intermediate $`D=L_{\mathrm{hi}}\oplus H_{\mathrm{lo}}`$ to reduce register pressure during cross-product assembly. Fold the high product bytes through `vmull_p8` against broadcast `0x1B`, reduce the final carry once more, and transpose the reduced byte planes back into field elements.

The `57`-operation count covers polynomial multiplication and reduction. Pairwise operand transposition, register movement and spills require separate measurement.

**SipHash and cells.** Execute two independent identifiers per `uint64x2_t` vector. Interleave two vector groups when register pressure permits four logical messages in flight. Use `vaddq_u64`, `veorq_u64`, shifts, byte permutations and lane comparisons. Extract compact candidate masks through weighted lane reduction or scalar lane extraction.

**Skip stepping.** Synthesize low-word multiplication from `32`-bit partial products and use native scalar widened arithmetic for exceptional-lane correction. Keep optional ARM instructions out of the baseline path, including compiler-generated SHA3 rotations and ternary XORs.

#### 6.2.6 `neon_pmull` — Native ARM64 Crypto polynomial multiplication

**File** — `src/kernels/ocelot_neon_pmull.cpp`

**[Phase-0 Target]** Target ARMv8-A Advanced SIMD with independently detected `PMULL` support. This tier covers eligible Apple Silicon, Graviton and Neoverse processors.

Use native `vmull_p64` and the equivalent high-lane polynomial operation to compute both products of a `uint64x2_t` input pair.

```cpp
const poly64x2_t pa = vreinterpretq_p64_u64(a);
const poly64x2_t pb = vreinterpretq_p64_u64(b);

const poly128_t p0 = vmull_p64(
    vgetq_lane_p64(pa, 0),
    vgetq_lane_p64(pb, 0));

const poly128_t p1 = vmull_high_p64(pa, pb);

const uint64x2_t w0 = vreinterpretq_u64_p128(p0);
const uint64x2_t w1 = vreinterpretq_u64_p128(p1);

const uint64x2_t lo = vuzp1q_u64(w0, w1);
const uint64x2_t hi = vuzp2q_u64(w0, w1);
```

Apply the shared `0x1B` shift-XOR reduction to `lo` and `hi`. Benchmark the factorized reduction using `TBL` against the shift-only formulation.

**[Ceiling / Model]** Two native polynomial multiplication instructions generate the unreduced products for two independent field elements. Interleave independent pairs to overlap multiplication latency with reduction and syndrome updates.

Retain the baseline NEON SipHash, cell and sampler semantics through TU-private implementations. Keep the required extension set limited to the declared capabilities. A compiler flag enabling a broader Crypto instruction family does not establish runtime support for every member of that family.

In particular, avoid introducing AES, SHA3 or later ARM architecture dependencies into this backend.

#### 6.2.7 `wasm_simd128` — Browser and edge reconciliation

**File** — `src/kernels/ocelot_wasm.cpp`

**[Phase-0 Target]** Provide a WebAssembly SIMD128 implementation for browser, edge and portable `nostr`/`iroh` deployments. Compile the SIMD module with `-msimd128` and retain an independently buildable scalar module.

**SipHash.** Use `v128_t` with two `i64x2` message lanes. Implement the compression and finalization rounds with `wasm_i64x2_add`, `wasm_v128_xor`, packed shifts and fixed permutations. Interleave independent vector pairs where the target engine benefits from additional instruction-level parallelism.

**Cell operations.** Use `wasm_v128_xor` for key and checksum differences and `wasm_i64x2_sub` for signed count subtraction. Compare against both singleton signs, OR the comparison vectors, and extract the candidate bits through `wasm_i64x2_bitmask`.

**Field arithmetic.** WebAssembly SIMD128 provides no native carry-less polynomial multiply. Use the scalar backend's four-bit Horner identity with vectorized nibble reduction.

- Generate lane-specific polynomial multiples from the multiplicand.
- Advance the accumulator by four polynomial coefficients per iteration.
- Extract the overflowing high nibble from each lane.
- Apply `kRed4` through `wasm_i8x16_swizzle`.
- XOR the selected multiplicand contribution and continue through all input nibbles.

For common multiplicands, amortize table generation across the batch. Benchmark lane-specific nibble selection against scalar polynomial multiplication for small batches, including the conversion overhead between scalar and `v128_t` representations.

**Skip stepping.** Use deterministic integer SplitMix64 arithmetic and the §5.3 bounded predictor. Implement the exact fallback with explicit widened limbs where direct compiler support is unavailable. Preserve the unsigned endpoint conventions across JavaScript, WASM and native bindings.

**[Phase-0 Target]** Require identical serialized digests, field products, odd syndromes, cursor sequences, candidate bitmaps and complete reconciliation transcripts across the scalar WASM module, SIMD128 WASM module and every native backend. No relaxed-SIMD or engine-specific numerical behavior may affect wire-visible results.

### 6.3 Register Pressure Budgets (0 %zmm Spills, 0 ARM64 Q-Register Spills)

**[Phase-0 Target]** Every production hot loop must execute with **`0` vector-register stack spills and `0` corresponding reloads** under both GCC and Clang at `-O2` and `-O3`. This applies to field multiplication, odd-syndrome accumulation, SipHash-2-4, cell subtraction and singleton detection.

**[Ceiling / Model]** The following allocations describe simultaneous live values. Register numbers illustrate a feasible allocation. The compiler may rename registers freely. XMM, YMM and ZMM aliases occupy the same architectural register slot, as do ARM64 D and Q aliases. General-purpose registers carry pointers, loop counters and scalar control state.

#### 6.3.1 `avx512_vpclmul` — 32 Architectural ZMM Registers

The field kernels use $`\mathrm{GF}(2^{64})`$ with reduction polynomial $`z^{64}+z^4+z^3+z+1`$ (`0x1B`). For each vector of independent locators, compute $`T=X^2`$ once and advance the odd powers by $`P_{j+1}=P_jT`$, starting at $`P_0=X`$. The first multiplication produces $`X^3`$ for $`S_3`$. `PinSketch` continues the same recurrence over successive odd syndromes.

**[Ceiling / Model]** Process eight independent field elements per ZMM. Tile the syndrome dimension at sixteen accumulators and reuse the multiplication temporaries between successive powers.

| Live values in the $`S_3`$ / `PinSketch` loop | Illustrative allocation | ZMM slots |
|---|---|---:|
| Lane-local odd-syndrome XOR accumulators | `%zmm0..15` | 16 |
| Current odd power $`P_j`$ and invariant $`T`$ | `%zmm16..17` | 2 |
| `VPCLMULQDQ` products with immediates `0x00` and `0x11` | `%zmm18..19` | 2 |
| Unpacked low and high product halves $`L,H`$ | `%zmm20..21` | 2 |
| Shift/XOR fold, nibble indices and correction | `%zmm22..25` | 4 |
| Replicated `vpshufb` correction LUT | `%zmm26` | 1 |
| Next locator load or tile initialization | `%zmm27` | 1 |
| **Peak live allocation** | **`%zmm0..27`** | **28** |
| **Scheduling headroom** | **`%zmm28..31`** | **4** |

**[Ceiling / Model]** Each eight-lane field multiplication requires two `VPCLMULQDQ` instructions. Exploit $`0\mathrm{x}1B=(1+z)(1+z^3)`$ in polynomial arithmetic. With shifts truncated to the lane width, compute the reduction using

```math
\begin{aligned}
Q &= H\oplus(H\ll 1),\\
C &= \operatorname{LUT}[H\gg60],\\
R &= L\oplus Q\oplus(Q\ll3)\oplus C.
\end{aligned}
```

The correction LUT folds the overflow of the first reduction back into the low byte. Use `vpunpcklqdq`, `vpunpckhqdq`, `vpshufb` and `vpternlogq` without a memory-resident product intermediate. The standalone $`S_3`$ loop releases unused syndrome slots.

**[Ceiling / Model]** Keep hashing and cell arithmetic in separate loops so their live ranges end before field arithmetic begins.

| Hot loop | Illustrative allocation | Peak live | Free |
|---|---|---:|---:|
| Eight-way `SipHash-2-4` | `%zmm0..3` state, `%zmm4..5` key, `%zmm6..9` initialization constants, `%zmm10..13` message words, `%zmm14..15` padding and finalization, `%zmm16..19` rotation/XOR temporaries, `%zmm20..23` packing and permutation | **24/32** | **8** |
| Eight-way cell subtract and singleton scan | `%zmm0..2` local count/key/checksum, `%zmm3..5` remote count/key/checksum, `%zmm6..7` signed unit-count constants, `%zmm8..9` deinterleave and extraction temporaries | **10/32** | **22** |

Use `vprolq` for SipHash rotations. Keep active-lane and singleton masks in `%k` registers. Process wider keys one limb at a time, XOR key limbs, subtract additive fields and identify candidate singletons with $`C=+1`$ or $`C=-1`$. Validate the candidate checksum before committing a peel.

#### 6.3.2 `avx2_pclmul` — 16 Architectural YMM Registers

**[Ceiling / Model]** Use four-way SipHash and process four field elements as two XMM pairs. The field loop consumes the same architectural register file as the hash loop. End the YMM live ranges before entering the legacy `PCLMULQDQ` region.

| Live values | Four-way `SipHash-2-4` | Four-element `0x1B` field loop |
|---|---|---|
| Registers `0..3` | Four YMM SipHash state words | Two XMM current-power pairs and two square pairs |
| Registers `4..5` | Broadcast session key | Two XMM syndrome accumulator pairs |
| Registers `6..7` | Message and finalization words | Low/low and high/high `PCLMULQDQ` products |
| Registers `8..9` | Byte-rotation shuffle masks | Unpacked $`L,H`$ |
| Registers `10..12` | Shift, OR and XOR temporaries | Shift/XOR fold and correction |
| Register `13` | Input packing temporary | `pshufb` correction LUT |
| **Peak live allocation** | **14/16** | **14/16** |
| **Scheduling headroom** | **2** | **2** |

**[Phase-0 Target]** Require `0` XMM/YMM stack spills in both loops. Isolate the complete field loop in a non-inlined `target("no-avx,no-avx2,ssse3,pclmul")` function within the TU, with pointer arguments and legacy carry-less multiply builtins. Keep `vzeroupper` at the AVX-to-legacy boundary where required.

**[Measured]** Local GCC 13.3 and Clang 18.1 compiler probes both emitted VEX-encoded `vpclmulqdq` for `_mm_clmulepi64_si128` under `-mavx2 -mpclmul -mno-vpclmulqdq`. Both emitted legacy `pclmulqdq` for the isolated `no-avx` implementation. The disassembly gate therefore checks the actual encoding.

#### 6.3.3 `neon_v80` and `neon_pmull` — 32 Architectural V Registers

**[Ceiling / Model]** The baseline `neon_v80` implementation uses eight-way byte-sliced polynomial multiplication. Split both operands into low and high halves and compute

```math
\begin{aligned}
L &= A_{\mathrm{lo}}B_{\mathrm{lo}},\\
H &= A_{\mathrm{hi}}B_{\mathrm{hi}},\\
M &= (A_{\mathrm{lo}}\oplus A_{\mathrm{hi}})
     (B_{\mathrm{lo}}\oplus B_{\mathrm{hi}}),\\
D &= L_{\mathrm{hi}}\oplus H_{\mathrm{lo}}.
\end{aligned}
```

Retain $`L_{\mathrm{lo}}`$, $`D`$ and $`H_{\mathrm{hi}}`$ across the middle-product pass. Reconstruct the two middle limbs as $`L_{\mathrm{lo}}\oplus D\oplus M_{\mathrm{lo}}`$ and $`H_{\mathrm{hi}}\oplus D\oplus M_{\mathrm{hi}}`$. Reuse dead input slots immediately.

**[Ceiling / Model]** Three four-byte schoolbook products and the final `0x1B` fold consume exactly $`3\cdot16+8+1=57`$ `vmull_p8` operations per eight-element field multiplication. Stream the right-hand operand's byte slices from the caller-owned, pre-transposed square batch. This accommodates independent per-lane multipliers.

| `neon_v80` live values | Illustrative allocation | V slots |
|---|---|---:|
| Eight input byte slices, then mixed operands and reconstructed result slices | `v0..v7` | 8 |
| Current right-hand slices, including low/high XOR formation | `v8..v9` | 2 |
| Retained $`L_{\mathrm{lo}}`$ | `v16..v19` | 4 |
| $`L_{\mathrm{hi}}`$, overwritten by $`D`$ and then the reconstructed upper product | `v20..v23` | 4 |
| Retained $`H_{\mathrm{hi}}`$ | `v24..v27` | 4 |
| `vmull_p8` product, diagonal XOR, carry and narrowing temporaries | `v28..v31` | 4 |
| **Peak live allocation** | **`v0..v9`, `v16..v31`** | **26** |
| **Scheduling headroom** | **`v10..v15`** | **6** |

Complete the input transpose before multiplication and the output transpose after reduction. Narrow each diagonal as soon as its contributing products have been accumulated. Reuse multiplication temporaries for `0x1B` reduction and syndrome XOR.

**[Ceiling / Model]** The `neon_pmull` implementation uses `vmull_p64` and `vmull_high_p64` for independent low and high lanes, with four two-lane vectors per eight-element batch.

| `neon_pmull` live values | Illustrative allocation | V slots |
|---|---|---:|
| Current odd-power pairs | `v0..v3` | 4 |
| Invariant square pairs | `v4..v7` | 4 |
| Syndrome accumulator pairs | `v16..v19` | 4 |
| Full-width `pmull` and `pmull2` products | `v20..v21` | 2 |
| Unpacked $`L,H`$ | `v22..v23` | 2 |
| Shift/XOR fold and correction temporaries | `v24..v27` | 4 |
| Correction LUT and permutation temporary | `v28..v29` | 2 |
| **Peak live allocation** | **`v0..v7`, `v16..v29`** | **22** |
| **Scheduling headroom** | **`v8..v15`, `v30..v31`** | **10** |

**[Phase-0 Target]** Both ARM64 backends must remain within `26/32` live vector registers and produce **`0` Q-register stack spills**. AAPCS64 preservation of the low halves of `v8..v15` belongs in the function prologue and epilogue, outside the hot loop.

#### 6.3.4 Automated Hot-Loop Disassembly Gate

**[Phase-0 Target]** Mark audited kernel entry points `OCELOT_NOINLINE`, retain an explicit manifest of hot symbols and inspect optimized objects before stripping. Repeat the scan on the corresponding linked ELF code ranges.

```bash
objdump -d -w -M intel "$x86_object"
aarch64-linux-gnu-objdump -d -w "$arm64_object"
```

`python3 -B scripts/audit_isa.py` must implement the following checks.

1. Parse instruction addresses, raw bytes, mnemonics and operands. Normalize GNU and LLVM disassembly, including Intel and AT&T register spelling.
2. Split functions into basic blocks at entry points, branch destinations and fall-through boundaries. Construct the control-flow graph and identify natural loops from back edges whose targets dominate their sources. Merge multiple latches sharing a header.
3. Inspect every basic block belonging to each designated hot loop, including unrolled bodies and alternate paths. Inspect straight-line arithmetic helpers in full.
4. Track stack-derived addresses through frame pointers, register copies and address calculations. Apply the following rejection rules to both stores and reloads.

| Architecture | Reject inside audited hot blocks | Representative failure |
|---|---|---|
| x86-64 AVX-512 | Any ZMM instruction with a stack memory operand rooted at `rsp`, a confirmed frame-pointer `rbp` or a derived stack address, including masked operations and folded arithmetic reloads | `vmovdqu64 [rsp+0x40],zmm7` |
| x86-64 AVX2 / SSSE3 | Equivalent XMM/YMM stack accesses, including indexed addressing and negative red-zone offsets | `vmovdqa ymm3,[rsp-0x20]` |
| ARM64 NEON | `str`, `stp`, `stnp`, `stur`, `ldr`, `ldp`, `ldnp`, `ldur` with Q operands and a stack-derived base, plus vector structure `st1..st4` and `ld1..ld4` accesses | `stp q8,q9,[sp,#64]` |
| ARM64 NEON | Single-register spills, paired reloads and pre/post-indexed accesses through `sp`, `x29`, `fp` or derived stack addresses | `str q12,[sp,#32]`, `ldp q8,q9,[x29,#-64]` |

**[Phase-0 Target]** Require `0` matching instructions. Report the TU, function, loop header, instruction address and offending disassembly line on failure. Missing objects, missing required symbols, empty disassembly, undecodable instructions and unresolved hot-loop coverage must fail CI. Include positive and negative parser fixtures for each addressing form, legitimate caller-buffer accesses and out-of-loop ABI saves.

### 6.4 Strict Per-TU ISA & ABI Isolation Policy (`scripts/audit_isa.py`)

#### 6.4.1 Exact CMake Compilation Flags

**[Phase-0 Target]** Build seven independently audited backend TUs behind a scalar dispatch boundary. Each backend is a private CMake `OBJECT` library compiled only for its applicable target architecture. Disable interprocedural optimization on every object and final library target.

Use the following common GCC/Clang options and explicit x86-64 feature reset, following the Wirehair V3 per-TU isolation pattern.

```cmake
set(OC_COMMON
    -fno-exceptions -fno-rtti -fno-lto
    -fvisibility=hidden -fvisibility-inlines-hidden
    -Wall -Wextra -Wvla -Werror=vla)

set(OC_X86_RESET
    -march=x86-64
    -mno-sse3 -mno-ssse3 -mno-sse4.1 -mno-sse4.2
    -mno-avx -mno-avx2 -mno-avx512f
    -mno-pclmul -mno-vpclmulqdq -mno-gfni
    -mno-aes -mno-sha
    -mno-popcnt -mno-bmi -mno-bmi2 -mno-lzcnt
    -mno-movbe -mno-adx -mno-f16c -mno-fma)

set(OC_SCALAR
    -fno-tree-vectorize -fno-tree-slp-vectorize)

function(ocelot_configure_object target)
    target_compile_features(${target} PRIVATE cxx_std_20)
    target_compile_options(${target} PRIVATE ${OC_COMMON} ${ARGN})
    set_target_properties(${target} PROPERTIES
        INTERPROCEDURAL_OPTIMIZATION OFF
        POSITION_INDEPENDENT_CODE ON)
endfunction()
```

**[Phase-0 Target]** Append the following options in the specified order through `ocelot_configure_object`. Each x86 backend begins with `${OC_X86_RESET}` before enabling its permitted extensions.

| Backend TU | Exact additional `PRIVATE` compilation options |
|---|---|
| `scalar` | `${OC_SCALAR}` plus x86-64 `${OC_X86_RESET} -mgeneral-regs-only -mno-mmx -mno-sse -mno-sse2`, ARM64 `-mcpu=generic -march=armv8-a -mgeneral-regs-only`, or WASM `-mno-simd128 -mno-relaxed-simd` |
| `ssse3_pclmul` | `${OC_X86_RESET} -mssse3 -msse4.1 -mpclmul` |
| `avx2_pclmul` | `${OC_X86_RESET} -mavx2 -mpclmul` |
| `avx512_vpclmul` | `${OC_X86_RESET} -mavx512f -mavx512bw -mavx512dq -mavx512vl -mavx2 -mpopcnt -mpclmul -mvpclmulqdq` |
| `neon_v80` | `-mcpu=generic -march=armv8-a+simd+nosve+nosha3+nocrypto` |
| `neon_pmull` | `-mcpu=generic -march=armv8-a+simd+crypto+nosve+nosha3` |
| `wasm_simd128` | `-msimd128 -mno-relaxed-simd` |

Apply the scalar policy to the C API, dispatch, workspace planner and baseline solver code. Pass `-fno-lto` at final link time. Restrict public symbol visibility to explicitly annotated `extern "C"` API functions.

Reject global `-march=native`, `-mcpu=native`, backend-specific directory-wide feature flags, cross-tier inline definitions and target-wide LTO. Parse `compile_commands.json`, recursively expand response files and verify effective options after compiler flag precedence. An unsupported mandatory flag disables that backend at configuration time and fails any CI job requiring it.

**[Phase-0 Target]** Runtime dispatch must verify the complete instruction contract of the selected TU. Require CPUID support for SSSE3, SSE4.1 and PCLMUL where applicable, AVX2 and OS-enabled XMM/YMM state (`XCR0` mask `0x06`) for AVX2, and AVX-512F/BW/DQ/VL, AVX2, POPCNT, PCLMUL, VPCLMULQDQ and OS-enabled opmask/ZMM state (`XCR0` mask `0xE6`) for AVX-512. Gate `neon_pmull` on `HWCAP_PMULL` or the platform-equivalent capability. Select the WASM SIMD module only after SIMD128 feature validation.

#### 6.4.2 Banned-Instruction Enforcement Matrix

**[Phase-0 Target]** Port Wirehair V3's object-level ISA checks and Lynx's production-hook and linked-ELF checks into Ocelot's `scripts/audit_isa.py`. Run the following release gate in each native ELF build job.

```bash
python3 -B scripts/audit_isa.py --hooks-off --require-shared --check-linked-elfs
```

Every forbidden instruction count must equal **`0`**. Audit the entire executable text of each backend object, including compiler-generated helpers, cold blocks and outlined functions.

| Backend TU | Permitted instruction envelope | Forbidden instructions and encodings — `[Phase-0 Target]` |
|---|---|---|
| `scalar` | Portable integer arithmetic and explicitly justified ABI moves | `0` SSE2-or-later computational instructions, AVX, AVX-512, PCLMUL, NEON, SVE, SVE2, PMULL or WASM SIMD instructions |
| `ssse3_pclmul` | Legacy SSE through SSSE3/SSE4.1 and legacy XMM `PCLMULQDQ` | `0` AVX, VEX, EVEX, AVX2, AVX-512, VPCLMUL, GFNI, AES-NI, SHA or SSE4.2 instructions |
| `avx2_pclmul` | AVX2 integer arithmetic and legacy XMM `PCLMULQDQ` | `0` EVEX, AVX-512, AVX-512VL, opmask operations, `vpclmul*` at any width, GFNI, AES-NI, SHA, BMI/BMI2 or POPCNT instructions |
| `avx512_vpclmul` | AVX2, AVX-512F/BW/DQ/VL, POPCNT, PCLMUL and VPCLMULQDQ | `0` GFNI, AVX-512CD/ER/PF/IFMA/VBMI/VBMI2/VNNI/BITALG/VPOPCNTDQ/BF16/FP16, VAES, SHA or AMX instructions |
| `neon_v80` | ARMv8.0-A AdvSIMD, including byte-polynomial `pmull` and `pmull2` | `0` 64-bit Crypto-PMULL, AES, SHA1/SHA2/SHA3, SVE, SVE2, SME, LSE, FP16 arithmetic or dot-product extension instructions |
| `neon_pmull` | ARMv8.0-A AdvSIMD plus 64-bit Crypto-PMULL | `0` AES, SHA1/SHA2/SHA3, SVE, SVE2, SME, LSE, FP16 arithmetic or dot-product extension instructions |
| `wasm_simd128` | Standard WebAssembly SIMD128 and scalar WASM instructions | `0` Relaxed SIMD instructions or undeclared optional target features |

**x86 encoding checks.** Decode instruction prefixes as well as mnemonics. Reject VEX prefixes `C4` and `C5` in `ssse3_pclmul` and EVEX prefix `62` in all lower x86 tiers. Detect unmasked AVX-512VL instructions operating solely on XMM/YMM registers, standalone `kmov*`/`kxor*` instructions and disassembler aliases such as `vpclmullqlqdq`. Reject GFNI through both legacy and vector-prefixed `gf2p8*` mnemonics.

**ARM64 polynomial-width checks.** Decode destination and source arrangements explicitly. Baseline byte-polynomial multiplication is required for the Karatsuba implementation.

| AArch64 instruction form | `neon_v80` | `neon_pmull` |
|---|---|---|
| `pmull v*.8h, v*.8b, v*.8b` | **ALLOW** | ALLOW |
| `pmull2 v*.8h, v*.16b, v*.16b` | **ALLOW** | ALLOW |
| `pmull v*.1q, v*.1d, v*.1d` | **REJECT** | ALLOW |
| `pmull2 v*.1q, v*.2d, v*.2d` | **REJECT** | ALLOW |
| Unknown or malformed `pmull` arrangement | REJECT | REJECT |

**[Phase-0 Target]** Reject `aese`, `aesd`, `aesmc`, `aesimc`, SHA-family instructions, SHA3 operations including `eor3`, `rax1`, `xar` and `bcax`, and SVE/SME register operands including `z*`, `p*`, `ffr`, `za` and `zt0`. The `+crypto` compiler option on `neon_pmull` must never introduce an undeclared runtime dependency on another cryptographic extension.

Use `wasm-objdump -d` and WASM target-feature inspection for WebAssembly objects and final modules. Require the scalar WASM artifact to validate without SIMD128.

#### 6.4.3 Linked ELF, C99 ABI and Zero-Allocation Gates

**[Phase-0 Target]** Audit production objects, archive members, the unstripped shared library and linked production ELF binaries. Preserve a linker map associating linked executable ranges with their originating TUs so the per-tier instruction rules remain enforceable after linking.

```bash
readelf -SW "$object"
readelf -gW "$object"
readelf -Ws "$object"
readelf -Wr "$object"
nm -uC "$object"

readelf --dyn-syms --wide "$shared_library"
readelf --version-info --wide "$shared_library"
nm -D --defined-only --with-symbol-versions "$shared_library"
```

| Release invariant | Required result — `[Phase-0 Target]` |
|---|---|
| C++ exceptions | `0` references to `__gxx_personality_v0`, `__cxa_throw*`, `__cxa_rethrow*`, `__cxa_begin_catch`, `__cxa_end_catch` or `_Unwind_*` |
| RTTI | `0` `_ZTI*`, `_ZTS*` or `__dynamic_cast` symbols |
| LTO | `0` `__gnu_lto_*` symbols, `.gnu.lto_*`, `.llvm.lto*`, `.llvmbc` sections or LLVM bitcode objects |
| Static initialization | `0` Ocelot-owned `.init_array` or `.ctors` contributions |
| Cross-TU executable definitions | `0` weak or GNU-unique function definitions and `0` executable COMDAT groups in production kernel objects |
| Production hooks | `0` test-hook definitions, references or exports with `--hooks-off` |
| Heap allocation | `0` direct or transitive heap-allocation references from core kernel and solver hot paths |
| Shared-library ABI | **Exactly `28/28` public C99 functions exported as `ocelot_*@@OCELOT_1.0`** |
| ISA isolation and register spills | **`0` forbidden instructions, `0` hot-loop vector spills and `0` corresponding reloads** |

**Frozen export manifest.** Maintain an explicit symbol list in `src/ocelot_version.map` under `OCELOT_1.0`, ending with `local: *;`. Compare the manifest against the public declarations in `include/ocelot/ocelot.h` and the actual defined dynamic symbols of `libocelot.so`.

**[Phase-0 Target]** The frozen ABI comprises `5` runtime/configuration functions, `9` sketch functions, `2` homomorphism functions, `8` decoder functions and `4` standalone `PinSketch` functions.

```math
5+9+2+8+4=28.
```

Require exact name-set equality, default `@@OCELOT_1.0` versions, global function binding and public visibility. Exclude the absolute ELF version-node marker itself from the function count. Reject missing names, extra names, unversioned aliases, exported C++ mangled names, public data objects and unexpected weak exports.

**Zero-allocation enforcement.** Inspect undefined symbols, relocation targets and the linked call graph for `malloc`, `calloc`, `realloc`, `aligned_alloc`, `posix_memalign`, `free`, `operator new`, `operator new[]`, `operator delete` and `operator delete[]`, including aligned and sized overloads. Follow internal wrappers reachable from kernel and solver entry points. All temporary storage must come from bounded register state or the caller-provided workspace.

**[Phase-0 Target]** `--require-shared` must fail when `libocelot.so` is absent. `--check-linked-elfs` must fail when no expected linked artifacts are available. Missing audit tools, stale compilation databases, incomplete artifact coverage, unknown instruction encodings and any policy violation return a nonzero exit status. Release and benchmark certification require **`audit_isa.py` exit `0`** across the complete architecture matrix.

## 7. Competitor Benchmark Harness, Workload Matrix & Falsifiable Phase-0 Shootout Gates

**Phase 0 must establish whether Ocelot earns its complexity.** The experiment isolates the contribution of the L1D-slab builder, the two-key BCH escape, and Packet-0 `PinSketch`. Each component competes against its own ablation and independently optimized upstream implementations on identical inputs.

Throughout this section, `[Measured]` identifies published measurements or results backed by archived benchmark runs, `[Ceiling / Model]` identifies analytical estimates and simulated network conditions, and `[Phase-0 Target]` identifies experimental requirements and acceptance thresholds. No Ocelot performance result is assumed in advance.

### 7.1 Quiet Pinned Benchmark Protocol (9980X + Apple Silicon)

#### Hardware and execution controls

[Phase-0 Target] Run the release shootout on an idle `AMD Ryzen Threadripper 9980X` (`64C/128T`), Apple Silicon ARM64, and a separately validated baseline `ARMv8.0-A` configuration. Publish results separately for each host and ISA.

| Platform | Affinity and execution policy | Required sweeps |
|---|---|---|
| Linux `9980X` | Inspect `lscpu -e=CPU,CORE,SOCKET,NODE,CACHE` and SMT sibling masks. Reserve one physical core for housekeeping. Select one logical CPU per remaining physical core. Pin the process with `taskset -c` and each worker with `pthread_setaffinity_np`. | `1T` on a fixed physical core, `8T` within one CCD, `63T` across the remaining physical cores |
| Apple Silicon ARM64 | Record SoC, macOS version, P/E-core topology, power mode, thermal state and active ISA. Request performance-core scheduling with `QOS_CLASS_USER_INTERACTIVE`. macOS affinity hints do not guarantee physical pinning. Label these runs accordingly. | `1T`, `8T` where supported, and all available P-cores. Report mixed P/E-core runs separately. |
| Baseline `ARMv8.0-A` | Build baseline NEON translation units with `-march=armv8-a+simd`. Force the baseline dispatcher and inspect generated instructions for optional ISA leakage. Validate on baseline-capable hardware. Use Linux `taskset` wherever available. | `1T`, `8T` where supported, and available physical-core maximum |

[Phase-0 Target] The Linux runner uses topology-derived CPU lists, never an assumed contiguous logical CPU numbering scheme.

```bash
lscpu -e=CPU,CORE,SOCKET,NODE,CACHE
cat /sys/devices/system/cpu/cpu*/cpufreq/scaling_governor
cat /sys/devices/system/cpu/cpufreq/boost
taskset -c "$CPUSET_1T"  ./build/ocelot_bench --threads 1  --suite phase0
taskset -c "$CPUSET_8T"  ./build/ocelot_bench --threads 8  --suite phase0
taskset -c "$CPUSET_63T" ./build/ocelot_bench --threads 63 --suite phase0
```

Record unavailable frequency-control interfaces explicitly. Archive CPU model, microcode, kernel, compiler versions, effective flags, governor, boost state, power limits, NUMA placement, observed clocks, temperatures, context switches and affinity masks in `results/<run_id>.json`. Keep governor and boost settings identical between candidate, pinned `main`, and competitor runs.

#### Sampling and timing

[Phase-0 Target] Apply the following protocol to every implementation.

1. **Quiet host.** Require at least `60 s` of idle observation with less than `1%` unrelated CPU utilization on the selected cores. Suspend competing builds and background benchmarks. Reject runs affected by thermal throttling, unexpected worker migration or unrelated sustained load.
2. **Cold construction.** Start from resident, unsorted raw keys with no prepared sketch, index, hash cache or cursor state. Pre-fault pages, evict caches with an unrelated buffer at least `4x` the relevant last-level cache capacity, and time initialization, required allocation, hashing, index construction and coded-cell production. Exclude fixture generation and filesystem I/O.
3. **Warm construction.** Rebuild from the same resident keys without cache eviction. Reset all algorithmic state. Keep this distinct from reconciliation against an already maintained sketch.
4. **Incremental maintenance.** Apply deterministic batches of `4,096` valid inserts and deletes to prepared state. Report insert and delete separately in `ns/op`, including every maintained syndrome, checksum and index update. Rebuild an independent reference snapshot afterward.
5. **Decode.** Time subtraction, peeling, algebraic solving, membership classification, verification and materialization of both directional difference lists. Record successful completion, additional-cell requests, retries and fallback work.
6. **Sampling.** Use `10` untimed warm-ups and at least `100` independent paired observations per scored configuration. Rotate implementation order using a seeded permutation. Batch sub-microsecond operations until the timed interval exceeds `10 ms`. Use monotonic elapsed time and retain every valid observation.
7. **Statistics.** Publish nearest-rank p10, median, p95 and p99, sample count, minimum, maximum and paired bootstrap confidence intervals. Report elapsed time and aggregate throughput separately. Never multiply a `1T` result by the worker count to manufacture an MT measurement.

For implementations without native parallel construction, report their native `1T` result and an independently verified sharded implementation where the algorithm supports merging. Charge partitioning and reduction costs. Mark unsupported modes `N/A` in the frozen coverage manifest.

#### Canonical CSV and ratchet-only verification

[Phase-0 Target] `bench/ocelot_bench.cpp` and the language-specific runners emit a common raw-observation schema under `results/*.csv`. Every row is traceable to an immutable build manifest and input fixture.

```csv
schema,run_id,git_sha,manifest_sha256,host,isa,cpuset,threads,impl,upstream_sha,profile,policy,state,cache,layout,n_a,n_b,d,seed,rep,phase,ops,prefix_cells,cells_used,cells_sent,build_ns,insert_ns_op,delete_ns_op,decode_ns,encode_cells_s,decode_cells_s,app_tx_bytes,app_rx_bytes,quic_overhead_bytes,udp_overhead_bytes,ipv4_overhead_bytes,ipv6_overhead_bytes,datagrams,rtt_us,link_bps,rounds,completion_ns,peak_live_bytes,hot_allocs,verified,status,trace_sha256
```

Store serialized message traces alongside their digests. Derive summaries from the raw rows in a separate reporting step. The verifier independently recomputes percentiles, byte totals, throughput ratios and workload weights.

Adapt the fail-closed verification pattern from `wirehair-v3-pencil/scripts/verify_perf_gates.py` into Ocelot's own `scripts/verify_perf_gates.py`.

```bash
python3 scripts/verify_perf_gates.py --selftest-only

python3 scripts/verify_perf_gates.py results/candidate.csv \
    --baseline-csv results/main-pinned.csv \
    --strict-coverage \
    --release-mode \
    --check-source .
```

| Permanent invariant | `[Phase-0 Target]` Mechanical enforcement |
|---|---|
| Strict CSV integrity | Reject missing or duplicate columns, malformed rows, non-finite values, invalid denominators, duplicate trial keys, unverified results and missing required coverage. |
| Immutable baseline | Pin the `main` commit, CSV SHA-256, hardware configuration, compiler manifest and workload version. Reject self-comparison, identical file digests and incompatible baselines. |
| Throughput floor | Candidate throughput must be at least `0.95x` the pinned `main` floor for every matched timing configuration. |
| Latency ceiling | Candidate median, p95 and p99 must each remain at most `1.05x` their corresponding pinned `main` ceilings. |
| Wire and correctness | No timing-noise allowance for deterministic serialized byte counts, golden vectors, silent mismatches or allocation invariants. |
| Zero tail cliffs | For fixed-work codec trials, require `L99 >= 0.70x L10` independently for construction and decoding at every supported thread count. Missing partners fail verification. |
| Ratchet-only updates | Preserve the strongest accepted throughput floors and lowest accepted latency ceilings across releases. Reject CLI overrides that loosen the `5%` noise band or any absolute Phase-0 requirement. |
| Spec Anchor fidelity | `--check-source` verifies the frozen `AGENTS.md` Spec Anchor and its production implementation invariants. Missing files, altered required clauses or bypassed checks fail closed. |

Define Ocelot's tail rates using identical work $`W`$ and the measured elapsed-time quantile $`Q_q(t)`$.

```math
L_q=\frac{W}{Q_q(t)},\qquad
L_{99}\ge 0.70L_{10}.
```

The inverse-time definition makes a slow p99 tail observable. Apply it to fixed-prefix CPU work, independently of simulated network delays and variable rateless stopping lengths.

[Phase-0 Target] The source audit checks the deterministic widened-integer sampler, frozen wire field widths and endianness, production ISA dispatch paths, absence of floating-point sampling and binary-heap construction, and zero hot-path allocations. Inspect baseline ARM object code for unintended `PMULL64`, SHA3 or SVE instructions. Check the `COMPACT_16B` serializer against byte-level golden vectors. Include verifier self-tests that deliberately corrupt each invariant and require a nonzero exit.

The initial accepted Phase-0 run establishes the first pinned baseline. Subsequent releases cannot silently replace it with a slower reference.

### 7.2 Fair Head-to-Head Competitor Suite (Zero Strawman Handicaps)

#### Frozen upstream implementations

[Phase-0 Target] Freeze the following upstream revisions in `bench/competitors.lock`, including transitive dependencies and compiler versions. These are the shootout pins recorded in the local competitor inventory.

| Competitor | Immutable upstream revision | Release build and integration |
|---|---|---|
| [`bitcoin-core/minisketch`](https://github.com/bitcoin-core/minisketch) | `d44dca4e3f64a8db6335e444fdbb6da2d15a028b` | CMake Release, `-DMINISKETCH_FIELDS=64`, `-O3 -DNDEBUG -march=native`. Link the C API directly. Enumerate supported implementations and select the fastest validated implementation on separate calibration inputs. |
| [`yangl1996/riblt`](https://github.com/yangl1996/riblt) | `4afa6bc06cb2237d9ea273a51d97a7e05b3f573b` | Official MIT SIGCOMM 2024 Go reference. `go build -trimpath -pgo=off -ldflags="-s -w"` with `GOAMD64=v4` on the 9980X. Native Go runner with fixed-width symbols and `GOMAXPROCS` matching the worker budget. |
| [`hoytech/riblet`](https://github.com/hoytech/riblet) | `bfdb52a4727a8fdfcb59ce2e03d2118e73a329a2` | `clang++ -std=c++20 -O3 -DNDEBUG -march=native` with OpenSSL `libcrypto`. Call `src/RIBLT.h` directly against in-memory keys. Preserve upstream hashing and mapping. |
| [`samWighton/rateless_iblt`](https://github.com/samWighton/rateless_iblt) | `e71c26b48bbc8eac917e24b63d0c11f5cd076681` | Rust `riblt` crate. `RUSTFLAGS="-C target-cpu=native -C opt-level=3 -C codegen-units=1" cargo build --release --locked` through a pinned benchmark workspace. Batch FFI calls or use a native Rust runner. |
| [`hoytech/negentropy`](https://github.com/hoytech/negentropy) | `fe0bb8ad4d636776e2e16c4f2369c4eae47f1b34` | `clang++ -std=c++20 -O3 -DNDEBUG -march=native`. Use `cpp/negentropy.h`, native binary Protocol V1, and both sorted and initially unsorted storage. |

Use the same Clang release and optimization level for Ocelot's production C99-ABI library and C++ competitors. Disable experimental hooks, sanitizers, PGO, LTO and `-ffast-math` in scored release runs. On Apple Silicon substitute `-mcpu=native` for the x86 native target flags. For baseline ARM use `-march=armv8-a+simd`, Rust `-C target-cpu=generic` and Go `GOARM64=v8.0`, with optional runtime acceleration disabled for the baseline comparison.

#### Identical key representation and completion contract

[Phase-0 Target] Every implementation receives the same fixture of unique, nonzero unsigned `64-bit` identifiers serialized as `LE64`. Generate the identifiers once outside timed regions from a recorded deterministic seed, rejecting zero and duplicates. Zero is excluded because `minisketch` requires nonzero field elements.

- **Ocelot and `minisketch`** consume the same field elements directly.
- **Go, Rust and C++ RIBLT** consume the identical eight key bytes through their native symbol types. Preserve each implementation's production hash and checksum semantics.
- **`negentropy`** receives the same identifiers embedded injectively into its mandatory `32 B` ID field by appending `24` zero bytes. Supply identical deterministic ordering metadata to every adapter. Charge the actual Protocol V1 encoding, including full IDs whenever emitted.
- **Every decoder** must produce the complete, directionally correct $`A\setminus B`$ and $`B\setminus A`$ sets. Charge membership lookups needed to classify undirected `minisketch` roots. Compare the result with an independent sorted-set oracle outside the timer.

Use an equivalent end-to-end verification requirement for every strategy. Include all protocol verification bytes and computation in scored results. The independent benchmark oracle must never inform a decoder that it should request more data.

#### Capacity-extensible `minisketch`

[Phase-0 Target] Publish three distinct `minisketch` strategies.

| Strategy | Capacity policy | Interpretation |
|---|---|---|
| `minisketch_exact` | $`c=d`$ for nonempty differences. Use an equality-check-only control for $`d=0`$. | Clairvoyant algebraic wire reference. Excluded from unknown-$`d`$ winner selection. |
| `minisketch_extend` | Start at `32` syndromes and extend through `64`, `128`, `256`, `512`, continuing geometrically until verified completion. | Real protocol-level capacity extension with retained prefixes. |
| `minisketch_tuned` | Calibrate the initial capacity, extension factor and precomputation policy on disjoint training fixtures. Freeze them before the scored run. | Strongest deployable workload-specific alternative, including conservative first-flight provisioning. |

[Ceiling / Model] A `64-bit` capacity-$`c`$ sketch contains $`8c`$ syndrome bytes. Extending from $`c_1`$ to $`c_2`$ requires only $`8(c_2-c_1)`$ additional syndrome bytes when the prefix is retained.

Charge the actual CPU cost of producing extensions, maintaining additional precomputed capacity, unsuccessful decoding attempts, verification and extension requests. Preserve the prefix on both peers. Allow speculative streaming of additional syndromes, charging any surplus transmission. An underestimated initial capacity is a recoverable protocol event.

#### RIBLT and range-reconciliation controls

[Phase-0 Target]

- **Go `riblt`** exercises both fixed-prefix construction and the native incremental `ProduceNextCodedSymbol` / `AddCodedSymbol` / `TryDecode` path. Exclude process startup. Retain normal garbage collection during timed work.
- **C++ `riblet`** uses its in-memory construction and decode APIs without CLI startup, filesystem reads or disk serialization overhead.
- **Rust `rateless_iblt`** receives both a single-shot fixed-prefix decode benchmark and an unknown-$`d`$ batched-collapse strategy. Calibrate geometric checkpoint spacing on training data. Avoid requiring a complete collapse after every arriving cell.
- **`negentropy`** measures both cold sorting/index construction and reconciliation against an already maintained ordered index. Run uniformly scattered and timestamp-clustered differences. Count every actual request, range fingerprint, bound, ID list and response. Use binary frames without JSON or hexadecimal inflation.

`negentropy` represents the multi-RTT range-based reconciliation family relevant to `iroh` and `strfry`. Publish each protocol's actual transcript and latency independently, including regimes where ordered range reconciliation wins.

### 7.3 Full Benchmark Matrix, Wire Accounting & Declared Unknown-d Workloads

#### Cartesian parameter grid

[Phase-0 Target]

```math
\begin{aligned}
N &\in \{10^4,10^5,10^6,10^7\},\\
d &\in \{0,1,2,4,8,16,32,64,256,1000,10000,100000\},\\
T &\in \{1,8,63\},\\
\mathrm{RTT} &\in \{1,20,100\}\ \mathrm{ms}.
\end{aligned}
```

Define $`N=\lvert A\rvert`$ as the sender's input cardinality. Construct all `48` size/difference pairs using disjoint common, sender-only and receiver-only pools.

```math
\begin{aligned}
a &= \min\left(N,\left\lfloor d/2\right\rfloor\right),\\
\lvert A\cap B\rvert &= N-a,\\
\lvert A\setminus B\rvert &= a,\\
\lvert B\setminus A\rvert &= d-a,\\
\lvert B\rvert &= N+d-2a.
\end{aligned}
```

The $`(N=10^4,d=10^5)`$ case is explicitly asymmetric, with `10,000` sender keys and `90,000` receiver keys. Preserve both cardinalities in the CSV. Run additional one-sided insertion and deletion fixtures to exercise signed-count handling.

| Measurement | Unit | Included work |
|---|---|---|
| Cold and warm build | `ms` | Initialization, hashing, indexing, cursor generation, enabled algebraic accumulators and production of the requested prefix |
| Incremental insert/delete | `ns/op` | Every maintained cell, syndrome, checksum and index mutation |
| Decode | `ms` | Subtraction, failed attempts, peeling, BCH solving, verification and directional output |
| Coded-cell throughput | `cells/s` | Actual completed coded cells divided by elapsed construction or decode time |
| Cell expansion | `cells/diff` | Both minimum sufficient prefix and actual transmitted cells, reported separately |
| Serialized application cost | `B/session`, `B/diff` | Both directions, including all reconciliation control messages and surplus transmission |
| Transport cost | `B/session`, datagrams | QUIC, UDP and IPv4/IPv6 overhead reported separately |
| End-to-end completion | `ms`, application rounds | Replay of measured CPU events and serialized messages through the declared network model |
| Memory | `B`, allocations | Peak live storage, prepared-state footprint, workspace and hot-path allocations |

For $`d=0`$, report equality-reconciliation latency, cells and bytes per session. All per-difference measures are undefined and must remain `N/A`.

#### Exact application-wire accounting

**[Phase-0 Target] The `<= 24 B/diff` gate applies to total serialized reconciliation application bytes in both directions.** It includes the complete Ocelot protocol payload and excludes QUIC, UDP and IP transport framing.

For `COMPACT_16B`, count every transmitted coded cell at its actual `16 B` serialized width. Define $`C_{\mathrm{sent}}`$ as the number of transmitted cells, including surplus cells already dispatched before the sender receives the stop signal.

```math
\begin{aligned}
B_{\mathrm{app}}={}&16C_{\mathrm{sent}}
+B_{\mathrm{header}}
+B_{\mathrm{syndromes}}
+B_{\mathrm{verification}}\\
&+B_{\mathrm{requests}}
+B_{\mathrm{continuations}}
+B_{\mathrm{stop}}
+B_{\mathrm{fallback}}
+B_{\mathrm{other}}.
\end{aligned}
```

Count every serialized byte exactly once. Include session parameters, length fields, nonces, profile identifiers, the optional `256 B` Packet-0 `PinSketch`, the `8 B` $`S_3`$ escape when separately transmitted, and application-level retries. If a Packet-0 syndrome already supplies $`S_3`$, charge its physical encoding once.

Exclude reconciled object bodies and subsequent application data transfer for every implementation. Preserve all IDs exchanged by the reconciliation protocol itself.

For competitors without a prescribed wire format, freeze a documented lossless adapter. Retain the original symbol and checksum widths. Allow efficient signed count-residual encoding using ZigZag and unsigned variable-length integers. Publish adapter schemas and round-trip serialization tests.

[Ceiling / Model] Illustrative payload arithmetic at $`d=1,000`$ and $`C_{\mathrm{sent}}=1,350`$ follows.

| Encoding | Serialized component bytes | Remaining allowance under the `24,000 B` application budget |
|---|---:|---:|
| Exact-capacity `minisketch` | `8,000 B` | `16,000 B` |
| `COMPACT_16B` cells | `21,600 B` | `2,400 B` |
| `COMPACT_16B` cells plus separate $`S_3`$ | `21,608 B` | `2,392 B` |
| `COMPACT_16B` cells plus `256 B` Packet-0 and separate $`S_3`$ | `21,864 B` | `2,136 B` |
| `20 B` RIBLT cells | `27,000 B` | `3,000 B` over budget |

These examples omit the remaining protocol fields. The gate verifier consumes complete captured application transcripts.

[Ceiling / Model] At exactly `1.50` cells per difference, compact cells alone consume `24 B/diff`. At $`d=1,000`$, adding even a separate `8 B` syndrome raises the total to `24,008 B`. The cell-expansion and application-byte gates are therefore independent requirements.

#### QUIC transport and completion-latency model

[Ceiling / Model] Replay every implementation over an established QUIC v1 connection with the following frozen settings.

| Parameter | Model |
|---|---|
| RTT | `1 ms` DC/LAN, `20 ms` regional WAN, `100 ms` intercontinental/mobile |
| Link rate | `100 Mbit/s` and `1 Gbit/s`, symmetric full duplex |
| Datagram limit | `1,200 B` maximum UDP payload, including QUIC framing and authentication |
| QUIC packet | Short header, `8 B` destination connection ID, `4 B` packet number, `16 B` AEAD tag |
| STREAM framing | Actual encoded stream ID, offset and length using QUIC variable-length integers |
| UDP/IP | `8 B` UDP header and either `20 B` IPv4 or `40 B` IPv6 base header |
| Primary replay | Established connection, sufficient flow-control credit, zero packet loss, no handshake or connection-establishment charge |
| ACK policy | One ACK after every two ACK-eliciting packets or a `1 ms` delayed-ACK timer, whichever occurs first. Serialize ACK frames explicitly. |

Packetize actual application frames, including frames spanning multiple datagrams. Record ACK-only packets, padding and retransmitted bytes separately. The primary comparison uses a paced, lossless link with sufficient congestion-window credit to isolate application-round dependencies.

For $`P`$ total datagrams across both directions, define $`B_{\mathrm{QUIC}}`$ as measured QUIC overhead including packet headers, authentication tags, STREAM framing, ACK frames, padding and any transport retransmission bytes.

```math
\begin{aligned}
B_{\mathrm{IPv4,total}}&=B_{\mathrm{app}}+B_{\mathrm{QUIC}}+28P,\\
B_{\mathrm{IPv6,total}}&=B_{\mathrm{app}}+B_{\mathrm{QUIC}}+48P.
\end{aligned}
```

The simulator maintains independent sender CPU, receiver CPU and per-direction link availability timelines. For packet $`i`$ of actual IP length $`b_i`$ on a link of rate $`R`$,

```math
\begin{aligned}
t_i^{\mathrm{start}}
&=\max(t_i^{\mathrm{ready}},t_{i-1}^{\mathrm{finish}}),\\
t_i^{\mathrm{finish}}
&=t_i^{\mathrm{start}}+\frac{8b_i}{R},\\
t_i^{\mathrm{arrival}}
&=t_i^{\mathrm{finish}}+\frac{\mathrm{RTT}}{2}.
\end{aligned}
```

Start the completion clock when the requesting peer initiates reconciliation. Stop when that peer has verified and materialized both directional difference lists. Count stop messages and all application bytes dispatched before the remote sender observes cancellation.

- **Streaming RIBLT** overlaps construction, transmission and peeling. Charge additional requests whenever the selected pacing or credit policy requires them.
- **Packet-0 `PinSketch`** receives a one-RTT completion only when the trace actually completes without a second request. A stalled continuation incurs its real network dependency.
- **Extensible `minisketch`** pays for each feedback-dependent extension. Speculative extensions may overlap with CPU and network work.
- **`negentropy`** follows its actual interactive range exchange until completion.

Freeze streaming windows, batch sizes, extension schedules and cancellation policies before running the holdout workload. A sender cannot consult the true $`d`$ or the eventual sufficient prefix. Publish minimum sufficient bytes and actual transmitted bytes separately.

#### Declared unknown-$`d`$ workloads

[Ceiling / Model] The following are synthetic, preregistered traffic mixtures. They make no claim about the observed distribution of any deployed service.

| Difference $`d`$ | W1 — P2P relay / mempool | W2 — Nostr event sync | W3 — CRDT / DB anti-entropy |
|---:|---:|---:|---:|
| `0` | `15%` | `8%` | `5%` |
| `1` | `15%` | `4%` | `3%` |
| `2` | `15%` | `5%` | `4%` |
| `4` | `15%` | `6%` | `5%` |
| `8` | `12%` | `8%` | `6%` |
| `16` | `12%` | `9%` | `7%` |
| `32` | `12%` | `10%` | `10%` |
| `64` | `1%` | `12%` | `10%` |
| `256` | `1%` | `13%` | `12%` |
| `1,000` | `1%` | `12%` | `18%` |
| `10,000` | `0.5%` | `9%` | `12%` |
| `100,000` | `0.5%` | `4%` | `8%` |
| **Total** | **`100%`** | **`100%`** | **`100%`** |

| Workload | Primary scored configuration | Fixture semantics |
|---|---|---|
| **W1 — P2P relay / mempool** | $`N=10^6`$, maintained state, `20 ms`, `100 Mbit/s` | Uniformly scattered identifiers. `96%` of sessions have $`d\le32`$ and `4%` represent catch-up. |
| **W2 — Nostr event sync** | $`N=10^5`$, maintained state, `100 ms`, `100 Mbit/s` | Differences occupy the newest chronological range. Give `negentropy` its prepared sorted index. Repeat with scattered differences as a sensitivity control. |
| **W3 — CRDT / DB anti-entropy** | $`N=10^6`$, cold state, `1 ms`, `1 Gbit/s` | Uniformly scattered divergent records, including substantial partition-heal events. |

[Phase-0 Target] Sweep every workload at all three RTTs and both link rates. Use the named primary configurations for the decision tree. Publish the remaining combinations as sensitivity results.

Use the same deterministic fixture seeds, difference sets, peer roles and network conditions for every competitor. Reserve disjoint training and holdout seeds. Freeze tuning decisions and workload weights before opening the holdout results.

Let $`w_d`$ be the declared probability mass and $`n_d`$ the number of paired trials for bucket $`d`$. Compute the workload completion-time distribution directly from individual observations.

```math
\begin{aligned}
F_W(t)
&=\sum_d \frac{w_d}{n_d}
\sum_{j=1}^{n_d}\mathbf{1}[T_{d,j}\le t],\\
Q_p(W)
&=\inf\{t:F_W(t)\ge p\},\\
\overline{B}_W
&=\sum_d\frac{w_d}{n_d}\sum_{j=1}^{n_d}B_{\mathrm{app},d,j}.
\end{aligned}
```

Report workload-weighted p50, p95 and p99 completion latency, p50 and p95 application bytes, mean application bytes per session, actual one-RTT completion probability and fallback frequency. Include equality sessions in the workload statistics. Never average per-bucket percentiles or discard failed attempts.

### 7.4 Falsifiable Phase-0 Go / Narrow / Kill Decision Tree

#### Mandatory component ablations

[Phase-0 Target] Build all four Ocelot variants from the same production source and compiler configuration.

| Variant | L1D-slab RIBLT | Two-key $`S_3`$ escape | Packet-0 `PinSketch` |
|---|:---:|:---:|:---:|
| `R` | Yes | No | No |
| `S` | Yes | Yes | No |
| `P` | Yes | No | Yes |
| `PS` | Yes | Yes | Yes |

Run identical seeded cases across the four variants. Record successful algebraic completions, false candidate rejections, cells saved, bytes saved, additional CPU time, fallback frequency and avoided network rounds. For the two-key escape, publish separate results for $`d=2`$ and for larger differences that leave a two-key residual after peeling.

#### Absolute correctness, construction and wire gates

[Measured] [Yang, Gilad and Alizadeh, *Practical Rateless Set Reconciliation*, SIGCOMM 2024](https://arxiv.org/abs/2402.02668) report `294 ms` for constructing a sketch over one million identifiers with `1,000` differences on one Xeon E5-2697 v4 core. This supplies historical context. The speedup gate uses freshly measured, same-host Go and Rust implementations.

[Ceiling / Model] Under $`\rho(k)=2/(k+2)`$, constructing a prefix of $`m`$ cells over $`N`$ identifiers requires the following expected number of cell updates.

```math
\mathbb{E}[U(N,m)]=2N(H_{m+1}-1).
```

At $`N=10^6`$ and $`m=1,350`$, this is approximately `13.57 million` updates. The `100 ms` construction target implies approximately `135.7 million` updates/s. The `30 ms` stretch target implies approximately `452.3 million` updates/s.

| Gate | `[Phase-0 Target]` Exact passing condition | Failure consequence |
|---|---|---|
| **G0 — Soundness** | `0` silent false reconciliations across at least `1,000,000` randomized and crafted trials replayed across all supported profiles and ISAs. `0` cross-ISA golden-vector mismatches. | Block every affected variant. Fix and repeat the complete correctness suite before accepting performance results. |
| **G1 — Cold build** | Native 9980X `1T` cold-build median `<= 100 ms` at $`N=10^6,d=1,000,m=1,350`$. Stretch `<= 30 ms`. Include every enabled accumulator and required initialization. | Eliminate the failing variant from release consideration. |
| **G2 — Construction throughput** | At the same fixed-prefix anchor, achieve `>= 5x` the coded-cell/s of **each** of Go `yangl1996/riblt` and Rust `samWighton/rateless_iblt`, measured on the same pinned core. | Eliminate the failing variant. Publish C++ `riblet` results alongside both references. |
| **G3 — Cell expansion** | `COMPACT_16B` mean transmitted cells/diff `<= 1.50` independently at each $`d\in\{1,000,10,000,100,000\}`$ and applicable $`N`$. | Eliminate the failing wire strategy. |
| **G4 — Serialized application cost** | `COMPACT_16B` mean total application bytes/diff `<= 24` independently at the same large-$`d`$ points. Include both directions and actual surplus transmission under the frozen primary replay policies. | Eliminate the failing wire strategy, even if G3 passes. |
| **G5 — Portability and regression** | All required native and baseline ISA vectors pass. `--check-source` succeeds. No production hot-path allocations. Every established pinned floor passes the `5%` limit and `L99 >= 0.70x L10`. | Block release until resolved. |

The `9980X` is the absolute construction-gate host. Apple Silicon and baseline `ARMv8.0-A` receive independent correctness, throughput, wire and regression reports. Preserve same-host comparisons throughout.

[Phase-0 Target] Split the correctness corpus into at least `500,000` randomized cases and `500,000` crafted cases. Exercise equality, one-sided differences, opposite-sign pairs, colliding checksums, zero residual syndromes, repeated candidate roots, over-capacity sketches, sampler endpoints, malformed lengths and truncated streams. Verify the full directional result independently of the production acceptance checks.

Cross-ISA golden vectors cover sampler indices, serialized headers, coded cells, syndrome encodings, terminal status and canonicalized directional outputs. A decoder returning `NEED_MORE` or rejecting inconsistent input must never be recorded as a successful reconciliation.

#### Application-level advantage and component survival

For a declared workload $`W`$, let $`T_X`$ denote the weighted p95 completion latency of strategy $`X`$, and $`B_X`$ its weighted mean application bytes per session.

Define the external competitor set $`\mathcal E`$ to include the tuned pure Go, C++ and Rust RIBLT strategies and the capacity-extensible `minisketch` strategies. The exact-capacity oracle remains a separately reported reference.

[Phase-0 Target] A candidate earns an application-level win against comparison set $`\mathcal C`$ through either of the following paths.

**Latency path**

```math
T_X\le 0.80\min_{Y\in\mathcal C}T_Y.
```

**Wire path at matched one-RTT latency**

```math
B_X\le 0.90\min_{Y\in\mathcal C_1}B_Y,
\qquad
T_X\le\min_{Y\in\mathcal C_1}T_Y.
```

Here $`\mathcal C_1`$ contains the qualifying one-RTT strategies from the comparison set. Require the candidate and each qualifying comparator to complete at least `95%` of the entire workload in one application exchange. Include every session, extension and fallback in the byte and latency statistics. The wire path requires qualifying representatives from both the pure RIBLT and extensible `minisketch` families. For a single-component ablation, require the paired control to qualify.

Use the best competing result for each metric. Never select a different initial capacity or a different competitor separately for each hidden $`d`$ bucket.

| Component or decision | `[Phase-0 Target]` Binary survival rule |
|---|---|
| **Keep always-on `+8 B` $`S_3`$** | For `S` versus `R`, or `PS` versus `P`, require `>= 10%` lower workload p95 completion latency **or** `>= 10%` fewer mean application bytes at matched one-RTT latency on at least one declared workload. Require no more than `5%` regression in either metric on every other declared workload. Otherwise remove the escape from that path. |
| **Keep Packet-0 `PinSketch`** | For `P` versus `R`, or `PS` versus `S`, require `>= 20%` lower workload p95 completion latency **or** `>= 10%` fewer mean application bytes at matched one-RTT latency. Charge the entire `256 B` sketch and its maintenance cost. Otherwise remove Packet-0. |
| **GO — Full hybrid** | A surviving `P` or `PS` passes G0–G5 and the application-level win against both $`\mathcal E`$ and the strongest eligible Ocelot variant without Packet-0 on the **same** declared workload. Retain $`S_3`$ only if its paired ablation also passes. |
| **NARROW — L1D-slab SIMD RIBLT** | If the full hybrid fails, ship `S` or `R` only if it passes G0–G5 and achieves the `20%` latency or `10%` matched-one-RTT wire advantage against $`\mathcal E`$ on at least one declared workload. Retain $`S_3`$ only when its ablation passes. |
| **KILL — Stop/archive** | No correctness-qualified variant establishes the required construction, throughput, wire and application-level advantage. Archive the experiment and publish the negative result. |

[Phase-0 Target] Reproduce every claimed application-level win in a second independent quiet-host run with fresh holdout seeds and the same frozen policies. Publish the complete `negentropy` comparison, including any workload where its ordered index wins. Limit deployment claims to the regimes demonstrated by the shootout.

#### Mechanical decision tree

```mermaid
flowchart TD
    A["Freeze upstream SHAs, fixtures, policies and benchmark manifests"]
    B{"G0 passes across all profiles and ISAs? (0 silent errors in at least 1M trials)"}
    C["Block affected variants, correct defects and rerun correctness"]
    D{"Any sound variant passes G1-G5? (build, throughput, wire and regression)"}
    E["Evaluate R, S, P and PS on the frozen workload mixtures"]
    F{"Does the S3 escape pass its paired ablation?"}
    G["Keep S3 only on passing paths"]
    H["Remove the S3 escape from failing paths"]
    I{"Does Packet-0 pass its paired ablation?"}
    J{"Full hybrid beats the best external and internal controls? (20% p95 or 10% bytes at matched 1 RTT)"}
    K{"Slab RIBLT with or without S3 beats the best external controls? (20% p95 or 10% bytes at matched 1 RTT)"}
    L["GO — Ship the surviving full hybrid"]
    M["NARROW — Ship L1D-slab SIMD RIBLT with only proven components"]
    N["KILL — Archive the experiment and publish the evidence"]

    A --> B
    B -->|No| C
    C -->|Corrected| B
    C -->|Unresolved at Phase-0 close| N
    B -->|Yes| D
    D -->|No| N
    D -->|Yes| E
    E --> F
    F -->|Yes| G
    F -->|No| H
    G --> I
    H --> I
    I -->|Yes| J
    I -->|No| K
    J -->|Yes| L
    J -->|No| K
    K -->|Yes| M
    K -->|No| N
```

**[Phase-0 Target] Phase 0 closes with a written `GO`, `NARROW` or `KILL` decision.** Archive the competitor lockfile, build manifests, raw CSVs, golden vectors, serialized transcripts, workload-weighted percentile tables, component ablations and verifier output together. Missing evidence leaves a gate unproven. Bindings, integration work and the `v1.0` ABI freeze proceed only for the surviving design.

## 8. Cross-Pollination Audit (`Wirehair V3` / `Serval` / `Cheetah` / `Lynx` -> `Ocelot`)

This section audits all four sibling repositories on disk (`/home/catid/wave3/wirehair-v3-pencil/`, `/home/catid/wave3/serval/`, `/home/catid/wave3/cheetah-odd-s/`, and `/home/catid/wave3/lynx/`) to separate **Direct Code Reuse**, **Adapted Math / Algorithmic Breakthroughs**, and **Explicit Non-Fits** so the 24-hour sprint harvests verified primitives without introducing invalid analogies from known-index erasure coding into unknown-key set reconciliation.

### 8.1 Deep Audit: Wirehair V3 -> Ocelot

**Primary finding.** Wirehair V3 supplies the arithmetic, keyed hashing, workspace management, and ISA isolation machinery Ocelot needs. Its sparse decoder supplies an efficient traversal pattern. The algebraic decoder requires a different construction because an unknown reconciliation key determines its own incidence column.

All Wirehair paths below are relative to `/home/catid/wave3/wirehair-v3-pencil/`. References identify the inspected working-tree implementations, which contain changes beyond the local Git `HEAD`.

#### 8.1.1 Polynomial-basis arithmetic — Direct Code Reuse

Wirehair V3 and Ocelot share the exact field representation

```math
F=\mathbb F_2[T]/(p(T)),\qquad
p(T)=T^{64}+T^4+T^3+T+1.
```

The reduction constant is `0x1B`, with the least significant bit representing the constant coefficient. Consequently, multiplication, squaring, inversion, and polynomial reduction transfer without a basis conversion.

**[Measured]** The following audit combines source inspection with Clang `20.1.8` assembly generation at `-O3`. The x86 checks used the original kernel translation units. The AArch64 check cross-compiled the isolated original NEON multiplication helper and its dependencies. Instruction counts describe the generated multiplication routines, without implying Ocelot throughput.

All kernel paths in this table are relative to `codec/v3/kernels/`.

| Backend | Source Path / Symbol | Verified implementation | Verdict |
|---|---|---|---|
| Scalar | `wh3_kernels_scalar.cpp:478` — `scalar_gf64_mul_64` | 4-bit Horner evaluation, 16-entry multiplier table, `kRed4` reduction LUT | **Direct Code Reuse** |
| SSSE3 | `wh3_kernels_ssse3.cpp:570` — `ssse3_gf64_mul_pair128`, `ssse3_gf64_mul_64` | 8 legacy XMM `PCLMULQDQ` products and 4 `PSHUFB` corrections per strip | **Direct Code Reuse** |
| AVX2 | `wh3_kernels_avx2.cpp:559` — `avx2_gf64_mul_256`, `avx2_gf64_mul_64` | 8 XMM carry-less products and 2 YMM `VPSHUFB` corrections | **Direct Code Reuse** |
| AVX2 + GFNI | `wh3_kernels_avx2_gfni.cpp:480` — `avx2_gf64_mul_strip`, `avx2_gfni_gf64_mul_64` | Same narrow-product arithmetic with vectorized reduction | **Direct Code Reuse** |
| AVX-512 | `wh3_kernels_avx512.cpp:537` — `avx512_gf64_mul_vec`, `avx512_gf64_mul_64` | 8 XMM carry-less products and 1 ZMM `VPSHUFB` correction | **Direct Code Reuse** |
| AVX-512 + GFNI | `wh3_kernels_avx512_gfni.cpp:687` — `avx512_gf64_mul_vec`, `avx512_gfni_gf64_mul_64` | 2 ZMM `VPCLMULQDQ` instructions and 1 ZMM `VPSHUFB` correction | **Direct Code Reuse** |
| ARMv8.0-A NEON | `wh3_kernels_neon.cpp:746–859` — `neon_mul4_bytes`, `neon_gf64_mul_strip`, `neon_gf64_mul_64` | 57 byte-polynomial `PMULL .8H` instructions. Zero Crypto `PMULL64`, SVE, or SHA3 instructions in the inspected helper | **Direct Code Reuse** |

**The AVX-512 distinction matters.** Plain AVX-512 deliberately retains 128-bit carry-less products. The wide `VPCLMULQDQ` implementation resides in the separately gated `avx512_gfni` translation unit. GFNI and wide carry-less multiplication have independent CPU feature bits.

**[Ceiling / Model] Reduction identity.** For an unreduced carry-less product $`P=L+T^{64}H`$, the first fold uses

```math
T^{64}\equiv 1+T+T^3+T^4
=(1+T)(1+T^3)\pmod{p(T)}.
```

Compute $`Q=H+TH`$, then combine $`L+Q+T^3Q`$ with the LUT correction for overflow beyond the field word. The highest possible product degree is $`126`$, so the high-word nibble indexes only eight reachable correction entries. Preserve Wirehair's exact shuffle table.

The NEON implementation transposes eight field elements into byte planes, performs a low-half, high-half, and XOR-half Karatsuba decomposition, then folds the upper product bytes through `0x1B`. Its multiplication budget is $`3\cdot16+9=57`$ byte-polynomial multiplies per strip. Mandatory AdvSIMD byte multiplication remains available on baseline ARMv8.0-A.

**[Measured]** An independent polynomial long-division check matched the scalar Horner and SIMD reduction formulas on all 4,096 monomial basis pairs and 1,024 additional operand pairs. A separate irreducibility check passed the degree-64 Rabin conditions. The computed absolute-trace mask was `0xA000000000000000`, giving

```math
\operatorname{Tr}_{F/\mathbb F_2}(c)=c_{63}\oplus c_{61}.
```

##### The necessary adaptation — independent per-key products

**[Ceiling / Model]** The existing `Wh3KernelTable::gf64_mul_64` contract in `codec/v3/wh3_kernels.hpp:196` multiplies eight field elements by **one shared scalar**. Ocelot needs independent products across keys for $`x_i^3=x_i^2x_i`$ and successive odd powers.

Add private `gf64_mul_vec`, `gf64_square_vec`, and `gf64_cube_xor_batch` operations.

- **x86.** Supply a second operand vector and select matching low/low and high/high products. Preserve the reduction and packing logic. The wide AVX-512 helper already uses immediate selectors `0x00` and `0x11`.
- **NEON.** Transpose both operand vectors and replace the shared multiplier's `vdup_lane_p8` broadcasts with corresponding byte planes. Re-audit register pressure and generated instruction counts.
- **Scalar.** Reuse `codec/v3/wh3_pencil_solver.cpp` functions `gf64_sq_scalar`, `gf64_mul_reg`, `gf64_inv_egcd_scalar`, and the Itoh–Tsujii addition chain in `gf64_inv_kt`. Reject zero denominators before inversion.
- **PinSketch.** Compute $`q_i=x_i^2`$ once, initialize $`v_i=x_i`$, and repeatedly update $`v_i\gets v_iq_i`$ while horizontally XOR-reducing each odd power.

**[Phase-0 Target]** Require bit-identical results across every enabled backend, including partial batches, unaligned inputs, zero, the highest basis bit, and independently generated multiplication and inversion known-answer tests. Measure the new per-key kernels separately from Wirehair's shared-scalar kernels.

#### 8.1.2 Batched SipHash-2-4 — Direct Code Reuse

`codec/v3/wh3_prf.cpp` contains the portable reference and domain-separation machinery.

| Source symbol | Ocelot application |
|---|---|
| `wh3_siphash24_u64` at line 1343 | Reference SipHash-2-4 over a canonical little-endian 64-bit message |
| `wh3_derive_prf_keys` at line 1368 | Session subkey derivation structure with distinct application domains |
| `SipStreamBatch::next_u64` at line 82 | Buffered counter-mode generation |
| `Wh3KernelTable::siphash24_batch` | Independent key hashing for singleton checks and deterministic sampler seeds |
| `Wh3KernelTable::siphash24_counter_batch` | Consecutive counter generation under a fixed key |

**[Measured]** The SIMD implementations reside in the kernel files. `ssse3_siphash_2` and `neon_siphash_2` process two messages, `avx2_siphash_4` processes four, and `avx512_siphash_8x2` interleaves two eight-message groups.

**Adapted Math / Algorithmic Breakthrough.** Replace Wirehair's descriptor and packet-ID domains with versioned Ocelot domains for independent sampler, singleton-checksum, and final-verification subkeys. For each key $`x`$, derive

```math
r_x=\operatorname{SipHash}_{K_{\mathrm{sample}}}(x),\qquad
h_x=\operatorname{SipHash}_{K_{\mathrm{check}}}(x),\qquad
g_x=\operatorname{SipHash}_{K_{\mathrm{verify}}}(x).
```

Use $`r_x`$ to initialize the deterministic per-key RIBLT sampler. Recomputing the same key's stream must reproduce every cell position regardless of batch partitioning, ISA, thread count, or arrival order.

The existing fixed-message kernels cover canonical 64-bit keys directly. Wider keys require an explicitly specified full-message implementation. Preserve their entire identity in checksum and verification calculations.

**Explicit Non-Fit.** `wh3_sample_pc_support_u16`, `wh3_sample_pc_support_u32`, and their batch variants implement Wirehair's packet-support distribution. Ocelot must retain its own rateless incidence law. Likewise, a public session seed provides reproducibility and domain separation without establishing secret-key authentication against an adaptive peer.

#### 8.1.3 Allocation-free peeling and sparse incidence — Adapted Math / Algorithmic Breakthrough

The relevant implementation is `codec/v3/wh3_pencil_solver.cpp`.

- `Wh3BumpArena::alloc_bytes`, `mark`, and `rewind` provide bounded workspace allocation and scratch lifetime management.
- `PeelCtxT`, `run_inactivation_peel`, and `peel_kill_col` organize flat incidence arrays, packed row state, degree-driven work queues, and stale-entry rejection.
- `Wh3LayoutPlanner::alloc_raw` and `finalize` in `codec/v3/wh3_prf.cpp:1059–1145` provide checked workspace sizing, alignment, and phase-aware storage reuse.

**Direct Code Reuse.** Extract the checked arithmetic, arena slicing, and workspace planning utilities after replacing Wirehair-specific constants and namespaces.

**Adapted Math / Algorithmic Breakthrough.** Reverse the direction in which incidence becomes available. Wirehair constructs its complete `col_head` / `col_rows` structure before peeling. Ocelot discovers a key first, then regenerates its incident cells from its deterministic sampler.

**[Phase-0 Target]** Implement a caller-owned decoder arena with zero hot-path heap allocations. Maintain a bounded cell-index queue, queued-state bits, recovered-key records, and resumable next-hit cursors. Revalidate every queued singleton when popped. Update only incident cells and their associated residual checks. A failed speculative escape must restore logical state, including queue membership, counters, and sampler cursors. Rewinding scratch memory alone cannot undo mutated cells.

#### 8.1.4 Exact non-fit boundary — binary inactivation and heavy-row elimination

**Explicit Non-Fit.** Wirehair's `compile_pc_system` samples `rx_supp` from known packet IDs, invokes `run_inactivation_peel`, performs binary M4RI elimination, propagates heavy tags, and calls `compile_pencil_schedule` on the resulting known matrices.

**[Ceiling / Model]** The erasure-coding decoder knows the coefficient matrices before learning any missing payload values. Its binary equations admit a parameterization

```math
H_{\mathrm{pre}}Z=0,\qquad P_{\mathrm{rx}}Z=Y,\qquad
Z=Z_0+G_{\mathrm{free}}u.
```

The heavy equations subsequently constrain $`u`$ through the known pencil $`(A+\theta B)G_{\mathrm{free}}`$.

For Ocelot, let $`\Delta=A\triangle B`$, let $`\sigma_x\in\{-1,+1\}`$ denote direction, and let $`h_i(x)`$ denote the deterministic incidence bit for cell $`i`$. A difference cell contains

```math
Y_i=\bigoplus_{\substack{x\in\Delta\\h_i(x)=1}}x,
\qquad
N_i=\sum_{x\in\Delta}\sigma_xh_i(x).
```

The conceptual binary matrix has entries $`M_{i,j}=h_i(x_j)`$. Both its occupied column labels $`x_j`$ and their incidence patterns are unknown. A row XOR produces another aggregate over a symmetric difference of supports. It supplies no known pivot column. Signed counts and modular checksums also inhabit different algebraic structures from the binary key XOR.

Consequently, an unpeeled RIBLT core supplies neither Wirehair's explicit sparse matrix nor its nullspace basis. Inactivation, M4RI, and heavy-row Gaussian elimination cannot directly recover its unknown keys. A dense solve becomes meaningful only after some independent mechanism supplies a sufficiently small candidate universe with known supports.

**Ocelot's algebraic escape addresses this exact obstruction.** For two distinct residual keys $`a,b`$, the universal first cell supplies $`S_1`$ and the additional cubic syndrome supplies $`S_3`$.

```math
S_1=a+b,\qquad S_3=a^3+b^3,\qquad
ab=\frac{S_3+S_1^3}{S_1}.
```

Since $`S_1\ne0`$, both labels are roots of

```math
Z^2+S_1Z+\frac{S_3+S_1^3}{S_1}=0.
```

**[Ceiling / Model]** This is the `+8 B` escape for 64-bit keys. It reconstructs candidate column labels without knowing their incidence beforehand. Regenerate their supports, establish their directions, and verify the entire residual before committing. A signed count of zero includes opposite-direction differences and cannot establish emptiness.

#### 8.1.5 Per-translation-unit ISA isolation and release gates

**Direct Code Reuse.** Port `wirehair_v3_configure_object` and `wirehair_v3_build_variant` from `codec/v3/CMakeLists.txt`. Preserve private C++20 object libraries, disabled interprocedural optimization, `-fno-exceptions -fno-rtti -fno-lto`, baseline feature resets, and compiler feature probes.

| Translation unit | Inspected GCC/Clang feature policy |
|---|---|
| Baseline / scalar | Explicit `-mno-avx`, `-mno-avx2`, `-mno-avx512f`, `-mno-pclmul`, `-mno-vpclmulqdq`, `-mno-gfni`, and additional baseline resets |
| SSSE3 | `-mssse3 -msse4.1 -mpclmul` |
| AVX2 | `-mavx2 -mpclmul` |
| AVX2 + GFNI | `-mavx2 -mgfni -mpclmul` |
| AVX-512 | `-mavx512f -mavx512bw -mavx512dq -mavx512vl -mavx2 -mpopcnt -mpclmul` |
| AVX-512 + GFNI | AVX-512 flags plus `-mgfni -mvpclmulqdq` |
| Baseline NEON | Prefer `-mcpu=generic -march=armv8-a+simd+nosve+nosha3+nocrypto+nolse`, with compiler-probed fallbacks |

Reuse `detect_x86_caps_bits`, `resolve_wh3_isa_id`, and `select_wh3_kernels` in `wh3_kernels_scalar.cpp`. Preserve CPUID, OSXSAVE, and XCR0 checks before selecting a vector backend. Keep any future ARM Crypto-PMULL implementation in a separate runtime-gated translation unit.

**[Phase-0 Target]** Adapt the following verification scripts and require zero violations.

| Source | Reusable mechanism | Ocelot-specific changes |
|---|---|---|
| `scripts/audit_isa.py` | `audit_compile_commands`, `check_x86_tu_isa_rules`, `check_arm64_disassembly_rules`, `audit_shared_lib` | Replace TU names, ABI manifest, and hot-function lists. Distinguish legal byte `PMULL` from forbidden baseline Crypto-PMULL64. |
| `scripts/verify_perf_gates.py` | `check_source_invariants`, `check_csv_gates`, `check_stack_usage_dir` | Freeze Ocelot's actual kernel slots and production callers. Gate construction, incremental decoding, allocation counts, wire cost, and retained workspace against pinned measurements. |
| `scripts/verify_github_math.py` | `check_local_syntax_and_links`, `gh_render`, `GH_STRICT_NODE_JS` | Preserve local syntax checks, live GitHub GFM rendering, single HTML unescape, unrendered-math rejection, and strict MathJax v3 compilation. |

Wirehair-specific benchmark thresholds, pencil instruction budgets, ABI symbol counts, and strip-size restrictions are **Explicit Non-Fits** for Ocelot's release criteria. Retain the BSD-3-Clause notices and redistribution terms when extracting source.

### 8.2 Deep Audit: Serval -> Ocelot

**Primary finding.** Serval's most valuable contribution is its incremental decoding discipline. Ocelot can maintain a continuously updated reconciliation state and selectively invoke algebraic recovery as information arrives. Serval's packet-coordinate RREF and causal-window rank guarantees depend on information unavailable in an unknown-key sketch.

All Serval paths below are relative to `/home/catid/wave3/serval/`. The mathematical reference chain is `math.md` §5, `math_details.md`, `docs/math/09-block-pencil-and-streaming-v2.md` §§9.1–9.5, and `docs/math/10-serval-v2-formal-proofs.md` §§10.2–10.4.

#### 8.2.1 M2-DEC incremental streaming RREF — the exact transfer boundary

The production implementation lives in `src/internal/v2_stream/m2_dec.cpp`.

| Source symbol | Verified responsibility |
|---|---|
| `M2Decoder`, `compute_m2_layout` | Bounded workspace, active-variable and pivot masks, persistent equation storage |
| `m2_decoder_add_repair`, `process_repair_internal` | Validate incoming repairs, identify known and unknown source coordinates, construct the reduced equation |
| `compute_known_window_sum`, `apply_paired_cache_patch` | Incrementally maintain the known-source contribution |
| `insert_reduced_equation_tx` | Reduce against existing pivots, normalize, back-eliminate, and transactionally admit a new equation |
| `harvest_one_determined_pivot` | Immediately recover a variable with no remaining free-variable dependencies |
| `m2_decoder_project_expired` | Algebraically eliminate expired sequence-number variables while preserving constraints on survivors |

##### A. Raw incremental Gaussian elimination — Explicit Non-Fit

**[Ceiling / Model]** Serval §9.2 describes a rectangular $`U\times V`$ Gauss–Jordan tableau over $`\mathbb F_{2^{32}}`$. For a repair ordinal $`r`$ with known causal window $`I`$, the decoder partitions the sequence numbers into known sources $`K_I`$ and missing sources $`X_I`$.

```math
\bigoplus_{s\in X_I}c_{r,s}D_s
=
P_r\oplus\bigoplus_{s\in K_I}c_{r,s}D_s.
```

Every coefficient $`c_{r,s}`$ is computable before the missing payload $`D_s`$ is available. This is precisely what makes `insert_reduced_equation_tx` possible.

A raw RIBLT cell exposes an aggregate over keys whose values determine their coefficients. Its unknown set $`\Delta`$ supplies no enumerable active-variable list comparable to $`X_I`$. Even the exact residual cardinality is generally unknown. Performing Gauss–Jordan operations on cell XORs cannot construct the missing pivot metadata.

`M2-DEC`'s dependent-equation test also requires a known zero coefficient row. A zero-valued RIBLT cell can arise through cancellation. It provides insufficient evidence that every incident difference has disappeared.

##### B. Incremental reconciliation state — Adapted Math / Algorithmic Breakthrough

**[Phase-0 Target]** Make `ocelot_decoder_feed_cells` a persistent, allocation-free state transition. Preserve work across every accepted prefix extension.

| Serval discipline | Ocelot adaptation |
|---|---|
| Transactional admission | Validate session identity, cell range, input overlap, workspace capacity, and duplicate policy before mutation. |
| Known-source subtraction | Remove contributions of previously recovered keys from newly arriving cells using their saved next-hit cursors. |
| Active-variable masks | Maintain live-cell, dirty-cell, and queued-cell bitsets. |
| Immediate pivot harvesting | Drain validated singleton candidates after every admitted cell or batch. |
| Incremental cache patching | Update only affected cells, residual syndromes, and direction-sensitive verification accumulators. |
| Deferred recovery | Preserve unresolved state across `OCELOT_NEED_MORE` and resume when additional cells arrive. |
| Transactional publication | Keep speculative keys private until the complete reconciliation passes verification. |

The central invariant is straightforward. Let $`P\subseteq\Delta`$ contain correctly peeled keys and let $`R_j`$ denote a residual power sum.

```math
R_j
=
S_j\oplus\bigoplus_{x\in P}x^j
=
\bigoplus_{x\in\Delta\setminus P}x^j.
```

Each successful peel of $`x`$ applies

```math
R_j\gets R_j\oplus x^j,
\qquad
G_{\mathrm{vtc}}\gets
G_{\mathrm{vtc}}-\sigma_xg_x\pmod{2^{64}}.
```

Maintain $`R_1`$ through universal cell zero and $`R_3`$ through the cubic trailer. Extend the same update to any retained Packet-0 syndromes. A valid peel must update every received incident cell and schedule the key's future contributions.

**Critical distinction.** Queue exhaustion identifies an opportunity to try the quadratic escape. It does not establish that exactly two keys remain. Require $`R_1\ne0`$, trace solvability, candidate consistency, signed-direction validation, and full residual verification. Restore the speculative state on failure and continue streaming.

#### 8.2.2 Progressive PinSketch — incremental algebra where the coefficients are available

**Adapted Math / Algorithmic Breakthrough.** Serval's online insertion pattern transfers to syndrome recurrence recovery. The mathematical input is a sequence of known field elements, so the coefficient matrix can be constructed directly. The inspected `M2-DEC` implementation supplies the streaming design pattern. Ocelot requires its own Berlekamp–Massey implementation.

**[Ceiling / Model]** Suppose Packet-0 supplies the first $`t`$ odd syndromes

```math
S_1,S_3,\ldots,S_{2t-1},
\qquad
S_j=\bigoplus_{x\in\Delta}x^j.
```

Characteristic two provides every missing even syndrome through

```math
S_{2j}=S_j^2.
```

Thus each additional odd syndrome extends the complete sequence by two terms. When $`S_{2t-1}`$ arrives, append it and then append $`S_{2t}=S_t^2`$ to the online recurrence solver.

Unlike an unknown-key incidence matrix, the Hankel matrix is fully observable. For $`r`$ distinct nonzero residual keys, define

```math
H_r=(S_{i+j+1})_{0\le i,j\lt r}
=
V\operatorname{diag}(x_1,\ldots,x_r)V^\top,
\qquad V_{ik}=x_k^i.
```

Its determinant satisfies

```math
\det H_r=
\left(\prod_{k=1}^{r}x_k\right)
\left(\prod_{k\lt\ell}(x_k+x_\ell)^2\right)
\ne0.
```

This Vandermonde factorization establishes the rank invariant needed for recurrence recovery. Given sufficient syndromes, Berlekamp–Massey recovers the connection polynomial

```math
\Lambda(z)=\prod_{k=1}^{r}(1+x_kz).
```

Its roots are the inverse locators. The reciprocal polynomial has the keys themselves as roots.

**[Phase-0 Target]** Maintain the connection polynomial, backup polynomial, current linear complexity, previous nonzero discrepancy, shift, and processed-syndrome count in caller workspace. Extend the recurrence incrementally as additional odd syndromes become available. Use a bordered Hankel implementation as a differential correctness oracle.

Two correctness conditions are essential.

1. **A fixed syndrome prefix must describe a fixed difference set.** Peeling changes earlier residual syndromes. Continuing an existing BM state with the modified residual suffix is invalid. Keep an immutable original-difference BM stream alongside the mutable peeling residuals, or rebuild the affected BM state from the updated residual prefix. A newly received residual syndrome must also remove every prior peel contribution.
2. **Zero requires explicit representation.** Positive power sums cannot distinguish an absent zero key from a present zero key. For a verified nonzero-key solution of size $`r`$, universal cell zero supplies the missing presence bit through $`(N_0-r)\bmod 2`$ under ordinary set semantics. Standalone PinSketch needs a reserved-zero rule or equivalent side information.

**[Measured]** An independent field-arithmetic model reproduced the expected connection polynomial across 38 fixed-prefix cases, including zero-containing sets, cancelling first syndromes, and distinct nonzero-key sets through degree 32. Mixing a pre-peel BM prefix with a post-peel suffix produced a different syndrome sequence, confirming the need for the state separation above.

A temporary low BM degree does not certify completeness. Validate candidate roots against all available syndromes, signed cells, and the independent session verification accumulator. When Packet-0 is insufficient, retain its cells and cubic syndrome and continue the same RIBLT decoder.

#### 8.2.3 Degree-$`D`$ matrix-pencil theorems — transferable algebraic invariants

Serval's relevant sources are `docs/math/09-block-pencil-and-streaming-v2.md` §§9.1 and 9.5, `docs/math/10-serval-v2-formal-proofs.md` §10.2, `src/internal/v2_fountain/v2_fountain_solver.cpp`, and `proofs/serval_v2_bounds/ServalV2Bounds/MatrixPencil.lean`.

**Direct Code Reuse.** `src/internal/v2_fountain/v2_fountain_internal.hpp:192` defines `kGf64Poly = 0x1B`. The solver's `gf64_mul_scalar` and `gf64_inv_scalar` provide compact polynomial-basis reference implementations suitable for differential testing against the optimized Wirehair kernels.

**Adapted Math / Algorithmic Breakthrough.** The Lean development establishes a reusable non-vanishing argument. Let $`\theta`$ have minimal-polynomial degree $`D`$ over a base field $`F`$, and let $`A,B`$ be known square matrices over $`F`$.

**[Ceiling / Model]**

```math
\deg\det(A+XB)\le m\lt D
\quad\Longrightarrow\quad
\det(A+\theta B)=0
\iff
\det(A+XB)\equiv0.
```

A nonzero polynomial of degree strictly below $`D`$ cannot vanish at $`\theta`$. Evaluation therefore preserves the relevant polynomial-minor rank conditions.

| Lean declaration in `MatrixPencil.lean` | Established result | Ocelot relevance |
|---|---|---|
| `matrix_pencil_det_eq_zero_iff` | Square determinant equivalence under the minimal-polynomial degree bound | Reuse the degree-bound proof strategy. |
| `matrix_pencil_det_eq_zero_iff_of_irreducible` | Generalization using an irreducible polynomial and its root | Useful when connecting an abstract field to a concrete polynomial quotient. |
| `rectangular_matrix_pencil_full_col_rank_iff` | Full-column-rank equivalence through maximal minors when $`f\lt D`$ | Reuse the explicit nonzero-minor proof pattern. |
| `krylov_reduced_pencil_det_ne_zero` | $`\det(\theta I_f+T)\ne0`$ for base-field $`T`$ and $`f\lt D`$ | Independent algebraic reference for known structured systems. |
| `pc_two_stage_unique_recovery_iff`, `pc_singular_b_krylov_schedule_rank_and_recovery` | Conditional uniqueness and sufficient reduction certificates for known binary pencils | **Explicit Non-Fit** for an undiscovered RIBLT core. |

**Important boundary.** The degree bound prevents evaluation from destroying an existing nonzero polynomial minor. It cannot create a nonzero minor for a formally singular matrix. At the critical degree, the minimal polynomial itself supplies a counterexample to unconditional non-vanishing.

Ocelot should reuse this proof discipline for the concrete field modulus, normalized quadratic, Artin–Schreier solver, and Hankel determinant. The PinSketch rank argument comes from the Vandermonde factorization above. Serval's pencil theorem does not establish it automatically.

#### 8.2.4 R4 and T32 streaming architectures — selective transfer

##### R4 — Adapted Math / Algorithmic Breakthrough

`docs/math/09-block-pencil-and-streaming-v2.md` §9.3 describes the odd-order DFT and polynomial-moment architecture. The implementation is `src/internal/v2_stream/r4_stream.cpp`, with coefficients defined by `r4_coeff` and `r4_row_moments` in `src/internal/v2_common/v2_primitives.cpp`.

**[Ceiling / Model]** Serval computes known sequence-coordinate coefficients of the form

```math
c_{r,s}
=
g^{f_rs\bmod65535}
\oplus
\sum_{i=0}^{m-1}a_{r,i}y_s^i,
\qquad
y_s=s\bmod W.
```

The valuable transfer is incremental maintenance of linear aggregates.

- `shift_moment_origin` demonstrates exact algebraic updates of a moment basis.
- `advance_next_bank_step` and `finish_and_swap_banks` demonstrate bounded preparation of future work using physical cursors and generation tags.
- `apply_paired_cache_patch` and `cache_patch_moments_only` in `m2_dec.cpp` demonstrate symmetric-difference updates to previously computed sums.

Ocelot can apply the same discipline to incremental insert/remove operations, residual syndrome maintenance, and preparation of future RIBLT cell slabs. Require the incremental and full-rebuild paths to produce identical serialized sketches.

**Explicit Non-Fit.** The odd-order frequency schedule, moving sequence origin, paired $`s`$ and $`s+W`$ updates, and fixed causal-window expiration depend on sequence coordinates. Ocelot's keys form an unordered set. Advancing the received cell prefix never authorizes dropping an unresolved historical constraint merely because its cell is old.

##### T32 — Adapted transactional architecture and Explicit Non-Fit for the wire algebra

`docs/math/09-block-pencil-and-streaming-v2.md` §9.4 and `src/internal/v2_stream/t32_stream.cpp` provide the strongest complementary example of transactional decoding.

`ingest_t32_repair_core`, `stage_flag_insert_eq`, and `harvest_and_publish_joint` stage body and flag constraints, check consistency and capacity, and publish jointly determined packets only after admission succeeds.

**Adapted Math / Algorithmic Breakthrough.** Apply the same joint-validation rule to Ocelot's independent obligations. Algebraic root recovery, signed-direction assignment, regenerated incidence, checksum conservation, and final verification must all succeed before publishing results. A successful field solve alone cannot establish a correct directional reconciliation.

**[Ceiling / Model]** Serval's `ShiftedCauchy.lean` formalizes `masked_shifted_cauchy_clearing_identity`, `masked_shifted_cauchy_det_ne_zero_of_lt_natDegree`, and `masked_shifted_cauchy_det_ne_zero_of_trace_mismatch`. For a denominator-cleared polynomial $`P_M`$ at the critical degree $`D`$, its sufficient trace-mismatch condition is

```math
[X^{D-1}]P_M
\ne
([X^D]P_M)([X^{D-1}]\mu_T).
```

The specialization `t32_causal_staircase_nonsingular` covers the stated causal staircase hypotheses for $`1\le e\le3`$ and $`D=4`$. It requires separately injective label families inside an additive subgroup and an appropriate minimal-polynomial coefficient outside that subgroup.

**Explicit Non-Fit.** These results concern shifted-Cauchy body matrices with known packet labels. They confer no RIBLT peelability guarantee, no PinSketch root-recovery guarantee, and no implied rank guarantee for independent flag equations. The trace-mismatch theorem is also distinct from Ocelot's absolute-trace solvability condition for $`u^2+u=c`$.

Serval §9.1 explicitly separates its streaming Artin–Schreier tower from its polynomial-basis fountain field. Only the latter shares Ocelot's `0x1B` word representation. The tower arithmetic and its serialization require a basis conversion and should remain outside Ocelot's arithmetic backend.

#### 8.2.5 Lean 4 proof infrastructure — Direct Code Reuse

Adopt the project organization of `proofs/serval_v2_bounds/` under `proofs/ocelot_bounds/`. Retain the proof project's Apache-2.0 licensing and attribution when adapting its infrastructure.

**[Measured]** The inspected `lean-toolchain` contains exactly `leanprover/lean4:v4.35.0-rc2`. `lakefile.toml` pins Mathlib `v4.35.0-rc2`, and `lake-manifest.json` resolves it to `065356127b1dc0016f66b7283ce0ce2c4055aa55`.

The source inventory agrees across `Challenge.lean`, the completed proof modules, `comparator.json`, and `formalization.yaml`.

| Serval proof module | Advertised theorems | Reusable proof technique |
|---|---:|---|
| `ServalV2Bounds/RatelessMdsBound.lean` | 8 | Finite-set counting, explicit bounds, and constructive non-vacuity |
| `ServalV2Bounds/MatrixPencil.lean` | 11 | `ZMod 2`, `GaloisField`, `Polynomial.aeval`, minimal-polynomial degree, determinant bounds |
| `ServalV2Bounds/ShiftedCauchy.lean` | 8 | `CharP K 2`, denominator clearing, trace arguments, finite-field witness construction |
| **Total** | **27** | **Identical advertised declaration sets** |

**[Measured]** The source audit found 27 intentional challenge placeholders and zero `sorry`, `admit`, `native_decide`, or custom `axiom` tokens in the completed proof sources after comment exclusion. `scripts/check-lean-sources.py` exited successfully. These are read-only source checks. A fresh Lean build and independent-kernel replay were outside this audit.

##### Proposed Ocelot proof organization

```text
proofs/ocelot_bounds/
├── lean-toolchain
├── lakefile.toml
├── lake-manifest.json
├── Challenge.lean
├── Solution.lean
├── OcelotBounds.lean
├── OcelotBounds/
│   ├── Field64.lean
│   ├── TwoKeyEscape.lean
│   ├── PinSketch.lean
│   └── PeelInvariant.lean
├── comparator.json
├── formalization.yaml
├── README.md
├── LICENSE
└── scripts/
    ├── check-lean-sources.py
    ├── validate-formalization.rb
    └── verify-comparator.sh
```

**[Phase-0 Target]** Preserve Serval's independently auditable statement and solution separation.

1. **`Challenge.lean`.** Import only the required `Mathlib.*` modules and state the advertised theorems independently. Intentional statement placeholders belong exclusively here.
2. **`Solution.lean`.** Publicly re-export the completed `OcelotBounds` modules. Require zero proof holes, zero definition holes, and zero custom axioms.
3. **`comparator.json`.** Enumerate the exact fully qualified theorem names. Permit only `propext`, `Quot.sound`, and `Classical.choice`. Preserve the independent-kernel verification procedure in `scripts/verify-comparator.sh`, covering Lean, NanoDa, and con-ron.
4. **`formalization.yaml`.** Preserve the Palomar `v0.4` metadata structure. Replace Serval-specific claims, authorship metadata, scope, and alignment entries with the actual Ocelot formalization.
5. **Source hygiene.** Preserve Serval's `module` headers, public-import discipline, source-file checks, and challenge-size limits. Run the metadata validator, `lake build`, documentation build, and comparator verification before advertising machine-checked results.

##### Ocelot-specific theorem obligations

| Module | Required mathematical statement |
|---|---|
| `Field64.lean` | Establish irreducibility of the concrete `0x1B` modulus, connect the binary word representation to the field quotient, and prove the absolute-trace mask. |
| `TwoKeyEscape.lean` | Prove the cubic-syndrome product identity, nonzero-denominator condition, quadratic normalization, and correctness of the Artin–Schreier right inverse on the trace-zero subspace. |
| `PinSketch.lean` | Prove Frobenius reconstruction of even syndromes, Hankel factorization, recurrence uniqueness under capacity, and the explicit zero-key convention. |
| `PeelInvariant.lean` | Prove incremental insertion/removal and true-singleton peeling preserve every residual cell and syndrome. Establish that an incorrect accepted result necessarily induces a verification collision under the stated model. |

For `Field64.lean`, the concrete polynomial admits a particularly small irreducibility certificate target.

**[Ceiling / Model]** Since the extension degree is a power of two, Rabin's irreducibility criterion reduces to

```math
T^{2^{64}}\equiv T\pmod{p(T)},
\qquad
\gcd\!\left(p(T),T^{2^{32}}+T\right)=1.
```

Prove these identities for the actual polynomial. The existence of an abstract `GaloisField 2 64` alone leaves the concrete implementation obligation open.

##### README and theorem-count synchronization

**[Phase-0 Target]** Adopt the synchronization rule in Serval's `AGENTS.md` §1 and `proofs/serval_v2_bounds/CONTRIBUTING.md`. Every advertised theorem change must update the statement surface, completed solution, comparator manifest, formalization alignment metadata, proof README, and corresponding public mathematical documentation together.

Require equality of the fully qualified declaration sets, including multiplicities. Matching totals alone can conceal a missing theorem and an unrelated replacement. Derive the advertised count from the verified manifest, distinguish planned obligations from completed proofs, and reject documentation drift in CI.

#### 8.2.6 Consolidated Wirehair V3 + Serval adoption matrix

| Component | Source Path / Symbol | Verdict | Adaptation Notes / Why Non-Fit |
|---|---|---|---|
| Wirehair polynomial arithmetic | `codec/v3/kernels/wh3_kernels_scalar.cpp` — `scalar_gf64_mul_64` | **Direct Code Reuse** | Identical `0x1B` basis and Horner reduction. |
| Wirehair x86 arithmetic | `wh3_kernels_ssse3.cpp`, `wh3_kernels_avx2.cpp`, `wh3_kernels_avx512.cpp`, `wh3_kernels_avx512_gfni.cpp` | **Direct Code Reuse** | Preserve narrow-product and wide-product ISA boundaries. |
| Wirehair baseline NEON | `wh3_kernels_neon.cpp` — `neon_gf64_mul_strip` | **Direct Code Reuse** | Byte-sliced Karatsuba with mandatory AdvSIMD instructions. |
| Independent key cubing | `wh3_kernels.hpp` — `gf64_mul_64` | **Adapted Math / Algorithmic Breakthrough** | Extend shared-scalar multiplication to independent per-lane operands. |
| Batched SipHash-2-4 | `codec/v3/wh3_prf.cpp` — `wh3_siphash24_u64`, `wh3_derive_prf_keys` | **Direct Code Reuse** | Replace domains and bind deterministic sampling to the complete key. |
| Workspace management | `Wh3BumpArena`, `Wh3LayoutPlanner` | **Direct Code Reuse** | Checked caller-owned workspace slicing. |
| Sparse peeling | `wh3_pencil_solver.cpp` — `peel_kill_col`, `run_inactivation_peel` | **Adapted Math / Algorithmic Breakthrough** | Discover the key before regenerating incidence. |
| Binary inactivation and heavy pencil | `compile_pc_system`, `compile_pencil_schedule` | **Explicit Non-Fit** | Unknown keys hide the occupied incidence columns. |
| ISA and release gates | `codec/v3/CMakeLists.txt`, `scripts/audit_isa.py`, `verify_perf_gates.py`, `verify_github_math.py` | **Direct Code Reuse** | Retarget manifests, symbols, workloads, and regression criteria. |
| Serval raw streaming RREF | `src/internal/v2_stream/m2_dec.cpp` — `insert_reduced_equation_tx` | **Explicit Non-Fit** | Requires known coefficient rows and variable coordinates. |
| Serval incremental decoding discipline | `M2Decoder`, `compute_known_window_sum`, `harvest_one_determined_pivot` | **Adapted Math / Algorithmic Breakthrough** | Persistent cell ingestion, residual updates, and immediate peeling. |
| Progressive syndrome recovery | `m2_dec.cpp` — transactional insertion pattern | **Adapted Math / Algorithmic Breakthrough** | Online BM or Hankel updates over observable power sums. |
| Degree-$`D`$ pencil invariants | `ServalV2Bounds/MatrixPencil.lean` — `matrix_pencil_det_eq_zero_iff` | **Adapted Math / Algorithmic Breakthrough** | Reuse non-vanishing and rank proof techniques under explicit hypotheses. |
| R4 incremental preparation | `r4_stream.cpp` — `advance_next_bank_step`, `finish_and_swap_banks` | **Adapted Math / Algorithmic Breakthrough** | Bounded slab preparation and incremental aggregate maintenance. |
| R4 frequencies and T32 Cauchy windows | `v2_primitives.cpp` — `r4_coeff`, `v2_primitives.hpp` — `kTinyTables` | **Explicit Non-Fit** | Depend on causal sequence labels, tower representations, and window-specific constraints. |
| T32 joint admission | `t32_stream.cpp` — `ingest_t32_repair_core`, `harvest_and_publish_joint` | **Adapted Math / Algorithmic Breakthrough** | Validate independent algebraic and directional obligations before publication. |
| Serval polynomial reference arithmetic | `v2_fountain_solver.cpp` — `gf64_mul_scalar`, `gf64_inv_scalar` | **Direct Code Reuse** | Independent differential reference for optimized field kernels. |
| Lean 4 and Palomar infrastructure | `proofs/serval_v2_bounds/` — `Challenge.lean`, `Solution.lean`, `comparator.json`, `formalization.yaml`, `scripts/` | **Direct Code Reuse** | Port the verification structure and synchronization rules to Ocelot-specific theorems. |

### 8.3 Deep Audit: Cheetah -> Ocelot

**[Phase-0 Target]** Reuse Cheetah's polynomial machinery to implement the `+8 B` $`S_3`$ escape and optional Packet-0 `PinSketch`. Keep quadratic, odd-step Berlekamp–Massey (BM) as the Packet-0 key-equation solver. Reserve Half-GCD for a separately benchmarked large-capacity extension.

**[Measured] Source audit.** All Cheetah references below resolve to `cheetah-odd-s/src/internal/shard_ec/shard_ec.cpp` at commit `2df601bade20`. The existing `FieldOps` and `FastField<Bits>` implementations support binary fields of degree 8, 16 and 32. Extending them to Ocelot's polynomial-basis field requires new arithmetic and coefficient storage.

```math
F=\mathbb F_{2^{64}}=\mathbb F_2[u]/(u^{64}+u^4+u^3+u+1).
```

The low reduction word is `0x1B`. Use the same field representation across the scalar reference, SIMD kernels, BCH escape, `PinSketch` and test vectors.

#### 8.3.1 Polynomial workspace and adaptive Berlekamp–Massey

| Cheetah primitive | Verdict | Ocelot disposition |
|---|---|---|
| `PolySpan`, `Mat2Span`, `PolyArena::mark`, `restore`, `compact_to`, `compact_pair_to`, `compact_mat2_to` (`1500–1662`) | **Direct Code Reuse** | Extract offset-based spans, checked bump allocation and ordered compaction. Specialize coefficient access to `uint64_t`. |
| `BmArenaState`, `bm_advance_specialized`, `bm_advance` (`2467–2645`) | **Adapted Math / Algorithmic Breakthrough** | Preserve resumable connection-polynomial state. Exploit binary BCH syndrome identities to eliminate even discrepancy computations. |
| `verify_bm_tail_direct_specialized`, `verify_key_eq_tail`, `adaptive_prefix_berlekamp_massey` (`2648–2839`) | **Adapted Math / Algorithmic Breakthrough** | Retain checkpoint, continuation and complete-tail verification semantics. Use direct verification at Packet-0 capacities. |
| `forward_locator_from_bm` (`2456–2464`) | **Direct Code Reuse** | Preserve padded reversal into a forward monic locator. |
| `closed_form_small_errors` (`2368`), GRS erasure-locator construction in `solve_key_equation` (`3528–3572`) | **Explicit Non-Fit** | Replace the weighted GRS syndrome equations with Ocelot's unit-weight binary power sums. |

For a symmetric difference $`\Delta=A\triangle B`$, define the power sums and connection polynomial by

```math
S_j=\bigoplus_{x\in\Delta}x^j,\qquad
S_{2k}=S_k^2,\qquad
C(z)=\prod_{x\in\Delta\setminus\{0\}}(1+xz).
```

**[Ceiling / Model]** A capacity-$`d`$ sketch stores only $`S_1,S_3,\ldots,S_{2d-1}`$, costing $`8d`$ bytes. At $`d=32`$, this is `256 B` of syndrome data. Reconstruct the even syndromes locally by successive squaring, including any recursively required even indices.

The Ocelot specialization should implement the following:

1. **Skip even syndrome steps correctly.** With zero-based BM iteration $`n`$ consuming $`S_{n+1}`$, calculate discrepancies only at $`n=0,2,\ldots,2d-2`$. Advance the shift-distance state through the skipped iterations. Running ordinary BM over the compressed odd sequence alone produces a different recurrence.
2. **Use inversionless BM for small capacities.** Preserve the previous discrepancy $`b`$, auxiliary polynomial $`B`$ and shift distance $`m`$. Apply the scaled update $`C\leftarrow bC+\delta z^mB`$ and normalize the final connection polynomial once. Include the scaled constant coefficient when calculating discrepancies.
3. **Resume and verify.** Cheetah's actual intermediate acceptance condition is $`0\lt2L\lt p`$, followed by verification of the entire remaining syndrome tail. A failed checkpoint resumes the saved BM state. The final checkpoint permits $`L=d`$.
4. **Recover forward roots.** Compute $`\Lambda(X)=X^L C(X^{-1})`$ with padded reversal, then require a complete set of distinct field roots and replay every supplied odd syndrome.

The even-step optimization follows from the logarithmic derivative identity. Writing $`\mathcal S(z)=\sum_{j\ge1}S_jz^{j-1}`$ gives

```math
\mathcal S=\frac{C'}{C},\qquad
\mathcal S'=\mathcal S^2,\qquad
R=C'+C\mathcal S,\qquad
R'=\mathcal S R.
```

Consequently, once the residual coefficients through an even power of $`z`$ vanish, the following odd-power coefficient vanishes automatically. This is the binary BCH invariant behind the skipped discrepancy.

> [!IMPORTANT]
> **Zero is a valid 64-bit key.** Every positive power of zero vanishes. If the residual signed count of universal `cell[0]` is available, recover zero membership using $`\mathbf 1_{0\in\Delta}=(\mathrm{count}_0-L)\bmod 2`$, then enforce the total capacity bound and verify the candidate. A standalone sketch supporting the entire `uint64_t` domain needs an equivalent parity channel or an explicit zero-key convention.

**[Measured]** An independent in-memory GF64 prototype reproduced the expected locator and zero-membership result for all `65,536` subsets of the integers `0..15`, including `32,768` subsets containing zero.

#### 8.3.2 Iterative Half-GCD and the actual crossover question

**Verdict — Adapted Math / Algorithmic Breakthrough.** Preserve the explicit-stack Euclidean algorithm and its polynomial workspace discipline for a future extended `PinSketch`.

**[Measured]** The relevant Cheetah implementation comprises:

- `hgcd_leaf_64_specialized` and `hgcd_leaf_64` (`3143–3232`), implementing stack-resident polynomial Euclidean reduction.
- `hgcd_iterative` (`3242–3419`), implementing staged explicit-stack subdivision, polynomial matrix composition and arena compaction.
- `half_gcd_key_eq` (`3422–3523`), solving the key equation and normalizing the connection polynomial.
- `solve_key_equation` (`3528–3642`), providing the actual production dispatch policy.

The source distinguishes three thresholds that must remain separate.

| Threshold | Verified Cheetah behavior |
|---|---|
| `kHgcdLeafDeg = 64` | Maximum polynomial degree for the Half-GCD leaf. |
| `kPrefixBmLen = 1024` | BM checkpoints at `64`, `256`, `1024` syndrome terms, clipped to the available length. |
| Prefix Half-GCD | Starts at `4096` terms, grows fourfold while $`p\le R'/3`$, then falls through to full Half-GCD. |

**[Measured]** Cheetah's dispatcher returns immediately after BM failure when $`R'\le1024`$. Under the correspondence $`R'=2d`$, the first capacity eligible for Half-GCD fallback is therefore **$`d=513`$**. The leaf's degree limit and the historical threshold comment above `half_gcd_key_eq` do not establish a GF64 performance crossover.

**[Ceiling / Model]** Ordinary BM costs $`\Theta(d^2)`$ field operations. Half-GCD costs $`O(M(d)\log d)`$ with fast polynomial multiplication of cost $`M(d)`$. Its practical crossover depends on multiplication, inversion, polynomial division, memory traffic, SIMD width and the actual locator degree.

**A further binary-field reduction.** An extended Ocelot solver can halve the polynomial problem before invoking Half-GCD. Put $`t=z^2`$ and split the connection polynomial and syndrome series into even and odd coefficients.

```math
C(z)=E(t)+zO(t),\qquad
\mathcal S(z)=A(t)+zB(t).
```

Taking the even coefficients of $`C\mathcal S=C'`$ gives

```math
\begin{aligned}
E(t)A(t)+tO(t)B(t)&=O(t),\\
\frac{O(t)}{E(t)}&\equiv\frac{A(t)}{1+tB(t)}\pmod{t^d},\\
\deg E&\le\lfloor d/2\rfloor,\qquad
\deg O\lt\lceil d/2\rceil.
\end{aligned}
```

The denominator has unit constant term. Compute its truncated reciprocal, solve the resulting rational reconstruction problem against $`t^d`$, normalize $`E(0)=1`$ and interleave $`E,O`$ to recover $`C`$. Square-free support makes $`E`$ and $`O`$ coprime.

**[Measured] Exploratory GF64 crossover experiment.** A read-only C++20 prototype widened Cheetah's polynomial arena, Euclidean leaves and iterative Half-GCD control flow to `uint64_t`, using PCLMUL arithmetic, Itoh–Tsujii inversion and Karatsuba multiplication with a `32`-coefficient schoolbook cutoff. Clang/LLVM 20 compiled and executed the prototype entirely in memory at `-O3 -march=znver5` on a Threadripper PRO 9985WX. The following are median single-thread key-equation times over five deterministic full-capacity supports, pinned to logical CPU `51`. Every recovered connection polynomial was checked against the product of the original linear factors.

| Capacity $`d`$ | Odd-step BM | Full Half-GCD on $`2d`$ terms | Reduced Half-GCD on $`d`$ terms |
|---:|---:|---:|---:|
| 32 | **1.65 µs** | 20.95 µs | 8.36 µs |
| 128 | **19.41 µs** | 180.73 µs | 74.89 µs |
| 512 | **301.59 µs** | 1,603.29 µs | 660.81 µs |
| 2,048 | **4.28 ms** | 14.32 ms | 5.89 ms |
| 4,096 | **16.04 ms** | 42.88 ms | 17.62 ms |
| 8,192 | 62.36 ms | 128.67 ms | **52.83 ms** |
| 32,768 | 972.38 ms | 1,151.22 ms | **473.40 ms** |
| 65,536 | 3,886.97 ms | 3,451.37 ms | **1,422.99 ms** |

BM uses the faster tested normalization strategy at each capacity. The reduced Half-GCD timings include series inversion and coefficient reconstruction. The experiment excludes sketch construction, root finding and reconciliation verification.

**[Measured]** On the sampled power-of-two grid, reduced Half-GCD first won at $`d=8192`$ and conventional Half-GCD first won at $`d=65536`$. A finer sweep found a near-tie around $`d=5888`$, with reduced Half-GCD consistently ahead at $`d=6144`$. Shared-host interference affected some large-capacity samples. These are exploratory prototype results without a persisted benchmark artifact.

**[Phase-0 Target]** Ship BM alone for $`d\le32`$. Treat $`d=128`$ as an extended-sketch benchmark point. Require a reproducible crossover on the actual Ocelot SIMD implementation before enabling Half-GCD, including sparse-support cases, complete solve latency, scratch consumption and the cost of unsuccessful prefix probes. The present evidence does not justify a `128`-key dispatch threshold.

#### 8.3.3 Closed-form degree-2/3/4 root solvers

**Verdict — Adapted Math / Algorithmic Breakthrough.** Cheetah's `FieldOps` provides the required characteristic-two algebra. Its tower-specific lookup tables, field embeddings and exponentiation chains require replacement.

| Source primitive | Transfer to Ocelot |
|---|---|
| `artin_schreier_solve` (`336–374`), `solve_monic_quadratic` (`377–392`) | Flat-basis Artin–Schreier right inverse shared by the BCH escape and `PinSketch`. |
| `sqrt` (`395–413`) | Implement $`\sqrt{x}=x^{2^{63}}`$ or an equivalent precomputed linear map. |
| `cbrt_checked` (`417–459`), `mul_zeta` (`463–478`) | Replace tower-specific cube roots and embedded constants with verified `0x1B` equivalents. |
| `solve_monic_cubic` (`482–522`) | Preserve depression, quadratic resolvent, checked cube extraction and distinct-root checks. |
| `solve_monic_quartic` (`526–585`) | Preserve reciprocal translation, cubic resolvent, quadratic factor recovery and batch inversion. |

##### The shared quadratic escape

For two distinct residual keys $`a,b`$, the universal cell already supplies $`s=S_1=a+b`$. The additional cubic syndrome determines their product.

```math
\begin{aligned}
S_3&=a^3+b^3=s^3+abs,\\
p&=ab=\frac{s^3+S_3}{s},\\
X^2+sX+p&=0,\\
y^2+y&=\tau=\frac{p}{s^2}=1+\frac{S_3}{s^3},\qquad X=sy.
\end{aligned}
```

Reject the distinct-pair hypothesis when $`s=0`$. For $`s\ne0`$, only one field inversion is necessary.

**[Ceiling / Model]** The Artin–Schreier operator $`T(y)=y^2+y`$ is $`\mathbb F_2`$-linear, with

```math
\ker T=\{0,1\},\qquad
\operatorname{rank}T=63,\qquad
\operatorname{im}T=\ker\operatorname{Tr}.
```

Because the extension degree is even, the ordinary odd-degree half-trace formula is inapplicable. Generate a linear right inverse on the trace-zero subspace:

1. Form the binary matrix whose columns are $`T(u^i)`$ for $`0\le i\lt64`$.
2. Fix the free constant bit of the solution to zero and eliminate the remaining independent columns over $`\mathbb F_2`$.
3. Emit a deterministic linear extension $`H`$ satisfying $`THT=T`$. Store it as `64` words of `uint64_t`, totaling `512 B`.
4. Validate the trace before applying $`H`$. Recover the unordered pair $`\{sH(\tau),s(H(\tau)+1)\}`$.

**[Measured]** Independent polynomial-basis arithmetic confirmed the exact absolute trace mask `0xA000000000000000` and the rank-63 right-inverse identity on every basis vector.

```math
\operatorname{Tr}(\tau)=\tau_{63}\oplus\tau_{61}.
```

A useful cross-ISA known-answer test exercises reduction across the high bit.

| Value | Hexadecimal |
|---|---|
| $`a`$ | `8000000000000000` |
| $`b`$ | `0000000000000002` |
| $`S_1`$ | `8000000000000002` |
| $`S_3`$ | `A0000000000003B0` |
| $`ab`$ | `000000000000001B` |
| $`\tau`$ | `E9BA6E9BA6E9BA66` |

The quadratic is a candidate generator. A larger residual can also satisfy its trace condition. Acceptance always requires signed reconciliation and complete verification.

##### Cubic and quartic shortcuts

For $`X^3+aX^2+bX+c`$, Cheetah substitutes $`X=Y+a`$ to obtain $`Y^3+pY+q`$, where $`p=a^2+b`$ and $`q=ab+c`$. Solve the quadratic resolvent $`U^2+qU+p^3=0`$ and extract a checked cube root.

**[Ceiling / Model]** In the Ocelot field, a cube $`U`$ admits the following extraction exponent:

```math
e_3=\frac{2^{64}+2}{9}
=\mathtt{0x1C71C71C71C71C72},\qquad
v=U^{e_3},\qquad v^3=U.
```

Always check the final equality. The exponent works because $`3e_3\equiv1\pmod{(2^{64}-1)/3}`$. Use $`\zeta=H(1)`$ as a nontrivial cube root of unity.

**[Measured]** With the constant-bit-zero convention, `0x19C9369F278ADC02` satisfies $`\zeta^2+\zeta+1=0`$ in the `0x1B` representation.

For the quartic, preserve Cheetah's translation and reciprocal reduction to $`Z^4+pZ^2+qZ+r`$. Obtain a nonzero root $`D`$ of $`D^3+pD+q=0`$, solve $`W^2+(q/D)W+r=0`$, then solve $`Z^2+DZ+W=0`$ for each resulting $`W`$. Retain all exceptional-case checks and undo the reciprocal transformation with batch inversion.

**[Measured]** The in-memory GF64 port passed `12,290` direct degree-2/3/4 root-recovery cases, including zero roots, vanishing cubic coefficients and reciprocal quartics. Production adoption remains conditional on differential testing against the general splitter and a demonstrated latency benefit.

#### 8.3.4 Deterministic trace-splitting Cantor–Zassenhaus

**Verdict — Adapted Math / Algorithmic Breakthrough.** Port `trace_poly_mod_frobenius` (`3649–3673`) and `cantor_zassenhaus_roots` (`3677–3812`). Their explicit factor stack, rollback discipline, monic normalization and exact-divisibility checks transfer directly.

For a monic locator $`f`$, first test

```math
X^{2^{64}}\equiv X\pmod f.
```

This establishes that $`f`$ splits completely into distinct linear factors over $`F`$, since $`X^{2^{64}}-X`$ contains every field element exactly once.

For each nontrivial factor, evaluate the trace polynomial using modular Frobenius squaring and compute

```math
T_c(X)=\sum_{i=0}^{63}(cX)^{2^i}\bmod f,\qquad
g=\gcd(f,T_c).
```

A proper factor satisfies $`0\lt\deg g\lt\deg f`$. Push $`g`$ and the exactly divided quotient $`f/g`$ onto the bounded factor stack.

**[Measured]** Cheetah attempts `32` deterministic SplitMix64-derived coefficients before its exhaustive binary-basis escape. Preserve this fallback with `uint64_t{1} << bit` for `bit = 0..63`, removing the original `uint32_t` coefficient and shift limitations.

**Termination proof.** For any two different roots $`a,b`$, the trace pairing $`c\mapsto\operatorname{Tr}(c(a+b))`$ is a nonzero linear functional by nondegeneracy of the finite-field trace pairing. It cannot vanish on every vector of an $`\mathbb F_2`$ basis. Some basis coefficient therefore gives different trace bits for $`a`$ and $`b`$, forcing a proper split. Termination on valid split, square-free input is independent of the pseudorandom probes.

**[Measured]** The GF64 prototype passed `836` general-splitter invocations, including runs with the SplitMix64 probes disabled. The following three roots force a basis-only splitter to reach bit `62` before obtaining its first proper split.

```text
0000000000000001
AAAAAAAAAAAAAAA5
5555555555555553
```

Retain this case as a regression test for truncated field masks and incorrect basis generation.

**[Phase-0 Target]** Use a caller-owned, capacity-bounded factor stack. Verify the exact root count, uniqueness, locator evaluation and reconstructed odd syndromes. Any failed algebraic attempt leaves caller output untouched and permits rateless escalation.

#### 8.3.5 Additive FFT and MDS erasure engines

**Verdict — Explicit Non-Fit for root discovery.**

Cheetah's `FastCantorCtx` (`857`), `poly_mul_lch` (`1918`) and `ShardECModel::locate_roots` (`5079–5355`) exploit structured shard coordinates. The root dispatcher includes GF8 Chien/Horner evaluation, input-pruned LCH-FFT, coordinate-bit subspace GCD and a Cantor–Zassenhaus fallback.

Reed–Solomon erasure recovery supplies a known, bounded set of possible shard locations. Ocelot's unknown roots can occupy arbitrary coordinates throughout $`\mathbb F_{2^{64}}`$.

**[Ceiling / Model]** A complete additive-domain scan entails $`2^{64}`$ candidate evaluations. Materializing one field word per evaluation would require $`2^{67}`$ bytes, or `128 EiB`. Streaming the evaluations removes that storage requirement while retaining the prohibitive domain traversal.

Trace splitting operates on the locator and its factors, with work governed by polynomial degree and extension degree. It is the appropriate general root-discovery algorithm for Packet-0.

Keep a precise boundary here. Fast polynomial multiplication over a small padded transform domain remains a legitimate future Half-GCD optimization. Full-field Chien search, `GF(2^8)`/`GF(2^{16})` MDS engines, shard-coordinate restrictions and erasure-repair schedules have no place in Ocelot's unknown-key decoder.

### 8.4 Deep Audit: Lynx -> Ocelot

**[Measured] Source audit.** The inspected Lynx worktree has base commit `10e89d563264` with local changes, including `src/profiles/clay/clay_engine.cpp`. Its structural decomposition lives in the CLAY profile implementation. `src/core/` supplies CPU dispatch, allocation and shared internal infrastructure.

The highest-value transfers are structural diagnostics, transactional integrity verification and mechanically enforced release gates.

#### 8.4.1 Dulmage–Mendelsohn and iterative Tarjan SCC

| Lynx source | Verdict | Ocelot application |
|---|---|---|
| `src/profiles/clay/clay_engine.cpp` — `ClayTarjanFrame`, `clay_tarjan_scc_planes` (`1110–1203`) | **Direct Code Reuse** | Explicit DFS frames, low-link propagation, component stack and deterministic component ordering for bounded known graphs. |
| Same file — `build_shared16_dm_factored_s2_plan` (`1465` onward) | **Adapted Math / Algorithmic Breakthrough** | Offline stopping-set decomposition and online known-support batch scheduling. |
| Same file — `build_shared16_node_block_raw`, `clay_invert_square_u8_16` and the factored Stage-2 weight construction | **Explicit Non-Fit** | Depend on known erased-node columns and CLAY parity equations. |
| Applying DM/SCC directly to an unknown-key stalled RIBLT | **Explicit Non-Fit** | The decoder lacks the variable-to-cell adjacency required by both algorithms. |

**[Measured]** `build_shared16_dm_factored_s2_plan` performs a particularly useful sequence of operations:

1. Construct the coefficient matrix from known erased-node identifiers.
2. Select independent pivot equations by forward elimination.
3. Find a perfect bipartite matching on the resulting square subsystem using iterative BFS augmenting paths.
4. Orient the matched-variable dependencies and run explicit-stack Tarjan SCC.
5. Invert each small diagonal block, derive substitution weights and schedule dependency waves.

This is a specialized matched-square application of Dulmage–Mendelsohn structure. A general rectangular Ocelot analyzer must additionally classify unmatched and deficient regions.

##### Why ordinary online RIBLT stalls cannot expose a DM matrix

Let $`U\subseteq\Delta`$ be the unresolved keys after peeling, and define the incidence matrix over received cells by

```math
A_{ix}=\mathbf1\{i\in\operatorname{schedule}_K(x)\},
\qquad i\in\{0,\ldots,m-1\},\quad x\in U.
```

The receiver observes aggregate quantities such as

```math
\begin{aligned}
c_i&=\sum_{x\in U}\sigma_x A_{ix},\\
X_i&=\bigoplus_{\substack{x\in U\\A_{ix}=1}}x,\\
G_i&=\bigoplus_{\substack{x\in U\\A_{ix}=1}}h_K(x).
\end{aligned}
```

Here $`\sigma_x\in\{-1,+1\}`$ is the reconciliation direction. The incidence column $`A_{\cdot x}`$ is itself a function of the unknown value $`x`$.

Three consequences are decisive:

- The decoder cannot enumerate the unresolved variable vertices or their incident edges from aggregate cell contents.
- The signed count $`c_i`$ need not equal the structural degree $`\sum_x A_{ix}`$. A mixed-sign pair can yield a zero count.
- Tarjan requires an explicit directed dependency graph. DM requires an explicit bipartite support graph and a matching. Neither algorithm reconstructs the missing incidence relation.

The same obstruction rules out blindly transferring Wirehair's sparse inactivation and dense elimination techniques. Recovering a candidate key enables regeneration of its incidence column and ordinary peeling. An unknown-key 2-core does not provide a ready-made linear system.

##### Transfer A — Offline stopping-set and 2-core diagnostics

**Verdict — Adapted Math / Algorithmic Breakthrough.**

The Phase-0 simulator knows the ground-truth difference, signs, session seed and exact emitted cell prefix. It can therefore construct the true incidence graph without exposing oracle information to the production decoder.

A structural stopping set $`U`$ satisfies

```math
\forall i,\qquad
\sum_{x\in U} A_{ix}\ne1.
```

Equivalently, in the hypergraph representation with cells as vertices and keys as hyperedges, every occupied residual cell has degree at least two. This definition uses unsigned incidence, independently of checksum collisions and signed-count cancellation.

**[Phase-0 Target]** At each stalled prefix, collect:

| Diagnostic | Required interpretation |
|---|---|
| Residual support size and signed composition | Separate genuine two-key stalls, mixed-sign swaps, larger stopping sets and apparent stalls caused by validation failures. |
| Connected components and degree histogram | Characterize residual topology before and after projecting out universal `cell[0]`. |
| Maximum matching and DM partition | Distinguish underdetermined, well-determined and overdetermined structural regions. |
| Matched-variable SCC sizes and dependency DAG | Measure irreducible structural blocks and their relationship to actual peel completion. |
| Paired replay with and without $`S_3`$ | Measure successful escapes, extra cells avoided, latency, false hypotheses and failed verification attempts using identical seeds and supports. |

Within the matched square region, orient $`v\to w`$ whenever the equation matched to $`v`$ also contains $`w\ne v`$. SCC condensation produces a dependency DAG. Solve or analyze dependency sinks first under this orientation.

A perfect matching establishes structural feasibility. Actual finite-field rank still needs separate evaluation. For example, the binary all-ones matrix of size $`2\times2`$ has a perfect matching and rank one.

> [!IMPORTANT]
> **The global $`S_3`$ escape cannot independently target an arbitrary small SCC.** Universal `cell[0]` joins every unresolved key, and the cubic syndrome covers the entire residual support. A size-two SCC embedded in a larger unresolved support generally has contaminated moments. Component-local recovery requires independently available component moments or verified cancellation of all outside contributions.

The simulator should report both the frequency of small structural components and the frequency with which the actual wire-visible decoder successfully resolves them. Keep oracle-localized experiments in a separate counterfactual series.

**[Ceiling / Model]** For an isolated two-key difference and independent Bernoulli cell memberships with probabilities $`\rho_i`$, a genuine peeling stall after $`m`$ cells requires identical incidence prefixes. Its probability is

```math
P_{\mathrm{pair\ stall}}(m)
=\prod_{i=0}^{m-1}\left(\rho_i^2+(1-\rho_i)^2\right).
```

For $`\rho_i=2/(i+2)`$, the universal first cell contributes a factor of one. This supplies an analytical sanity check for the simulator's two-key stopping-set counters.

##### Transfer B — Online known-support verification and multi-peer reconciliation

**Verdict — Adapted Math / Algorithmic Breakthrough.**

DM and Tarjan become applicable online when the support graph is available through an independent mechanism:

- A candidate dictionary supplies explicit keys whose RIBLT incidence columns can be regenerated.
- A multi-peer reconciliation coordinator possesses known peer-key incidence or an explicit candidate-to-constraint graph.
- A verification batch contains known dependencies between candidate groups, staged updates and shared validation constraints.

Build connected components first. Apply maximum matching and DM partitioning to genuinely bipartite equation systems, then apply Tarjan to the directed dependencies of matched blocks. Pure peer scheduling can use SCC decomposition directly when the dependency edges are already known.

Any inferred solution remains subject to the original reconciliation checks. An incomplete candidate dictionary must preserve an unresolved outcome and allow further rateless input.

##### Transfer C — Zero-allocation graph traversal

**Verdict — Direct Code Reuse within validated bounds.**

`clay_tarjan_scc_planes` uses flat adjacency arrays, separate DFS and component stacks, discovery indices, low links and on-stack flags. Its deterministic component emission is useful for reproducible simulator traces.

**[Measured]** The donor uses fixed arrays for up to `256` planes and byte-sized frame fields. The Shared16 matching implementation operates on at most `64` variables and rejects SCCs larger than `16` before block inversion.

**[Phase-0 Target]** Move larger Ocelot graph arrays into caller-sized scratch, widen vertex and adjacency cursors where required, preflight all capacities and preserve iterative traversal. Tarjan's traversal is $`O(V+E)`$ before optional component sorting. Keep graph analysis outside the ordinary unknown-support peeling hot path.

#### 8.4.2 VTC integrity verification and atomic publication

**[Measured]** Lynx uses **Verify-Then-Commit (VTC)**. The actual implementation is a domain-separated SHA-256 commitment system for storage stripes and repair leaves.

The authoritative references are `math.md` §5, `docs/math/05-vtc-integrity-and-references.md`, `src/integrity/lynx_sha256.hpp`, `src/integrity/lynx_sha256.cpp` and `include/lynx/lynx.h`.

| Lynx primitive | Verdict | Ocelot disposition |
|---|---|---|
| `digest_equal_ct` (`lynx_sha256.cpp:702–713`) | **Direct Code Reuse** | Fixed-length accumulated-XOR comparison discipline, specialized to Ocelot's tag width. |
| `AddrSpan`, `make_addr_span`, `addr_spans_overlap` (`203–236`) | **Direct Code Reuse** | Overflow-safe metadata, scratch and destination overlap checks. |
| `validate_ec_auth_preread`, `verify_and_commit_stripe` (`1548–1702`), `verify_and_commit_leaves` (`1704–1810`) | **Adapted Math / Algorithmic Breakthrough** | Preflight, stage, independently replay, verify and publish through an infallible final copy. |
| `stripe_digest_begin`, `leaf_digest_begin`, `verify_stripe_digest`, `verify_leaf_digests` | **Adapted Math / Algorithmic Breakthrough** | Domain separation, canonical encoding, context binding and unconditional final verification. |
| SHA-256 stripe/leaf commitments, multibuffer SHA kernels and storage-specific parity replay | **Explicit Non-Fit** | Ordered storage descriptors and shard payloads have different algebra and update requirements from unordered set differences. |

The Lynx domains are `LYNX-STRIPE-V1\0` and `LYNX-LEAF-V1\0`. Their preimages bind the wire descriptor hash, stripe identity, generation and appropriate payload or range metadata. Authenticated stripe publication verifies the supplied digest even when the algebraic syndrome is zero.

A crucial distinction is that Lynx's parity equations are linear, while its SHA-256 commitments are cryptographic hashes of canonical byte sequences. The inspected implementation supplies no XOR-homomorphic SHA-256 storage tag that Ocelot could directly subtract.

##### Ocelot's cancellable verification invariant

Use independently domain-separated keys for sampling, cell purity and final verification. For an XOR-cancellable verification profile, define

```math
\begin{aligned}
h_V(x)&=\operatorname{SipHash24}_{K_V}(\operatorname{enc}(x)),\\
G_V(A)&=\bigoplus_{x\in A}h_V(x),\\
G_V(A)\oplus G_V(B)&=\bigoplus_{x\in A\triangle B}h_V(x).
\end{aligned}
```

Canonical encoding must bind the complete key, key-width profile and applicable session context. Each recovered key cancels its verification contribution exactly once.

**[Ceiling / Model]** With an independent secret verification key modeled as a random function, a fixed incorrect support with nonempty symmetric difference passes a uniform `64-bit` XOR guard with probability $`2^{-64}`$. For $`q`$ candidate trials independent of the verification function, the union bound is $`q/2^{64}`$. Public seeds, adaptive verification oracles and malicious peers require separate threat analysis.

**Direction is an independent invariant.** XOR checksums are insensitive to reversing the signs of an unchanged support. A mixed-sign two-key stall with identical incidence prefixes can admit both orientations under XOR-only validation. Recover direction using trusted local membership, an independently signed checksum or another direction-sensitive constraint. Return an unresolved result whenever orientation remains ambiguous.

The atomic publication procedure should be:

1. Validate the session, profile, frame bounds, workspace, output capacity and aliasing.
2. Stage peeled and algebraically recovered candidates in private scratch.
3. Verify uniqueness, admissible direction and exact regeneration of the received cell contributions.
4. Replay residual counts, key XORs, cell checksums, $`S_3`$ and any Packet-0 syndromes.
5. Verify the independent session guard, including the apparent empty-difference path.
6. Publish through preflighted, non-failing copies.

**[Phase-0 Target]** Require zero caller-output mutations on `OCELOT_NEED_MORE`, `OCELOT_CORRUPT` and rejected algebraic hypotheses. Retain verified incremental decoder state where the API permits continuation. Speculative escape attempts must be reversible.

The constant-time comparison requirement applies to tag equality. Polynomial factorization, sparse peeling and graph traversal remain data-dependent algorithms.

#### 8.4.3 Per-TU ISA isolation, governance and release gates

##### CMake and binary auditing

**Verdict — Direct Code Reuse for infrastructure, with Ocelot-specific manifests and instruction policies.**

`lynx/CMakeLists.txt` defines `lynx_add_sources` (`499–543`), assigning per-source `COMPILE_OPTIONS`, excluding those sources from unity builds and attaching the same classified sources to the static and shared libraries. `cmake/kernels.cmake` registers the backend translation units. `_lynx_disable_ipo_all_configs` and the common `-fno-lto` policy protect isolation boundaries.

`src/core/lynx_cpu.cpp` supplies `compiled_in`, `isa_is_supported` and `detect_host_isa`. Its separation of compile-time availability from runtime eligibility transfers directly.

| Release check | Lynx reference | Ocelot requirement |
|---|---|---|
| Complete TU classification | `tests/audit_isa.py` — `parse_tu_manifest`, `discover_objects_by_target` | Reject unclassified objects, mixed configurations and accidental cross-tier compilation. |
| x86 instruction isolation | `check_instruction`, `audit_object`, `audit_linked_elf` | Verify actual instruction requirements for each SIMD leaf and its runtime dispatch predicate. |
| ARM portability | `check_arm64_neon_instruction`, `audit_arm64_object` | Permit baseline byte-polynomial multiplication. Isolate optional 64-bit PMULL behind a separately gated TU. |
| Register pressure | `scan_avx512_hot_loop_zmm_spills` | Retain hot-loop ZMM spill detection. Add independent NEON Q-register spill checks. |
| ABI and initialization | `audit_shared_library`, `audit_hooks_off_symbols`, `parse_shared_readelf` | Enforce the Ocelot export manifest, versioned ELF symbols, hook exclusion and constructor/COMDAT restrictions. |

**[Measured]** Lynx's auditor contains profile-specific instruction prohibitions, including PCLMUL restrictions on particular x86 tiers. Its explicit hot-loop spill scanner targets ZMM registers. Importing those policies verbatim would incorrectly reject some intended Ocelot GF64 kernels and leave ARM spill coverage incomplete.

**[Phase-0 Target]** Generate an Ocelot-specific instruction allowlist from actual backend requirements. Exercise scalar, SSSE3, AVX2, AVX2+GFNI, AVX-512, AVX-512+GFNI, portable NEON and optional NEON+PMULL where supported. Require identical wire bytes, field arithmetic, recovered keys and final verification outcomes across forced backends.

##### Lean and mathematical documentation

**Verdict — Adapted Math / Algorithmic Breakthrough for proof organization and qualification.**

`lynx/proofs/transposed_parity_mds/` separates `Challenge.lean`, `Solution.lean`, `comparator.json`, `formalization.yaml` and implementation modules. Its `scripts/check-lean-sources.py` and `scripts/verify-comparator.sh` provide useful qualification patterns.

The storage-specific results in `TransposedParityMds/MDS.lean`, `FlatRepair.lean`, `RackRepair.lean` and `NonVacuity.lean` are **Explicit Non-Fit** for Ocelot's theorem set.

**[Phase-0 Target]** Create an independently authored `proofs/ocelot_bounds/` covering:

- Irreducibility of the `0x1B` polynomial and correctness of carry-less reduction.
- The absolute trace mask and Artin–Schreier right-inverse identity.
- The two-key cubic-syndrome identity and uniqueness of its unordered distinct-root solution.
- Binary BCH even-step skipping and locator reconstruction.
- Trace-pairing separation and deterministic splitting termination.
- Peeling cancellation and conditional soundness of the verify-before-publish invariant.

Keep the mathematical assumptions of the SipHash collision model separate from algebraic correctness statements. Require proof-source checks, `lake build`, declaration-manifest comparison and independent kernel replay for advertised theorems.

##### Spec Anchor and performance gates

**Verdict — Direct Code Reuse for the gate utilities, adapted governance for Ocelot.**

`lynx/AGENTS.md` §3 defines the `Repo Spec Anchor` around **Core Invariants**, **Banned Regressions** and **Primary Floors**. `scripts/verify_perf_gates.py` implements `check_source_repo`, `_validate_row_completeness_and_invariants`, `_compare_matched_row`, `_check_cross_loss_cliffs`, `_verify_provenance_manifest` and `compare_results_dirs`.

**[Measured]** The current Lynx `--self-test` completed all `168` in-memory checks successfully. Its `VirtualFS` fixtures support positive and negative gate testing without temporary files.

The Ocelot Spec Anchor should mechanically enforce the following:

| Anchor field | Ocelot contract |
|---|---|
| **Core Invariants** | Deterministic rateless mapping, frozen wire encoding, `0x1B` field representation, checked caller-owned arenas, independently verified BCH escape and optional Packet-0 support. |
| **Banned Regressions** | Silent false reconciliation, ambiguous direction accepted as success, caller-output mutation on rejection, hidden hot-path allocations, ISA leakage, unsupported dispatch and undocumented fallback paths. |
| **Primary Floors** | Pinned construction and decode throughput, incremental latency, bytes per recovered difference, tail overhead, peak workspace and rejection correctness across the complete workload matrix. |

**[Phase-0 Target]** Require `--self-test`, `--check-source .`, matched baseline/candidate CSV comparison, CTest, forced-ISA differential tests, binary audits and mathematical documentation checks before release. Fail closed on missing rows, invalid measurements, mismatched workload identities, unapproved floor changes and incomplete provenance.

The benchmark harness must independently compare pure `RIBLT`, `RIBLT + S_3` and Packet-0 hybrid modes. A fast isolated polynomial kernel cannot qualify a wire feature whose end-to-end cost exceeds its reconciliation benefit.

### 8.5 Master Cross-Pollination Triage Matrix & 24-Hour Reuse Budget

The four repositories contribute complementary capabilities. Wirehair V3 supplies native GF64 and batched PRF machinery. Serval contributes streaming-state discipline and independent scalar primitives. Cheetah supplies polynomial decoding. Lynx supplies structural analysis, transactional publication and release qualification.

**[Measured]** The audited source bases are `wirehair-v3-pencil@54af38b268ed`, `serval@282127ad6ef2`, `cheetah-odd-s@2df601bade20` and `lynx@10e89d563264`. The Wirehair V3 pencil and Lynx worktrees contain local changes. Any extraction must identify the exact inspected file contents in addition to the base commit.

#### 8.5.1 Unified master reuse matrix

**[Ceiling / Model]** LOC and engineering-hour figures below estimate equivalent handwritten implementation effort avoided. Port hours include extraction, renaming, local integration and primitive-level qualification. Deferred research features receive no savings credit.

| Donor | Direct Code Reuse | Adapted Math / Algorithmic Breakthrough | Explicit Non-Fit | Equivalent LOC avoided | Fresh / port / saved hours |
|---|---|---|---|---:|---:|
| **Wirehair V3** — `codec/v3/` | `wh3_prf.cpp` — `wh3_siphash24_u64`, `Wh3LayoutPlanner::alloc_raw`, `finalize`. `wh3_pencil_solver.cpp` — `gf64_mul_reg`, `gf64_inv_egcd_scalar`, `gf64_inv_kt`. SIMD GF64 reduction and SipHash leaves, including `avx512_gf64_mul_vec`, `avx512_siphash_8x2`, `neon_gf64_mul_strip`. | Flat-array work queues, transactional preflight, domain-separated PRF derivation, batch inversion and SIMD lane organization. | `run_inactivation_peel` as an unknown-core solver, M4RI elimination, `compile_pencil_schedule`, Krylov matrix pencils and fountain support schedules. | 450–700 | 9 / 4 / **5** |
| **Serval** — `src/internal/v2_common/`, `src/internal/v2_stream/`, `bench/scripts/` | `v2_primitives.cpp` — variable-length `siphash24`, `siphash24_key16` and endian helpers. Reusable Markdown verification components from `verify_github_math.py`. | `m2_dec.cpp` — `advance_known_bits_horizon`, `replay_deferred_repairs`, `m2_decoder_add_repair` and bounded incremental-state discipline. Independently reproduce its Lean challenge/solution workflow. | R4/R6 packet transforms, shifted-Cauchy T32/T64 payload recovery, sequence-number equations and tower-basis GF64 arithmetic as a wire-compatible `0x1B` implementation. | 120–200 | 3 / 1.5 / **1.5** |
| **Cheetah** — `src/internal/shard_ec/shard_ec.cpp` | Polynomial spans, arena mark/restore/compaction, `forward_locator_from_bm`, deterministic `splitmix64` and factor-stack control flow. | Inversionless odd-step BM, validated adaptive prefixes, Artin–Schreier right inverse, degree-2/3/4 solvers, trace-splitting Cantor–Zassenhaus and optional reduced Half-GCD. | Full-domain additive-FFT root search, shard-coordinate constraints, GF8/GF16 MDS payload engines and GRS-specific error-magnitude recovery. | 180–300 | 6 / 3 / **3** |
| **Lynx** — `src/profiles/clay/`, `src/integrity/`, `tests/`, `scripts/` | Bounded iterative Tarjan traversal, fixed-length digest comparison, checked address intervals, per-TU CMake classification, ELF auditing and in-memory gate fixtures. | Offline DM/SCC stopping-set analysis, known-support batch scheduling, domain-separated Verify-Then-Commit, executable Spec Anchor and independent proof qualification. | Online DM of unknown-key cores, storage SHA-256 commitment formats, CLAY block inversion, subpacket layouts, repair-I/O floors and storage-specific Lean theorems. | 350–550 | 7 / 3.5 / **3.5** |
| **Total** | **Self-contained primitive extraction** | **Ocelot-specific algorithms and validation** | **No imported erasure-code engine** | **1,100–1,750** | **25 / 12 / 13** |

The Wirehair and Serval SipHash paths serve different purposes. Wirehair supplies fixed-word SIMD throughput. Serval supplies an independent arbitrary-length scalar reference suitable for differential testing and wider key encodings. Count their shared functionality only once when maintaining the implementation budget.

#### 8.5.2 Twenty-four-hour execution allocation

**[Ceiling / Model]** The reuse estimate saves approximately `13` engineering hours relative to independently implementing the selected subset. Allocate `12` engineering hours to extraction and integration and the remaining `12` hours to Ocelot-specific correctness and qualification. These are planning estimates with no implied benchmark guarantee.

| Sprint window | Budget | Deliverable and exit criterion |
|---|---:|---|
| `H0–H4` | 4 h | Wirehair GF64, fixed-word SipHash and checked layout extraction. Establish scalar known-answer tests, reduction parity and local dispatch boundaries. |
| `H4–H5.5` | 1.5 h | Serval scalar PRF reference, incremental-state conventions and documentation-verifier extraction. Cross-check fixed-word and variable-length SipHash outputs. |
| `H5.5–H8.5` | 3 h | Cheetah polynomial scaffolding, shared quadratic solver, odd-step BM and deterministic general splitter. Require successful locator and syndrome round trips. |
| `H8.5–H12` | 3.5 h | Lynx publication barrier, graph-analysis helpers, ISA manifest and performance-gate fixtures. Exercise rejection atomicity and deliberately failing fixtures. |
| `H12–H16` | 4 h | Integrate the exact RIBLT sampler, incremental peeling, residual syndrome maintenance, sign resolution, zero-key convention and rateless continuation. |
| `H16–H19` | 3 h | Run paired stopping-set simulations, malformed-input tests, forced-basis root splitting, overcapacity cases and independent field-oracle comparisons. |
| `H19–H22` | 3 h | Benchmark pure RIBLT, the BCH escape and optional Packet-0 against pinned competitors. Record construction, solve, wire and tail costs separately. |
| `H22–H24` | 2 h | Complete provenance, clean-build verification, ABI/ISA audits, proof-status accounting, documentation and feature go/no-go decisions. |
| **Total** | **24 h** | **A qualified core with optional features retained only when supported by evidence.** |

**[Phase-0 Target]** Prioritize the scalar oracle, deterministic wire behavior, correct incremental peeling, the shared quadratic escape and atomic verification. Keep higher-degree closed-form shortcuts, extended Half-GCD and online multi-peer decomposition independently removable. If qualification time becomes constrained, defer those extensions while preserving the complete general root-splitting fallback.

#### 8.5.3 BSD-3-Clause provenance and dependency firewall

Every accepted code transfer must become an independently buildable part of `catid/ocelot`.

1. **Pin exact provenance.** Record the donor repository, remote revision, source path, function range, complete source-file SHA-256, destination path, original copyright, applicable license and a concise modification summary in `THIRD_PARTY_NOTICES.md` and a machine-readable provenance manifest. For modified donor worktrees, preserve the exact approved source snapshot or patch alongside its base revision.
2. **Preserve BSD-3-Clause obligations.** Retain applicable copyright notices, all three redistribution conditions and the complete disclaimer. Reproduce required notices in binary distribution materials and respect the donor's non-endorsement clause. Preserve file-specific notices even when their copyright year differs from the repository-level license.
3. **Check subtree licenses independently.** Wirehair's `LICENSE` and Serval, Cheetah and Lynx's `License.md` contain BSD-3-Clause terms. The inspected proof packages `serval/proofs/serval_v2_bounds/`, `cheetah-odd-s/proofs/tower_lch_shard_ec/` and `lynx/proofs/transposed_parity_mds/` carry separate Apache-2.0 licenses. For a strictly BSD-3-Clause Ocelot source tree, independently author the proof files, comparator configuration and supporting scripts from the mathematical specifications. Do not relabel Apache-licensed source as BSD.
4. **Enforce zero cross-repository build dependencies.** No sibling checkout includes, symlinks, donor `add_subdirectory`, donor `FetchContent`, external donor kernel tables, runtime plugin loading or build-time generation from donor paths. Keep extracted code, constants, generators, known-answer vectors and tests within Ocelot.
5. **Separate development tooling from the library.** Competitor checkouts, Lean/Mathlib and documentation-rendering tools belong to separately invoked, pinned qualification environments. The C/C++20 library must configure, compile, link and execute its core tests without those environments.
6. **Verify independence mechanically.** Build from an isolated source archive with all four donor repositories unavailable. Inspect compiler dependency files, linked-library dependencies, public headers, exported symbols and packaged notices. Reject any donor path leakage or unresolved foreign symbol.

**[Phase-0 Target]** The final acceptance gate requires zero cross-repository build-time dependencies, zero unclassified imported source files, zero unexplained wire discrepancies and zero caller-output mutations on failed reconciliation. Every retained optimization must have an independently reproducible correctness test and a documented performance justification.

## 9. Lean 4 Formal Verification Plan (`proofs/ocelot_bounds/`)

**[Phase-0 Target]** Deliver **18 machine-checked theorems across 5 Lean modules**, with **`0` `sorry`, `0` custom axioms, `0` Mathlib dependencies**, and an exact theorem inventory synchronized with `proofs/ocelot_bounds/README.md`. Complete the proof package within the 24-hour implementation window.

Follow the theorem inventory, toolchain pinning, and axiom-auditing discipline of `serval/proofs/serval_v2_bounds/`. Keep Ocelot's proofs self-contained using Lean's bundled `Init` and `Std` libraries, eliminating Mathlib downloads and cache preparation from the CI critical path.

### 9.1 Project Layout & Reproducible Build

```text
proofs/ocelot_bounds/
├── lean-toolchain
├── lakefile.toml
├── README.md
├── comparator.json
├── OcelotBounds/
│   ├── Sampler.lean
│   ├── Peeling.lean
│   ├── BchEscape.lean
│   ├── PinSketch.lean
│   └── Summary.lean
└── scripts/
    ├── check-lean-sources.py
    └── check-axioms.py
```

**`lean-toolchain`**

```text
leanprover/lean4:v4.35.0-rc2
```

**`lakefile.toml`**

```toml
name = "OcelotBounds"
version = "0.1.0"
defaultTargets = ["OcelotBounds"]

[[lean_lib]]
name = "OcelotBounds"
roots = [
    "OcelotBounds.Sampler",
    "OcelotBounds.Peeling",
    "OcelotBounds.BchEscape",
    "OcelotBounds.PinSketch",
    "OcelotBounds.Summary"
]
```

**[Phase-0 Target] Exact advertised theorem inventory**

| Module | Theorems | Proof technique |
|---|---:|---|
| `Sampler.lean` | 4 | Natural-number induction, cleared denominators, integer inequalities |
| `Peeling.lean` | 4 | Duplicate-free lists, signed indicator functions, additive folds |
| `BchEscape.lean` | 5 | Characteristic-2 field identities, Frobenius sums, verified candidate replay |
| `PinSketch.lean` | 4 | Power-sum induction, finite coefficient sequences, polynomial identities |
| `Summary.lean` | 1 | Composition of decoder invariants and acceptance conditions |
| **Total** | **18** | **Kernel-checked advertised theorems** |

Use private helper lemmas where necessary. Count only the advertised public theorem declarations. Each declaration must appear exactly once in the README inventory, `comparator.json`, and the `#print axioms` audit.

### 9.2 Proof Model & Explicit Trust Boundary

Keep the formalization small enough to review alongside the C++20 implementation.

- **Integer arithmetic.** Model sampler calculations over `Nat`, prove all narrowing and intermediate-width bounds, and express the floating-point predictor's acceptance criterion entirely through integer inequalities.
- **Finite sets.** Represent input sets as duplicate-free lists of keys. Define sketch accumulation as a fold over signed contributions with a fixed session seed and deterministic cell membership.
- **Field arithmetic.** Define a small characteristic-2 field-law structure over a 64-bit carrier with XOR addition, multiplication, inversion of nonzero elements, and the Frobenius identity $`x^{2^{64}}=x`$. Quantify algebraic theorems over this structure. Make every required field law and trace witness an explicit hypothesis.
- **Implementation correspondence.** Validate the concrete `0x1B` field reduction, SIMD kernels, sampler, and wire serialization against independent scalar golden vectors. The initial Lean package proves the mathematical specification. Equivalence of optimized machine code to that specification remains a separate verification obligation.

**Deterministic algebra and probabilistic assumptions must remain separate.** Let $`D`$ denote the true signed difference, $`C`$ a proposed signed reconciliation, and $`H`$ the session's additive verification checksum. Define the comparison-specific separation hypothesis

```math
\operatorname{Sep}_H(D,C)
\iff
D-C\ne 0 \implies H(D-C)\ne 0.
```

The discrepancy $`D-C`$ is computed over signed integer multiplicities before checksum reduction. This distinction matters when an incorrect sign assignment produces coefficients of magnitude two.

The Lean development may assume `Sep` explicitly in conditional acceptance theorems. It must never silently assume that a finite checksum is globally injective or that matching checksums establish equality unconditionally. PRNG independence, hash collision probabilities, and adversarial security remain outside the deterministic proof package.

### 9.3 `Sampler.lean` — Exact Integer Skip Sampler

**[Ceiling / Model]** Let $`\rho(k)=2/(k+2)`$, $`J=2^{32}-2`$, $`U=2^{64}`$, and define

```math
P(i)=(i+1)(i+2),\qquad
W=U-u,\qquad
N=P(i)U,\qquad
M=P(J).
```

For $`0\le i\lt J`$ and $`0\lt u\lt U`$, return `OCELOT_CELL_END` when $`N\ge WM`$. Otherwise compute

```math
Q=\left\lfloor\frac{N}{W}\right\rfloor,\qquad
s=\left\lfloor\sqrt Q\right\rfloor,\qquad
j=
\begin{cases}
s & s(s+1)\le Q,\\
s-1 & s(s+1)\gt Q.
\end{cases}
```

Handle $`i=J`$ as exhaustion and $`u=0`$ as the immediate successor before materializing $`W`$ in a machine word.

#### Theorem catalog

1. **`sampler_nonhit_telescopes`** — For $`0\le i\le j`$, the ideal non-hit product telescopes exactly.

```math
\prod_{k=i+1}^{j}\left(1-\frac{2}{k+2}\right)
=
\prod_{k=i+1}^{j}\frac{k}{k+2}
=
\frac{(i+1)(i+2)}{(j+1)(j+2)}.
```

Prove the denominator-cleared identity by induction, including the empty product. This avoids importing rational-number or probability libraries.

2. **`sampler_cell_zero_universal`** — Prove $`\rho(0)=1`$ and that every initialized key cursor contributes to `cell[0]`, independently of its PRNG stream. Consequently, the first cell contains the global XOR syndrome $`S_1`$.

3. **`sampler_isqrt_step_monotone`** — Prove the floor-square-root specification, the lower bound $`i+1\le j`$, and uniqueness of the selected index under the exact bracket

```math
Wj(j+1)\le N\lt W(j+1)(j+2).
```

The selected index is nondecreasing in $`Q`$ and therefore in $`u`$ for fixed $`i`$, treating exhaustion as the greatest outcome. Any SIMD predictor satisfying this bracket produces the same index as the reference integer stepper.

4. **`sampler_step_no_overflow`** — Prove the complete endpoint, guard, and narrowing obligations over the supported index domain.

```math
\begin{aligned}
M&=(2^{32}-1)2^{32}\lt 2^{64},\\
P(i)&\le M,\\
N&\lt 2^{128},\\
WM&\lt 2^{128},\\
N\lt WM&\implies Q\lt M\lt 2^{64},\\
s&\le 2^{32}-1,\\
s(s+1)&\le M.
\end{aligned}
```

Every nonterminal output satisfies $`i+1\le j\le 2^{32}-2`$. Reserve `0xFFFFFFFFu` exclusively for exhaustion. Widen operands before incrementing or multiplying them in the C++ implementation.

**Proof boundary.** The telescoping identity describes the ideal inclusion law. The integer-bracket theorem establishes deterministic behavior for finite-width draws. Neither theorem asserts that SipHash-generated draws are independent or that dyadic quantization reproduces a continuous distribution exactly.

### 9.4 `Peeling.lean` — Signed Difference & Residual Invariants

Let $`\Delta=A\triangle B`$ and attach a direction to each residual key.

```math
\epsilon(x)=
\begin{cases}
+1 & x\in A\setminus B,\\
-1 & x\in B\setminus A.
\end{cases}
```

Model each cell as a product of additive groups. XOR lanes use characteristic-2 addition, counts use signed arithmetic within their supported range, and checksum lanes use their specified modular arithmetic.

#### Theorem catalog

5. **`sketch_difference_cancel`** — Common elements cancel exactly under identical session parameters.

```math
\operatorname{sketch}(A)-\operatorname{sketch}(B)
=
\operatorname{sketch}_{\epsilon}(A\triangle B).
```

For XOR-only coordinates the direction disappears, yielding the ordinary symmetric-difference identity. Signed counts and additive checksums retain the orientation.

6. **`peel_singleton_preserves_residual`** — Given a true verified singleton $`(x,\epsilon(x))`$, subtracting its contribution from every received cell it hits preserves the residual representation invariant.

```math
\Delta'=\Delta\setminus\{x\},\qquad
R'=\operatorname{sketch}_{\epsilon}(\Delta').
```

The invariant includes the global syndromes and verification checksum.

```math
S_1'=S_1+x,\qquad
S_3'=S_3+x^3,\qquad
G_{\mathrm{vtc}}'=G_{\mathrm{vtc}}-\epsilon(x)h_{\mathrm{vtc}}(x).
```

The singleton hypothesis must establish actual membership and direction. A matching local fingerprint alone does not discharge that hypothesis.

7. **`peel_strict_decrease`** — Every successful genuine singleton peel decreases the termination measure exactly.

```math
\lvert\Delta'\rvert=\lvert\Delta\rvert-1
\lt\lvert\Delta\rvert.
```

This bounds successful singleton removals by the initial difference cardinality. An empty peel queue may still represent a nonempty stopping set.

8. **`zero_residual_complete`** — Under the residual invariant, an empty true residual implies exact directional reconciliation and neutral values in every remaining cell, syndrome, and verification accumulator. Conversely, an observed all-zero residual implies exact reconciliation under the explicit checksum-separation hypothesis.

### 9.5 `BchEscape.lean` — Verified Two-Key BCH Escape

**[Ceiling / Model]** For distinct residual keys $`a,b\in\mathbb F_{2^{64}}`$, the universal first cell supplies $`S_1=a+b`$. The additional **`+8 B`** syndrome supplies $`S_3=a^3+b^3`$.

#### Theorem catalog

9. **`bch_cubic_identity`** — Prove the characteristic-2 identity

```math
S_3+S_1^3
=
a^3+b^3+(a+b)^3
=
S_1ab.
```

10. **`bch_distinct_sum_nonzero`** — Prove $`a\ne b\implies S_1\ne 0`$, justifying inversion during quadratic normalization.

11. **`bch_quadratic_factorization`** — Prove the exact polynomial factorization

```math
(z+a)(z+b)
=
z^2+S_1z+ab
=
z^2+S_1z+\frac{S_3+S_1^3}{S_1}.
```

12. **`bch_artin_schreier_unique_pair`** — Define

```math
\beta=\frac{S_3+S_1^3}{S_1^3}
=\frac{ab}{(a+b)^2},\qquad
y=\frac{a}{S_1}.
```

Prove $`y^2+y=\beta`$, the Artin–Schreier trace condition, and uniqueness of the unordered root pair.

```math
\operatorname{Tr}(\beta)
=
\sum_{i=0}^{63}\beta^{2^i}
=
0,\qquad
\{a,b\}=\{S_1y,S_1(y+1)\}.
```

For the constructive sufficiency direction, supply an explicit field element $`\tau`$ satisfying $`\operatorname{Tr}(\tau)=1`$. Define $`T_0=0`$ and $`T_{i+1}=T_i^2+\beta`$. When $`T_{64}=0`$, a solution is

```math
y=\sum_{i=0}^{63}\tau^{2^i}T_i.
```

Prove the formula by telescoping Frobenius sums. For uniqueness, any two solutions differ by an element $`w`$ satisfying $`w^2+w=0`$, hence $`w\in\{0,1\}`$. This avoids exhaustive field enumeration and a general polynomial-factorization library.

13. **`bch_verified_pair_sound`** — For an arbitrary residual difference, prove that a candidate pair with distinct roots, consistent signs, successful replay against every received cell, zero residual syndromes, and zero verification checksum is the exact signed residual under `Sep`.

The theorem must cover all three sign patterns, including the balanced swap where `cell[0].count == 0`. Ambiguous directions or failed replay leave the decoder uncommitted.

**Acceptance discipline.** Algebraic recovery determines an unordered candidate pair. Direction assignment and full residual verification remain mandatory before `OCELOT_OK`.

### 9.6 `PinSketch.lean` — Odd Syndromes & Locator Soundness

Define the characteristic-2 power sums and error-locator polynomial

```math
S_j(D)=\sum_{r\in D}r^j,\qquad
\Lambda(X)=\prod_{r\in\Delta}(1+rX)
=\sum_{i=0}^{d}\lambda_iX^i.
```

Represent polynomials through finite coefficient lists with zero extension. Prove the required identities coefficient by coefficient.

#### Theorem catalog

14. **`pinsketch_odd_sum_linear`** — For every $`k\ge1`$, common keys cancel from the transmitted odd syndromes.

```math
S_{2k-1}(A)+S_{2k-1}(B)
=
S_{2k-1}(A\triangle B).
```

15. **`pinsketch_even_sum_square`** — Prove that the omitted even syndromes are reconstructible by Frobenius squaring.

```math
S_{2k}(\Delta)=S_k(\Delta)^2.
```

16. **`pinsketch_bch_key_equation`** — Prove the truncated Newton/BCH key equation for capacity $`t`$.

```math
\Lambda'(X)
\equiv
\Lambda(X)\sum_{j=1}^{2t}S_jX^{j-1}
\pmod{X^{2t}}.
```

Equivalently, for $`1\le n\le 2t`$ with $`\lambda_0=1`$,

```math
n\lambda_n=\sum_{j=1}^{n}\lambda_{n-j}S_j.
```

Use induction on insertion of a new factor $`1+rX`$. This establishes the syndrome recurrence consumed by Berlekamp–Massey while keeping the initial proof independent of the optimized solver's control flow.

17. **`pinsketch_cell_zero_crosscheck`** — Prove that a valid recovered root set reproduces the universal cell's XOR syndrome, signed count, and additive checksum. A mismatch rejects the candidate deterministically. Successful full-cell and global verification establishes exact recovery under `Sep`.

For nonzero keys, locator roots are reciprocals of the recovered keys. Handle key `0` explicitly because every positive power of zero vanishes and its locator factor equals one. A decoder accepting unrestricted `uint64_t` keys must resolve zero membership through the signed residual checks or fall back to `RIBLT`.

### 9.7 `Summary.lean` — End-to-End Composition & CI Gate

Import all four proof modules and expose the final composition theorem.

```lean
import OcelotBounds.Sampler
import OcelotBounds.Peeling
import OcelotBounds.BchEscape
import OcelotBounds.PinSketch
```

18. **`decoder_commit_exact_or_collision`** — Compose the signed subtraction invariant, genuine singleton peel steps, optional algebraic recovery, and final Verify-Then-Commit checks. Every accepted transcript yields either the correct directional difference or an explicit nonzero checksum-kernel witness.

```math
\operatorname{Accepted}(D,C)
\implies
C=D
\;\lor\;
\bigl(D-C\ne0\land H(D-C)=0\bigr).
```

Under `Sep`, the collision branch is impossible. The theorem exposes precisely where probabilistic checksum reasoning enters the decoder's correctness argument.

Append one fully qualified `#print axioms` command for every advertised theorem, including

```lean
#print axioms OcelotBounds.sampler_step_no_overflow
#print axioms OcelotBounds.peel_singleton_preserves_residual
#print axioms OcelotBounds.bch_verified_pair_sound
#print axioms OcelotBounds.pinsketch_bch_key_equation
#print axioms OcelotBounds.decoder_commit_exact_or_collision
```

**[Phase-0 Target] Mandatory proof CI gate**

```bash
(
    set -euo pipefail
    cd proofs/ocelot_bounds
    python3 scripts/check-lean-sources.py
    lake build
    lake env lean OcelotBounds/Summary.lean |
        python3 scripts/check-axioms.py
)
```

The source and axiom audit must fail on any of the following conditions.

- A proof hole, `sorry`, `admit`, `sorryAx`, custom axiom declaration, or compiler-trusted proof shortcut such as `native_decide`.
- A transitive axiom dependency outside Lean's standard allowlist of `propext`, `Quot.sound`, and `Classical.choice`.
- A missing, duplicated, or unexpected advertised theorem.
- Any discrepancy between the public declarations, README inventory, `comparator.json`, and parsed axiom reports.
- Any external Lake dependency or Mathlib import.

Re-elaborate `Summary.lean` explicitly during the audit so cached Lake builds cannot suppress the axiom reports.

**[Phase-0 Target]** The release gate requires **18/18 advertised theorems, `0` proof holes, `0` custom axioms**, and a successful clean `lake build`. Record the actual cold-build and incremental-build durations in CI before publishing compilation-time claims.

## 10. Polyglot Bindings & Runnable Demos (Strictly Under `bindings/{rust,go,python}/`)

**[Phase-0 Target] Hard repo-root hygiene gate.** Keep the repository root exclusively C/C++20 for native build and package management. All Rust, Go, and Python binding manifests, dependencies, generated binding code, examples, and language-specific tests live under their respective `bindings/` directories.

```text
include/ocelot/ocelot.h
examples/
└── reconcile_demo.c
tests/
└── golden/
    └── ocelot_v1/
bindings/
├── rust/
│   ├── Cargo.toml
│   ├── Cargo.lock
│   ├── ocelot-sys/
│   │   ├── Cargo.toml
│   │   ├── build.rs
│   │   └── src/lib.rs
│   ├── src/lib.rs
│   ├── examples/p2p_sync_demo.rs
│   └── tests/
├── go/
│   ├── go.mod
│   ├── go.sum
│   ├── ocelot.go
│   ├── ocelot_test.go
│   ├── benchmark_test.go
│   └── cmd/sync_demo/main.go
└── python/
    ├── pyproject.toml
    ├── ocelot/
    │   ├── __init__.py
    │   └── _ffi.py
    ├── examples/reconcile_demo.py
    └── tests/
        ├── test_reconcile.py
        └── smoke_matrix.py
```

Run the following check from the repository root before building any binding and again after the smoke-test matrix completes.

```bash
for manifest in Cargo.toml go.mod pyproject.toml setup.py; do
    if test -e "$manifest" || test -L "$manifest"; then
        printf 'Forbidden repository-root manifest: %s\n' "$manifest" >&2
        exit 1
    fi
done
```

**[Phase-0 Target]** Exactly **`0` root binding manifests**. Keep `Cargo.lock`, `go.sum`, Python package metadata, virtual environments, and language build caches outside the repository root as well. A standard native CMake build must require no Rust, Go, or Python development toolchain.

### 10.1 Rust Binding & Demo (`bindings/rust/`)

#### Cargo workspace and native integration

Make `bindings/rust/Cargo.toml` both the workspace manifest and the safe `ocelot` package manifest. This keeps the requested example directly discoverable by Cargo.

```toml
[workspace]
members = ["ocelot-sys"]
resolver = "2"

[package]
name = "ocelot"
version = "0.1.0"
edition = "2021"

[dependencies]
ocelot-sys = { path = "ocelot-sys" }
```

**`ocelot-sys`**

- Declare `links = "ocelot"` and expose the frozen C99 ABI from `include/ocelot/ocelot.h`.
- Use `build.rs` with the `cmake` crate to build the native library out of tree under Cargo's `OUT_DIR`. Support `OCELOT_PREFIX` for linking a prebuilt installation in CI.
- Preserve CMake's per-translation-unit ISA flags, baseline dispatch isolation, and runtime feature checks. Any `cc` fallback must compile each backend separately with its exact flag set.
- Forbid global `-march=native`, global AVX-512 flags, cross-backend LTO, or a second Rust implementation of the reconciliation algorithm.
- Check ABI version, structure sizes, alignment, and status-code values against the public C header.

**Safe `ocelot` wrapper**

Expose lifetime-bound `Sketch<'a>` and `Decoder<'a>` handles initialized from caller-owned `&'a mut [u8]` workspaces. Query native workspace sizes, validate the required alignment, and return explicit errors for insufficient capacity or misalignment.

| Operation | Rust surface |
|---|---|
| Batch construction | `build_batch(&mut self, keys: &[u64])` |
| Packet-0 emission | `emit_packet0(&self, dst: &mut [u8])` |
| Rateless emission | `emit_cells(&self, start: u32, dst: &mut [u8])` |
| Incremental decoding | `feed_packet0(&mut self, src: &[u8])` and `feed_cells(...)` |
| Verified results | `results(&self)` returning borrowed directional slices |
| Reuse | `reset(&mut self)` |

Keep raw pointers and unsafe FFI calls internal. Tie returned result slices to the decoder borrow so `reset` and subsequent mutation cannot invalidate live Rust references. Map `OCELOT_NEED_MORE` to an ordinary progress state and preserve transactional behavior on all failures.

**[Phase-0 Target]** Zero hot-path heap allocations after initialization, zero key-buffer copies, and zero wire-buffer copies. Verify these properties with an allocation-counting test around repeated build, emit, feed, and reset operations.

#### Runnable peer-to-peer demonstration

**`bindings/rust/examples/p2p_sync_demo.rs`**

```bash
cargo run --release --locked \
    --manifest-path bindings/rust/Cargo.toml \
    -p ocelot --example p2p_sync_demo
```

Construct two deterministic peer sets with a shared base and disjoint additions. Run every fixture through both the `RIBLT + S₃` profile and the Packet-0 hybrid profile. Keep the expected difference cardinality exclusively in the fixture oracle.

**[Phase-0 Target] Unknown-$`d`$ reconciliation scenarios**

| Actual difference | Required demonstration |
|---|---|
| $`d=0`$ | Identical nonempty sets, verified empty directional results |
| $`d=2`$ | Balanced swap with zero signed count, resolved using `cell[0]` and the `+8 B` $`S_3`$ escape before additional cells arrive |
| $`d=16`$ | Successful Packet-0 `PinSketch` recovery and full residual verification |
| $`d=1000`$ | Packet-0 capacity exceeded, automatic continuation through incremental `RIBLT` decoding |

**[Ceiling / Model]** Model one request followed by one continuous response stream. The sender emits Packet-0 and continues producing rateless cells without waiting for a second capacity negotiation. The receiver stops consumption immediately after verified success. This supports **1-RTT unknown-$`d`$ reconciliation** under the streaming transport model.

For the hybrid profile, retain Packet-0's header, $`S_3`$, and initial `RIBLT` cells across escalation. Continue from the first unreceived cell without reconstructing either sketch or replaying the prefix.

The demo must print the selected profile, recovery path, cells consumed, actual serialized bytes, directional result sizes, and exact-set verification outcome. Count $`S_3`$ only once when Packet-0 already contains that syndrome.

Keep the transport boundary suitable for a future **`iroh-ocelot`** adapter. Expose request serialization, framed response production, incremental consumption, backpressure, and cancellation independently of the reconciliation engine. The initial example runs over an in-memory duplex transport with deterministic frame boundaries.

### 10.2 Go Binding & Demo (`bindings/go/`)

#### Thin `cgo` package

Place the module manifest at `bindings/go/go.mod` and expose package `ocelot` through a small `cgo` bridge linking `libocelot`.

```go
/*
#cgo LDFLAGS: -locelot
#include <ocelot/ocelot.h>
*/
import "C"
```

Use the staged native installation's include and library directories through `CGO_CFLAGS` and `CGO_LDFLAGS`.

- Accept caller-reusable `[]uint64` key slices and `[]byte` wire buffers.
- Use explicitly pinned, pointer-free Go workspace storage for retained native pointers, or allocate aligned native workspace storage once during initialization.
- Keep input slices alive across synchronous calls. Release retained pins only after the native handle becomes unusable.
- Provide explicit `Reset` and `Close` operations. Keep allocations, finalizer dependence, and per-cell `cgo` transitions out of the hot path.
- Return directional results as borrowed views with documented invalidation rules. Offer caller-provided destinations for applications requiring independent ownership.
- Batch native operations at frame granularity and preserve all C ABI status distinctions.

**[Phase-0 Target]** **`0` per-operation Go GC allocations** for warmed-up batch construction, emission, incremental feeding, and workspace reuse. Enforce with `testing.AllocsPerRun` and report `allocs/op` and `B/op` through Go benchmarks. Audit native allocations independently.

#### Runnable synchronization demonstration

**`bindings/go/cmd/sync_demo/main.go`**

```bash
(
    cd bindings/go
    CGO_ENABLED=1 go run ./cmd/sync_demo
)
```

Run the same deterministic peer fixtures, profiles, frame boundaries, and directional-set oracle as the Rust demo. Exercise incremental `NEED_MORE` handling, workspace reuse, and output immutability on unsuccessful verification.

#### Direct comparison against `yangl1996/riblt`

Add `BenchmarkReconcile` sub-benchmarks to `bindings/go/benchmark_test.go` using the pinned `github.com/yangl1996/riblt` revision from the competitor lockfile.

```bash
(
    cd bindings/go
    CGO_ENABLED=1 go test ./... -run '^$' \
        -bench '^BenchmarkReconcile$' \
        -benchmem -cpu 1 -count 5
)
```

**[Phase-0 Target] Benchmark matrix**

| Dimension | Required coverage |
|---|---|
| Implementations | `Ocelot/RIBLT-S3`, `Ocelot/Packet0`, `yangl1996/riblt` |
| Set cardinality | $`N\in\{10^4,10^5,10^6\}`$ |
| Difference cardinality | $`d\in\{0,2,16,1000\}`$ |
| Timed phases | Construction, incremental decode, complete reconciliation |
| Reported metrics | `ns/op`, `B/op`, `allocs/op`, serialized bytes, coded cells, successful reconciliations |

Use identical input sets and directions, fixed fixture seeds, equivalent stopping conditions, and single-threaded execution for the primary comparison. Separate cold construction from warmed workspace reuse. Charge each implementation its actual framing and serialized symbol widths.

Validate every result against the same exact-set oracle. Publish performance ratios only as `[Measured]` results derived from completed benchmark runs.

### 10.3 Python Binding & Demo (`bindings/python/`)

#### Zero-copy buffer interface

Place packaging metadata in `bindings/python/pyproject.toml`. Implement a thin `cffi` ABI-mode wrapper around the shared `libocelot` installation, with an explicit `OCELOT_LIB` override for reproducible CI loading.

| Python input or output | Native representation |
|---|---|
| Native-endian contiguous `memoryview` of unsigned 64-bit elements | Borrowed `const uint64_t *` |
| Contiguous NumPy `uint64` array | Borrowed `const uint64_t *` |
| Writable aligned workspace | Caller-owned `void *` |
| Writable emission buffer | Borrowed `uint8_t *` |
| Incoming wire frame | Borrowed `const uint8_t *` |
| Verified directional results | Read-only borrowed buffer views |

Use `ffi.from_buffer()` for compatible input buffers. Validate element width, unsigned representation, endianness, contiguity, alignment, writability where required, and native length bounds before entering C.

Reject incompatible inputs with clear exceptions. Never silently invoke `.tolist()`, `.tobytes()`, `astype()`, or an implicit contiguous-array conversion. Retain buffer exporters and their FFI references for the entire native borrowing interval.

Expose context-managed workspace ownership and prevent reset or destruction while a live result view still depends on that storage.

**[Phase-0 Target]** Zero payload copies across the Python/C boundary for compatible inputs and outputs. Python object creation and interpreter overhead remain separately measurable.

#### Runnable reconciliation demonstration

**`bindings/python/examples/reconcile_demo.py`**

```bash
PYTHONPATH=bindings/python \
    python3 bindings/python/examples/reconcile_demo.py
```

The demo must exercise both standard-library buffer inputs and NumPy `uint64` arrays when NumPy is installed. Reuse the same workspace across all canonical fixtures and report the profile, decoded direction counts, serialized bytes, and selected recovery path.

Include negative tests for noncontiguous arrays, incorrect endianness, undersized workspaces, truncated frames, and attempted result access before successful verification.

### 10.4 Cross-Binding Smoke-Test Gate

**[Phase-0 Target] Single-command CI verification**

```bash
python3 bindings/python/tests/smoke_matrix.py
```

Run this command from the repository root on each required Linux architecture runner. The runner owns native staging, language builds, demo execution, backend selection, golden-vector comparison, and repository-root hygiene checks.

#### Canonical cross-ISA golden vectors

Keep the language-independent corpus under `tests/golden/ocelot_v1/`. Generate it from an independently reviewed scalar reference and commit the expected bytes and results. Ordinary CI must consume the frozen corpus without regenerating expectations.

Each fixture records the session seed, input sets, key profile, exact little-endian header, optional Packet-0, rateless frame boundaries, expected status sequence, and sorted directional output sets. Store large integer values as fixed-width binary or hexadecimal strings to preserve every key bit across languages.

**[Phase-0 Target] Required fixture coverage**

| Fixture family | Required assertion |
|---|---|
| Equal sets and $`d\in\{2,16,1000\}`$ | Exact directional reconciliation under both streaming profiles |
| Two-key sign patterns | `(+1,+1)`, `(-1,-1)`, and `(+1,-1)` acceptance with verified $`S_3`$ recovery |
| Packet-0 boundaries | $`d\in\{31,32,33\}`$, including verified fallback beyond capacity |
| Key-domain edges | Zero key, `UINT64_MAX`, and keys differing only in high bits |
| Sampler boundaries | Immediate successor, maximum draw, bracket transitions, final legal index, exhaustion sentinel |
| Incremental framing | Identical results across different frame partitions and prefix lengths |
| Corruption and truncation | Expected failure status with unchanged caller result buffers and intact guard regions |
| Workspace reuse | Repeated reset and reconciliation without stale state or additional hot-path allocations |

#### Exact demo execution matrix

The runner builds the C++20 core once per native configuration, stages its public header and shared library, and exports `OCELOT_PREFIX`, `OCELOT_LIB`, `LD_LIBRARY_PATH`, `CGO_CFLAGS`, and `CGO_LDFLAGS`. All bindings link the same staged native implementation.

Each demo accepts the shared `OCELOT_VECTORS` and `OCELOT_TRANSCRIPT` environment variables for deterministic fixture input and machine-readable output.

| Consumer | Command executed by the runner |
|---|---|
| C99 | `build/bindings-smoke/ocelot_c99_demo` |
| Rust | `cargo run --offline --locked --release --manifest-path bindings/rust/Cargo.toml -p ocelot --example p2p_sync_demo` |
| Go | `(cd bindings/go && CGO_ENABLED=1 go run -mod=readonly ./cmd/sync_demo)` |
| Python | `PYTHONPATH=bindings/python python3 bindings/python/examples/reconcile_demo.py` |

Compile `examples/reconcile_demo.c` as strict C99 against the public header. Provision pinned language dependencies in the CI image so the verification command can run without modifying dependency manifests.

**[Phase-0 Target] Mandatory backend coverage**

| Native runner | Required execution modes | Consumers |
|---|---|---|
| Linux `x86-64` | Automatic dispatch, scalar, SSSE3, AVX2, AVX2+GFNI, AVX-512, AVX-512+GFNI | C99, Rust, Go, Python |
| Linux `AArch64` | Automatic dispatch, scalar, baseline NEON, NEON+PMULL | C99, Rust, Go, Python |

Select each supported backend through `OCELOT_FORCE_ISA` using the native backend ID. Launch a fresh process per selection and check `ocelot_active_isa()` against the requested backend. Never execute unsupported instructions. Fail the aggregate release gate if any required backend lacks coverage on compatible hardware.

#### Pass criteria

The runner must complete all of the following checks before returning success.

1. **Root hygiene.** Reject forbidden manifests before and after every language build.
2. **Native ABI.** Build the shared library, compile the C99 consumer, and verify ABI versions, alignment requirements, and structure layouts.
3. **Binding correctness.** Run Rust workspace tests, Go race and `cgocheck2` tests, and Python tests with warnings promoted to errors.
4. **Wire equality.** Compare every emitted header, syndrome trailer, Packet-0, and requested cell prefix byte-for-byte against the golden corpus.
5. **Decoder equality.** Compare incremental status sequences, selected recovery paths, and canonicalized directional results against the independent oracle.
6. **Transactional behavior.** Verify that unsuccessful decoding never publishes partial results or overwrites protected output buffers.
7. **Allocation discipline.** Enforce Rust and Go hot-path allocation gates and verify Python buffer aliasing without implicit payload copies.
8. **Coverage completeness.** Emit a machine-readable report identifying the language, architecture, active ISA, fixture, profile, status, and first differing byte for any failure.

**[Phase-0 Target] Release criterion.** All four consumers must agree on every canonical wire byte and verified directional result across all eight native backend implementations, with **`0` unexpected mismatches, `0` missing required backend runs, `0` silent partial commits, and `0` repository-root binding manifests**.

## 11. Documentation, Uncluttered Charts & Mandatory 0/0/0 Verification Gates

Documentation, benchmark evidence, mathematical derivations, executable behavior and published charts form a single release artifact. Update them together whenever an algorithm, wire format, performance result, proof or supported backend changes.

Every quantitative claim must carry explicit provenance.

| Label | Permitted evidence |
|---|---|
| `[Measured]` | Verified observations from committed `results/*.csv`, with identifiable hardware, build, workload and run IDs. |
| `[Ceiling / Model]` | Analytical bounds, protocol accounting, theoretical limits or modeled transport replay, with explicit assumptions. |
| `[Phase-0 Target]` | Prospective acceptance thresholds, implementation objectives and unverified performance goals. Keep these out of the product README. |

Never promote a target or modeled speedup into a measured result. Remove unsupported claims when the underlying evidence changes.

### 11.1 Plain-English Product README.md Blueprint

The opening screen of `README.md` must explain what Ocelot solves, why someone would use it and how to try it. Keep internal planning terminology, development schedules, ticket identifiers and review logistics entirely outside the product documentation.

#### The 30-second pitch

> **Ocelot finds the differences between two large sets without exchanging both sets.**
>
> Give each peer its collection of identifiers. Ocelot exchanges a compact stream of summaries and recovers exactly which identifiers each peer is missing. Neither peer needs to know the difference size in advance.
>
> Small differences can finish in the first packet. Larger differences continue over the same stream. Use Ocelot to synchronize databases, distributed caches, peer-to-peer inventories and replicated indexes.

Follow the pitch with **three distinctive engineering ideas**, retaining only features that survive §7.4 and ship in the qualified implementation.

- **Build sketches in cache-sized windows.** [Ceiling / Model] The L1D-windowed, `512`-cell radix-slab SIMD `RIBLT` builder groups updates into contiguous memory regions, eliminating pointer chasing through an $`O(N)`$-entry binary heap. Caller-provided workspace keeps construction heap-free.
- **Finish the last two stubborn differences.** [Ceiling / Model] An always-on `+8 B` $`S_3`$ syndrome enables a two-key BCH residual escape over $`\mathbb{F}_{2^{64}}`$ with reduction constant `0x1B`. When peeling stalls on an eligible two-key residual, recover and verify both keys without another round trip. Larger or invalid residuals continue through the normal rateless decoder.
- **Give small differences a first-packet fast path.** [Ceiling / Model] Optional single-MTU Packet-0 `PinSketch` uses eight-lane `VPCLMULQDQ` or `PMULL` kernels for $`d\le32`$. If decoding fails, the continuing `RIBLT` stream supplies additional information without another capacity negotiation, preserving the one-RTT streaming model.

Explain that the one-RTT property assumes an established connection, a continuously transmitted response and sufficient transport credit. Actual completion time also includes CPU work, serialization and network delivery.

#### Product-facing reading order

1. **What Ocelot does** — the pitch, the three engineering ideas and a direct link to the benchmark evidence.
2. **Quick start** — copy-paste CMake build, installation and test commands, followed by a compiled C99 example that reconciles two small sets and prints both directional differences.
3. **Pick a mode** — a short decision table covering pure rateless operation, optional Packet-0, supported wire profiles, workspace requirements and incremental maintenance.
4. **Performance** — the certified comparison table, cold-build chart and wire-cost chart, with links to the complete benchmark suite.
5. **Integration** — C99 ABI, Rust, Go and Python examples, supported platforms, runtime dispatch and portable fallback behavior.
6. **Correctness and limitations** — identifier requirements, verification guarantees, probabilistic assumptions, capacity failures, resource limits and the distinction between reconciliation and authentication.
7. **How it works** — links to `math.md`, `math_details.md`, `code_math.md` and the Lean proof inventory.
8. **Credits, Prior Art & Academic Papers** — explicit attribution, upstream links and the boundaries of Ocelot's contributions.

Compile and execute every published quick-start example against the staged installation. Keep the README readable without requiring the reader to understand finite fields or SIMD intrinsics.

#### Head-to-head comparison table

[Phase-0 Target] Use the §7.1 quiet, pinned `9980X` single-thread configuration as the primary comparison, with $`N=10^6`$, $`d=1{,}000`$ and a matched $`m=1{,}350`$ coded-cell construction prefix where applicable. Publish the corresponding Apple Silicon results separately.

The following is the required **table schema**, with descriptive placeholders only. Replace numerical cells exclusively from verified `results/*.csv` before publication.

| Implementation | Capacity / input policy | Cold build p50 (ms) | Build (Mkeys/s) | Decode p50 (ms) | App wire (B/diff) | Rounds p50 | Completion p50 / p95 (ms) | Peak workspace (MiB) |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| **Ocelot** | Qualified default | — | — | — | — | — | — | — |
| Ocelot | Pure `RIBLT` control | — | — | — | — | — | — | — |
| `bitcoin-core/minisketch` | Fixed, exact $`c=d`$ | — | — | — | — | — | — | — |
| `bitcoin-core/minisketch` | Extensible, retained prefix | — | — | — | — | — | — | — |
| `bitcoin-core/minisketch` | Tuned extensible | — | — | — | — | — | — | — |
| `yangl1996/riblt` | Go rateless | — | — | — | — | — | — | — |
| `hoytech/riblet` | C++ rateless | — | — | — | — | — | — | — |
| `samWighton/rateless_iblt` | Rust rateless | — | — | — | — | — | — | — |
| `hoytech/negentropy` | Cold, unsorted input | — | — | — | — | — | — | — |
| `hoytech/negentropy` | Maintained ordered index | — | — | — | — | — | — | — |

**Publication contract**

- Mark CPU timings, memory consumption and serialized application bytes `[Measured]`. Mark transport-replayed completion latency `[Ceiling / Model]` and disclose the selected RTT, bandwidth and transport assumptions directly below the table.
- Derive build throughput from input cardinality and measured construction time. Publish coded-cell throughput separately in `BENCHMARKS.md` for implementations producing comparable coded cells.
- Count `app_tx_bytes + app_rx_bytes`, including headers, verification, requests, continuations, surplus transmission, stop messages and fallback. Charge $`S_3`$ exactly once when Packet-0 already supplies it.
- Identify exact-capacity `minisketch` as a known-$`d`$ reference. Exclude it from unknown-$`d`$ winner selection. Preserve the actual extension, retry and verification costs of both extensible strategies.
- Separate cold construction from maintained state. Include sorting and index construction for cold `negentropy`. Never compare a warmed competitor index against an uninitialized Ocelot workload without explicitly identifying both conditions.
- Use `N/A` only for genuinely inapplicable metrics. Expose timeouts, exhausted capacity and failed verification explicitly. Missing required measurements block publication.
- Link each table to its raw CSV, run manifest, pinned `bench/competitors.lock` revisions and the full workload definition. Calculate every displayed speedup from matched observations before rounding.

#### Credits, Prior Art & Academic Papers

Give this section a permanent, visible home in `README.md`. Expand the bibliography and algorithmic correspondence in `docs/math/`.

| Prior work | Contribution to acknowledge |
|---|---|
| [Goodrich & Mitzenmacher, *Invertible Bloom Lookup Tables* (2011)](https://arxiv.org/abs/1101.2245) | Invertible lookup tables, subtraction, singleton recovery and iterative peeling. |
| [Yang, Gilad & Alizadeh, *Practical Rateless Set Reconciliation*, ACM SIGCOMM 2024](https://arxiv.org/abs/2402.02668) and [`yangl1996/riblt`](https://github.com/yangl1996/riblt) | Rateless IBLTs, their mapping distribution, progressive transmission and unknown-difference reconciliation. |
| [Dodis, Ostrovsky, Reyzin & Smith, *Fuzzy Extractors: How to Generate Strong Keys from Biometrics and Other Noisy Data*](https://eprint.iacr.org/2003/235) | `PinSketch`, BCH secure sketches, odd power sums and algebraic set-difference recovery. |
| [Naumenko et al., *Erlay: Efficient Transaction Relay for Bitcoin* (2019)](https://arxiv.org/abs/1905.10518) and [`bitcoin-core/minisketch`](https://github.com/bitcoin-core/minisketch) | Practical bandwidth-efficient reconciliation, optimized finite-field sketches and capacity-based decoding. |
| [Fixed-IBLT BCH stash prior art, arXiv:2404.09607](https://arxiv.org/abs/2404.09607) | Algebraic backup recovery for residual differences after fixed-table peeling stalls. Cite this explicitly wherever the residual escape is introduced. |
| Hoytech's [`negentropy`](https://github.com/hoytech/negentropy) and [`riblet`](https://github.com/hoytech/riblet) | Practical range-based reconciliation, efficient native implementations and independent competitive baselines. |
| [`samWighton/rateless_iblt`](https://github.com/samWighton/rateless_iblt) | Independent Rust implementation and comparative evidence for rateless construction and decoding. |

Describe Ocelot's contributions precisely as its cache-windowed construction strategy, integration of the verified two-key escape into a rateless stream, optional first-packet algebraic path and portable implementation. Credit the underlying mathematical constructions to their authors. Avoid unsupported priority claims.

### 11.2 Math & Technical Documentation Architecture & Size Budgets

[Phase-0 Target] Keep the mathematical overview approachable, split detailed derivations into independently renderable chapters and maintain an explicit correspondence between mathematics, implementation and proofs.

| File | Size budget | Required content |
|---|---|---|
| `README.md` | Concise product overview | Quick start, supported configurations, verified comparison, limitations and attribution. |
| `math.md` | **Strictly `< 18 KiB`** | Five-minute human overview of reconciliation, mapping, peeling, residual recovery and optional Packet-0, with a small worked example. |
| `math_details.md` | Compact chapter index | Reading order, notation, assumptions, theorem index, implementation links and chapter summaries. |
| `docs/math/*.md` | **Each strictly `< 22 KiB`** | Self-contained derivations, boundary cases, correctness arguments, references and links to relevant source and proofs. |
| `code_math.md` | Exact implementation reference | Wire offsets, integer widths, endianness, field representation, memory layouts, arithmetic bounds, kernel contracts and failure behavior. |
| `BENCHMARKS.md` | Complete evidence record | Verified CSV tables, hardware disclosures, reproducible commands, methodology, distributions, ablations, regressions and model assumptions. |
| `proofs/ocelot_bounds/README.md` | Authoritative proof inventory | Advertised theorem names, statements, assumptions, source modules, build commands, axiom audit and explicit trust boundary. |

#### Split mathematical chapters

| Chapter | Scope |
|---|---|
| `docs/math/01-set-reconciliation.md` | Set notation, symmetric difference, directional recovery, identifier assumptions and the completion contract. |
| `docs/math/02-rateless-mapping.md` | Inclusion probabilities, skip sampling, widened-integer arithmetic, deterministic mapping and expected update counts. |
| `docs/math/03-windowed-construction.md` | Radix partitioning, slab ownership, window traversal, equivalence to scalar construction and workspace bounds. |
| `docs/math/04-peeling-and-residuals.md` | Cell subtraction, purity checks, peeling invariants, stopping sets and the remaining 2-core. |
| `docs/math/05-gf64-and-bch-escape.md` | Field polynomial, `0x1B` reduction, $`S_1`$ and $`S_3`$, two-root recovery, degenerate cases and candidate verification. |
| `docs/math/06-pinsketch-and-escalation.md` | Odd syndromes, locator construction, decoding bounds, Packet-0 acceptance and seamless continuation. |
| `docs/math/07-wire-and-performance-models.md` | Serialized byte accounting, rateless expansion, completion latency, transport assumptions and analytical ceilings. |
| `docs/math/08-formal-proofs-and-limits.md` | Lean theorem correspondence, algebraic assumptions, unproved implementation properties, probabilistic limits and bibliography. |

Use stable chapter names, relative links and descriptive anchors. Split an oversized chapter at a mathematical boundary before publication. Never hide essential derivations in collapsed HTML or move them into an unindexed appendix.

#### Exact implementation correspondence

`code_math.md` must give implementers enough information to reproduce interoperable bytes without reverse-engineering the optimized kernels.

- Specify every wire field by offset, width, signedness, byte order and validity constraints. Include `COMPACT_16B`, Packet-0, $`S_3`$, continuations, verification and termination.
- Distinguish serialized widths from native structure sizes, alignment, padding, vector lanes and scratch storage.
- Document the sampler's exact intermediate widths, rounding, overflow treatment and terminal conditions.
- Map the scalar field representation to `PCLMULQDQ`, `VPCLMULQDQ` and `PMULL`, including reduction, lane ordering, tail handling and feature detection.
- Explain slab boundaries, workspace ownership, multi-threaded merging, aliasing restrictions and the absence of production hot-path allocations.
- Include byte-for-byte golden vectors, expected statuses and malformed-input examples taken directly from passing tests.

`BENCHMARKS.md` must expose CPU model, microcode where available, operating system, compiler and flags, memory configuration, affinity, NUMA placement, thread count, frequency policy, warm-up, cache state, sample counts, upstream revisions, candidate SHA, raw CSV digests and transport replay parameters. Keep physical measurements and simulated completion results in separately labeled tables.

#### Lean 4 synchronization

[Phase-0 Target] Maintain the §9 inventory of **`18/18` advertised theorems** in `proofs/ocelot_bounds/README.md`. Derive the published count from the checked declaration inventory and a successful clean `lake build`. Synchronize every count and theorem link in `README.md`, `math.md`, `math_details.md` and `docs/math/08-formal-proofs-and-limits.md`.

Require zero proof holes, zero custom axioms and the explicit transitive axiom audit from §9.7. State which algebraic and arithmetic properties are proved, which implementation properties are tested and which probabilistic assumptions remain external.

#### Documentation size gate

Run from the repository root before every documentation commit.

```bash
python3 -B - <<'PY'
from pathlib import Path

chapters = sorted(Path("docs/math").glob("*.md"))
if not chapters:
    raise SystemExit("FAIL: no mathematical chapters")

limits = [(Path("math.md"), 18 * 1024)]
limits.extend((path, 22 * 1024) for path in chapters)

failed = False
for path, limit in limits:
    size = path.stat().st_size
    print(f"{path}: {size} bytes, required < {limit}")
    if size == 0 or size >= limit:
        failed = True

if failed:
    raise SystemExit("FAIL: documentation size budget")
PY
```

### 11.3 Clean, Uncluttered Chart Suite (docs/charts/*.png)

Generate exactly four canonical benchmark figures from certified `results/*.csv` using the repository's plotting script.

```bash
python3 -B -W error::UserWarning bench/scripts/plot_benchmarks.py
```

The script must reject incomplete required coverage, incompatible manifests, duplicate observations, unverified rows, non-finite values and missing series. Regenerate all four PNGs together whenever the underlying measurements or reporting policy changes.

#### 1. `docs/charts/cold_build_throughput.png`

**[Measured] Cold construction cost and throughput**

- **Left panel:** Horizontal bars showing median cold-build latency in milliseconds at $`N=10^6`$, $`d=10^3`$, with the matched $`m=1{,}350`$ prefix for rateless builders. Show p95 markers and use a clearly labeled logarithmic time axis when necessary.
- **Right panel:** Input cardinality $`N`$ on a logarithmic horizontal axis and median input throughput in millions of keys per second on the vertical axis. Sweep $`N\in\{10^4,10^5,10^6,10^7\}`$ at fixed difference size.
- **Series:** Ocelot, Go `yangl1996/riblt`, C++ `hoytech/riblet`, Rust `samWighton/rateless_iblt`, exact `minisketch` and capacity-extensible `minisketch`.
- **Hygiene:** Order bars by measured latency, place values outside bar ends, use one shared legend and identify the exact-capacity reference explicitly. Disclose the prefix and capacity policies in the caption.

Use the same pinned core, fixture, input representation, cold-state definition and production build policy for every matched measurement.

#### 2. `docs/charts/wire_bytes_vs_d.png`

**[Measured] Serialized application bytes versus symmetric difference**

- **Horizontal axis:** Logarithmic difference cardinality $`d\in[1,10^5]`$, using the certified §7.3 sample points.
- **Vertical axis:** Logarithmic total application bytes exchanged in both directions.
- **Series:** Exact-capacity `minisketch`, extensible `minisketch`, pure `RIBLT` and the qualified Ocelot default.
- **Layout:** Use a single main panel with sparse logarithmic ticks. Mark the optional Packet-0 capacity boundary at $`d=32`$ with a light vertical guide. Preserve visible capacity-extension steps.
- **Accounting:** Include all actual framing, requests, retries, verification, surplus cells, fallback and termination bytes. Exclude QUIC, UDP, IP and reconciled object bodies.

Present equal-set results separately in `BENCHMARKS.md`, since $`d=0`$ has no logarithmic coordinate. Never substitute the analytical $`8d`$ syndrome payload for the measured exact-sketch application cost.

#### 3. `docs/charts/rtt_completion_latency.png`

**[Ceiling / Model] End-to-end completion using measured CPU and wire traces**

- **Layout:** Three aligned panels for `1 ms`, `20 ms` and `100 ms` RTT, sharing the same axis conventions.
- **Horizontal axis:** Logarithmic difference cardinality $`d`$.
- **Vertical axis:** End-to-end completion latency in milliseconds, including construction, serialized transmission, dependency waits, decoding, directional classification and verification.
- **Series:** Ocelot, pure `RIBLT`, extensible `minisketch` and `hoytech/negentropy`.
- **Quantiles:** Solid median curves with lightly shaded p50-to-p95 bands. Use a shared legend outside the plotting region.
- **Transport:** Apply the §7.3 established-QUIC replay model. Identify the primary link rate in the figure caption and publish both `100 Mbit/s` and `1 Gbit/s` results in `BENCHMARKS.md`.

Compute quantiles from complete per-trial completion traces. Never construct an end-to-end p95 by adding independently measured component percentiles.

#### 4. `docs/charts/scaling_and_isa.png`

**[Measured] Multi-core scaling and backend acceleration**

- **Left panel:** Measured build and decode speedup relative to their respective single-thread baselines, with worker count on the horizontal axis from `1T` through `63T`. Include the certified `1T`, `8T` and `63T` observations and any additional measured intermediate points.
- **Reference:** A thin dashed ideal-scaling line labeled `[Ceiling / Model]`. Do not invent intermediate measurements.
- **Right panel:** Horizontal bars showing seven backend configurations — scalar, SSSE3, AVX2, AVX-512, baseline NEON, NEON+PMULL and `wasm_simd128`.
- **Normalization:** Divide each backend's throughput by the equivalent scalar throughput on the same host, runtime, workload and thread count. Group x86-64, AArch64 and WebAssembly results visibly.
- **Hygiene:** Show baseline `1.0x` explicitly. Identify the tested CPU or runtime for each group. Avoid ranking architecture-normalized ratios as absolute cross-machine performance.

Keep unsupported backend measurements visibly unavailable. A forced-dispatch result requires evidence that the requested production kernel actually executed.

#### Mandatory visual acceptance

[Phase-0 Target] Apply the following requirements to every generated PNG.

- Use a white background, colorblind-safe palette, consistent implementation colors, distinguishable line styles and restrained gridlines.
- Prefer direct axis units, short titles, sparse ticks and one shared legend. Avoid dual vertical axes, decorative gradients, three-dimensional effects and dense point annotations.
- Keep Ocelot visually prominent without obscuring competitor curves or confidence bands.
- Preserve the full plotting region, including the slowest competitor and all required tail observations. Any logarithmic scale or omitted inapplicable measurement must be explicit.
- Inspect every PNG at native resolution and at GitHub README display width. Check overlapping labels, clipped values, obscured markers, truncated legends, illegible fonts, cropped panels and misleading scales.
- Cross-check plotted points, percentile bands, ratios and captions against the verified CSV summaries. Provide meaningful Markdown alt text and links to the underlying tables.

**A successful plotting command alone does not pass the chart gate.** Any visual defect requires a script correction, regeneration and another inspection of the entire suite.

### 11.4 Mandatory Pre-Push & Post-Push Verification Gates

[Phase-0 Target] Every mandatory command must exit `0` against the final candidate. Preserve the command outputs, candidate SHA, binary identities, CSV digests and review evidence. A skipped check, unavailable dependency, incomplete response or missing required artifact is a failed gate.

#### Gate A — Native correctness, ISA isolation and ABI

Run against the hooks-disabled production build with shared-library generation enabled.

```bash
ctest --test-dir build --output-on-failure

python3 -B tests/audit_isa.py \
    --build-dir build \
    --hooks-off \
    --require-shared \
    --check-linked-elfs
```

**[Phase-0 Target] Required results**

- All CTest cases pass, including golden vectors, forced dispatch, transactional failure behavior and directional reconciliation.
- Zero unsupported instructions leak into baseline translation units, dispatchers or linked baseline paths.
- Zero test hooks or diagnostic exports survive in production objects, archives or shared libraries.
- Exact approved `OCELOT_1.0` C99 exports, public layouts and status values.
- Production isolation flags remain intact, including `-fno-exceptions -fno-rtti -fno-lto`. PGO remains disabled for scored builds.
- Zero production hot-path allocations, unexpected cross-ISA discrepancies or unverified candidate publications.

The linked-binary audit must examine the actual release artifacts. Passing source-level inspection alone is insufficient.

#### Gate B — Source fidelity, CSV integrity and performance floors

```bash
python3 -B scripts/verify_perf_gates.py --selftest-only

python3 -B scripts/verify_perf_gates.py results/candidate.csv \
    --baseline-csv results/main-pinned.csv \
    --strict-coverage \
    --release-mode \
    --check-source .
```

The verifier must enforce the frozen Spec Anchor, deterministic integer sampler, wire widths, byte order, production dispatch, slab construction, allocation invariants and the complete §7 measurement contract.

| Check | `[Phase-0 Target]` Mandatory passing criterion |
|---|---|
| Verifier self-tests | Deliberately corrupted source invariants, CSVs, manifests and weakened thresholds are rejected. |
| Source fidelity | `--check-source .` succeeds with every required production invariant present and exercised. |
| CSV coverage | Complete required workloads, valid observations, independent verification, unique trial keys and compatible manifests. |
| Baseline integrity | Independently pinned `main` baseline with matching hardware and workload definitions. Reject self-comparison and identical candidate/baseline digests. |
| Throughput | Every matched configuration achieves at least $`0.95`$ times its established throughput floor. |
| Latency | Candidate median, p95 and p99 each remain at most $`1.05`$ times their respective established ceilings. |
| Tail stability | $`L_{99}\ge0.70L_{10}`$ independently for fixed-work construction and decoding at every supported thread count. |
| Deterministic invariants | Zero tolerance for incorrect wire bytes, silent mismatches, golden-vector failures or forbidden allocations. |
| Absolute qualification | All applicable §7.4 G0–G5 requirements and independent workload reproduction checks pass. |

Preserve the strongest accepted floors and lowest accepted ceilings. A slower candidate cannot redefine its own baseline.

#### Gate C — Documentation, charts and GitHub mathematics

Run the size gate from §11.2, regenerate the charts and complete the visual inspection from §11.3. Then execute the complete mathematical documentation verifier.

```bash
python3 -B -W error::UserWarning bench/scripts/plot_benchmarks.py

python3 -B bench/scripts/verify_github_math.py \
    README.md BENCHMARKS.md math.md math_details.md code_math.md \
    docs/math proofs/ocelot_bounds/README.md
```

Apply the same verification to any additional mathematical Markdown introduced into the repository.

**Mandatory GitHub GFM and MathJax v3 authoring rules**

1. Write inline mathematics exclusively with GitHub's protected `` $`...`$ `` syntax.
2. Use `\lt` and `\gt` inside inline equations. Never insert raw angle brackets into mathematical expressions.
3. Keep single italic emphasis markers away from inline-math delimiters.
4. Place every display equation in a flush-left fenced `math` block, outside list indentation.
5. Express bitwise AND as `\mathbin{\&}`. Use `\mid`, `\lvert` and `\rvert` for mathematical vertical bars inside GFM tables.
6. Restrict TeX to GitHub-supported MathJax v3 packages. Keep unsupported commands and error-suppression extensions disabled.
7. Verify relative links, images, anchors and chapter navigation alongside equation rendering.

**[Phase-0 Target] Required three-stage verification**

| Stage | Mandatory behavior | Passing result |
|---|---|---|
| Local source | Validate mathematical delimiters, fence placement, emphasis adjacency, links and images. | `local_errs=0` |
| Live GitHub GFM | Submit Markdown to `POST https://api.github.com/markdown` and inspect the resulting HTML for broken delimiters, leaked tags and missing mathematical renderers. | `gfm_errs=0` |
| Real MathJax v3 | Compile every extracted equation through `mathjax-full` TeX-to-SVG with GitHub's supported packages and `noerrors` / `noundefined` disabled. | `mathjax_tex_errs=0` |

The command must exit `0` and report the exact aggregate result.

```text
local_errs=0, gfm_errs=0, mathjax_tex_errs=0
```

**The `0/0/0` gate is mandatory before committing or pushing documentation changes.** An offline-only pass, API rate-limit response, empty extraction, regular-expression lint or successful local preview cannot substitute for the three-stage verifier.

#### Gate D — Immediate post-push live GitHub HTML verification

[Phase-0 Target] Immediately after pushing the approved commit to `origin/main`, confirm the remote identity and fetch the live GitHub document pages using immutable commit URLs.

```bash
set -euo pipefail

SHA="$(git rev-parse HEAD)"
REMOTE_SHA="$(git ls-remote origin refs/heads/main | awk '{print $1}')"
test "$REMOTE_SHA" = "$SHA"

HTML_DIR="$(mktemp -d)"

for doc in README.md BENCHMARKS.md math.md math_details.md code_math.md \
           docs/math/*.md proofs/ocelot_bounds/README.md
do
    mkdir -p "$HTML_DIR/$(dirname "$doc")"
    curl --fail --silent --show-error --location \
        --retry 3 --retry-all-errors \
        "https://github.com/catid/ocelot/blob/$SHA/$doc" \
        --output "$HTML_DIR/$doc.html"
    test -s "$HTML_DIR/$doc.html"
done

printf 'Release SHA %s\nLive HTML %s\n' "$SHA" "$HTML_DIR"
```

Inspect the actual rendered Markdown body of every fetched page, including GitHub's embedded rendered-document payload where applicable. If the response contains only a client-side shell, load the page in a browser and inspect the populated DOM. A successful HTTP status alone cannot establish correct rendering.

| Live check | `[Phase-0 Target]` Required result |
|---|---|
| Remote identity | Published `main` resolves to the approved candidate SHA. |
| Document identity | Every expected page contains the correct rendered document body and expected headings. |
| Unrendered display blocks | `0` occurrences of `<pre lang="math">` or equivalent unprocessed mathematical code blocks in the rendered document. |
| Unrendered inline mathematics | `0` broken dollar-delimited code spans, orphaned mathematical delimiters or visible raw TeX tokens outside intentional source examples. |
| Equation integrity | Expected inline and display equations are present, with `0` renderer errors or HTML corruption. |
| Charts | All four commit-pinned PNGs load correctly and remain legible at GitHub display width. |
| Navigation | `0` broken chapter links, references, proof links or local image URLs. |
| Published evidence | Displayed measurements, theorem counts, captions and artifact identities agree with the qualified candidate. |

Check the repository landing-page README as well as the commit-pinned blob view. Preserve the inspected URLs and verification results with the release evidence.

Only after this live inspection passes may §12 publish the annotated `OCELOT_1.0` tag. Verify that the remote tag resolves to the same approved commit and repeat the live documentation checks through the tag.

#### Final release invariant

**[Phase-0 Target] Publication requires all of the following simultaneously.**

- Passing native tests, sanitizer evidence, ISA isolation and ABI audits.
- Passing source-fidelity checks, strict CSV coverage, performance floors and independent reproduction.
- Passing Lean theorem inventory, clean proof build and axiom audit.
- Passing documentation size budgets, synchronized references and four visually inspected charts.
- Exact mathematical verification result `0/0/0`.
- Both independent review approvals from §12.
- Live GitHub verification with zero unrendered mathematical blocks and zero unrendered mathematical tokens.

Any failure blocks release completion. Correct the underlying defect, rerun the affected gates against the replacement candidate and repeat live verification. Preserve published history and never silently move an existing public release tag.

## 12. Hour-by-Hour 24-Hour Parallel Swarm Sprint Plan (Hours 0–24)

**[Phase-0 Target]** Execute a 24-hour implementation, verification, competitive evaluation and release sprint with nine specialized swarm roles. Freeze the scalar oracle first, eliminate unsupported design choices through controlled ablations, and require independent `Astra-6.3` + `Carbon` approval before release.

Every hour, workload threshold and acceptance criterion below is a `[Phase-0 Target]`. Reserve `[Measured]` for results backed by archived observations and `[Ceiling / Model]` for analytical estimates and simulated network conditions.

**The clock never overrides a release gate.** An incomplete experiment, missing architecture, unresolved review finding or unavailable verifier produces `HOLD`. A failed competitive hypothesis produces `NARROW` or `KILL` under §7.4.

### 12.1 Parallel Swarm Roster & Strict Non-Overlapping File Ownership Table

Each implementation role works in an isolated Git worktree with a separate out-of-tree build directory. The coordinator integrates reviewed commits at synchronization boundaries. Every tracked implementation file has exactly one writer.

| ID | Specialized swarm role | Exclusive writable files and directories | Primary deliverable |
|---|---|---|---|
| **A** | Coordinator & Core C99 ABI / Wire Framing Owner | `CMakeLists.txt`, `include/ocelot.h`, `include/ocelot/ocelot.h`, `src/ocelot_api.cpp`, `src/ocelot_wire.cpp`, `src/ocelot_internal.hpp`, `src/ocelot_dispatch.cpp`, `AGENTS.md`, `cmake/ocelot.map`, `examples/reconcile_demo.c`, `.github/workflows/` | Frozen public contract, checked workspace interfaces, wire framing, runtime dispatch, C99 demonstration, versioned exports and release integration |
| **B** | Scalar Reference, Integer Sampler & Differential Fuzz Owner | `src/kernels/ocelot_scalar.cpp`, `src/ocelot_sampler.hpp`, `tests/` | Independent scalar oracle, widened-integer sampler, golden corpus, differential fuzzing, sanitizer tests and `tests/audit_isa.py` |
| **C** | Algebraic Escape (`+8 B` $`S_3`$ & Packet-0 `PinSketch`) Owner | `src/ocelot_gf64.hpp`, `src/ocelot_s3.cpp`, `src/ocelot_pinsketch.cpp` | Field arithmetic, verified two-key recovery, bounded Packet-0 decoding and explicit fallback semantics |
| **D** | L1D Radix-Slab Builder, Streaming Decoder & 7-ISA Kernels Owner | `src/ocelot_builder.cpp`, `src/ocelot_decoder.cpp`, `src/kernels/ocelot_{ssse3,avx2,avx512,neon_v80,neon_pmull,wasm}.cpp` | Heap-free construction, incremental peeling, transactional verification and six accelerated kernel translation units |
| **E** | Competitor Benchmark Harness, `9980X` Quiet Runs & Charts Owner | `bench/`, `results/`, `docs/charts/`, `scripts/verify_perf_gates.py` | Frozen competitor adapters, benchmark manifests, exclusive quiet-host runs, raw CSVs, performance verification, charts and `bench/scripts/verify_github_math.py` |
| **F** | Lean 4 Formal Verification Owner | `proofs/ocelot_bounds/` | Complete theorem inventory, reproducible Lake build, source checks, axiom audit and proof-specific documentation |
| **G** | Polyglot Bindings & Demos Owner | `bindings/rust/`, `bindings/go/`, `bindings/python/` | Rust, Go and Python wrappers, language-local manifests, runnable demos and cross-binding smoke matrix |
| **H** | Documentation & Math Suite Owner | `README.md`, `BENCHMARKS.md`, `math.md`, `math_details.md`, `code_math.md`, `docs/math/` | User-facing documentation, derivations, implementation correspondence, citations, reproducible benchmark interpretation and GitHub-safe mathematics |
| **I** | Independent Dual Reviewers — `Astra-6.3` + `Carbon` | **Read-only across the entire repository. No writable paths.** | Independent Pillar 0 Spec Anchor Fidelity audits, code review, mathematical review, README review and final release verdicts |

**[Phase-0 Target] Ownership enforcement**

1. **Exclusive writes.** Directory ownership is recursive. Brace-expanded kernel paths designate individual files. No role acquires implicit ownership of a parent directory, sibling file or another role's generated artifacts.
2. **Single scalar authority.** B owns the scalar implementation. D owns the six accelerated translation units. Together they constitute the seven implementation families. Additional GFNI specializations require separate forced-dispatch coverage wherever advertised.
3. **Single ABI authority.** A owns all shared native declarations and installs the namespaced forwarding header without duplicating declarations. C, D and G submit interface requests to A.
4. **Single test authority.** B owns native tests and `tests/golden/ocelot_v1/`. C and D supply counterexamples to B. G consumes the frozen vectors and owns only language-local tests.
5. **Single benchmark authority.** E controls workload identity, competitor pins, coverage, raw results and chart generation. H embeds the resulting charts and interprets verified data. Engine authors cannot modify the scoring rules.
6. **Independent review.** I returns separate findings and verdicts through the review channel. The responsible owner implements each correction. Neither reviewer edits production code, mathematical claims, benchmark rows or verification scripts.
7. **No unassigned writes.** A records any newly required path and assigns one exclusive owner before implementation. Integration rejects commits touching another owner's paths.
8. **No shared build pollution.** Keep compiler output, Cargo targets, Go caches, Python environments and temporary review artifacts outside the repository root. Only E publishes archived measurement artifacts under `results/`.

#### Synchronization contracts

| Handoff | Producer | Consumers | Frozen artifact |
|---|---|---|---|
| H2 | A | B–I | C99 declarations, internal interfaces, wire layout, status semantics, ISA identifiers and `AGENTS.md` §3 |
| H4 | B | A, C–I | Scalar implementation, sampler vectors, serialized fixtures and independent directional oracle |
| H8 | E + A | B–I | Provisional `GO`, `NARROW` or `KILL` decision with component-ablation evidence |
| H12 | A–D | E–I | Correctness-qualified native candidate, golden corpus digest, binary hashes and ISA audit |
| H16 | E–G | A, H, I | Complete benchmark evidence, proof inventory and binding execution reports |
| H18 | A + H | I | Integrated release candidate with code, mathematics, README and frozen evidence manifest |
| H20 | I | A–H | Independent review verdicts and verified remediation record |
| H22 | A + E + H | I | Final candidate SHA, charts, documentation and successful pre-push verification |
| H24 | A + I | Release consumers | Published `OCELOT_1.0` tag and live GitHub verification against the pushed SHA |

### 12.2 Critical Path Dependency Graph

```mermaid
flowchart LR
    H0["H0 Bootstrap and exclusive ownership"]
    ABI["A: C99 ABI, wire and Spec Anchor"]
    REF["B: Scalar oracle and integer sampler"]
    ALG["C: S3 and Packet-0 prototypes"]
    SIMD["D: Radix slabs and streaming decoder"]
    BENCH["E: Competitors and frozen workloads"]
    LEAN["F: Lean 4 proof development"]
    FFI["G: Binding infrastructure"]
    DOC["H: Documentation and derivations"]

    H4["H4 Scalar / Sampler Freeze"]
    H8{"H8 Phase-0 Go / Narrow Gate"}
    FULL["GO: Retain qualifying hybrid"]
    NARROW["NARROW: Retain qualifying slab RIBLT"]
    STOP["KILL: Archive evidence and stop release"]
    H12["H12 7-ISA + 1M Fuzz Lock"]

    RUN["Quiet pinned 9980X shootout"]
    PROOF["Clean Lean 4 build and axiom audit"]
    SMOKE["C99, Rust, Go and Python smoke matrix"]
    H16["H16 Full Shootout + Lean 4 + Bindings"]

    RC["H18 Integrated release candidate"]
    ASTRA["Astra-6.3: Pillar 0 + code + math + README"]
    CARBON["Carbon: Pillar 0 + code + math + README"]
    AUDIT{"H18-H20 Both independent audits pass?"}
    FIX["Exclusive owners fix findings and repeat affected gates"]
    H22{"H22 Docs + Charts + 0/0/0 Gate"}
    PUSH["Push approved commit and verify live GitHub HTML"]
    H24["H24 OCELOT_1.0 Release Tag + Post-Push Verification"]

    H0 --> ABI
    H0 --> REF
    H0 --> ALG
    H0 --> SIMD
    H0 --> BENCH
    H0 --> LEAN
    H0 --> FFI
    H0 --> DOC

    ABI --> H4
    REF --> H4
    H4 --> ALG
    H4 --> SIMD
    H4 --> BENCH
    ALG --> H8
    SIMD --> H8
    BENCH --> H8

    H8 -->|GO| FULL
    H8 -->|NARROW| NARROW
    H8 -->|KILL| STOP
    FULL --> H12
    NARROW --> H12

    H12 --> RUN
    LEAN --> PROOF
    H8 --> PROOF
    FFI --> SMOKE
    H12 --> SMOKE

    RUN --> H16
    PROOF --> H16
    SMOKE --> H16
    H16 --> RC
    DOC --> RC

    RC --> ASTRA
    RC --> CARBON
    ASTRA --> AUDIT
    CARBON --> AUDIT
    AUDIT -->|HOLD| FIX
    FIX --> RC
    AUDIT -->|PASS| H22
    H22 -->|HOLD| FIX
    H22 -->|PASS| PUSH
    PUSH --> H24
```

**[Phase-0 Target]** The H8 decision controls implementation scope. The H12 correctness lock controls admission to scored release benchmarking. The H16 evidence package controls release eligibility. The H20 and H22 gates independently control publication.

A correction that invalidates an earlier result reopens the earliest affected gate. A changed executable requires fresh correctness and performance evidence. A documentation-only correction requires renewed rendering, mathematical review and README approval against the revised candidate SHA.

### 12.3 Exact Hour-by-Hour Execution Schedule (Hours 0–24)

#### H0–H2 — Bootstrap, Spec Anchor & Parallel Infrastructure

- **A** installs the verbatim §1.2 Spec Anchor, establishes exclusive ownership, freezes the proposed C99 surface and creates separately compiled C++20 object targets with conservative baseline flags.
- **B** defines independent sorted-set reconciliation, deterministic fixture generation, sampler boundary cases and the initial differential-test driver.
- **C** fixes the `GF(2^64)` reduction convention, field-operation contracts, syndrome representation and algebraic rejection conditions.
- **D** specifies caller-owned arena layouts, radix-slab boundaries, streaming cursor state, decoder queues and kernel-table signatures.
- **E** pins the five upstream competitors in `bench/competitors.lock`, freezes training and holdout seeds, inventories native runners and reserves exclusive `9980X` measurement windows.
- **F** initializes the pinned Lean 4 project, theorem inventory, `comparator.json` and proof-source audit.
- **G** prepares language-local projects, dependency caches and staged-native-library discovery. No binding manifest enters the repository root.
- **H** creates the documentation structure, notation inventory, citation ledger and measurement-label conventions.
- **I** independently reviews the Spec Anchor, ownership boundaries, benchmark independence and proposed acceptance criteria.

**H2 exit gate — PASS** only when the native skeleton builds, a strict C99 consumer compiles against the public header, all owners acknowledge the shared contracts, and both reviewers accept the initial Spec Anchor. Otherwise resolve the interface conflict before dependent implementation proceeds.

#### H2–H4 — Scalar Reference, Integer Sampler & Wire Freeze

- **A** implements checked little-endian framing, workspace sizing, validation, status propagation and the version-script export list.
- **B** completes the scalar reference and exact widened-integer sampler. Freeze vectors for the universal first cell, bracket transitions, maximum random draws, final legal index and exhaustion.
- **C** implements reference field multiplication, squaring, inversion and the two-key solver with sign classification and residual replay.
- **D** builds the scalar-backed radix-slab path and incremental decoder state machine against B's oracle.
- **E** validates competitor round trips, canonical CSV serialization, oracle isolation and deliberately failing verifier self-tests.
- **F** develops `Sampler.lean` and the signed residual model in `Peeling.lean`.
- **G** validates native library discovery, ABI size and alignment probes and fixture ingestion.
- **H** documents wire fields, sampler inequalities, signed reconciliation and Verify-Then-Commit semantics.
- **I** independently checks deterministic sampling, checked arithmetic, wire widths and reference-oracle independence.

**H4 exit gate — SCALAR/SAMPLER FREEZE.** Require byte-identical repeated serialization, deterministic sampler indices, correct directional results, explicit malformed-input rejection and unchanged protected output buffers on failure. B publishes the reviewed golden-corpus digest. Any subsequent oracle change requires an independently explained discrepancy and complete downstream replay.

#### H4–H6 — First Integrated Builder, Algebraic Escape & Ablation Harness

- **A** connects production dispatch and the four experimental configurations `R`, `S`, `P` and `PS` defined in §7.4.
- **B** expands adversarial tests to zero keys, opposite-sign pairs, checksum collisions, repeated roots, zero syndromes, truncated streams and workspace reuse.
- **C** integrates the `+8 B` $`S_3`$ escape and bounded Packet-0 recovery through $`d=32`$. Preserve the rateless prefix when algebraic recovery fails.
- **D** completes the `512`-cell radix-slab baseline, streaming peel continuation and first accelerated x86 implementations.
- **E** calibrates competitor strategies on training fixtures, freezes extension policies and measures pilot runtime to establish the remaining benchmark budget.
- **F** develops singleton preservation, characteristic-two identities and verified candidate-replay lemmas.
- **G** prepares thin wrapper interfaces against the proposed ABI without committing to an unqualified experimental profile.
- **H** drafts the derivation-to-function mapping and records the exact assumptions behind modeled completion latency.
- **I** inspects component isolation, experimental fairness and production reachability.

**H6 exit gate — PASS** only when all four ablations execute identical seeded fixtures, produce independently verified directional results and charge their complete serialized bytes. Require the performance verifier to reject corrupted CSVs and deliberate source-invariant violations.

#### H6–H8 — Phase-0 Quiet Pilot & Go/Narrow/Kill Decision

- **A** freezes the pilot build identities and disables experimental instrumentation in scored binaries.
- **B** runs differential and sanitizer campaigns away from the benchmark host. Supply E with verified pilot fixtures and expected outcomes.
- **C** records algebraic success, false-candidate rejection, saved cells, maintenance cost and fallback frequency.
- **D** completes initial x86 SIMD construction and decoding measurements through E's harness. Prepare baseline ARM and accelerated ARM objects on separate runners.
- **E** acquires exclusive `9980X` access, verifies host quietness, runs paired `R/S/P/PS` ablations and evaluates the preregistered W1–W3 workloads against the strongest eligible external controls.
- **F** completes the core sampler and peeling obligations and checks that their hypotheses match the implementation.
- **G** verifies ABI lifetime and failure semantics against the scalar fixtures.
- **H** prepares the component-survival table with separate measured CPU costs and modeled network effects.
- **I** independently recomputes the weighted p95 and byte comparisons and checks whether a hidden-difference oracle influenced any deployable strategy.

**[Phase-0 Target] H8 provisional decision**

| Decision | Required evidence | Immediate action |
|---|---|---|
| **GO** | Packet-0 earns at least `20%` lower workload p95 latency or `10%` fewer application bytes at matched one-RTT latency under §7.4, against the required internal and external controls on the same workload. | Continue the qualifying hybrid and retain only independently justified components. |
| **NARROW** | Packet-0 fails its paired advantage test, while the slab RIBLT path remains competitive and passes the available pilot gates. | Remove Packet-0 from the release path, preserve its experimental evidence and concentrate on the surviving implementation. |
| **KILL** | No sound variant demonstrates a credible path through the mandatory construction, wire and application-level gates. | Archive the ablations and negative result. Stop release preparation. |
| **HOLD** | Required controls, coverage, verified fixtures or quiet-host observations are missing. | Complete the missing experiment before making a scope decision. |

The H8 pilot cannot certify G0–G5. Final acceptance requires the H12 correctness campaign and H16 complete shootout. If a surviving experimental variant contradicts a mandatory Spec Anchor clause, publication remains blocked pending explicit resolution.

#### H8–H10 — Seven-Implementation Coverage & Production Integration

- **A** integrates the surviving interfaces, runtime CPU capability checks, ABI versioning and shared-library installation.
- **B** starts the full deterministic differential corpus and adds forced-backend execution, allocation counters and linked-object audit coverage.
- **C** hardens zero-key handling, invalid roots, over-capacity rejection, sign resolution and fallback correctness for retained profiles.
- **D** completes SSSE3, AVX2, AVX-512, baseline NEON, NEON+PMULL and `wasm_simd128` translation units. Audit per-file compiler flags and production call sites.
- **E** finalizes the full benchmark coverage manifest, independent baseline provenance, thread-affinity masks and measurement order.
- **F** completes `BchEscape.lean` and develops `PinSketch.lean`.
- **G** implements the Rust workspace, Go `cgo` bridge and Python buffer interface against the surviving native contract.
- **H** documents dispatch requirements, architecture-specific limitations, workspace ownership and streaming continuation.
- **I** independently audits runtime feature selection, optional-instruction isolation and the absence of dead dispatch entries.

**H10 exit gate — PASS** only when every implementation family compiles, all required native forced-dispatch modes execute on compatible hardware, and every completed golden-vector comparison agrees with the scalar oracle. Baseline ARM objects must contain no optional `PMULL64`, SHA3 or SVE leakage.

#### H10–H12 — Seven-ISA Lock, Million-Trial Fuzzing & Binary Audit

- **A** produces clean release and sanitizer builds, checks exported symbol identities and stages the candidate native installation.
- **B** completes the full randomized and crafted corpus, malformed-frame campaign, ASan/UBSan/LSan checks, ABI tests, guard-buffer assertions and `tests/audit_isa.py`.
- **C** independently replays algebraic counterexamples and verifies that rejected roots cannot publish partial results.
- **D** resolves register spills, stack-budget violations, accidental allocations, illegal ISA instructions and streaming-state discrepancies.
- **E** verifies candidate binary hashes, baseline compatibility, benchmark dependencies and the absence of test hooks in measurement builds.
- **F** completes the component lemmas and begins the end-to-end theorem in `Summary.lean`.
- **G** runs preliminary C99, Rust, Go and Python transcript comparisons against the staged library.
- **H** synchronizes the algorithm descriptions with the surviving implementation.
- **I** independently examines the fuzz denominator, fixture diversity, production dispatch graph, ELF exports and actual disassembly.

**[Phase-0 Target] H12 hard correctness lock**

| Check | Mandatory passing condition |
|---|---|
| Differential reconciliation | $`0`$ silent mismatches in at least $`10^6`$ distinct trials, including at least `500,000` randomized and `500,000` crafted cases |
| Cross-ISA equivalence | `0` unexpected differences in sampler indices, wire bytes, statuses or verified directional outputs across required profiles and backends |
| Transactional behavior | `0` premature result publications or protected-buffer mutations |
| Native memory safety | `0` sanitizer findings and `0` production hot-path allocations |
| Binary and ISA audit | `audit_isa.py` exits `0` with hooks disabled, shared-library checks enabled and linked native objects inspected |
| ABI fidelity | Exact approved `OCELOT_1.0` exports, public layouts and status values |

A single silent mismatch invalidates the candidate. B minimizes the failing fixture, the responsible owner fixes the defect, and B repeats the complete corpus before E accepts a replacement binary for scoring.

#### H12–H14 — Full Quiet `9980X` Shootout & Independent Artifact Completion

- **A** freezes the qualified native executable and coordinates all nonbenchmark work on separate runners.
- **B** archives the correctness evidence and independently validates benchmark output reconstruction without consuming benchmark-host resources.
- **C** audits actual syndrome bytes, algebraic maintenance charges and all fallback transcripts.
- **D** validates architecture-specific results on separate Apple Silicon and baseline `ARMv8.0-A` runners. No tuning occurs inside the scored run.
- **E** acquires exclusive benchmark-host access and executes the full §7 matrix across the supported `1T`, `8T` and `63T` configurations.
- **F** completes `Summary.lean`, the theorem inventory and explicit `#print axioms` declarations.
- **G** runs language-local tests, borrowing and allocation checks, Go race checks, Python buffer validation and the cross-binding fixture matrix.
- **H** prepares chart captions and benchmark methodology using stable metric definitions.
- **I** independently inspects benchmark provenance, quietness evidence, CPU placement, coverage and competitor configuration.

**[Phase-0 Target] Quiet-host admission.** Require at least `60 s` of observed idle time with unrelated CPU utilization below `1%` on selected cores. Use topology-derived affinity, one logical CPU per selected physical core, `10` untimed warm-ups and at least `100` independent paired observations per scored configuration.

**H14 exit gate — PASS** only when the first complete scored run has traceable raw observations, verified outcomes, immutable manifests and all required matched competitors. Reject contaminated configurations and repeat them under the original protocol.

#### H14–H16 — Reproduction, Performance Gates, Lean 4 & Binding Closure

- **A** reconciles the native build manifest with the staged ABI and checks repository-root hygiene.
- **B** independently replays sampled scored fixtures and reruns correctness checks against the exact measured executable.
- **C** verifies that separately transmitted $`S_3`$ and Packet-0 syndrome bytes are charged exactly once.
- **D** checks construction and decoding tail behavior, incremental maintenance and architecture-specific regressions.
- **E** repeats every claimed application-level win using fresh holdout seeds, completes the external competitor comparisons and executes strict performance verification.
- **F** runs the clean Lean build, source audit and explicit axiom-inventory check specified in §9.7.
- **G** executes `python3 bindings/python/tests/smoke_matrix.py` on every required native runner.
- **H** converts accepted observations into benchmark tables with explicit `[Measured]` and `[Ceiling / Model]` provenance.
- **I** independently evaluates G0–G5, the component-survival decision, the proof trust boundary and the binding coverage report.

**[Phase-0 Target] H16 release-eligibility gate**

| Gate | Mandatory acceptance criterion |
|---|---|
| G0 — Soundness | H12 correctness lock remains valid for the measured candidate. |
| G1 — Cold construction | `9980X` `1T` median at most `100 ms` for $`N=10^6,d=1{,}000,m=1{,}350`$. |
| G2 — Throughput | At least `5x` the matched coded-cell throughput of each Go and Rust RIBLT reference. |
| G3 — Expansion | Mean transmitted compact cells per difference at most `1.50` at every required large-difference operating point. |
| G4 — Wire | Mean total serialized application cost at most `24 B/diff` at those same points, including both directions and surplus transmission. |
| G5 — Regression | Every established throughput floor, latency ceiling, allocation invariant, tail constraint and source-fidelity check passes. |
| Application advantage | The surviving design reproduces the §7.4 workload win on independent quiet-host observations. |
| Lean 4 | `18/18` advertised theorems, clean `lake build`, `0` proof holes, `0` custom axioms and no unapproved transitive dependencies. |
| Bindings | All required C99, Rust, Go and Python executions agree on golden bytes, statuses and verified results, with `0` missing required backend runs and `0` root manifests. |

**H16 exit gate — PASS** only when E, F and G deliver complete reproducible evidence. A failed absolute gate blocks that candidate even when another metric demonstrates a substantial improvement.

#### H16–H18 — Release Candidate Assembly & Independent Review Preparation

- **A** integrates the qualified commits, validates the complete release configuration and records the candidate SHA and artifact digests.
- **B** performs an independent clean-build CTest run and confirms that the frozen corpus remains unchanged.
- **C** checks every algebraic formula against concrete operations, including zero-key handling, conditional acceptance and recovery fallback.
- **D** traces documented fast paths through actual production callers, dispatch decisions and compiled objects.
- **E** generates charts from accepted CSVs, preserves raw observations and records exact chart-generation inputs.
- **F** confirms agreement among theorem declarations, `README.md` inside the proof project, `comparator.json` and axiom reports.
- **G** executes every documented demo from a clean staged installation.
- **H** completes the README, benchmark discussion, mathematical derivations, implementation mapping, limitations and credits.
- **I** receives the same immutable candidate and evidence manifest for two independent reviews. Each reviewer begins with Pillar 0.

**H18 exit gate — PASS** only when both reviewers can reproduce the candidate identity, inspect the complete evidence package and trace each public performance claim to its source. Missing evidence immediately enters the remediation queue.

#### H18–H20 — Dual `Astra-6.3` + `Carbon` Pillar 0 Audit & Remediation

Both reviewers independently assess **all three review surfaces**. Neither reviewer substitutes for the other.

| Review surface | `Astra-6.3` mandatory review | `Carbon` mandatory review | Release-blocking finding |
|---|---|---|---|
| **Code** | Begin with Pillar 0. Trace the Spec Anchor through production APIs, integer sampling, slabs, algebraic recovery, verification and dispatch. Reproduce ABI and ISA checks. | Begin with Pillar 0. Independently challenge arithmetic limits, object-code isolation, pointer lifetimes, failure atomicity, hot-path allocation and benchmark coverage. | Spec drift, unreachable advertised optimization, unsafe fallback, silent mismatch, failed `audit_isa.py` or failed `verify_perf_gates.py` |
| **Mathematics** | Re-derive the sampler inequalities, field identities, signed two-key recovery, Packet-0 bounds and proof hypotheses. | Independently challenge degenerate cases, zero keys, collision assumptions, sign ambiguity, capacity boundaries and theorem-to-code correspondence. | Invalid implication, missing hypothesis, unsupported probability claim, proof hole or undocumented mathematical limitation |
| **README & documentation** | Reproduce the quick start, inspect every quantitative claim and compare charts with archived evidence. | Independently verify clarity, competitor fairness, citations, build instructions, limitations, links and GitHub rendering. | Unsupported performance claim, misleading comparison, broken demo, invalid link or failed `verify_github_math.py` |

**[Phase-0 Target] Mandatory remediation loop**

1. Each reviewer returns a separate `PASS` or `P0 HOLD` for code, mathematics and README against the exact candidate SHA.
2. A assigns every finding to its exclusive owner. B receives test and ISA-auditor findings, E receives benchmark and rendering-verifier findings, and H receives documentation findings.
3. The responsible owner adds a regression case where applicable, corrects the defect and returns the new commit with before/after evidence.
4. A integrates the correction and reopens every invalidated gate. Changes to native execution require renewed correctness qualification and fresh affected performance measurements.
5. Both reviewers independently reproduce the fix and inspect the revised candidate. The originating reviewer must explicitly close the finding.
6. Any newly discovered defect repeats the loop. Maintain the hard floors throughout remediation.

**H20 exit gate — DUAL PASS.** Require six affirmative verdicts covering both reviewers and all three surfaces, with zero unresolved blocking findings. A missing verdict, stale SHA or disagreement keeps the release on `HOLD`.

#### H20–H22 — Final Charts, Documentation & 0/0/0 Rendering Gate

- **A** assembles the final release tree, verifies native-only build independence and checks that no unauthorized ownership changes entered the candidate.
- **B** reruns CTest, the ISA auditor and final golden-vector checks.
- **C** verifies all published algebraic examples against the implementation.
- **D** confirms that documented backend availability and feature requirements match the release binaries.
- **E** regenerates final charts from certified CSVs, validates plotted values and executes the performance and GitHub-math verifiers.
- **F** performs a final clean proof build and explicit theorem-axiom audit.
- **G** reruns the staged-installation smoke matrix and repository-root manifest checks.
- **H** visually inspects chart readability, equation rendering, tables, captions, links, citations, installation instructions and benchmark qualifications.
- **I** repeats independent Pillar 0 checks and approves the final documentation and chart revisions against the final candidate SHA.

**[Phase-0 Target] Mandatory pre-push performance verification**

```bash
python3 -B scripts/verify_perf_gates.py --selftest-only

python3 -B scripts/verify_perf_gates.py results/candidate.csv \
    --baseline-csv results/main-pinned.csv \
    --strict-coverage \
    --release-mode \
    --check-source .
```

Use an independently established pinned baseline under §7.1. Reject self-comparison, incompatible build manifests, missing rows and any attempt to weaken the release thresholds.

**[Phase-0 Target] Mandatory GitHub mathematics gate**

Run `bench/scripts/verify_github_math.py` over the complete documentation and mathematical suite.

| Verification stage | Required result |
|---|---:|
| Local source syntax, mathematical delimiters and links | `local_errs=0` |
| GitHub GFM rendering and unrendered-math detection | `gfm_errs=0` |
| Real MathJax v3 TeX compilation | `mathjax_tex_errs=0` |

**H22 exit gate — `0/0/0` AND DUAL PASS.** All mandatory native, performance, Lean, binding, documentation and independent review checks must refer to the final release tree. Any failure returns to the responsible owner and reopens the affected review.

#### H22–H24 — Release Tag `OCELOT_1.0` & Post-Push Live GitHub Verification

- **A** performs a clean checkout of the approved commit, reproduces the release build, verifies the final Git tree and confirms that the intended tag does not already identify another commit.
- **B** verifies the published test corpus, ABI audit and forced-dispatch evidence against the approved build.
- **C** and **D** confirm that the released profile selection, algebraic behavior and production kernels match the qualified executable.
- **E** verifies the committed CSV digests, chart inputs, competitor lockfile, baseline identities and archived gate outputs.
- **F** verifies reproducibility of the committed Lean package.
- **G** confirms that the committed binding demos execute using the documented installation procedure.
- **H** checks the live rendered documentation, chart URLs, cross-document links and mathematical expressions.
- **I** independently verifies the final commit identity, release evidence and post-push GitHub rendering.

**Publication sequence**

1. Confirm final approval from both reviewers and successful execution of every mandatory pre-push gate.
2. Push the approved commit to `origin/main` and verify that the remote branch resolves to its exact SHA.
3. Fetch the live GitHub-rendered `README.md`, `BENCHMARKS.md`, `math.md`, `math_details.md` and `code_math.md` using commit-pinned URLs under `https://github.com/catid/ocelot/blob/<sha>/`.
4. Verify rendered equations, tables, relative links, chart assets and the absence of unintended raw math delimiters or unrendered math blocks.
5. Create the annotated `OCELOT_1.0` release tag at the verified commit and publish it.
6. Verify that the remote tag resolves to the approved commit and repeat the live documentation checks through the tag.
7. Record the release SHA, tag identity, benchmark run IDs, proof inventory, verification results and dual-review verdicts.

**H24 exit gate — RELEASED** only when the published tag, approved commit, qualified artifacts and live GitHub documentation agree. A post-push failure blocks release completion. Preserve published history, correct the defect through the applicable review gates and never silently move an existing public release tag.

### 12.4 24-Hour Risk Register & Contingency Fallback Matrix

Scope reductions are admissible only when they preserve the frozen public contract, mandatory Spec Anchor clauses and all release floors. Every surviving configuration must independently earn its release status.

#### Pre-approved scope-narrowing decisions

| Risk or trigger | Decision deadline | Owner | Pre-approved contingency | Mandatory re-verification |
|---|---|---|---|---|
| Packet-0 misses the `20%` p95 improvement and fails the alternative `10%` matched-one-RTT application-byte advantage | H8 | C + E | Drop Packet-0 from the release path. Retain the qualifying slab RIBLT configuration and archive the negative ablation. | Repeat the surviving candidate's workload comparison, wire accounting, golden vectors and profile-specific documentation. |
| Packet-0 maintenance cost eliminates its advantage on required workloads | H8 | C + E | Disable the optional hybrid path for release. Preserve the measured maintenance results. | Confirm the remaining design earns its independent §7.4 advantage. |
| Optional Half-GCD implementation threatens the schedule | H8 | C | Defer Half-GCD beyond $`d=32`$. Use the bounded, verified small-capacity solver and rateless continuation for larger differences. | Replay $`d=31`$, $`d=32`$ and $`d=33`$, over-capacity rejection and retained-prefix continuation. |
| Optional GFNI or vector carry-less multiplication specialization misses its performance objective | H10 | D | Defer an unadvertised optional specialization and retain the independently qualified parent implementation. | Repeat dispatch, performance and ISA coverage. Any required advertised backend remains mandatory. |
| WASM benchmark toolchain or browser runner lags | H12 | D + E | Defer optional WASM performance numbers. Retain the clean C++20 `wasm_simd128` translation unit, build integration and correctness obligations. | Verify compilation and required functional coverage. Publish no unsupported throughput claim. |
| Optional wider-key experiments increase implementation or proof burden | H8 | A + C | Preserve the frozen `uint64_t` release contract and defer wider-key extensions. | Recheck ABI, wire identity, binding widths and scalar golden vectors. |
| Additional chart variants consume the documentation window | H20 | E + H | Drop redundant visualizations and retain the required benchmark comparisons, raw CSVs and methodology. | Verify every published plotted value and caption against the certified observations. |
| Optional transport integrations delay binding completion | H16 | G | Retain the deterministic in-memory streaming demos and defer external transport adapters. | Complete the required C99, Rust, Go and Python smoke matrix. |

The always-on `+8 B` $`S_3`$ escape remains subject to its §7.4 paired ablation. If it fails the component-survival rule while the frozen Spec Anchor still mandates it, A records a `P0 HOLD` and presents the measured tradeoff for explicit resolution. The swarm cannot silently delete a mandatory Anchor clause.

#### Hard blockers and recovery procedures

| Failure | Immediate response | Recovery gate |
|---|---|---|
| Silent reconciliation mismatch | Suspend candidate scoring, minimize the fixture and route it to B and the responsible implementation owner. | Repeat the complete million-trial campaign and all required cross-ISA vectors. |
| `audit_isa.py` fails | Isolate the offending object, dispatch path, compiler flags, stack usage or export mismatch. | Rebuild cleanly and require a complete successful linked-binary audit. |
| Baseline ARM receives optional instructions | Separate optional acceleration from baseline compilation and repair runtime feature checks. | Execute baseline vectors on compatible hardware and inspect disassembly again. |
| Quiet `9980X` window is contaminated | Reject affected observations, restore the reserved host and re-establish quietness. | Repeat the original matched configurations with unchanged sampling and workload policies. |
| Full benchmark matrix exceeds the planned window | Preserve the frozen coverage manifest and continue collecting missing observations. | Delay publication until strict coverage succeeds. |
| Mandatory construction, wire or regression floor fails | Investigate the implementation and publish the exact failing operating points. | Repair and rerun, select an independently qualifying narrower variant, or issue `KILL`. |
| Lean theorem or axiom check fails | Simplify the proof strategy, introduce justified helper lemmas and re-elaborate the affected modules. | Preserve the complete advertised theorem inventory and pass the clean source, build and axiom audits. |
| Binding introduces a root manifest or hidden payload copy | Relocate language state under its binding directory and repair the ownership boundary. | Repeat root hygiene, lifetime, allocation, aliasing and cross-binding tests. |
| Reviewers disagree or discover Spec Anchor drift | A records `P0 HOLD`, assigns the correction and preserves both independent findings. | Both reviewers independently approve the corrected candidate. |
| GitHub GFM or MathJax verification fails | H repairs the mathematical source. E repairs any independently demonstrated verifier defect. | Repeat all three rendering stages and affected documentation reviews. |
| Live GitHub rendering is unavailable | Preserve the approved SHA and keep publication incomplete. | Obtain successful live SHA-pinned verification before declaring release completion. |

#### Non-negotiable release invariants — NEVER RELAX

**[Phase-0 Target]** Every row below is a mandatory release condition. Schedule pressure, secondary optimizations and favorable aggregate averages cannot override an individual failure.

| Invariant | Absolute release requirement |
|---|---|
| **Pillar 0 Spec Anchor Fidelity** | The frozen `AGENTS.md` §3 agrees with reachable production code, compiled objects, benchmark policies and public claims. Both reviewers approve. |
| **Differential correctness** | $`0`$ silent mismatches in at least $`10^6`$ distinct randomized and crafted trials. |
| **Cross-ISA determinism** | `0` unexpected golden-vector mismatches across all required profiles and backends. |
| **Transactional safety** | `0` silent partial commits, premature result publications or output corruption on rejected inputs. |
| **ISA and ABI integrity** | `audit_isa.py` exits `0`. Exact approved `OCELOT_1.0` exports, legal dispatch and baseline instruction isolation. |
| **Native repository hygiene** | Pure C/C++20 native repository root, C99 public ABI and `0` root-level Rust, Go or Python package manifests. |
| **Allocation discipline** | `0` production hot-path heap allocations after workspace initialization. |
| **Performance evidence** | Complete quiet, topology-pinned `9980X` CSVs with verified outcomes, reproducible manifests and independent baseline provenance. |
| **Performance ratchet** | `verify_perf_gates.py` exits `0` with strict coverage, release mode and source verification. Preserve throughput $`\ge 0.95`$ times the pinned floor, latency $`\le 1.05`$ times the pinned ceiling and $`L_{99}\ge0.70L_{10}`$ for fixed-work trials. |
| **Absolute competitiveness** | Every applicable G0–G5 requirement and §7.4 application-level survival test passes. |
| **Lean 4 verification** | `18/18` advertised theorems, `0` `sorry`, `0` `admit`, `0` custom axioms, successful clean build and complete axiom audit. |
| **Binding correctness** | All required consumers and native backend executions agree on bytes, statuses and verified directional results. |
| **Documentation rendering** | `verify_github_math.py` reports `0/0/0` for local, GitHub GFM and MathJax v3 errors. |
| **Independent approval** | `Astra-6.3` and `Carbon` each approve code, mathematics and README against the final candidate SHA. |
| **Publication integrity** | The remote release tag resolves to the approved SHA and live GitHub rendering is independently verified. |

**Final decision rule.** Ship `OCELOT_1.0` only when every mandatory condition passes. If the optional hybrid loses its ablation, ship an independently qualified narrower design. If no design earns the required advantage, preserve the experimental evidence and publish the negative result. If correctness, verification or evidence remains incomplete at H24, keep the release on `HOLD`.
