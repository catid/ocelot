# Frontier Math, Ecosystem & Cross-Pollination Research for catid/ocelot (Astra Audit)

**Date:** 2026-12-16 UTC  
**Principal Coding Theorist & Systems Architect:** `gpt-6.3-astra`  
**Repository:** [`catid/ocelot`](https://github.com/catid/ocelot)  
**Scope:** 2024–2026 reconciliation literature, rateless degree distributions, algebraic core recovery, fast polynomial arithmetic, SIMD construction, keyed PRFs, production protocols and cross-project algorithm transfer.

This report synthesizes five completed Astra research investigations, their captured literature and implementation evidence, and the existing Ocelot design proposals. The synthesis was conducted entirely through read-only local inspection, without live searches, compilation or new benchmark execution.

**Architectural recommendation.** Build a deterministic, heapless rateless reconciliation engine with a maintained prefix, experimentally selectable degree-2 algebraic cells, accelerated small-difference BCH recovery and independently authenticated Verify-Then-Commit. Make serialized bytes, cold construction, incremental maintenance and verified completion latency the deciding metrics.

## Evidence Classification Key

| Evidence class | Meaning | Interpretation |
|---|---|---|
| `[Measured]` | Published benchmark, inspected implementation detail or documented operational incident | Retains the original hardware, workload and source limitations. Does not establish Ocelot performance. |
| `[Closed-Form Model]` | Mathematical identity, analytical bound, density evolution, operation count or parameterized performance projection | Exact identities hold under their stated assumptions. Thresholds and timing projections depend on the model. |
| `[Simulation]` | Recorded numerical experiment, randomized graph simulation or executable arithmetic verification from the completed investigations | Establishes the reported finite experiment. Generalization, implementation cost and production reliability require separate validation. |
| `[Proposed Experiment]` | Architecture decision, implementation candidate, benchmark target or falsification criterion | Requires implementation and measurement before promotion to a production default. |

**Evidence boundary.** No measured Ocelot encoder, decoder or end-to-end performance result is available in the audited material. The strongest mathematical results, finite simulations and projected processor budgets are deliberately distinguished throughout this synthesis.

Unless otherwise specified, $`N`$ denotes local set cardinality, $`d=\lvert A\triangle B\rvert`$ the actual symmetric difference, $`m`$ the received cell count and $`\eta=m/d`$ the communication multiplier in cells per difference. Algebraic benchmark tables may additionally use $`d`$ for provisioned sketch capacity.

## Table of Contents

| Section | Investigation | Principal questions |
|---|---|---|
| 1 | [Part 1A — Rateless Set Reconciliation Beyond RIBLT](#part-1a--rateless-set-reconciliation-beyond-riblt) | Literature, optimal mapping, spatial coupling, degree-2 cells and residual cores |
| 2 | [Part 1B — Fast algebraic reconciliation and heapless rateless construction](#part-1b--fast-algebraic-reconciliation-and-heapless-rateless-construction) | PinSketch, CPISync, Half-GCD, additive FFT, SIMD and maintained prefixes |
| 3 | [Part 2 — Is replacing SipHash actually worth it?](#shard-4--is-replacing-siphash-actually-worth-it) | Keyed PRFs, skip generation, Amdahl's Law and adversarial integrity |
| 4 | [Part 3 — Real-world ecosystem pain points, production implementations & hidden tricks](#part-2--real-world-ecosystem-pain-points-production-implementations--hidden-tricks) | Palomar, implementation census, operational failures and protocol crossovers |
| 5 | [Part 4 — Cross-Pollination Audit](#part-3--cross-pollination-audit) | Wirehair V3, Serval, Cheetah and Lynx transfers and mathematical exclusions |

The section numbers above define the assembled report order. The appended investigations preserve their original working titles, internal numbering and source references.

---

## Executive Summary — Top 6 Verified Breakthroughs & Hard Mathematical Boundaries

### 1. Degree-2 algebraic cells move the peeling obstruction from the 2-core to the 3-core

**[Closed-Form Model] The largest mathematical opportunity is a reduction from 1.3530 to 0.6034 cells per difference through joint optimization of the mapping distribution and local recovery capacity.** With a 20-byte baseline cell and an additional eight-byte cubic syndrome, the modeled communication falls from **27.06 to 16.90 B/diff, a 37.6% reduction**.

The conventional rateless mapping has participation probability $`p_i=2/(i+2)`$. Optimizing its harmonic tail coefficient alone improves the singleton density-evolution threshold from 1.35299143 to 1.30688372, approximately 3.41%. The substantially larger gain comes from changing what each cell can recover.

Maintain the algebraic tuple $`(C,s_1,s_3)`$ over the signed integers and $`\mathrm{GF}(2^{64})`$, together with an independent purity checksum. For two distinct residual identifiers,

```math
s_1=x+y,\qquad s_3=x^3+y^3,\qquad
xy=\frac{s_3+s_1^3}{s_1}.
```

The roots satisfy a quadratic reducible to the fixed Artin–Schreier problem

```math
u^2+u=1+\frac{s_3}{s_1^3},
\qquad x=s_1u,\qquad y=x+s_1.
```

The binary-linear map has rank 63. A precomputed right inverse on its trace-zero image requires at most 512 bytes in the straightforward matrix representation. The even extension degree rules out directly applying the familiar odd-degree half-trace formula.

**[Closed-Form Model]** Perfect pair recovery permits peeling until every nonempty residual row contains at least three unknown keys. For a harmonic tail $`p_i\sim c/i`$ and enhanced fraction $`f`$, the modified density evolution is

```math
q_{\mathrm{next}}
=\exp\left[-c\left(E_1(z)+fe^{-z}\right)\right],
\qquad z=\frac{cq}{\eta}.
```

| Construction | Optimized or specified $`c`$ | Cells/diff [Closed-Form Model] | B/diff [Closed-Form Model] |
|---|---:|---:|---:|
| Original singleton RIBLT | 2.0000 | 1.3530 | 27.06 |
| Optimized singleton | 1.5447 | 1.3069 | 26.14 |
| One-quarter pair-capable | 1.5090 | 1.0327 | 22.72 |
| One-half pair-capable | 1.4201 | 0.8410 | 20.18 |
| All pairs, original mapping | 2.0000 | 0.7032 | 19.69 |
| **All pairs, optimized mapping** | **1.2004** | **0.6034** | **16.90** |

The table assumes a 20-byte singleton plus eight bytes per enhanced row. The pure pair-peeling counting floor is 0.5 cells/difference. The optimized rateless threshold lies only approximately 1.10% above the modeled fixed-capacity two-hash pair threshold of 0.59685.

**[Simulation]** The deterministic integer Python prototype using the approximate $`c=1.5`$ power schedule achieved **0.64329 cells/diff, p95 = 675 cells at $`d=1{,}000`$**, across 500 trials. Separate field verification recovered 2,048 randomized distinct pairs, including a zero-containing pair.

The graph experiment assumes successful recognition and recovery. It does not incorporate actual checksum failures, mixed-sign orientation costs, SIMD performance or transport framing. The asymptotically optimized coefficient and the simulated integer coefficient are distinct.

**Hard boundary.** A global eight-byte $`S_3`$ trailer can recover a residual pair. Distributed cubic syndromes change the critical core itself. The latter is the flagship research experiment, with the former retained as the inexpensive control.

### 2. Heapless L1D construction and a live prefix address the 294 ms wall

**[Measured]** Yang, Gilad and Alizadeh report 294 ms single-core construction for one million eight-byte identifiers and 1,000 differences on a Xeon E5-2697 v4. Their separate 10 ms result concerns decoding 100,000 differences. The published construction result lacks a component-level profile.

**[Closed-Form Model]** At 1,350 cells, the original mapping generates

```math
U(m)=2(H_{m+1}-1)=13.572372
```

updates per identifier, or approximately 13.57 million updates per million-item scan. The deterministic integer power schedule reduces this to 10.92171 updates per identifier, saving approximately 19.5% of incidences at equal prefix length.

**[Proposed Experiment]** Replace the source-pointer priority queue with sequential key batches, widened-integer skip comparisons, conflict-safe SIMD accumulation, register-resident hot cells and 512-cell destination slabs. Preserve rateless extension with pending-hit checkpoints or radix buckets.

A 512-cell slab occupies 8 KiB at 16 bytes/cell, 10 KiB at 20 bytes/cell and 14 KiB at 28 bytes/cell. Caller-provided scratch and bounded queues make zero hot-loop allocation feasible.

**[Proposed Experiment] Cold-build hard gate ≤100 ms on one core. Stretch target approximately 20–30 ms.** Benchmark the online Go encoder, its existing heap-free fixed-prefix implementation and C++ `riblet` on identical hardware.

**[Closed-Form Model]** A maintained 2,048-cell prefix requires approximately 14.41 updates per insertion or deletion under the original mapping. A compatible snapshot eliminates full-set reconstruction during ordinary synchronization.

**[Proposed Experiment] The steady-state target is 0 ms of full-set rebuild work.** Snapshot acquisition, copying, serialization, decoding and authentication remain chargeable. A fresh mapping epoch invalidates cached cells unless the corresponding prefix has also been maintained.

### 3. Amdahl's Law favors eliminating per-skip cryptographic work before replacing SipHash

The PRF audit separates two computational roles.

- **Role A** evaluates a keyed item function once, producing a checksum source and mapping seed.
- **Role B** expands that seed into the successive random draws used by the skip sampler.

**[Closed-Form Model]** On the modeled 4.5 GHz AVX-512 machine, one million eight-byte items and 13.57 million updates make **each cycle removed from Role B worth 3.016 ms**. The entire modeled Role A `SipHash-2-4-128` evaluation costs only 2.47 ms.

The existing per-skip SipHash proposal alone costs approximately 22.43 ms in this scenario, exceeding the entire proposed 17.50 ms optimized skip-and-update budget.

| Role A candidate | Hash time | Total build | Throughput change |
|---|---:|---:|---:|
| `SipHash-2-4-128` | 2.47 ms | 19.97 ms | Baseline |
| `SipHash-1-3-128` | 1.69 ms | 19.19 ms | +4.1% |
| **`Chaskey-12`** | **1.21 ms** | **18.71 ms** | **+6.8%** |
| **Full `AES-128`** | **0.61 ms** | **18.11 ms** | **+10.3%** |
| Keyed `BLAKE3` | 4.79 ms | 22.29 ms | −10.4% |

**[Closed-Form Model]** All entries assume the same 17.50 ms non-hash budget and exclude separately charged global verification. They represent throughput projections. Full AES performance approximates block work for the proposed AES-CMAC profile.

Chaskey-12 requires no AES instructions. Its modeled whole-build gains reach 12.6% on AVX2, 23.1% on baseline NEON and 22.5% on WASM SIMD128. Hardware AES is particularly attractive on capable ARM systems. BLAKE3 becomes competitive when wider messages and three-output consolidation change the accounting.

**[Measured]** [`yangl1996/riblt#3`](https://github.com/yangl1996/riblt/issues/3) raises adversarial XOR-aggregate concerns associated with `XHASH`. The captured discussion is incomplete.

**[Closed-Form Model]** XOR aggregation is linear over $`\mathrm{GF}(2)`$. Replacing the underlying unkeyed digest cannot establish collision-resistant set commitment. A transmitted session seed is public to the receiving participant.

**[Proposed Experiment]** For interactive reconciliation, bind inputs before revealing unpredictable session randomness, domain-separate verification and require independently authenticated completion. For static sketches, evaluate authenticated canonical digests, Merkle roots or reviewed non-XOR multiset commitments such as MuHash or ECMH. Use statistical Role B expansion only where future-draw unpredictability is unnecessary.

### 4. Fast PinSketch has a credible arithmetic advantage and a sharply bounded FFT scope

**[Closed-Form Model]** At capacity 1,024 over the 64-bit field, the highest-value optimization is fast modular squaring and polynomial remainders inside Berlekamp trace splitting.

| Stage | Baseline arithmetic proxy | Accelerated proxy | Modeled reduction |
|---|---:|---:|---:|
| Trace splitting | 112,472,064 | 14,418,944 | **7.80×** |
| Key equation | 1,573,377 | 676,416–1,327,680 | **1.19–2.33×** |
| Combined optimistic decode | 114,045,441 | 15,095,360 | **7.55×** |
| Wirehair deferred reduction, length 32 | 192 VPCLMUL | 68 VPCLMUL | **2.82×** |

These ratios describe different operations and cannot be multiplied together as independent end-to-end gains. Including million-item sketch construction reduces the optimistic combined improvement to approximately 4.2× under the supplied equal-unit-cost model.

**[Measured]** `bitcoin-core/minisketch` PR #101 reports 230.10 ms → 107.58 ms for 64-bit CLMUL decoding at 1,024 syndromes and errors. PR #100 reports substantial ARM PMULL improvements. Both belong in the competitor evaluation.

**[Closed-Form Model]** A Cantor-basis additive FFT is appropriate for polynomial multiplication and remainder arithmetic. At capacity 1,024, a 2,048-point transform occupies 16 KiB per GF64 array. An exhaustive GF64 FFT Chien search requires **128 EiB per dense array** and approximately 213.5 days even at one trillion candidate evaluations per second.

**[Proposed Experiment]** Target 10× decode acceleration near capacity 1,000, with 30× as a stretch investigation. Reject blanket 10–50× performance claims until demonstrated against optimized, capacity-extensible `minisketch`. Retain CPISync for structured rational reconstruction workloads requiring directional recovery.

### 5. Cross-pollination succeeds where the missing mathematical inputs exist

**[Measured]** The sibling repositories supply reusable implementations of wide-field arithmetic, sparse scheduling, resumable algebraic decoding, bounded memory management and transactional verification.

| Project | Highest-value transfer | Mathematical exclusion |
|---|---|---|
| Wirehair V3 / WH-P | GF64 reduction, Itoh–Tsujii inversion, SIMD SipHash, caller-owned queues and slabs | Blind reverse CSR, DSU, M4RI and matrix inactivation |
| Serval | Streaming state, rolling moments, generation-tagged scratch and Lean proof organization | M2-DEC streaming RREF and degree-D pencil guarantees for unidentified variables |
| Cheetah | Resumable BM, low-degree solvers, Half-GCD, additive FFT multiplication and atomic commit | Full-universe Chien search and direct reuse of narrower tower-field constants |
| Lynx | Authenticated digest verification, replay and non-failing publication | Blind Dulmage–Mendelsohn matching and Tarjan SCC decomposition |

**[Closed-Form Model]** An erasure decoder knows its coefficient columns. An unknown-key reconciliation decoder observes equations whose incidence columns depend on the missing identifiers themselves.

```math
Y_i=\bigoplus_{x\in D}h_i(x)x,
\qquad A_{ij}=h_i(x_j).
```

Even a known nonzero two-key XOR admits $`2^{63}`$ unordered distinct candidate pairs before further constraints. An ordinary elimination algorithm cannot construct the missing columns from that XOR.

**NON-FIT for blind 2-cores.** M4RI, streaming RREF, graph decomposition and determinant-degree bounds become useful when a complete candidate dictionary or authenticated manifest supplies the missing coordinates. That candidate-aware subsystem deserves independent evaluation.

### 6. Protocol economics determine where Ocelot wins

**[Measured]** Palomar Registry catalogs Lean-verified mathematics. The captured registry queries encountered access failures. No relevant registered theorem or interoperability identifier was established. The independent Archive of Formal Proofs set-reconciliation entry provides a separate formal-verification reference.

**[Measured]** The SIGCOMM Ethereum prototype achieved 4.8–13.6× lower completion time and 4.4–8.6× lower communication cost than state healing at 20 Mbps. Persistent sketch maintenance and avoided interactive rounds were central to that workload.

**[Closed-Form Model]** For RTT $`R`$ in milliseconds, bandwidth $`B`$ in Mbps, reconciliation bytes $`S`$, sequential round trips $`r`$ and non-overlapped CPU time $`C`$,

```math
T_{\mathrm{ms}}=rR+\frac{0.008S}{B}+C.
```

The ecosystem investigation's illustrative 960-difference trace yields the following comparison.

| Identifier-discovery workload | Binary bytes | 50 ms RTT, 10 Mbps |
|---|---:|---:|
| Warm one-round RIBLT | 63,360 | 101.69 ms |
| Indexed range reconciliation, clustered | 32,564 | 177.05 ms |
| Indexed range reconciliation, dispersed | 703,686 | 713.95 ms |
| Cold RIBLT proxy | 63,360 | 395.69 ms |

**[Closed-Form Model]** At 50 ms RTT and 1 Mbps, the clustered range trace wins at 411.51 ms versus 557.88 ms for warm RIBLT. These are illustrative range and conventional sketch models, excluding object retrieval and independent commitment exchange.

**[Proposed Experiment]** Favor one-round Ocelot for dispersed differences, unordered inventories and expensive interaction. Prefer indexed Negentropy or Willow RBSR for tightly clustered temporal gaps where range summaries exploit existing order. Use direct compressed snapshots for empty or severely divergent receivers.

Production evidence from `strfry`, Amethyst and Iroh additionally makes bounded receiver credit, revision-aware identifiers and explicit failure classification first-class protocol requirements.

---

## Master Ranked Synthesis Table

The ranking reflects expected engineering value, mathematical applicability and evidence maturity. Tier 1 authorizes implementation and controlled experiments. Public wire-profile selection remains subject to the acceptance gates below.

- **Tier 1 — Adopt in 24h Sprint**
- **Tier 2 — Phase-1 Follow-Up**
- **Tier 3 — Reject/Galactic**

| Tier | Idea / Primitive | Source / Repo / Paper | Evidence Class | Quantitative Impact (Wire / CPU / Safety) | Ocelot Decision & Go/Kill Criterion |
|---|---|---|---|---|---|
| **1 · 01** | Distributed degree-2 algebraic cells | Part 1A, XYZ-Sketch comparison | [Closed-Form Model] | 1.3530 → 0.6034 cells/diff, −37.6% at 20 → 28 B | Implement selectable all-pair and selective modes. Require net serialized advantage. |
| **1 · 02** | Deterministic power-law mapping | Part 1A integer prototype | [Simulation] | 0.64329 cells/diff, p95 675 at 1,000 differences | Reproduce finite tails with real checksums and signed recovery. |
| **1 · 03** | Heapless L1D prefix slabs | Wirehair V3, RIBLT | [Proposed Experiment] | ≤100 ms cold, 20–30 ms stretch | Require zero hot allocations and matched-reference throughput improvement. |
| **1 · 04** | Maintained mutable prefix | Serval R4, SIGCOMM Ethereum | [Closed-Form Model] | 14.41 updates/mutation at 2,048 cells | Eliminate full-set rebuilds for compatible epochs. Reject stale snapshots. |
| **1 · 05** | Statistical Role B expansion | Wirehair SplitMix64, PRF audit | [Closed-Form Model] | 3.016 ms per cycle removed at 4.5 GHz | Validate distribution, overlap and failure tails against counter-mode control. |
| **1 · 06** | Batched `SipHash-2-4-128` | WH-P SIMD kernels | [Closed-Form Model] | 12 rounds for 8 B versus 16 for two independent calls | Portable reference. Require identical scalar and SIMD vectors. |
| **1 · 07** | GF64 `0x1B` arithmetic | Wirehair, Serval | [Simulation] | Rank-63 quadratic map, 2,048 successful pair tests | Freeze polynomial and basis after differential testing. |
| **1 · 08** | VPCLMUL deferred reduction | Wirehair V3 | [Closed-Form Model] | 192 → 68 carryless instructions for length 32 | Adopt for independent dot products after measured kernel win. |
| **1 · 09** | Global cubic rescue | Cheetah quadratic solver, BCH stash | [Closed-Form Model] | +8 B total with universal first syndrome | Retain only where tiny-difference wire or retry savings justify it. |
| **1 · 10** | Bounded candidate FIFO and replay | Wirehair, Serval | [Closed-Form Model] | Queue and bitmap cost $`4m+\lceil m/8\rceil`$ B | Revalidate dequeued candidates. Enforce explicit resource limits. |
| **1 · 11** | Authenticated Verify-Then-Commit | Cheetah, Lynx, RIBLT #3 | [Proposed Experiment] | Zero silent mismatches in at least one million trials | Mandatory correctness gate, including zero-residual sessions. |
| **1 · 12** | Adaptive burst and credit control | BIP-330, RIBLT #5, Amethyst | [Closed-Form Model] | Starting at 64 cells can add five RTTs to reach 1,350 | Send suffixes only. Bound buffered and speculative bytes. |
| **1 · 13** | Incremental BM and Packet-0 BCH | Cheetah, Serval, minisketch | [Closed-Form Model] | 256 B for 32 GF64 syndromes, quadratic cumulative BM | Benchmark tiny differences. Preserve immutable syndrome history. |
| **2 · 14** | Chaskey-12 portable PRF | PRF audit | [Closed-Form Model] | +6.8–23.1% modeled slab throughput across targets | Require ≥10% whole-build gain on two portable targets and cryptographic review. |
| **2 · 15** | Negotiated full AES-CMAC-128 | PRF audit | [Closed-Form Model] | +10.3% AVX-512, +31.7% ARM Crypto | Require ≥10% measured gain over portable winner on supported hardware. |
| **2 · 16** | Three-output keyed BLAKE3 | PRF audit | [Closed-Form Model] | 5.10 versus 6.63 ms for 32 B item plus verifier scenario | Retain only if complete verification-inclusive pipeline wins. |
| **2 · 17** | Fast trace remainders and Frobenius reuse | minisketch #101, Cheetah | [Closed-Form Model] | 7.80× arithmetic reduction at capacity 1,024 | Highest-priority large-capacity algebraic optimization. |
| **2 · 18** | Half-GCD and Cantor FFT multiplication | Cheetah Shard-EC | [Closed-Form Model] | 1.19–2.33× key-equation reduction at 1,024 | Measure per-ISA crossover. Include basis conversions and scratch. |
| **2 · 19** | WH-P inversion and baseline NEON | WH-P, Serval | [Closed-Form Model] | Nine general multiplies per inversion, 57 `vmull_p8` fallback | Verify operand geometry. Prefer PMULL where available. |
| **2 · 20** | Compact cells and self-membership checks | Carbon proposal, Stuffed IBLTs | [Proposed Experiment] | 12–13 B singleton, 20–21 B enhanced | Validate modular counts, checksum strength and actual false-peel rate. |
| **2 · 21** | Self-sizing and sparse SC-RIBLT | Wu et al., Walzer, Part 1A | [Proposed Experiment] | Count statistic adds zero wire bytes, coupling threshold open | Require calibrated post-failure estimates and improved finite tails. |
| **2 · 22** | Workload-aware protocol dispatch | Negentropy, Willow, Erlay, riblet | [Closed-Form Model] | Clustered range trace saves 30,796 B at 960 differences | Include indexed range, extensible BCH and compressed-list fallbacks. |
| **2 · 23** | Candidate-aware solving and proofs | Lynx, Serval Lean 4, WH-P | [Closed-Form Model] | 16 equal independent blocks reduce cubic term 256× | Require complete candidate dictionary and numerical rank. Formalize field and commit invariants separately. |
| **3 · 24** | Blind M4RI, DSU, M2-DEC, DM/SCC and pencil bounds | Wirehair, Serval, Lynx | [Closed-Form Model] | Missing identities prevent coefficient construction | **NON-FIT.** Exclude from blind reconciliation. |
| **3 · 25** | Full-field FFT Chien and fixed Ribbon transplantation | Cheetah, Ribbon/BuRR | [Closed-Form Model] | 128 EiB GF64 array, fixed-band extension obstruction | Reject unrestricted search and immutable single-band construction. |
| **3 · 26** | Alman-2211 growing LUTs and general rectangular MM | Alman, Moschetti–Vassilevska Williams | [Closed-Form Model] | GF64 transform threshold $`2^{512}`$, complete tensor construction at least $`7^{500}`$ products | **GALACTIC.** Retain local bilinear fusion, small linear maps and deferred reduction. |

---

## Cross-Shard Reconciliations & Concrete 24-Hour Sprint Experiment Matrix

### A. Reconcile the wire budget before selecting the winning algebra

**[Closed-Form Model]** The 37.6% headline compares conventional 20-byte singleton cells with 28-byte enhanced cells. The existing Carbon plan specifies a 16-byte compact singleton, while the companion Carbon research proposes experimental 12–13-byte packed representations.

For baseline width $`B`$, enhancement every $`k`$-th cell beginning at zero and fixed stream overhead $`H`$,

```math
W(m,k)=H+Bm+8\left\lceil\frac{m}{k}\right\rceil.
```

| Singleton → enhanced width | Original singleton B/diff | Optimized pair B/diff | Modeled saving |
|---|---:|---:|---:|
| 12 → 20 B | 16.24 | 12.07 | 25.7% |
| 13 → 21 B | 17.59 | 12.67 | 28.0% |
| 16 → 24 B | 21.65 | 14.48 | 33.1% |
| 20 → 28 B | 27.06 | 16.90 | 37.6% |

All entries are `[Closed-Form Model]` asymptotic payload estimates. The compact pair combinations remain unverified.

**Critical crossover.** A 28-byte pair cell at the optimized threshold consumes approximately 4.1% more payload than a conventional 12-byte singleton at its original threshold. Comparing different checksum widths can reverse the apparent winner.

**[Simulation]** Applying the integer prototype's finite mean and p95 to 28-byte cells gives 18,012 and 18,900 payload bytes respectively at 1,000 differences. The original 20-byte singleton simulation averages 27,521 bytes.

**[Proposed Experiment]** Report packed wire width, aligned memory width, fixed header, global trailer, independent commitment, retry bytes and transport rounding separately. Reuse the universal row's cubic syndrome when available. Avoid charging the same $`S_3`$ twice. Treat 24-bit checksums and modular counters as experimental profiles requiring their own verification analysis.

### B. Separate mapping optimality, sampler determinism and finite completion tails

**[Closed-Form Model]** The optimal all-pair harmonic coefficient is approximately 1.2004. The saved integer prototype approximates 1.5. Its deterministic cumulative function is

```math
F(i)=\left\lfloor\sqrt{4096(i+1)^3}\right\rfloor.
```

**[Simulation]** At 1,000 differences, the ideal power schedule with $`c=1.20`$ averaged 640.16 pair-capable cells with p95 701. The $`c=1.55`$ schedule averaged 649.26 with p95 676. The integer prototype achieved p95 675.

**[Proposed Experiment]** Optimize the measured completion distribution. Retain the original harmonic law as a mandatory control and separately version each sampler. Freeze endpoint inequalities, maximum index, sentinel handling, draw ordering and resume semantics before publishing vectors. The Carbon sampler and Part 1B express different uniform-word conventions, so distributional agreement alone cannot establish byte compatibility.

### C. Resolve the wire PRF and trust model explicitly

**[Proposed Experiment]** Adopt the following provisional interoperability policy.

| Profile | Item function | Deployment decision |
|---|---|---|
| `PORTABLE_V1` | `SipHash-2-4-128` | Mandatory reference pending the portable challenger evaluation |
| Portable challenger | `Chaskey-12` | Eligible for promotion before freeze following performance and cryptographic review |
| `AES128_V1` | Full AES-CMAC-128 | Explicit bilateral negotiation with hardware acceleration |
| `TRUSTED_FAST` | Versioned `XXH3-128` | Disabled by default, trusted-cluster opt-in only |

Use a common validated skip generator, independently keyed final verification and transcript binding. CPU dispatch must preserve the negotiated algorithm's output. Reserve permanent identifiers only after resolving header flag allocation.

**[Closed-Form Model]** Adding an independent SipHash verifier reduces the modeled AVX-512 AES and Chaskey throughput gains to 9.4% and 6.2% respectively. Zero AES dependency remains a portability advantage. Odd-forcing a 32-bit checksum leaves 31 variable bits. Neither a short additive verifier nor a successful peel establishes unconditional cryptographic completeness.

The maintained-prefix and fresh-session designs also require separate benchmarks. Shared stable epochs support precomputation. Fresh per-session mappings incur reconstruction or separately maintained state. An authenticated snapshot commitment must remain available in either design.

### D. Pin exact sibling-project provenance

**[Measured]** `wirehair` at `98d6c23` supplies the current V3 sparse engine, SplitMix64, GF64 kernels and deferred reduction. The SIMD SipHash implementations and earlier baseline-NEON Karatsuba kernel reside in **`wirehair-v3-pencil` at `54af38b` plus inspected working-tree changes**, abbreviated WH-P.

The existing WH-P SIMD SipHash specialization accepts eight-byte messages and produces 64-bit results. Standard 128-bit output requires the complete additional finalization. Arbitrary 16-byte and 32-byte inputs require further implementation.

The cross-pollination audit additionally identifies `serval` `282127a`, `cheetah-odd-s` `2df601b` and `lynx` `10e89d5`.

**[Proposed Experiment]** Preserve source revision, working-tree delta and differential vectors for each transferred primitive. Confirm GF64 polynomial, basis, serialization and zero-ID conventions against upstream `minisketch` before asserting interoperability.

### E. Six decisive experiments in the first 24 hours

**[Proposed Experiment]** All six rows are prospective acceptance tests. Use pinned single-core execution for CPU comparisons, identical input sets and verifier policies, at least 21 timing observations per configuration, and explicit reporting of p50/p95/p99, cycles/key, cycles/update, peak memory, exact serialized bytes and completion probability.

| Experiment | Exact inputs and ISA | Baseline to beat | Go criterion | Kill / narrow criterion |
|---|---|---|---|---|
| **E1 · Soundness and interoperability** | $`N=4{,}096,10^6`$, $`d\in\{0,1,2,3,4,16,32,256,1000,10000\}`$, 8/16/32 B IDs. Scalar, AVX2, AVX-512, ARM64, WASM | Exact set difference, scalar field oracle, one-shot versus resumed encoding | ≥1,000,000 randomized and adversarial trials, zero silent mismatches, 100% vector agreement, zero hot allocations | Any silent mismatch, divergent stream, invalid commit or unchecked overflow blocks promotion |
| **E2 · Cold and maintained construction** | $`N=10^6,d=1000`$, 8 B IDs, prefixes 512/1,350/2,048. Zen 4/5 AVX-512 and ARM64 NEON | Go online and fixed-prefix RIBLT, C++ `riblet`, historical 294 ms | ≤100 ms cold and ≥5× matched Go cell throughput. Target ≤60 ms, stretch 20–30 ms. Zero warm full-set scans | Above 100 ms or below throughput gate requires redesign. Remove continuation state that fails to repay its traffic |
| **E3 · PRF and skip ablation** | $`N=10^6,d=1000`$, 8/16/32 B keys, 16/32/128/1,350 cells. AVX-512, AVX2, NEON ± Crypto, WASM SIMD128 | Per-skip SipHash counter, one-shot Sip24-128 plus independent verifier | Role B ≥1 cycle/update saved on AVX-512 with ≤1% p95 cell regression. Chaskey ≥10% whole-build gain on two portable targets. AES ≥10% over portable winner | Reject distribution regressions, vector mismatches and PRF swaps missing their whole-build gates |
| **E4 · Distributed pair recovery** | $`N=10^6`$, $`d\in\{2,4,16,32,100,1000,10000\}`$, 8 B IDs. Scalar, VPCLMUL and PMULL. Sweep $`c\in\{1.20,1.35,1.50,1.55,2\}`$ and $`f\in\{0,1/8,1/4,1/2,1\}`$ | Tuned singleton, global $`S_3`$, original harmonic mapping and extensible minisketch | At 1,000 differences, reproduce mean ≤0.66 and p95 ≤700 cells for integer all-pair mode. Require ≥10% fewer actual bytes at matched latency or ≥20% lower p95 latency | Demote all-pair mode if verification, field work or serialization erase the advantage. Retain selective winner |
| **E5 · Algebraic completion and fast PinSketch** | $`N=4{,}096,10^6`$, $`d\in\{2,8,16,32,256,512,1024,4096\}`$, 8 B IDs. AVX-512 VPCLMUL, AVX2 PCLMUL, ARM64 PMULL | Optimized minisketch incl. #100/#101, pure slab RIBLT, BM and dense trace | Global $`S_3`$ saves ≥1 mean cell or ≥35% retries with under 5% build overhead. Capacity-32 solve ≤8 μs and ≥2× faster. Target 10× decode at 1,024 | Remove losing trailer or Packet-0 default. Reject fused polynomial kernel below 15% gain or above 3% complete Half-GCD regression |
| **E6 · Protocol and ecosystem crossover** | $`N=983{,}040,10^6`$, $`d\in\{0,32,960,1000,10000\}`$, 8 B short and 32 B full IDs. AVX-512 and ARM64. RTT 0.5/50/250 ms, bandwidth 1/10/1,000 Mbps. Clustered and dispersed | Extensible minisketch, tuned RIBLT, indexed Negentropy/RBSR and compressed snapshots | Compact profile ≤24 B/diff at $`d\ge1000`$ including retries. ≥20% lower p95 completion or ≥10% fewer bytes at matched one-round latency against best applicable control | Route losing workload classes to their winning fallback. Reject unbounded buffering and automatic retries after policy refusal |

The Astra 100 ms cold-build and 24 B/diff thresholds are initial feasibility gates. The existing Carbon plan's stricter 60 ms and 22.5 B/diff objectives remain additional product targets. Passing a feasibility gate does not establish readiness for release.

## Final Architectural Judgment

**[Closed-Form Model]** Distributed cubic syndromes offer the strongest mathematical improvement because they change the local recovery rule and the critical residual core. Deterministic prefix construction offers the strongest systems opportunity because it removes repeated scheduling and reconstruction work. Eliminating cryptographic per-skip evaluations offers the strongest immediate PRF optimization.

**[Proposed Experiment]** Implement those three opportunities behind a shared verification contract. Preserve conventional singleton peeling, global BCH completion, optimized extensible `minisketch` and indexed range reconciliation as competing controls. Freeze the wire format only after the six experiments establish which combinations improve verified completion under matched workloads.

**The flagship Ocelot research objective is an unknown-difference, prefix-compatible reconciliation engine that approaches fixed-capacity algebraic-cell efficiency while retaining rateless extension, bounded memory and authenticated atomic completion.**

---

---

## Part 1A — Rateless Set Reconciliation Beyond RIBLT

**Principal Coding Theorist & Set-Reconciliation Mathematician — Astra**

**Recommendation:** Build Ocelot around deterministic rateless mapping and algebraically enhanced peeling. Retain conventional singleton peeling as the control. Treat global BCH completion as an optional optimization for small differences. Reject blind matrix inactivation as a general reconciliation decoder.

[Closed-Form Model] The strongest result is a reduction from **1.35299143 to 0.60341920 cells per difference** through jointly optimized mapping and degree-2 recovery. With a modeled 20-byte baseline cell and an additional 8-byte cubic syndrome, this changes asymptotic communication from **27.0598 to 16.8957 bytes per difference**.

[Simulation] A deterministic integer mapping prototype with degree-2 recovery already achieves **0.64329 cells/difference at $`d=1{,}000`$**, with a 95th percentile of 675 cells across 500 trials.

---

## 1. Literature and Citation Survey — 2024–2026

### 1.1. Foundational attribution

[Measured] The original publication is **Lei Yang, Yossi Gilad, and Mohammad Alizadeh**, *Practical Rateless Set Reconciliation*, ACM SIGCOMM 2024, [arXiv:2402.02668](https://arxiv.org/abs/2402.02668), [DOI:10.1145/3651890.3672219](https://doi.org/10.1145/3651890.3672219).

Michael Mitzenmacher and Rasmus Pagh are associated with earlier multi-party IBLT research. The SIGCOMM publication has the authorship above.

[Measured] The original implementation reports a 294 ms construction time for one million identifiers with $`d=1{,}000`$ on one Xeon E5-2697 v4 core, and a separate 10 ms decoding result at $`d=100{,}000`$.

[Simulation] The paper reports approximately 1.35–1.72 coded symbols per difference, peaking around $`d=4`$. Its overhead figure uses 100 simulations per data point.

[Measured] The paper's compressed count occupies 1.05 bytes on average for one million input items encoded into 10,000 symbols. Checksum and count together cost approximately 9 bytes per cell.

**Verdict:** RIBLT remains the mandatory rateless baseline. Its communication multiplier measures coded symbols. Serialization, checksum policy, construction cost and completion latency determine its actual competitiveness.

### 1.2. Verified follow-ups and competing constructions

The following inventory distinguishes explicit citations from independently relevant prior art. Some saved bibliographic extracts are truncated. Missing author lists, publication venues and performance figures are left unidentified where the evidence does not establish them.

| Publication | Contribution and quantitative verdict |
|---|---|
| **Lei Yang**, [*A New Analysis of Rateless IBLTs*](https://leiy.me/rateless-iblt-new-analysis-wip.pdf), August 2024, working note | [Closed-Form Model] Recovers the original density-evolution inequality through intermediate-performance analysis without requiring the original local-tree assumption. Uses a Poisson-distributed symbol count of mean $`\eta d`$. Important theoretical reinforcement, with weaker fixed-prefix guarantees. |
| **Djamal Belazzougui, Gregory Kucherov, Stefan Walzer**, [*Better Space-Time-Robustness Trade-Offs for Set Reconciliation*](https://arxiv.org/abs/2404.09607), ICALP 2024, LIPIcs 297, Article 20 | [Closed-Form Model] Fixed IBLT plus BCH stash of $`r\log_2 U`$ bits. The conventional three-hash threshold is approximately 1.22179. A stash with $`r=\omega(\log D)`$ yields failure probability $`o(1/D)`$ under the stated construction. **Global BCH rescue has direct prior art.** The saved full-text search did not establish an explicit RIBLT citation. |
| **Nils Fleischhacker, Kasper Green Larsen, Maciej Obremski, Mark Simkin**, [*Invertible Bloom Lookup Tables with Less Memory and Randomness*](https://doi.org/10.4230/LIPIcs.ESA.2024.54), ESA 2024, LIPIcs 308, Article 54 | [Closed-Form Model] Space $`O(n+\log(1/\delta)\log\log(1/\delta))`$ with limited-independence hashing. Strong reliability and randomness benchmark. No demonstrated improvement to the rateless prefix constant in the saved evidence. |
| **Tomer Keniagin, Eitan Yaakobi, Ori Rottenstreich**, [*CertainSync: Rateless Set Reconciliation with Certainty*](https://arxiv.org/abs/2504.08314), ACM POMACS 9(2), 2025, [DOI:10.1145/3727110](https://doi.org/10.1145/3727110), [ePrint 2025/623](https://eprint.iacr.org/2025/623) | [Closed-Form Model] Explicit RIBLT citation. Extended-Hamming construction guarantees a decodability profile $`(1,\lceil\log_2 U\rceil+1,2\lceil\log_2 U\rceil+1)`$ through three differences. For a 64-bit universe this is 1, 65 and 129 rows. Excellent worst-case guarantees, expensive for ordinary tiny differences. |
| **Pedro Silva Gomes, Miguel Boaventura Rodrigues, Carlos Baquero**, [*ConflictSync: Bandwidth Efficient Synchronization of Divergent State*](https://arxiv.org/abs/2505.01144), 2025, related [ACM DOI](https://doi.org/10.1145/3806077.3806697) | [Measured] Explicit RIBLT citation. Reports up to 18× lower transfer than traditional state synchronization. Bloom prefiltering saves up to 50% at zero similarity. Pure rateless reconciliation wins above 93% similarity. Strong evidence for workload-dependent protocol selection. |
| **Francisco Lázaro, Čedomir Stefanović**, [*Tree algorithms for set reconciliation*](https://arxiv.org/abs/2509.02373), 2025 | [Closed-Form Model] Explicit RIBLT citation. Recursively partitions until local differences fit a predetermined capacity. A useful competing architecture when interaction is cheap. The saved extract supplies no verified numerical advantage over RIBLT. |
| **Pedro Silva Gomes, Carlos Baquero**, [*Rateless Bloom Filters: Set Reconciliation for Divergent Replicas with Variable-Sized Elements*](https://arxiv.org/abs/2510.27614), 2025 | [Measured] Explicit RIBLT citation. Relevant to variable-size payloads and divergent replicas. No retained numerical result establishes a better fixed-ID peeling threshold. |
| [*CommonSense: Efficient Set Intersection (SetX) Protocol Based on Compressed Sensing*](https://arxiv.org/abs/2510.19725), 2025, ScienceDirect PII S0166531625000549 | [Measured] Explicit RIBLT citation. Compressed-sensing approach to intersection. Different output objective limits direct comparison. Author list and matched reconciliation measurements are absent from the retained extract. |
| **Paul Hofmeier, Emin Karayel**, [*Set Reconciliation*](https://isa-afp.org/entries/Set_Reconciliation.html), Archive of Formal Proofs, December 2025 | [Closed-Form Model] Formal verification of the Minsky–Trachtenberg–Zippel interpolation approach with communication proportional to a difference bound. Valuable correctness reference for algebraic reconstruction. |
| **Qianru Yu, Tianji Yang, Jingfan Meng, Jun Xu**, [*METTLE: Efficient Streaming Erasure Code with Peeling Decodability*](https://arxiv.org/abs/2602.10020), 2026 | [Measured] The retained extended-paper bibliography cites Yang et al. Relevant streaming-peeling precedent. Known source positions make its erasure-decoding problem materially easier than unknown-key reconciliation. |
| [*Scaling the Lightning Network with Practical Set Reconciliation*](https://arxiv.org/abs/2608.15921), 2026 | [Measured] Explicitly cites RIBLT and CertainSync. Useful deployment benchmark for constrained communication and incremental synchronization. The retained excerpt lacks author names and comparative measurements. |
| **Min Wu, Ji Qi, Chengdui Luo, Shudong Lu, Zhengsheng Ye, Zhengyang Wei**, [*IBLTs Measure Before They Decode: Self-Sizing Set Reconciliation for Database Consistency Verification*](https://arxiv.org/abs/2608.26537), 2026, earlier subtitle *Self-Sizing Set Reconciliation from Pre-Peeling Counts* | [Closed-Form Model] Unbiased difference estimation from a quadratic count statistic at **zero additional wire bytes**. Explicit rateless-prefix adapter. Adopt as a candidate batching and fallback estimator, subject to failure-conditioned calibration. |
| **Xu et al.**, [*Toward Optimal Time-Space Tradeoffs for Set Reconciliation*](https://arxiv.org/abs/2609.14442), 2026, XYZ-Sketch | [Measured] Explicit RIBLT comparison. With parameters $`(k,\ell)=(2,6)`$, normalized communication falls from 1.411 to 1.079 across $`d=10^2`$–$`10^6`$. At $`10^5`$ differences, reports 57.4% less communication than spatially coupled IBLT. At $`10^6`$, reports 52.5 ns/update and 1.01 μs/difference decoding. **Closest algebraic-cell competitor.** |
| **Jonas Klausen, Rasmus Pagh, Stefan Walzer**, [*Stuffed IBLTs: Optimal Linear Multiset Sketches*](https://arxiv.org/abs/2609.17487), 2026 | [Closed-Form Model] Explicit RIBLT citation. For suitable large universes, approaches $`1+\epsilon`$ times information-theoretic space, with constant update time, $`O(n)`$ decoding and $`n^{-c}`$ failure. Combines spatial coupling, purity heuristics and backyarding. Fixed capacity and hidden parameter dependence remain important implementation constraints. |
| [*Linear Set Reconciliation with $`O(d)`$ Additive Redundancy*](https://arxiv.org/abs/2611.11409), 2026 | [Closed-Form Model] Explicit RIBLT citation. Targets additive linear redundancy, a stronger asymptotic bit-space objective than constant multiplicative overhead. The retained evidence lacks the author list and sufficient theorem details for a practical comparison. |

### 1.3. Additional leads, patents and formal registries

[Measured] The saved searches also identify the following preprints. The retained excerpts establish their titles or identifiers, but do not establish their complete metadata, direct citation relationships or quantitative results.

- [*Decoding Failure Biases IBLT Count Measurements: A Gaussian-Selection Law at the Peeling Threshold*](https://arxiv.org/abs/2610.21418).
- [*Random-Sign IBLTs: Calibration-Free Self-Sizing After Decoding Failure*](https://arxiv.org/abs/2610.41211).

Their implications for Ocelot concern conditioning on failed decoding. A cardinality estimator calibrated on unselected sketches may behave differently precisely when fallback is needed.

[Measured] **Matillion Ltd**, *Database synchronization with rateless invertible bloom lookup tables*, [US20260228237A1](https://patents.google.com/patent/US20260228237A1/en), application US19/042,078. Priority and filing date January 31, 2025. Published August 6, 2026. The assignment record names Shane Paul Darren Booth, John Adams and Robert John Appleyard.

**Verdict:** Review the published claims before committing to database synchronization workflows. The application establishes neither a superior mathematical threshold nor a granted exclusion right.

[Measured] The Palomar registry documentation was accessible. Its saved API queries for `IBLT`, `reconciliation` and `PinSketch` were inaccessible. **No positive registry finding can be substantiated.** The AFP entry above is independently verified.

### 1.4. Novelty boundary for Ocelot

The literature already contains rateless IBLTs, deterministic listing guarantees, BCH backup sketches, spatially coupled IBLTs, self-sizing estimators and multi-key algebraic cells.

[Proposed Experiment] Ocelot's defensible research opportunity is their specific combination into a prefix-compatible, unknown-difference stream with deterministic integer mapping, selective algebraic recovery, bounded decoding work and matched end-to-end wire benchmarks.

---

## 2. Breaking RIBLT's Overhead Through Mapping Design

### 2.1. Exact mapping law

[Closed-Form Model] Let $`d=|A\triangle B|`$, $`m`$ denote received cells and $`\eta=m/d`$. Each difference key independently participates in cell $`i`$ with probability

```math
p_i=\rho(i)=\frac{1}{1+\alpha i},
\qquad i=0,1,\ldots
```

[Closed-Form Model] The conventional choice is $`\alpha=1/2`$, giving

```math
p_i=\frac{2}{i+2},
\qquad p_0=1.
```

[Closed-Form Model] The induced residual degree distribution of cell $`i`$ is binomial. The degree distribution of a uniformly selected prefix cell is the mixture

```math
\Pr(K=k)
=
\frac1m\sum_{i=0}^{m-1}
\binom dk p_i^k(1-p_i)^{d-k}.
```

[Closed-Form Model] Expected updates per input element are

```math
\sum_{i=0}^{m-1}p_i
=
2(H_{m+1}-1)
=
2\log m+O(1).
```

[Closed-Form Model] At $`m=1{,}350`$, this is 13.572372 updates per key. At $`m=135{,}000`$, it is 22.780514.

The exact skip distribution telescopes. Given a hit at index $`i`$, let $`J`$ denote the next hit.

[Closed-Form Model]

```math
\Pr(J>j\mid i)
=
\prod_{k=i+1}^{j}(1-p_k)
=
\frac{(i+1)(i+2)}{(j+1)(j+2)}.
```

[Closed-Form Model] For a continuous uniform variate $`U`$, inversion gives

```math
J=
\left\lceil
\sqrt{\frac14+\frac{(i+1)(i+2)}{1-U}}
-\frac32
\right\rceil .
```

[Measured] The retained Go implementation uses an approximate square-root skip and multiplicative PRNG. Its floating-point mapping should be benchmarked separately from the ideal independent-edge model.

### 2.2. Why singleton peeling stalls

[Closed-Form Model] Write $`c=1/\alpha`$, so that $`p_i\sim c/i`$. Let $`q`$ be the unresolved edge-message probability. A neighboring check releases a key when all its other participating keys have disappeared.

The density-evolution recursion is

```math
q_{\text{next}}
\simeq
\exp\left[
-\sum_{i=0}^{m-1}p_i(1-qp_i)^{d-1}
\right].
```

[Closed-Form Model] Taking $`m=\eta d`$ and passing to the scaling limit yields

```math
q_{\text{next}}=
\exp\left[-cE_1\left(\frac{cq}{\eta}\right)\right],
\qquad
E_1(z)=\int_z^\infty\frac{e^{-u}}u\,du.
```

[Closed-Form Model] Successful macroscopic peeling requires $`q_{\text{next}}\lt q`$ throughout $`0\lt q\le1`$. At the critical tangency, with $`z=cq/\eta`$,

```math
q=e^{-cE_1(z)},
\qquad
ce^{-z}=1,
\qquad
\eta_{\mathrm{crit}}=\frac{cq}{z}.
```

[Closed-Form Model] For $`c=2`$, the saved numerical root check gives

```math
z=\log 2=0.69314718,
\qquad
q_*=0.46891110,
\qquad
\boxed{\eta_{\mathrm{crit}}=1.35299143}.
```

The obstruction is a macroscopic residual core. Just below threshold, asking an algebraic backup to recover a handful of keys usually cannot remove it.

### 2.3. Optimizing the harmonic coefficient

[Closed-Form Model] Minimizing the tangency overhead over $`c`$ gives

```math
E_1(z)=e^{-z},
\qquad
c=e^z,
\qquad
q_*=e^{-1}.
```

[Closed-Form Model] The saved numerical solution is

```math
z=0.43481820,
\quad c=1.54468222,
\quad \alpha=0.64738235,
\quad
\boxed{\eta_{\min}=1.30688372}.
```

[Closed-Form Model] The gain relative to conventional RIBLT is approximately **3.41% fewer cells**. Mapping optimization alone has limited upside.

| Harmonic tail coefficient $`c`$ | Singleton threshold [Closed-Form Model] | All-cell pair threshold [Closed-Form Model] |
|---:|---:|---:|
| 1.20 | 1.38455604 | 0.60341928 |
| 1.50 | 1.30763857 | 0.62736163 |
| 1.55 | 1.30689371 | 0.63387006 |
| 2.00 | 1.35299143 | 0.70323028 |

### 2.4. The hard floor and its precise scope

[Closed-Form Model] The **unconditional counting bound** for pure singleton peeling is $`m\ge d`$. Every successful pivot consumes a distinct check and reveals at most one key.

[Closed-Form Model] A stronger **uniform density-evolution floor** applies to independent Bernoulli row schedules fixed in advance, including nonmonotone and piecewise schedules. It is precisely 1.30688372 under the Poisson scaling model.

To see why, evaluate the peeling inequality at $`q=e^{-1}`$. For uniform success over sufficiently large difference scales, the following quantity must exceed unity:

[Closed-Form Model]

```math
G(d)=\sum_{i<\eta d}p_i e^{-dp_i/e}>1.
```

[Closed-Form Model] Integrate over logarithmic difference scales. The contribution of a row entering at $`d=i/\eta`$ is bounded by

```math
\int_{i/\eta}^{\infty}
p_i e^{-dp_i/e}\frac{dd}{d}
=
p_i E_1\left(\frac{ip_i}{e\eta}\right)
\le
\frac{e\eta}{i}\max_{z>0}zE_1(z).
```

[Closed-Form Model] Summing over rows and comparing coefficients of the growing logarithmic interval gives

```math
1\le e\eta\max_{z>0}zE_1(z).
```

[Closed-Form Model] The maximizer satisfies $`E_1(z)=e^{-z}`$. Therefore

```math
\boxed{
\eta\ge
\frac{1}{e\max_{z>0}zE_1(z)}
=1.30688372
}.
```

The tuned harmonic schedule attains this limiting bound within the model.

**Scope matters.** This is a uniform asymptotic density-evolution result. It does not establish an unrestricted impossibility theorem for correlated columns, spatial coupling, feedback-adaptive transmission, finite workload intervals or alternative check structures.

[Closed-Form Model] A separate tiny-difference obstruction illustrates the distinction. With a mandatory universal first row and independent subsequent Bernoulli rows, $`d=2`$ requires a distinguishing row. Its per-row probability $`2p(1-p)`$ is at most $`1/2`$. Consequently $`\mathbb E[m]/d\ge1.5`$ for this case.

### 2.5. Finite-size evidence

[Simulation] The saved Python experiments generate ideal mapping graphs, incrementally append checks and exhaust the peeling queue after each arrival. The global rescue columns record the earliest prefix whose unresolved support is within the specified capacity. These experiments assume perfect degree recognition and recovery.

[Simulation] All entries below are mean cells per difference. The shift uses $`p_0=1`$ and $`p_i=2/(i+4)`$ for subsequent rows. The selective columns enhance every fourth or second cell, beginning at cell zero.

| $`d`$ | Trials | Original | Shifted | Global $`t=8`$ | Every fourth | Every second | All pairs |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 100 | 1.00000 | 1.00000 | 1.00000 | 1.00000 | 1.00000 | 1.00000 |
| 2 | 20,000 | 1.60850 | 1.67453 | 0.50000 | 0.50000 | 0.50000 | 0.50000 |
| 3 | 15,000 | 1.73764 | 1.79298 | 0.33333 | 1.24827 | 1.05336 | 0.81600 |
| 4 | 15,000 | 1.77433 | 1.81400 | 0.25000 | 1.37327 | 1.07333 | 0.80530 |
| 8 | 10,000 | 1.74784 | 1.73687 | 0.12500 | 1.39311 | 1.13329 | 0.85920 |
| 16 | 5,000 | 1.66561 | 1.62359 | 1.46536 | 1.33708 | 1.10186 | 0.83966 |
| 32 | 3,000 | 1.57196 | 1.52255 | 1.53723 | 1.26566 | 1.05428 | 0.80636 |
| 64 | 2,000 | 1.49191 | 1.46677 | 1.48633 | 1.20041 | 1.00358 | 0.77373 |
| 100 | 1,500 | 1.45632 | 1.43253 | 1.45571 | 1.17088 | 0.97688 | 0.75873 |
| 256 | 600 | 1.40849 | 1.40126 | 1.40849 | 1.12923 | 0.94261 | 0.73369 |
| 1,000 | 250 | 1.37604 | 1.37307 | 1.37604 | 1.10018 | 0.91723 | 0.71500 |
| 10,000 | 30 | 1.35544 | — | 1.35544 | 1.08265 | 0.90149 | 0.70682 |
| 100,000 | 5 | 1.35284 | — | 1.35284 | 1.07722 | 0.90074 | 0.70456 |

[Simulation] At $`d=1{,}000`$, the original, quarter-enhanced, half-enhanced and fully enhanced schedules have respective 95th-percentile prefix lengths of **1,427, 1,144, 959 and 747 cells**.

[Simulation] The largest difference size has only five trials. It supports threshold convergence checks but is insufficient for reliable tail estimates.

### 2.6. Exact small-difference recurrence and prefix optimization

[Closed-Form Model] Define a stopping set as a nonempty subset whose intersection with every received row avoids sizes $`1,\dots,t`$, where $`t`$ is the cell recovery capacity.

The union of stopping sets is itself a stopping set. Inclusion-exclusion over strictly increasing chains of stopping sets therefore computes the failure probability exactly.

[Closed-Form Model] For a chain adding blocks of sizes $`r_j`$ after cumulative sizes $`a_j`$, its single-row compatibility probability is

```math
P_i=
1-\sum_j(1-p_i)^{a_j}
\sum_{h=1}^{\min(t,r_j)}
\binom{r_j}{h}p_i^h(1-p_i)^{r_j-h}.
```

[Closed-Form Model] Multiply these probabilities across independent rows, weight by the signed chain multiplicities and sum the prefix failure probabilities to obtain expected stopping time.

The saved corrected recurrence gives the following truncated expectations.

| $`d`$ | Singleton [Closed-Form Model] | Pair [Closed-Form Model] |
|---:|---:|---:|
| 2 | 1.60451673 | 0.50000000 |
| 3 | 1.73055350 | 0.81785576 |
| 4 | 1.76723130 | 0.80589130 |
| 5 | 1.77516512 | 0.84903905 |
| 6 | 1.77160894 | 0.85296397 |
| 7 | 1.76304514 | 0.86120831 |
| 8 | 1.75230797 | 0.86191980 |

[Closed-Form Model] The recurrence truncates after 512 rows, yielding lower bounds. At $`d=4`$, the remaining singleton failure probability is approximately $`1.47\times10^{-8}`$. The independently summed $`d=2`$ expected ratio is approximately 1.604516935.

[Closed-Form Model] The small-difference maximum near 1.775 exceeds the original paper's reported simulation peak of 1.72. A finite Monte Carlo peak should not be interpreted as an exact upper bound.

[Closed-Form Model] Coordinate optimization of the first twelve nonuniversal probabilities for $`d=4`$, retaining the original tail, produced:

| Capacity | Optimized probabilities, in thousandths | Original | Optimized |
|---|---|---:|---:|
| Singleton | 376, 376, 376, 373, 369, 365, 361, 358, 356, 357, 360, 367 | 1.76723130 | 1.59601369 |
| Pair | 477, 451, 441, 434, 428, 423, 418, 414, 410, 407, 406, 409 | 0.80589130 | 0.74697913 |

**Verdict:** A deliberately shaped initial prefix is worthwhile. These solutions optimize a single difference size and cannot establish a universal finite-range optimum.

### 2.7. Telescoping power schedules, piecewise designs and solitons

[Closed-Form Model] A convenient alternative family is

```math
p_i=1-\left(\frac{i}{i+1}\right)^c,
\qquad p_0=1.
```

Its exact survival law telescopes and its asymptotic coefficient is $`c`$. This family shares the harmonic density-evolution limit while changing early-row behavior.

[Simulation] Saved means for the power family, including a dyadic construction examined below:

| $`d`$ | $`c=1.55`$ singleton | $`c=1.20`$ singleton | $`c=1.55`$ pairs | $`c=1.20`$ pairs | Dyadic singleton | Dyadic pairs |
|---:|---:|---:|---:|---:|---:|---:|
| 4 | 1.83235 | 1.99358 | 0.80820 | 0.78915 | 1.96493 | 0.80658 |
| 16 | 1.76177 | 2.09275 | 0.82698 | 0.88077 | 1.67521 | 0.76196 |
| 64 | 1.54603 | 1.91011 | 0.73439 | 0.80478 | 1.53669 | 0.73783 |
| 256 | 1.38998 | 1.70551 | 0.67451 | 0.72577 | 1.52368 | 0.74187 |
| 1,000 | 1.33987 | 1.52844 | 0.64926 | 0.64016 | 1.52494 | 0.74406 |
| 4,096 | 1.31827 | 1.46159 | 0.63771 | 0.62193 | 1.51889 | 0.74220 |
| 10,000 | 1.31218 | 1.41778 | 0.63691 | 0.61069 | — | — |

[Simulation] At $`d=1{,}000`$, the $`c=1.20`$ pair schedule has mean 640.16 cells and a 95th percentile of 701. The $`c=1.55`$ alternative has mean 649.26 and a 95th percentile of 676. Optimizing the asymptotic mean can worsen finite-size completion tails.

[Closed-Form Model] The ideal soliton distribution for known difference size would prescribe

```math
\Omega_1=\frac1d,
\qquad
\Omega_k=\frac{1}{k(k-1)},
\quad 2\le k\le d.
```

Its LT-code construction requires sampling directly from the unknown difference support. An encoder hashing its entire local set cannot generally impose that exact residual degree distribution. Independent participation produces a mixed-binomial distribution instead.

[Proposed Experiment] Optimize a finite initial prefix against a log-spaced workload over $`1\le d\le10^5`$, followed by a telescoping power tail. Compare against truncated-soliton-inspired mixtures and smoothly varying coefficients. No saved simulation establishes a numerical gain for a truncated soliton or a globally optimized multi-regime schedule.

---

## 3. Spatial Coupling, Ribbon and Banded Rateless Constructions

### 3.1. What the existing theorems establish

[Closed-Form Model] **Martin Dietzfelbinger and Stefan Walzer**, [*Efficient Gauss Elimination for Near-Quadratic Matrices with One Short Random Block per Row, with Applications*](https://arxiv.org/abs/1907.04750), ESA 2019, analyze random Boolean matrices with

```math
n(1-\epsilon)\times n
```

dimensions and a random contiguous block per row of sufficient width

```math
w=O\left(\frac{\log n}{\epsilon}\right).
```

Their argument exploits highly structured Gaussian elimination and known matrix rows.

[Closed-Form Model] **Stefan Walzer**, [*Peeling Close to the Orientability Threshold: Spatial Coupling in Hashing-Based Data Structures*](https://arxiv.org/abs/2001.10500), SODA 2021, establishes threshold saturation for suitable coupled hypergraphs with $`k\ge2`$, $`\ell\ge1`$, excluding $`(k,\ell)=(2,1)`$.

Related retrieval constructions include:

- [*Ribbon filter: practically smaller than Bloom and Xor*](https://arxiv.org/abs/2103.02515).
- [*Fast Succinct Retrieval and Approximate Membership using Ribbon*](https://arxiv.org/abs/2109.01892), SEA 2022.
- [*Brief Announcement: Parallel Construction of Bumped Ribbon Retrieval*](https://arxiv.org/abs/2411.12365), 2024.

These provide important implementation ideas for locality, bumping and structured linear systems.

### 3.2. Why ordinary Ribbon cannot directly become rateless

A fixed Ribbon construction hashes a known key to a start location in its allocated matrix. Increasing the matrix extent changes the distribution of start locations.

[Closed-Form Model] For fixed width $`w`$, a uniform start position in a matrix of width $`m`$ has probability

```math
\Pr(S_m=s)=\frac{1}{m-w+1}.
```

If every emitted coefficient must remain unchanged after extending the stream, the old starting-position mass cannot simultaneously become uniform over the enlarged matrix while preserving a single immutable band per key.

[Closed-Form Model] More fundamentally, a key assigned a single finite band almost surely has a finite final participation index. For independently assigned bands, choose a fixed prefix containing complete bands for a positive fraction of keys. As $`d\to\infty`$, that prefix contains arbitrarily many such keys inside a fixed number of checks. Singleton recovery of all of them becomes impossible.

Consequently, an indefinitely scalable rateless construction needs repeated participation, multiple bands, adaptive remapping or additional algebraic recovery.

[Closed-Form Model] The width theorem also has a genuine scale dependency. In the original unconditioned random-bit block ensemble, a row is entirely zero with probability $`2^{-w}`$. Avoiding even this failure mechanism with high probability over $`\Theta(d)`$ rows requires $`d2^{-w}\to0`$.

This lower-bound argument concerns the unconditioned ensemble. Ribbon variants forcing pivots or bumping troublesome rows change that argument.

**Verdict:** Unknown $`d`$ does not prohibit banded rateless coding. It invalidates the direct transfer of fixed-matrix guarantees. Width can follow layer scale or an explicit supported maximum, while repeated participation restores extensibility.

### 3.3. Dyadic layers

[Closed-Form Model] Define layers of widths $`2,4,8,\dots`$. Each key participates in exactly one random bucket per layer, plus the universal initial cell.

The last bucket of every completed layer is derivable by subtracting the remaining buckets from the universal aggregate.

[Closed-Form Model] Through layer $`L`$, total transmitted cells and key updates are

```math
M_L=1+\sum_{j=1}^{L}(2^j-1)
=2^{L+1}-1-L,
\qquad
W_L=L+1.
```

This provides simple integer indexing, predictable construction work and natural streaming layers.

[Simulation] The saved dyadic experiment credits the redundant final buckets. At $`d=100{,}000`$, it averages 1.53642 singleton cells/difference and 0.76669 pair cells/difference over four trials.

[Simulation] At $`d=1{,}000`$, the dyadic singleton and pair means are 1.52494 and 0.74406. Corresponding $`c=1.55`$ power-schedule results are 1.33987 and 0.64926.

[Closed-Form Model] Independent full-layer restarts are more expensive. If a successful layer needs at least $`ad`$ cells and widths double, its selected width can approach $`2ad`$. Including discarded earlier layers can approach $`4ad`$ cumulative communication.

**Verdict:** Retain the jointly peeled dyadic scheme as a low-complexity CPU baseline. Reject it as the principal bandwidth design. Reject independent full-layer restarts.

### 3.4. Geometric spatial coupling along the stream

[Proposed Experiment] Partition the stream into immutable domains

```math
I_j=[b^j,b^{j+1}),
\qquad b>1.
```

Hash each key to a normalized spatial coordinate. Within each domain, generate a small number of neighboring incidences around that coordinate, with independent perturbations between layers. Retain old checks during extension.

[Closed-Form Model] With fixed incidences per domain, cumulative mapping work is $`O(N\log_b m)`$ for an input set of size $`N`$. Received-cell storage is $`O(m)`$. Explicitly storing every incidence adds $`O(d\log_b m)`$ residual-edge storage.

[Closed-Form Model] Replacing sparse incidence by dense random bands of width $`w_j`$ increases direct mapped-bit work to approximately $`N\sum_j w_j/2`$. If $`w_j=\Theta(j/\epsilon)`$, the resulting growth is $`O(N\log_b^2(m)/\epsilon)`$.

Spatial coupling can initiate a peeling wave at terminated boundaries. A growing prefix changes the available boundary, density profile and effective termination overhead. The fixed-length saturation theorem alone does not establish that the wave survives every prefix.

| Construction | Communication verdict | CPU and memory verdict | Decision |
|---|---|---|---|
| Fixed Ribbon/BuRR | Requires a defined matrix extent | Efficient known-row elimination | Reject as direct decoder |
| Dyadic repeated hashing | [Simulation] Approximately 1.52–1.54 singleton cells/difference at larger tested scales | Predictable layer work and simple indexing | Keep control |
| Independent geometric restarts | [Closed-Form Model] Up to approximately $`4ad`$ cumulative cells | Repeated construction and discarded state | Reject |
| Sparse geometric coupling | [Proposed Experiment] Threshold remains unverified | Linear cell storage, logarithmic update count | Research branch |
| Dense multiscale bands | [Closed-Form Model] No established rateless bandwidth advantage | Potential quadratic-logarithmic cumulative mapping work | Defer |
| Algebraic power schedule | [Simulation] 0.64329 cells/difference at $`d=1{,}000`$ with integer mapping | Field arithmetic and incremental peeling | Adopt primary experiment |

---

## 4. Algebraic Escape from Residual Cores

### 4.1. Why Wirehair and RaptorQ inactivation cannot directly solve an IBLT core

An erasure decoder receives equations

```math
Y=AX
```

where the coefficient matrix $`A`$ is reconstructible from known source positions, packet indices and coding seeds. Gaussian elimination can therefore select pivots, compute rank and solve for missing payloads.

An IBLT residual instead satisfies

```math
Y_i=\bigoplus_{x\in D}h_i(x)x,
```

where $`D`$ itself is unknown.

The formal matrix

```math
A_{ij}=h_i(x_j)
```

depends on the unknown key values. Neither the active column identities nor their incidence patterns are available before recovery.

[Closed-Form Model] Even a residual containing two keys with identical observed incidence columns supplies only their XOR $`s=x+y`$ through the corresponding payload equations. For nonzero $`s`$, there are $`2^{63}`$ unordered distinct candidate pairs over a 64-bit domain before applying other constraints.

Checksums supply additional nonlinear information, but ordinary binary elimination cannot manufacture the missing incidence matrix from that information.

One can introduce a universe-sized indicator vector and write a known sparse-recovery system instead. Its unknowns are now key-presence indicators.

[Closed-Form Model] A 64-bit key universe gives $`2^{64}`$ possible columns. Recovering a sparse indicator vector from comparatively few measurements becomes a sparse identification problem.

**Verdict:** Reuse Wirehair's work queues, peeling infrastructure, incidence bookkeeping and testing methodology. Directly transplanting its dense inactivation solver does not resolve unknown-key identification.

### 4.2. Rescue A — Global BCH odd-power syndromes

[Closed-Form Model] Represent identifiers in $`F=\mathrm{GF}(2^{64})`$ and transmit

```math
S_{2j+1}=\sum_{x\in D}x^{2j+1},
\qquad 0\le j<t.
```

Characteristic two automatically cancels common elements and erases insertion/deletion signs in the field aggregates.

[Closed-Form Model] The fundamental Frobenius identity is

```math
S_{2j}=S_j^2.
```

In particular,

```math
\boxed{S_2=S_1^2}.
```

**A second-power accumulator contributes zero independent information.** Use odd powers.

[Closed-Form Model] Recover the complete syndrome sequence through $`S_{2t}`$ by repeated squaring. Remove all already peeled keys from the syndromes. When the remaining distinct nonzero support satisfies $`r\le t`$, the residual sequence has locator polynomial

```math
\Lambda(z)=\prod_{x\in D_{\mathrm{res}}}(1+xz).
```

The sequence obeys a linear recurrence of order $`r`$. Berlekamp–Massey recovers that recurrence, followed by finite-field factorization and root extraction.

[Closed-Form Model] Uniqueness follows directly. If two distinct candidate supports of size at most $`t`$ produce identical syndromes, their symmetric difference of size $`s\le2t`$ has zero power sums through degree $`s`$. The associated Vandermonde system is nonsingular for distinct nonzero keys. This contradicts the all-ones coefficient vector.

Zero requires explicit treatment because positive powers of zero vanish. Reserve zero, encode its presence separately, or otherwise provide a distinguishable zero-key representation.

#### Wire and computation

[Closed-Form Model] A standalone header costs $`8t`$ bytes. Whenever universal cell zero already carries $`S_1`$, incremental cost falls to $`8(t-1)`$ bytes.

| Capacity $`t`$ | Standalone [Closed-Form Model] | Reusing $`S_1`$ [Closed-Form Model] |
|---:|---:|---:|
| 2 | 16 B | 8 B |
| 3 | 24 B | 16 B |
| 4 | 32 B | 24 B |
| 8 | 64 B | 56 B |
| 16 | 128 B | 120 B |

[Closed-Form Model] Direct syndrome construction costs $`O(Nt)`$ field arithmetic. Conventional Berlekamp–Massey costs $`O(t^2)`$ field operations, with root finding additional.

[Simulation] The oracle residual experiment gives the following original-schedule stopping ratios. Header bytes are excluded.

| $`d`$ | No rescue | $`t=2`$ | $`t=3`$ | $`t=4`$ | $`t=8`$ |
|---:|---:|---:|---:|---:|---:|
| 3 | 1.73764 | 1.30140 | 0.33333 | 0.33333 | 0.33333 |
| 4 | 1.77433 | 1.52560 | 1.16560 | 0.25000 | 0.25000 |
| 8 | 1.74784 | 1.67045 | 1.58881 | 1.48960 | 0.12500 |
| 16 | 1.66561 | 1.64539 | 1.62524 | 1.60229 | 1.46536 |
| 32 | 1.57196 | 1.56690 | 1.56115 | 1.55693 | 1.53723 |
| 64 | 1.49191 | 1.48963 | 1.48918 | 1.48807 | 1.48633 |
| 100 | 1.45632 | 1.45629 | 1.45629 | 1.45629 | 1.45571 |
| 256 | 1.40849 | 1.40849 | 1.40849 | 1.40849 | 1.40849 |
| 1,000 | 1.37604 | 1.37604 | 1.37604 | 1.37604 | 1.37604 |

[Simulation] Across 250 trials at $`d=1{,}000`$, global rescue through eight residual keys never shortened the stream.

[Closed-Form Model] At $`d=16`$, the simulated mean saving for capacity eight corresponds to approximately 3.204 cells, worth 64.08 bytes at 20 bytes/cell. Reusing the first syndrome costs 56 bytes, leaving approximately 8.08 bytes before extra arithmetic and framing.

[Closed-Form Model] At $`d=32`$, the same calculation saves approximately 22.23 bytes against a 56-byte incremental header. The approach loses bandwidth.

**Verdict:** The global stash is interesting for small differences, exceptional residuals and avoiding a transmission round. It does not materially shift the large-difference peeling threshold.

### 4.3. Rescue B — Degree-2 algebraic cells

Maintain a signed integer count, key XOR and cubic XOR within each enhanced cell.

[Closed-Form Model]

```math
C=\sum_j\sigma_j,
\qquad
s_1=\sum_j x_j,
\qquad
s_3=\sum_j x_j^3,
\qquad \sigma_j\in\{-1,+1\}.
```

Retain an independent checksum for probabilistic validation where required.

For distinct residual keys $`x,y`$, define $`a=s_1=x+y`$ and $`b=s_3=x^3+y^3`$.

[Closed-Form Model] Expanding the cube in characteristic two gives

```math
a^3=x^3+y^3+xy(x+y).
```

Therefore

```math
xy=\frac{b+a^3}{a},
\qquad
z^2+az+\frac{b+a^3}{a}=0.
```

[Closed-Form Model] Since $`x\ne y`$, $`a\ne0`$. Substitute $`z=au`$ to obtain the Artin–Schreier equation

```math
u^2+u=h,
\qquad
h=1+\frac{b}{a^3}.
```

#### The even-extension half-trace trap

[Closed-Form Model] The equation is solvable exactly when

```math
\mathrm{Tr}_{F/\mathbb F_2}(h)
=
\sum_{j=0}^{63}h^{2^j}
=0.
```

The familiar odd-extension half-trace formula cannot be used unchanged in an even-degree extension.

[Closed-Form Model] The binary-linear map $`L(u)=u^2+u`$ has kernel $`\{0,1\}`$, rank 63 and image equal to the trace-zero subspace. Precompute a linear right inverse $`R`$ on that image.

```math
u=R(h),
\qquad x=au,
\qquad y=x+a.
```

[Closed-Form Model] Alternatively, select $`\delta`$ with absolute trace one. A generalized half-trace solution follows from

```math
R(h)=
\sum_{i=1}^{63}
\delta^{2^i}
\left(\sum_{j=0}^{i-1}h^{2^j}\right).
```

For trace-zero $`h`$, direct squaring and telescoping give $`R(h)^2+R(h)=h`$.

[Closed-Form Model] With fixed field width, inversion and the precomputed binary-linear solve are $`O(1)`$ in the difference size. A straightforward right-inverse representation requires at most 64 machine words, or 512 bytes.

[Simulation] The saved Python implementation used the polynomial

```math
P(X)=X^{64}+X^4+X^3+X+1.
```

[Simulation] It confirmed rank 63, verified 2,048 randomly generated pair reconstructions including a zero-containing pair, and obtained the required irreducibility checks $`X^{2^{64}}\bmod P=X`$ and $`\gcd(P,X^{2^{32}}-X)=1`$.

#### Signed reconciliation

[Closed-Form Model] The same algebra recovers the unordered support for every sign pattern.

| Residual contents | Signed count | Field solution | Direction recovery |
|---|---:|---|---|
| $`(+x,+y)`$ | $`+2`$ | $`\{x,y\}`$ | Both remote-only |
| $`(-x,-y)`$ | $`-2`$ | $`\{x,y\}`$ | Both local-only |
| $`(+x,-y)`$ | $`0`$ | $`\{x,y\}`$ | Test local membership |
| $`(-x,+y)`$ | $`0`$ | $`\{x,y\}`$ | Test local membership |

The field erases signs, so mixed-pair orientation requires local membership or equivalent side information. The signed count alone cannot orient those roots.

**Critical decoder rule:** A zero signed count does not indicate an empty cell. Likewise, an apparent pair may be a higher-support collision.

Validate candidate roots against cell membership, signed count, independent checksums and residual consistency. If a candidate fails, preserve the undecoded cell and continue receiving symbols. Require an independent final reconciliation digest where silent errors are unacceptable.

### 4.4. Moving the obstruction from the 2-core to the 3-core

[Closed-Form Model] Singleton peeling stops at a residual hypergraph whose nonempty cells have minimum degree two. Perfect pair recovery continues until every nonempty cell has degree at least three.

For a fraction $`f`$ of enhanced cells distributed uniformly through the stream, a key is released when the row contains no other unresolved key, or when an enhanced row contains exactly one other unresolved key.

[Closed-Form Model] For Poisson mean $`\lambda`$, release probability is

```math
P_f(\lambda)=e^{-\lambda}(1+f\lambda).
```

[Closed-Form Model] Integrating along the harmonic stream gives the modified density evolution

```math
q_{\mathrm{next}}
=
\exp[-cH_f(z)],
\qquad
H_f(z)=E_1(z)+fe^{-z},
\qquad
z=\frac{cq}{\eta}.
```

[Closed-Form Model] Critical tangency satisfies

```math
c(1+fz)e^{-z}=1,
\qquad
q=e^{-cH_f(z)},
\qquad
\eta=\frac{cq}{z}.
```

[Closed-Form Model] Jointly optimizing the tail coefficient gives

```math
H_f(z)=(1+fz)e^{-z},
\qquad
c=\frac{e^z}{1+fz},
\qquad
q=e^{-1}.
```

The saved numerical threshold checks are decisive.

| Enhanced fraction | Conventional $`c=2`$ threshold [Closed-Form Model] | Optimized $`c`$ [Closed-Form Model] | Optimized threshold [Closed-Form Model] |
|---:|---:|---:|---:|
| 0 | 1.35299143 | 1.54468222 | 1.30688372 |
| 1/8 | 1.20064563 | 1.53545041 | 1.15740554 |
| 1/4 | 1.07773938 | 1.50904397 | 1.03268691 |
| 1/2 | 0.89910277 | 1.42006674 | 0.84099875 |
| 3/4 | 0.78224190 | 1.31014652 | 0.70416679 |
| 1 | 0.70323028 | 1.20039662 | **0.60341920** |

[Closed-Form Model] Full pair recovery has a counting floor of $`m/d\ge1/2`$. The optimized threshold is approximately 20.68% above that floor.

#### Independent fixed-IBLT cross-check

[Closed-Form Model] For a regular fixed table with $`k`$ hashes per key, let $`Q_f(\lambda)=1-P_f(\lambda)`$. Its critical ratio is

```math
\eta_{\mathrm{fixed}}
=
\max_{\lambda>0}
\frac{kQ_f(\lambda)^{k-1}}{\lambda}.
```

| Hashes | Recovery capacity | Threshold [Closed-Form Model] |
|---:|---:|---:|
| 3 | Singleton | 1.22179313 |
| 4 | Singleton | 1.29486742 |
| 3 | Pair | 0.64398552 |
| 4 | Pair | 0.74982949 |
| 2 | Pair | **0.59685122** |

[Simulation] Independent Python fixed-table checks used $`d=5{,}000`$ and 100 trials at each operating point.

| Hashes, capacity | Below threshold | Near threshold | Above threshold |
|---|---:|---:|---:|
| 3, singleton | 0/100 at 5,926 | 26/100 at 6,109 | 100/100 at 6,293 |
| 3, pair | 0/100 at 3,124 | 30/100 at 3,220 | 100/100 at 3,317 |
| 2, pair | 0/100 at 2,895 | 26/100 at 2,985 | 100/100 at 3,074 |

[Closed-Form Model] The optimized rateless pair threshold of 0.60341920 is approximately 1.10% above the fixed two-hash pair threshold of 0.59685122. This is the most promising mathematical result for Ocelot.

### 4.5. Exact byte economics

[Closed-Form Model] Let $`B`$ denote the serialized baseline cell size, including the existing verification fields. Enhancing every $`k`$-th row, beginning with cell zero, costs exactly

```math
W_{\mathrm{selective}}(m,k)
=
Bm+8\left\lceil\frac{m}{k}\right\rceil.
```

[Closed-Form Model] Full enhancement costs $`(B+8)m`$. A separate global BCH header costs $`Bm+8t`$, reduced to $`Bm+8(t-1)`$ when reusing universal $`S_1`$.

The following table uses the optimized mapping coefficient for each enhanced fraction.

| Enhanced fraction | Extra B/cell [Closed-Form Model] | B/difference, baseline 16 B [Closed-Form Model] | B/difference, baseline 20 B [Closed-Form Model] |
|---:|---:|---:|---:|
| Original RIBLT | 0 | 21.6479 | 27.0598 |
| Tuned singleton | 0 | 20.9101 | 26.1377 |
| 1/8 | 1 | 19.6759 | 24.3055 |
| 1/4 | 2 | 18.5884 | 22.7191 |
| 1/2 | 4 | 16.8200 | 20.1840 |
| 3/4 | 6 | 15.4917 | 18.3083 |
| All cells | 8 | **14.4821** | **16.8957** |

[Closed-Form Model] Full enhancement reduces modeled communication by approximately **33.10%** for a 16-byte baseline and **37.56%** for a 20-byte baseline relative to conventional RIBLT.

[Closed-Form Model] Exact-capacity 64-bit PinSketch requires 8 bytes per difference before framing and safeguards. Even the optimized all-pair construction consumes approximately 1.81–2.11 times that payload. Its advantage must come from incremental capacity, construction speed and completion latency.

### 4.6. Deterministic integer mapping candidate

[Closed-Form Model] The saved integer prototype approximates the $`c=3/2`$ telescoping power family through

```math
F(i)=\left\lfloor\sqrt{4096(i+1)^3}\right\rfloor,
\qquad
p_i=1-\frac{F(i-1)}{F(i)}.
```

[Closed-Form Model] With $`F(-1)=0`$, the nonparticipation product telescopes to $`F(i)/F(j)`$. A widened integer comparison and binary search generate skip indices without floating-point square roots in the sampling loop.

[Closed-Form Model] At $`m=1{,}350`$, the integer schedule requires approximately 10.92171 expected incidences per input key, compared with 13.57237 for conventional RIBLT. At $`m=135{,}000`$, the respective values are 17.82864 and 22.78051.

[Simulation] Saved deterministic-integer graph results:

| $`d`$ | Trials | Singleton mean | Pair mean | Pair p95 cells |
|---:|---:|---:|---:|---:|
| 4 | 10,000 | 1.84225 | 0.79497 | 5 |
| 8 | 6,000 | 1.86029 | 0.85569 | 11 |
| 16 | 3,000 | 1.78960 | 0.83710 | 19 |
| 32 | 1,500 | 1.68150 | 0.78540 | 33 |
| 64 | 1,000 | 1.56797 | 0.73825 | 57 |
| 100 | 1,000 | 1.49459 | 0.71130 | 83 |
| 256 | 500 | 1.40791 | 0.67171 | 187 |
| 1,000 | 500 | 1.34163 | 0.64329 | 675 |
| 10,000 | 40 | 1.31358 | 0.63028 | 6,398 |

[Closed-Form Model] Applying the simulated mean at $`d=1{,}000`$ to a 28-byte enhanced cell gives approximately **18,012 bytes**, versus **27,521 bytes** for the original 20-byte-cell simulation. The implied communication saving is approximately 34.55%.

These are graph-derived byte estimates. They exclude real checksum failures, field arithmetic, packet rounding, decoder scheduling and CPU measurements.

### 4.7. Implementation verdict

| Component | Recommendation |
|---|---|
| Universal initial cell | Keep. Provides global XOR and completion consistency. |
| Original harmonic singleton schedule | Keep as mandatory control. |
| Integer telescoping power schedule | Adopt as primary deterministic mapping candidate. |
| Global BCH stash | Keep optional for small differences and round avoidance. |
| Per-cell cubic syndrome | **Highest-priority research implementation.** |
| Selective cubic syndromes | Keep as arithmetic and wire-cost controls. |
| Blind dense inactivation | Reject for unknown-key residuals. |
| Spatially coupled layers | Defer until the uncoupled algebraic baseline is established. |
| XYZ-Sketch | Include as the closest fixed-capacity algebraic competitor. |
| Extensible `minisketch` | Mandatory bandwidth and latency competitor. |

[Proposed Experiment] Benchmark $`c\in\{1.20,1.35,1.50,1.55,2.00\}`$, enhanced fractions $`f\in\{0,1/8,1/4,1/2,1\}`$ and global capacities $`t\in\{2,4,8\}`$ over $`1\le d\le10^5`$. Measure actual serialized bytes, construction cycles per input key, verification attempts per recovered key, peak memory and completion-latency distributions.

[Proposed Experiment] Require zero silent mismatches across at least one million randomized and adversarial correctness trials. Include mixed-sign pairs, empty cells, zero identifiers, duplicate insertions, deliberately overloaded sketches and incompatible sampler vectors.

[Proposed Experiment] Advance the algebraic design only if it improves end-to-end 95th-percentile latency by at least 20%, or transmitted bytes by at least 10% at matched completion latency, against the better applicable baseline.

**Final mathematical judgment:** The principal opportunity is changing the local peeling rule. Global power sums repair small residuals. Distributed cubic syndromes change the critical core itself. That distinction makes degree-2 rateless peeling the strongest candidate for Ocelot's first experimental implementation.

---

## Part 1B — Fast algebraic reconciliation and heapless rateless construction

**Architectural verdict.** Invest in wide-field SIMD, fast polynomial remainder arithmetic, deterministic integer sampling and cache-resident prefix construction. Reuse Cheetah's polynomial architecture. Reject full-universe FFT root finding and general-purpose asymptotic matrix multiplication.

[Closed-Form Model] The strongest algebraic opportunity at $`d\approx1{,}000`$ is accelerating trace splitting, with approximately **7.8× less modeled arithmetic work** at $`d=1{,}024`$. Half-GCD contributes a further **1.19–2.33× within the key-equation stage**. A blanket **10–50× end-to-end advantage** over optimized `minisketch` remains unproven.

[Proposed Experiment] Prioritize the **100 ms single-core cold-build gate**, with **30 ms** as the stretch target, and eliminate full-set reconstruction from steady-state synchronization.

---

## 1. Fast PinSketch, minisketch and CPISync

### 1.1. Separate the algebraic constructions

[Closed-Form Model] Let $`N`$ denote local cardinality, $`d`$ the provisioned difference capacity, $`r\le d`$ the actual symmetric difference and $`m\in\{32,64\}`$ the binary extension degree.

| Construction | Sketch | Reconstruction | Principal expense |
|---|---|---|---|
| PinSketch | Odd BCH syndromes | Locator polynomial, factorization | Power sums and roots |
| `bitcoin-core/minisketch` | Optimized PinSketch | Berlekamp–Massey and Berlekamp trace algorithm | Polynomial remainder arithmetic |
| CPISync | Characteristic-polynomial evaluations | Rational interpolation, numerator and denominator factorization | Evaluation and interpolation |
| Proposed Ocelot | SIMD odd syndromes | Adaptive BM/Half-GCD, accelerated trace splitting | Wide-field arithmetic and memory traffic |

[Measured] `minisketch/src/sketch_impl.h` already implements `TraceMod`, `GCD`, Berlekamp trace splitting, lazy discrepancy inversion, syndrome reconstruction and locator reversal. Its existing CLMUL backend is the appropriate baseline. Its protocol also supports incremental sketch transmission.

[Measured] The upstream README reports `minisketch` **49× faster than PinSketch and over 8,000× faster than CPISync** for capacity 4,096 and 1,024 differences. These historical comparisons establish the importance of implementation quality. They do not predict Ocelot's advantage.

### 1.2. Stage A — Odd power-sum accumulation

[Closed-Form Model] For distinct nonzero identifiers in $`\mathbb F_{2^m}`$, construct

```math
S_j(A)=\bigoplus_{x\in A}x^j,
\qquad j\in\{1,3,\ldots,2d-1\}.
```

[Closed-Form Model] Characteristic two supplies both reconciliation and reconstruction identities.

```math
S_j(A\triangle B)=S_j(A)\oplus S_j(B),
\qquad
S_{2j}=S_j^2.
```

[Closed-Form Model] For each identifier, compute $`q=x^2`$, initialize $`v=x`$, XOR $`v`$ into each successive syndrome and advance $`v\gets vq`$. The minimal recurrence requires one squaring, $`d-1`$ general multiplications and $`d`$ accumulator XORs. Reconstruction requires another $`d`$ squarings per decoded sketch.

**[Closed-Form Model] Exact build and communication budget at $`N=10^6`$.**

| $`d`$ | GF32 bytes | GF64 bytes | General multiplies/ID | Total general multiplies | Accumulator XORs |
|---:|---:|---:|---:|---:|---:|
| 16 | 64 | 128 | 15 | 15 M | 16 M |
| 64 | 256 | 512 | 63 | 63 M | 64 M |
| 256 | 1,024 | 2,048 | 255 | 255 M | 256 M |
| 1,024 | 4,096 | 8,192 | 1,023 | 1.023 B | 1.024 B |
| 4,096 | 16,384 | 32,768 | 4,095 | 4.095 B | 4.096 B |

[Closed-Form Model] GF32 and GF64 execute the same field-operation counts. GF32 halves coefficient storage. Their arithmetic costs depend on the chosen basis, reduction polynomial and backend.

[Closed-Form Model] Uniformly hashing one million identifiers into GF32 gives approximately **116.4 expected colliding pairs**, versus approximately $`2.71\times10^{-8}`$ in GF64. Use GF32 for genuinely compact or collision-managed identifiers. Reserve zero or transmit its membership separately.

#### SIMD implementation

[Proposed Experiment] Batch independent identifiers across lanes and interleave independent recurrence chains. Alternatively, generate consecutive odd powers in parallel blocks using a common stride multiplier $`x^{2w}`$ for block width $`w`$.

| Backend | [Closed-Form Model] Arithmetic geometry | [Proposed Experiment] Implementation |
|---|---|---|
| AVX-512 `VPCLMULQDQ` | 4 independent 64×64 carryless products per instruction | Interleave multiple vectors and fold partial products |
| AVX2-class `VPCLMULQDQ` | 2 independent 64×64 products | Software-pipelined recurrence chains |
| ARM64 `PMULL` / `PMULL2` | 1 selected 64×64 product per instruction | Interleave low/high products and reduction |
| NEON `vmull_p8` | 8 parallel byte-polynomial products per instruction | Benchmark the proposed 57-`vmull_p8` fallback schedule |
| Portable / WASM | Fixed-width polynomial arithmetic | Reference implementation and differential testing |

[Closed-Form Model] An AVX-512 register holds eight GF64 coefficients. `VPCLMULQDQ` operates on selected halves of four independent 128-bit lanes. Eight stored coefficients therefore do not imply eight simultaneous full-width carryless products per instruction.

[Proposed Experiment] Treat the **57-`vmull_p8`** schedule as an unverified fallback candidate. The supplied evidence contains no validated instruction schedule or throughput measurement for it. Dispatch native `PMULL` wherever available.

[Simulation] The supplied GF64 verification used

```math
P(X)=X^{64}+X^4+X^3+X+1.
```

[Simulation] It verified $`X^{2^{64}}\equiv X\pmod P`$, the required degree-32 GCD exclusion, rank 63 for the Artin–Schreier map and 2,048 randomized two-root recoveries, including a zero-root case.

[Proposed Experiment] Pin the field polynomial, coefficient ordering and serialization independently of the SIMD implementation. A field isomorphism alone does not establish wire compatibility with `minisketch`.

### 1.3. Stage B — Berlekamp–Massey versus Half-GCD

[Closed-Form Model] Form the locator

```math
\Lambda(Z)=\prod_{x\in A\triangle B}(1+xZ).
```

[Closed-Form Model] With $`S(Z)=\sum_{j=1}^{2d}S_jZ^{j-1}`$, the key equation is

```math
\Lambda(Z)S(Z)\equiv\Omega(Z)\pmod{Z^{2d}},
\qquad
\deg\Omega\lt\deg\Lambda\le d.
```

[Closed-Form Model] BM solves the recurrence in $`O(d^2)`$ field operations. Extended Euclid with Half-GCD solves the corresponding rational reconstruction in $`O(M(d)\log d)`$, where $`M(d)`$ denotes polynomial multiplication cost. With quasi-linear additive FFT multiplication, the working model becomes $`O(d\log^2d)`$.

#### Exact crossover in the supplied arithmetic model

[Closed-Form Model] The evidence uses the following full-degree BM work proxy.

```math
B(n)=n^2+\frac{n(n-1)}2+n+1
=\frac{3n^2+n}{2}+1.
```

[Closed-Form Model] Model transform, conversion and pointwise work by $`A(n)`$, with two alternative Half-GCD constants $`c\in\{2,4\}`$.

```math
A(n)=n(6\log_2n+8).
```

```math
H_c(n)=
\begin{cases}
B(n),&n\le16,\\
2H_c(n/2)+cA(n),&n\gt16.
\end{cases}
```

**[Closed-Form Model] Field-operation-equivalent work, applicable to both field widths.**

| $`d`$ | BM | Half-GCD, $`c=2`$ | Half-GCD, $`c=4`$ | Best BM/HGCD gain |
|---:|---:|---:|---:|---:|
| 16 | 393 | 393 | 393 | 1.00× |
| 64 | 6,177 | 12,068 | 22,564 | 1.00× |
| 256 | 98,433 | 102,544 | 198,800 | 1.00× |
| 512 | 393,473 | 268,576 | 524,576 | 1.47× |
| 1,024 | 1,573,377 | 676,416 | 1,327,680 | 2.33× |
| 2,048 | 6,292,481 | 1,655,936 | 3,261,568 | 3.80× |
| 4,096 | 25,167,873 | 3,967,232 | 7,833,856 | 6.34× |

[Closed-Form Model] **Exact first winning powers of two are $`d=512`$ for $`c=2`$ and $`d=1{,}024`$ for $`c=4`$.** For a dispatcher padding Half-GCD to the next power of two while running BM at actual capacity, the respective first winning integer capacities are **423 and 941**. Padding can cause subsequent reversals, so dispatch by estimated cost.

[Proposed Experiment] Start with BM through capacity 256. Benchmark both paths across the 256–2,048 transition region separately for GF32, GF64, Zen 4, Zen 5 and Apple Silicon. The supplied recurrence establishes arithmetic crossovers only. It contains no measured processor-specific crossover.

#### Cheetah transfer

[Measured] `catid/cheetah/shard_ec/shard_ec.cpp` contains the relevant mechanisms.

| Source location | Reusable mechanism |
|---|---|
| `210–260` | Cantor and Artin–Schreier precomputation |
| `944–977` | Taylor basis transformation |
| `1073–1099` | Shift-dependent additive butterflies |
| `1913–1956` | Polynomial convolution |
| `2844–3025` | Cached polynomial matrix multiplication |
| `3242`, `3422` | Iterative Half-GCD and key equation |

[Closed-Form Model] A straightforward $`2\times2`$ polynomial matrix product requires eight polynomial products. Sharing transforms reduces the independent-transform count from 24 to 12, comprising eight forward and four inverse transforms.

[Closed-Form Model] For an output coefficient $`z=ab+cd`$, exploit linearity of reduction.

```math
z=\operatorname{reduce}
\left(
\operatorname{clmul}(a,b)
\oplus
\operatorname{clmul}(c,d)
\right).
```

[Closed-Form Model] This reduces two modular reductions to one. The rectangular-MM audit's Cheetah experiment also eliminates two full-slab copies and one separate XOR pass, removing $`7L`$ logical bytes of standalone traffic for slab length $`L`$, before fused-kernel traffic.

[Proposed Experiment] Port the shared-transform schedule and fused `pointwise_mul_xor` first. Rebuild the field-specific tables for GF32/GF64 and charge basis conversion, scratch storage and inverse transforms to the benchmark.

### 1.4. Stage C — Root finding is the decisive bottleneck

#### Full-domain additive FFT Chien search — NON-FIT

[Closed-Form Model] A conventional Chien search evaluates the locator throughout the candidate universe. Its direct cost is $`O(d2^m)`$. A full additive FFT reduces the evaluation work to $`O(m2^m)`$ while retaining exponential dependence on field width.

| Universe | [Closed-Form Model] Points | [Closed-Form Model] One dense evaluation array |
|---|---:|---:|
| GF32 | $`2^{32}`$ | 16 GiB |
| GF64 | $`2^{64}`$ | 128 EiB |
| Compact GF64 subspace | $`2^{20}`$ | 8 MiB |

[Closed-Form Model] Even an imaginary evaluator processing $`10^{12}`$ candidates per second would require approximately **213.5 days** to inspect the GF64 universe once. A full binary butterfly network entails approximately $`5.90\times10^{20}`$ butterflies.

**Verdict — NON-FIT for arbitrary GF64 identifiers.**

#### Berlekamp trace splitting and characteristic-two Cantor–Zassenhaus

[Closed-Form Model] Reverse the nonconstant locator into its monic root polynomial $`f(X)`$. For a random field element $`a`$, construct the linearized trace polynomial modulo $`f`$.

```math
T_a(X)=
\sum_{j=0}^{m-1}(aX)^{2^j}\bmod f(X).
```

[Closed-Form Model] Every field root $`x`$ satisfies $`T_a(x)\in\{0,1\}`$. Consequently,

```math
f_0=\gcd(f,T_a),
\qquad
f_1=f/f_0.
```

[Closed-Form Model] For distinct roots $`x,y`$ and uniformly random $`a`$,

```math
\Pr[T_a(x)\ne T_a(y)]
=\Pr[\operatorname{Tr}(a(x+y))=1]
=\frac12.
```

[Closed-Form Model] Independent trace coordinates separate a fixed pair with failure probability $`2^{-k}`$ after $`k`$ coordinates. A union bound over root pairs gives $`\binom r2 2^{-k}`$. This motivates logarithmic expected splitting depth and deterministic fallback through a complete trace-dual basis.

[Closed-Form Model] Reject repeated-root or nonsplitting candidates using square-freeness and the field-membership identity

```math
X^{2^m}\equiv X\pmod f.
```

[Proposed Experiment] Specialize linear and quadratic leaves, reuse reciprocal polynomials for modular squaring, batch independent factors and cache reusable Frobenius residues. Bound retries and validate the recovered identifiers against all supplied syndromes.

#### Arithmetic model for trace splitting

[Closed-Form Model] The supplied balanced-tree model charges a dense modular-square proxy $`n(n-1)`$, or a fast reciprocal/FFT proxy $`4n(\log_2(2n)+1)`$, whichever is cheaper.

```math
C_0(n)=n(n-1),
\qquad
C_f(n)=\min\{C_0(n),4n(\log_2(2n)+1)\}.
```

```math
T_m(n)=
\begin{cases}
0,&n\le2,\\
2T_m(n/2)+n+
(m-1-\log_2n)C(n),&n\gt2.
\end{cases}
```

**[Closed-Form Model] Balanced trace-tree operation proxies. Leaf solving, retries and full GCD constants are excluded.**

| $`d`$ | GF32 dense | GF32 fast | GF64 dense | GF64 fast | GF64 gain |
|---:|---:|---:|---:|---:|---:|
| 16 | 11,056 | 11,056 | 23,856 | 23,856 | 1.00× |
| 64 | 196,736 | 142,144 | 440,448 | 316,224 | 1.39× |
| 256 | 3,069,184 | 1,025,792 | 7,173,376 | 2,344,704 | 3.06× |
| 1,024 | 45,789,184 | 6,128,640 | 112,472,064 | 14,418,944 | 7.80× |
| 4,096 | 669,544,448 | 33,140,736 | 1,741,320,192 | 80,457,728 | 21.64× |

[Closed-Form Model] The desired $`O(md\log d)`$ describes a splitting design with amortized linear work per Frobenius step per tree level. Substituting quasi-linear polynomial remainders into independent recursive trace computations gives the more conservative $`O(mM(d)\log d)`$ bound, or $`O(md\log^2d)`$ with FFT multiplication. Fast GCD work must also be accounted for.

[Proposed Experiment] Pursue the tighter target by computing the global residues $`X^{2^j}\bmod f`$ once, forming successive trace coordinates through coefficientwise linear combinations, and distributing them through a remainder tree. Measure whether reuse compensates for the additional memory traffic.

#### The two useful Cantor-basis FFT regimes

**A. Polynomial multiplication inside Half-GCD and trace remainders.**

[Closed-Form Model] Multiplying polynomials with fewer than $`d`$-degree terms requires a transform of length

```math
L=2^{\lceil\log_2(2d-1)\rceil}.
```

[Closed-Form Model] At $`d=1{,}024`$, this is 2,048 evaluation points and 16 KiB per GF64 array. At $`d=4{,}096`$, it is 8,192 points and 64 KiB. Use a power-of-two affine subspace inside GF64. The multiplication transform requires no search over identifier values.

**B. Compact, explicitly enumerated sub-ID universes.**

[Closed-Form Model] For an affine candidate universe of size $`U\le2^{20}`$, an additive FFT requires at most 10,485,760 binary butterflies for a full evaluation pass at the maximum size. The corresponding dense GF64 workspace is 8 MiB per array.

[Proposed Experiment] Test this path for partition-local integer identifiers and known affine candidate sets. Arbitrary truncated hashes require collision handling, and arbitrary sparse candidate lists require a different multipoint-evaluation strategy.

### 1.5. CPISync — Preserve the rational structure

[Closed-Form Model] Define the characteristic polynomial

```math
\chi_A(X)=\prod_{a\in A}(X-a).
```

[Closed-Form Model] At agreed evaluation points outside the identifier universe,

```math
\frac{\chi_A(X)}{\chi_B(X)}
=
\frac{\chi_{A\setminus B}(X)}
     {\chi_{B\setminus A}(X)}
=
\frac{P(X)}{Q(X)}.
```

[Closed-Form Model] Given the directional degree difference, approximately $`d`$ evaluations suffice for the usual monic rational reconstruction model. Direct construction requires $`Nd`$ field products per endpoint. Dense interpolation costs $`O(d^3)`$. Structured interpolation and rational reconstruction admit quasi-linear polynomial machinery.

**[Closed-Form Model] CPISync budget for $`N=10^6`$, $`d`$ evaluation points and balanced directional differences. Dense interpolation uses the illustrative elimination count $`(d^3-d)/3`$.**

| $`d`$ | Build products | Dense interpolation | GF32 dense roots | GF64 dense roots | GF32 / GF64 evaluation bytes |
|---:|---:|---:|---:|---:|---:|
| 16 | 16 M | 1,360 | 4,560 | 9,680 | 64 / 128 |
| 64 | 64 M | 87,360 | 95,872 | 210,560 | 256 / 512 |
| 256 | 256 M | 5,592,320 | 1,567,488 | 3,582,720 | 1,024 / 2,048 |
| 1,024 | 1.024 B | 357,913,600 | 23,789,568 | 56,950,784 | 4,096 / 8,192 |
| 4,096 | 4.096 B | 22,906,490,880 | 350,851,072 | 885,886,976 | 16,384 / 32,768 |

[Closed-Form Model] The root columns use $`2T_m(d/2)`$. Directionality is valuable, but evaluation-point exclusions may require a larger field when identifiers occupy the full universe. The byte columns exclude extensions, metadata and validation evaluations.

[Measured] Xu et al., *Toward Optimal Time-Space Tradeoffs for Set Reconciliation*, Appendix G.1, report CPISync timing out at $`d=3{,}000`$ under a 3,600-second trial limit, and MiniSketch at $`d=30{,}000`$, on their 30-bit workload. These are implementation-specific limits.

[Proposed Experiment] Keep CPISync as a structured interpolation benchmark and consider it where directional recovery has independent application value. Prioritize PinSketch for Ocelot's algebraic residual path.

### 1.6. Alman and rectangular MM — Tier 3 (Reject/Galactic)

#### Alman — *Faster Walsh–Hadamard Transform and Matrix Multiplication over Finite Fields Using Lookup Tables*

[Closed-Form Model] [Alman, arXiv:2211.04643](https://arxiv.org/abs/2211.04643), Theorem 3.2, gives the growing-table parameter threshold

```math
N_{\min}=2^{\lceil2K\log_2q\rceil}.
```

**[Closed-Form Model] First multilevel transform block, $`K=4`$.**

| Field | Packed lookup table | Theorem threshold |
|---|---:|---:|
| GF256 | 16 GiB | $`2^{64}`$ |
| GF65536 | 128 EiB | $`2^{128}`$ |
| GF32 | $`2^{92}`$ TiB | $`2^{256}`$ |
| GF64 | $`2^{221}`$ TiB | $`2^{512}`$ |

[Closed-Form Model] The matrix-pair lookup construction in Lemma 4.1 and Theorem 4.2 selects $`n_{\min}=q^{4s^2}`$. Already at $`s=2`$, its GF32 and GF64 thresholds are $`2^{512}`$ and $`2^{1024}`$, respectively.

[Closed-Form Model] Ordinary signed Walsh–Hadamard transforms collapse to rank one in characteristic two. Cantor additive FFT child transforms are shift-dependent and already violate fixed Kronecker separability at four points. There is no exact substitution crossover.

**Verdict — Tier 3 / ASYMPTOTIC/GALACTIC/REJECT.**

[Proposed Experiment] Retain fixed linear-map circuits, byte-affine GFNI transformations, register-resident butterflies, small coefficient-specific tables and shared transforms. These exploit the actual polynomial operators.

#### Moschetti–Vassilevska Williams — *Below the Dual Exponent*

[Closed-Form Model] The 2026 paper's Theorem 1.1 establishes, for fixed $`\kappa\lt\alpha_F`$,

```math
R(\langle n,\lceil n^\kappa\rceil,n\rangle)
=n^2+O(n^{2-c}).
```

**[Closed-Form Model] Explicit proof parameters from the rectangular-MM audit, verification #13.**

| $`\kappa`$ | Original $`k`$ | Improved required $`\log_2N`$ |
|---:|---:|---:|
| 0 | $`4.00\times10^{14}`$ | $`\ge1.208\times10^{87}`$ |
| 0.10 | $`6.25\times10^{14}`$ | $`\ge1.176\times10^{88}`$ |
| 0.25 | $`1.60\times10^{15}`$ | $`\ge1.770\times10^{90}`$ |
| 0.40 | $`1.00\times10^{16}`$ | $`\ge2.494\times10^{94}`$ |

[Simulation] The audit verified Schönhage's seven-product identity over all 512 binary assignments. A single copy produces one clean two-term dot product and six contaminated outputs.

[Closed-Form Model] The first favorable raw tensor-power ratio occurs at power 10, with $`302{,}330{,}880/282{,}475{,}249\approx1.0703`$ and candidate dimensions $`(256,4,6561)`$. The complete collision-avoidance construction requires power at least 500, implying $`7^{500}\approx3.54\times10^{422}`$ products.

[Closed-Form Model] Even local Strassen substitution in Cheetah's polynomial matrix multiplication saves only 12.5% of pointwise products, before additional additions, scratch space and reconstruction.

**Verdict — Tier 3 / GALACTIC/REJECT.**

[Proposed Experiment] The surviving technique is direct bilinear fusion with deferred reduction. Require a measured `mat2_mul` improvement of at least 15% and no complete Half-GCD regression exceeding 3%, following the audit's EXP-06.

### 1.7. Can Ocelot beat minisketch by 10–50×?

**[Closed-Form Model] Stage-local arithmetic opportunity.**

| Stage | $`d=100`$ | $`d=256`$ | $`d=1{,}024`$ | $`d=4{,}096`$ |
|---|---:|---:|---:|---:|
| Build, ideal four-way CLMUL issue | 4× | 4× | 4× | 4× |
| Adaptive BM/HGCD | 1× | 1× | 1.19–2.33× | 3.21–6.34× |
| GF64 trace arithmetic | ~1.46× | 3.06× | 7.80× | 21.64× |
| Combined key equation and roots, optimistic arithmetic | ~1.45× | 2.98× | 7.55× | 20.92× |

[Closed-Form Model] The $`d=100`$ estimates use balanced integer splits and power-of-two padding for fast remainders. The SIMD row describes issue geometry against single-product arithmetic, not a measured speedup against upstream CLMUL.

[Closed-Form Model] At $`d=1{,}024`$, the optimistic decode-work ratio is

```math
\frac{1{,}573{,}377+112{,}472{,}064}
{676{,}416+14{,}418{,}944}
\approx7.55.
```

[Closed-Form Model] An additional effective 2–4× arithmetic-throughput improvement would imply approximately **15–30× decode-only acceleration** under this model. Achieving 50× would require a further effective throughput factor of approximately 6.62× after the algorithmic improvement.

[Closed-Form Model] At $`N=10^6,d=1{,}024`$, including sketch construction and assigning build products and decoder work equal unit cost reduces the modeled benefit to approximately **4.2×**, even granting four-way acceleration to construction.

[Proposed Experiment] Benchmark against `bitcoin-core/minisketch` with its fastest available field implementation and extension protocol, plus `bulksketch` with its runtime-selected AVX-512 backend. Report cold build, incremental build, decode, failure rejection and total synchronization separately.

**Decision.** [Proposed Experiment] Target **10× decode acceleration near capacity 1,000**. Treat **30× as a stretch experiment**. Reject a general **50× claim** until demonstrated against optimized implementations on identical hardware.

---

## 2. Breaking RIBLT's construction wall

### 2.1. Establish the actual bottleneck

[Measured] Lei Yang, Yossi Gilad and Mohammad Alizadeh, [*Practical Rateless Set Reconciliation*, SIGCOMM 2024](https://arxiv.org/abs/2402.02668), report **294 ms construction** for $`N=10^6,d=10^3`$ on one Xeon E5-2697 v4 core. Their separate decoding experiment reports **10 ms for 100,000 differences**.

[Closed-Form Model] Under the ideal mapping law,

```math
\rho(i)=\frac{2}{i+2},
\qquad
U(M)=\sum_{i=0}^{M-1}\rho(i)
=2(H_{M+1}-1).
```

[Closed-Form Model] At $`M=1{,}350`$,

```math
U(M)=13.5723721069,
\qquad
NU(M)=13{,}572{,}372.1.
```

[Closed-Form Model] Dividing the reported wall time by this modeled workload gives **21.66 ns/update**, approximately **46.16 million updates/s**. The approximate Go mapping law instead predicts 13.52127 updates per identifier. The normalization is an estimate, not a measured inner-loop latency.

| Component | Evidence | Architectural consequence |
|---|---|---|
| Online priority queue | [Measured] The paper describes a heap of source-symbol pointers | [Closed-Form Model] $`O(\log N)`$ maintenance, approximately 20 heap levels at one million entries |
| Floating-point skips | [Measured] `mapping.go:18–27` uses multiplicative PRNG, `float64`, `math.Sqrt` and `math.Ceil` | [Proposed Experiment] Replace with deterministic widened integer comparisons |
| Source-state access | [Proposed Experiment] Profile indirection, LLC and DRAM stalls | Prefer streaming input and bounded destination arrays |
| Hashing | [Proposed Experiment] Separate hash cost from mapping and updates | Batch independent IDs and reuse checksums |
| Scattered cell updates | [Closed-Form Model] Approximately 13.57 million read-modify-write operations | Keep the active prefix cache-resident |

[Measured] The Go repository also exposes a heap-free fixed-prefix `Sketch.AddSymbol` implementation and a corresponding benchmark in `sketch_test.go`. The published 294 ms result has no supplied per-component profile establishing how much time was spent in the heap, hashing or memory stalls.

**Critical benchmark rule.** [Proposed Experiment] Compare against both the online Go encoder and its heap-free fixed-prefix path, plus C++ `hoytech/riblet`. Attribute gains through ablations on the same machine.

### 2.2. Breakthrough A — Bit-identical integer skip generation

#### Exact ideal mapping law

[Closed-Form Model] Given a hit at index $`i`$, the conditional probability of no further hit through $`j`$ telescopes.

```math
\Pr[J\gt j\mid i]
=
\prod_{k=i+1}^{j}\left(1-\frac2{k+2}\right)
=
\frac{(i+1)(i+2)}{(j+1)(j+2)}.
```

[Closed-Form Model] Define $`A(i)=(i+1)(i+2)`$. For a uniform unsigned word $`R\in[0,2^{64}-1]`$, take $`U=R+1`$ in widened arithmetic and select

```math
J=\min\left\{
j\gt i:
U A(j)\ge 2^{64}A(i)
\right\}.
```

[Closed-Form Model] This realizes the inverse survival law on a fixed 64-bit probability grid. The conditional probability error is at most $`2^{-64}`$ per threshold. Exactly sampling every rational probability would require additional random bits or rejection sampling.

[Proposed Experiment] Specify maximum index $`2^{32}-2`$, an out-of-range sentinel, unsigned arithmetic, the $`U=2^{64}`$ endpoint and a versioned counter-based generator. At the maximum legal index, $`A(i)=2^{64}-2^{32}`$ fits an unsigned 64-bit word.

[Closed-Form Model] The widened comparison can use the high half of an unsigned product. For $`U\lt2^{64}`$,

```math
U A(j)\ge2^{64}A(i)
\iff
\operatorname{mulhi}_{64}(U,A(j))\ge A(i).
```

[Proposed Experiment] Implement a fixed-round masked binary search over the prefix's legal index range. Use an integer reciprocal-square-root estimate followed by exact product comparisons as the accelerated candidate. Keep binary search as the correctness oracle.

[Closed-Form Model] Searching a 1,350-cell prefix requires at most 11 binary decisions. A full 32-bit index search takes at most 32. Early classification of out-of-prefix hits avoids unnecessary complete searches.

[Proposed Experiment] Use x86 widened multiplication, ARM `UMULH` and WASM limb products to produce identical comparisons. Vectorize independent search lanes and use masks for candidate selection. Specify PRNG domain separation and draw ordering so scalar, SIMD and resumed encoders consume identical streams.

**Compatibility.** [Measured] The current Go source uses the approximate floating-point mapping

```math
\Delta=
\left\lceil
(i+1.5)
\left(
\frac{2^{32}}{\sqrt{\mathrm{prng}+1}}-1
\right)
\right\rceil.
```

[Closed-Form Model] The exact telescoping sampler changes that distribution slightly. Introduce a new wire-profile identifier. Cross-ISA determinism does not imply bit compatibility with the existing Go stream.

#### Optional lower-density integer profile

[Closed-Form Model] The supplied simulations also evaluate a separate integer approximation to a $`c=1.5`$ power-law schedule.

```math
F(i)=\left\lfloor\sqrt{4096(i+1)^3}\right\rfloor.
```

```math
J=\min\left\{
j\gt i:
U_{32}F(j)\ge2^{32}F(i)
\right\},
\qquad
U_{32}\in[1,2^{32}].
```

[Closed-Form Model] For indices through 159,999, $`F(i)\le4{,}096{,}000{,}000`$. The threshold product fits unsigned 64-bit arithmetic. A precomputed monotonic table supports integer lower-bound searches without runtime square roots.

| Prefix | [Closed-Form Model] Original updates/ID | [Closed-Form Model] Integer alternative |
|---:|---:|---:|
| 1,350 | 13.57237 | 10.92171 |
| 2,048 | 14.40513 | 11.54656 |

[Closed-Form Model] The alternative eliminates approximately **19.5% of updates** at the 1,350-cell prefix.

[Simulation] At $`d=1{,}000`$ over 500 trials, the alternative averaged **1,341.63 cells**, p95 **1,399**, with singleton peeling. With pair-capable cells throughout, it averaged **643.29 cells**, p95 **675**. The pair-capable configuration requires additional algebraic storage per eligible cell. These are graph simulations, not measured encoder timings.

### 2.3. Breakthrough B — L1D radix slabs and heapless prefix construction

[Proposed Experiment] Invert the online encoder's traversal. Scan keys sequentially, generate all their hits within the requested prefix, update local accumulators and discard transient mapping state unless continuation is requested.

```text
clear caller-provided prefix
for each batch of identifiers:
    compute batched hashes and checksums
    initialize independent mapping states
    accumulate universal cell
    while active lanes remain:
        generate next indices
        mask lanes beyond prefix
        combine conflicting destinations
        accumulate key XOR, checksum XOR and signed count
    optionally checkpoint pending hits
serialize the completed prefix
```

[Closed-Form Model] The prefix path requires $`O(NU(M)+M)`$ expected work and $`O(M)`$ destination storage. It requires no binary heap, and caller-provided scratch permits zero dynamic allocations in the build loop.

#### Cache geometry

**[Closed-Form Model] Working-set sizes at $`M=1{,}350`$.**

| Cell representation | Bytes/cell | Prefix bytes | KiB |
|---|---:|---:|---:|
| Compact ID, checksum and count | 16 | 21,600 | 21.09 |
| Packed full checksum and count | 20 | 27,000 | 26.37 |
| Aligned full-checksum cell | 24 | 32,400 | 31.64 |
| Expanded cell | 28 | 37,800 | 36.91 |

[Closed-Form Model] A compact 16-byte layout can contain a 64-bit key, 32-bit checksum and 32-bit count. A full 64-bit checksum with the same key and count requires 20 packed bytes. Their false-acceptance properties differ.

[Proposed Experiment] Prefer structure-of-arrays storage, accumulator-local counts and dedicated hot-cell registers. Use 512-cell slabs where the complete prefix competes with hash state and input buffers. At 24 bytes per cell, each such slab consumes 12 KiB, leaving another 12 KiB inside a 24 KiB working budget.

[Closed-Form Model] For one million identifiers, cell zero receives one million updates, cell one approximately 666,667 and cell two approximately 500,000. Accumulating these destinations in registers removes approximately 16% of all destination-array updates.

[Proposed Experiment] Handle duplicate SIMD destinations explicitly. AVX-512 conflict detection, segmented XOR reduction, scalarized stores and private replicated hot cells are candidates. Plain vector scatter loses updates when multiple lanes address the same cell.

#### Single-core cycle and latency budget

[Closed-Form Model] With $`f`$ in GHz, effective cost $`c`$ cycles per update and $`13.572372`$ million total updates,

```math
t_{\mathrm{ms}}=\frac{13.572372\,c}{f}.
```

[Closed-Form Model] The following are derived budgets using illustrative sustained clocks. The supplied evidence contains no measured Zen 4, Zen 5 or NEON cycle breakdown.

| Backend scenario | Assumed clock | 8 cycles/update | 12 cycles/update | 16 cycles/update | 24 cycles/update |
|---|---:|---:|---:|---:|---:|
| Zen 4 AVX-512 | 4.0 GHz | 27.14 ms | 40.72 ms | 54.29 ms | 81.43 ms |
| Zen 5 AVX-512 | 5.0 GHz | 21.72 ms | 32.57 ms | 43.43 ms | 65.15 ms |
| ARM64 NEON | 3.5 GHz | 31.02 ms | 46.53 ms | 62.05 ms | 93.07 ms |

**[Closed-Form Model] Maximum amortized cycles/update, including hashing and all construction overhead.**

| Target | 4.0 GHz | 5.0 GHz | 3.5 GHz |
|---|---:|---:|---:|
| 100 ms | 29.47 | 36.84 | 25.79 |
| 58.8 ms, 5× historical baseline | 17.33 | 21.66 | 15.16 |
| 30 ms | 8.84 | 11.05 | 7.74 |
| 29.4 ms, 10× historical baseline | 8.66 | 10.83 | 7.58 |
| 5.88 ms, 50× historical baseline | 1.73 | 2.17 | 1.52 |

[Closed-Form Model] A more useful implementation budget separates per-key setup from per-hit work.

```math
t_{\mathrm{ms}}
=
\frac{c_{\mathrm{key}}+
13.572372\,c_{\mathrm{hit}}}{f}.
```

[Closed-Form Model] At 5 GHz, allocating 40 cycles per key to hashing and initialization leaves **8.10 cycles/hit** inside a 30 ms target. At 4 GHz it leaves **5.89 cycles/hit**. Both require aggressive overlap and efficient conflict handling.

[Proposed Experiment] Instrument hashing, skip generation, masked updates, checkpoint writes and serialization separately. Benchmark integer sampling against the Go-compatible floating-point mapping using identical prehashed keys. Integer determinism is independently valuable even if the exact sampler costs more.

### 2.4. Breakthrough C — Truly rateless extension without heap growth

[Closed-Form Model] A heapless prefix becomes rateless when an encoder can generate the next untransmitted interval without perturbing any earlier cell.

#### Option A — Boundary checkpoints

[Proposed Experiment] Store the pending hit and generator state at each prefix boundary.

```text
key_idx     uint32
next_cell   uint32
prng_state  uint64
```

[Closed-Form Model] This is 16 bytes per identifier, or **16 MB for one million identifiers**, excluding the original key array. If the key index is implicit, separate arrays can reduce the logical checkpoint payload to 12 MB.

[Proposed Experiment] Preserve the state immediately associated with the pending hit. On continuation, consume that hit exactly once and continue generating successors. Bind checkpoints to a stable set snapshot, wire profile and hash epoch.

#### Option B — Radix-bucket queue

[Proposed Experiment] Bucket pending records by future cell slab. Drain the requested slab sequentially, accumulate all hits inside it, then requeue each record at its next boundary. Use contiguous record pools and integer offsets.

[Closed-Form Model] Maintaining one pending record per key gives $`O(N)`$ state and avoids logarithmic heap maintenance. Each active record requires amortized constant-time bucket operations, subject to bucket directory and redistribution costs.

[Closed-Form Model] If only a fraction of identifiers participate in the next interval, radix bucketing avoids scanning the inactive remainder. For the original schedule, the probability of at least one hit in $`[M,2M)`$ is

```math
1-\frac{M(M+1)}{2M(2M+1)}
\longrightarrow\frac34.
```

[Closed-Form Model] The corresponding $`c=1.5`$ power-law probability approaches $`1-2^{-1.5}\approx64.64\%`$. A doubling interval still activates most keys, so bucket maintenance must earn its additional traffic.

#### Option C — Geometric slab extension

**[Closed-Form Model] Expected work for one million identifiers under the original schedule.**

| Prefix boundary | Cumulative updates/ID | Additional updates | 16-byte prefix storage |
|---:|---:|---:|---:|
| 512 | 11.63693 | 11.637 M initially | 8 KiB |
| 1,024 | 13.02030 | 1.383 M | 16 KiB |
| 2,048 | 14.40513 | 1.385 M | 32 KiB |
| 4,096 | 15.79070 | 1.386 M | 64 KiB |
| 8,192 | 17.17662 | 1.386 M | 128 KiB |

[Closed-Form Model] Each doubling costs asymptotically

```math
N\bigl(U(2M)-U(M)\bigr)
\longrightarrow 2N\ln2
\approx1.386294N
```

additional updates, provided generator state or an equivalent continuation mechanism is retained.

[Proposed Experiment] Use a compact cached prefix for routine synchronization. Allocate checkpoints lazily for sessions likely to extend, or recreate them during a single sequential pass when the cached prefix is exhausted. Switch to radix buckets for long-lived streams with narrow requested intervals.

[Proposed Experiment] Decouple the encoder's internal doubling policy from wire transmission. Send small requested ranges from the prepared slab and stop as soon as the receiver acknowledges successful decoding.

### 2.5. Breakthrough D — Dynamic and incremental set maintenance

[Proposed Experiment] Maintain a live $`M_0=2{,}048`$-cell prefix alongside the authoritative set. Insertions and deletions regenerate the same deterministic mapping, XOR the identifier and checksum, and respectively increment or decrement signed counts.

[Closed-Form Model] The expected mutation cost is

```math
\mathbb E[\text{updates per mutation}]
=2(H_{2049}-1)
=14.40513363.
```

[Closed-Form Model] This is approximately **15 cell updates per insert/delete**, independent of total set cardinality, with expected complexity $`O(\log M_0)`$.

| Live representation | [Closed-Form Model] Storage |
|---|---:|
| 16-byte cells | 32 KiB |
| 20-byte cells | 40 KiB |
| 24-byte cells | 48 KiB |
| Global GF64 third syndrome | 8 additional bytes |

[Closed-Form Model] At the ideal density-evolution threshold of 1.35299143 cells per difference, the nominal capacity of the cached prefix is

```math
\frac{2048}{1.35299143}\approx1513.7.
```

[Closed-Form Model] At $`d=1{,}500`$, the expected threshold budget is approximately 2,029.5 cells, leaving fewer than 19 cells of margin. This is insufficient to promise reliable completion for every instance.

[Simulation] At $`d=1{,}000`$, the supplied original-schedule simulation averaged 1,376.04 cells with p95 1,427 over 250 trials. The same cached prefix has substantial headroom for this workload.

[Closed-Form Model] A maintained prefix eliminates **all full-set build work at synchronization time**. Snapshot access can be $`O(1)`$ through an immutable buffer reference. Copying the prefix remains $`O(M_0)`$, constant with respect to $`N`$ for fixed prefix size.

[Proposed Experiment] Report this as **zero full-set rebuild latency**, with **0 ms** as a rounded construction target. Measure snapshot acquisition, copy, serialization, decoding and network latency independently. Do not advertise guaranteed zero elapsed time or guaranteed completion through 1,500 differences.

[Proposed Experiment] Use epoch-consistent snapshots, checked count arithmetic and deterministic replay. A session-specific salt change invalidates precomputed cells unless the sets maintain compatible mapping epochs.

### 2.6. The inexpensive algebraic completion layer

[Closed-Form Model] Cell zero already contains the residual first syndrome. Maintaining one additional GF64 third syndrome costs eight bytes and permits direct recovery of two distinct residual identifiers.

```math
S_1=x+y,\qquad S_3=x^3+y^3,
\qquad
xy=\frac{S_3+S_1^3}{S_1}.
```

```math
Z^2+S_1 Z+xy=0.
```

[Closed-Form Model] Normalizing by $`S_1`$ reduces the quadratic to the fixed binary-linear Artin–Schreier problem

```math
t^2+t=1+\frac{S_3}{S_1^3}.
```

[Simulation] The supplied GF64 implementation recovered all 2,048 randomized pairs using a precomputed linear-map solver.

[Simulation] At $`d=1{,}000`$, the original-schedule simulations found identical mean completion length for singleton peeling and a global two-key residual escape. Pair-capable cells throughout the table reduced mean completion to 715 cells. The global trailer and per-cell algebraic decoding have substantially different benefits and costs.

[Proposed Experiment] Retain the global trailer when it removes a transmission round or materially improves tail completion. Validate recovered roots against checksums, residual cell equations and membership information. Reject singular and inconsistent candidates.

---

## 3. Implementation priority and falsification gates

| Priority | Mechanism | Evidence-based verdict |
|---|---|---|
| Tier 1 | Maintained prefix and heapless sequential builder | Highest immediate construction opportunity |
| Tier 1 | Deterministic integer skip profile | Cross-ISA reproducibility and resumable streams |
| Tier 1 | SIMD syndrome accumulation and quadratic completion | Small-residual fast path |
| Tier 2 | Fast trace remainders and Frobenius reuse | Largest modeled algebraic decoding gain |
| Tier 2 | Cheetah Half-GCD and fused polynomial products | Capacity-dependent arithmetic win |
| Tier 2 | Alternative integer mapping and pair-capable cells | Promising graph simulations, requires wire-cost validation |
| Tier 3 | Full GF64 additive FFT root search | NON-FIT |
| Tier 3 | Alman growing LUTs and general rectangular MM | GALACTIC/REJECT |

**[Proposed Experiment] Phase-0 acceptance criteria.**

- Zero silent reconciliation errors across at least $`10^6`$ randomized and adversarial trials.
- Bit-identical integer mapping and continuation vectors across x86-64, ARM64 and WASM.
- Single-core cold construction at $`N=10^6,d=1{,}000`$ within **100 ms**, with **30 ms** as the stretch goal.
- At least **5× coded-cell throughput** over the matched Go/Rust reference on identical hardware.
- At most **24 serialized bytes per difference** for the compact profile at $`d\ge1{,}000`$, including the effects of retries and protocol overhead.
- At least **20% lower p95 synchronization latency**, or **10% fewer transmitted bytes at matched one-RTT latency**, against the better of tuned pure RIBLT and capacity-extensible `minisketch`.

**Final recommendation.** Build the maintained rateless prefix and deterministic heapless constructor first. Accelerate root finding before committing to a wide-field Half-GCD port. Preserve the algebraic layer only where it improves measured protocol completion.

### Evidence references

- Yang, Gilad and Alizadeh, [*Practical Rateless Set Reconciliation*](https://arxiv.org/html/2402.02668v2), implementation and experimental evaluation.
- [`yangl1996/riblt`](https://github.com/yangl1996/riblt), `mapping.go`, `encoder.go`, `sketch.go` and associated benchmarks.
- [`bitcoin-core/minisketch`](https://github.com/bitcoin-core/minisketch), `src/sketch_impl.h`, `README.md`, `doc/math.md` and `doc/protocoltips.md`.
- [Frobenius Additive Fast Fourier Transform](https://arxiv.org/abs/1802.03932) and [Faster Multiplication for Long Binary Polynomials](https://arxiv.org/abs/1708.09746).
- Alman, [*Faster Walsh–Hadamard Transform and Matrix Multiplication over Finite Fields Using Lookup Tables*](https://arxiv.org/abs/2211.04643). Local audit `astra_alman_2211_ecc_analysis.md`, §§1, 3.1.6, 5.1–5.5.
- Moschetti and Vassilevska Williams, *Below the Dual Exponent*. Local audit `astra_rect_mm_ecc_analysis.md`, §§1–2, Shard-EC analysis and EXP-06.
- `08_new_repos_pitch_astra.md`, Candidate D and Ocelot blueprint. `09_joint_new_repos_recommendation.md`, §4.2.
- `evidence_s1.txt`, captured upstream source excerpts, GF64 verification, BM/Half-GCD and trace recurrences, mapping simulations and prefix-work calculations.

---

## Shard 4 — Is replacing SipHash actually worth it?

**[Closed-Form Model] Yes, but the biggest opportunity is eliminating cryptographic hashing from the per-cell skip loop.** Changing the one-shot item hash comes second.

[Closed-Form Model] For a million 8-byte keys on a modeled 4.5 GHz AVX-512 machine, with a 17.5 ms optimized skip-and-update budget, the following are the potential gains.

| One-shot PRF | Hash time | Total build | Time saved | Throughput gain |
|---|---:|---:|---:|---:|
| SipHash-2-4-128 | 2.47 ms | 19.97 ms | — | — |
| SipHash-1-3-128 | 1.69 ms | 19.19 ms | 0.78 ms | +4.1% |
| **Chaskey-12** | **1.21 ms** | **18.71 ms** | **1.26 ms** | **+6.8%** |
| **Full AES-128** | **0.61 ms** | **18.11 ms** | **1.86 ms** | **+10.3%** |
| Reduced AES-4, illustrative | 0.28 ms | 17.78 ms | 2.19 ms | +12.3% |
| BLAKE3 keyed | 4.79 ms | 22.29 ms | −2.32 ms | −10.4% |

[Closed-Form Model] Meanwhile, saving **one cycle per skip** saves **3.016 ms** on this same machine. That exceeds the entire modeled cost of the baseline one-shot SipHash.

**[Proposed Experiment] My recommendation is to retain SipHash-2-4-128 as the universal compatibility baseline, benchmark Chaskey-12 as the strongest portable challenger, negotiate full AES-CMAC where supported, and replace the per-skip SipHash with a deterministic statistical generator after validating its mapping quality.**

---

## 1. What the local repositories actually contain

### 1.1 Ocelot currently specifies considerably more hashing

[Measured] The local Ocelot checkout contains three design documents and no encoder implementation or benchmark executable.

[Measured] The current design in `docs/plans/PLAN_CARBON.md` specifies the following.

| Source | Current design |
|---|---|
| `119–122` | Separate skip, checksum and VTC subkeys |
| `124–132` | Explicit 128-bit seed in the wire header and a 64-bit additive VTC |
| `143` | SipHash-2-4 per item **and another SipHash-2-4 per skip** |
| `165–168` | 32-bit default or optional 64-bit cell checksum |
| `170–174` | Odd-forced additive modular checksums |
| `189` | Full-stream residual verification before commit |
| `191–195` | Optional 32-syndrome PinSketch prefix |
| `210` | Proposed SIMD SipHash inside the cursor advancement loop |
| `226–233` | Planned ISA-specific backends |

[Closed-Form Model] Consequently, the current design and the requested optimized two-role architecture have different computational costs.

| Operation | Current proposed design | Optimized architecture |
|---|---:|---:|
| Mapping token | 1M SipHash calls | Combined PRF output |
| Cell checksum | 1M SipHash calls | Combined PRF output |
| Global VTC | 1M SipHash calls | Independent verifier or additional PRF output |
| Skip generation | 13.57M SipHash calls | 13.57M inexpensive PRNG steps |
| **Total cryptographic calls** | **16.57M** | **1–2M** |

[Closed-Form Model] This is an **8.3–16.6× reduction in cryptographic invocation count**, depending on the global verification design. The 16-byte and 32-byte whitening operations introduce additional work outside this count.

### 1.2 Wirehair V3 — exact source locations

[Measured] There is an important checkout discrepancy.

| Local checkout | Revision | Finding |
|---|---|---|
| `/home/catid/wave3/wirehair` | `98d6c23` | Current V3 uses SplitMix64 in its sparse engine |
| `/home/catid/wave3/wirehair-v3-pencil` | `54af38b` plus working-tree changes | Contains the requested SIMD SipHash kernels |

[Measured] In the requested `wirehair` checkout, the relevant implementation is:

- `codec/v3/wh3_internal.hpp:300–309` — complete SplitMix64 generator.
- `codec/v3/wh3_sparse_engine.hpp:1156–1163` — derives several deterministic seeds using SplitMix64.
- `WirehairCodec.cpp:94–114` — scalar SipRound.
- `WirehairCodec.cpp:134–140` — two independent fixed-key SipHash instances for duplicate fingerprinting.

[Measured] The actual SIMD implementations are in the sibling **`wirehair-v3-pencil/codec/v3/`** working tree. All references below refer to its inspected working-tree contents.

| ISA | File | Round | Complete kernel | Batch / counter |
|---|---|---|---|---|
| AVX-512 | `kernels/wh3_kernels_avx512.cpp` | `606–617` | `633–645` | `669–726` |
| AVX-512 interleaved | Same | `619–631` | `647–667` | `679–684`, `711–717` |
| AVX-512 GFNI | `kernels/wh3_kernels_avx512_gfni.cpp` | `825–850` | `852–886` | `888–947` |
| AVX2 | `kernels/wh3_kernels_avx2.cpp` | `614–633` | `635–651` | `658–706` |
| AVX2 GFNI | `kernels/wh3_kernels_avx2_gfni.cpp` | `536–555` | `557–576` | `578–624` |
| NEON | `kernels/wh3_kernels_neon.cpp` | `877–909` | `911–927` | `929–968` |
| Scalar | `kernels/wh3_kernels_scalar.cpp` | `121–136` | `533–562` | `564–591` |
| Scalar reference | `wh3_prf.cpp` | `24` onward | `1343–1366` | — |
| Domain-separated KDF | `wh3_prf.cpp` | — | `1368–1398` | — |

[Measured] The function signatures in `wh3_kernels.hpp:208–217` accept arrays of 64-bit messages and produce 64-bit outputs. The AVX-512 implementation interleaves two groups of eight independent messages. The inspected AVX2 and NEON batch functions process groups of four and two respectively.

[Measured] These are useful implementation starting points. They do **not** provide arbitrary 16/32-byte input hashing or the 128-bit SipHash variant required by the proposed architecture.

---

## 2. Separate Role A from Role B

### Role A — one keyed evaluation per item

[Proposed Experiment] Define a fixed-width, domain-separated item PRF producing two 64-bit words.

```math
F_{K_{\mathrm{item}}}(X) =
\left(
    h_{\mathrm{cell}}(X),
    s_{\mathrm{map}}(X)
\right).
```

[Proposed Experiment] Use the first word for the cell checksum and the second to initialize the deterministic skip generator. Retain an independently keyed global verifier unless the selected PRF produces sufficient additional output.

### Role B — deterministic expansion per hit

[Closed-Form Model] Under the current inclusion law, the expected hit count is

```math
U(m)=\sum_{i=0}^{m-1}\frac{2}{i+2}
=2(H_{m+1}-1).
```

[Closed-Form Model] Python arithmetic gives:

| Cells | Expected hits/key | Updates at 1M keys |
|---:|---:|---:|
| 16 | 4.879105 | 4.879M |
| 32 | 6.177596 | 6.178M |
| 64 | 7.518551 | 7.519M |
| 128 | 8.881798 | 8.882M |
| 512 | 11.636932 | 11.637M |
| 1,350 | 13.572372 | 13.572M |

[Closed-Form Model] The requested 4–6 updates/key corresponds more closely to 16–32 cells. A 128-cell prefix requires approximately 8.88 updates/key under the specified distribution.

### Which skip generator?

[Closed-Form Model] A keyed item PRF removes dependence on ordinary input structure. A subsequent deterministic generator can supply sampling randomness without a cryptographic evaluation on every step, provided the protocol does not depend on unpredictable future draws after the seed becomes observable.

| Generator | Approximate step structure | Assessment |
|---|---|---|
| Raw LCG | Multiply + add | Weak serial and lattice properties |
| SplitMix64 | Add, two multiplies, three shifts, three XORs | Strong portable candidate for statistical sampling |
| 64-bit ARX mixer | Several adds, rotates and XORs | Attractive on SIMD backends without fast 64-bit multiplication |
| SipHash-2-4 counter | Eight SipRounds for an 8-byte message | Expensive for this role |
| AES counter | Ten AES rounds per block | Attractive where cryptographic stream generation is required |

[Measured] Wirehair's `Wh3SplitMix64::next()` at `wirehair/codec/v3/wh3_internal.hpp:304–309` already provides a precise, small implementation suitable for an experimental reference.

[Closed-Form Model] Under uniformly distributed 64-bit item seeds, the expected number of equal-seed pairs is

```math
\mathbb{E}[C] =
\frac{N(N-1)}{2^{65}}.
```

| Population | Expected equal-seed pairs |
|---|---:|
| 1,000 differing keys | $`2.708\times10^{-14}`$ |
| 1,000,000 keys | $`2.711\times10^{-8}`$ |

[Closed-Form Model] Equal seeds produce identical mapping streams. This probability is small for ordinary workloads. It does not establish independence of successive samples or resistance to adversarial seed selection.

[Proposed Experiment] Start with SplitMix64 and retain the exact integer skip sampler. Compare against the cryptographic counter reference on inclusion probabilities, pairwise overlap, decoding failure tails, and required cells per difference. Evaluate an ARX alternative specifically for AVX2 and baseline NEON.

---

## 3. Exact arithmetic instruction accounting

### 3.1 Wirehair's existing SipHash-2-4

[Measured] Each mathematical SipRound contains four additions, four XORs and six rotations.

[Closed-Form Model] Counting the inspected intrinsics and expanding rotate helpers gives the following arithmetic-operation counts. These exclude loads, stores, loop control, register moves, initialization and counter generation.

| Backend | Adds | XORs | Rotation operations | Total/round | Lanes | Operations/key/round |
|---|---:|---:|---:|---:|---:|---:|
| AVX-512 | 4 | 4 | 6 | 14 | 8 | 1.75 |
| AVX2 | 4 | 4 | 12 | 20 | 4 | 5.00 |
| NEON, literal source | 4 | 4 | 14 | 22 | 2 | 11.00 |
| Scalar, native rotates | 4 | 4 | 6 | 14 | 1 | 14.00 |

[Measured] AVX2 uses three shift/shift/OR rotations, two 32-bit shuffles and one byte shuffle. NEON expresses four rotations as shift/shift/OR and two as `vrev64q_u32`. AVX-512 directly expresses all six rotations.

[Closed-Form Model] For the existing eight-byte-input, 64-bit-output kernel, eight rounds plus message injection and final combination give:

| Backend | Operations/batch | Operations/key |
|---|---:|---:|
| AVX-512 | 119 | 14.875 |
| AVX2 | 168 | 42 |
| NEON, literal source | 184 | 92 |
| Scalar | 120 | 120 |

[Closed-Form Model] The AVX-512 final XOR reduction uses `VPTERNLOGQ` followed by XOR, saving one operation.

[Proposed Experiment] NEON can target 17 operations per round using three shift-and-insert rotations, two `REV64` operations and a byte-table rotation. This is an optimized schedule assumption used below. Actual compiler output requires separate verification.

### 3.2 SipHash-128 finalization correction

**[Closed-Form Model] Standard SipHash-2-4-128 requires four additional finalization rounds relative to SipHash-2-4-64. The proposed two-round increment is incorrect.**

[Closed-Form Model] The extended-output construction initializes with `v1 ^= 0xee`, uses `v2 ^= 0xee` before the first finalization, and uses `v1 ^= 0xdd` before another complete finalization.

[Closed-Form Model] For aligned input length $`L`$, including the final length word:

```math
w=\frac{L}{8}+1
```

```math
R_{64}=cw+d,\qquad
R_{128}=cw+2d.
```

| Variant | 8 B | 16 B | 32 B |
|---|---:|---:|---:|
| SipHash-2-4-64 | 8 | 10 | 14 |
| Two independent SipHash-2-4-64 | 16 | 20 | 28 |
| **SipHash-2-4-128** | **12** | **14** | **18** |
| SipHash-1-3-64 | 5 | 6 | 8 |
| **SipHash-1-3-128** | **8** | **9** | **11** |

[Closed-Form Model] SipHash-2-4-128 saves 25%, 30% and 35.7% of round work compared with two independent 64-bit evaluations.

### 3.3 Chaskey-12

[Closed-Form Model] Chaskey operates on four 32-bit state words. Its permutation round has four additions, four XORs and six rotations by 5, 16, 8, 13, 7 and 16 bits.

[Closed-Form Model] A structure-of-arrays implementation processes twice as many independent items as 64-bit SipHash.

| Backend | SipHash lanes | Chaskey lanes | Chaskey operations/round |
|---|---:|---:|---:|
| AVX-512 | 8 | 16 | 14 |
| AVX2 | 4 | 8 | 20 |
| NEON | 2 | 4 | 17 |
| WASM SIMD128 | 2 | 4 | 20 |

[Closed-Form Model] Using precomputed session subkeys, one permutation for 8/16-byte messages, two for 32-byte messages, and explicit input/output whitening gives the following operation counts per SIMD batch.

| Backend | Sip24-128 | Sip13-128 | Chaskey-12 | BLAKE3 keyed |
|---|---:|---:|---:|---:|
| AVX-512 | 178 / 208 / 268 | 122 / 138 / 170 | 174 / 176 / 352 | 690 / 704 / 732 |
| AVX2 | 252 / 294 / 378 | 172 / 194 / 238 | 246 / 248 / 496 | 914 / 928 / 956 |
| Optimized NEON | 216 / 252 / 324 | 148 / 167 / 205 | 210 / 212 / 424 | 802 / 816 / 844 |
| WASM SIMD128 | 252 / 294 / 378 | 172 / 194 / 238 | 246 / 248 / 496 | 914 / 928 / 956 |

[Closed-Form Model] Each triplet represents **8 / 16 / 32-byte inputs**. The BLAKE3 count assumes 56 G functions, constant-zero message additions eliminated and four output words extracted.

[Closed-Form Model] These are exact counts for the specified arithmetic schedules. They are not measured machine-instruction counts or processor cycle counts.

---

## 4. Head-to-head performance matrix

### 4.1 Model assumptions

[Measured] No local Ocelot performance samples exist. The operating restrictions preclude compiling or running candidate implementations. The only historical timing used below is the reported 294 ms reference benchmark recorded in `docs/plans/COMPETITORS_AND_BENCHMARKS_CARBON.md:160`.

**[Closed-Form Model] Every cycle figure below is a conditional throughput estimate. Exact hardware cycles cannot be established from intrinsic counts alone.**

[Closed-Form Model] I use the following explicit arithmetic-throughput scenarios.

| ID | Machine scenario | Clock | Effective vector operations/cycle |
|---|---|---:|---:|
| Z | AVX-512 + VAES | 4.5 GHz | 2 |
| Y | AVX2 + AES-NI | 4.5 GHz | 2 |
| N | ARMv8.0-A NEON, no Crypto | 2.5 GHz | 2 |
| A | Apple / Grace / Neoverse with AES | 3.5 GHz | 3 |
| W | WASM SIMD128 | 3.0 GHz equivalent | 2 |

[Closed-Form Model] For the ARX candidates:

```math
C_{\mathrm{key}} =
\frac{I_{\mathrm{batch}}}
{\mathrm{lanes}\cdot\mathrm{effective\ issue\ rate}}.
```

[Closed-Form Model] The schedule assumes sufficient independent work to hide dependencies, full batches, precomputed session constants and no spills. It excludes input transposition, cache effects, dependency stalls and dispatch. Zen 4, Zen 5, Ice Lake, SPR and different ARM cores will not share identical throughput.

[Closed-Form Model] AES uses separate hardware-throughput assumptions. HighwayHash and the noncryptographic alternatives use illustrative operation budgets, with substantially lower confidence. Software AES uses a sensitivity scenario of 160 vector operations per round per eight blocks plus 160 operations for setup and transposition.

### 4.2 Cycles per key — all candidates

**[Closed-Form Model] Entries are cycles/key for 8 / 16 / 32-byte inputs. Lower is better.**

| Candidate | Z — AVX-512 | Y — AVX2 | N — NEON baseline | A — ARM Crypto | W — WASM |
|---|---:|---:|---:|---:|---:|
| SipHash-2-4-128 | 11.13 / 13 / 16.75 | 31.50 / 36.75 / 47.25 | 54 / 63 / 81 | 36 / 42 / 54 | 63 / 73.50 / 94.50 |
| SipHash-1-3-128 | 7.63 / 8.63 / 10.63 | 21.50 / 24.25 / 29.75 | 37 / 41.75 / 51.25 | 24.67 / 27.83 / 34.17 | 43 / 48.50 / 59.50 |
| **AES-128 full** | **2.75 / 2.75 / 5.50** | **11 / 11 / 22** | 110 / 110 / 220 | **10.50 / 10.50 / 21** | 110 / 110 / 220 |
| AES-4 illustrative | 1.25 / 1.25 / 2.50 | 5 / 5 / 10 | 50 / 50 / 100 | 4.50 / 4.50 / 9 | 50 / 50 / 100 |
| HighwayHash-128 | 26.25 / 26.25 / 25.25 | 52.50 / 52.50 / 50.50 | 119 / 119 / 115 | 79.33 / 79.33 / 76.67 | 119 / 119 / 115 |
| BLAKE3 keyed | 21.56 / 22 / 22.88 | 57.13 / 58 / 59.75 | 100.25 / 102 / 105.50 | 66.83 / 68 / 70.33 | 114.25 / 116 / 119.50 |
| **Chaskey-12** | **5.44 / 5.50 / 11** | **15.38 / 15.50 / 31** | **26.25 / 26.50 / 53** | **17.50 / 17.67 / 35.33** | **30.75 / 31 / 62** |
| XXH3-128 proxy | 9 / 14 / 18 | 9 / 14 / 18 | 10 / 16 / 20 | 10 / 16 / 20 | 16 / 28 / 32 |
| Two-domain rapidhash proxy | 10 / 14 / 20 | 10 / 14 / 20 | 12 / 16 / 24 | 12 / 16 / 24 | 24 / 28 / 48 |

[Closed-Form Model] The HighwayHash row assumes one message update, six finalization updates, permutation overhead and remainder handling. The noncryptographic rows are algebraic multiply-cost proxies, not instruction schedules extracted from local implementations. Their precise rankings should carry little weight until benchmarked.

### 4.3 Candidate-by-candidate judgment

#### 1. SipHash-2-4

[Closed-Form Model] Existing implementation experience, straightforward 64-bit scalar fallback and established keyed-hashing usage make this the lowest-risk compatibility choice.

[Closed-Form Model] Its major weakness is the 64-bit lane width. Baseline NEON and WASM only process two independent messages per vector.

#### 2. SipHash-1-3

[Closed-Form Model] The modeled hash-only speedup over SipHash-2-4-128 is remarkably consistent.

| Input | Hash-only speedup |
|---|---:|
| 8 B | 1.46–1.47× |
| 16 B | 1.51–1.52× |
| 32 B | 1.58–1.59× |

[Closed-Form Model] Short-lived session keys reduce exposure to accumulated queries. They do not restore the security margin removed by reducing rounds. The reduced-round 128-bit-output variant also merits separate cryptographic review.

[Proposed Experiment] Benchmark it as a low-effort comparison. I would avoid freezing it as the public adversarial default for a modeled 0.78 ms saving on the AVX-512 workload.

#### 3. AES-128

[Closed-Form Model] Full AES-128 requires nine ordinary AES rounds and a final round, plus initial key addition. Four independent AES blocks fit into a 512-bit VAES vector.

[Closed-Form Model] The requested construction $`E_K(m)\oplus m`$ is an MMO-style feed-forward construction under a fixed key. The terminology matters because Davies–Meyer conventionally uses the message as the cipher key.

[Proposed Experiment] Use **AES-CMAC with precomputed session subkeys** for a production profile. It handles partial, complete and multiple blocks with a specified construction. Avoid inventing a two-block combination rule.

[Closed-Form Model] The hardware estimates in the matrix approximate the corresponding block work. A 32-byte CMAC has a two-block dependency within each item, requiring inter-item batching to reach throughput.

[Closed-Form Model] Reduced-round AES, GxHash and aHash have different constructions and security properties. The illustrative AES-4 row represents four-round computation, not a benchmark or security characterization of either library.

[Closed-Form Model] Even granting the requested optimistic **1.2–3.5 cycles/key** range for hardware reduced-round mixing and **35–60 cycles/key** for software mixing, the portability penalty is substantial.

| Scenario | Hardware-fast assumption | Software assumption |
|---|---:|---:|
| AVX-512, 4.5 GHz | 0.27–0.78 ms | — |
| ARM Crypto, 3.5 GHz | 0.34–1.00 ms | — |
| ARM baseline, 2.5 GHz | — | 14–24 ms |
| WASM, 3.0 GHz | — | 11.67–20 ms |

[Closed-Form Model] These ranges cannot be assumed for full AES-128. ARM's `AESE` and `AESMC` are separate operations, and WASM SIMD128 has no standard AES-round instruction.

**[Proposed Experiment] Never give unreviewed reduced-round AES mixing a public cryptographic PRF profile.**

#### 4. HighwayHash

[Closed-Form Model] HighwayHash has a 32-byte key and 32-byte packet size. Its four 256-bit state vectors occupy 128 bytes of logical state.

[Closed-Form Model] For messages of 8–32 bytes, setup, remainder handling and six finalization iterations for 128-bit output dominate. Its long-buffer throughput is a poor predictor of this workload.

[Proposed Experiment] Drop it from the initial implementation shortlist. Reconsider only if actual short-message measurements contradict the model.

#### 5. BLAKE3 keyed

[Closed-Form Model] All three input widths fit into one compression block. A batched implementation can process 16 independent inputs with AVX-512, eight with AVX2 and four with NEON or WASM SIMD128.

[Closed-Form Model] BLAKE3's useful advantage is its wide output. One compression can supply the mapping seed, checksum and independent-looking additional verifier material.

[Closed-Form Model] The model changes meaningfully when comparing all three 64-bit outputs rather than only two.

| Input, AVX-512 | Three Sip24-64 calls | Sip24-128 + Sip24-64 | BLAKE3, 192 bits extracted |
|---|---:|---:|---:|
| 8 B | 4.96 ms | 4.13 ms | 4.81 ms |
| 16 B | 6.21 ms | 4.96 ms | 4.90 ms |
| 32 B | 8.71 ms | 6.63 ms | **5.10 ms** |

[Closed-Form Model] BLAKE3 becomes a credible candidate for large items when consolidating three outputs. Its keyed mode requires a 256-bit key. Expanding a 128-bit session secret into that key does not create 256 bits of secret entropy. A 256-bit digest also has approximately 128-bit generic collision resistance, and truncated outputs retain their corresponding shorter security bounds.

[Proposed Experiment] Include BLAKE3 in the 32-byte-key and combined-verification benchmarks.

#### 6. Chaskey-12

**[Closed-Form Model] This is the most interesting universal alternative.**

[Closed-Form Model] Chaskey's lightweight 128-bit ARX permutation, associated with ISO/IEC 29192-6, needs no AES or polynomial-multiply instructions.

| Input | Chaskey vs Sip24 | Chaskey vs Sip13 |
|---|---:|---:|
| 8 B | Approximately 2.05× | Approximately 1.40× |
| 16 B | Approximately 2.36–2.38× | Approximately 1.56–1.58× |
| 32 B | Approximately 1.52–1.53× | Approximately 0.96–0.97× |

[Closed-Form Model] The 32-byte reversal follows from crossing Chaskey's 16-byte block boundary. It now requires 24 rounds.

[Closed-Form Model] Chaskey is a MAC construction with a 128-bit block size. Its multi-query security analysis must account for birthday-type bounds. A 128-bit tag should not be interpreted as an unconditional 128-bit security guarantee at arbitrary query volumes.

[Proposed Experiment] Implement and measure Chaskey-12 first among the new portable cryptographic candidates.

#### 7. XXH3 and rapidhash

[Closed-Form Model] Scalar 64×64-to-128 multiplication is useful on x86-64 and ARM64. AVX2 has no direct packed 64×64-to-128 operation. WASM SIMD128 also makes this operation awkward.

[Closed-Form Model] Consequently, a fast scalar noncryptographic hash can lose to a well-batched cryptographic hash on AVX-512.

[Proposed Experiment] Restrict these algorithms to an explicitly enabled `OCELOT_PRF_TRUSTED_FAST` profile. Prefer a well-specified 128-bit output construction such as XXH3-128 over calling a 64-bit hash twice without a documented domain separation rule.

---

## 5. Amdahl's Law — where the milliseconds go

### 5.1 Equations and budgets

[Closed-Form Model] For one million keys and frequency $`f`$ expressed in GHz:

```math
T_{\mathrm{hash,ms}}=\frac{C_{\mathrm{key}}}{f}
```

```math
T_{\mathrm{skip,ms}}=\frac{13.57 C_{\mathrm{update}}}{f}
```

```math
T_{\mathrm{total}}=T_{\mathrm{hash}}+T_{\mathrm{skip}}
```

```math
\mathrm{ThroughputGain}=
100\left(\frac{T_{\mathrm{Sip24}}}{T_{\mathrm{candidate}}}-1\right).
```

[Closed-Form Model] These tables report throughput gain. For example, a 20% throughput gain corresponds to a 16.67% reduction in elapsed time.

[Closed-Form Model] Case 1 fixes the SipHash baseline total at 294 ms and subtracts its modeled hash time to construct a counterfactual non-hash budget. Case 2 uses the selected midpoint-style slab budgets. Case 3 scales those budgets by the exact cumulative inclusion law.

| ISA | Case 1 non-hash | Case 2 skip + XOR | Cycles/update | Case 3, 32 cells | Case 3, 128 cells |
|---|---:|---:|---:|---:|---:|
| Z | 291.53 ms | 17.50 ms | 5.80 | 7.97 ms | 11.45 ms |
| Y | 287.00 ms | 25.00 ms | 8.29 | 11.38 ms | 16.36 ms |
| N | 272.40 ms | 37.50 ms | 6.91 | 17.07 ms | 24.54 ms |
| A | 283.71 ms | 20.00 ms | 5.16 | 9.10 ms | 13.09 ms |
| W | 273.00 ms | 37.50 ms | 8.29 | 17.07 ms | 24.54 ms |

[Closed-Form Model] These optimized budgets are aggressive. They must cover PRNG advancement, exact skip calculation, slab scheduling and cell mutation. They exclude separately charged global verification, BCH arithmetic, key whitening and other fixed costs.

### 5.2 Complete eight-byte results

**[Closed-Form Model] All times are milliseconds. Each case column contains total time followed by throughput gain versus SipHash-2-4-128. The preceding table supplies the corresponding `skip_plus_l1d_xor_ms`.**

#### Z — AVX-512 + VAES, 4.5 GHz

| Candidate | Hash | 294 ms case | Slab | 32 cells | 128 cells |
|---|---:|---:|---:|---:|---:|
| Sip24 | 2.47 | 294.00 | 19.97 | 10.44 | 13.93 |
| Sip13 | 1.69 | 293.22 +0.3% | 19.19 +4.1% | 9.66 +8.1% | 13.15 +5.9% |
| **AES** | **0.61** | 292.14 +0.6% | **18.11 +10.3%** | **8.58 +21.7%** | **12.07 +15.4%** |
| AES-4 | 0.28 | 291.81 +0.8% | 17.78 +12.3% | 8.24 +26.6% | 11.73 +18.7% |
| HighwayHash | 5.83 | 297.36 −1.1% | 23.33 −14.4% | 13.80 −24.4% | 17.29 −19.4% |
| BLAKE3 | 4.79 | 296.32 −0.8% | 22.29 −10.4% | 12.76 −18.2% | 16.25 −14.3% |
| **Chaskey** | **1.21** | 292.74 +0.4% | **18.71 +6.8%** | 9.18 +13.8% | 12.66 +10.0% |
| XXH3 proxy | 2.00 | 293.53 +0.2% | 19.50 +2.4% | 9.97 +4.7% | 13.45 +3.5% |
| Rapid proxy | 2.22 | 293.75 +0.1% | 19.72 +1.3% | 10.19 +2.5% | 13.68 +1.8% |

#### Y — AVX2 + AES-NI, 4.5 GHz

| Candidate | Hash | 294 ms case | Slab | 32 cells | 128 cells |
|---|---:|---:|---:|---:|---:|
| Sip24 | 7.00 | 294.00 | 32.00 | 18.38 | 23.36 |
| Sip13 | 4.78 | 291.78 +0.8% | 29.78 +7.5% | 16.16 +13.8% | 21.14 +10.5% |
| **AES** | **2.44** | 289.44 +1.6% | **27.44 +16.6%** | **13.83 +33.0%** | **18.81 +24.2%** |
| AES-4 | 1.11 | 288.11 +2.0% | 26.11 +22.6% | 12.49 +47.1% | 17.47 +33.7% |
| HighwayHash | 11.67 | 298.67 −1.6% | 36.67 −12.7% | 23.05 −20.2% | 28.03 −16.6% |
| BLAKE3 | 12.69 | 299.69 −1.9% | 37.69 −15.1% | 24.08 −23.7% | 29.06 −19.6% |
| **Chaskey** | **3.42** | 290.42 +1.2% | **28.42 +12.6%** | 14.80 +24.2% | 19.78 +18.1% |
| XXH3 proxy | 2.00 | 289.00 +1.7% | 27.00 +18.5% | 13.38 +37.4% | 18.36 +27.2% |
| Rapid proxy | 2.22 | 289.22 +1.7% | 27.22 +17.6% | 13.60 +35.1% | 18.59 +25.7% |

#### N — baseline ARMv8.0-A NEON, 2.5 GHz

| Candidate | Hash | 294 ms case | Slab | 32 cells | 128 cells |
|---|---:|---:|---:|---:|---:|
| Sip24 | 21.60 | 294.00 | 59.10 | 38.67 | 46.14 |
| Sip13 | 14.80 | 287.20 +2.4% | 52.30 +13.0% | 31.87 +21.3% | 39.34 +17.3% |
| AES software | 44.00 | 316.40 −7.1% | 81.50 −27.5% | 61.07 −36.7% | 68.54 −32.7% |
| AES-4 software | 20.00 | 292.40 +0.5% | 57.50 +2.8% | 37.07 +4.3% | 44.54 +3.6% |
| HighwayHash | 47.60 | 320.00 −8.1% | 85.10 −30.6% | 64.67 −40.2% | 72.14 −36.0% |
| BLAKE3 | 40.10 | 312.50 −5.9% | 77.60 −23.8% | 57.17 −32.4% | 64.64 −28.6% |
| **Chaskey** | **10.50** | 282.90 +3.9% | **48.00 +23.1%** | **27.57 +40.3%** | **35.04 +31.7%** |
| XXH3 proxy | 4.00 | 276.40 +6.4% | 41.50 +42.4% | 21.07 +83.5% | 28.54 +61.7% |
| Rapid proxy | 4.80 | 277.20 +6.1% | 42.30 +39.7% | 21.87 +76.8% | 29.34 +57.3% |

#### A — Apple Silicon / Grace / Neoverse Crypto, 3.5 GHz

| Candidate | Hash | 294 ms case | Slab | 32 cells | 128 cells |
|---|---:|---:|---:|---:|---:|
| Sip24 | 10.29 | 294.00 | 30.29 | 19.39 | 23.38 |
| Sip13 | 7.05 | 290.76 +1.1% | 27.05 +12.0% | 16.15 +20.0% | 20.14 +16.1% |
| **AES** | **3.00** | 286.71 +2.5% | **23.00 +31.7%** | **12.10 +60.2%** | **16.09 +45.3%** |
| AES-4 | 1.29 | 285.00 +3.2% | 21.29 +42.3% | 10.39 +86.6% | 14.38 +62.6% |
| HighwayHash | 22.67 | 306.38 −4.0% | 42.67 −29.0% | 31.77 −39.0% | 35.76 −34.6% |
| BLAKE3 | 19.10 | 302.81 −2.9% | 39.10 −22.5% | 28.20 −31.2% | 32.19 −27.4% |
| **Chaskey** | **5.00** | 288.71 +1.8% | **25.00 +21.1%** | 14.10 +37.5% | 18.09 +29.2% |
| XXH3 proxy | 2.86 | 286.57 +2.6% | 22.86 +32.5% | 11.96 +62.1% | 15.95 +46.6% |
| Rapid proxy | 3.43 | 287.14 +2.4% | 23.43 +29.3% | 12.53 +54.7% | 16.52 +41.5% |

#### W — WASM SIMD128, 3.0 GHz

| Candidate | Hash | 294 ms case | Slab | 32 cells | 128 cells |
|---|---:|---:|---:|---:|---:|
| Sip24 | 21.00 | 294.00 | 58.50 | 38.07 | 45.54 |
| Sip13 | 14.33 | 287.33 +2.3% | 51.83 +12.9% | 31.40 +21.2% | 38.88 +17.1% |
| AES software | 36.67 | 309.67 −5.1% | 74.17 −21.1% | 53.74 −29.2% | 61.21 −25.6% |
| AES-4 software | 16.67 | 289.67 +1.5% | 54.17 +8.0% | 33.74 +12.8% | 41.21 +10.5% |
| HighwayHash | 39.67 | 312.67 −6.0% | 77.17 −24.2% | 56.74 −32.9% | 64.21 −29.1% |
| BLAKE3 | 38.08 | 311.08 −5.5% | 75.58 −22.6% | 55.15 −31.0% | 62.63 −27.3% |
| **Chaskey** | **10.25** | 283.25 +3.8% | **47.75 +22.5%** | **27.32 +39.3%** | **34.79 +30.9%** |
| XXH3 proxy | 5.33 | 278.33 +5.6% | 42.83 +36.6% | 22.40 +69.9% | 29.88 +52.4% |
| Rapid proxy | 8.00 | 281.00 +4.6% | 45.50 +28.6% | 25.07 +51.9% | 32.54 +39.9% |

### 5.3 Larger keys — optimized slab

[Closed-Form Model] Holding the non-hash budget constant isolates the effect of wider inputs. Real wider-cell updates and whitening will increase total time.

| ISA | Input | Sip24 total | Sip13 total | AES total | Chaskey total |
|---|---:|---:|---:|---:|---:|
| Z | 16 B | 20.39 | 19.42 +5.0% | **18.11 +12.6%** | 18.72 +8.9% |
| Z | 32 B | 21.22 | 19.86 +6.9% | **18.72 +13.4%** | 19.94 +6.4% |
| Y | 16 B | 33.17 | 30.39 +9.1% | **27.44 +20.9%** | 28.44 +16.6% |
| Y | 32 B | 35.50 | 31.61 +12.3% | **29.89 +18.8%** | 31.89 +11.3% |
| N | 16 B | 62.70 | 54.20 +15.7% | 81.50 −23.1% | **48.10 +30.4%** |
| N | 32 B | 69.90 | **58.00 +20.5%** | 125.50 −44.3% | 58.70 +19.1% |
| A | 16 B | 32.00 | 27.95 +14.5% | **23.00 +39.1%** | 25.05 +27.8% |
| A | 32 B | 35.43 | 29.76 +19.0% | **26.00 +36.3%** | 30.10 +17.7% |
| W | 16 B | 62.00 | 53.67 +15.5% | 74.17 −16.4% | **47.83 +29.6%** |
| W | 32 B | 69.00 | **57.33 +20.3%** | 110.83 −37.7% | 58.17 +18.6% |

### 5.4 How much of the build is hashing?

[Closed-Form Model] The maximum elapsed-time reduction achievable by making Role A completely free equals its original time fraction.

| ISA | 294 ms case | Optimized slab | 32 cells | 128 cells |
|---|---:|---:|---:|---:|
| Z | 0.84% | 12.38% | 23.68% | 17.75% |
| Y | 2.38% | 21.88% | 38.08% | 29.96% |
| N | 7.35% | 36.55% | 55.86% | 46.81% |
| A | 3.50% | 33.96% | 53.05% | 44.00% |
| W | 7.14% | 35.90% | 55.16% | 46.11% |

[Closed-Form Model] The suggested 25–55% hash fraction is plausible for short prefixes on several targets. It is not universal.

[Measured] The planned Packet-0 PinSketch computes 32 odd-power syndromes and sends 16 initial RIBLT cells, according to `PLAN_CARBON.md:191–195`.

[Closed-Form Model] A real PinSketch build incurs substantial finite-field arithmetic in addition to the short-prefix cost. Its hash fraction cannot be inferred from the RIBLT update count alone.

---

## 6. The much larger opportunity — Role B

[Closed-Form Model] Applying the same throughput assumptions to the existing eight-byte SipHash-2-4-64 counter primitive gives:

| ISA | SipHash cycles/draw | 13.57M draws | Entire proposed skip budget | Saving per cycle removed |
|---|---:|---:|---:|---:|
| AVX-512 | 7.44 | 22.43 ms | 17.50 ms | 3.016 ms |
| AVX2 | 21.00 | 63.33 ms | 25.00 ms | 3.016 ms |
| ARM baseline | 36.00 | 195.41 ms | 37.50 ms | 5.428 ms |
| ARM Crypto | 24.00 | 93.05 ms | 20.00 ms | 3.877 ms |
| WASM | 42.00 | 189.98 ms | 37.50 ms | 4.523 ms |

[Closed-Form Model] Even these estimates are optimistic for the current proposed counter construction. Wirehair batches consecutive counters under one key. Ocelot's design changes one key word according to the individual item's mapping token, introducing additional state preparation.

**[Closed-Form Model] The modeled per-skip SipHash alone exceeds the entire proposed skip-and-update budget on every ISA.**

[Closed-Form Model] On AVX-512, saving just **0.617 cycles per update** yields the same 1.86 ms benefit as replacing the entire one-shot SipHash with full AES.

[Closed-Form Model] The requested ranges imply demanding total update budgets.

| Platform | Skip + XOR target | Available cycles/update |
|---|---:|---:|
| Zen 4/5, 4.5 GHz | 10–25 ms | 3.32–8.29 |
| Baseline ARM, 2.5 GHz | 25–50 ms | 4.61–9.21 |
| ARM Crypto, 3.5 GHz | 10–25 ms | 2.58–6.45 |
| WASM, 3.0 GHz | 25–50 ms | 5.53–11.05 |

[Proposed Experiment] Treat the feasibility of those budgets as an independent performance gate. Exact division and square-root correction, SIMD lane utilization, conflicting cell writes and slab transitions all need measurement.

---

## 7. Security implications of `yangl1996/riblt#3`

### Interactive reconciliation

[Closed-Form Model] Taking the supplied issue summary as the threat model, changing an unkeyed hash from SipHash to SHA-256 or BLAKE3 leaves the algebraic weakness of XOR aggregation intact.

[Closed-Form Model] A more important distinction is whether an adversarial participant can select its input after learning the session randomness.

**[Measured] Ocelot's planned header explicitly transmits the 128-bit seed in bytes 8–23 (`PLAN_CARBON.md:130–131`).**

[Closed-Form Model] A transmitted seed is public to the receiving peer. Deriving subkeys from it does not make those subkeys secret from that peer. Even TLS-exported material may be available to both protocol participants.

[Proposed Experiment] Require the following protocol properties for adversarial reconciliation:

1. Bind the relevant input sets before exposing unpredictable session randomness.
2. Derive domain-separated item, verification and whitening keys.
3. Verify the complete received residual, including the BCH escape state.
4. Require independent global verification before accepting reconciliation.
5. Bind the negotiated PRF profile, protocol version and item width to the authenticated session transcript.

[Closed-Form Model] These properties address the distinction between computationally strong hashing and the timing of an adaptive peer's choices. A keyed PRF alone cannot establish that a malicious peer has honestly represented its underlying set.

### Static, pre-published sketches

[Closed-Form Model] A fixed public seed does not support the same unpredictability argument. Static sketches require an independently trustworthy whole-set commitment.

[Proposed Experiment] Evaluate the following according to whether incremental updates are required:

| Verification method | Suitable application |
|---|---|
| Canonical cryptographic digest or authenticated Merkle root | Static committed sets |
| MuHash | Incremental multiset commitment |
| LtHash | Incremental verification with larger state |
| Reviewed elliptic-curve multiset hash | Compact group-based incremental verification |
| Wide modular AdHash | Candidate requiring explicit parameter and security analysis |

[Closed-Form Model] A 256-bit modular accumulator does not automatically provide 256-bit collision security. The multiset construction and its concrete security bounds matter.

### XOR-linear checksums

[Closed-Form Model] An exactly linear checksum over $`\mathbb F_2`$ satisfies

```math
h(x_1\oplus\cdots\oplus x_n)
=
h(x_1)\oplus\cdots\oplus h(x_n).
```

[Closed-Form Model] Consequently, an XOR-aggregated checksum of this kind provides no independent purity information. For a nonsingleton aggregate that passes the count condition, the linear checksum equality is automatic. Fixed-length affine variants have the corresponding problem for odd-cardinality aggregates.

[Proposed Experiment] Exclude CRC, raw GHASH-style linear maps and linear finite-field polynomial fingerprints from the XOR purity-check role. They remain useful for other algorithmic purposes.

### Ocelot's existing additive checksum

[Measured] Ocelot already proposes signed modular addition for its per-cell checksum and global verification. This changes the algebra relative to the original XOR `hashSum`.

[Closed-Form Model] Odd-forcing a 32-bit hash leaves only 31 variable bits. The design document's unconditional $`2^{-32}`$ transient collision statement should therefore be revisited. Likewise, a 64-bit checksum cannot guarantee zero transient collisions.

[Closed-Form Model] A 64-bit additive VTC can be a useful probabilistic error detector under appropriate independence and input-commitment assumptions. It is insufficient as a general-purpose publicly keyed, collision-resistant set commitment.

---

## 8. Recommended Ocelot wire profiles

**[Proposed Experiment] Reserve three algorithm identifiers before freezing the wire format.**

| ID | Name | Item PRF | Skip generator | Eligibility |
|---:|---|---|---|---|
| **0** | `OCELOT_PRF_PORTABLE_V1` | SipHash-2-4-128 | SplitMix64, subject to validation | Mandatory universal profile |
| **1** | `OCELOT_PRF_AES128_V1` | Full AES-CMAC-128 | Same validated generator | Explicit bilateral negotiation |
| **2** | `OCELOT_PRF_TRUSTED_FAST` | XXH3-128 with a frozen algorithm version and seed mapping | Same validated generator | Explicit trusted-cluster opt-in |

[Proposed Experiment] Reserve ID 3 for future assignment. Chaskey-12 should compete for the universal default before wire-format freeze. If it clears the performance and cryptographic review gates, promote it to ID 0 before release or assign a new permanent identifier afterward.

### Exact interoperability requirements

[Proposed Experiment] Specify the following for all profiles:

- Canonical input bytes and fixed item width.
- A domain-separated item subkey.
- Exact algorithm version, padding and finalization.
- First output word as the cell-checksum source.
- Second output word as the mapping seed.
- Explicit little-endian word extraction.
- Exact skip-generator initialization, increment and draw numbering.
- Independent global verification.
- Rejection of unsupported or disallowed profiles.

[Measured] The current header design at `PLAN_CARBON.md:128` allocates bits 24–27 to the cell profile and bit 28 to Packet-0 PinSketch.

[Proposed Experiment] Allocate bits 29–30 to `prf_profile_id`, leaving bit 31 reserved, after reconciling the header's magic and version encoding. This preserves the proposed 32-byte header size.

[Closed-Form Model] Both peers must select the same PRF and skip generator. CPU dispatch may change how an algorithm is executed while preserving identical output bytes.

[Proposed Experiment] Disable profile 2 by default and disallow silent fallback from a cryptographic profile to profile 2.

### Accounting for the independent VTC

[Closed-Form Model] Retaining an extra SipHash-2-4-64 evaluation for global verification gives a more conservative estimate for the proposed production design.

| ISA | Sip24-128 + VTC | AES + VTC | Chaskey + VTC |
|---|---:|---:|---:|
| AVX-512 | 21.63 ms | **19.76 ms +9.4%** | 20.36 ms +6.2% |
| AVX2 | 36.67 ms | **32.11 ms +14.2%** | 33.08 ms +10.8% |
| ARM baseline | 73.50 ms | 95.90 ms −23.4% | **62.40 ms +17.8%** |
| ARM Crypto | 37.14 ms | **29.86 ms +24.4%** | 31.86 ms +16.6% |
| WASM | 72.50 ms | 88.17 ms −17.8% | **61.75 ms +17.4%** |

[Closed-Form Model] This accounting reinforces the attractiveness of evaluating wider-output PRFs for large keys.

---

## 9. What I would benchmark first

[Proposed Experiment] I would run four experiments in this order.

| Priority | Experiment | Proposed acceptance criterion |
|---|---|---|
| **P0** | Per-skip SipHash versus SplitMix64 and an ARX generator | Material build reduction with equivalent mapping and decoding distributions |
| **P1** | Sip24-128 versus Chaskey-12 | At least 10% whole-build improvement on two portable targets |
| **P2** | Full AES-CMAC versus the portable winner | At least 10% whole-build improvement on supported hardware |
| **P3** | Three-output keyed BLAKE3 for 16/32-byte keys | Faster than combined item PRF and independent VTC |

[Proposed Experiment] The benchmark matrix should include all three item widths, 16/32/128/1,350 cells, scalar tails, contiguous and scattered input, realistic interleaving with slab processing, and cross-ISA known-answer vectors.

[Proposed Experiment] Report cycles/key, cycles/update, hash-only milliseconds, complete build milliseconds, p50/p95/p99, and decoder success probability at the same cell count. For WASM, specify the engine and host architecture.

---

## Final verdict

[Closed-Form Model] For the original 294 ms workload, replacing one-shot SipHash with AES saves approximately **1.86 ms** in the AVX-512 scenario. That is a **0.6%** throughput improvement.

[Closed-Form Model] For the optimized slab workload, that same change becomes a **10.3%** improvement. On the modeled hardware-AES ARM target, the potential improvement reaches **31.7%**.

[Closed-Form Model] Chaskey-12 offers the most promising portable alternative, with modeled gains of **6.8% on AVX-512, 12.6% on AVX2, 23.1% on baseline ARM and 22.5% on WASM**.

[Closed-Form Model] Eliminating cryptographic per-skip evaluations has substantially greater potential value across every target.

**[Proposed Experiment] Spend the first engineering effort on the skip generator. Spend the second on Chaskey-12. Add negotiated full AES if the measured end-to-end benefit justifies maintaining a second wire algorithm. Keep SipHash-2-4 as the reference until those results exist.**

[Measured] This investigation was strictly local and read-only. I used source inspection and Python arithmetic, made no repository changes, invoked no compilers, conducted no web searches and used no external collaborators. All performance projections remain unmeasured.

---

## Part 2 — Real-world ecosystem pain points, production implementations & hidden tricks

**Research scope.** Independent audit of the captured source material in `evidence_s2.txt`. No live queries, compilation, benchmarking, or repository modifications. Some captured pages contain truncated excerpts. Missing results and attribution gaps are explicitly identified below.

**Evidence convention.** `[Measured]` identifies published measurements, observed implementation details and documented incidents. `[Closed-Form Model]` identifies analytical calculations, including calculations using published parameters. `[Proposed Experiment]` identifies Ocelot design choices and benchmark targets requiring validation. Repository identifiers, dates and source locations are bibliographic metadata.

### 2.1 Palomar Registry audit

[Measured] [Palomar Registry](https://palomar-registry.org/) is a registry of Lean-verified mathematics, with a [human-facing explorer](https://github.com/PalomarRegistry/PalomarWeb), [infrastructure documentation](https://github.com/PalomarRegistry/PalomarPolicy/blob/main/docs/infrastructure.md) and [machine-readable discovery instructions](https://palomar-registry.org/llms.txt).

The useful discovery surfaces are:

- [Registry listing and full-text search](https://data.palomar-registry.org/api/v1/results)
- [Browse index](https://data.palomar-registry.org/browse/index.json)
- [Record schema](https://data.palomar-registry.org/schema-v3.json)
- [IAR's Palomar dataset description](https://iar.center/datasets/palomar-registry)

[Measured] The collection attempted queries for `RIBLT`, `IBLT`, `set reconciliation`, `PinSketch`, `minisketch`, `Negentropy`, `Willow`, `RBSR` and `Aljoscha Meyer`. The data host and subsequent API/browse requests encountered access errors. Search-engine excerpts surfaced unrelated Lean formalizations and the registry infrastructure.

**Audit verdict.** No matching theorem registration, verified implementation, interoperability registry or relevant Palomar identifier was established. The captured failures preclude claiming that the registry contains no relevant results.

Adjacent discoverable resources are considerably more useful for engineering:

| Resource | What it actually supplies |
|---|---|
| [Range-Based Set Reconciliation](https://arxiv.org/abs/2212.13567) | Mathematical and protocol foundations for range partitioning |
| [Willow RBSR](https://willowprotocol.org/specs/rbsr/index.html) | Region reconciliation and fingerprint requirements |
| [Negentropy protocol](https://raw.githubusercontent.com/hoytech/negentropy/master/docs/negentropy-protocol-v1.md) | Concrete interoperable range protocol |
| [NIP-77](https://github.com/nostr-protocol/nips/blob/master/77.md) | Deployed application framing |
| [BIP-330](https://bips.dev/330/) | Transaction-announcement reconciliation specification |
| [CertainSync](https://eprint.iacr.org/2025/623) | Research direction for explicit listing guarantees |

No common RIBLT wire-format registry or cross-language conformance suite was established by this audit. Publishing deterministic test vectors would address a real interoperability gap.

### 2.2 The reference implementation — `yangl1996/riblt`

The essential references are Lei Yang, Yossi Gilad and Mohammad Alizadeh, [*Practical Rateless Set Reconciliation*](https://doi.org/10.1145/3651890.3672219), ACM SIGCOMM, August 4–8, 2024, the [paper PDF](https://cs.stanford.edu/~keithw/sigcomm2024/sigcomm24-final47-acmpaginated.pdf), and [the Go implementation](https://github.com/yangl1996/riblt).

#### Actual data path

[Measured] The reference implementation reconciles sets of fixed-width bit strings. Its logical coded symbol consists of `Symbol`, `Hash uint64` and `Count int64`. The symbol and hash combine through XOR, while the signed counter supports addition and subtraction.

[Measured] The decoder recognizes candidates with count $`\pm1`$ and a matching recomputed hash, and recognizes empty candidates through zero count and zero hash. The example uses SipHash with literal keys `123, 456`. These are example parameters, unsuitable as deployment secrets.

[Measured] The mapping generator maintains a `uint64` PRNG state, multiplies by `0xda942042e4dd58b5`, and advances using floating-point square root and ceiling. The coding window maintains a priority heap ordered by the next coded-symbol index.

Source files: [mapping.go](https://raw.githubusercontent.com/yangl1996/riblt/master/mapping.go), [encoder.go](https://raw.githubusercontent.com/yangl1996/riblt/master/encoder.go), [decoder.go](https://raw.githubusercontent.com/yangl1996/riblt/master/decoder.go), [symbol.go](https://raw.githubusercontent.com/yangl1996/riblt/master/symbol.go), [example_test.go](https://github.com/yangl1996/riblt/blob/master/example_test.go#L50).

[Closed-Form Model] For the reference mapping probability $`p_i=2/(i+2)`$, the expected number of contributions from each source item to a prefix of length $`m`$ is

```math
E[W_m]=\sum_{i=0}^{m-1}\frac{2}{i+2}
       =2(H_{m+1}-1).
```

[Closed-Form Model] At $`m=1350`$, this gives approximately **13.5724 contributions per input item**. A million-item cold encoder therefore performs approximately 13.57 million symbol contributions, before accounting for heap maintenance, hashing and memory movement.

**Hidden optimization opportunity.** The combination operations are cheap. The reference scheduler repeatedly performs dependent index generation, priority-queue repair and scattered memory access. These are prime candidates for profiling before investing heavily in wider XOR instructions.

#### Published performance baseline

| Evidence | Workload | Result |
|---|---|---|
| [Measured] | Approximately 1,000 differences, 10,000 source items | 2.9 ms encoding |
| [Measured] | Approximately 1,000 differences, 1,000,000 source items | 294 ms encoding |
| [Measured] | 100,000 differences | Approximately 10 ms decoding |
| [Measured] | PinSketch comparison, 10,000 differences | Over one minute decoding in the paper's configuration |
| [Measured] | 1,000 differences | 124.8 MB/s source encoding throughput |
| [Measured] | Large-difference communication | Approximately 1.35 coded symbols per difference |
| [Measured] | 1,000,000 input items encoded into 10,000 symbols | 1.05 bytes average compressed count |

The paper's computational comparison used single-threaded implementations pinned to a core on an Intel Xeon E5-2697 v4 system, with 8-byte items [Measured]. Its PinSketch comparison predates the optimization PRs discussed below.

**The important distinction is cold encoding versus difference decoding.** The latter can be exceptionally fast while total reconciliation remains dominated by reading and scheduling the original set.

#### What the issue tracker reveals

| Source | Production lesson |
|---|---|
| [PR #1](https://github.com/yangl1996/riblt/pull/1), `ichorid`, April 1, 2024 | Merged Rust implementation reference. The ecosystem fragmented into ports early. |
| [Issue #2](https://github.com/yangl1996/riblt/issues/2), May 17, 2024, `dennis-tra` follow-up May 23 | Set semantics are mandatory. Repeated elements can prevent peeling. Represent multiplicity explicitly when required. |
| [Issue #3](https://github.com/yangl1996/riblt/issues/3), June 12, 2024 | Adversarial workload and XOR-aggregate integrity concerns. See §2.7. |
| [Issue #4](https://github.com/yangl1996/riblt/issues/4) | C++ `riblet` implementation announcement. |
| [Issue #5](https://github.com/yangl1996/riblt/issues/5), `TACIXAT`, `balta2ar`, December 2025, `yangl1996`, January 5, 2026 | Actual transport, per-peer hashing, adaptive batches, rough difference estimation and incremental removal. |

[Measured] Issue #5 supplies especially useful deployment advice. Send complete `CodedSymbol` values, serialize them explicitly, and share a deterministic key between the participating peers. The discussion recommends trying doubling in preference to tenfold batch growth when latency permits.

[Measured] On January 5, 2026, `yangl1996` confirmed that rough difference estimation can complement rateless reconciliation. He also identified the encoder's lack of random-access metadata as an obstacle to efficient removal, which currently would require a linear search.

**Ocelot opportunity:** expose separate immutable-prefix, mutable-index and live-stream APIs. Each has substantially different memory and update requirements.

### 2.3 Doug Hoyte's ecosystem — `riblet`, Negentropy and `strfry`

Doug Hoyte's [*Range-Based Set Reconciliation*](https://logperiodic.com/rbsr.html), December 2023, is essential background alongside [hoytech/riblet](https://github.com/hoytech/riblet), [hoytech/negentropy](https://github.com/hoytech/negentropy) and [hoytech/strfry](https://github.com/hoytech/strfry).

The capture establishes his practical RIBLT measurements and range-protocol engineering. It does **not** preserve a complete, controlled three-way Negentropy/RIBLT/Minisketch timing benchmark. Such numbers should not be attributed to Hoyte.

#### `riblet` — engineering for actual files

[Measured] `riblet` processes unordered, newline-delimited sets. Its variable-width coded values occupy the maximum width of their constituent records. The initial coded symbol combines every input record, making large outliers especially expensive.

[Measured] Its domain-list experiment reported:

| Quantity | Reported result |
|---|---:|
| Symmetric difference | 468,048 records |
| Coded symbols per file | 1,000,000 |
| File size | Approximately 72 MB |
| Accessed per file | Approximately 48 MB |
| Raw symmetric difference | Approximately 8 MB |
| Effective overhead per accessed file | Approximately 6× |

[Measured] Approximately 66% of the file became resident, consistent with the predicted symbol requirement plus read-ahead and larger early symbols. Hoyte notes that sorted domain lists compress better than randomized sketch data.

Other unusually practical observations from the [README](https://raw.githubusercontent.com/hoytech/riblet/master/README.md):

- [Measured] Fixed `--num` bounds construction storage by symbol count. Unlimited streaming retains source-set state and currently growing coded-symbol storage.
- [Measured] Duplicate checking or skipping consumes approximately 16 additional bytes per input record.
- [Measured] Construction is CPU-bound and single-threaded. Independent subset encoders can exploit linearity during assembly.
- Streaming a precomputed file through HTTP allows the receiver to terminate the transfer immediately upon successful decoding.
- Maintaining randomized sketches online can require substantial random-access I/O.
- Adjacent missing records provide little natural amortization for RIBLT.

**Design implication:** benchmark against compressed sorted lists and existing database indexes. Raw uncompressed set size can dramatically exaggerate the advantage of sketches.

#### Negentropy — exploit the order already paid for

[Measured] [NIP-77](https://raw.githubusercontent.com/nostr-protocol/nips/master/77.md) wraps the binary protocol in hex-encoded WebSocket messages. Records contain a 64-bit timestamp and 256-bit ID. Protocol version 1 uses byte `0x61`.

[Measured] The [C++ implementation](https://raw.githubusercontent.com/hoytech/negentropy/master/cpp/negentropy.h) exposes several worthwhile techniques:

- Delta-encoded timestamp bounds with a distinguished infinity representation.
- Minimal distinguishing ID prefixes for equal timestamps.
- Coalescing of adjacent `Skip` ranges.
- Recursive subdivision only where fingerprints disagree.
- Explicit ID exchange for small unresolved ranges.
- Frame truncation with a fingerprint covering the remaining interval.

[Closed-Form Model] Hex encoding doubles binary payload size before JSON, WebSocket framing and optional compression. Raw Negentropy and NIP-77 transport measurements must therefore be reported separately.

[Measured] [strfry's changelog](https://github.com/hoytech/strfry/blob/master/CHANGES) documents B-tree fingerprint caching, default tracking of the entire database, optional tracking of additional queries, migration to SHA-256 for fingerprint integrity, incompatible protocol revisions, malformed-message handling and subscription-related crashes.

[Measured] Its captured [configuration](https://raw.githubusercontent.com/hoytech/strfry/master/strfry.conf) includes `maxSyncEvents = 1000000`, `maxPendingOutboundBytes = 33554432` and `maxSubsPerConnection = 200`.

[Measured] [Issue #124](https://github.com/hoytech/strfry/issues/124), opened by `braydonf` on September 26, 2024, concerns logging and exit codes for automated sync. `hoytech` responded September 27, with further discussion involving `archief2910` on April 13, 2026. [PR #291](https://github.com/hoytech/strfry/pull/291), `Lagmator22`, addresses delivery of NIP-42 authentication to the Negentropy worker.

**Hidden win:** a persistent range fingerprint index can make the reconciliation protocol substantially cheaper than rebuilding a cold sketch. The database access pattern is often the decisive algorithmic choice.

### 2.4 Bitcoin Minisketch and Erlay

#### Algebra that matters in an implementation

[Measured] [bitcoin-core/minisketch](https://github.com/bitcoin-core/minisketch) implements BCH-based set reconciliation. The captured [implementation](https://raw.githubusercontent.com/bitcoin-core/minisketch/master/src/sketch_impl.h) credits Pieter Wuille, Greg Maxwell and Gleb Naumenko.

[Closed-Form Model] For nonzero field elements and capacity $`c`$, transmit the odd power sums

```math
S_{2j+1}=\sum_{x\in A}x^{2j+1},
\qquad 0\le j\lt c.
```

The Frobenius identity in characteristic two gives

```math
S_{2j}=S_j^2,
\qquad
S_j(A\triangle B)=S_j(A)+S_j(B).
```

[Closed-Form Model] A sketch therefore costs exactly $`bc`$ bits for field width $`b`$, excluding framing and any independent integrity check. Extending capacity requires appending additional syndromes.

The [mathematical documentation](https://raw.githubusercontent.com/bitcoin-core/minisketch/master/doc/math.md) and implementation suggest several techniques worth preserving:

- Recover even syndromes by squaring.
- Compute the error-locator polynomial using Berlekamp–Massey.
- Cache discrepancy inverses and field multipliers.
- Split locator polynomials using field traces and polynomial GCDs.
- Advance splitting coefficients by field multiplication to obtain a linearly independent basis over $`\mathrm{GF}(2)`$.
- Abort when the locator degree exceeds the permitted bound.

The tradeoff is attractive for small differences and bandwidth-constrained links. Larger capacities place increasing pressure on polynomial arithmetic.

#### The optimization frontier has moved

The [Minisketch PR tracker](https://github.com/bitcoin-core/minisketch/pulls) contains significant work that deserves independent benchmarking.

| Source | Contribution |
|---|---|
| [#79](https://github.com/bitcoin-core/minisketch/issues/79), `theuni`, March 31, 2023 | Investigate `-mlzcnt` performance. |
| [#95](https://github.com/bitcoin-core/minisketch/pull/95), `sipa`, May 13, 2025 | Explicit caller-provided randomness, addressing [#93](https://github.com/bitcoin-core/minisketch/issues/93). |
| [#96](https://github.com/bitcoin-core/minisketch/pull/96), `hebasto`, June 2, 2025 | Fix undefined behavior in benchmark code. |
| [#100](https://github.com/bitcoin-core/minisketch/pull/100), `jharveyb`, May 20, 2026 | ARM PMULL portability layer and acceleration. |
| [#101](https://github.com/bitcoin-core/minisketch/pull/101), `gmaxwell`, May 21, 2026 | Fixed-modulus reduction for `TraceMod`. |

[Measured] PR #100 reports **2–4× decoding speedups** across most tested field sizes, capacities and error counts. It was captured as a draft. [Benchmark branch](https://github.com/jharveyb/minisketch/commits/pmull_benching/).

[Measured] PR #101 was captured open. Its reported `errors=syndromes` benchmark includes:

| Field/backend | Syndromes | Original ms | Improved ms | Speedup |
|---|---:|---:|---:|---:|
| [Measured] 32-bit CLMUL | 32 | 0.12542 | 0.07989 | 1.570× |
| [Measured] 32-bit CLMUL | 1,024 | 98.52817 | 49.26626 | 2.000× |
| [Measured] 32-bit CLMUL | 16,384 | 20,760.05743 | 5,900.72592 | 3.518× |
| [Measured] 64-bit CLMUL | 32 | 0.26974 | 0.16630 | 1.622× |
| [Measured] 64-bit CLMUL | 1,024 | 230.09819 | 107.57759 | 2.139× |
| [Measured] 64-bit CLMUL | 16,384 | 53,914.92149 | 12,141.21323 | 4.441× |

**The clever part of #101.** During trace calculation, the modulus is repeatedly reused. Characteristic-two squaring produces only even exponents.

[Closed-Form Model]

```math
\left(\sum_i a_i x^i\right)^2
=\sum_i a_i^2x^{2i}.
```

Precompute the remainders of the relevant even powers, turning repeated polynomial division into scaled table accumulation. For larger degrees use reversed-polynomial reciprocal reduction and subquadratic truncated multiplication.

[Closed-Form Model] If $`fg=1+e`$, the characteristic-two Newton update is particularly convenient:

```math
g'=fg^2 \pmod{x^{2m}},
\qquad fg'=1+e^2.
```

[Measured] The proposed table cutoff is degree 512. The author identifies quadratic table memory and recursive allocations as remaining optimization concerns.

**Benchmarking rule:** use both released Minisketch and the proposed optimized implementations. A favorable comparison against an older implementation alone would be misleading.

#### Erlay is a protocol, not merely a sketch

[Measured] [BIP-330](https://github.com/bitcoin/bips/blob/master/bip-0330.mediawiki), Gleb Naumenko and Pieter Wuille, assigned September 25, 2019, was captured as Draft. [BIPs PR #1370](https://github.com/bitcoin/bips/pull/1370), `naumenkogs`, merged September 29, 2022, clarifies the specification.

[Measured] The protocol derives per-link SipHash-2-4 keys from both participants' salts using `TaggedHash("Tx Relay Salting", ...)`. It maps witness transaction IDs to nonzero 32-bit elements through

```math
\operatorname{shortID}=1+(s\bmod(2^{32}-1)).
```

[Measured] Sketches use $`\mathrm{GF}(2^{32})`$ with modulus $`x^{32}+x^7+x^3+x^2+1`$, and little-endian field-element serialization.

The messages are `sendtxrcncl`, `reqrecon`, `sketch`, `reqsketchext` and `reconcildiff`. A reconciliation snapshot remains stable across extensions.

[Measured] BIP-330 suggests the capacity estimator

```math
c=\left\lvert n_A-n_B\right\rvert
  +q\min(n_A,n_B)+c_{\mathrm{slack}},
```

with peer-specific discrepancy history. `reqrecon` carries 16-bit `set_size` and `q` fields, with precision $`2^{15}-1`$ [Measured].

[Measured] The original [Erlay paper](https://people.ece.ubc.ca/~sasha/papers/ccs19.pdf), Gleb Naumenko, Gregory Maxwell, Pieter Wuille, Alexandra Fedorova and Ivan Beschastnikh, reports **84% lower transaction-announcement bandwidth**, **40% lower overall node bandwidth**, and approximately **0.2 seconds additional latency** in its reported experiment.

[Measured] The paper's implementation used one reconciliation bisection with an overall estimate doubled from the initial estimate, followed by INV–GETDATA fallback on failure. BIP-330 separately specifies sketch extension and failure signaling. These mechanisms should be distinguished when modeling retries.

[Measured] Bitcoin Core implementation evidence includes [#23114](https://github.com/bitcoin/bitcoin/pull/23114), [#30116](https://github.com/bitcoin/bitcoin/pull/30116) by `sr-gi`, May 15, 2024, [tracking issue #30249](https://github.com/bitcoin/bitcoin/issues/30249) opened June 7, 2024, [conceptual discussion #34542](https://github.com/bitcoin/bitcoin/issues/34542) and [full integration PR #35591](https://github.com/bitcoin/bitcoin/pull/35591).

The latter explicitly says **DO NOT MERGE** and describes reconciliation-only fallback connections. The captured material does not establish completed network-wide Erlay deployment.

[Proposed Experiment] Maintain a reverse multimap from short IDs to full identifiers. Treat ambiguous recovery, inconsistent membership, failed verification and excessive capacity as separate fallback reasons. Preserve full-ID announcement or snapshot recovery independently of sketch decode success.

### 2.5 Cross-language implementation census

| Implementation | Evidence and engineering implications |
|---|---|
| [yangl1996/riblt](https://github.com/yangl1996/riblt) | Go reference. Generic symbols, deterministic mapping heap, trusted-workload qualification. |
| [dennis-tra/riblt](https://github.com/dennis-tra/riblt) | Go implementation. Dennis Trautwein also participated in the upstream duplicate-symbol discussion. Detailed wire compatibility was unverified. |
| [nis057489/riblt](https://pkg.go.dev/github.com/nis057489/riblt) | Additional Go package exposing the reference-style benchmark and documentation. |
| [Intersubjective/riblt-rust](https://github.com/Intersubjective/riblt-rust) | Rust port linked upstream. Independent performance and conformance results were unavailable. |
| [samWighton/rateless_iblt](https://github.com/samWighton/rateless_iblt) | [Measured] Serde, `DefaultHasher`, byte-vector sums, managed and unmanaged sketches. Duplicate items are explicitly unsupported. Extension clones and re-iterates the set iterator in the captured implementation. |
| [ngerakines/riblt-rs](https://github.com/ngerakines/riblt-rs) | [Measured] Keyed SipHash support, explicit mapping seed, optional Ristretto255 ECMH checksums and QUIC peer mode. Default keyed trait methods require scrutiny because implementations can ignore the key. |
| [f4hy/rriblt](https://github.com/f4hy/rriblt) / [PyPI](https://pypi.org/project/rriblt/) | [Measured] Rust core, PyO3 bindings, flat buffers, seeded XXH3-64, default 16-byte BLAKE2b digest and 32-byte benchmark cells. Batches of approximately $`d/20`$ in its published benchmark setup. |
| [mouklib](https://docs.rs/mouklib/0.3.1/src/mouklib/reconcile.rs.html) | [Measured] `BinaryHeap`, fixed-width `u64`, `u128`, 16-byte and 32-byte symbols, 64-bit mixed hash, alternative PRNG initialization and floating-point mapping. |
| [@n0computer/riblt](https://www.npmjs.com/package/@n0computer/riblt) | [Measured] Version 0.0.1 TypeScript port. Explicitly labeled a toy implementation unsuitable for production. |
| [@peerbit/riblt](https://npm.io/package/%40peerbit/riblt) | Package discovery confirmed. The capture does not establish production use by IPFS or libp2p. |
| [Ledjon Behluli's Orleans cache article](https://www.ledjonbehluli.com/posts/orleans_riblt_replicated_memory_cache/) | C# distributed-cache design applying rateless reconciliation to leaderless replicated memory. No verified comparative throughput figures survived the capture. |
| [ygina/quack](https://github.com/ygina/quack) | Rust power-sum versus RIBLT comparison harness for missing-packet recovery. Useful independent workload. |
| [CertainSync implementation](https://github.com/toto9820/Rateless-Set-Reconciliation-with-Listing-Guarantees) | Combinatorial listing-guarantee research using EGH and OLS methods. Relevant alternative when probabilistic completeness is unacceptable. |

#### Interoperability traps hidden in the ports

**Wire representation.** [Measured] `ngerakines/riblt-rs` has a concrete [file format](https://raw.githubusercontent.com/ngerakines/riblt-rs/main/src/file_format.rs):

```text
"RIBLT1" | version:u8 | num_records:u64le | num_symbols:u64le
repeated:
    count:i64le | hash:u64le | value_len:u32le | value_bytes
```

[Closed-Form Model] This format costs 23 header bytes and 20 metadata bytes per symbol, in addition to variable-width values. Its framing is distinct from the Go in-memory representation and `riblet` files.

**Mapping agreement.** [Measured] `ngerakines/riblt-rs` and `rriblt` enforce a minimum positive mapping step. `mouklib` additionally changes PRNG initialization and floating-point sampling. The original Go mapping expression has different explicit boundary handling.

**Canonicalization.** [Measured] [ByteSymbol](https://raw.githubusercontent.com/ngerakines/riblt-rs/main/src/byte_symbol.rs) trims trailing zero bytes during XOR normalization. Applications requiring distinct arbitrary binary strings must preserve the original logical length.

**Scheduling.** [Measured] The [rriblt Rust core](https://raw.githubusercontent.com/f4hy/rriblt/main/src/core.rs) uses `BinaryHeap::peek_mut()` and processes all scheduled appearances of a source symbol within the current interval before repairing the heap. This amortizes queue work across a batch.

**SIMD gap.** The inspected RIBLT excerpts establish scalar mapping and heap-based scheduling. No captured source establishes a validated, broadly available, end-to-end SIMD RIBLT acceleration result. `mouklib` advertises SIMD elsewhere in its library, which cannot be transferred to its reconciliation implementation as evidence.

[Proposed Experiment] Publish cross-language vectors covering mapping indices, rounding, zero seeds, signed counts, arbitrary binary keys, byte order, incremental extension and partial decode. Benchmark scalar, batched heap, bucketed scheduling and SIMD fixed-width accumulation separately.

### 2.6 Production ecosystem findings

#### Iroh, Willow and range-based synchronization

[Measured] [n0-computer/iroh-docs](https://github.com/n0-computer/iroh-docs) explicitly implements Aljoscha Meyer's range-based approach. Its captured [ranger.rs](https://raw.githubusercontent.com/n0-computer/iroh-docs/main/src/ranger.rs) defaults to `split_factor = 2` and `max_set_size = 1`.

[Measured] [sync.rs](https://raw.githubusercontent.com/n0-computer/iroh-docs/main/src/sync.rs) hashes namespace, author, key, big-endian timestamp and content hash with BLAKE3 into a 32-byte fingerprint. The captured [filesystem store](https://raw.githubusercontent.com/n0-computer/iroh-docs/main/src/store/fs.rs) combines entry fingerprints by XOR.

[Measured] [iroh PR #1630](https://github.com/n0-computer/iroh/pull/1630), `Frando`, October 12, 2023, fixed failure to transfer newer entries sharing identical ranger keys. [iroh-docs PR #101](https://github.com/n0-computer/iroh-docs/pull/101) subsequently addressed signature representation and wire-format stability.

**Lesson:** equal application keys do not establish equal application state. Include revision, content hash, tombstone state and namespace in the reconciled identity where appropriate.

[Measured] [Willow's region reconciliation specification](https://willowprotocol.org/specs/rbsr/index.html) requires suitable associative, commutative aggregation and fingerprint integrity. [Earthstar's TypeScript implementation](https://github.com/earthstar-project/range-reconcile) provides an adjacent implementation target.

#### Nostr's million-event replay — the receiver sets the rate

The strongest captured application-level evidence is `vitorpamplona/amethyst` [PR #3478](https://github.com/vitorpamplona/amethyst/pull/3478), July 5, 2026, and its [benchmark report](https://raw.githubusercontent.com/vitorpamplona/amethyst/main/relayBench/plans/2026-07-04-sync-throughput-1m.md).

[Measured] The July 5 comparison used the same approximately million-event `relay.damus.io` corpus, empty sinks, real loopback WebSockets, sequential runs, verification enabled and full-text indexing disabled.

| Source → sink | Events synchronized | Elapsed | Throughput |
|---|---:|---:|---:|
| [Measured] geode → geode | 994,162 | 142.6 s | 6,971 events/s |
| [Measured] strfry → geode | 994,828 | 148.7 s | 6,690 events/s |
| [Measured] strfry → strfry | 893,000 | 333.0 s | 2,682 events/s |
| [Measured] geode → strfry | 994,151 | 467.3 s | 2,127 events/s |

[Measured] Different expiration policies account for the reduced strfry-to-strfry count. The report attributes the approximately **2.6–3.3×** difference to receiving-side ingestion and establishes bidirectional wire interoperability.

[Measured] Paged `REQ` achieved 5,801 events/s for strfry → geode in the comparable run. The report puts the geode-sink `REQ` penalty at approximately 15–30%.

The more valuable findings are operational:

- [Measured] A roughly 78,000-events/s source feeding a roughly 7,000-events/s receiver through an unbounded intermediate channel caused heap exhaustion and GC thrashing. Consumption stopped near 16,000 events in the failing experiment.
- [Measured] A bounded downstream queue of capacity 1,024 provided inadequate protection because an upstream handoff remained unbounded.
- [Measured] Slow consumers could encounter strfry's approximately 32 MB pending-output cap and connection termination.
- [Measured] Materializing the complete million-event difference required roughly 100 MB of ID strings. Streaming reduced peak ID storage to one batch.
- [Measured] Prefix-sum storage gave constant-time range fingerprints. Direct binary-frame construction improved serialization approximately 2.5–2.8×.
- [Measured] Far-from-tail inserts switched to lazy index reconstruction to prevent quadratic behavior during out-of-order backfills.

[Measured] [PR #3480](https://github.com/vitorpamplona/amethyst/pull/3480), `vitorpamplona`, July 5, 2026, fixed indefinite hangs following relay refusal. An overly broad overflow classifier treated generic `blocked` responses as permission to recursively split windows. See also [Nostr Compass, July 8, 2026](https://nostrcompass.org/en/newsletters/2026-07-08-newsletter/).

**Ocelot requirement:** distinguish `NEED_MORE`, `LIMIT_EXCEEDED`, `POLICY_REFUSED`, `UNSUPPORTED`, `INVALID`, `TIMEOUT` and `COMPLETE`. Only a capacity-related condition should automatically enlarge the sketch.

#### Blockchain P2P and distributed databases

| Ecosystem | Observed pain and applicable boundary |
|---|---|
| Ethereum state synchronization | [Measured] [go-ethereum #23191](https://github.com/ethereum/go-ethereum/issues/23191) reports state healing still incomplete after more than two weeks. The SIGCOMM prototype's state-synchronization results are discussed below. |
| Ethereum transaction pools | The capture surfaced `txpool_iblt_sync` and [Go IBLT work](https://github.com/MichaelMure/go-iblite). It does not establish deployed Ethereum RIBLT mempool reconciliation. Treat this as an integration experiment. |
| Ethereum/libp2p gossip | [Measured] `cortze`, June 20, 2025, [IDONTWANT analysis](https://ethresear.ch/t/impact-of-idontwant-in-the-number-of-duplicates/22652), Mikel Cortes and Yiannis Psaras, reports 44,875 of 63,735 duplicates came from already-notified peers. |
| GossipSub evolution | [Measured] Half of duplicate beacon blocks arrived within 73 ms in the cited observations. [GossipSub v2 discussion](https://ethresear.ch/t/doubling-the-blob-count-with-gossipsub-v2-0/21893) and [libp2p/specs #653](https://github.com/libp2p/specs/pull/653) explore lazy-pull announcements. |
| Solana/Agave | [Measured] [CRDS pull](https://raw.githubusercontent.com/anza-xyz/agave/master/gossip/src/crds_gossip_pull.rs) uses rotating Bloom filters with `FALSE_RATE = 0.1` and `MIN_NUM_BLOOM_ITEMS = 65_536`. Push pruning also uses Bloom filters. |
| Solana operational incident | [Measured] `leoluk`, [solana-labs/solana #12409](https://github.com/solana-labs/solana/issues/12409), September 23–24, 2020, reported sustained traffic exceeding 300 Mbps after node shutdown, continuing until restart after 20 minutes. This is an offline-node incident, not a measurement of Bloom-filter overhead alone. |
| Celestia | [Measured] [celestia-node releases](https://github.com/celestiaorg/celestia-node/releases), v0.36.2, document `@rootulp`'s #5395 bounding unvalidated SHREX subscription pools per peer. Peer inventory reconciliation must respect these resource limits and preserve data-availability proofs. |
| IPFS | [Bitswap](https://specs.ipfs.tech/bitswap-protocol/) exchanges content-addressed block availability and requests. Reconciliation could optimize bounded inventories while retaining normal block validation and transfer. |
| Automerge | [sync.rs](https://raw.githubusercontent.com/automerge/automerge/main/rust/automerge/src/sync.rs) builds Bloom summaries around shared change heads. Preserve causal ancestry and explicit requests. |
| Loro / Yjs | [Loro synchronization](https://www.loro.dev/docs/tutorial/sync) and [Yjs updates](https://docs.yjs.dev/api/document-updates) expose version vectors or state vectors. These remain efficient when history has a compact causal representation. |
| Braid | [Braid HTTP draft](https://www.ietf.org/archive/id/draft-toomim-httpbis-braid-http-03.html) supplies a versioned synchronization framework. The capture establishes no RIBLT extension. |
| Riak | [Active anti-entropy](https://docs.riak.com/riak/kv/latest/learn/concepts/active-anti-entropy/index.html) uses persistent Merkle-tree comparison. A sketch can accelerate mismatch localization while retaining independent equality verification. |

**Ethereum prototype results deserve special attention.**

[Measured] Yang, Gilad and Alizadeh used Ethereum blocks 18,908,312–18,938,312, spanning approximately 100 hours, on Intel Xeon E5-2698 v4 hardware with FreeBSD 14.0, Dummynet, 50 ms one-way propagation and bandwidth caps of 10–100 Mbps.

[Measured] At 20 Mbps, rateless reconciliation achieved **4.8–13.6× lower completion time** and **4.4–8.6× lower communication cost** than state healing across the tested staleness range.

[Measured] For a one-block difference, the reported speedup was 8.2×. State healing required at least 11 interactive rounds. The rateless sender streamed precomputed symbols without awaiting intermediate feedback.

[Measured] Incrementally updating 50 million coded symbols occupying 7 GB took approximately 11 ms on one core for an average Ethereum block.

This is compelling evidence for **shared, incrementally maintained sketches**. It is a research prototype result, with different economics from private per-peer sketches or cold scans.

#### Reddit and Hacker News reality checks

- [Reddit — Bandwidth-Efficient Transaction Relay for Bitcoin](https://www.reddit.com/r/Bitcoin/comments/btuth5), posted by `u/nullc`, includes skepticism about large savings when transactions are ordinarily downloaded once. The distinction between redundant announcements and full payload transfers is critical.
- [Reddit — Erlay performance discussion](https://www.reddit.com/r/Bitcoin/comments/ddfes6) supplies practitioner context. The captured excerpts are insufficient for additional quantitative conclusions.
- [Hacker News — Bloom filters and hash graphs](https://news.ycombinator.com/item?id=25278128), `pwuille`, December 3, 2020, points out the implicit relationship between identifier width and universe size. [Measured] His example gives at least 27 bits to distinguish 100 million elements.
- [HN Minisketch discussion](https://news.ycombinator.com/item?id=25296714) and the related thread surface demand for other-language implementations and WASM.
- [Delving Bitcoin's Erlay overview](https://delvingbitcoin.org/t/erlay-overview-and-current-approach/1415/1), January 31, 2025, illustrates the interaction between fanout scheduling, delayed reconciliation and evolving peer state.

**Product lesson:** report announcement bytes, payload bytes, recovered-object bytes, CPU, storage and completion latency independently. A single bandwidth percentage obscures most practical tradeoffs.

### 2.7 Production failure modes and defensive engineering

#### A. XOR-aggregate integrity and adversarial cancellation

[Measured] [yangl1996/riblt #3](https://github.com/yangl1996/riblt/issues/3), opened June 12, 2024, and [riblet's warning](https://github.com/hoytech/riblet) explicitly raise adversarial XOR-hash concerns. The captured discussion acknowledges the name `XHASH`, linearity, possible effects beyond initial coded symbols and the expense of transmitting a cryptographic commitment to the complete set.

The capture does not preserve the complete original post or speaker headers for all replies. The requested attribution to `hoytech`, `yangl1996` and `AljoschaMeyer` cannot be independently reconstructed in full. In particular, a detailed Gaussian-elimination censorship demonstration or a specific quote attributed to `AljoschaMeyer` would exceed the available evidence.

[Closed-Form Model] The underlying integrity limitation is that an XOR aggregate is linear over $`\mathrm{GF}(2)`$. Its cryptographic properties differ fundamentally from those of a collision-resistant commitment to a canonical set. Increasing checksum width improves accidental-error resistance without establishing adversarial completeness.

[Proposed Experiment] Separate the roles of mapping, singleton verification and final set authentication.

- Domain-separate mapping and checksum hashes.
- Use unpredictable session parameters where the trust model permits.
- Require an independently authenticated snapshot commitment for correctness-sensitive synchronization.
- Validate recovered identifiers against authoritative application data.
- Evaluate ECMH-style aggregation, following the [Ristretto implementation](https://raw.githubusercontent.com/ngerakines/riblt-rs/main/src/ecmh.rs), against independently maintained authenticated roots.

A malicious peer can still withhold information. Sketch decoding alone cannot prove that a peer supplied everything it was obligated to disclose.

#### B. False peels, identifier collisions and stopping conditions

[Closed-Form Model] Under independent uniform checksum behavior, with $`Q`$ candidate checks and $`b`$ checksum bits,

```math
P_{\mathrm{false}}
=1-(1-2^{-b})^Q
\le Q2^{-b}.
```

For independently shortened identifiers drawn from a uniform space,

```math
P_{\mathrm{ID}}
\approx 1-\exp\left(-\frac{n(n-1)}{2^{b+1}}\right).
```

[Closed-Form Model] The following are distinct probabilities for one million candidate checks and one million identifiers, respectively.

| Width | False-peel probability | Any identifier collision |
|---|---:|---:|
| [Closed-Form Model] 32 bits | $`2.3280\times10^{-4}`$ | Approximately 1 |
| [Closed-Form Model] 64 bits | $`5.4210\times10^{-14}`$ | $`2.7105\times10^{-8}`$ |
| [Closed-Form Model] 128 bits | $`2.9387\times10^{-33}`$ | $`1.4694\times10^{-27}`$ |

These estimates apply to benign random behavior. They do not establish guarantees under adversarially selected inputs or correlated hash reuse.

[Proposed Experiment] Offer explicit 32-, 64- and 128-bit checksum profiles. Default to at least 64-bit checksums for benign, bounded workloads and benchmark 128-bit verification for larger or integrity-sensitive applications.

[Proposed Experiment] Require exhaustion of all residual cells, consistent counts, valid decoded identities and final commitment agreement before reporting authenticated completion. Bound work even when a residual peeling core persists.

#### C. Key widths, binary blobs and asymmetry

[Closed-Form Model] With a fixed 64-bit checksum and signed 64-bit uncompressed count, the reference-style cell width is $`w+16`$ bytes.

| Key width | Cell width | Approximate bytes per difference at 1.35 cells |
|---|---:|---:|
| [Closed-Form Model] 32 bits | 20 B | 27.0 B |
| [Closed-Form Model] 64 bits | 24 B | 32.4 B |
| [Closed-Form Model] 128 bits | 32 B | 43.2 B |
| [Closed-Form Model] 256 bits | 48 B | 64.8 B |

[Proposed Experiment] Provide native fixed-width kernels for these profiles and a separate variable-length adapter using canonical length-delimited digests. Recover arbitrary blobs through the application's authenticated lookup mechanism.

[Closed-Form Model] Define $`a=\lvert A\setminus B\rvert`$, $`b=\lvert B\setminus A\rvert`$ and $`d=a+b`$. Cardinalities reveal only

```math
\left\lvert n_A-n_B\right\rvert
=\left\lvert a-b\right\rvert\le d.
```

The lower bound is excellent for strongly asymmetric catch-up and arbitrarily weak for balanced replacements.

[Closed-Form Model] If an empty receiver needs one million 32-byte identifiers, a direct list costs 32 MB. At 1.35 cells per difference and 48 bytes per cell, the sketch costs approximately 64.8 MB before fetching any missing object.

[Proposed Experiment] Detect empty or nearly empty peers early. Compare raw sorted streaming, compressed snapshots and sketches using estimated useful bytes, including the eventual object retrieval cost.

#### D. Memory growth and resource exhaustion

[Measured] The reference heap retains per-source scheduling state. `riblet` documents input-proportional storage for unlimited construction. Amethyst demonstrates that even bounded downstream consumers can be defeated by an unbounded upstream staging queue.

[Closed-Form Model] A prefix of one million 48-byte cells consumes 48 MB before auxiliary indexing, decoded output, duplicate detection or allocator overhead. Concurrently retaining 100 independent prefixes consumes 4.8 GB.

[Proposed Experiment] Define explicit session limits for:

- Input cardinality, cell count and total decoded bytes.
- Maximum identifier length and total buffered output.
- Mapping advances, queue operations and CPU time.
- Outstanding sessions, concurrent snapshot generations and retained prefixes.
- Idle duration, retry count and maximum unacknowledged bytes.

Use bounded handoff queues throughout. Let receivers grant additional credit only after consuming existing work. Expose stalled decoding as a normal recoverable outcome with an application-selected fallback.

### 2.8 RTT versus bandwidth versus CPU crossover

**The central decision is whether saved round trips exceed additional sketch bytes and construction time.**

[Closed-Form Model] Let $`R`$ be RTT in milliseconds, $`B`$ bandwidth in decimal Mbps, $`S`$ total reconciliation bytes, $`r`$ sequential round trips and $`C`$ non-overlapped CPU time in milliseconds.

```math
T=rR+\frac{0.008S}{B}+C.
```

[Closed-Form Model] A successful one-round sketch beats range reconciliation when

```math
C_{\mathrm{sketch}}-C_{\mathrm{range}}
\lt
(r_{\mathrm{range}}-1)R+
\frac{0.008(S_{\mathrm{range}}-S_{\mathrm{sketch}})}{B}.
```

#### Reconstructing the captured range model

[Closed-Form Model] The evidence contains a deterministic illustrative range trace with $`N=983040`$, fanout 16, four fingerprint exchanges followed by two ID-list exchanges, or three round trips. It models 16-byte fingerprints, 32-byte IDs, compact bounds and balanced replacements.

| Symmetric difference | Replacement positions | Binary range bytes |
|---:|---|---:|
| [Closed-Form Model] 32 | Clustered | 3,220 |
| [Closed-Form Model] 32 | Dispersed | 31,231 |
| [Closed-Form Model] 960 | Clustered | 32,564 |
| [Closed-Form Model] 960 | Dispersed | 703,686 |

These are modeled binary payloads from the captured trace. They exclude NIP-77 hexadecimal expansion and are not measured relay traffic.

#### End-to-end reconciliation estimates

[Closed-Form Model] Use LAN at 0.5 ms / 1,000 Mbps, WAN at 50 ms / 10 Mbps and mobile/satellite at 250 ms / 1 Mbps. Assume one successful sketch round and three range rounds. Assign 1 ms residual CPU to warm RIBLT and indexed range reconciliation as a sensitivity parameter.

[Closed-Form Model] RIBLT uses 64 or 1,320 cells of 48 bytes. PinSketch uses 64-bit elements and the corresponding measured PR #101 decoding timings for capacities 32 and 1,024. Its construction is assumed precomputed. The cold RIBLT case adds the paper's 294 ms encoding measurement as an illustrative proxy.

| Method and workload | Bytes | CPU ms | LAN ms | WAN ms | Mobile ms |
|---|---:|---:|---:|---:|---:|
| [Closed-Form Model] PinSketch, d=32 | 256 | 0.1663 | **0.668** | **50.371** | **252.214** |
| [Closed-Form Model] Warm RIBLT, d=32 | 3,072 | 1 | 1.525 | 53.458 | 275.576 |
| [Closed-Form Model] Range, clustered d=32 | 3,220 | 1 | 2.526 | 153.576 | 776.760 |
| [Closed-Form Model] Range, dispersed d=32 | 31,231 | 1 | 2.750 | 175.985 | 1,000.848 |
| [Closed-Form Model] PinSketch, capacity 1,024 | 8,192 | 107.578 | 108.143 | 164.131 | **423.114** |
| [Closed-Form Model] Warm RIBLT, d=960 | 63,360 | 1 | **2.007** | **101.688** | 757.880 |
| [Closed-Form Model] Cold RIBLT, d≈960 | 63,360 | 295 | 296.007 | 395.688 | 1,051.880 |
| [Closed-Form Model] Range, clustered d=960 | 32,564 | 1 | 2.761 | 177.051 | 1,011.512 |
| [Closed-Form Model] Range, dispersed d=960 | 703,686 | 1 | 8.129 | 713.949 | 6,380.488 |

**Interpretation and crossover boundaries**

- [Closed-Form Model] At 960 dispersed differences, warm RIBLT delivers approximately **7.02×** lower modeled WAN latency and **8.42×** lower mobile latency than the range trace.
- [Closed-Form Model] At 960 clustered differences, the LAN advantage of warm RIBLT is only **0.754 ms**. Additional scheduling or database work can erase it.
- [Closed-Form Model] Against the clustered trace, warm RIBLT spends 30,796 additional bytes. With identical CPU costs, its crossover bandwidth is $`123.184/R`$ Mbps. The thresholds are approximately 246.368 Mbps on LAN, 2.464 Mbps on WAN and 0.493 Mbps on mobile.
- [Closed-Form Model] At 50 ms RTT and 1 Mbps, clustered range reconciliation takes approximately **411.512 ms**, versus **557.880 ms** for warm RIBLT. Temporal locality wins.
- [Closed-Form Model] The cold RIBLT proxy loses to indexed clustered range reconciliation on all three modeled networks. It also loses on LAN against the dispersed trace.
- [Closed-Form Model] Compact PinSketch becomes especially compelling as bandwidth falls, provided its additional construction and decoding costs stay within the latency budget.

**Important qualification:** these comparisons include identifier discovery only. They exclude object retrieval, connection establishment, commitment exchange, transport overhead and retries. Short identifiers and full-width IDs also provide different collision guarantees. The range trace assumes a usable ordered representation. A cold range implementation requiring a fresh sort or repeated scans must be charged accordingly.

[Proposed Experiment] Benchmark both cold and persistent storage paths. Include equal sets, clustered temporal gaps, dispersed changes, unequal cardinalities, full replacement and empty-peer bootstrap. Record actual message boundaries and bytes instead of assuming every range protocol requires the same number of rounds.

### 2.9 Initial burst sizing when the difference is unknown

The theoretical ability to produce infinitely many symbols does not determine a good transport policy.

[Closed-Form Model] Let $`M`$ denote the actual symbol requirement and $`m_0`$ the initial cumulative prefix. Under cumulative doubling, the number of additional request rounds is

```math
k=\max\left(0,\left\lceil\log_2\frac{M}{m_0}\right\rceil\right).
```

[Closed-Form Model] For $`M\gt m_0`$, the final cumulative prefix is less than $`2M`$. This bound requires extending the existing prefix without retransmitting earlier cells.

[Closed-Form Model] For an illustrative requirement of 1,350 symbols:

| Initial prefix | Final cumulative symbols | Additional RTTs | Excess symbols |
|---:|---:|---:|---:|
| [Closed-Form Model] 64 | 2,048 | 5 | 698 |
| [Closed-Form Model] 256 | 2,048 | 3 | 698 |
| [Closed-Form Model] 512 | 2,048 | 2 | 698 |
| [Closed-Form Model] 1,024 | 2,048 | 1 | 698 |
| [Closed-Form Model] 1,350 | 1,350 | 0 | 0 |

[Closed-Form Model] Starting at 64 symbols adds 250 ms of negotiation on the modeled WAN and 1,250 ms on the mobile link. An excessively small initial burst destroys the intended latency advantage.

#### Adaptive policy

[Proposed Experiment] Combine the BIP-330 cardinality/discrepancy idea with an optional strata estimator from [*What's the Difference? Efficient Set Reconciliation without Prior Context*](https://cseweb.ucsd.edu/~fuyeda/papers/sigcomm2011.pdf), as suggested in upstream [issue #5](https://github.com/yangl1996/riblt/issues/5).

```math
\begin{aligned}
L &= \left\lvert n_A-n_B\right\rvert,\\
\widehat d &= \max\left(L,\ L+\widehat q\min(n_A,n_B),\
                     \widehat d_{\mathrm{strata}}\right),\\
m_0 &= \operatorname{clamp}
\left(\left\lceil\alpha\widehat d+s\right\rceil,
m_{\min},m_{\max}\right).
\end{aligned}
```

Here $`\widehat q`$ is learned per peer and workload, $`\alpha`$ is the empirically calibrated symbol factor, and $`s`$ protects small differences. Omit unavailable estimator terms.

[Proposed Experiment] Sweep $`\alpha\in\{1.35,1.5,1.75,2\}`$ and select parameters using percentile completion cost. The published average symbol requirement is insufficient to establish a tail guarantee.

[Closed-Form Model] A continuous sender can waste approximately one bandwidth-delay product after the receiver reaches completion:

```math
S_{\mathrm{overshoot}}\approx125BR\quad\text{bytes}.
```

| Network | Potential in-flight excess |
|---|---:|
| [Closed-Form Model] 0.5 ms / 1,000 Mbps | 62,500 B |
| [Closed-Form Model] 50 ms / 10 Mbps | 62,500 B |
| [Closed-Form Model] 250 ms / 1 Mbps | 31,250 B |

[Proposed Experiment] Use a credit-limited stream with an initial predicted prefix, early cancellation, bounded speculative continuation and suffix-only extension. Compare against continuous HTTP-style delivery, cumulative doubling and exact-capacity PinSketch extension.

### 2.10 Recommended production priorities for Ocelot

| Priority | Deliverable | Why it matters |
|---|---|---|
| P0 | Canonical wire specification and deterministic mapping vectors | Existing ports disagree on hashing, mapping, lengths and serialization. |
| P0 | Bounded incremental decoder with explicit failure states | Prevent uncontrolled memory growth, retry storms and ambiguous completion. |
| P0 | Independent final-state verification interface | XOR aggregates and successful peeling alone cannot authenticate completeness. |
| P0 | Fixed-width identifiers and canonical arbitrary-blob adapters | Cover transaction IDs, event IDs, content addresses and database revisions. |
| P1 | Batched scheduling, maintained prefixes and efficient deletion | Address cold encoding, heap repair and shared-server economics. |
| P1 | Adaptive burst estimation and transport credit | Preserve low latency without unlimited speculative bandwidth. |
| P1 | PinSketch backend with optimized field arithmetic | Compete on small differences and expensive links. |
| P1 | Range-index and direct-snapshot fallbacks | Exploit temporal locality and handle empty receivers efficiently. |
| P2 | Cross-language bindings, WASM and reproducible replay harnesses | Address practitioner demand and validate compatibility. |

**Research conclusion.** The strongest opportunity for `catid/ocelot` is a production reconciliation engine that combines rateless streaming, compact algebraic sketches, persistent indexing, explicit resource accounting and authenticated completion. The evidence favors different mechanisms for different workloads. Ocelot should make those choices measurable and expose their costs directly.

---

## Part 3 — Cross-Pollination Audit

**Wirehair V3 / Serval / Cheetah / Lynx → Ocelot**

The strongest transfers are finite-field arithmetic, resumable algebraic decoding, bounded scratch allocation, SIMD hashing, and transactional verification. The weakest transfers are graph decomposition and matrix elimination techniques whose inputs presuppose knowledge of the missing symbols.

### 3.0 Evidence and applicability

| Repository | Audited revision | Relevant subsystem |
|---|---|---|
| `wirehair` | `98d6c23` | Current V3 sparse engine, field kernels, Feistel |
| `wirehair-v3-pencil` | `54af38b` | Earlier V3 pencil solver, DSU, SipHash, NEON Karatsuba |
| `serval` | `282127a` | Streaming RREF, rolling moments, Lean 4 |
| `cheetah-odd-s` | `2df601b` | Shard-EC algebraic decoder, additive FFT, VTC |
| `lynx` | `10e89d5` | Clay structural decomposition, integrity verification |

All source paths below are repository-relative. **WH-P** identifies the earlier `wirehair-v3-pencil` evidence snapshot. Several particularly valuable kernels exist there but have changed or disappeared in current Wirehair.

Performance figures distinguish exact arithmetic counts from projected throughput. The available evidence contains neither Ocelot kernel benchmarks nor an independently inspectable `bitcoin-core/minisketch` checkout. Consequently, machine-specific speedups, empirical crossover degrees, and external implementation compatibility remain unverified.

### 3.1 The fundamental boundary — known support versus unknown keys

An erasure decoder knows the missing coordinates $`E`$. After subtracting known contributions, it solves

```math
H_E X_E=Y,\qquad H_E\text{ known}.
```

An Ocelot decoder instead receives aggregate observations of an unknown symmetric difference $`D=A\triangle B`$. Write $`h_i(x)\in\{0,1\}`$ for the deterministic RIBLT incidence function, $`\sigma_x\in\{-1,+1\}`$ for direction, and $`g`$ for the checksum function.

```math
\begin{aligned}
c_i&=\sum_{x\in D}\sigma_xh_i(x),\\
u_i&=\bigoplus_{x\in D}h_i(x)x,\\
v_i&=\bigoplus_{x\in D}h_i(x)g(x).
\end{aligned}
```

The desired unknowns determine their own coefficient columns $`h(x)`$. The decoder can regenerate a column once it discovers its key.

Even a degree-two cell with known XOR $`u\ne0`$ admits $`2^{63}`$ unordered 64-bit pairs $`\{x,x+u\}`$ before additional constraints. A checksum filters these possibilities but does not supply the missing incidence columns.

A universal binary membership matrix exists mathematically. Its potential column count is $`2^{64}`$. Ordinary Gaussian elimination on that matrix cannot exploit the essential sparsity constraint by itself.

This distinction controls every graph-algorithm verdict below.

---

### 3.2 Wirehair V3 → Ocelot

#### 3.2.1 Flat CSR, DSU, and allocation-free peeling

**Sources**

- WH-P `codec/v3/wh3_pencil_solver.cpp:941,1298-1369,1384-1427` — flat reverse CSR, degree-one queues, DSU buckets and inactivation.
- `codec/v3/wh3_sparse_engine.hpp:17,932-936,2625-2627,2675-2705,2770-2805` — current zero-DSU design, preallocated CSR, FIFO and degree-two queue.

**NON-FIT — blind initial reverse CSR and DSU.** Wirehair counts column degrees, prefix-sums offsets and scatters row indices into contiguous adjacency lists. Each operation requires the endpoint identities of every edge. Section 3.1 establishes that these endpoints are exactly what reconciliation must discover.

DSU additionally requires identified vertices for `union(x,y)`. An XOR of two unidentified endpoints supplies neither vertex.

**ADOPT-24H — encoder-side slab bucketing.** The encoder knows every local key. It can generate its deterministic incidence sequence and bucket cursors by destination slab.

For the ideal RIBLT mapping law $`\rho(i)=2/(i+2)`$, the expected number of updates per key through $`m`$ cells is

```math
W(m)=\sum_{i=0}^{m-1}\frac{2}{i+2}
    =2(H_{m+1}-1).
```

At $`m=1350`$, this gives **13.5724 updates/key**, or approximately **13.57 million updates per million keys**. The first 512 cells account for approximately 78% of these updates.

A 512-cell slab occupies 8 KiB with 16-byte cells or 10 KiB with 20-byte cells. Preserve the exact mapping law and process destination-local cursor buckets without materializing an entire graph.

**ADOPT-24H — decoder scratch and pure queue.**

- Preallocate cell arrays, candidate queue, duplicate-suppression bitmap and recovered-key cursors.
- Revalidate each candidate when dequeued because intervening peels can invalidate it.
- Regenerate incidence only for recovered keys.
- Preserve cursor state across rateless extensions.
- Treat arithmetic overflow or arena exhaustion as explicit failure.

With deduplicated queue entries, $`m`$ 32-bit indices and a queued bitmap require $`4m+\lceil m/8\rceil`$ bytes. This provides a bounded, zero-hot-allocation design without assuming a known initial graph.

#### 3.2.2 Inactivation and M4RI

**Sources**

- WH-P `codec/v3/wh3_pencil_solver.cpp:1373-1427,2735-2751`.
- WH-P `codec/v3/kernels/wh3_kernels_scalar.cpp:907-928,995-1029,1049-1077`.
- Current `codec/v3/wh3_sparse_engine.hpp:715,3587-3593`.

WH-P selects Gray-code elimination tables containing 16–256 entries. Current Wirehair uses compact six-pivot panels.

**NON-FIT — blind RIBLT 2-core.** Inactivation partitions an explicitly known matrix into pivot and free columns. Elimination then constructs a smaller system over the free variables.

In Ocelot, guessing an inactive key $`x`$ would require determining its entire incidence vector $`h(x)`$. Its 64 unknown key bits enter the pseudorandom mapping and checksum nonlinearly. Row XOR cannot transform these expressions into a known binary coefficient matrix.

In particular, a residual core of size $`r`$ does not yield a known $`m\times r`$ linear system merely because its size is small.

**ADAPT — bounded candidate reconciliation.** Suppose both parties possess a complete candidate dictionary $`C=\{x_1,\ldots,x_N\}`$. Define unknown membership bits $`z_j`$.

```math
\begin{aligned}
M_{(i,b),j}&=h_i(x_j)\operatorname{bit}_b(x_j),\\
M_{(i,64+b),j}&=h_i(x_j)\operatorname{bit}_b(g(x_j)),\\
Mz&=y\quad\text{over }\mathbb F_2.
\end{aligned}
```

Count parity supplies another binary equation per cell. Full signed counts remain independent validation constraints.

M4RI becomes legitimate when $`M`$ is explicitly constructible and the system is consistent with full column rank. Rank deficiency requires more observations, side information or a separate constrained search.

This applies to relay caches, shared manifests and bounded candidate pools. It does not justify an unconditional RIBLT core solver.

#### 3.2.3 The 64-bit field — highest-value kernel transfer

**Sources**

- `codec/v3/wh3_kernels.hpp:18,264-312`.
- WH-P `codec/v3/wh3_pencil_solver.cpp:122-161,379-408,741-781`.
- Serval `src/internal/v2_fountain/v2_fountain_internal.hpp:192`.
- Serval `docs/math/09-block-pencil-and-streaming-v2.md:26-32`.

Both Wirehair and Serval explicitly implement

```math
F=\mathbb F_2[X]/(X^{64}+X^4+X^3+X+1).
```

The low reduction word is `0x1B`. Multiplication by $`\theta=X`$ requires one shift and a conditional XOR.

The collected arithmetic checks establish irreducibility and primitivity. For $`Q=2^{64}-1`$,

```math
Q=3\cdot5\cdot17\cdot257\cdot641\cdot65537\cdot6700417,
```

and $`\theta^Q=1`$ while $`\theta^{Q/p}\ne1`$ for every listed prime divisor $`p`$.

The polynomial is minimum-weight at degree 64 among binary irreducible polynomials, with no irreducible degree-64 trinomial. It is **not Conway-compatible** with the canonical degree-four polynomial. The induced degree-four polynomial is `0x19`, while the Conway polynomial is `0x13`.

**Compatibility gate.** `0x1B` is the intended 64-bit minisketch-compatible polynomial. The sibling implementations agree exactly. External source-level verification against `bitcoin-core/minisketch` remains open. Require differential vectors covering multiplication, inversion, odd power sums and serialized sketches before advertising interoperability.

A useful reduction vector is

```math
\mathtt{0x8000000000000000}\cdot\mathtt{0x02}
=\mathtt{0x1B}.
```

Field equivalence alone cannot guarantee identical basis encoding, serialization, zero handling or sketch conventions.

#### 3.2.4 SIMD field multiplication and portability

| Backend | Exact source | Transfer and arithmetic cost |
|---|---|---|
| AVX-512 VPCLMUL | WH-P `codec/v3/kernels/wh3_kernels_avx512_gfni.cpp:685-700` | Eight 64-bit products by a common coefficient using two VPCLMUL instructions and shift/shuffle reduction |
| AVX-512 deferred reduction | `codec/v3/kernels/wh3_kernels_avx512_gfni.cpp:8-21,57-79` | Accumulate unreduced products before folding |
| AVX2 + PCLMUL | `codec/v3/kernels/wh3_kernels_avx2.cpp:9-21,253-279` | Current scalar-lane multiply uses two PCLMUL instructions and a final shift/XOR fold |
| AVX2 packed arithmetic | WH-P `codec/v3/kernels/wh3_kernels_avx2.cpp:559-577` | Four-element vector layout with 128-bit carryless-product components |
| Baseline ARMv8.0-A NEON | WH-P `codec/v3/kernels/wh3_kernels_neon.cpp:839` | Byte-polynomial Karatsuba and reduction totaling 57 `vmull_p8` operations per kernel invocation |
| Portable C++ / WASM | `codec/v3/wh3_kernels.hpp:264-291` | Four-bit comb with 16 table entries and 16 nibble steps |

**AVX-512.** The factorization

```math
X^4+X^3+X+1=(1+X)(1+X^3)
```

permits the WH-P shift/shuffle reduction. Its eight-product kernel uses **two VPCLMUL instructions**, compared with six for straightforward vector multiplication followed by two carryless reduction folds. This is a **3× reduction in carryless instruction count**, excluding other instructions.

Current Wirehair's deferred reduction uses $`2n+4`$ VPCLMUL instructions for an eight-lane dot product of length $`n`$, versus $`6n`$ with immediate two-fold reduction.

```math
G_{\rm CLMUL}(n)=\frac{6n}{2n+4}.
```

At $`n=32`$, the reduction is **2.82×**. BM discrepancy products are especially suitable. Successive powers of one ID have dependencies that prevent the same optimization across recurrence steps.

**GFNI.** WH-P `codec/v3/kernels/wh3_kernels_avx512_gfni.cpp:702` introduces a zero-VPCLMUL GFNI alternative. Current `codec/v3/kernels/wh3_kernels_avx512_gfni.cpp:122-161` demonstrates byte-affine operations.

Multiplication by a fixed field element is an $`\mathbb F_2`$-linear map, hence decomposable into an $`8\times8`$ array of byte-linear maps. GFNI can implement these maps where coefficient reuse amortizes setup. `GF2P8MULB` alone does not implement multiplication modulo the 64-bit polynomial.

**AVX2.** PCLMUL support must be detected independently of AVX2. Four-element vector packing accelerates surrounding XOR, shuffle and reduction work. Without VPCLMUL, four independent 64-bit products still require four 128-bit product instructions at minimum.

**ARMv8.0-A.** The 57-`vmull_p8` WH-P construction is strategically important because baseline AdvSIMD supports byte-polynomial multiplication without requiring optional 64-bit PMULL crypto instructions. The source explicitly attributes the final nine operations to reduction, leaving 48 for product construction.

Current Wirehair `codec/v3/kernels/wh3_kernels_neon.cpp:239-253,609` retains byte-field multiplication but dispatches the 64-bit matrix-vector path to scalar code. Recover the earlier kernel separately. Its fixed-coefficient organization must be checked before adapting it to lane-varying PinSketch operands.

**WASM.** The portable comb is immediately usable as the correctness backend. WASM SIMD128 has no native carryless polynomial multiply. Evaluate byte-shuffle fixed-coefficient kernels separately. A NEON-to-WASM instruction-for-instruction translation has no established speedup.

**Ocelot scheduling**

| Operation | Preferred SIMD dimension |
|---|---|
| PinSketch encoding | Independent IDs across lanes, reuse each ID's square |
| BM discrepancy | Contiguous coefficient products, deferred reduction |
| BM update | Broadcast discrepancy ratio across coefficients |
| Half-GCD | Polynomial block products and reusable transform twiddles |
| Two-key rescue | Independent sessions or candidate batches |

For $`t`$ odd syndromes, each nonzero input requires one field square and $`t-1`$ field multiplications using $`x^{2j+3}=x^{2j+1}x^2`$. At $`t=32`$, eight inputs require 248 scalar products or 62 AVX-512 carryless product instructions under ideal full-lane packing, excluding reduction.

#### 3.2.5 Itoh–Tsujii and Montgomery batch inversion

**Sources**

- `codec/v3/wh3_kernels.hpp:293-312`.
- WH-P `codec/v3/wh3_pencil_solver.cpp:122-161,766-781`.
- Serval `src/internal/kernels/kernels_scalar.cpp:2175,2191`.

Let $`E_j=a^{2^j-1}`$. Then

```math
E_{i+j}=E_i^{2^j}E_j,\qquad a^{-1}=E_{63}^2.
```

WH-P uses the chain

```math
1,2,3,6,12,15,30,31,62,63.
```

This gives **63 squarings and nine general multiplications**, compared with 63 squarings and 62 general multiplications for ordinary binary exponentiation. General multiplication count falls **6.89×**.

The current Wirehair reference comment claims 11 multiplications. Counting its actual chain gives **ten general multiplications plus 63 squarings**. WH-P saves one further general multiplication and supplies a dedicated bit-interleaving square.

For $`b`$ nonzero denominators, Montgomery batch inversion replaces $`b`$ inversions with

```math
I+3(b-1)M.
```

At $`b=32`$, using the WH-P chain:

| Strategy | General multiplications | Squarings |
|---|---:|---:|
| 32 independent inversions | 288 | 2,016 |
| Batch inversion | 102 | 63 |

This eliminates 31 inversions and reduces general multiplication count **2.82×**.

Independent sessions and independent polynomial normalization denominators qualify. Successive BM discrepancies depend on prior updates and cannot generally be batched together.

#### 3.2.6 Algebraic rescue using the transferred field

**Algebraic solver templates:** Cheetah `src/internal/shard_ec/shard_ec.cpp:377-392,415-459,480-522`.

Cell zero contains every residual key under the ideal RIBLT mapping. Thus its XOR supplies $`S_1`$ for free.

**Two keys — ADOPT-24H.** Transmit one additional eight-byte global syndrome $`S_3`$. For distinct residual keys $`x,y`$,

```math
s=S_1=x+y,\qquad
p=xy=\frac{S_3+s^3}{s}.
```

Both roots satisfy

```math
Z^2+sZ+p=0.
```

Normalize with $`Z=st`$ to obtain

```math
t^2+t=1+S_3s^{-3}.
```

The Artin–Schreier map has kernel $`\{0,1\}`$, rank 63 and image equal to the absolute-trace-zero subspace. Precompute a binary-linear right inverse on that image.

The normalized solve costs one inversion, one square and three general multiplications, plus the linear solve and validation. The second root follows by XOR with $`s`$.

**Three keys — ADOPT-P1.** Add $`S_5`$ for another eight bytes. With $`s=S_1`$ and distinct keys $`x,y,z`$,

```math
\begin{aligned}
D&=S_3+s^3=(x+y)(y+z)(z+x),\\
e_2&=\frac{S_5+s^2S_3}{D},\\
e_3&=D+se_2.
\end{aligned}
```

The monic locator is

```math
L(Z)=Z^3+sZ^2+e_2Z+e_3.
```

Newton identities prove the coefficients. Distinctness guarantees $`D\ne0`$, even when $`s=0`$.

Cheetah's depressed-cubic construction transfers after replacing its tower-field constants. For the 64-bit field, a checked cube-root exponent on the cube subgroup is $`2049638230412172402`$.

The collected arithmetic tests passed 120 distinct pairs and 1,561 triple root sets. These checks support implementation feasibility. Formal correctness and aggregate verification remain separate obligations.

**Critical restriction.** This is global residual rescue. A global $`S_3`$ cannot independently solve every degree-two cell in a larger core. Per-cell cubic syndromes would cost another eight bytes per cell and require a separate wire-efficiency analysis.

#### 3.2.7 SIMD SipHash-2-4 and generalized Feistel

**Sources**

- WH-P `codec/v3/wh3_prf.cpp:89,1343,1390-1391`.
- WH-P `codec/v3/kernels/wh3_kernels_avx512.cpp:647-681`.
- WH-P `codec/v3/kernels/wh3_kernels_avx2.cpp:618-650`.
- WH-P `codec/v3/kernels/wh3_kernels_neon.cpp:874,911-963`.
- Current `codec/v3/wh3_kernels.hpp:351-400,411-430`.
- Current `codec/v3/kernels/wh3_kernels_avx512.cpp:701,753-757`.

**ADOPT-24H — batched SipHash.** The fixed eight-byte message specialization performs eight SipRounds including finalization.

| Backend | Independent messages per vector | Implementation detail |
|---|---:|---|
| AVX-512 | 8 | Two interleaved vectors process 16 messages |
| AVX2 | 4 | Packed shifts and byte shuffles |
| NEON | 2 | Baseline AdvSIMD |
| Portable scalar | 1 | Reference oracle |

These are exact lane capacities. Throughput also depends on rotate lowering, dependency chains, memory traffic and available instruction-level parallelism.

**ADAPT — Feistel short-ID permutation.** Wirehair's generalized permutation implements four paired rounds for domains from 2 to 62 bits. Each update XORs one half with a function of the other, so reversing the updates proves bijectivity.

For cycle walking over a domain of size $`N`$ embedded in the smallest power-of-two domain $`2^b`$, an ideal permutation has expected walk length at most $`2^b/N\lt2`$ for $`N\gt2^{b-1}`$.

This gives collision-free relabeling within a bounded existing ID universe. It cannot inject arbitrary 256-bit hashes into 64 bits. Extending the implementation to full-width 64-bit IDs also requires auditing domain arithmetic.

**Shard 4 interface.** Keep mapping, checksum, short-ID derivation and authentication domains independent. A public mapping seed supplies deterministic reproducibility. It supplies no secret authentication. The Wirehair Feistel mixer should receive no cryptographic PRP security claim without a separate analysis.

---

### 3.3 Serval → Ocelot

#### 3.3.1 M2-DEC incremental streaming RREF

**Sources:** `src/internal/v2_stream/m2_dec.hpp:6-13` and `src/internal/v2_stream/m2_dec.cpp:2490-2557,2658-2663,2751-2872,3124-3145,3571`.

Serval maintains a rectangular $`256\times512`$ default RREF over $`\mathbb F_{2^{32}}`$, private pivot payloads, transactional row insertion and bounded synchronous delivery.

**NON-FIT — direct RREF on blind cells.** Serval allocates variables associated with explicit source sequence numbers. A new repair carries coefficients derivable for each such variable. Ocelot has no corresponding sequence-number dictionary for undiscovered keys.

**ADOPT-24H — incremental BCH syndrome extension.** Instead, exploit the recurrence of the power-sum sequence.

For residual keys $`x_1,\ldots,x_d`$ and locator coefficients $`c_j`$,

```math
\begin{aligned}
S_i&=\sum_{k=1}^{d}x_k^i,\\
S_{2i}&=S_i^2,\\
S_n+\sum_{j=1}^{d}c_jS_{n-j}&=0
\qquad(n\gt d).
\end{aligned}
```

The unknown recurrence coefficients form a linear problem whose input is the observed syndrome sequence. This avoids constructing unknown incidence columns.

Persist BM's connection polynomial, backup polynomial, discrepancy, degree, shift and processed prefix length. Each additional eight-byte odd syndrome permits extension of the complete sequence by two positions.

At fixed target length $`n`$, incremental quadratic BM performs $`O(n^2)`$ cumulative work. Restarting after every constant-size extension costs $`O(n^3)`$ cumulatively.

Cheetah already provides the appropriate state machinery at `src/internal/shard_ec/shard_ec.cpp:2466-2516,2623-2635,2772-2785,2812-2838`.

**Important invariant.** Peeling modifies the residual sequence. Preserve an append-only original sketch for resumable BM or restart the residual BM whenever earlier syndrome values change.

**ADAPT — streaming candidate reconciliation.** For a complete known candidate pool, adopt Serval's downward reduction, contradiction detection, upward elimination and pivot harvesting over the binary system from §3.2.2.

#### 3.3.2 Degree-D pencil theorems and Lean 4

**Sources**

- `proofs/serval_v2_bounds/README.md:3-5,17-22`.
- `proofs/serval_v2_bounds/Challenge.lean:207-235`.
- `proofs/serval_v2_bounds/ServalV2Bounds/MatrixPencil.lean:86,114,205,244,373,385,568,830`.

Serval proves that for a square pencil $`A+XB`$ of dimension $`m`$, evaluated at an extension element $`\theta`$ of minimal-polynomial degree $`D`$,

```math
m\lt D
\Longrightarrow
\left(
\det(A+\theta B)=0
\iff
\det(A+XB)\equiv0
\right).
```

The reason is immediate from the minimal polynomial. The determinant has degree at most $`m`$, so a nonzero determinant polynomial of smaller degree than $`D`$ cannot vanish at $`\theta`$.

**NON-FIT — random hypergraph rank guarantee.** For a RIBLT incidence matrix with identical columns, every relevant maximal minor vanishes identically. Taking $`B=0`$ embeds the example directly into the theorem. Extension-field evaluation cannot repair structural dependence.

The theorem also has no statement about degree-one availability, stochastic stopping sets or the probability of discovering unknown keys. Those require probabilistic hypergraph analysis.

**ADOPT-P1 — Lean 4 proof architecture.** Serval's separation of challenge statements, reusable lemmas and concrete instantiations is directly valuable.

| Proposed Ocelot theorem | Formal obligation |
|---|---|
| `gf64_irreducible` | Rabin irreducibility certificate for the `0x1B` modulus |
| `gf64_mul_refines` | Carryless product and reduction agree with quotient-ring multiplication |
| `itoh_tsujii_inv` | Addition-chain invariant and nonzero inverse identity |
| `as_solve_correct` | Trace-zero solvability, kernel and right-inverse correctness |
| `rescue_two_sound` | Quadratic locator recovers exactly the two distinct keys |
| `rescue_three_sound` | Newton identities, nonzero denominator and cubic root recovery |
| `peel_step_preserves` | Removing a genuine signed singleton preserves all aggregate equations |
| `verified_commit_sound` | Exact commitment equality under explicit injectivity assumptions |

For the peeling proof, define the invariant using the residual signed set $`R`$:

```math
\mathcal I(R)=
\left(
(c_i,u_i,v_i)_i,\;
\left(\sum_{x\in R}x^{2j+1}\right)_j
\right).
```

Subtracting a genuine element's signed contribution and XORing its characteristic-two contributions yields $`\mathcal I(R\setminus\{x\})`$ by associativity and cancellation. Induction proves preservation through an arbitrary valid peel order.

Checksum collision resistance is a separate probabilistic assumption. Lean should not silently replace probabilistic purity with deterministic singleton recognition.

#### 3.3.3 Compact R4/T32 packet organization

**Sources**

- `src/internal/v2_stream/r4_stream.hpp:6-21`.
- `src/internal/v2_stream/r4_stream.cpp:121-122,291-304,914-943`.
- `src/internal/v2_stream/t32_stream.hpp:6-19,35`.
- `src/internal/v2_stream/t32_stream.cpp:328-333,2138,2775-2776`.

R4 demonstrates rolling moment maintenance, reusable aligned scratch, generation-tagged bank swaps and batched field operations.

T32 produces exactly **67 bytes** comprising a two-byte compact header, 64-byte body and one-byte marker. The three framing bytes cost 4.69% relative to its body. Its compact header is cross-checked against authenticated absolute coordinates.

**ADAPT.** Borrow compact framing, aligned internal structure-of-arrays organization, generation-tagged scratch and explicit preflight. An Ocelot block containing eight 64-bit syndrome words fits exactly one 64-byte cache line.

**NON-FIT.** R4's sequence-indexed DFT and T32's shifted-Cauchy coefficients assume known source coordinates. Replacing those coordinates with undiscovered keys recreates the unknown-column problem. The 67-byte format and variable-length marker offer no general compression theorem for reconciliation cells.

---

### 3.4 Cheetah → Ocelot

#### 3.4.1 PhiLCH16/PhiLCH32 subfield-collapsed additive FFT

**Sources**

- `src/internal/core/regime2b_tower_lch.hpp:19,45`.
- `src/internal/regime2b/regime2b_tower_lch.cpp:222,684-706,1391,1787-1799`.
- `src/internal/regime2b/regime2b_tower_lch32.cpp:647-661,790,827,970-980`.
- `src/internal/shard_ec/shard_ec.cpp:1055-1095,1442-1452,1918-1959,5225-5315`.

Cheetah evaluates polynomials over structured additive subspaces. Its tower basis allows qualifying twiddle multiplications to collapse into smaller subfields.

**NON-FIT — exhaustive 64-bit FFT Chien search.**

A field-wide locator evaluation has $`2^{64}`$ outputs. Materializing one 64-bit value per point requires

```math
8\cdot2^{64}=2^{67}\text{ bytes}=128\text{ EiB}.
```

A radix-two full transform entails $`64\cdot2^{63}`$ butterflies. Even hypothetical evaluation at one trillion points per second requires about **213.5 days** simply to visit the domain.

Cheetah knows the finite set of legitimate shard coordinates. A blind reconciliation locator may have roots anywhere in the field. Evaluating a smaller arbitrary subspace loses roots outside that subspace.

Use trace splitting, polynomial GCD and checked low-degree solvers for unrestricted root discovery. Cheetah's alternative root path appears at `src/internal/shard_ec/shard_ec.cpp:5340`.

**ADAPT — polynomial multiplication inside Half-GCD.**

For operand lengths $`a,b`$, interpolation only requires

```math
N=2^{\lceil\log_2(a+b-1)\rceil}.
```

Choose any additive subspace of dimension $`\log_2N`$. Evaluate both operands, multiply pointwise, interpolate and convert back to monomial representation.

The product degree is below $`N`$, so the evaluations uniquely determine the product regardless of where either operand's roots lie.

This distinction makes additive FFT multiplication mathematically appropriate for Ocelot.

#### 3.4.2 Exact arithmetic-model crossover

Cheetah `src/internal/shard_ec/shard_ec.cpp:1924-1933,1949-1959,2199-2219,3541` uses schoolbook multiplication for small operands and enables transform-based multiplication in larger key-equation problems. These thresholds belong to Cheetah's field implementations.

For equal operand length $`d`$, count general field products under three simplified models:

```math
\begin{aligned}
K(2^j)&=3^j,\\
T(3^j)&=5^j,\\
F(d)&=N+\frac{3N}{2}\log_2N,\qquad
N=2^{\lceil\log_2(2d-1)\rceil}.
\end{aligned}
```

Here $`F`$ counts two forward transforms, one inverse and pointwise products. It charges one multiplication per butterfly. $`K`$ and $`T`$ count scalar recursive leaves, excluding interpolation overhead.

| Operand length | Karatsuba products | Toom-3 products | Dense FFT products |
|---:|---:|---:|---:|
| 128 | 2,187 | — | 3,328 |
| 256 | 6,561 | — | 7,424 |
| 512 | 19,683 | — | 16,384 |
| 1,024 | 59,049 | — | 35,840 |
| 729 | — | 15,625 | 35,840 |
| 2,187 | — | 78,125 | 167,936 |
| 6,561 | — | 390,625 | 360,448 |

**Exact crossover in these models**

- On the power-of-two grid, dense FFT first beats fully recursive Karatsuba at **$`d=512`$**.
- Eliminating one zero-twiddle multiplication per applicable transform subtree reduces the model to $`F(d)-3(N-1)`$. The first power-of-two win becomes **$`d=256`$**.
- On the power-of-three grid, dense FFT first beats idealized Toom-3 at **$`d=6561`$**.
- Karatsuba stopping at 16-element schoolbook leaves changes its count to $`256\cdot3^{j-4}`$. Dense FFT then first wins on that grid at **$`d=32`$**.

These widely separated thresholds demonstrate why an exact hardware crossover cannot be inferred from asymptotics. VPCLMUL packing, delayed reductions, basis conversion, memory traffic and fixed-twiddle reuse materially change the comparison.

**ADOPT-P1.** Benchmark balanced and truncated products from 16 through 16,384 coefficients. Include both conversion directions, scratch initialization and the complete Half-GCD workload. Select per-ISA dispatch from measured results.

The `0x1B` field has subfields of degrees 1, 2, 4, 8, 16 and 32. Exploiting Cheetah's collapse requires explicit embeddings, basis conversion and verified twiddle membership. Its existing tower constants cannot simply be reinterpreted as polynomial-basis 64-bit words.

#### 3.4.3 Compact sub-ID universes

**ADAPT.** If the protocol guarantees that every candidate belongs to a known affine subspace of dimension $`k\le20`$, FFT Chien search is legitimate.

At $`k=20`$:

- 1,048,576 evaluation points.
- 8 MiB per 64-bit evaluation array.
- 10,485,760 radix-two butterflies for a full transform.

An arbitrary million-entry dictionary does not automatically possess this additive structure. It needs an agreed coordinate encoding or a general multipoint evaluation algorithm.

If compact IDs are obtained by truncating hashes, collision resolution remains mandatory. Under uniform independent hashing, the expected number of colliding pairs among $`n`$ items is

```math
\lambda=\frac{n(n-1)}{2^{k+1}}.
```

At $`n=10,000`$ and $`k=20`$, this is about **47.68 colliding pairs**. Compact FFT discovery therefore requires a genuinely bounded universe or explicit collision handling.

#### 3.4.4 Berlekamp–Massey and Half-GCD

**Cheetah contains both algorithms.** The relevant code is in Shard-EC.

| Primitive | Exact source |
|---|---|
| Resumable BM | `src/internal/shard_ec/shard_ec.cpp:2466-2516,2623-2635` |
| Adaptive prefix BM | `src/internal/shard_ec/shard_ec.cpp:2772-2791,2812-2838` |
| Degree-64 Half-GCD leaf | `src/internal/shard_ec/shard_ec.cpp:3141` |
| Explicit-stack Half-GCD | `src/internal/shard_ec/shard_ec.cpp:3240,3421-3485` |
| Unified solver dispatch | `src/internal/shard_ec/shard_ec.cpp:3525-3639` |
| SIMD BM dot products | `src/internal/shard_ec/shard_ec_kernels_avx512_gfni.cpp:2808,2868,3360` |
| Specialized GF16 BM | `src/internal/shard_ec/shard_ec_kernels_avx512_gfni.cpp:3213` |

**ADOPT-24H.** Reuse BM state organization, reversed contiguous syndrome prefixes, tail verification and arena lifetime management.

**ADOPT-P1.** Port the explicit-stack Half-GCD implementation, Newton division and transform multiplication architecture.

For a multiplication cost $`M(d)`$, the complexity improves from quadratic BM toward

```math
O(M(d)\log d).
```

The existing typed FFT dispatch covers 8-, 16- and 32-bit fields. Cheetah does not supply a drop-in 64-bit polynomial-basis PinSketch decoder. Its GRS-specific erasure preprocessing at `src/internal/shard_ec/shard_ec.cpp:3545-3569` and known-coordinate root-to-slot conversion must be replaced.

#### 3.4.5 Verify-Then-Commit

**Sources:** `src/internal/shard_ec/shard_ec.cpp:13257,13379,13586-13633`.

Cheetah verifies privately, validates writable destinations, preflights every dirty tile and crosses an explicitly infallible commit boundary.

**ADOPT-24H.** Ocelot should stage every recovered key and direction privately. No externally observable reconciliation mutation occurs during speculative peeling, root solving or candidate verification.

Lynx supplies the complementary cryptographic integrity layer.

---

### 3.5 Lynx → Ocelot

#### 3.5.1 Dulmage–Mendelsohn matching and Tarjan SCC decomposition

**Source:** `src/profiles/clay/clay_engine.cpp:1480,1494-1522,1584-1641,1668-1672,1740-1746,1802-1810`.

Lynx constructs 16 columns per erased node, selects independent equations, finds a bipartite matching, decomposes the induced dependency graph into strongly connected components and inverts the resulting diagonal blocks.

**NON-FIT — blind unknown-key 2-core.**

Let $`G=(R,C,E)`$ be the structural graph of a matrix. Matching requires vertices $`C`$ and edges

```math
E=\{(i,j):M_{ij}\ne0\}.
```

For Ocelot, the relevant unknown vertex set is $`C=D`$, and the edges satisfy $`(i,x)\in E\iff h_i(x)=1`$. Constructing this graph requires recovering the missing IDs or obtaining them from side information.

Tarjan additionally needs the matched equation for each variable to construct directed dependencies. Neither the matching nor its dependency edges are available from aggregate observations.

A further limitation persists even with known columns. The binary matrix

```math
\begin{pmatrix}
1&1\\
1&1
\end{pmatrix}
```

has a perfect structural matching but rank one. Structural matching alone cannot certify numeric recoverability. Lynx explicitly performs numeric pivot selection and block inversion for this reason.

**ADAPT — complete candidate pools and multiparty relays.**

Applicable cases include:

1. A relay possesses a complete recent-object cache and receives reconciliation sketches from several peers.
2. Multiple peers share an authenticated manifest and reconcile presence bits.
3. An earlier discovery phase supplies a complete bounded candidate universe for subsequent streaming equations.

Construct the explicit candidate matrix, remove known memberships, match remaining variables and equations, decompose SCCs, then check numerical rank per block.

For block dimensions $`b_1,\ldots,b_r`$, dense elimination work can fall from $`O(N^3)`$ to

```math
O\left(\sum_{i=1}^{r}b_i^3\right).
```

With 16 equal independent blocks, the cubic arithmetic term falls by **256×**. Matching, graph construction, off-diagonal propagation and rank checks remain additional costs.

#### 3.5.2 Cryptographic VTC and atomic reconciliation

**Sources**

- `src/integrity/lynx_sha256.cpp:702-729` — digest comparison and domain-separated metadata.
- `src/integrity/lynx_sha256.cpp:1289-1395` — batched digest verification.
- `src/integrity/lynx_sha256.cpp:1658-1698` — survivor checks, syndrome replay, mandatory authenticated digest verification and non-failing commit.

Lynx explicitly performs authenticated verification even when the syndrome is zero. This is directly applicable to reconciliation because a zero residual can arise from a short-ID collision or an undetected sketch collision.

**ADOPT-24H — Ocelot verification contract**

| Phase | Required condition |
|---|---|
| Snapshot | Bind protocol version, session, epoch, ID conventions and local state generation |
| Discover | Stage signed candidate differences in bounded private scratch |
| Validate | Check uniqueness, legal directions, local membership, root validity and capacities |
| Replay | Reconstruct every supplied cell and syndrome exactly |
| Resolve | Recover full object identifiers and reject ambiguous short IDs |
| Authenticate | Verify an independently authenticated commitment to the intended reconciled state |
| Commit | Recheck snapshot generation and publish through one atomic transaction or state swap |

For a trusted commitment $`C_B`$ and canonical encoding $`\operatorname{enc}`$, acceptance requires

```math
H(\text{domain}\parallel\text{session}\parallel
\operatorname{enc}(A\triangle\widehat D))=C_B.
```

All fallible operations must finish before publication. Concurrent readers require transactional synchronization or an immutable-state swap.

**Zero silent corruption is an acceptance contract.** Replay alone proves consistency with received aggregates. Cryptographic assurance additionally relies on commitment authenticity, canonical encoding and collision resistance. If the protocol cannot establish those conditions, return an unverified candidate difference or explicit failure and leave authoritative state unchanged.

---

### 3.6 Master cross-pollination summary matrix

| Repo | Primitive | Source file:line | Unknown-Key Recon Fit? | Quantified Gain / Reason | Verdict |
|---|---|---|---|---|---|
| WH-P | Flat reverse CSR + DSU | `codec/v3/wh3_pencil_solver.cpp:1298-1369,1411-1427` | No | Unknown edge endpoints | NON-FIT |
| Wirehair | Encoder slab scheduling | `codec/v3/wh3_sparse_engine.hpp:2675-2705` | Yes | 8–10 KiB per 512-cell slab | ADOPT-24H |
| Wirehair | Static scratch and pure FIFO | `codec/v3/wh3_sparse_engine.hpp:932-936,2770-2805` | Yes | Zero hot allocations, bounded queue | ADOPT-24H |
| WH-P | Blind inactivation | `codec/v3/wh3_pencil_solver.cpp:1373-1427` | No | Inactive columns unidentified | NON-FIT |
| WH-P | Candidate M4RI | `codec/v3/wh3_pencil_solver.cpp:2735-2751` | Conditional | 16–256 Gray-table entries | ADAPT |
| WH-P | Krylov matrix pencil | `codec/v3/wh3_pencil_solver.cpp:379-408,741-781` | No | Requires known coefficient pencil | NON-FIT |
| Wirehair | `0x1B` field | `codec/v3/wh3_kernels.hpp:18,264-291` | Yes | One shift and conditional XOR for multiplication by generator | ADOPT-24H |
| WH-P | AVX-512 field multiply | `codec/v3/kernels/wh3_kernels_avx512_gfni.cpp:685-700` | Yes | Eight products, two VPCLMUL | ADOPT-24H |
| Wirehair | Deferred reduction | `codec/v3/kernels/wh3_kernels_avx512_gfni.cpp:8-21,57-79` | Yes | 2.82× fewer CLMUL at length 32 | ADOPT-24H |
| Wirehair | AVX2 + PCLMUL | `codec/v3/kernels/wh3_kernels_avx2.cpp:9-21` | Yes | Two PCLMUL per current scalar product | ADOPT-24H |
| WH-P | GFNI fixed multiplication | `codec/v3/kernels/wh3_kernels_avx512_gfni.cpp:702` | Conditional | Amortize byte-linear maps | ADAPT |
| WH-P | ARMv8.0 NEON Karatsuba | `codec/v3/kernels/wh3_kernels_neon.cpp:839` | Yes | 57 `vmull_p8`, optional PMULL unnecessary | ADOPT-P1 |
| Wirehair | WASM portable comb | `codec/v3/wh3_kernels.hpp:270-291` | Yes | 16 nibble steps | ADOPT-24H |
| WH-P | Itoh–Tsujii | `codec/v3/wh3_pencil_solver.cpp:147-161` | Yes | 63 squares, nine multiplies | ADOPT-24H |
| WH-P | Montgomery batch inversion | `codec/v3/wh3_pencil_solver.cpp:766-781` | Conditional | 32 inversions become one plus 93 multiplies | ADOPT-P1 |
| WH-P | SIMD SipHash | `codec/v3/kernels/wh3_kernels_avx512.cpp:647-681` | Yes | 8/4/2 lanes across x86/ARM | ADOPT-24H |
| Wirehair | Generalized Feistel | `codec/v3/wh3_kernels.hpp:351-400` | Conditional | Bijective bounded-domain relabeling | ADAPT |
| Serval | Blind streaming RREF | `src/internal/v2_stream/m2_dec.cpp:2490-2557,3124-3145` | No | Unknown variable dictionary | NON-FIT |
| Serval | Candidate streaming RREF | `src/internal/v2_stream/m2_dec.cpp:2751-2872` | Conditional | Incremental pivot reuse | ADAPT |
| Serval | Degree-D pencil theorem | `proofs/serval_v2_bounds/ServalV2Bounds/MatrixPencil.lean:114,205,244` | No | Cannot remove structural singularity | NON-FIT |
| Serval | Lean 4 architecture | `proofs/serval_v2_bounds/README.md:3-22` | Yes | Reusable algebra and proof organization | ADOPT-P1 |
| Serval | R4 rolling scratch | `src/internal/v2_stream/r4_stream.hpp:6-13` | Yes | Generation-tagged bank reuse | ADAPT |
| Serval | T32 framing | `src/internal/v2_stream/t32_stream.hpp:6-19` | Partial | 64-byte body, three framing bytes | ADAPT |
| Cheetah | PhiLCH16/32 subfield collapse | `src/internal/regime2b/regime2b_tower_lch.cpp:1391`, `regime2b_tower_lch32.cpp:647-661` | Conditional | Cheaper subfield twiddles | ADAPT |
| Cheetah | Full-field FFT Chien | `src/internal/shard_ec/shard_ec.cpp:5225-5315` | No | 128 EiB evaluation array | NON-FIT |
| Cheetah | Compact-universe FFT Chien | `src/internal/shard_ec/shard_ec.cpp:5279-5315` | Conditional | 8 MiB at 20 bits | ADAPT |
| Cheetah | Half-GCD FFT multiplication | `src/internal/shard_ec/shard_ec.cpp:1918-1959,2199-2219` | Yes | Model crossover at 512 versus recursive Karatsuba | ADOPT-P1 |
| Cheetah | Incremental prefix BM | `src/internal/shard_ec/shard_ec.cpp:2466-2516,2812-2838` | Yes | Quadratic cumulative extension | ADOPT-24H |
| Cheetah | Explicit-stack Half-GCD | `src/internal/shard_ec/shard_ec.cpp:3240,3421-3485` | Yes | Quasilinear with fast polynomial products | ADOPT-P1 |
| Cheetah | Quadratic rescue | `src/internal/shard_ec/shard_ec.cpp:377-392` | Yes | Eight extra global wire bytes | ADOPT-24H |
| Cheetah | Cubic rescue | `src/internal/shard_ec/shard_ec.cpp:480-522` | Yes | Sixteen total extra global wire bytes | ADOPT-P1 |
| Cheetah | Atomic VTC | `src/internal/shard_ec/shard_ec.cpp:13586-13633` | Yes | Zero fallible operations after commit boundary | ADOPT-24H |
| Lynx | Blind DM + Tarjan SCC | `src/profiles/clay/clay_engine.cpp:1599-1672` | No | Unknown bipartite graph | NON-FIT |
| Lynx | Candidate block decomposition | `src/profiles/clay/clay_engine.cpp:1740-1746,1802-1810` | Conditional | 256× cubic-term reduction for 16 equal blocks | ADAPT |
| Lynx | Authenticated integrity VTC | `src/integrity/lynx_sha256.cpp:1669-1698` | Yes | Detects aggregate-consistent miscorrection under authentication assumptions | ADOPT-24H |

### 3.7 Architect's recommendation

**First 24 hours.** Establish the portable `0x1B` oracle, VPCLMUL/PCLMUL backends, batched SipHash, slabbed encoder, immutable decoder scratch, resumable BM, eight-byte two-key rescue and authenticated VTC.

**Priority 1.** Recover the WH-P baseline NEON kernel, implement three-key rescue, port Half-GCD, measure polynomial multiplication crossovers and formalize the field and peeling invariants in Lean 4.

**Keep candidate-aware reconciliation separate.** M4RI, streaming RREF and SCC decomposition form a promising optional subsystem whenever a complete candidate dictionary exists. Exclude them from the blind RIBLT critical path.

The central architectural opportunity is **rateless discovery with algebraic residual completion and independently verified commitment**. It exploits the strongest reusable properties of all four sibling projects while respecting the mathematical distinction between missing values and missing identities.
