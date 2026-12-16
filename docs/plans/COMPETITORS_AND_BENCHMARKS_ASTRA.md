# Independent Competitor Landscape, Production Adopters & Benchmark Methodology Audit (`catid/ocelot`)

- **Audit Model & Mode:** `gpt-6.3-astra` (`model_reasoning_effort=high`, live web search + GitHub source inspection, executed on `ripper` across 3 focused research shards)
- **Audit Snapshot:** December 16, 2026
- **Scope:** Exhaustive set-reconciliation algorithm & OSS library catalog (through 2026), verified `[Measured]` vs `[Model]` published benchmarks, brutally honest regime dominance map, real production repository & GitHub-dependent code inspection, target `ocelot.h` C99 + multi-language API ergonomics, exact reproducible `ocelot/bench/` + `competitors.lock` suite, fair 6-axis methodology, and 4 README chart blueprints.
- **Evidence Discipline:** Every quantitative statement distinguishes **`[Measured]`** (verified published or source-repo measurements with hardware and conditions) from **`[Model]`** (closed-form wire formulas, collision probabilities, or analytical bounds) and **`[Phase-0 Target]`** (falsifiable go/narrow/kill acceptance criteria).

## Executive Summary & Key Findings

1. **The 2026 Competitive Landscape Is Stronger Than 2024 Baselines:** Live repository verification uncovered three major competitors beyond the classical `minisketch` / `yangl1996/riblt` / `hoytech/riblet` / `hoytech/negentropy` quartet:
   - **[`Bulk-trade/bulksketch`](https://github.com/Bulk-trade/bulksketch) (MIT, Rust):** Already implements `VPCLMULQDQ`/`AVX-512` vectorized bucketed PinSketch on x86-64.
   - **[`djwj233/XYZ-Sketch`](https://github.com/djwj233/XYZ-Sketch) (MIT, C++17, `PCLMUL`):** Combines algebraic peeling with near-optimal wire overhead and publishes head-to-head same-machine benchmarks against `CPISync`, `minisketch`, fixed IBLT, and rateless IBLT.
   - **[`whitewum/self-sizing`](https://github.com/whitewum/self-sizing) (MIT, Go/C++):** Production-validated Self-Sizing IBLTs with small working memory and adaptive sizing when an extra scan or round is acceptable.
   - **Upstream Fast-Prefix Paths & Two Rust `riblt` Packages:** Both `yangl1996/riblt` (`master` [`4afa6bc`](https://github.com/yangl1996/riblt/commit/4afa6bc06cb2237d9ea273a51d97a7e05b3f573b)) and `hoytech/riblet` (`master` [`bfdb52a`](https://github.com/hoytech/riblet/commit/bfdb52a4727a8fdfcb59ce2e03d2118e73a329a2)) include faster fixed-prefix construction paths that must be benchmarked alongside streaming mode. In Rust, two distinct repositories build Cargo package `riblt`: [`samWighton/rateless_iblt`](https://github.com/samWighton/rateless_iblt) (`e71c26b`) and the more recently developed [`ngerakines/riblt-rs`](https://github.com/ngerakines/riblt-rs) (`d0737ae`); the benchmark suite pins and runs both.
2. **Brutally Honest Regime Map (Zero Spin):**
   - **`bitcoin-core/minisketch` / `BulkSketch` win** when $`d`$ is tiny and tightly predictable (`4 B` or `8 B` per capacity slot at exact provisioning).
   - **`hoytech/negentropy` / RBSR (`iroh-docs`, Willow) win** when differences are temporally or prefix-clustered inside an already-ordered `(timestamp, id)` index.
   - **`ATProto MST` (`bluesky-social/indigo`) and Prolly Trees (`dolthub/dolt`) win** when persistent authenticated Merkle storage is already required for history/inclusion proofs.
   - **`catid/ocelot` Falsifiable Win-Envelope:** Large unordered sets ($`N \ge 10^4\text{--}10^7`$) with **unknown, heavy-tailed, or bimodal $`d`$**, strict 1-RTT WAN latency budgets, high-churn incremental updates, CPU-bound cold builds, and portable zero-alloc C99/Rust/Go/Python/WASM embedding.
3. **Production Adopter Realities Shape `ocelot.h`:** Direct source inspection of `bitcoin/bitcoin` (BIP-330), `hoytech/strfry` (NIP-77), `n0-computer/iroh-docs`, `bluesky-social/indigo`, `dolthub/dolt`, `automerge`/`loro`/`yjs`, and Ethereum/libp2p mempool/gossip stacks confirms four non-negotiable API requirements: (a) **directional `(only_local, only_remote)` recovery**, (b) **reusable snapshot / incremental live maintenance**, (c) **zero-alloc MTU-framed streaming** (`emit_symbols` / `feed_symbols`), and (d) **first-class native `32 B` cryptographic hash support** alongside salted `64-bit` short IDs (accounting explicitly for birthday-bound collision confirmation bytes).
4. **Fair 6-Axis Benchmark Suite & Phase-0 Gates:** Sections 5–8 define an immutable `competitors.lock`, zero-FFI native runners (C++, Go, Rust) reading bit-identical SplitMix64 workloads across 4 named production profiles (`Bitcoin Erlay`, `Nostr NIP-77 Relay Sync`, `P2P Mempool & Gossip`, `Local-First CRDT & Edge Sync`), 4 difference distributions (including time-clustered home turf for `negentropy` and exact-oracle floor for `minisketch`), a discrete-event WAN simulator (`1 / 20 / 100 ms` RTT @ `100 Mbps / 1 Gbps`), 4 uncluttered README chart blueprints, and hard GO / NARROW / KILL gates.

## Table of Contents

1. [Set-reconciliation algorithms and open-source library catalog](#1-set-reconciliation-algorithms-and-open-source-library-catalog)
2. [Verified published benchmarks and quantitative evidence](#2-verified-published-benchmarks-and-quantitative-evidence)
3. [Regime map — where competitors win and where Ocelot could win](#3-regime-map--where-competitors-win-and-where-ocelot-could-win)
4. [Production Adopter Deep-Dive — Real Repositories, Real Parameters & Target `catid/ocelot` API](#4-production-adopter-deep-dive--real-repositories-real-parameters--target-catidocelot-api)
5. [Reproducible `ocelot/bench/` Architecture & `competitors.lock` Specification](#5-reproducible-ocelotbench-architecture--competitorslock-specification)
6. [The Fair 6-Axis Benchmark Matrix & Experimental Methodology](#6-the-fair-6-axis-benchmark-matrix--experimental-methodology)
7. [Blueprint for Four High-Impact README Charts](#7-blueprint-for-four-high-impact-readme-charts)
8. [Implementation Checklist for Week 1–2 Phase-0 Execution](#8-implementation-checklist-for-week-12-phase-0-execution)

---

## 1. Set-reconciliation algorithms and open-source library catalog

**Audit date — 16 December 2026**

The competitive landscape has changed materially since the publication of Rateless IBLTs. The strongest alternatives to Ocelot now include vectorized Rust PinSketch, algebraically enhanced peelable sketches, self-sizing fixed IBLTs, and persistent range-aggregation databases.

The central competitive question is whether Ocelot can reduce **total reconciliation latency at comparable reliability and actual serialized bandwidth**. Improving a peeling kernel alone is insufficient.

### 1.1 Scope, terminology and evidence conventions

Throughout this report:

- **[Measured]** identifies published experimental results, simulations, benchmark artifacts or observed production results. Hardware and experimental conditions are supplied where available.
- **[Model]** identifies mathematical bounds, calculated wire sizes, derived rates and proposed acceptance thresholds. These are not Ocelot benchmark results.
- Repository metadata, publication dates, package identifiers, licenses and source-code declarations are factual inventory information, linked to their sources.
- **SIMD unverified** means that no explicit reconciliation-specific SIMD implementation was established from the inspected sources. Compiler vectorization and hardware-accelerated dependencies may still be present.
- **License unverified** means that redistribution permission should not be inferred from public repository visibility.

Maintenance dates below refer to the latest GitHub commit returned during this audit. They do not establish production readiness or an ongoing maintenance commitment.

#### Common notation

| Symbol | Meaning |
|---|---|
| $`A,B`$ | Local and remote sets |
| $`N_A,N_B`$ | Set cardinalities |
| $`N`$ | Representative set size, normally $`\max(N_A,N_B)`$ |
| $`d`$ | Symmetric difference cardinality, $`\lvert A\triangle B\rvert`$ |
| $`d_+,d_-`$ | Directional difference cardinalities |
| $`b`$ | Identifier width in bits |
| $`w`$ | Identifier width in bytes, normally $`b/8`$ |
| $`c`$ | Provisioned algebraic reconciliation capacity |
| $`m`$ | Number of transmitted IBLT cells |
| $`s`$ | Serialized bytes per cell |
| $`\eta`$ | Coding overhead, $`m/d`$ |
| $`k`$ | Fixed IBLT hash degree |
| $`R`$ | Network round-trip time |
| $`B`$ | Application-level throughput in bytes per second |
| $`u`$ | Set mutations between reconciliation attempts |

**[Model]** The primary comparison concerns discovery of missing identifiers. Object transfer, membership proofs, transaction fetching, authentication, transport framing and retransmissions must be accounted for separately when comparing complete applications.

A single sketch transmission can allow its receiver to discover the difference. Informing both participants of the directional results may require additional messages.

---

### 1.2 Rateless invertible Bloom lookup tables

#### 1.2.1 Original algorithm

Yang, Gilad and Alizadeh introduced Rateless IBLTs in [Practical Rateless Set Reconciliation, SIGCOMM 2024](https://arxiv.org/abs/2402.02668), with the [published ACM version](https://doi.org/10.1145/3651890.3672219).

An encoder constructs an indefinitely extensible sequence of coded symbols. Each source identifier participates in a deterministic pseudorandom subset of that sequence. Corresponding symbols from two sets are subtracted, cancelling common identifiers.

A conventional signed RIBLT cell contains:

- An XOR accumulator for identifiers.
- An XOR accumulator for identifier hashes.
- A signed count.

Singleton cells are identified using their counts and checksums. Removing a recovered identifier from its other incident cells can expose additional singletons.

**[Model]** The ideal mapping probability selected in the paper is

```math
\rho(i)=\frac{1}{1+i/2}=\frac{2}{i+2}.
```

The expected number of cell contributions per source identifier through a prefix of length $`m`$ is

```math
L(m)=\sum_{i=0}^{m-1}\frac{2}{i+2}
=2(H_{m+1}-1).
```

Consequently, the expected work in cell contributions is

```math
W_{\mathrm{build}}=2N(H_{m+1}-1),
\qquad
W_{\mathrm{peel}}=O(d\log m).
```

These expressions count mapping and cell-update operations. A particular scheduler can introduce additional overhead through heap maintenance, memory allocation or cache misses.

**[Model]** For $`N=10^6`$ and $`m=1{,}350`$, construction requires approximately $`13.5724`$ million cell contributions.

This is the principal computational opportunity for Ocelot.

#### 1.2.2 Verified Go and C++ implementations

| Repository | License, language and build | Representation and SIMD | Maintenance and limitations |
|---|---|---|---|
| [yangl1996/riblt](https://github.com/yangl1996/riblt) · [Go package](https://pkg.go.dev/github.com/yangl1996/riblt) | MIT, Go modules, `go test -bench .` | Generic symbol, `uint64` hash, `int64` count. Floating-point skip generation and array-backed binary heap for incremental encoding. No explicit SIMD reconciliation kernel verified. | 2025-11-10. Official research artifact. Trusted-input qualification in README. Includes a separate efficient fixed-prefix sketch implementation. |
| [hoytech/riblet](https://github.com/hoytech/riblet) | MIT, C++20, Make, Golpe submodule, OpenSSL | Variable-length record XOR, truncated SHA-256, signed count with delta-varint serialization. PCG-based mapping and byte-wise XOR loops. | 2024-08-17. Functional CLI and file format. Single-threaded construction, record-size sensitivity, no incremental file-update operation. |
| [TheFellow/go-riblt](https://github.com/TheFellow/go-riblt) · [Go package](https://pkg.go.dev/github.com/TheFellow/go-riblt) | MIT, Go modules | Generic symbol with independent mapping and checksum functions. Built-in keyed SHA-256-based codecs, `uint64` checksum and `int64` count. | 2026-08-13. Additional codec validation, configurable windows, benchmarks and fuzz tests. Important contemporary Go baseline. |
| [DavidBuchanan314/riblt-ecmh](https://github.com/DavidBuchanan314/riblt-ecmh) | MIT, Go modules | Ristretto255 group-element checksum with additive and subtractive updates. | 2026-02-24. Investigates stronger integrity properties at additional arithmetic and representation cost. Retains the upstream Go module path. |
| [eika123/rateless-hashpairs](https://github.com/eika123/rateless-hashpairs) | MIT, Go modules | RIBLT-based hash-pair synchronization with network-facing examples. | 2026-11-16. Application-level prototype for process-to-process reconciliation. |

The official Go implementation deserves particular attention. It already exposes two substantially different construction strategies:

- [`encoder.go`](https://github.com/yangl1996/riblt/blob/master/encoder.go) implements incremental symbol production using a mapping heap.
- [`sketch.go`](https://github.com/yangl1996/riblt/blob/master/sketch.go) directly updates a predetermined prefix, supporting insertions and removals without maintaining the streaming priority queue.

**Ocelot must benchmark against both.** Comparing an optimized fixed-prefix builder exclusively against the Go streaming encoder would confound scheduling strategy with implementation quality.

The official [mapping implementation](https://github.com/yangl1996/riblt/blob/master/mapping.go) uses floating-point square root and ceiling operations. An integer-defined sampler could improve cross-platform reproducibility, provided its exact distribution, endpoint handling and interoperability are specified and tested.

#### 1.2.3 Rust ecosystem and package-name verification

The Rust ecosystem is considerably more populated than the original Ocelot proposal suggests.

| Repository or package | License and build | Implementation and format | Activity |
|---|---|---|---|
| [samWighton/rateless_iblt](https://github.com/samWighton/rateless_iblt) · [`riblt`](https://crates.io/crates/riblt) · [docs.rs](https://docs.rs/crate/riblt/latest) | MIT, Cargo | `Vec<u8>` sum, `u64` hash and `i64` count. Managed iterator-based block generation and unmanaged operation. | 2025-04-23. Published package and development manifest have different versions. |
| [Intersubjective/riblt-rust](https://github.com/Intersubjective/riblt-rust) | MIT, Cargo | Generic `Symbol`, `u64` hash, `i64` count, mapping heap and fixed sketch. | 2024-05-06. Close port of the reference Go design. |
| [ngerakines/riblt-rs](https://github.com/ngerakines/riblt-rs) | MIT, Cargo | Generic checksums, signed counts, optional keyed hashing and ECMH, byte symbols, file format and network examples. | 2026-03-16. Includes TCP and QUIC experiments. |
| [doEggi/do-riblt](https://github.com/doEggi/do-riblt) · [`do-riblt`](https://crates.io/crates/do-riblt) · [API](https://docs.rs/do-riblt/latest/do_riblt/) | MIT, Cargo | Fixed-size byte array and `u64` RapidHash accumulator. Count-free coded-symbol representation. | 2025-12-31. Particularly relevant compact-cell competitor. |
| [ISAWarden/isa-riblt](https://github.com/ISAWarden/isa-riblt) | MIT, Cargo | Domain-separated SipHash mapping and checksum, signed count, explicit big-endian cell encoding. | 2026-07-19. Early-stage implementation. |
| [conradludgate/rateless-iblt](https://github.com/conradludgate/rateless-iblt) | License unverified, Cargo | Zero-copy oriented representation, truncated BLAKE3 checksum, little-endian signed count, heap and asynchronous components. | 2026-01-14. Experimental implementation. |
| [4beru/rust-rateless-iblt](https://github.com/4beru/rust-rateless-iblt) | License unverified, Cargo | Closely related BLAKE3 and zero-copy implementation. | Source available. Independent maintenance and published package status unverified. |
| [axololly/rateless-tables](https://github.com/axololly/rateless-tables) | MIT, Cargo | Rust translation of the Go reference with encoder and decoder abstractions. | Small independent implementation. |
| [ursidai/mouklib](https://github.com/ursidai/mouklib) · [`mouklib::reconcile`](https://docs.rs/mouklib/latest/mouklib/reconcile/) | MIT, Cargo | Rateless encoder and decoder supporting integer identifiers and content digests. | 2026-12-16. Integrated into a larger library. |
| [ygina/quack](https://github.com/ygina/quack) | MIT, Cargo, Make, optional PARI | Power-sum packet acknowledgments with an accompanying RIBLT comparison implementation and partial C bindings. | Research implementation. Important adjacent algebraic and packet-level prior art. |
| [`set-reconciliation`](https://docs.rs/set-reconciliation/latest/set_reconciliation/) | Cargo. Repository and package license independently unverified. | Fixed initial table followed by a rateless tail. Supports fixed-width identifiers and variable-length chunk reconstruction. | Published Rust documentation available in 2026. |

No explicit vectorized reconciliation kernel was established for these Rust RIBLT implementations. Hardware acceleration within BLAKE3 or other dependencies should be tracked separately.

##### Package identity corrections

- The verified published package corresponding to `samWighton/rateless_iblt` is **[`riblt`](https://crates.io/crates/riblt)**.
- Multiple unrelated Git repositories declare `riblt` as their Cargo package name. That declaration alone does not establish ownership of a crates.io release.
- The hyphenated [`conradludgate/rateless-iblt`](https://github.com/conradludgate/rateless-iblt) is a real repository. A separate published crates.io release under that spelling was not established.
- [`ngerakines/riblt-rs`](https://github.com/ngerakines/riblt-rs) is a real implementation. Treat its repository name and its Cargo package name as separate identifiers.

The [`samWighton` encoder](https://github.com/samWighton/rateless_iblt/blob/main/src/encoder.rs) also demonstrates why the claim that all Rust competitors use a per-item binary heap is inaccurate. Its managed implementation processes blocks over a reusable input iterator.

**[Model]** The published [`set-reconciliation` design](https://docs.rs/set-reconciliation/latest/src/set_reconciliation/lib.rs.html) is especially relevant to Ocelot. Its initial table uses three placements per element, followed by an extensible rateless mapping. Fixed-length cells transmit identifier data, an eight-byte tag and a variable-length count. Variable-length cells additionally transmit a four-byte check.

That design competes directly with Ocelot's proposal to reduce cold-build CPU cost while preserving an extensible recovery path.

#### 1.2.4 Iroh, Zig, JavaScript, WebAssembly and Python

| Repository | License, language and build | Status and relevant characteristics |
|---|---|---|
| [b5/iroh-riblt](https://github.com/b5/iroh-riblt) | License unverified, Rust/Cargo, Iroh, Tokio, bincode | 2025-04-18. Actual Iroh protocol experiment with embedded Rust RIBLT code. |
| [b5/iroh-ranger](https://github.com/b5/iroh-ranger) | License unverified, Rust/Cargo | Separate experiment implementing range-based reconciliation over Iroh. |
| [n0-computer/riblt-ts](https://github.com/n0-computer/riblt-ts) | MIT OR Apache-2.0, TypeScript, package `@n0computer/riblt` | 2024-05-09. Explicitly described upstream as a toy implementation without an intended maintenance commitment. JavaScript-number hash and count representation. |
| [h3lio5/riblt-ts](https://github.com/h3lio5/riblt-ts) | MIT in package manifest, TypeScript, pnpm | 2024-09-09. Separate implementation with package name `riblt-ts`. |
| [xori/ribbit-riblt](https://github.com/xori/ribbit-riblt) | ISC, JavaScript/TypeScript, npm | 2026-04-30. Additional implementation with package name `ribbit-riblt`. |
| [zwolsman/riblt-zig](https://github.com/zwolsman/riblt-zig) | License unverified, Zig, `build.zig` | 2025-04-02. Generic symbols with `u64` hash and `i64` count. |
| [Peerbit RIBLT](https://github.com/dao-xyz/peerbit/tree/master/packages/utils/rateless-iblt) · [`@peerbit/riblt`](https://www.npmjs.com/package/@peerbit/riblt) | MIT package manifest, Rust/WASM and JavaScript | WASM bindings and JavaScript initialization code within an existing P2P database project. |
| [TreeCRDT RIBLT WASM](https://github.com/cybersemics/treecrdt/tree/main/packages/treecrdt-riblt-wasm) | MIT, Rust/Cargo, WASM and JavaScript | Existing WebAssembly bridge and `@treecrdt/riblt-wasm` package manifest. |
| [Intersubjective/riblt-rust-py](https://github.com/Intersubjective/riblt-rust-py) | MIT, Rust/Python, Cargo | 2024-06-04. Python bindings for the Rust port. |
| [f4hy/rriblt](https://github.com/f4hy/rriblt) · [PyPI `rriblt`](https://pypi.org/project/rriblt/) | MIT, Rust/PyO3 | 2026-11-26. Explicit binary serialization, configurable XXH3 seed, batched operations and Python bindings. |
| [RingsNetwork/rings](https://github.com/RingsNetwork/rings) | AGPL-3.0, Rust/Cargo, browser integration | Embedded RIBLT for reconciliation of structured placement and carrier records. |
| [3V-Interactive/cdk-rsx](https://github.com/3V-Interactive/cdk-rsx/blob/main/cdk-rsx/crates/cdk-rsx-collections-minima/src/rateless_iblt.rs) | Rust/Cargo, component-specific licensing under the [repository policy](https://github.com/3V-Interactive/cdk-rsx/blob/main/LICENSE.md) | Fixed-width RIBLT with explicit serialization, snapshot identity and bounded decoding configuration. |

**[Model]** The [`rriblt` wire format](https://github.com/f4hy/rriblt) is $`w+16`$ bytes per cell, consisting of symbol bytes, a little-endian signed 64-bit count and a little-endian 64-bit hash.

**[Model]** The Rings implementation carries substantially richer records. Its [coded symbol](https://github.com/RingsNetwork/rings/blob/main/crates/core/src/algebra/riblt.rs) contains a signed count, two 20-byte XOR fields, a 32-byte digest XOR and a 64-bit checksum. The logical fields total 88 bytes before serializer overhead.

**[Model]** The CDK-RSX implementation declares a 24-byte wire symbol containing an identifier XOR, checksum and signed count.

The C99 ABI therefore remains a potentially valuable packaging opportunity, particularly for embedded applications. Cross-language RIBLT integration and WASM availability already exist elsewhere.

##### Forks and unverified ecosystem claims

Additional public Go forks include [dennis-tra/riblt](https://github.com/dennis-tra/riblt), [asynxc/riblt](https://github.com/asynxc/riblt), [zxch3n/riblt](https://github.com/zxch3n/riblt), [ichorid/riblt](https://github.com/ichorid/riblt), [septimproject/riblt](https://github.com/septimproject/riblt), [Causevest/riblt](https://github.com/Causevest/riblt) and [liamzebedee/riblt](https://github.com/liamzebedee/riblt). Their inspected license files retain the upstream MIT grant.

These forks should not be counted as independent performance breakthroughs without a source-level comparison.

The audit did not establish a maintained, standalone native C99 RIBLT implementation with explicit AVX-512 and ARM NEON kernels. Likewise, it did not establish an official RIBLT implementation in the core Dusk Network, libp2p or Commonware repositories.

The Iroh ecosystem has verifiable experiments, but its [document synchronization implementation](https://github.com/n0-computer/iroh-docs) uses range-based reconciliation.

---

### 1.3 Algebraic, BCH and characteristic-polynomial reconciliation

#### 1.3.1 PinSketch and minisketch

The original [Harmon–Reyzin PinSketch implementation](https://cs-web.bu.edu/faculty/reyzin/code/fuzzy.html) uses BCH syndromes and finite-field reconstruction. A [GitHub copy](https://github.com/hbhdytf/PinSketch) is also available.

**[Model]** For a set of nonzero identifiers in $`\mathbb F_{2^b}`$, the binary BCH sketch stores odd power sums:

```math
S_{2j+1}=\bigoplus_{x\in A}x^{2j+1},
\qquad 0\le j\lt c.
```

A symmetric-difference sketch is obtained by XORing corresponding syndromes.

The even syndromes follow automatically from the Frobenius identity:

```math
S_{2j}=S_j^2.
```

The decoder constructs a locator polynomial and recovers its roots.

**[Model]** The serialized sketch requires

```math
W_{\mathrm{BCH}}=\left\lceil\frac{bc}{8}\right\rceil
```

bytes, excluding protocol metadata.

| Implementation | License and build | Technical characteristics | Maintenance |
|---|---|---|---|
| [bitcoin-core/minisketch](https://github.com/bitcoin-core/minisketch) | MIT, C++11, C API, Autotools and CMake | Generic arithmetic and x86 CLMUL backends, Berlekamp–Massey, randomized Berlekamp trace splitting and explicit quadratic root formulas. | 2026-11-03. Primary algebraic baseline. |
| [Bulk-trade/bulksketch](https://github.com/Bulk-trade/bulksketch) · [crate documentation](https://docs.rs/bulksketch/latest/bulksketch/) | MIT, pure Rust, Cargo | Portable, PCLMUL and VPCLMUL/AVX-512 arithmetic, runtime dispatch, bucketed reconciliation, scratch arenas and bounded decoder work. | 2026-11-16. Direct SIMD competitor. |
| [eupn/minisketch-rs](https://github.com/eupn/minisketch-rs) · [`minisketch-rs`](https://crates.io/crates/minisketch-rs) | Apache-2.0 wrapper, MIT underlying library, Cargo/build.rs/bindgen | Native minisketch bindings. The inspected build script specifies `-mpclmul`. | 2020-08-26. Older binding requiring portability review. |
| [perlin-network/minisketch-go](https://github.com/perlin-network/minisketch-go) | Go modules, license unverified | Independent Go algebraic implementation. Distinct from a CGo wrapper around Bitcoin Core minisketch. | 2019-04-09. Historical alternative. |
| [MerosCrypto/mc_minisketch](https://github.com/MerosCrypto/mc_minisketch) | MIT, Nim | Wrapper around minisketch. | Additional embedding precedent. |
| [Original PinSketch](https://cs-web.bu.edu/faculty/reyzin/code/fuzzy.html) | C++, NTL, manual compilation, license grant unverified | Original BCH secure-sketch implementation. | Historical reference. |

**[Model]** The current minisketch [CMake configuration](https://github.com/bitcoin-core/minisketch/blob/master/CMakeLists.txt) supports selectable field widths from 2 through 64 bits. Its deployed field selection depends on build configuration.

**[Model]** Conventional construction costs $`O(Nc)`$ field operations. Merging costs $`O(c)`$. Conventional full-capacity algebraic reconstruction has approximately quadratic scaling in capacity, with additional dependence on field width and root-finding behavior.

Minisketch's [implementation documentation](https://github.com/bitcoin-core/minisketch#implementation-details) explicitly describes optimized generic arithmetic and CLMUL specializations. The root finder is a trace-based algorithm. Calling it simply Cantor–Zassenhaus loses relevant implementation detail.

##### Capacity extension

[BIP-330](https://github.com/bitcoin/bips/blob/master/bip-0330.mediawiki) specifies reconciliation snapshots and sketch extensions. The proposal remains marked Draft.

**[Model]** Extending a sketch from $`c_0`$ to $`c_1`$ requires only the additional odd syndromes:

```math
W_{\mathrm{extension}}
=\frac{b(c_1-c_0)}{8}
```

for byte-aligned fields.

The initial sketch remains useful. The cumulative payload is identical to transmitting the final capacity from the outset, assuming no duplicated syndromes.

Extensions still incur possible snapshot retention, extra computation and an additional request–response exchange.

This is a serious competitor to Ocelot's Packet-0 escalation strategy.

#### 1.3.2 Characteristic-polynomial interpolation and GenSync

The original CPI approach represents a set through its characteristic polynomial.

**[Model]**

```math
P_A(z)=\prod_{a\in A}(z-a).
```

Taking the ratio between corresponding evaluations cancels common elements:

```math
\frac{P_A(z)}{P_B(z)}
=
\frac{\prod_{a\in A\setminus B}(z-a)}
{\prod_{b\in B\setminus A}(z-b)}.
```

Rational reconstruction and polynomial factorization recover the directional differences.

| Repository | License and build | Scope |
|---|---|---|
| [trachten/cpisync](https://github.com/trachten/cpisync) | GPL-3.0, C++, CMake, NTL | Original CPISync repository. Its README redirects users to GenSync. |
| [nislab/gensync](https://github.com/nislab/gensync) | GPL-3.0, C++ ecosystem | Reconciliation benchmarking framework and successor project. |
| [nislab/gensync-lib](https://github.com/nislab/gensync-lib) | GPL-3.0, C++, CMake, NTL/GMP ecosystem | CPISync, one-way synchronization, reduced-round variants, probabilistic doubling, interactive partitioning and IBLT protocols. Latest observed commit 2025-03-13. |

The candidate repository associations `trachten/gensync` and `nislab/CPISync` were reversed relative to the verified upstream projects.

**[Model]** With $`c`$ evaluation points and field size $`q`$, a conventional CPI sketch uses approximately

```math
W_{\mathrm{CPI}}
=\frac{c\lceil\log_2 q\rceil}{8}
```

bytes before validation and protocol fields.

Straightforward construction costs $`O(Nc)`$ field operations. Classical interpolation implementations can incur cubic reconstruction costs. Faster polynomial algorithms improve the asymptotics, but implementation-specific measurements remain necessary.

Unlike ordinary PinSketch, CPI's numerator and denominator naturally distinguish directional differences.

#### 1.3.3 Existing hybrid algebraic and peelable constructions

The combination of IBLTs with error-correcting codes is established prior art.

| Work | Verified contribution | Relevance to Ocelot |
|---|---|---|
| [Belazzougui, Kucherov and Walzer, Better space-time-robustness trade-offs for set reconciliation](https://arxiv.org/abs/2404.09607) | An IBLT augmented with an error-correcting-code stash for residual recovery and improved failure bounds. | Direct conceptual precedent for an algebraic residual escape. |
| [Graphene, SIGCOMM 2019](https://pinaro.github.io/ozisik.sigcomm.2019.pdf) | Explicitly discusses using minisketch inside IBLT cells as a potential further optimization. | Establishes prior discussion of BCH-enhanced IBLTs. The cited paper does not experimentally evaluate that extension. |
| [Parity Bitmap Sketch, Gong et al.](https://arxiv.org/abs/2007.14569) | Hash partitioning, parity summaries, BCH-based identification and iterative correction of collisions. | Important prior art for combining inexpensive hashing with small algebraic decoders. |
| [XYZ-Sketch, Xu et al.](https://arxiv.org/abs/2609.14442) · [implementation](https://github.com/djwj233/XYZ-Sketch) | Spatially coupled peelable cells containing truncated characteristic-polynomial coefficients and counters. MIT, C++17, GCC, PCLMUL and Python experiment tooling. | Major direct competitor for fast, bandwidth-efficient reconciliation with a provisioned difference bound. |
| [CertainSync](https://eprint.iacr.org/2025/623) · [Go implementation](https://github.com/toto9820/Rateless-Set-Reconciliation-with-Listing-Guarantees) | Combinatorial listing guarantees combined with rateless reconciliation. MIT, Go modules and Python experiments. | Alternative when stronger recovery guarantees justify extra construction complexity. |
| [Self-sizing IBLT, Wu et al.](https://arxiv.org/abs/2608.26537) · [artifact](https://github.com/whitewum/self-sizing) | Estimates the residual difference from the existing IBLT count array after a failed initial attempt. MIT, Go, C++ and Python. | Direct competitor for unknown differences and database-scale cold scans. |
| [Stuffed IBLTs](https://arxiv.org/abs/2609.17487) | Linear sketches targeting sparse multiset recovery with bounded multiplicities. | Relevant when ordinary set semantics are insufficient. |
| [Linear Set Reconciliation with Additive Redundancy](https://arxiv.org/abs/2611.11409) | Randomized linear sketches approaching counting-bound communication with efficient asymptotic recovery. | Important theoretical comparison against claims of fundamental wire optimality. |

**[Model]** XYZ-Sketch's published optimized configuration uses cells containing six 30-bit coefficients and a four-bit counter:

```math
6\cdot30+\lceil\log_2(13)\rceil=184\text{ bits}=23\text{ bytes}.
```

Each cell can recover multiple residual elements. This makes comparison by cell count particularly misleading. See [Appendix G of the paper](https://arxiv.org/pdf/2609.14442).

The strongest defensible differentiation for Ocelot is consequently the particular combination of deterministic rateless scheduling, cache-local construction, an inexpensive shared syndrome and an interoperable implementation. A broad claim of inventing hybrid IBLT/BCH reconciliation would be unsustainable.

---

### 1.4 Range-based and tree-based reconciliation

#### 1.4.1 Range-Based Set Reconciliation and Negentropy

Aljoscha Meyer's [Range-Based Set Reconciliation](https://arxiv.org/abs/2212.13567) describes a general protocol that recursively subdivides ordered ranges and compares fingerprints until mismatching ranges can be enumerated efficiently.

The principal production-oriented implementation is [hoytech/negentropy](https://github.com/hoytech/negentropy), which underlies [Nostr NIP-77](https://github.com/nostr-protocol/nips/blob/master/77.md).

##### Verified Negentropy representation

**[Model]** The [version-one protocol](https://github.com/hoytech/negentropy/blob/master/docs/negentropy-protocol-v1.md) uses:

- A 32-byte identifier.
- An unsigned 64-bit timestamp for ordering.
- Range boundaries containing timestamps and variable-length identifier prefixes.
- A 16-byte incremental range fingerprint.
- `Skip`, `Fingerprint` and `IdList` range modes.

The fingerprint is calculated by adding little-endian identifier integers modulo $`2^{256}`$, concatenating the variable-length encoded cardinality, hashing with SHA-256 and retaining the first 16 bytes.

This allows efficient aggregation over ranges when the backing index maintains subtree summaries.

##### Implementations

| Repository or package | License, language and build | Availability |
|---|---|---|
| [hoytech/negentropy](https://github.com/hoytech/negentropy) | MIT, C++ and JavaScript, Make-based C++ test harness | Stable reference implementations. Vector, in-memory B-tree, LMDB-backed B-tree and subrange storage. Latest observed commit 2026-11-03. |
| [nostrdevkit/negentropy](https://github.com/nostrdevkit/negentropy) · [`negentropy`](https://crates.io/crates/negentropy) | MIT, Rust/Cargo | Successor location of `yukibtc/rust-negentropy`. Latest observed commit 2026-11-02. |
| [HORNET-Storage/go-negentropy](https://github.com/HORNET-Storage/go-negentropy) | MIT, Go modules | Formerly `illuzen/go-negentropy`. The module declaration retains the older import path. |
| [Nostr-specific Go implementation](https://pkg.go.dev/fiatjaf.com/nostr/nip77/negentropy) | Go | Application-specific integration. |
| [Negentropy C bindings](https://github.com/hoytech/negentropy/tree/master/c) | MIT, C API over C++ | Experimental C-accessible implementation. |
| [logos-messaging/negentropy](https://github.com/logos-messaging/negentropy) | C/C++ wrapper, license unverified | Integration with nwaku. |
| [Nostr Dev Kit Python synchronization](https://doc.nostrdevkit.org/sync.html) | Python API over the [MIT Rust SDK](https://github.com/nostrdevkit/nostr) | Existing Python-accessible NIP-77 synchronization. |
| [amparore/aelmdb](https://github.com/amparore/aelmdb) | OpenLDAP Public License, C, Make | LMDB extension maintaining aggregate metadata in branch pages. |
| [amparore/negentropy-aelmdb](https://github.com/amparore/negentropy-aelmdb) · [benchmark suite](https://github.com/amparore/bench-aelmdb) | C++ integration, MIT benchmark suite | Persistent storage optimization with published reproducible measurements. |
| [adriendellagaspera/set-reconciliation](https://github.com/adriendellagaspera/set-reconciliation) · [`rbsr`](https://docs.rs/rbsr/latest/rbsr/) | MIT OR Apache-2.0, Rust/Cargo | Published `rbsr` and `rsos` crates, experimental comparators and formal models. Latest observed commit 2026-10-26. |

The [upstream implementation directory](https://github.com/hoytech/negentropy#implementations) additionally lists C#, Kotlin and Perl implementations.

The [PyPI package named `negentropy`](https://pypi.org/project/negentropy/) is an unrelated disassembler. It must not be cited as a Python set-reconciliation implementation.

No explicit general-purpose SIMD reconciliation engine was established in the inspected Negentropy implementations. Their strongest optimization is efficient access to cached range aggregates.

#### 1.4.2 Willow, Earthstar and Iroh

| Project | License and build | Reconciliation architecture |
|---|---|---|
| [Willow protocol](https://willowprotocol.org/specs/rbsr/) · [Rust implementation directory](https://willowprotocol.org/rust/) · [source repository](https://codeberg.org/worm-blossom/willow_rs) | Rust/Cargo, component licensing should be checked separately | Region-based reconciliation across multidimensional namespace, path and time domains. |
| [earthstar-project/earthstar](https://github.com/earthstar-project/earthstar) | LGPL-3.0, TypeScript, Deno | Range-based synchronization of document replicas, including storage and attachment synchronization logic. Latest observed commit 2024-08-08. |
| [n0-computer/iroh-docs](https://github.com/n0-computer/iroh-docs) | MIT OR Apache-2.0, Rust/Cargo | Range-based reconciliation over document entries with application-specific fingerprints and ordered storage. Latest observed commit 2026-08-19. |
| [n0-computer/iroh-willow](https://github.com/n0-computer/iroh-willow) | MIT OR Apache-2.0, Rust/Cargo | Minimal Willow, Meadowcap and confidential synchronization implementation over Iroh. Latest observed commit 2026-04-27. |
| [n0-computer/iroh](https://github.com/n0-computer/iroh) | MIT OR Apache-2.0, Rust/Cargo | P2P transport and protocol integration substrate. |
| [rklaehn/range-collections](https://github.com/rklaehn/range-collections) · [`range-collections`](https://docs.rs/range-collections/latest/range_collections/) | MIT OR Apache-2.0, Rust/Cargo | Non-overlapping range-set data structures. Useful infrastructure, without a complete reconciliation protocol. |

**[Model]** Iroh Docs' [`ranger.rs`](https://github.com/n0-computer/iroh-docs/blob/main/src/ranger.rs) declares 32-byte fingerprints and XOR aggregation. Negentropy's 16-byte fingerprint wire format therefore cannot be assigned automatically to Iroh Docs.

A direct Ocelot integration would be most compelling as an optional protocol for reconciling unordered identifier collections. Replacing multidimensional document reconciliation would additionally require preserving application-specific filtering, authorization and conflict semantics.

#### 1.4.3 Merkle Search Trees and AT Protocol

Auvolat and Taïani's [Merkle Search Trees: Efficient State-Based CRDTs in Open Networks](https://zenodo.org/records/3935655/files/article.pdf) describes canonical, hash-organized search trees supporting efficient comparisons of independently constructed replicas.

The [AT Protocol repository specification](https://atproto.com/specs/repository) is a concrete large-scale deployment of this general approach.

| Repository | License, language and build | Representation and bottleneck |
|---|---|---|
| [bluesky-social/indigo](https://github.com/bluesky-social/indigo) | MIT OR Apache-2.0, Go modules and Make | Go implementation of AT Protocol repository and synchronization components. |
| [bluesky-social/atproto](https://github.com/bluesky-social/atproto) | MIT OR Apache-2.0, TypeScript, pnpm workspace | Canonical repository construction, authenticated commits, Merkle nodes and synchronization tooling. |

Both projects showed active development in December 2026.

**[Model]** AT Protocol determines key height using half the number of leading zero bits in SHA-256 of the key, rounded down. Assuming uniform hash outputs, the resulting expected branching scale is approximately four.

The tree stores prefix-compressed keys, content identifiers and subtree links. Its value is not confined to difference discovery. It also supplies authenticated state, content addressing and history-aware synchronization.

#### 1.4.4 Prolly Trees

| Repository | License and build | Status |
|---|---|---|
| [dolthub/dolt](https://github.com/dolthub/dolt) | Apache-2.0, Go modules | Actively developed in December 2026. Version-controlled SQL database built around persistent content-addressed storage. |
| [attic-labs/noms](https://github.com/attic-labs/noms) | Apache-2.0, Go modules | Archived in August 2021. Historical implementation and design precedent. |

[Dolt's Prolly Tree documentation](https://www.dolthub.com/docs/architecture/storage-engine/prolly-tree/) describes ordered, content-defined chunking with persistent tree structure.

A Prolly Tree can avoid reprocessing unchanged subtrees, reuse immutable storage and produce efficient structural diffs. Its practical bottlenecks include chunk traversal, storage latency, boundary changes and rewriting modified paths.

Ocelot would complement these systems where compact discovery across incompatible storage layouts is needed. It cannot independently replace their persistent storage or authenticated history.

#### 1.4.5 Database anti-entropy systems

| System | Verified implementation or specification | Architecture |
|---|---|---|
| Apache Cassandra | [apache/cassandra](https://github.com/apache/cassandra) · [repair documentation](https://cassandra.apache.org/doc/latest/cassandra/managing/operating/repair.html) | Apache-2.0, Java/Ant. Merkle-based comparison of replica ranges and subsequent repair streaming. |
| Amazon Dynamo | [Original Dynamo paper](https://cdn.amazon.science/ac/1d/eb50c4064c538c8ac440ce6a1d91/dynamo-amazons-highly-available-key-value-store.pdf) | Merkle trees for anti-entropy, partition ownership and versioned objects. The production implementation is proprietary. |
| Riak | [basho/riak_core](https://github.com/basho/riak_core), [basho/riak_kv](https://github.com/basho/riak_kv), [OpenRiak/riak_kv](https://github.com/OpenRiak/riak_kv) | Apache-2.0, Erlang/Make. Active anti-entropy and persistent hash-tree infrastructure. OpenRiak showed development in December 2026. |
| CockroachDB | [cockroachdb/cockroach](https://github.com/cockroachdb/cockroach) · [replica consistency code](https://github.com/cockroachdb/cockroach/blob/master/pkg/kv/kvserver/replica_consistency.go) | Go/Bazel, CockroachDB Software License. Replicated-range consistency checks, checksums and repair infrastructure. |

CockroachDB should not be presented as a verified generic Merkle-tree set-reconciliation library. Its replica consistency mechanisms operate in a substantially different environment involving consensus, snapshots and range ownership.

---

### 1.5 Fixed IBLTs, Graphene, membership filters and CRDT synchronization

#### 1.5.1 Fixed IBLTs

The foundational alternatives are [Goodrich and Mitzenmacher's IBLT](https://arxiv.org/abs/1101.2245) and the Difference Digest family.

**[Model]** A conventional fixed IBLT assigns each identifier to $`k`$ cells and maintains signed counts, identifier XORs and independent checksum XORs. Key/value variants additionally accumulate value XORs.

```math
W_{\mathrm{fixed}}=ms,
\qquad
T_{\mathrm{build}}=O(kN),
\qquad
T_{\mathrm{decode}}=O(m+kd).
```

The fixed-degree construction can be substantially cheaper than generating a long rateless prefix.

| Repository | License and build | Implementation |
|---|---|---|
| [gavinandresen/IBLT_Cplusplus](https://github.com/gavinandresen/IBLT_Cplusplus) | MIT, C++, Make | [Cell definition](https://github.com/gavinandresen/IBLT_Cplusplus/blob/master/iblt.h) includes `int32_t count`, `uint64_t keySum`, `uint32_t keyCheck` and variable-size `valueSum`. Historical reference. |
| [sasha-s/go-IBLT](https://github.com/sasha-s/go-IBLT) | Apache-2.0, Go | Parallel arrays of key sums, counts and associated state, with SipHash. Historical implementation. |
| [SheldonZhong/go-IBLT](https://github.com/SheldonZhong/go-IBLT) | MIT, Go | Serializable fixed IBLT implementation. |
| [MichaelMure/go-iblite](https://github.com/MichaelMure/go-iblite) | MIT, Go modules | Integer-oriented IBLT with binary serialization. |
| [CodeChain-io/rust-iblt](https://github.com/CodeChain-io/rust-iblt) | MIT, Rust/Cargo | Generic key/value representation, signed platform-sized count and hash accumulator. Last observed commit 2019-10-17. |
| [andrii2g/iblt-set-reconciliation](https://github.com/andrii2g/iblt-set-reconciliation) | Rust/Cargo, license unverified | Signed `i32` count, two `u64` XOR fields, BLAKE3 domain separation and reproducible reliability experiments. Latest observed commit 2026-11-15. |
| [RustBinary IBLT](https://docs.rs/rustbinary/latest/rustbinary/ibl/) · [repository](https://github.com/blueokanna/RustBinary) | Rust/Cargo, license not independently established | Embedded fixed IBLT synchronization component. |
| [umass-forensics/IBLT-optimization](https://github.com/umass-forensics/IBLT-optimization) | MIT, Make and experiment scripts | Finite-size IBLT parameter selection and recovery-probability measurements used in Graphene research. |
| [nislab/gensync-lib](https://github.com/nislab/gensync-lib) | GPL-3.0, C++/CMake | Includes fixed IBLT synchronization and set-of-sets variants. |
| [whitewum/self-sizing](https://github.com/whitewum/self-sizing) | MIT, Go, C++ and Python | Estimates difference cardinality using the existing count array, enabling adaptive retry sizing. |

No authoritative standalone repository named `libiblt` matching the proposed description was established. The verified C++ implementations above provide concrete alternatives.

A separate relevant family is [multi-edge-type rate-compatible IBLT](https://elib.dlr.de/195982/1/final_version.pdf), which organizes incremental redundancy in structured layers.

#### 1.5.2 Graphene

[Graphene, Ozisik et al., SIGCOMM 2019](https://pinaro.github.io/ozisik.sigcomm.2019.pdf) combines an approximate-membership filter with an IBLT.

The implementation is available in the historical [Bitcoin Unlimited GitHub repository](https://github.com/BitcoinUnlimited/BitcoinUnlimited), which points to the [BCHUnlimited GitLab project](https://gitlab.com/bitcoinunlimited/BCHUnlimited) for continued development.

Relevant implementation documents include:

- [Graphene protocol specification](https://github.com/BitcoinUnlimited/BitcoinUnlimited/blob/dev/doc/graphene-specification-v2.2.mediawiki)
- [IBLT network format](https://github.com/BitcoinUnlimited/BitcoinUnlimited/blob/dev/doc/iblt.md)
- [Graphene set implementation](https://github.com/BitcoinUnlimited/BitcoinUnlimited/blob/dev/src/blockrelay/graphene_set.h)

The Bitcoin Unlimited implementation is MIT-licensed C++ with an Autotools build.

The key optimization is that the receiver filters its much larger candidate set using the sender's Bloom filter. The residual IBLT then corrects false positives and other remaining discrepancies.

**[Model]** Let $`n`$ denote the sender's block cardinality, $`M`$ the receiver's mempool cardinality and $`f`$ the Bloom false-positive rate. Under the subset assumption, expected surviving extra identifiers are

```math
a=(M-n)f.
```

The approximate total control payload is

```math
W_{\mathrm{Graphene}}
=
-\frac{n\ln f}{8(\ln 2)^2}
+s\tau(1+\delta)a.
```

Here $`\tau`$ represents IBLT provisioning overhead and $`\delta`$ represents uncertainty in the realized false-positive count.

The optimal filter balances filter size against correction-sketch size.

This is particularly effective when the receiver has a large candidate universe containing nearly all of the sender's objects.

#### 1.5.3 Bloom, Cuckoo, XOR, Binary Fuse and Ribbon filters

| Family | Verified implementation | License and build | Reconciliation relevance |
|---|---|---|---|
| Bloom | [bits-and-blooms/bloom](https://github.com/bits-and-blooms/bloom) | BSD-2-Clause, Go modules | Approximate membership, candidate filtering and negative exclusion. |
| Cuckoo | [efficient/cuckoofilter](https://github.com/efficient/cuckoofilter) | Apache-2.0, C++, Make | Dynamic approximate membership with fingerprint relocation and deletion support. |
| XOR and Binary Fuse | [FastFilter/xor_singleheader](https://github.com/FastFilter/xor_singleheader) | Apache-2.0, C, single-header/CMake/Make | Compact static membership filters constructed using peelable hypergraphs. |
| Approximate membership suite | [FastFilter/fastfilter_cpp](https://github.com/FastFilter/fastfilter_cpp) | Apache-2.0, C++ | Multiple optimized membership-filter implementations. |
| Ribbon | [meta/rocksdb](https://github.com/meta/rocksdb) · [design documentation](https://rocksdb.org/blog/2021/12/29/ribbon-filter.html) | Apache-2.0 OR GPL-2.0, C++, CMake/Make | Static approximate membership and retrieval using structured linear systems. |

Dillinger and Walzer's Ribbon approach solves a banded linear system during construction. The resulting structure efficiently retrieves fingerprints associated with queried keys.

That is a different problem from recovering unknown identifiers from the difference between two sketches.

The use of linear algebra in Ribbon and peeling in XOR filters does not automatically provide invertibility for set reconciliation. This audit did not establish a maintained, general-purpose invertible Ribbon reconciliation library comparable to RIBLT.

**[Model]** For an optimally parameterized Bloom filter containing $`n`$ elements with false-positive probability $`p`$:

```math
W_{\mathrm{Bloom}}
=
-\frac{n\ln p}{8(\ln 2)^2}.
```

A Bloom filter alone cannot guarantee exact enumeration of the missing set. Residual validation, an exact fallback or a correcting sketch remains necessary.

A newer direction is [Rateless Bloom Filters for variable-sized elements](https://papers.ssrn.com/sol3/papers.cfm?abstract_id=7150954), which investigates adaptively sized filtering before reconciliation.

#### 1.5.4 CRDT delta and version-vector synchronization

| System | License, implementation and build | Synchronization mechanism |
|---|---|---|
| [automerge/automerge](https://github.com/automerge/automerge) | MIT, Rust/Cargo, JavaScript/WASM bindings | Change DAGs, causal heads, peer synchronization state and Bloom-assisted knowledge summaries. See the [sync implementation](https://docs.rs/automerge/latest/src/automerge/sync.rs.html). |
| [loro-dev/loro](https://github.com/loro-dev/loro) | MIT, Rust/Cargo and JavaScript/WASM | Version vectors, frontiers and encoded updates. See [Loro synchronization](https://loro.dev/docs/tutorial/sync). |
| [yjs/yjs](https://github.com/yjs/yjs) | MIT, JavaScript/npm | Per-client state vectors and differential document updates. See [document updates](https://docs.yjs.dev/api/document-updates). |
| [ept/byzantine-eventual](https://github.com/ept/byzantine-eventual) | MIT, JavaScript/Node.js | Experimental replication protocol associated with [Byzantine Eventual Consistency](https://arxiv.org/abs/2012.00472), using causal dependencies and Bloom-assisted synchronization. |

Automerge, Loro and Yjs all showed active development in December 2026.

**[Model]** For $`a`$ active actors with contiguous operation histories, a conventional version vector has $`O(a)`$ entries, potentially describing differences involving arbitrarily many contiguous operations.

When synchronization history is available and compact, transmitting actor counters and missing operation ranges can dominate identifier-level reconciliation.

---

### 1.6 Master side-by-side comparison matrix

**[Model]** All costs, rounds and wire expressions in this matrix are analytical comparisons. They describe the algorithmic control path, excluding object transfer and transport overhead unless otherwise indicated.

Let $`F`$ be the number of transmitted range fingerprints, $`L`$ the number of explicitly enumerated identifiers, $`H`$ other protocol bytes, $`V`$ the number of visited tree nodes, and $`q`$ the CPI field cardinality.

| Algorithm | Best OSS Repo(s) | License | Language / SIMD | RTTs | Needs Known d? | Wire Bytes / Diff (Formula & Typical) | Build Cost | Decode Cost | Incremental Insert/Delete? | Strengths | Weaknesses |
|---|---|---|---|---|---|---|---|---|---|---|---|
| RIBLT | [yangl1996/riblt](https://github.com/yangl1996/riblt) | MIT | Go, scalar | 1 streaming exchange possible | No | $`\eta s`$, about 32.4 B with 24 B cells at $`\eta=1.35`$ | $`O(N\log m)`$ contributions | $`O(m+d\log m)`$ | Yes, maintained prefix | Unknown differences, extensible | Mapping work, scheduler state, checksum overhead |
| Riblet | [hoytech/riblet](https://github.com/hoytech/riblet) | MIT | C++20, OpenSSL | 1 streaming exchange possible | No, subject to file length | $`\eta\bar s`$, variable-length cells | $`O(N\log m)`$ contributions | $`O(m+d\log m)`$ plus record XOR | CLI file updates unavailable | Existing file-sync tool, variable records | Outliers, single-threaded build |
| Compact RIBLT | [do-riblt](https://github.com/doEggi/do-riblt) | MIT | Rust | 1 streaming exchange possible | No | $`\eta(w+8)`$ before framing | $`O(N\log m)`$ | $`O(m+d\log m)`$ | Implementation-dependent | Reduced metadata | Different integrity and directional semantics |
| Fixed-table plus rateless tail | [set-reconciliation](https://docs.rs/set-reconciliation/latest/set_reconciliation/) | Unverified | Rust | 1 streamed or additional extensions | Initial estimate useful | Initial table and consumed tail | $`O(kN)`$ initially | Peel plus tail | Prefix-dependent | Cheap initial construction | Estimate sensitivity and extension work |
| Fixed IBLT | [IBLT_Cplusplus](https://github.com/gavinandresen/IBLT_Cplusplus) | MIT | C++ | 1 on success | Yes, practical bound | $`ms/d`$ | $`O(kN)`$ | $`O(m+kd)`$ | Yes | Cheap updates and build | Failure when undersized |
| Self-sizing IBLT | [whitewum/self-sizing](https://github.com/whitewum/self-sizing) | MIT | Go/C++ | 1–2, fallback possible | No initial exact bound | $`s(m_1+m_2)/d`$ when retried | $`O(kN)`$ per build | Linear peel and estimation | Yes | Small working memory, adaptive sizing | Second scan or retained state |
| PinSketch | [bitcoin-core/minisketch](https://github.com/bitcoin-core/minisketch) | MIT | C++, generic/CLMUL | 1 if sufficient | Capacity required | $`bc/(8d)`$, 4 or 8 B at exact capacity | $`O(Nc)`$ | Approximately $`O(c^2)`$ | Yes, $`O(c)`$ | Excellent wire efficiency | Expensive large capacities |
| Vectorized PinSketch | [bulksketch](https://github.com/Bulk-trade/bulksketch) | MIT | Rust, VPCLMUL/AVX-512 | 1 if sufficient | Per-bucket capacity | $`8\sum_j c_j/d`$ plus headers | Capacity-dependent | Per-bucket algebraic solve | Yes | SIMD, bounded work, verification | Bucket overflow and portability |
| CPISync | [gensync-lib](https://github.com/nislab/gensync-lib) | GPL-3.0 | C++/NTL | 1 or interactive | Usually | $`c\lceil\log_2q\rceil/(8d)`$ | $`O(Nc)`$ | Classical $`O(c^3)`$ | Yes | Directional recovery, compact | Polynomial arithmetic |
| XYZ-Sketch | [XYZ-Sketch](https://github.com/djwj233/XYZ-Sketch) | MIT | C++17, PCLMUL | 1 on success | Provisioned bound | Near $`(1+\epsilon)b/8`$ in stated regime | $`O(N\log(1/\epsilon))`$ | Near-linear for fixed parameters | Yes | Compact algebraic peeling | Random-key assumptions, finite-size failures |
| Negentropy | [hoytech/negentropy](https://github.com/hoytech/negentropy) | MIT | C++/JS/Rust/Go | $`O(\log_f N)`$ messages, alternating | No | $`(16F+32L+H)/d`$ | Sort or maintained index | Range queries and enumeration | Yes | Exploits locality and existing indexes | Interactive rounds and scattered differences |
| Willow / Iroh Docs | [iroh-docs](https://github.com/n0-computer/iroh-docs) | MIT OR Apache-2.0 | Rust | Interactive | No | Fingerprints, range bounds and entries | Maintained index | Range-dependent | Yes | Selective synchronization | Additional protocol complexity |
| Merkle Search Tree | [indigo](https://github.com/bluesky-social/indigo) | MIT OR Apache-2.0 | Go/TypeScript | Protocol-dependent | No | Changed node bytes divided by $`d`$ | Persistent index construction | $`O(V)`$ node visits | Yes | Authentication and structural reuse | Storage and node-fetch overhead |
| Prolly Tree | [dolt](https://github.com/dolthub/dolt) | Apache-2.0 | Go | Protocol-dependent | No | Changed chunks divided by $`d`$ | Content-defined construction | Changed subtree traversal | Yes | Versioning and immutable sharing | Chunk boundary and I/O costs |
| Graphene | [Bitcoin Unlimited](https://github.com/BitcoinUnlimited/BitcoinUnlimited) | MIT | C++ | 1 successful request/response, recovery extra | Statistical overlap estimate | Bloom plus residual IBLT divided by $`d`$ | $`O(kN)`$ plus filtering | Candidate scan and peel | Partly | Asymmetric subset recovery | Sensitive to missing candidates |
| Bloom / Cuckoo | [Bloom](https://github.com/bits-and-blooms/bloom), [Cuckoo](https://github.com/efficient/cuckoofilter) | BSD-2-Clause / Apache-2.0 | Go/C++ | Application-dependent | No | Membership filter plus corrections | $`O(kN)`$ | Candidate queries | Bloom add, Cuckoo add/delete | Cheap exclusion | No standalone exact listing |
| Ribbon / XOR / Binary Fuse | [RocksDB](https://github.com/meta/rocksdb), [FastFilter](https://github.com/FastFilter/xor_singleheader) | Apache-2.0 options | C++/C | Application-dependent | No | Static filter plus corrections | Typically linear expected | Membership queries | Generally rebuild | Compact static membership | Cannot independently enumerate difference |
| CRDT deltas | [Automerge](https://github.com/automerge/automerge), [Loro](https://github.com/loro-dev/loro), [Yjs](https://github.com/yjs/yjs) | MIT | Rust/JS/WASM | State-dependent | No | Causal summaries plus encoded updates | Maintained history | Missing operation application | Yes | Exploits causal continuity | Requires compatible metadata |
| Raw identifier exchange | Application-specific | Unrestricted algorithm | Any | 1 | No | $`wN_A/d`$ for one-way listing | $`O(N_A)`$ | Hash lookup or sorted merge | Trivial | Predictable, exact identifiers | Wasteful for sparse differences |
| Proposed Ocelot | `catid/ocelot` | Proposed BSD-3-Clause | C99 ABI, SIMD backends proposed | 1 streamed exchange conditional | No | $`(16m+8)/d`$ or $`(16m+256)/d`$ | $`O(N\log m)`$ plus optional BCH | Peel plus optional algebraic solve | Proposed | Unknown differences and cache-local construction | Unmeasured speed, hybrid overhead, verification requirements |

---

## 2. Verified published benchmarks and quantitative evidence

### 2.1 Rateless IBLT — Yang, Gilad and Alizadeh, SIGCOMM 2024

Primary source: [Practical Rateless Set Reconciliation](https://arxiv.org/pdf/2402.02668), particularly Sections 5–7 and Figures 5–14.

#### 2.1.1 Coding efficiency

| Evidence | Conditions | Published result |
|---|---|---|
| [Measured] Monte Carlo coding overhead | Figure 5, selected parameter $`\alpha=0.5`$, 100 simulations per point | Average overhead peaks at 1.72 coded symbols per difference at $`d=4`$. |
| [Measured] Moderate differences | Same experiment | Average overhead below 1.40 for tested $`d\gt128`$. |
| [Measured] Large differences | Same experiment | Convergence toward approximately 1.35 coded symbols per difference. |
| [Model] Density evolution | Asymptotic analysis for $`\alpha=0.5`$ | Approximately 1.35 cells per difference. |
| [Model] Alternative mapping parameter | Paper's optimized theoretical parameter $`\alpha=0.64`$ | Approximately 1.31 cells per difference. |
| [Measured] Count encoding | Section 6, $`N=10^6`$, $`m=10^4`$ | Mean count representation of 1.05 bytes per coded symbol. |

The published coding-overhead results are means. They do not guarantee that an arbitrary finite prefix will decode at its expected size.

The count compression result also has an important condition. The encoder transmits deviations from expected counts using variable-length representations. It does not serialize the in-memory signed integer verbatim.

#### 2.1.2 CPU performance

**[Measured] Hardware and methodology.** Section 7.2 uses a server with dual Intel Xeon E5-2697 v4 processors, single-threaded implementations pinned to one CPU core, and eight-byte identifiers.

| Measurement | Published result |
|---|---:|
| [Measured] Encode $`N=10^4,\ d=1{,}000`$ | 2.9 ms |
| [Measured] Encode $`N=10^6,\ d=1{,}000`$ | 294 ms |
| [Measured] RIBLT decode $`d=100{,}000`$ | Approximately 0.01 s |
| [Measured] PinSketch decode $`d=10{,}000`$ | More than 60 s |
| [Measured] RIBLT encoding advantage over PinSketch across the reported sweep | 2×–2,000× |
| [Measured] RIBLT decoding advantage over PinSketch across the reported sweep | 10×–10⁷× |
| [Measured] Large-item encoder throughput at $`d=1{,}000`$ | 124.8 MB/s |

Source: [Yang et al., Figures 8–11 and Section 7.2](https://arxiv.org/pdf/2402.02668#page=9).

**[Model]** The published 294 ms construction result implies:

```math
\frac{10^6}{0.294}
\approx 3.40\times10^6
\text{ source identifiers/s}.
```

The corresponding difference-normalized throughput is

```math
\frac{1000}{0.294}
\approx 3{,}401
\text{ differences/s}.
```

Using the idealized $`m=1{,}350`$ mapping workload:

```math
\frac{13.5724\times10^6}{0.294}
\approx46.16\times10^6
\text{ cell contributions/s}.
```

This last value is a derived engineering estimate. The paper does not report a directly instrumented cell-update counter for that experiment.

The distinction between source identifiers per second, differences per second and cell contributions per second is essential for any Ocelot performance claim.

#### 2.1.3 Communication comparison against competing algorithms

**[Measured]** Yang et al.'s Section 7.1 uses 32-byte items and differences ranging from 1 through 400. RIBLT and MET-IBLT experiments repeat 100 times per point.

| Comparator | Published observation |
|---|---|
| Conventional IBLT | [Measured] RIBLT communication overhead was approximately 2×–4× lower for differences below 50 in the reported experiment. |
| MET-IBLT | [Measured] RIBLT also improved small-difference communication relative to this rate-compatible alternative. |
| PinSketch | [Measured] Under the paper's communication comparison, PinSketch overhead was 37%–60% lower than RIBLT. |
| Geth Merkle trie | [Measured] Communication overhead exceeded 40× across the tested difference sizes. |
| Conventional IBLT estimator | [Model] The referenced recommended estimator configuration added at least 15 KB. |

Source: [Yang et al., Figure 7](https://arxiv.org/pdf/2402.02668#page=8).

There are two critical qualifications.

First, the original study did not perform a comparable CPU benchmark against an optimized native fixed IBLT. It explicitly explains the absence of suitable high-quality implementations for that comparison.

Second, it did not benchmark CPISync directly in this experiment. Attributing a CPISync speedup to Yang et al. would be incorrect.

#### 2.1.4 Ethereum application evaluation

**[Measured]** The application experiment used dual Intel Xeon E5-2698 v4 processors, FreeBSD 14.0, Dummynet, 50 ms one-way propagation delay and Ethereum ledger snapshots spanning approximately 100 hours.

| Application measurement | Published result |
|---|---:|
| [Measured] Ten-hour stale snapshot, 10 Mbps | 4.8× faster than Geth state heal |
| [Measured] Ten-hour stale snapshot, 100 Mbps | 16× faster than Geth state heal |
| [Measured] Uncapped completion time for that snapshot | 2.5 s |
| [Measured] Uncapped achieved link throughput | 170 Mbps |
| [Measured] Incremental maintenance of 50 million coded symbols occupying 7 GB | 11 ms per average Ethereum block on one CPU core |

Source: [Yang et al., Section 7.3](https://arxiv.org/pdf/2402.02668#page=11).

This is strong evidence that precomputed rateless sketches can be useful in a real synchronization workload. The incremental-maintenance result also demonstrates that this capability is already present in the competing design.

---

### 2.2 Independent 2026 measurements — XYZ-Sketch and competing implementations

The most important additional source located during this audit is Xu et al.'s [Toward Optimal Time-Space Tradeoffs for Set Reconciliation](https://arxiv.org/abs/2609.14442).

The authors publish [implementations, benchmark scripts and measurements](https://github.com/djwj233/XYZ-Sketch), including independent comparisons with minisketch, CPISync, fixed IBLTs and the official Go RIBLT.

#### 2.2.1 Experimental conditions

**[Measured]** The optimized evaluation uses:

- Intel Core i9-10980XE at 3.00 GHz, with one pinned core.
- GCC 9.4.0 with `-O3`, alongside Go 1.21.13.
- $`10^7`$ elements per party and 30-bit identifier values.
- Three timing repetitions on each of five successful inputs.
- Fixed-size sketch configurations targeting 90% recovery success.
- RIBLT communication measurements over 100 independent inputs per scale.

Source: [Appendix G](https://arxiv.org/pdf/2609.14442#page=51) and [artifact methodology](https://github.com/djwj233/XYZ-Sketch#reproduce-the-experiments).

#### 2.2.2 Published comparison at a moderate difference size

**[Measured]** The following values are from the authors' [optimized plotted-series data](https://github.com/djwj233/XYZ-Sketch/blob/main/results/optimized/plotted-series.json), rounded for readability, at $`d=1{,}000`$.

| Algorithm | Communication ratio relative to 30-bit differences | Update ns/input | Full decode µs/difference |
|---|---:|---:|---:|
| XYZ-Sketch | 1.2512× | 27.00 | 0.772 |
| Fixed IBLT | 3.2231× | 127.06 | 0.695 |
| Spatially coupled IBLT | 3.5457× | 146.22 | 0.902 |
| Minisketch | 1.0000× | 5,123.97 | 54.069 |
| CPISync | 1.0120× | 76,563.52 | 6,659.434 |
| Rateless IBLT | 5.0407× | 47.69 | 55,411.631 |

**The rateless decoding column has a different work boundary.** RIBLT update timing measures ingestion into its encoders. Its full decoding measurement includes generating the sender's symbols, generating corresponding local symbols, serialization, subtraction and peeling.

The fixed-sketch implementations perform their expensive construction during the update phase.

Consequently, directly comparing the rateless decode column against the fixed-sketch decode columns would give a distorted impression of their relative peeling speeds.

**[Model]** Multiplying the reported update costs by $`10^7`$ inputs gives approximate single-party construction costs under those benchmark definitions:

| Algorithm | Derived single-party update cost |
|---|---:|
| XYZ-Sketch | 270 ms |
| Fixed IBLT | 1.271 s |
| Minisketch | 51.24 s |
| CPISync | 765.64 s |
| RIBLT ingestion only | 477 ms |

These values are calculated from published rates. The last entry excludes the subsequent symbol-generation work.

#### 2.2.3 Independent RIBLT wire measurements

Xu et al. retain the official hash width and serialize count deviations using variable-length integers.

**[Measured]** Their [rateless communication data](https://github.com/djwj233/XYZ-Sketch/blob/main/results/rateless/summary.json) reports:

| $`d`$ | Mean coded symbols | Mean total bytes | [Model] Derived bytes/difference |
|---:|---:|---:|---:|
| 100 | 145.10 | 2,046.67 | 20.467 |
| 1,000 | 1,375.20 | 18,902.65 | 18.903 |
| 10,000 | 13,560.74 | 180,417.96 | 18.042 |
| 1,000,000 | 1,353,237.94 | 17,596,997.51 | 17.597 |

**[Measured]** At $`d=1{,}000`$, the mean coding overhead is 1.3752 cells per difference, with a reported bootstrap 95% confidence interval of approximately 1.3695–1.3811.

This independently supports the original RIBLT convergence result while illustrating how much actual bandwidth depends on identifier width and serialization.

#### 2.2.4 Why XYZ-Sketch changes the competitive landscape

**[Measured]** At $`d=10^6`$, Xu et al. report:

| Metric | XYZ-Sketch | Fixed IBLT |
|---|---:|---:|
| Update time | 52.5 ns/input | 372.3 ns/input |
| Decode time | 1.01 µs/difference | 2.02 µs/difference |

**[Measured]** The XYZ-Sketch communication ratio decreases from approximately 1.411× at $`d=100`$ to 1.079× at $`d=10^6`$.

Source: [Xu et al., Section 7](https://arxiv.org/pdf/2609.14442#page=19).

The published configuration assumes a suitable provisioned size, random-like differences and its stated finite-size recovery target. It is nevertheless a serious opponent for Ocelot wherever a usable difference estimate exists.

---

### 2.3 Minisketch, PinSketch and Erlay

#### 2.3.1 Minisketch performance

The [official minisketch evaluation](https://github.com/bitcoin-core/minisketch#evaluation) contains benchmark plots and textual performance results.

| Measurement | Conditions | Result |
|---|---|---:|
| [Measured] Construction cost | Single Intel Core i7-7820HQ core locked at 2.4 GHz | Approximately 5 ns per capacity unit per source element |
| [Measured] Merge and decode advantage over original PinSketch | Same CPU, capacity 4,096 and 1,024 differences | 49× |
| [Measured] Merge and decode advantage over original CPISync | Same benchmark | More than 8,000× |
| [Measured] Erlay library decoding | Intel Core i7-7820HQ, up to 100 differing elements | Below 1 ms |
| [Measured] Independent minisketch update | Xu et al., i9-10980XE, 30-bit identifiers, $`d=100`$ | 489.47 ns/input |
| [Measured] Independent minisketch full decode | Same experiment | 7.718 µs/difference |
| [Measured] Independent minisketch update | Same experiment, $`d=1{,}000`$ | 5,123.97 ns/input |
| [Measured] Independent minisketch full decode | Same experiment | 54.069 µs/difference |

Sources: [minisketch README](https://github.com/bitcoin-core/minisketch), [Erlay, CCS 2019](https://people.ece.ubc.ca/~sasha/papers/ccs19.pdf#page=7), [Xu et al. measurement data](https://github.com/djwj233/XYZ-Sketch/blob/main/results/optimized/plotted-series.json).

**[Model]** Applying the upstream approximate construction coefficient mechanically:

| Capacity | Approximate per-insert cost | Approximate build at $`N=10^6`$ |
|---:|---:|---:|
| 8 | 40 ns | 40 ms |
| 16 | 80 ns | 80 ms |
| 32 | 160 ns | 160 ms |
| 64 | 320 ns | 320 ms |
| 256 | 1.28 µs | 1.28 s |
| 1,000 | 5 µs | 5 s |

These are projections from the upstream coefficient. They are not individual benchmark measurements for each listed capacity or field width.

#### 2.3.2 CLMUL versus generic implementations

**[Measured]** Minisketch's upstream field-width graph compares:

| Backend | Published hardware |
|---|---|
| CLMUL, 64-bit host | Intel Core i7-7820HQ, 2.4 GHz |
| Generic, 64-bit host | POWER9 CP9M06, 2.8 GHz |
| Generic, 32-bit host | Cortex-A53, 1.2 GHz, Raspberry Pi 3B |

Source: [upstream field-size evaluation](https://github.com/bitcoin-core/minisketch#evaluation).

The labels refer to the host arithmetic implementation. They are not equivalent to the selected reconciliation field width.

The comparison demonstrates a field-dependent CLMUL advantage, but it mixes CPU architectures. Exact same-machine absolute encode/decode timings for every combination of generic and CLMUL arithmetic with 32-bit and 64-bit reconciliation fields were not established from the published upstream data.

That benchmark gap should remain explicit.

#### 2.3.3 A newer vectorized competitor — BulkSketch

The [BulkSketch performance report](https://github.com/Bulk-trade/bulksketch#performance) provides a contemporary comparison against both portable and CLMUL minisketch.

**[Measured]** The reported environment was a single AMD EPYC 9575F core, with 64 fresh processes per case, synthetic fixtures and an application wrapper processing bucketed sketches. Both minisketch backends were available in the same benchmark binary.

| Workload | BulkSketch speedup over portable minisketch, p50 / p99 | BulkSketch speedup over CLMUL minisketch, p50 / p99 |
|---|---:|---:|
| 16 buckets × capacity 18, approximately 11 total differences | 12.6× / 11.3× | 2.08× / 1.94× |
| 16 buckets × capacity 89, approximately 11 total differences | 20.4× / 18.1× | 2.46× / 2.24× |
| Single differing row with 1–2 identifiers | 5.2×–7.0× at p50 | 1.08×–1.26× at p50 |
| Pressure workload, 16 × 18 | 0.85× / 22.4× | Unreported / 5.8× |

**[Measured]** The pressure workload includes a case where BulkSketch took approximately 481 ns versus 411 ns for portable minisketch at the median. The authors also disclose a timing-resolution limitation near 410 ns.

The upstream report states that its exact percentile harness is no longer bundled. Treat these as author-reported measurements with limited independent reproducibility.

**Competitive implication:** Ocelot cannot claim unique access to vectorized 64-bit BCH arithmetic. It can still compete through ARM PMULL performance, portable interoperability, batch construction and hybrid escalation.

#### 2.3.4 Erlay bandwidth results

The original [Erlay paper](https://people.ece.ubc.ca/~sasha/papers/ccs19.pdf) and its [arXiv version](https://arxiv.org/abs/1905.10518) distinguish transaction announcement traffic from overall transaction relay bandwidth.

| Evidence | Conditions | Result |
|---|---|---|
| [Measured] Transaction announcement bandwidth | Original simulated network at contemporary connectivity | Approximately 84% reduction |
| [Measured] Overall transaction relay bandwidth | Same design objective | Approximately 40% reduction |
| [Measured] Announcement fraction under BTCFlood | Simulation with eight outbound connections | 47.6% of relay bandwidth |
| [Measured] Announcement fraction under Erlay | Same simulation | 12.8% of relay bandwidth |
| [Measured] Successful initial difference estimation | Reported simulated workload | 96% |
| [Measured] End-to-end fallback probability | Same simulation | Below 1% |

The simulation included public and private Bitcoin nodes, low-fanout flooding, reconciliation and recovery behavior.

The paper also reports a deployed prototype.

**[Measured]** Table 4 uses 100 Azure nodes across six data centers and 1,000 transactions generated by one node at seven transactions per second.

| Metric | BTCFlood | Erlay |
|---|---:|---:|
| Base transaction and GETDATA traffic | 27 MB | 27 MB |
| Other messages | 1.06 MB | 1.1 MB |
| Announcement traffic | 42 MB | 15 MB |
| Average latency | 1.85 s | 2.05 s |

Source: [Erlay, Section 9 and Table 4](https://people.ece.ubc.ca/~sasha/papers/ccs19.pdf#page=12).

**[Model]** The prototype's announcement reduction calculated directly from the table is

```math
1-\frac{15}{42}=64.29\%.
```

The calculated total reduction is

```math
1-\frac{27+1.1+15}{27+1.06+42}
\approx38.48\%.
```

This reconciles the published overall reduction with the prototype and explains why quoting 84% as a generic Bitcoin bandwidth saving would be inaccurate.

##### Original Erlay versus BIP-330

**[Model]** The original Erlay paper describes 64-bit short identifiers and reconciliation bisection. The current [BIP-330 specification](https://github.com/bitcoin/bips/blob/master/bip-0330.mediawiki) describes 32-bit nonzero short identifiers, corresponding BCH syndromes and suffix-based sketch extension.

They should be treated as distinct protocol configurations.

#### 2.3.5 Capacity-extension wire accounting

**[Model]** Consider an initial capacity of 32 subsequently extended to 64.

| Field | Initial sketch | Extension suffix | Cumulative sketch bytes | Resending entire larger sketch |
|---|---:|---:|---:|---:|
| 32-bit | 128 B | 128 B | 256 B | 384 B |
| 64-bit | 256 B | 256 B | 512 B | 768 B |

The extension can preserve the ideal cumulative sketch payload. The cost is primarily interactive latency, retained state and additional encoding.

A fair Ocelot benchmark must include this suffix-reuse strategy.

---

### 2.4 C++ riblet — exact format and published performance

#### 2.4.1 Cell layout

The authoritative implementation is [hoytech/riblet](https://github.com/hoytech/riblet).

Inspection of its [file-format source](https://github.com/hoytech/riblet/blob/master/src/FileFormat.h), [RIBLT implementation](https://github.com/hoytech/riblet/blob/master/src/RIBLT.h) and [hash implementation](https://github.com/hoytech/riblet/blob/master/src/Crypto.h) establishes the following representation.

**[Model]**

| Field | Encoded width |
|---|---:|
| Encoded symbol length | 4 B |
| Signed count delta | Zigzag variable-length integer |
| Truncated SHA-256 | 16 B |
| XORed length-prefixed record | Variable |
| Empty symbol | Special 4 B length marker |

For a nonempty cell with maximum contributing record length $`L_i`$ and count-delta length $`v_i`$:

```math
s_i=4+v_i+16+4+L_i
=24+v_i+L_i.
```

A cell containing records with a maximum length of 24 bytes and a one-byte count delta would therefore occupy 49 bytes before file-level metadata.

The implementation uses:

- OpenSSL SHA-256 truncated to a 128-bit checksum.
- A PCG-based pseudorandom generator.
- Floating-point skip generation.
- A priority queue for incremental generation.
- Byte-wise XOR loops over variable-length strings.

Explicit vectorized RIBLT mapping and peeling kernels were not established. OpenSSL may independently dispatch to accelerated SHA implementations.

#### 2.4.2 Published domain-name experiment

The upstream [All Of Domains experiment](https://github.com/hoytech/riblet#application-all-of-domains) is the principal published riblet benchmark.

**[Measured]** Hardware model and clock speed were not reported. The author describes single-threaded CPU-bound construction, parallel execution of the two file builds and warm page-cache comparison timings.

| Measurement | Published result |
|---|---:|
| Records per input | Approximately 266 million |
| Input file size | Approximately 4.6 GB |
| Symmetric difference | 468,048 records |
| Stored coded symbols per file | 1,000,000 |
| Build time per file | Approximately 20 minutes |
| Sorted `riblet diff` wall time | 5.037 s |
| Conventional sorted merge wall time | 110.701 s |
| Size of each `.riblet` file | Approximately 72 MB |
| Approximate portion accessed per file | 48 MB |
| Raw symmetric difference | Approximately 8 MB |
| Resident pages across the two encoded files after the cold-cache examination | 23,224 of 35,343 pages, or 65.7% |

**[Model]** Derived construction rate:

```math
\frac{266\times10^6}{1200}
\approx221{,}667\text{ records/s}.
```

**[Model]** Derived difference-processing rate, including the reported command pipeline:

```math
\frac{468{,}048}{5.037}
\approx92{,}922\text{ differences/s}.
```

**[Model]** Derived warm-cache comparison speedup:

```math
\frac{110.701}{5.037}\approx21.98.
```

**[Model]** Approximate one-file accessed bytes per difference:

```math
\frac{48\times10^6}{468{,}048}
\approx102.55\text{ B/difference}.
```

The accessed prefix is an I/O observation. It includes implementation effects such as read-ahead and is not an exact network transcript.

#### 2.4.3 Memory and operational limitations

The [upstream documentation](https://github.com/hoytech/riblet#memory-usage) describes materially different memory regimes.

| Mode | Memory behavior |
|---|---|
| [Model] Predetermined symbol count | $`O(m)`$ coded-symbol storage, with variable record buffers |
| [Model] Infinite streaming generation | $`O(N+m)`$ in the documented implementation |
| [Model] Optional duplicate detection | Approximately 16 additional bytes per source record according to the author |
| [Measured] Peak process RSS for the domain experiment | Not published |

Other limitations include duplicate-input restrictions, sensitivity to large record outliers, random-access requirements, no incremental update of existing encoded files and a sequential peeling dependency.

The experiment supports a real benefit for precomputed, independently published reconciliation files. It does not establish a general-purpose 64-bit identifier benchmark.

---

### 2.5 Negentropy and range-based reconciliation

#### 2.5.1 Communication rounds

**[Model]** For balanced recursive subdivision with fanout $`f`$, the number of alternating refinement messages scales approximately as

```math
M\approx\left\lceil\log_f N\right\rceil.
```

Both message directions can make progress. Ignoring frame limits and additional termination messages, a useful approximate round-trip estimate is

```math
R_{\mathrm{RBSR}}
\approx\left\lceil\frac{\log_f N}{2}\right\rceil.
```

Doug Hoyte's [RBSR analysis](https://logperiodic.com/rbsr.html) gives these examples:

| Set size | Fanout | [Model] Approximate RTTs |
|---:|---:|---:|
| 1,000,000 | 16 | 3 |
| 1,000,000,000 | 16 | 4 |

These are analytical examples. Real protocols can terminate earlier through explicit enumeration or require additional rounds because of frame-size restrictions.

#### 2.5.2 Published CPU and storage benchmarks

A particularly useful newer source is Amparore's [Range-Based Set Reconciliation via Range-Summarizable Order-Statistics Stores](https://arxiv.org/abs/2603.19820).

**[Measured]** The experiments use an AMD 3700X running Linux, a 2,048 MiB file mapping, ten repeated reconciliations per instance, and isolated processes. The Negentropy configuration uses fanout 16 and explicit enumeration cutoff 32.

The [published Table 2](https://arxiv.org/pdf/2603.19820#page=13) reports arithmetic means across eight instances per workload family.

| Workload | Vector preparation / reconciliation | BTreeLMDB preparation / reconciliation | AELMDB preparation / reconciliation |
|---|---:|---:|---:|
| [Measured] Base dense | 1.663 / 0.109 ms | 15.928 / 0.930 ms | 17.049 / 0.188 ms |
| [Measured] Base sparse | 3.086 / 0.126 ms | 23.275 / 1.288 ms | 25.908 / 0.263 ms |
| [Measured] Scale dense | 7.068 / 0.186 ms | 38.522 / 3.002 ms | 42.782 / 0.342 ms |
| [Measured] Scale sparse | 7.189 / 0.161 ms | 47.863 / 1.882 ms | 50.521 / 0.314 ms |
| [Measured] Stress | 22.787 / 0.421 ms | 79.491 / 7.588 ms | 85.675 / 0.710 ms |
| [Measured] Dynamic stress | 78.247 / 19.708 ms | 301.308 / 1,197.161 ms | 319.332 / 62.927 ms |

**[Measured]** The paper reports geometric-mean reconciliation speedups of 4.69× through 13.98× for AELMDB relative to the original BTreeLMDB realization, depending on workload family.

The comparison holds the reconciliation protocol constant. It isolates the value of maintaining aggregated metadata in storage.

#### 2.5.3 Exact Negentropy message and wire measurements

The published [benchmark CSV](https://github.com/amparore/bench-aelmdb/blob/86f8755def10b49af7ff5420a90442dbabeb7e0c/results-linux.csv) provides directional byte counts.

Inspection of the [benchmark driver](https://github.com/amparore/bench-aelmdb/blob/main/rbsr_aelmdb_advanced_test.cpp) establishes that its `msg_count` counter increments once per initiator message and corresponding response.

The generator places peer-exclusive entries after the common entries within the selected slice. These are **clustered-difference workloads**.

**[Measured]** Same AMD 3700X environment and benchmark configuration as above. The following rows use `AELMDBSlice`.

| Scenario | Slice size per side | Actual $`d`$ | Request–response pairs | A → B bytes | B → A bytes | Reconciliation CPU |
|---|---:|---:|---:|---:|---:|---:|
| `baseline_dense_1` | 68 | 8 | 1 | 306 | 137 | 0.151 ms |
| `scale_dense_5` | 6,440 | 80 | 2 | 1,935 | 1,924 | 0.282 ms |
| `stress_bigdiff_8` | 66,048 | 1,024 | 2 | 935 | 16,971 | 0.705 ms |
| `stress_bigdiff_dyn_8` | 327,680 | 131,072 | 3 | 2,165,867 | 2,400,289 | 156.952 ms |

**[Model]** Derived combined binary protocol bandwidth:

| Scenario | Combined bytes | Bytes/difference |
|---|---:|---:|
| `baseline_dense_1` | 443 | 55.38 |
| `scale_dense_5` | 3,859 | 48.24 |
| `stress_bigdiff_8` | 17,906 | 17.49 |
| `stress_bigdiff_dyn_8` | 4,566,156 | 34.84 |

The result below 32 bytes per difference is possible because the initiator already knows its locally exclusive identifiers. It does not need to receive their full values from the other participant.

These numbers are binary Negentropy protocol bytes. The [NIP-77 wrapper](https://github.com/nostr-protocol/nips/blob/master/77.md) uses hexadecimal encoding.

**[Model]** Hexadecimal wrapping doubles the binary payload length before accounting for JSON and WebSocket framing.

#### 2.5.4 Uniform versus clustered differences

The audit did not establish a published controlled experiment comparing uniformly scattered and time-clustered differences at identical $`N`$, $`d`$, key width and frame configuration in the reference Negentropy implementation.

The distribution effect can nevertheless be quantified analytically.

**[Model]** Suppose a refinement depth partitions the ordered universe into $`q`$ equal-probability ranges. If differences are independently scattered, the expected number of affected ranges is

```math
E[K]=q\left(1-\left(1-\frac1q\right)^d\right).
```

For $`q=256`$ and $`d=256`$:

```math
E[K]\approx162.01.
```

A contiguous difference cluster contained inside one range affects a single range at that depth.

**[Model]** If every mismatching range emits 16 child fingerprints of 16 bytes each, the fingerprint workload for that refinement stage is approximately:

| Distribution | Affected ranges | Fingerprint bytes |
|---|---:|---:|
| Uniform random differences | 162.01 expected | 41,474 B |
| Single contained cluster | 1 | 256 B |

This is a per-stage model. It excludes range bounds, enumeration, frame truncation and further recursion.

The result explains why operational data locality can reverse the ranking of range-based and hash-based reconciliation even when the cardinalities are identical.

#### 2.5.5 Local computation

**[Model]** Meyer's [Section 4 analysis](https://arxiv.org/pdf/2212.13567#page=10) establishes logarithmic range-fingerprint computation with a balanced aggregate tree. Ordered processing can bound work per round by

```math
O\left(\min(N,d\log N)\right).
```

The decisive practical distinction is whether the aggregate index already exists. Building an entirely new index to answer a single reconciliation request has different economics from querying one maintained by the database.

---

### 2.6 Graphene and fixed IBLT measurements

#### 2.6.1 Graphene control-message size

The [Bitcoin Unlimited Graphene specification](https://github.com/BitcoinUnlimited/BitcoinUnlimited/blob/dev/doc/graphene-specification-v2.2.mediawiki) supplies a concrete worked example.

**[Model]** Its provisioning assumptions use a block containing 2,000 transactions, a receiver mempool containing 6,000 transactions, an IBLT sizing factor of 1.4 and a 17-byte cell.

| Representation | Documented example size |
|---|---:|
| Full 32-byte transaction identifiers | 64,000 B |
| Eight-byte short identifiers | 16,000 B |
| Standalone high-accuracy Bloom filter | Approximately 7,113 B |
| Graphene Bloom component | 2,601 B |
| Graphene residual IBLT | 643 B |
| Graphene combined control payload | 3,244 B |
| Additional transaction ordering, if required | 2,750 B |
| Combined with explicit ordering | 5,994 B |

**[Model]** The corresponding control payload per block transaction is

```math
\frac{3244}{2000}=1.622\text{ B/transaction}.
```

Under the subset assumption, the original symmetric difference is $`6{,}000-2{,}000=4{,}000`$ identifiers. The same control payload therefore represents

```math
\frac{3244}{4000}=0.811\text{ B/original difference}.
```

The algorithm's objective is reconstruction of the sender's block. This figure cannot be transferred directly to arbitrary bidirectional set reconciliation.

#### 2.6.2 Published recovery and deployment measurements

**[Measured]** The [SIGCOMM 2019 Graphene evaluation](https://pinaro.github.io/ozisik.sigcomm.2019.pdf#page=10) includes simulations with blocks containing 200, 2,000 and 10,000 transactions, using eight-byte transaction identifiers for the comparative experiments.

The reported Protocol 1 observations include:

- A receiver holding 99% of the block decoded successfully approximately 97% of the time in the cited example.
- With less than 98% of the block available, the corresponding Protocol 1 experiment reported zero successful recovery.
- Extended recovery protocols substantially improve recovery when the receiver lacks block transactions.

These are experimental observations for the paper's configurations, not universal thresholds.

**[Measured]** A subsequent [Empirical Comparison of Block Relay Protocols](https://ieeexplore.ieee.org/abstract/document/9849006) used twelve full nodes connected to Bitcoin Cash. With nodes remaining connected, Graphene averaged 190 ms propagation delay, 29% below compact blocks and 80% below legacy propagation in that testbed. High churn could favor compact blocks.

The published propagation delay includes network and application processing. An isolated modern CPU encode/decode timing for the original Graphene implementation was not established from these sources.

#### 2.6.3 Fixed versus rateless IBLT

**[Model]** With three placements per identifier, a fixed IBLT requires approximately $`3N`$ cell contributions.

For an ideal RIBLT prefix of 1,350 cells:

```math
\frac{2(H_{1351}-1)}{3}
\approx4.524.
```

The rateless builder processes approximately 4.52 times as many cell contributions as this conventional fixed-degree builder before accounting for per-contribution instruction costs.

This is an important structural disadvantage in CPU-bound cold builds.

---

### 2.7 CPISync measurements and scaling limits

#### 2.7.1 Original PDA synchronization study

The [INFOCOM 2002 PDA implementation](https://people.bu.edu/staro/infocom02pda.pdf) provides historical measurements of CPISync against wholesale synchronization.

**[Measured]** The experiment used a Palm Pilot IIIxe with a 16-bit Motorola Dragonball processor and 8 MB RAM, connected over a serial link to a Pentium III-class machine with 512 MB RAM. Entries were restricted to 15-bit integers, and results were averaged across ten identical experiments.

The computation used premaintained characteristic-polynomial evaluations.

**[Measured]** Figure 7 reports that for sets containing 10,000 elements, the crossover to wholesale synchronization occurred around 1,200 differences.

**[Model]** The paper's fitted regression produces the following crossover estimates:

| Set size | Estimated crossover difference |
|---:|---:|
| 250 | 175 |
| 500 | 253 |
| 1,000 | 431 |
| 2,500 | 620 |
| 5,000 | 899 |
| 10,000 | 1,177 |

Source: [Table I and Figures 6–8](https://people.bu.edu/staro/infocom02pda.pdf#page=7).

These historical thresholds should not be used as modern desktop CPU crossover predictions.

#### 2.7.2 Modern CPISync evidence

**[Measured]** Xu et al.'s optimized comparison on an Intel Core i9-10980XE with 30-bit keys provides the following results.

| Difference size | CPISync communication ratio | Update time per input | Full decode per difference |
|---:|---:|---:|---:|
| 100 | 1.11997× | 10,068.71 ns | 234.02 µs |
| 1,000 | 1.01199× | 76,563.52 ns | 6,659.43 µs |

Source: [published comparison data](https://github.com/djwj233/XYZ-Sketch/blob/main/results/optimized/plotted-series.json).

**[Measured]** The authors additionally report that CPISync timed out at $`d=3{,}000`$ under a 3,600-second per-trial limit. Their minisketch baseline reached its timeout at $`d=30{,}000`$. See [Appendix G.1](https://arxiv.org/pdf/2609.14442#page=51).

**[Model]** The observed CPISync communication ratios correspond to approximately 4.20 and 3.795 bytes per difference, respectively, under that particular 30-bit benchmark.

Its bandwidth remains extremely competitive. CPU scaling is the primary weakness of this implementation.

---

### 2.8 Self-sizing IBLTs — production-scale evidence

The 2026 preprint [IBLTs Measure Before They Decode](https://arxiv.org/abs/2608.26537) contains particularly important evidence against assuming that rateless operation automatically wins for large database snapshots.

#### 2.8.1 Production outcomes

**[Measured]** The authors report Oracle–MySQL reconciliation in the NineData production service.

| Completion path | Observations |
|---|---:|
| Initial successful reconciliation | 398 |
| Successful second-round reconciliation | 36 |
| Fallback | 3 |
| Completed reconciliations | 434 |
| Initial success rate among completed runs | 91.7% |

**[Measured]** The initial sketch contained 512 cells occupying 16 KB. The completed runs collectively transmitted 25.0 MB of sketches. The largest successful initial difference was 385, and the smallest observed difference requiring another round was 446.

Source: [Wu et al., Table 11 and Section 5.5](https://arxiv.org/pdf/2608.26537#page=44).

The three fallback cases must remain visible when interpreting the success claims.

#### 2.8.2 Direct comparison with rateless encoders

**[Measured]** Appendix J compares self-sizing IBLT, fixed-prefix rateless encoding and the official incremental rateless encoder using the same row-fingerprint snapshots. Exact hardware attribution for these particular Appendix J runs was not established separately from the paper's other replay environments.

| Snapshot | Method | Wall time | Wire bytes per endpoint |
|---|---|---:|---:|
| Approximately 31 million rows per side | Self-sizing IBLT | 5.584–5.611 s | 91,424 |
| Same snapshot | Fixed-prefix RIBLT | 25.115–25.158 s | 7,985,760 |
| Same snapshot | Incremental RIBLT | 141.393–141.824 s | 189,824 |
| Approximately 609 million rows per side | Self-sizing IBLT | 115.6–119.8 s | 8,002,144 |
| Same snapshot | Fixed-prefix RIBLT | 490.4–491.9 s | 7,985,760 |
| Same snapshot | Incremental RIBLT | 5,715.8–5,803.6 s | 6,960,320 |

Source: [Wu et al., Appendix J, Table J.1](https://arxiv.org/pdf/2608.26537#page=76) and [public artifact](https://github.com/whitewum/self-sizing).

**[Measured]** The larger incremental rateless experiment peaked near 93 GiB of endpoint memory.

The fixed-prefix comparison uses a deliberately generous 249,555-symbol cap. The smaller snapshot required a much shorter successful prefix. Consequently, that particular fixed-prefix measurement should not be treated as an optimally provisioned comparison.

The experiment has an important implication for Ocelot. A cache-local cell array does not automatically eliminate the memory cost of retaining a resumable mapping state for each source identifier.

---

### 2.9 The cell-count versus wire-bytes trap

This is the most important quantitative distinction in the entire audit.

**1.35 coded symbols per difference does not mean 1.35 times the identifier payload.**

#### 2.9.1 Basic wire equations

**[Model]**

For an algebraic sketch:

```math
W_{\mathrm{minisketch}}=\left\lceil\frac{bc}{8}\right\rceil.
```

For a fixed-width rateless cell format:

```math
W_{\mathrm{RIBLT}}=s\lceil\eta d\rceil.
```

For the proposed third-syndrome escape:

```math
W_{\mathrm{Ocelot-S_3}}
=16\lceil\eta d\rceil+8.
```

For a Packet-0 BCH sketch followed by a rateless stream:

```math
W_{\mathrm{Ocelot-P0}}
=256+16\lceil\eta d\rceil.
```

The final equation assumes that the BCH packet is transmitted in addition to the full consumed RIBLT prefix and that no overlapping information is removed.

For binary Negentropy:

```math
W_{\mathrm{Negentropy}}
=16F+32L+H.
```

Here $`L`$ counts transmitted identifiers, including any matching identifiers revealed during enumeration. It need not equal $`d`$.

#### 2.9.2 Serialized cell profiles

**[Model]** The following are explicit wire profiles or logical field combinations. Actual serializers can compress counters or introduce additional framing.

| Profile | Logical contents | Bytes/cell |
|---|---|---:|
| Compact RIBLT | 64-bit identifier XOR, 32-bit checksum, 32-bit count | 16 |
| Count-free RIBLT example | 64-bit identifier XOR, 64-bit hash | 16 |
| Wider-check RIBLT | 64-bit identifier XOR, 64-bit checksum, 32-bit count | 20 |
| Native-width RIBLT | 64-bit identifier XOR, 64-bit checksum, 64-bit count | 24 |
| Wide identifier example | 256-bit identifier XOR, 32-bit checksum, 32-bit count | 40 |
| Wide native-width RIBLT | 256-bit identifier XOR, 64-bit checksum, 64-bit count | 48 |

A 16-byte profile with a signed count and independent checksum necessarily has a different integrity budget from a 24-byte profile with a full-width checksum.

The comparison should disclose that difference explicitly.

#### 2.9.3 Bytes per difference across coding overheads

**[Model]** Ignoring integer rounding and fixed packet costs:

| Representation | At 1.35 cells/diff | At 1.50 cells/diff | At 1.72 cells/diff | At 2.00 cells/diff |
|---|---:|---:|---:|---:|
| Exact-capacity 32-bit minisketch | 4 B | 4 B | 4 B | 4 B |
| Exact-capacity 64-bit minisketch | 8 B | 8 B | 8 B | 8 B |
| 16-byte RIBLT | 21.60 B | 24.00 B | 27.52 B | 32.00 B |
| 20-byte RIBLT | 27.00 B | 30.00 B | 34.40 B | 40.00 B |
| 24-byte RIBLT | 32.40 B | 36.00 B | 41.28 B | 48.00 B |
| 40-byte RIBLT | 54.00 B | 60.00 B | 68.80 B | 80.00 B |
| 48-byte RIBLT | 64.80 B | 72.00 B | 82.56 B | 96.00 B |

The 40-byte and 48-byte examples preserve substantially wider identifiers. They are not directly equivalent to compressed 64-bit short identifiers.

#### 2.9.4 Exact illustrative comparison at varying difference sizes

**[Model]** Assume $`m=\lceil1.35d\rceil`$, exact minisketch capacity and no framing or safety margin. The 1.35 multiplier is deliberately held constant to isolate serialization effects. It is optimistic for small differences.

| $`d`$ | 32-bit minisketch | 64-bit minisketch | 16 B RIBLT | 20 B RIBLT | 24 B RIBLT | 40 B RIBLT | Ocelot 16 B + $`S_3`$ | Packet-0 + full 16 B RIBLT |
|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 4 | 8 | 32 | 40 | 48 | 80 | 40 | 288 |
| 2 | 8 | 16 | 48 | 60 | 72 | 120 | 56 | 304 |
| 4 | 16 | 32 | 96 | 120 | 144 | 240 | 104 | 352 |
| 16 | 64 | 128 | 352 | 440 | 528 | 880 | 360 | 608 |
| 32 | 128 | 256 | 704 | 880 | 1,056 | 1,760 | 712 | 960 |
| 100 | 400 | 800 | 2,160 | 2,700 | 3,240 | 5,400 | 2,168 | 2,416 |
| 1,000 | 4,000 | 8,000 | 21,600 | 27,000 | 32,400 | 54,000 | 21,608 | 21,856 |
| 10,000 | 40,000 | 80,000 | 216,000 | 270,000 | 324,000 | 540,000 | 216,008 | 216,256 |
| 100,000 | 400,000 | 800,000 | 2,160,000 | 2,700,000 | 3,240,000 | 5,400,000 | 2,160,008 | 2,160,256 |

All entries are bytes.

The final column represents the escalation path. A successful standalone Packet-0 decode requires only its 256-byte syndrome payload, assuming additional RIBLT symbols have not already been transmitted.

The first rows also illustrate why average large-difference overhead must not be applied as an exact small-difference law. For example, with a single difference, the initial RIBLT cell is already sufficient under ordinary singleton verification.

#### 2.9.5 Capacity overprovisioning crossover

**[Model]** A provisioned minisketch is smaller than a fixed-width RIBLT whenever

```math
wc\lt s\eta d.
```

Equivalently,

```math
\frac{c}{d}\lt\frac{s\eta}{w}.
```

For $`\eta=1.35`$:

| RIBLT profile | 64-bit minisketch maximum capacity ratio | 32-bit minisketch maximum capacity ratio |
|---|---:|---:|
| 16 B | 2.70× | 5.40× |
| 20 B | 3.375× | 6.75× |
| 24 B | 4.05× | 8.10× |
| 40 B | 6.75× | 13.50× |

This is a bandwidth comparison only. Shortening identifiers changes collision exposure, and overprovisioning increases algebraic CPU cost.

Even substantial capacity slack can leave minisketch ahead on bytes.

---

## 3. Regime map — where competitors win and where Ocelot could win

### 3.1 The correct optimization objective

Let a reconciliation attempt have:

- $`T_{\mathrm{maint}}`$ — amortized incremental maintenance.
- $`T_{\mathrm{build}}`$ — snapshot and sketch construction.
- $`T_{\mathrm{decode}}`$ — subtraction, peeling or algebraic reconstruction.
- $`T_{\mathrm{verify}}`$ — collision resolution and final validation.
- $`W`$ — actual serialized protocol bytes.
- $`r`$ — sequential request–response dependencies.

**[Model]** A simple non-overlapped latency budget is

```math
T_{\mathrm{sync}}
\approx
T_{\mathrm{maint}}
+T_{\mathrm{build}}
+T_{\mathrm{decode}}
+T_{\mathrm{verify}}
+rR
+\frac{W}{B}.
```

Streaming can overlap construction, transfer and decoding. A lower bound on the pipelined data-processing component is therefore

```math
T_{\mathrm{pipeline}}
\ge
\max\left(
T_{\mathrm{build}},
\frac{W}{B},
T_{\mathrm{decode}}
\right).
```

Neither expression captures every transport effect. Congestion windows, cancellation, packet loss and head-of-line dependencies must be measured in the final protocol benchmark.

Ocelot wins only if its reductions in computation or sequential dependencies compensate for its additional bytes, memory and verification costs.

---

### 3.2 Regimes where established competitors win

| Workload regime | Favored approach | Reason |
|---|---|---|
| Tiny, tightly bounded differences | Minisketch | Minimal syndrome payload and predictable decoding |
| Predictable differences with maintained algebraic state | Minisketch or BulkSketch | Eliminates repeated cold construction |
| Small known differences with plentiful CPU and expensive bandwidth | Minisketch | Excellent bytes per recovered short identifier |
| Known moderate or large differences | Fixed IBLT or XYZ-Sketch | Lower construction work and efficient provisioned decoding |
| Unknown differences with inexpensive retries | Self-sizing IBLT | Small working memory and adaptive recovery |
| Strongly ordered, clustered changes | Negentropy or RBSR | Prunes unchanged ranges before enumerating differences |
| Existing aggregate B-tree | Indexed RBSR | Avoids a complete source-set scan |
| Existing authenticated repository | MST or Prolly Tree | Reuses persistent structure and authenticity metadata |
| Sender's small set contained in receiver's large candidate set | Graphene | Reduces the reconciliation problem to residual false positives |
| Large difference fraction | Raw sorted identifiers or compressed set exchange | Sketch metadata can exceed direct transfer cost |
| Long contiguous operation histories | Version vectors and CRDT deltas | Compact causal summaries |
| Small sets and network-bound execution | Existing Go RIBLT, riblet or ordinary scanning | Little end-to-end benefit from faster encoding |
| Exact multiset semantics | Multiplicity-aware sketches | XOR-based set semantics discard even multiplicities |
| Native 256-bit identifiers with expensive collision resolution | Full-width RIBLT, authenticated trees or RBSR | Preserves identifier information without a short-ID recovery stage |

#### 3.2.1 Minisketch wins for tiny and predictable differences

**[Model]** For exact-capacity 64-bit identifiers:

| Difference | Minisketch payload | Ocelot Packet-0 BCH payload |
|---:|---:|---:|
| 1 | 8 B | 256 B |
| 2 | 16 B | 256 B |
| 4 | 32 B | 256 B |
| 8 | 64 B | 256 B |
| 16 | 128 B | 256 B |
| 32 | 256 B | 256 B |

A fixed-capacity Packet-0 sketch achieves eight bytes per difference only when all 32 capacity slots are utilized.

If typical application heartbeats contain one or two mutations, transmitting the entire Packet-0 sketch every time is a significant bandwidth penalty.

The strongest competing design is a maintained minisketch with a workload-informed initial capacity, suffix extensions and an exact fallback.

**[Model]** With an initial capacity of eight and an eventual capacity of 32, 64-bit minisketch can transmit 64 bytes initially and 192 additional bytes if necessary. Its final cumulative syndrome payload remains 256 bytes.

If extension requests are rare, the average bandwidth advantage can be substantial.

#### 3.2.2 Fixed IBLTs and XYZ-Sketch win when capacity can be estimated

The rateless property has a computational price. When a practical upper bound exists, a fixed-degree algorithm avoids long per-identifier mapping sequences.

**[Model]** Approximate expected RIBLT contributions for illustrative prefix sizes:

| $`m`$ | RIBLT contributions per source item | Ratio relative to fixed degree 3 |
|---:|---:|---:|
| 16 | 4.88 | 1.63× |
| 64 | 7.52 | 2.51× |
| 256 | 10.26 | 3.42× |
| 1,350 | 13.57 | 4.52× |
| 13,500 | 18.18 | 6.06× |
| 135,000 | 22.78 | 7.59× |

Hardware acceleration may overcome these differences, but cache-local scheduling alone does not change the mapping count.

XYZ-Sketch further narrows the available opportunity by using algebraically stronger cells with low update degree. Its published results make it a necessary baseline for uniformly hashed identifiers with provisioned capacity.

#### 3.2.3 Self-sizing IBLTs win when another pass is affordable

A small fixed IBLT can serve simultaneously as:

- A complete reconciliation attempt for small differences.
- An in-band estimator after failure.
- A guide to the size of a subsequent correcting sketch.

This can outperform an incremental rateless encoder when:

- The input is a large database scan.
- Per-item mapping state is expensive.
- A second scan is sequential and relatively inexpensive.
- The application can tolerate another protocol round.
- Most synchronization attempts fit the first sketch.

The recent [self-sizing measurements](https://arxiv.org/pdf/2608.26537#page=76) establish this as a practical competitor at database scale.

Ocelot's streaming approach must demonstrate a benefit against that specific architecture.

#### 3.2.4 Negentropy wins when differences cluster in ordered storage

The favorable RBSR regime includes:

- Offline clients missing a recent contiguous time interval.
- Social feeds with long shared histories.
- Time-series databases.
- Append-heavy logs.
- Prefix-sharded object stores.
- Replicas missing a small number of contiguous partitions.
- Existing B-tree indexes with efficiently maintained summaries.

Hash-based reconciliation deliberately destroys most ordering information. Its expected mapping workload is largely insensitive to whether the differences are adjacent or dispersed.

Range-based reconciliation can exploit that information directly.

**[Model]** For $`C`$ well-separated difference clusters, balanced fanout $`f`$ and leaf threshold $`t`$, a useful approximate fingerprint-work expression is

```math
F=O\left(Cf\log_f\frac{N}{t}\right),
```

subject to overlap between the traversed paths and the splitting strategy.

When $`C\ll d`$, this can be dramatically cheaper than treating every changed identifier as an independent discrepancy.

The indexed-storage case is especially unfavorable to Ocelot. A preexisting range index can answer a query using only the relevant branches, while a cold unordered sketch must inspect its entire source set.

#### 3.2.5 Merkle Search Trees and Prolly Trees win with existing persistent state

An application already maintaining authenticated or versioned storage receives more than set reconciliation from its tree:

- Stable content-addressed identifiers.
- Incremental update paths.
- Shared immutable historical data.
- Subtree equality checks.
- Authenticated roots and supporting proof structures.
- Integration with storage-level caching.

Introducing a separate rateless sketch duplicates indexing work unless it improves a specific synchronization bottleneck.

For AT Protocol, an application would still require the repository commit and authenticated object graph. Ocelot could assist preliminary discovery, but its comparison must include the existing structural diff and the cost of maintaining additional state.

#### 3.2.6 Graphene, Bloom filtering and direct exchange win under asymmetry

Extreme set-size asymmetry creates a lower bound on symmetric difference size.

**[Model]**

```math
d\ge\lvert N_A-N_B\rvert.
```

If $`N_A\gg N_B`$, the symmetric difference is inherently large. Reconstructing it with a full RIBLT may be considerably more expensive than exchanging the smaller relevant list or applying a one-directional filter.

For block propagation, Graphene benefits from a more specific property. The receiver owns a large candidate collection that already contains almost all items required by the sender.

For generic bidirectional reconciliation, the appropriate fallback depends on which participant needs which identifiers. Sending the smaller set alone does not necessarily inform both participants of every missing identifier.

#### 3.2.7 Raw exchange wins above a calculable difference fraction

**[Model]** Assume one participant sends all $`N`$ identifiers at $`w`$ bytes each and the receiver can compare them locally.

Raw exchange is smaller than RIBLT whenever

```math
wN\lt s\eta d.
```

Thus the approximate crossover is

```math
\frac{d}{N}\gt\frac{w}{s\eta}.
```

For an assumed $`\eta=1.35`$:

| Identifier width | RIBLT cell width | [Model] Raw-list crossover |
|---:|---:|---:|
| 4 B | 16 B | 18.52% |
| 8 B | 16 B | 37.04% |
| 8 B | 20 B | 29.63% |
| 8 B | 24 B | 24.69% |
| 32 B | 40 B | 59.26% |
| 32 B | 48 B | 49.38% |

Sorted integer delta coding, prefix compression or domain-specific list compression can move these crossovers lower.

The comparison is especially important during cold bootstrap, large partition recovery and reconciliation against an empty replica.

#### 3.2.8 CRDT deltas win when causal metadata already describes the difference

Suppose a replica has a contiguous sequence of operations for an actor and knows the last sequence number acknowledged by its peer.

A version vector can identify the missing interval without independently discovering every missing operation identifier.

**[Model]** If the missing operations belong to $`a`$ contiguous actor histories, the control description can scale with $`O(a)`$ instead of $`O(d)`$.

Ocelot is more relevant when:

- History has been compacted or discarded.
- Replicas have arbitrary holes.
- Sets originate independently.
- A previous synchronization relationship is unavailable.
- The objects have no useful causal ordering.

Replacing causal metadata with a generic symmetric-difference sketch would often be a regression.

#### 3.2.9 Existing RIBLT implementations win when CPU is irrelevant

The official Go implementation already supplies:

- Incremental stream generation.
- A fixed-prefix builder.
- Incremental insertion and deletion.
- Generic symbols.
- A small permissively licensed codebase.

Riblet supplies an immediately usable file-oriented command-line workflow.

**[Model]** If a baseline needs 2 ms of CPU processing and the network contributes 100 ms, an idealized 10× CPU improvement changes end-to-end latency from 102 ms to 100.2 ms.

```math
1-\frac{100.2}{102}\approx1.76\%.
```

For workloads of this kind, introducing a new native dependency can be difficult to justify.

---

### 3.3 The proposed Ocelot advantages under scrutiny

#### 3.3.1 L1D-windowed deterministic construction

The most credible optimization is eliminating random-access scheduler overhead while retaining the rateless mapping law.

**[Model]** With a 512-cell working window:

| Physical cell size | Cell-array footprint |
|---:|---:|
| 16 B | 8 KiB |
| 20 B | 10 KiB |
| 24 B | 12 KiB |
| 40 B | 20 KiB |
| 48 B | 24 KiB |

The footprint of the active cell window is only one part of the working set.

If resumable per-item state occupies $`p`$ bytes, retaining that state for all source elements requires

```math
M_{\mathrm{cursor}}=Np.
```

**[Model]** With 24-byte cursor records:

| $`N`$ | Cursor memory |
|---:|---:|
| 100,000 | 2.4 MB |
| 1,000,000 | 24 MB |
| 10,000,000 | 240 MB |
| 100,000,000 | 2.4 GB |

A radix scheduler can replace expensive heap operations with sequential memory traffic. It cannot eliminate the information required to resume a source identifier unless the implementation recomputes mappings or rereads the input.

The essential experiment is to compare:

1. Direct fixed-prefix accumulation.
2. Incremental binary-heap scheduling.
3. Radix-window scheduling with retained cursors.
4. Window regeneration by rescanning input.
5. Fixed-degree initial tables with a rateless tail.

The outcome should include source reads, scheduler bytes, peak RSS and cache misses alongside runtime.

#### 3.3.2 Deterministic cross-ISA mapping

**[Model]** Under independent cell membership with $`\rho(i)=2/(i+2)`$, the probability of no subsequent hit between indices $`i`$ and $`j`$ is

```math
\Pr[\text{no hit in }(i,j]\mid\text{hit at }i]
=
\prod_{k=i+1}^{j}\frac{k}{k+2}
=
\frac{(i+1)(i+2)}{(j+1)(j+2)}.
```

This telescoping expression supports an exact discrete inverse-sampling specification.

For interoperable implementations, the specification should freeze:

- Identifier canonicalization.
- Seed derivation and domain separation.
- Integer sampling and rounding.
- Rejection or endpoint behavior.
- Counter overflow and saturation policy.
- Maximum representable cell index.
- Checksum and syndrome field definitions.
- Serialization endianness.

A deterministic integer sampler is valuable only if its implementation preserves the required distribution and produces identical streams across scalar, x86, ARM and WASM builds.

Compatibility with the existing Go floating-point mapping should be tested explicitly. Mathematical similarity alone does not guarantee byte-for-byte compatibility.

#### 3.3.3 The eight-byte third-syndrome escape

The algebraic observation in the Ocelot proposal is valid.

The initial RIBLT cell contains every identifier's XOR. After subtracting the peer's corresponding cell and cancelling already recovered identifiers, that field is the residual first syndrome.

**[Model]** For exactly two distinct remaining identifiers $`x,y\in\mathbb F_{2^{64}}`$:

```math
S_1=x\oplus y,
\qquad
S_3=x^3\oplus y^3.
```

Using the characteristic-two cubic identity:

```math
S_1^3=S_3\oplus xyS_1.
```

Because distinct identifiers imply $`S_1\ne0`$:

```math
xy=\frac{S_3\oplus S_1^3}{S_1}.
```

The two identifiers are the roots of

```math
z^2\oplus S_1z
\oplus\frac{S_3\oplus S_1^3}{S_1}=0.
```

The extra syndrome occupies eight bytes per reconciliation.

However, several conditions govern whether this is useful.

##### Residual cardinality is not known automatically

A stalled peeling decoder does not necessarily know that exactly two distinct identifiers remain.

The net signed count does not determine the residual cardinality when both directions contain missing items.

The decoder must treat the quadratic result as a candidate, then verify it against the remaining cell data and independent integrity information.

##### The syndrome must be maintained during peeling

The transmitted third syndrome initially represents the whole symmetric difference. Each peeled identifier must also be removed from the syndrome.

**[Model]**

```math
S_{3,\mathrm{residual}}
=
S_{3,\mathrm{initial}}
\oplus
\bigoplus_{x\in D_{\mathrm{peeled}}}x^3.
```

##### The exact two-key stall model

For two independent differing identifiers, peeling cannot start while their participation patterns are identical.

**[Model]** After receiving $`m`$ cells:

```math
P_{\mathrm{stall},2}(m)=
\prod_{i=1}^{m-1}
\left[
\rho(i)^2+(1-\rho(i))^2
\right].
```

| Received cells | [Model] Unresolved probability |
|---:|---:|
| 1 | 100% |
| 2 | 55.56% |
| 3 | 27.78% |
| 4 | 14.44% |
| 5 | 8.02% |

These probabilities describe an ideal independent mapping model. They do not establish the empirical frequency of two-key residuals inside large reconciliations.

##### When the escape saves bandwidth

**[Model]** For a 16-byte cell and an eight-byte global trailer, the escape earns back its bandwidth if it avoids more than half a cell per reconciliation on average.

```math
16E[\Delta m]\gt8.
```

Equivalently:

```math
E[\Delta m]\gt0.5.
```

If it saves cells on only a small fraction of reconciliations, the average transmitted bytes may increase.

Its more compelling benefit could be avoiding a complete additional request–response cycle, but that requires the underlying transport to have stopped at a prefix boundary.

A continuously streaming sender may already have transmitted the next several cells before the receiver completes the algebraic recovery.

#### 3.3.4 Packet-0 PinSketch

**[Model]** The proposed field and capacity give:

```math
32\cdot64=2048\text{ bits}=256\text{ bytes}.
```

A standalone Packet-0 sketch is attractive if the application can maintain it incrementally or build it cheaply.

For comparison against a 16-byte RIBLT at approximately 1.35 coded cells per difference:

```math
256\lt21.6d.
```

Therefore, under this simplified large-difference model, the Packet-0 sketch becomes smaller at around 12 differences and remains sufficient through its capacity of 32.

For tiny differences, a smaller algebraic sketch or early RIBLT prefix may be preferable.

##### Escalation cost

**[Model]** The relative overhead of an unsuccessful 256-byte Packet-0 attempt, compared with an otherwise identical rateless stream, is

```math
\frac{256}{16\lceil1.35d\rceil}.
```

| Difference | Additional Packet-0 payload overhead |
|---:|---:|
| 33 | 35.56% |
| 64 | 18.39% |
| 100 | 11.85% |
| 1,000 | 1.19% |
| 10,000 | 0.119% |
| 100,000 | 0.0119% |

The escalation penalty is largest immediately above the cutoff, exactly where moderately undersized algebraic sketches often occur.

##### Avoid duplicate syndrome transmission

Packet-0 already contains $`S_1`$ and $`S_3`$. A protocol carrying the Packet-0 BCH fields and a separate third-syndrome trailer would duplicate information.

Likewise, the first RIBLT cell's identifier XOR duplicates the first BCH syndrome.

A well-designed combined wire format can reuse these fields, provided their identifier encodings and finite-field representations match.

#### 3.3.5 SIMD implementation limits

Minisketch already employs carryless multiplication. BulkSketch already supplies VPCLMUL/AVX-512 acceleration.

Ocelot's proposed SIMD advantage must therefore be measured against optimized implementations.

**[Model]** A 512-bit `VPCLMULQDQ` instruction performs four independent selected 64×64-bit carryless products within its 128-bit lanes. Eight independent field products require additional instructions or an alternative data arrangement.

Similarly, ARM PMULL operates on selected polynomial operands. Field multiplication throughput depends on instruction scheduling, reduction, register pressure and the surrounding algebra.

The principal useful vectorization targets are:

- Independent syndrome accumulation.
- Batched modular reduction.
- Independent source-identifier hashes.
- Integer skip generation.
- Batched quadratic root validation.
- Independent sketches or independent decoding tasks.

The hardest portions are data-dependent peeling, scatter updates and polynomial factorization with divergent control flow.

A claimed SIMD lane count should never be used directly as a CPU speedup prediction.

---

### 3.4 Why one RTT is a conditional property

Rateless coding removes the requirement to predict the final difference size. That does not eliminate feedback latency automatically.

Three protocol strategies should be distinguished.

| Strategy | [Model] Sequential exchanges | Cost |
|---|---|---|
| Send Packet-0 and wait for an extension request | 1 on success, 2 or more on escalation | Saves speculative bytes, pays feedback latency |
| Send Packet-0 and immediately continue streaming RIBLT | 1 initial request–response dependency | Avoids extension wait, can waste considerable in-flight data |
| Send a predetermined combined prefix | 1 if sufficient | Requires provisioning and a fallback |

#### 3.4.1 Bandwidth-delay product

**[Model]** A continuously transmitting sender can have roughly one bandwidth-delay product outstanding before receiving a stop signal:

```math
W_{\mathrm{BDP}}=BR.
```

| Throughput | RTT | Approximate bandwidth-delay product |
|---:|---:|---:|
| 10 Mbps | 20 ms | 25 KB |
| 10 Mbps | 100 ms | 125 KB |
| 100 Mbps | 20 ms | 250 KB |
| 100 Mbps | 100 ms | 1.25 MB |
| 1 Gbps | 100 ms | 12.5 MB |

Actual overshoot depends on congestion control, sender pacing, flow control, buffer sizes and cancellation behavior.

A sender permitted to stream aggressively can waste far more than the successful sketch prefix.

For example, a 256-byte heartbeat sketch followed by unrestricted speculative transmission on a high-bandwidth WAN connection may lose almost all of its nominal bandwidth advantage.

The relevant benchmark must distinguish:

- Bytes needed by the decoder.
- Bytes handed to the transport.
- Bytes actually transmitted.
- Bytes already in flight at successful decoding.
- Bytes discarded after cancellation.
- Time until one participant learns the difference.
- Time until both participants learn their directional differences.

The strongest realistic one-RTT claim is that a sufficiently supplied stream may complete without an additional application-level capacity negotiation. No unconditional strict one-RTT completion guarantee has been established for arbitrary differences.

---

### 3.5 Break-even analysis for bandwidth and CPU

#### 3.5.1 RIBLT versus correctly provisioned minisketch

**[Model]** At $`d=1{,}000`$ with 64-bit identifiers:

- Minisketch requires 8,000 payload bytes.
- A 16-byte RIBLT with $`m=1{,}350`$ requires 21,600 bytes.
- The difference is 13,600 bytes.

The RIBLT implementation must recover the following additional transmission time through faster processing or fewer sequential dependencies.

| Available throughput | [Model] Additional transmission time |
|---:|---:|
| 1 Mbps | 108.8 ms |
| 10 Mbps | 10.88 ms |
| 100 Mbps | 1.088 ms |
| 1 Gbps | 0.1088 ms |
| 10 Gbps | 0.01088 ms |

At high throughput, a substantial CPU improvement can dominate this bandwidth difference.

At low throughput with a maintained minisketch, the algebraic competitor may retain an end-to-end advantage.

#### 3.5.2 Extra RTT versus extra payload

**[Model]** Suppose an extensible minisketch requires one additional exchange while a rateless stream completes without another request. Ignoring CPU differences, the rateless protocol wins the latency comparison when

```math
R\gt\frac{W_{\mathrm{RIBLT}}-W_{\mathrm{BCH}}}{B}.
```

For 64-bit identifiers and a 16-byte RIBLT at $`\eta=1.35`$:

```math
R\gt\frac{13.6d}{B}.
```

Equivalently:

```math
d\lt\frac{BR}{13.6}.
```

| Throughput | RTT | [Model] Approximate difference crossover |
|---:|---:|---:|
| 1 Mbps | 100 ms | 919 |
| 10 Mbps | 100 ms | 9,191 |
| 100 Mbps | 20 ms | 18,382 |
| 100 Mbps | 100 ms | 91,912 |
| 1 Gbps | 100 ms | 919,118 |

These boundaries assume exactly one saved feedback exchange and no rateless overshoot. They are conditional engineering estimates.

The general rule is that high RTT favors avoiding extensions, while low throughput favors compact algebraic sketches.

#### 3.5.3 Collision-equivalent comparisons

**[Model]** For $`K`$ independent uniformly distributed short identifiers, the approximate probability of at least one collision is

```math
P_{\mathrm{collision}}
\approx
1-\exp\left(-\frac{K(K-1)}{2^{b+1}}\right).
```

| Distinct input identifiers | 32-bit identifiers | 64-bit identifiers |
|---:|---:|---:|
| 100 | Approximately 0.000115% | Approximately $`2.68\times10^{-16}`$ probability |
| 1,000 | Approximately 0.0116% | Approximately $`2.71\times10^{-14}`$ probability |
| 10,000 | Approximately 1.16% | Approximately $`2.71\times10^{-12}`$ probability |
| 1,000,000 | Effectively certain | Approximately $`2.71\times10^{-8}`$ probability |

Which population determines application failure depends on the protocol. Collisions among common elements may cancel, while collisions involving differences or subsequent identifier resolution can cause ambiguity.

Short-ID benchmarks must specify whether they measure:

- Discovery of short identifiers.
- Recovery of original full identifiers.
- Recovery of exact application objects.
- Detection and repair of short-ID collisions.

A 32-bit minisketch and a full 256-bit reconciliation protocol solve different integrity problems unless the shorter representation has an explicit recovery mechanism.

---

### 3.6 Falsifiable Ocelot win envelope

No verified published Ocelot performance measurements were available for the proposed design. The following is a testable target regime.

#### 3.6.1 Candidate workload space

**[Model]** Recommended primary evaluation envelope:

| Dimension | Candidate favorable regime | Unfavorable boundary |
|---|---|---|
| Set size | $`10^5\le N\le10^8`$ | Very small inputs or storage scans dominating all compute |
| Difference | $`1\le d\le10^6`$, unknown in advance | Reliably known, tightly bounded capacity |
| Difference fraction | Primarily $`d/N\le0.05`$ | Approaching the direct-exchange crossover |
| Identifier width | Canonical 64-bit identifiers or recoverable short IDs | Applications demanding immediate full-width authenticated identifiers |
| Distribution | Uniform or weakly clustered hashes | Strong time, path or prefix locality |
| Difference distribution | Heavy-tailed, bimodal or unstable across peers | Narrow and predictable |
| RTT | 20–200 ms | Low-latency local links where retries are cheap |
| Throughput | 10 Mbps–10 Gbps, with explicit pacing tests | Extremely constrained links prioritizing every byte |
| Churn | Frequent updates to reusable immutable snapshots | Compact causal histories or already maintained exact deltas |
| Hardware | Modern x86-64, ARM64 and WASM targets | Hardware without useful vector support |
| Integration | Mixed-language applications needing compatible byte streams | Existing mature native implementation meeting all requirements |

These ranges are proposed experimental conditions. They are not measured crossover points.

#### 3.6.2 Where a structural advantage is plausible

##### Large unordered sets with unknown differences

Ocelot has a credible opportunity when a cold build must reconcile a large unordered collection, the difference could vary substantially across peers, and both endpoints have sufficient memory and bandwidth for a rateless stream.

A successful design would:

- Avoid repeatedly estimating and rebuilding algebraic sketches.
- Avoid the per-item priority-queue cost of the reference incremental encoder.
- Preserve efficient cancellation of common items.
- Incrementally recover differences as symbols arrive.
- Bound memory and speculative transmission explicitly.

The required baselines include the official Go fixed-prefix implementation, modern Rust alternatives, self-sizing fixed IBLT and the fixed-table-plus-tail design.

##### Bimodal synchronization traffic

Consider an application with inexpensive, frequent heartbeats and occasional large discontinuities following network partitions.

A maintained compact BCH sketch can efficiently process the first mode. A rateless fallback can recover the second without selecting an enormous permanent BCH capacity.

**[Model]** If the Packet-0 sketch succeeds with probability $`p`$, a simplified expected payload is

```math
E[W_{\mathrm{hybrid}}]
=
256
+
(1-p)E[W_{\mathrm{tail}}\mid d\gt32]
+
E[W_{\mathrm{overshoot}}].
```

The proposed hybrid must beat the corresponding expected cost of adaptive minisketch, a maintained fixed IBLT and pure rateless encoding.

There is no verified basis for assuming that 95% of real-world synchronization attempts fit a 32-element sketch across unrelated applications. Each workload requires its own empirical distribution.

##### Applications with persistent incremental maintenance

**[Model]** For a maintained RIBLT prefix, expected mutation work is

```math
W_{\mathrm{mutation}}
=2(H_{m+1}-1)
```

cell contributions per insertion or removal.

For a maintained BCH sketch, the corresponding cost is approximately $`c`$ syndrome updates. A fixed-degree IBLT requires $`k`$ cell contributions.

This produces an important ordering:

- Fixed-degree IBLTs generally have the lowest mutation count.
- Short maintained BCH sketches can be economical.
- RIBLT becomes increasingly attractive relative to large-capacity BCH maintenance.

Ocelot's incremental advantage must be demonstrated as throughput per mutation, memory per maintained prefix and synchronization latency under concurrent churn.

##### Portable native integration

The strongest packaging opportunity is a stable, permissively licensed native interface exposing:

- Caller-provided memory and bounded scratch requirements.
- Deterministic scalar and SIMD implementations.
- Stable wire formats.
- Incremental sketch mutation.
- Cancellation and resumable decoding.
- Rust, Go and WASM interoperability.
- Structured error reporting and validation.

Existing competitors cover different subsets of this functionality. A coherent implementation supporting all of them could be valuable even without a universal algorithmic performance advantage.

---

### 3.7 Required benchmark matrix

The following matrix would establish whether the proposed advantages survive controlled comparison.

#### 3.7.1 Input distributions

**[Model]** Proposed benchmark sweep:

| Axis | Values |
|---|---|
| $`N`$ | $`10^4,10^5,10^6,10^7,10^8`$ |
| $`d`$ | $`0,1,2,4,8,16,31,32,33,64,256,10^3,10^4,10^5,10^6`$, where feasible |
| Key widths | 32, 64, 128 and 256 bits |
| Directional balance | Fully one-sided, balanced and highly asymmetric |
| Ordering | Uniform random, append-only, contiguous deletion, prefix-clustered, mixed clusters |
| Capacity estimate | Exact, 25% slack, 2×, 4× and underestimated |
| Churn | Static snapshot, low-rate mutations, sustained updates and partition recovery |
| RTT | 1, 20, 100 and 200 ms |
| Throughput | 1, 10, 100 and 1,000 Mbps, plus unrestricted local transport |
| Loss | Lossless and controlled packet-loss scenarios |
| Memory state | Cold input, warm input, maintained sketch and preexisting ordered index |

#### 3.7.2 Mandatory competitors

| Baseline | Required configuration |
|---|---|
| [yangl1996/riblt](https://github.com/yangl1996/riblt) | Both streaming encoder and direct fixed-prefix sketch |
| [TheFellow/go-riblt](https://github.com/TheFellow/go-riblt) | Matching identifier and checksum semantics |
| [samWighton/rateless_iblt](https://github.com/samWighton/rateless_iblt) | Managed and applicable unmanaged modes |
| [doEggi/do-riblt](https://github.com/doEggi/do-riblt) | Compact count-free representation with disclosed validation semantics |
| [ngerakines/riblt-rs](https://github.com/ngerakines/riblt-rs) | Comparable fixed-width checksum configuration |
| [hoytech/riblet](https://github.com/hoytech/riblet) | Existing file workflow plus a separate fixed-record experiment |
| [bitcoin-core/minisketch](https://github.com/bitcoin-core/minisketch) | Generic and accelerated implementations, exact capacity and protocol-level extension |
| [Bulk-trade/bulksketch](https://github.com/Bulk-trade/bulksketch) | Portable, PCLMUL and VPCLMUL backends |
| [XYZ-Sketch](https://github.com/djwj233/XYZ-Sketch) | Matched identifier widths where supported and explicit recovery probability |
| [Self-sizing IBLT](https://github.com/whitewum/self-sizing) | Initial attempt, estimated retry and direct fallback |
| [hoytech/negentropy](https://github.com/hoytech/negentropy) | Vector, maintained B-tree and persistent aggregated storage |
| Raw exchange | Uncompressed identifiers, sorted delta encoding and application-specific compression |
| Ocelot ablations | Scalar RIBLT, SIMD RIBLT, third-syndrome escape, Packet-0 BCH and combined protocol |

#### 3.7.3 Measurements that must remain separate

| Category | Required measurement |
|---|---|
| Input processing | Source scan time, hashing time and identifiers per second |
| Construction | Cell contributions, field operations, cycles per input identifier |
| Scheduler | Cursor bytes, queue operations, allocations, cache misses and memory bandwidth |
| Peeling | Differences recovered per second, consumed cells and unresolved residual distribution |
| Algebraic recovery | Syndrome accumulation, locator construction, root finding and verification |
| Wire | Exact serialized payload, framing, extensions, retransmission and overshoot |
| Correctness | Decode failures, detected collisions, silent mismatches and fallback outcomes |
| Memory | Peak RSS and incremental bytes per source identifier and per output cell |
| Latency | Median, p95 and p99 completion for one-sided and mutual discovery |
| Maintenance | Insertions and deletions per second, concurrent snapshot cost and refresh frequency |
| Portability | Byte-identical vectors across x86, ARM, scalar and WASM builds |

#### 3.7.4 Statistical requirements

**[Model]** With zero observed silent errors over $`n`$ independent trials, a conventional approximate 95% upper confidence bound on the per-trial error probability is

```math
p_{\mathrm{error}}\lesssim\frac{3}{n}.
```

For $`n=10^6`$:

```math
p_{\mathrm{error}}\lesssim3\times10^{-6}.
```

Zero observed failures across one million trials is therefore an appropriate initial engineering gate. It does not demonstrate cryptographic integrity or a negligible worst-case error probability.

Independent final-set validation, deterministic cross-implementation tests, malformed-input tests and explicit resource bounds remain necessary.

---

### 3.8 Go/no-go criteria for `catid/ocelot`

The original project recommendation proposes an appropriately bounded experiment. Its acceptance criteria should be strengthened to account for the additional competitors identified in this audit.

#### Gate A — Correctness and interoperability

**[Model] Proposed acceptance criteria**

- Zero silent reconciliation mismatches across at least $`10^6`$ randomized and structured trials.
- Byte-identical coded-symbol generation across supported scalar and SIMD implementations.
- Explicit rejection or handling of duplicate identifiers, invalid counters, resource exhaustion and inconsistent snapshots.
- Independent verification of quadratic residual solutions.
- Defined behavior for zero identifiers and short-ID collisions.
- A declared distinction between probabilistic decoding success and validated application-level correctness.

#### Gate B — Construction performance

**[Model] Proposed acceptance criteria**

At $`N=10^6`$, $`d=1{,}000`$, using 64-bit identifiers:

- At most 100 ms for single-core cold construction.
- A stretch target of 30 ms.
- At least 5× the construction throughput of the matched streaming Go/Rust baseline.
- Explicit comparison against the direct Go fixed-prefix implementation.
- Competitive performance against a tuned fixed IBLT and XYZ-Sketch at comparable recovery probability.

**[Model]** Using the idealized 13.5724 million cell contributions:

| Construction target | Required cell contributions/s |
|---|---:|
| 100 ms | 135.72 million |
| 30 ms | 452.41 million |
| 10 ms | 1.357 billion |

Comparisons against Yang's historical 294 ms figure are useful for scale. A performance claim requires the competing implementations to run on the same machine under comparable conditions.

#### Gate C — Serialized bandwidth

**[Model] Proposed acceptance criteria**

For $`d\ge1{,}000`$ under the compact 16-byte profile:

- Mean consumed prefix at or below 1.50 cells per difference.
- Mean serialized bandwidth at or below 24 bytes per difference where the declared accounting permits.
- Separate reporting of p95 and p99 prefix overhead.
- Separate reporting of transport overshoot and application validation bytes.

The proposed third-syndrome trailer introduces a small arithmetic qualification.

**[Model]** At precisely 1.50 cells per difference and $`d=1{,}000`$:

```math
\frac{16\cdot1500+8}{1000}
=24.008\text{ B/difference}.
```

Thus the original simultaneous limits of 1.50 cells per difference and 24 total bytes per difference require slightly better average prefix efficiency once fixed metadata is included.

The wire gate should be evaluated directly from serialized messages.

#### Gate D — Hybrid value

**[Model] Proposed acceptance criteria**

On a declared, reproducible unknown-difference workload, require one of the following:

- At least 20% lower p95 end-to-end reconciliation latency than the better matched alternative.
- At least 10% lower transmitted bytes at matched completion latency and reliability.

The competing alternatives must include:

- Pure optimized RIBLT.
- Capacity-extensible minisketch.
- Vectorized BulkSketch.
- Self-sizing fixed IBLT.
- Appropriate indexed range reconciliation for ordered workloads.

For the third-syndrome mode, additionally record:

```math
P(\text{verified two-key escape}),
\quad
E[\text{cells avoided}],
\quad
P(\text{feedback round avoided}).
```

For Packet-0 mode, record:

```math
P(d\le32),
\quad
P(\text{successful initial decode}),
\quad
E[\text{speculative bytes discarded}].
```

The hybrid should be removed or made opt-in if it repeatedly increases cost relative to the optimized rateless core.

#### Gate E — Memory feasibility

**[Model] Proposed acceptance criteria**

Publish separate memory curves for:

- Predetermined prefix construction.
- Fully incremental streaming.
- Maintained mutable sketches.
- Decoding with and without retained source cursors.

At large $`N`$, a construction strategy should be rejected for the intended deployment if its scheduler state exceeds the application's memory budget, even when its CPU benchmark is favorable.

---

### 3.9 Final competitive assessment

| Proposed advantage | Audit verdict |
|---|---|
| Rateless recovery with unknown differences | Established by prior work and existing implementations. |
| Hybrid IBLT and BCH reconciliation | Established prior art. Specific global-syndrome integration remains worth evaluating. |
| Eight-byte two-key residual completion | Mathematically sound for exactly two distinct residual identifiers. Practical benefit remains unmeasured. |
| SIMD-accelerated PinSketch | Existing direct competition from BulkSketch and minisketch. |
| Heap-free cache-local RIBLT scheduling | Credible engineering opportunity. Must beat existing direct-prefix and block-based implementations. |
| Minimal transmitted bytes | Generally loses to correctly provisioned algebraic sketches. |
| Single-RTT unknown-difference reconciliation | Conditional on transmission policy, available flow control and acceptable speculative bandwidth. |
| High-churn incremental updates | Existing alternatives already support incremental maintenance. Comparative throughput remains open. |
| Cross-language C99 ABI with deterministic wire interoperability | Credible product differentiation. Existing Rust, Python, WASM and C-accessible alternatives reduce the novelty claim. |
| Universal replacement for range reconciliation | Unsupported. Ordered storage and clustered differences frequently favor RBSR. |
| Database-scale cold construction | Promising optimization target with substantial competition from self-sizing and fixed-degree sketches. |

**Recommendation — proceed with a bounded prototype and comparative benchmark campaign.**

The strongest opportunity for `catid/ocelot` is a portable, deterministic, high-throughput reconciliation engine for large unordered sets with unpredictable differences, especially where interactive capacity renegotiation is expensive and CPU-side construction remains a measurable bottleneck.

The decisive result would be a reproducible improvement in end-to-end completion time or serialized bandwidth against contemporary optimized competitors at matched correctness, memory and recovery probability.

Until those measurements exist, Ocelot's advantage remains a falsifiable engineering hypothesis.

---

## 4. Production Adopter Deep-Dive — Real Repositories, Real Parameters & Target `catid/ocelot` API

### 4.1 Real-World Production Systems & GitHub Dependents Survey

**Audit snapshot — December 16, 2026.** The strongest immediate integration opportunities are Nostr relay synchronization, replicated P2P logs, and inventory reconciliation over existing transports. Bitcoin provides an unusually precise protocol and performance target. Its full Erlay implementation remains experimental.

Three evidence categories distinguish implementation facts from engineering projections throughout this section.

- **Verified** — directly inspected source code, protocol specifications, configuration defaults, or repository dependency declarations.
- **Experimental** — published research, simulations, development branches, or unmerged pull requests.
- **Modeled** — proposed Ocelot workloads, operating assumptions, and engineering targets requiring benchmark validation.

#### 4.1.1 Bitcoin Core — Erlay, BIP-330 and Minisketch

**Repositories:** [`bitcoin/bitcoin`](https://github.com/bitcoin/bitcoin), [`bitcoin-core/minisketch`](https://github.com/bitcoin-core/minisketch), [`bitcoin/bips`](https://github.com/bitcoin/bips/blob/master/bip-0330.mediawiki)

**Adoption status:** Integrated Minisketch library and reconciliation negotiation support. Full transaction reconciliation remains under development.

Bitcoin Core provides the best concrete specification for small-difference, latency-sensitive reconciliation between continuously changing sets.

##### Implementation status

| Component | Verified implementation |
|---|---|
| Reconciliation registration | [`src/node/txreconciliation.cpp`](https://github.com/bitcoin/bitcoin/blob/master/src/node/txreconciliation.cpp) implements `TxReconciliationTracker`, per-peer registration, negotiated salt computation and reconciliation roles. |
| P2P negotiation | [`src/net_processing.cpp`](https://github.com/bitcoin/bitcoin/blob/master/src/net_processing.cpp) processes `SENDTXRCNCL` and explicitly identifies Erlay support as incomplete and opt-in. |
| BCH sketch integration | [`src/node/minisketchwrapper.cpp`](https://github.com/bitcoin/bitcoin/blob/master/src/node/minisketchwrapper.cpp) exposes `MakeMinisketch32(size_t capacity)` and `MakeMinisketch32FP(size_t max_elements, uint32_t fpbits)`, with implementation selection through benchmarking. |
| Upstream dependency | Bitcoin Core vendors Minisketch under [`src/minisketch`](https://github.com/bitcoin/bitcoin/tree/master/src/minisketch). Integration history is tracked in [PR #23114](https://github.com/bitcoin/bitcoin/pull/23114) and [issue #30249](https://github.com/bitcoin/bitcoin/issues/30249). |
| Current full prototype | [PR #35591](https://github.com/bitcoin/bitcoin/pull/35591), explicitly marked **DO NOT MERGE**, contains the full experimental reconciliation implementation. Its inspected head was `8b5acf5ceb8e39d3c5ebf7df32a394415f6f76bf`. |

Consequently, describing Erlay as the deployed default transaction-relay mechanism in Bitcoin Core would overstate adoption.

##### Key construction and negotiated salt

[BIP-330](https://github.com/bitcoin/bips/blob/master/bip-0330.mediawiki) reconciles **per-peer sets of transaction announcements**. An element originates from a 32-byte witness transaction identifier, `wtxid`.

The protocol reduces each identifier to a nonzero 32-bit field element.

1. Each peer contributes a random 64-bit salt through `sendtxrcncl`.
2. The peers sort the contributions numerically and serialize them little-endian.
3. A BIP-340 tagged SHA-256 hash using the tag `Tx Relay Salting` produces the shared salt.
4. The first two little-endian 64-bit words become the SipHash-2-4 key.
5. SipHash processes the `wtxid` and produces the short identifier.

```math
\operatorname{shortid}(x)
=
1+\left(\operatorname{SipHash}_{k_0,k_1}(x)
\bmod (2^{32}-1)\right)
```

The exclusion of zero is necessary for Minisketch's field-element representation. The negotiated salt also ensures independent identifier mappings across peer connections.

The experimental implementation maintains a reverse mapping from short IDs to full `Wtxid` values, detects local short-ID collisions, and routes colliding transactions through ordinary inventory announcements. See [`txreconciliation_impl.cpp`](https://github.com/sr-gi/bitcoin/blob/8b5acf5ceb8e39d3c5ebf7df32a394415f6f76bf/src/node/txreconciliation_impl.cpp).

##### Actual Minisketch API

The upstream [C header](https://github.com/bitcoin-core/minisketch/blob/master/include/minisketch.h) exposes the following core operations.

```c
minisketch *minisketch_create(
    uint32_t bits,
    uint32_t implementation,
    size_t capacity);

void minisketch_add_uint64(
    minisketch *sketch,
    uint64_t element);

size_t minisketch_merge(
    minisketch *sketch,
    const minisketch *other_sketch);

size_t minisketch_serialized_size(
    const minisketch *sketch);

void minisketch_serialize(
    const minisketch *sketch,
    unsigned char *output);

void minisketch_deserialize(
    minisketch *sketch,
    const unsigned char *input);

ssize_t minisketch_decode(
    const minisketch *sketch,
    size_t max_elements,
    uint64_t *output);
```

The full Erlay prototype constructs sketches with `MakeMinisketch32`, adds short IDs using `.Add()`, deserializes received sketches, and invokes `.Merge(...).Decode(...)`.

For a capacity of $`c`$, the BIP-330 sketch consists of $`c`$ odd-power syndromes over $`\mathrm{GF}(2^{32})`$. Its serialized payload is exactly $`4c`$ bytes.

| Capacity | Serialized 32-bit sketch | Serialized 64-bit sketch |
|---:|---:|---:|
| 4 | 16 B | 32 B |
| 8 | 32 B | 64 B |
| 16 | 64 B | 128 B |
| 32 | 128 B | 256 B |
| 64 | 256 B | 512 B |
| 256 | 1,024 B | 2,048 B |
| 1,000 | 4,000 B | 8,000 B |

These figures exclude message framing and any additional capacity chosen to reduce decoding false positives.

##### Difference estimation and reconciliation cadence

BIP-330 communicates the initiator's reconciliation-set size and a discrepancy coefficient $`q`$ through `reqrecon`.

For local and remote set sizes $`n_L`$ and $`n_R`$, the suggested initial capacity estimator is

```math
\widehat d =
\lvert n_L-n_R\rvert
+
q\min(n_L,n_R)
+
c
```

The suggested additive margin is $`c=1`$. The coefficient can be learned from the previous successful reconciliation when both sets are nonempty.

```math
q_{\mathrm{next}}=
\frac{d_{\mathrm{previous}}-
\lvert n_L-n_R\rvert}
{\min(n_L,n_R)}
```

BIP-330 transmits $`q`$ as a `uint16` using precision $`2^{15}-1`$ and upward rounding. An empty smaller set requires separate handling.

Three distinct scheduling models deserve separate benchmark treatment.

| Source | Fanout and reconciliation policy | Quantitative parameters |
|---|---|---|
| [Original Erlay paper](https://arxiv.org/pdf/1905.10518) | Public nodes flood through up to eight outbound connections. Each node initiates reconciliation with one outbound peer every second. | Historical model uses 7 tx/s and estimates an average difference of seven elements. Failed decoding triggers bisection. |
| [Bitcoin Core RFC #34542](https://github.com/bitcoin/bitcoin/issues/34542) | Experiments combine fanout to one outbound peer and 10% of inbound peers with reconciliation. | Simulations include eight outbound peers and approximately eight seconds between reconciliation rounds on each outbound link. |
| [Full prototype PR #35591](https://github.com/bitcoin/bitcoin/pull/35591) | Preserves existing full-relay connections and adds four experimental reconciliation-only outbound connections. | 30-second per-peer cycle, fixed $`q=0.25`$, 3,000-element reconciliation-set limit, initial sketch capacity limit of 8,192 and one extension up to twice that capacity. |

The prototype's [benchmark source](https://github.com/sr-gi/bitcoin/blob/8b5acf5ceb8e39d3c5ebf7df32a394415f6f76bf/src/bench/txreconciliation.cpp) models approximately 210 transactions per set over a 30-second interval and exercises a representative sketch capacity of 54.

Its implementation also uses a 16-bit false-positive sizing parameter through `minisketch_compute_capacity` and `minisketch_compute_max_elements`. See the prototype's [public constants](https://github.com/sr-gi/bitcoin/blob/8b5acf5ceb8e39d3c5ebf7df32a394415f6f76bf/src/node/txreconciliation.h) and [implementation limits](https://github.com/sr-gi/bitcoin/blob/8b5acf5ceb8e39d3c5ebf7df32a394415f6f76bf/src/node/txreconciliation_impl.h).

##### Wire protocol and directional recovery

| Message | Direction | Purpose |
|---|---|---|
| `sendtxrcncl` | Both peers | Negotiate version and 64-bit salt contribution before `verack`, alongside `wtxidrelay`. |
| `reqrecon` | Initiator → responder | Send `uint16 set_size` and `uint16 q`. |
| `sketch` | Responder → initiator | Send initial serialized BCH syndromes. |
| `reqsketchext` | Initiator → responder | Request additional capacity after unsuccessful decoding. |
| `sketch` | Responder → initiator | Send the additional syndromes for the original snapshot. |
| `reconcildiff` | Initiator → responder | Report success or failure and request missing short IDs through `ask_shortids`. |
| `inv` | Both peers | Announce the required full transaction identifiers or perform fallback flooding. |

The connection initiator becomes the reconciliation initiator. Both peers preserve reconciliation snapshots so an extension refers to the same set as the original sketch.

The original paper uses **bisection** after an underestimate. BIP-330 specifies **sketch extension** and subsequent inventory fallback. These are distinct strategies.

Minisketch returns the unordered symmetric difference. The caller classifies each recovered ID using its local membership index.

- `have_only` becomes an outgoing transaction announcement.
- `need_only` becomes a request to the remote peer.
- An unsuccessful extension triggers ordinary inventory exchange.

**Ocelot implication:** Support native 32-bit identifiers, caller-controlled snapshots, directional differences, bounded decoding, explicit uncertainty, and continuation without reconstructing the entire initial sketch. Minisketch with capacity extension is a mandatory competitive baseline.

---

#### 4.1.2 Nostr — strfry, NIP-77 and Negentropy

**Repositories:** [`hoytech/strfry`](https://github.com/hoytech/strfry), [`hoytech/negentropy`](https://github.com/hoytech/negentropy), [`nostrdevkit/nostr`](https://github.com/nostrdevkit/nostr), [`fiatjaf/khatru`](https://github.com/fiatjaf/khatru), [`nbd-wtf/nostr-tools`](https://github.com/nbd-wtf/nostr-tools)

**Adoption status:** Implemented relay and client synchronization with multiple independent language implementations.

Nostr is the clearest production integration target for Ocelot's large-set, unknown-difference mode. Existing clients already distinguish inventory discovery from event transfer.

##### Record schema and ordering

[NIP-01](https://github.com/nostr-protocol/nips/blob/master/01.md) defines the event ID as the SHA-256 digest of the canonical serialized event. Its `created_at` field is a Unix timestamp in seconds.

[NIP-77](https://github.com/nostr-protocol/nips/blob/master/77.md) defines the inventory record used by Negentropy.

| Field | Width | Semantics |
|---|---:|---|
| `timestamp` | 8 B | Unsigned 64-bit numeric timestamp |
| `id` | 32 B | Cryptographic event identifier |
| Logical record | **40 B** | Excludes index, allocator and container overhead |

Records are sorted by ascending timestamp and then lexicographically by event ID. The maximum unsigned 64-bit timestamp is reserved as an infinity bound.

The protocol recursively subdivides ordered ranges. Each range carries one of three payload types.

| Mode | Payload |
|---|---|
| `Skip` | No inventory data |
| `Fingerprint` | 16-byte digest of the range's IDs and cardinality |
| `IdList` | Explicit event IDs |

The range fingerprint accumulates little-endian event IDs modulo $`2^{256}`$, appends the range cardinality as a variable-length integer, hashes the result with SHA-256, and retains the first 16 bytes.

This makes an ordered inventory with efficient range aggregation particularly valuable.

##### WebSocket messages

NIP-77 transports hexadecimal Negentropy messages inside JSON arrays.

```json
["NEG-OPEN", "sync-1", {"kinds":[1]}, "61..."]
```

```json
["NEG-MSG", "sync-1", "61..."]
```

```json
["NEG-ERR", "sync-1", "blocked: unsupported filter"]
```

```json
["NEG-CLOSE", "sync-1"]
```

The abbreviated hexadecimal strings illustrate the envelope. Protocol version 1 uses byte `0x61`.

The client learns which event IDs are missing in either direction. Ordinary Nostr `EVENT` and `REQ` messages subsequently transfer the actual events, potentially while reconciliation continues.

##### Verified frame-size limits

| Implementation | Verified limit or default |
|---|---:|
| [`hoytech/negentropy` C++ constructor](https://github.com/hoytech/negentropy/blob/master/cpp/negentropy.h) | `frameSizeLimit = 0` means unlimited. Nonzero values below 4,096 are rejected. |
| [`strfry` sync client](https://github.com/hoytech/strfry/blob/master/src/apps/mesh/cmd_sync.cpp) | 60,000 B outgoing binary Negentropy target, configurable through `--frame-size-limit`. |
| [`strfry` relay](https://github.com/hoytech/strfry/blob/master/src/apps/relay/RelayNegentropy.cpp) | Constructs its reconciliation engine with a 500,000 B limit. |
| [`strfry.conf`](https://github.com/hoytech/strfry/blob/master/strfry.conf) | 131,072 B maximum incoming WebSocket payload and 1,000,000 default `maxSyncEvents`. |
| [`nostr-tools/nip77.ts`](https://github.com/nbd-wtf/nostr-tools/blob/master/nip77.ts) | 60,000 B default, 4,096 B minimum. |
| [Rust Nostr SDK constants](https://github.com/nostrdevkit/nostr/blob/master/nostr-sdk/src/relay/constants.rs) | 60,000 B Negentropy limit, 100-event download batches and upload watermarks of 50 and 100. |

The distinction between binary payload size and serialized WebSocket size is material. A 60,000-byte Negentropy message requires approximately 120,000 ASCII bytes before JSON framing.

NIP-77 does not impose a universal 64 KiB WebSocket limit. Implementations choose their own limits.

##### How strfry maintains reconciliation inventories

The [strfry architecture](https://github.com/hoytech/strfry/blob/master/docs/architecture.md) uses LMDB-backed data and packed indexable event metadata. Full event JSON is maintained separately.

The [relay reconciliation implementation](https://github.com/hoytech/strfry/blob/master/src/apps/relay/RelayNegentropy.cpp) supports two materially different execution paths.

1. **Ad hoc filtered inventory.** Query the event database, insert matching `(created_at, id)` pairs into a `negentropy::storage::Vector`, and seal the vector before processing reconciliation messages.
2. **Precomputed inventory.** Match a registered filter to a `treeId` and use `negentropy::storage::BTreeLMDB` directly. Subsequent messages can reopen the relevant database-backed view.

The [vector implementation](https://github.com/hoytech/negentropy/blob/master/cpp/negentropy/storage/Vector.h) sorts records during `seal()`. The [B-tree implementation](https://github.com/hoytech/negentropy/blob/master/cpp/negentropy/storage/btree/core.h) provides ordered iteration, lower-bound lookup, and range fingerprinting using accumulated subtree information.

The C++ initiator API already expresses the desired directional semantics.

```cpp
std::optional<std::string> reconcile(
    std::string_view query,
    std::vector<std::string>& haveIds,
    std::vector<std::string>& needIds);
```

This API has a direct analogue in multiple downstream implementations.

| Repository | Verified integration |
|---|---|
| [`hoytech/strfry`](https://github.com/hoytech/strfry/blob/master/.gitmodules) | Direct `hoytech/negentropy` Git submodule and C++ reconciliation calls. |
| [`rust-nostr/nostr`](https://github.com/rust-nostr/nostr) | Repository now redirects to `nostrdevkit/nostr`. Its [sync implementation](https://github.com/nostrdevkit/nostr/blob/master/nostr-sdk/src/relay/api/sync.rs) calls `Negentropy::borrowed` and `reconcile_with_ids`, returning separate local, remote, sent and received event sets. |
| [`fiatjaf/khatru`](https://github.com/fiatjaf/khatru/blob/master/negentropy.go) | Imports `github.com/nbd-wtf/go-nostr/nip77/negentropy` and its vector storage, populating it with `event.CreatedAt` and `event.ID`. The [repository README](https://github.com/fiatjaf/khatru) identifies maintenance mode and the successor Go module. |
| [`nbd-wtf/nostr-tools`](https://github.com/nbd-wtf/nostr-tools/blob/master/nip77.ts) | TypeScript implementation with `NegentropyStorageVector`, `Negentropy`, `NegentropySync` and separate `onhave` and `onneed` callbacks. |
| [`andotherstuff/pensieve`](https://github.com/andotherstuff/pensieve/blob/master/docs/negentropy_worker.md) | Documents a bounded, download-only NIP-77 worker with up to 250,000 inventory records and a 900-second window per job. |

##### Relay scale and difference distribution

Inventory cardinality depends heavily on filter selection, retention, relay specialization and synchronization history.

A [published relay survey](https://github.com/chr15m/nostr-relay-research) reports one relay returning approximately 2.25 million events for NIP-65 alone. The [`v0l/nostrsearch` project](https://github.com/v0l/nostrsearch/blob/master/README.md) identifies an archival target corpus of approximately 900 million events.

Those observations establish the relevance of large inventories. They do not establish the typical difference between two arbitrary relays.

| Inventory size | Packed 40-byte records | Packed 32-byte IDs | Packed 64-bit short IDs |
|---:|---:|---:|---:|
| 10,000 | 0.40 MB | 0.32 MB | 0.08 MB |
| 100,000 | 4 MB | 3.2 MB | 0.8 MB |
| 1,000,000 | 40 MB | 32 MB | 8 MB |
| 10,000,000 | 400 MB | 320 MB | 80 MB |

These are minimum raw storage requirements, excluding indexes, mapping tables, timestamps retained alongside short IDs, and allocator overhead.

**Modeled workload envelope**

- Recently synchronized relay windows — $`d=0`$–$`100`$.
- Periodic synchronization — $`d=100`$–$`10^4`$.
- Historical backfill or extended interruption — $`d=10^4`$–$`10^6`$.
- Inventory cardinality — $`N=10^4`$–$`10^7`$ and beyond, with partitioned reconciliation for large archives.

A representative production histogram of $`d`$ across Nostr relays was not confirmed. The benchmark suite should explicitly include temporally clustered differences because Negentropy benefits from ordered range locality.

**Ocelot implication:** Provide independent timestamp metadata, native 32-byte event-ID reconciliation, a batched cold builder, a mutable inventory mode, caller-defined frame budgets and directional output. Integration requires a separately negotiated protocol extension. Existing NIP-77 peers must continue receiving valid Negentropy messages.

---

#### 4.1.3 Iroh — Range-based document reconciliation over QUIC

**Repositories:** [`n0-computer/iroh`](https://github.com/n0-computer/iroh), [`n0-computer/iroh-docs`](https://github.com/n0-computer/iroh-docs), [`n0-computer/iroh-blobs`](https://github.com/n0-computer/iroh-blobs), [`n0-computer/iroh-willow`](https://github.com/n0-computer/iroh-willow)

**Adoption status:** Implemented range reconciliation, signed document synchronization and content-addressed transfer in distinct Rust protocol crates.

##### Document identity and record structure

The [`iroh-docs` synchronization source](https://github.com/n0-computer/iroh-docs/blob/main/src/sync.rs) represents a document entry through a `RecordIdentifier` and a `Record`.

| Component | Representation |
|---|---|
| Namespace | 32 bytes |
| Author | 32 bytes |
| User key | Variable-length byte sequence |
| Content hash | 32-byte BLAKE3 digest |
| Content length | `u64` |
| Timestamp | `u64`, microseconds since Unix epoch |
| Authentication | Separate namespace and author signatures on signed entries |

The identifier concatenates the namespace, author and user key. A record's ordering considers timestamp followed by content hash.

The fingerprint for an entry hashes the namespace, author, key, big-endian timestamp and content hash with BLAKE3.

Consequently, reconciling content hashes alone would lose document identity and version semantics. Two different document keys may legitimately reference the same blob.

##### Range-based synchronization algorithm

[`src/ranger.rs`](https://github.com/n0-computer/iroh-docs/blob/main/src/ranger.rs) defines the reconciliation abstraction using `RangeEntry`, `RangeKey`, `RangeValue`, `Store`, `Fingerprint`, `RangeFingerprint`, `RangeItem` and `MessagePart`.

The implementation exchanges two principal message types.

- `RangeFingerprint` communicates a range and its 32-byte fingerprint.
- `RangeItem` communicates entries with content-availability information and a `have_local` indicator.

The default configuration uses a split factor of two and a maximum explicit set size of one before further subdivision. The [filesystem store](https://github.com/n0-computer/iroh-docs/blob/main/src/store/fs.rs) computes a range fingerprint by XOR-aggregating entry fingerprints.

The protocol therefore shares the ordered-range reconciliation family with Negentropy while using its own data model, fingerprint construction, and wire format.

##### Transport and incremental updates

| Component | Verified behavior |
|---|---|
| [`iroh-docs/src/net.rs`](https://github.com/n0-computer/iroh-docs/blob/main/src/net.rs) | Negotiates ALPN `/iroh-sync/1` and opens or accepts a QUIC bidirectional stream. |
| [`iroh-docs/src/net/codec.rs`](https://github.com/n0-computer/iroh-docs/blob/main/src/net/codec.rs) | Uses Tokio asynchronous I/O, `FramedRead`, `FramedWrite`, `postcard` serialization and a four-byte big-endian length prefix. The inspected maximum message size is 1 GiB. |
| [`iroh-docs/src/engine/live.rs`](https://github.com/n0-computer/iroh-docs/blob/main/src/engine/live.rs) | Coordinates document synchronization, peer discovery, resynchronization and gossip broadcasts. |
| [`iroh-docs/src/engine/gossip.rs`](https://github.com/n0-computer/iroh-docs/blob/main/src/engine/gossip.rs) | Processes incremental `Op::Put`, `Op::ContentReady` and `Op::SyncReport` messages. |
| [`iroh-blobs`](https://github.com/n0-computer/iroh-blobs) | Transfers BLAKE3-verified blob data, byte ranges and blob sequences over QUIC. |
| [`iroh-blobs/Cargo.toml`](https://github.com/n0-computer/iroh-blobs/blob/main/Cargo.toml) | Includes `range-collections` and separate browser-WASM dependency configuration. |
| [`iroh-willow`](https://github.com/n0-computer/iroh-willow) | Separate experimental implementation of Willow, Meadowcap and confidential synchronization. |

The 1 GiB codec maximum is a defensive implementation bound. It is unsuitable as an Ocelot default allocation size.

The Iroh [`ProtocolHandler`](https://github.com/n0-computer/iroh/blob/main/iroh/src/protocol.rs) interface requires `Send + Sync + Debug + 'static`, with asynchronous connection handlers returning `Send` futures.

**Ocelot implication:** Publish an independent `iroh-ocelot` protocol crate with an explicitly versioned ALPN. Reconcile immutable entry fingerprints or blob inventories, then delegate object retrieval and verification to the existing application.

The adapter should preserve document signatures, namespace authorization, conflict resolution, content availability and application-specific deletion semantics. It should also support Tokio without making a runtime mandatory for the underlying codec.

`range-collections` is useful for representing available byte intervals. Meadowcap governs authorization. Neither serves as a generic replacement for Ocelot's inventory-difference engine.

---

#### 4.1.4 Bluesky Indigo and Dolt — Authenticated trees versus inventory reconciliation

##### Bluesky AT Protocol

**Repository:** [`bluesky-social/indigo`](https://github.com/bluesky-social/indigo)

AT Protocol repositories use Merkle Search Trees (MSTs) to organize records by their logical repository paths and commit to their contents.

The [MST diff implementation](https://github.com/bluesky-social/indigo/blob/main/mst/diff.go) exposes

```go
func DiffTrees(
    ctx context.Context,
    bs cbor.IpldBlockstore,
    from, to cid.Cid,
) ([]*DiffOp, error)
```

`DiffOp` carries old and new CIDs. The algorithm compares tree entries, skips equal entries and expands differing subtrees to identify record changes.

The [current MST encoding](https://github.com/bluesky-social/indigo/blob/main/atproto/repo/mst/encoding.go) uses CIDv1 with DAG-CBOR and SHA2-256. The digest occupies 32 bytes. A complete CID also includes its encoding and multihash information.

The [AT Protocol synchronization specification](https://atproto.com/specs/sync) defines two complementary data paths.

| Path | Mechanism | Role |
|---|---|---|
| Live synchronization | `com.atproto.sync.subscribeRepos` | WebSocket firehose with CBOR messages and sequence-based resumption. |
| Catch-up and repository export | `com.atproto.sync.getRepo` | HTTP CAR file containing repository records, MST nodes and signed commit data. |

A repository's signed commit authenticates a tree root. An unordered set of record content hashes cannot independently establish record placement, deletion, ordering or completeness relative to that root.

**Ocelot opportunity:** Compare inventories of already authenticated blocks or identify missing content-addressed objects between caches. Retain signed commits and MST verification as the source of truth.

##### Dolt Prolly Trees

**Repository:** [`dolthub/dolt`](https://github.com/dolthub/dolt)

Dolt stores ordered tuple maps using content-addressed Prolly Trees.

Its [`tuple_map.go`](https://github.com/dolthub/dolt/blob/main/go/store/prolly/tuple_map.go) exposes

```go
func DiffMaps(
    ctx context.Context,
    from, to Map,
    considerAllRowsModified bool,
    cb tree.DiffFn,
) error
```

The implementation delegates to ordered-tree diffing. Its [tree differ](https://github.com/dolthub/dolt/blob/main/go/store/prolly/tree/diff.go) advances paired cursors and skips common portions of the tree when parent structures match.

An important width correction follows from the [Dolt hash implementation](https://github.com/dolthub/dolt/blob/main/go/store/hash/hash.go).

- Binary hash width — **20 bytes**.
- Hash algorithm — first 20 bytes of SHA-512.
- Encoded hash-string length — 32 characters.

The 32-character representation must not be mistaken for a 32-byte digest.

**Ocelot opportunity:** Reconcile missing chunks between independent stores, backup inventories or caches. Preserve Prolly Trees for ordered row diffs, structural sharing, version history and merge semantics.

| Requirement | Authenticated or content-addressed tree | Ocelot |
|---|---|---|
| Discover unordered missing objects | Supported through traversal | Primary use case |
| Skip identical persistent subtrees | Native | Requires separate inventory representation |
| Authenticate repository state | Native when rooted in a trusted commitment | External verification required |
| Preserve ordered key-value semantics | Native | Application responsibility |
| Efficiently reconcile unknown differences over a high-RTT link | Depends on tree availability and traversal | Primary optimization target |
| Support independent stores without shared tree structure | Potentially expensive | Strong fit |

---

#### 4.1.5 Local-first CRDT engines — Automerge, Loro and Yjs

Local-first replication exposes a second important workload shape. A replica may exchange a handful of edits during an active session and subsequently reconnect with a large, unpredictable backlog.

The existing engines already exploit causal structure. Ocelot's strongest opportunity is collection-level discovery, sparse-history repair and inventory synchronization across many documents.

##### Automerge

**Repository:** [`automerge/automerge`](https://github.com/automerge/automerge)

The [Rust synchronization implementation](https://github.com/automerge/automerge/blob/main/rust/automerge/src/sync.rs) maintains synchronization state per peer and exchanges messages containing heads, explicit requests, inventory summaries and serialized changes.

| Structure | Meaning |
|---|---|
| `heads: Vec<ChangeHash>` | Current causal frontier |
| `need: Vec<ChangeHash>` | Explicitly requested changes |
| `have: Vec<Have>` | Summary of locally available changes |
| `changes: ChunkList` | Changes supplied to the peer |
| `Have.last_sync` | Previously shared heads |
| `Have.bloom` | Bloom filter summarizing subsequent changes |

The [`Have` structure](https://github.com/automerge/automerge/blob/main/rust/automerge/src/sync/state.rs) combines previously synchronized heads with an approximate inventory. The [Bloom filter implementation](https://github.com/automerge/automerge/blob/main/rust/automerge/src/sync/bloom.rs) summarizes hashes, while subsequent protocol exchanges resolve missing dependencies.

The [core types](https://github.com/automerge/automerge/blob/main/rust/automerge/src/types.rs) define `ChangeHash` as 32 bytes. Operation identity combines a counter with an actor identity, whose external representation can be variable-length. The [external identifier representation](https://github.com/automerge/automerge/blob/main/rust/automerge/src/exid.rs) includes a `u64` counter and `ActorId`.

**Integration fit:** Reconcile change-hash inventories for sparse or fragmented histories, or reconcile a collection-level inventory of `(document_id, heads_digest)` before invoking normal Automerge synchronization.

##### Loro

**Repository:** [`loro-dev/loro`](https://github.com/loro-dev/loro)

Loro's [common types](https://github.com/loro-dev/loro/blob/main/crates/loro-common/src/lib.rs) define `PeerID` as `u64` and `Counter` as `i32`. Its [version-vector implementation](https://github.com/loro-dev/loro/blob/main/crates/loro-internal/src/version.rs) maps peer identities to counters.

The public [Rust API](https://github.com/loro-dev/loro/blob/main/crates/loro/src/lib.rs) supports obtaining an operation-log version vector and exporting updates since a specified version.

```rust
let vv = remote.oplog_vv();
let delta = local.export(ExportMode::updates(&vv))?;
remote.import(&delta)?;
```

Loro also supports [shallow snapshots](https://github.com/loro-dev/loro/blob/main/crates/loro/README.md) through `ExportMode::shallow_snapshot(&frontiers)`. These retain document state while discarding selected historical detail.

When peer histories consist of contiguous counter prefixes, version vectors can describe missing work using a small number of integers. Enumerating every operation in a generic set would sacrifice that compression.

**Integration fit:** Discover differing documents, missing snapshot chunks or sparse operation inventories. Preserve version vectors and shallow-snapshot recovery when causal history has been compacted.

##### Yjs

**Repositories:** [`yjs/yjs`](https://github.com/yjs/yjs), [`yjs/y-protocols`](https://github.com/yjs/y-protocols)

Yjs identifies structures through a client ID and continuously advancing clock. Its [`ID` implementation](https://github.com/yjs/yjs/blob/main/src/utils/ID.js) encodes both values as variable-length unsigned integers.

The [synchronization protocol](https://github.com/yjs/y-protocols/blob/master/src/sync.js) uses three message types.

| Message | Numeric type | Operation |
|---|---:|---|
| `SyncStep1` | 0 | Send `Y.encodeStateVector(doc)`. |
| `SyncStep2` | 1 | Return `Y.encodeStateAsUpdate(doc, encodedStateVector)`. |
| `Update` | 2 | Apply incremental updates through `Y.applyUpdate`. |

The [update encoding implementation](https://github.com/yjs/yjs/blob/main/src/utils/encoding.js) supports computing updates relative to the recipient's state vector.

A state vector summarizes per-client contiguous history. Deletions and structural dependencies remain part of the update encoding.

**Integration fit:** Browser-side collection discovery, document cache synchronization and missing-object inventories. Retain ordinary Yjs state-vector synchronization for individual documents.

##### Browser and mobile constraints

None of the three inspected projects establishes a universal maximum download size or memory allowance for an additional WASM reconciliation library.

The following are proposed Ocelot acceptance targets.

| Resource | Proposed target |
|---|---:|
| Compressed scalar WASM codec | ≤100 KiB |
| Compressed SIMD128 WASM codec | ≤150 KiB |
| Default browser reconciliation scratch budget | 8 MiB |
| Optional large-document scratch budget | 32 MiB |
| Default incremental processing quantum | ≤4 ms per browser scheduling slice |
| Hot-path heap allocations | 0 after initialization |
| JavaScript interoperability | Typed arrays and contiguous linear-memory views |

**Modeled difference distribution:** Active sessions exercise $`d=0`$–$`10`$ operations. Offline reconnects exercise $`d=10^3`$–$`10^5`$ operations. These values define stress-test regimes. Cross-project production measurements establishing their frequency were not confirmed.

A benchmark must distinguish operation differences, change-hash differences, document-head differences and missing snapshot chunks. Their cardinalities can differ by orders of magnitude.

---

#### 4.1.6 Blockchain and P2P mempool and gossip synchronization

The surveyed ecosystems use a combination of full transaction propagation, hash announcements, explicit requests, Bloom-filter anti-entropy, sequence tracking and missing-block retrieval.

The immediate Ocelot opportunity is an additional inventory-repair mechanism that preserves existing low-latency propagation paths.

##### Ethereum execution clients

**Repositories:** [`ethereum/go-ethereum`](https://github.com/ethereum/go-ethereum), [`paradigmxyz/reth`](https://github.com/paradigmxyz/reth)

Geth's [ETH protocol structures](https://github.com/ethereum/go-ethereum/blob/master/eth/protocols/eth/protocol.go) define transaction announcements containing parallel arrays of transaction types, encoded sizes and hashes.

```go
type NewPooledTransactionHashesPacket71 struct {
    Types  []byte
    Sizes  []uint32
    Hashes []common.Hash
}
```

The inspected ETH/72 variant adds a custody bitmap. Geth's [`common.Hash`](https://github.com/ethereum/go-ethereum/blob/master/common/types.go) is a 32-byte value.

The transaction discovery path uses three message codes.

| Message | Code | Function |
|---|---:|---|
| `NewPooledTransactionHashes` | `0x08` | Advertise available transaction hashes and associated metadata. |
| `GetPooledTransactions` | `0x09` | Request selected transactions. |
| `PooledTransactions` | `0x0a` | Return transaction data. |

Geth's [`BroadcastTransactions`](https://github.com/ethereum/go-ethereum/blob/master/eth/handler.go) selects approximately the square root of the peer count for direct propagation of eligible transactions. Remaining eligible peers receive announcements. Blob transactions and transactions larger than 4,096 bytes follow the announcement path.

The [transaction fetcher](https://github.com/ethereum/go-ethereum/blob/master/eth/fetcher/tx_fetcher.go) contains representative operating constraints.

- Maximum retrieval batch — 256 transactions.
- Arrival allowance before fetching an announcement — 500 ms.
- Scheduling slack — 100 ms.
- Explicit fetch timeout — 5 seconds.

Reth's [announcement-processing implementation](https://github.com/paradigmxyz/reth/blob/main/crates/net/network/src/transactions/announcement.rs) handles ETH/66, ETH/68 and ETH/72 variants, deduplicates transaction hashes and retains relevant announcement metadata.

**Ocelot implication:** Reconcile 32-byte inventory IDs or compact salted representations over bounded time windows. Preserve transaction type, size, validation and retrieval through the existing protocol. A missed or delayed transaction can have greater application cost than the bytes saved by reconciliation.

##### libp2p GossipSub

**Repositories:** [`libp2p/specs`](https://github.com/libp2p/specs/blob/master/pubsub/gossipsub/gossipsub-v1.0.md), [`libp2p/go-libp2p-pubsub`](https://github.com/libp2p/go-libp2p-pubsub)

GossipSub combines eager message propagation with metadata-based repair.

- `IHAVE` advertises message identifiers available from a peer.
- `IWANT` requests identifiers missing from the recipient's cache.
- The responding peer returns eligible cached messages.

The [Go implementation](https://github.com/libp2p/go-libp2p-pubsub/blob/master/gossipsub.go) exposes `handleIHave` and `handleIWant` and defines the following defaults.

| Parameter | Default |
|---|---:|
| `GossipSubHeartbeatInterval` | 1 second |
| `GossipSubMaxIHaveLength` | 5,000 |
| `GossipSubMaxIHaveMessages` | 10 |
| `GossipSubIWantFollowupTime` | 3 seconds |

Message-ID width depends on the application.

| Ecosystem | Verified ID construction |
|---|---|
| [Generic Go libp2p PubSub](https://github.com/libp2p/go-libp2p-pubsub/blob/master/pubsub.go) | Default concatenation of sender identity and sequence number. Variable width. |
| [Ethereum consensus GossipSub](https://github.com/ethereum/consensus-specs/blob/master/specs/altair/p2p-interface.md) | First 20 bytes of a domain-separated SHA-256 digest incorporating topic and message data. |
| [Celestia node](https://github.com/celestiaorg/celestia-node/blob/main/nodebuilder/p2p/pubsub.go) | `blake2b.Sum256(m.GetData())`, producing a 32-byte ID. |

A generic claim that GossipSub uses 32-byte message IDs would therefore be inaccurate.

##### Solana, Commonware, Aptos and Sui

| Ecosystem | Verified source and synchronization mechanism | Ocelot opportunity |
|---|---|---|
| **Solana / Agave** | [`crds_gossip_pull.rs`](https://github.com/anza-xyz/agave/blob/master/gossip/src/crds_gossip_pull.rs) implements anti-entropy through `CrdsFilter`, `Bloom<Hash>` and masked partitions. [`protocol.rs`](https://github.com/anza-xyz/agave/blob/master/gossip/src/protocol.rs) defines pull requests, pull responses and push messages. The [Solana hash type](https://github.com/anza-xyz/solana-sdk/blob/master/hash/src/lib.rs) is 32 bytes. | Compare exact CRDS inventory repair against repeated probabilistic Bloom-filter exchanges. CRDS gossip and transaction forwarding are distinct workloads. |
| **Commonware** | [`broadcast/src/lib.rs`](https://github.com/commonwarexyz/monorepo/blob/main/broadcast/src/lib.rs) provides a generic `Broadcaster` abstraction with application-defined message and recipient types. The [stateful application machinery](https://github.com/commonwarexyz/monorepo/blob/main/glue/src/stateful/mod.rs) allows proposal data to originate from a mempool. | External reconciliation primitive for application-defined inventories. A universal Commonware mempool synchronization wire protocol was not confirmed. |
| **Aptos** | [`MempoolSyncMsg`](https://github.com/aptos-labs/aptos-core/blob/main/mempool/src/shared_mempool/network.rs) carries `BroadcastTransactionsRequest`, `BroadcastTransactionsRequestWithReadyTime` and acknowledgements with retry and backoff fields. The [configuration](https://github.com/aptos-labs/aptos-core/blob/main/config/src/config/mempool_config.rs) sets a default capacity of 2,000,000 and a 300-transaction shared-mempool batch size. | Inventory repair after interruption or divergent peer state, preserving the existing batch delivery and acknowledgements. |
| **Sui** | [`TransactionDigest`](https://github.com/MystenLabs/sui/blob/main/crates/sui-types/src/digests.rs) wraps a 32-byte digest. Consensus uses [block subscriptions](https://github.com/MystenLabs/sui/blob/main/consensus/core/src/subscriber.rs) and an explicit [missing-block synchronizer](https://github.com/MystenLabs/sui/blob/main/consensus/core/src/synchronizer.rs). | Explore missing-object or block-cache reconciliation. A shared Ethereum-style transaction-pool reconciliation protocol was not confirmed. |

##### Active research and implementation proposals

| Proposal | Status and relevance |
|---|---|
| [Bitcoin Core #35591](https://github.com/bitcoin/bitcoin/pull/35591) | Open experimental implementation of BCH-based transaction reconciliation with sketch extensions. |
| [Bitcoin Core #34542](https://github.com/bitcoin/bitcoin/issues/34542) | Open conceptual discussion of Erlay's bandwidth, latency, fanout and implementation trade-offs. |
| [DXOS #13524](https://github.com/dxos/dxos/pull/13524) | Open experimental RIBLT synchronization of document IDs and heads, including tick-based network simulation. |
| [ScyllaDB #32971](https://github.com/scylladb/scylladb/pull/32971) | Open row-repair proposal using fixed invertible Bloom lookup tables, independent result verification and list fallback. Its authors also evaluated RIBLT and PinSketch. |

The audit did not confirm an active upstream RIBLT or PinSketch integration PR in Geth, Reth, Agave, go-libp2p-pubsub, Celestia, Aptos or Sui.

The proposed **1,000–50,000 insertions and deletions per second** workload is a high-churn engineering envelope. The inspected sources do not establish it as a measured typical rate across these networks.

---

#### 4.1.7 Verified GitHub dependents, downstream integrators and ports

Dependency declarations, independent implementations, forks and research references provide different levels of adoption evidence. The following inventory distinguishes them explicitly.

##### `yangl1996/riblt`

The [official Go implementation](https://github.com/yangl1996/riblt) provides generic encoders, decoders and sketches.

Its [decoder](https://github.com/yangl1996/riblt/blob/master/decoder.go) exposes the relevant incremental operations.

```go
func (d *Decoder[T]) AddSymbol(s T)
func (d *Decoder[T]) AddCodedSymbol(c CodedSymbol[T])
func (d *Decoder[T]) TryDecode()
func (d *Decoder[T]) Decoded() bool
func (d *Decoder[T]) Local() []HashedSymbol[T]
func (d *Decoder[T]) Remote() []HashedSymbol[T]
func (d *Decoder[T]) Reset()
```

The directional API is especially important. A successful decoder already knows which symbols belong exclusively to each side.

| Downstream repository | Relationship | Verified usage |
|---|---|---|
| [`eika123/ifrit`](https://github.com/eika123/ifrit/blob/master/go.mod) | Direct Go dependency, `v0.1.2` | Its [generic reconciliation implementation](https://github.com/eika123/ifrit/blob/master/reconcile/ratelessIBLT/reconcile_generics.go) supports snapshot sketches, rateless continuation, coded-symbol batches and directional difference pages. |
| [`eika123/rateless-hashpairs`](https://github.com/eika123/rateless-hashpairs/blob/main/internal/store/reconciler.go) | Direct Go import | Creates `riblt.Encoder[digestSymbol]` and `riblt.Decoder[digestSymbol]` for peer digest reconciliation and streams coded symbols until decoding completes. |
| [`dao-xyz/peerbit`](https://github.com/dao-xyz/peerbit/blob/master/packages/utils/rateless-iblt/README.md) | Rust port and downstream integration | Its [shared-log factory](https://github.com/dao-xyz/peerbit/blob/master/packages/programs/data/shared-log/src/sync/factory.ts) selects `RatelessIBLTSynchronizer` by default. The [implementation](https://github.com/dao-xyz/peerbit/blob/master/packages/programs/data/shared-log/src/sync/rateless-iblt.ts) supports batched `BigUint64Array` decoding and remote-symbol extraction. |
| [`n0-computer/riblt-ts`](https://github.com/n0-computer/riblt-ts/blob/main/readme.md) | Independent TypeScript port | Explicitly described by its authors as a toy implementation unsuitable for production. |
| [`hoytech/riblet`](https://github.com/yangl1996/riblt/issues/4) | Independent C++ implementation | The author documents a from-scratch implementation and a fixed-output construction strategy that avoids an input-sized priority queue. |

The [Go package imported-by index](https://pkg.go.dev/github.com/yangl1996/riblt?tab=importedby) independently lists Ifrit packages. Public package indexes do not provide an exhaustive inventory of private or unindexed consumers.

**Strongest API evidence:** Ifrit's snapshot-plus-continuation design and Peerbit's batched shared-log synchronizer directly support Ocelot's proposed dual maintenance and streaming interfaces.

##### `hoytech/riblet`

[`hoytech/riblet`](https://github.com/hoytech/riblet) is a C++ command-line implementation for constructing, comparing and synchronizing unordered sets represented by newline-delimited files.

Its [cryptographic helper](https://github.com/hoytech/riblet/blob/master/src/Crypto.h) uses a 16-byte `Hash` obtained by truncating SHA-256.

The build interface supports two important resource models.

- With a prescribed output size through `--num`, construction memory scales with the number of coded symbols.
- An unbounded output stream retains input-dependent state to generate additional symbols.

The audit verified [`rmlearney-digicatapult/riblet`](https://github.com/rmlearney-digicatapult/riblet) as a direct GitHub fork. It also verified the implementation discussion in [`yangl1996/riblt#4`](https://github.com/yangl1996/riblt/issues/4) and a design comparison in [`ngerakines/riblt-rs`](https://github.com/ngerakines/riblt-rs/blob/main/docs/design.md).

An independent production application importing Riblet as an embedded C++ dependency was not confirmed. Its strongest role in Phase 0 is an optimized construction and memory-usage baseline.

##### `hoytech/negentropy`

The [upstream repository](https://github.com/hoytech/negentropy) documents several independent implementations and storage strategies.

Verified downstream evidence includes

- [`hoytech/strfry`](https://github.com/hoytech/strfry/blob/master/.gitmodules) — direct submodule integration.
- [`nostr-protocol/nips`](https://github.com/nostr-protocol/nips/blob/master/77.md) — standardized Negentropy-compatible synchronization protocol.
- [`nostrdevkit/nostr`](https://github.com/nostrdevkit/nostr/blob/master/nostr-sdk/src/relay/api/sync.rs) — Rust Negentropy integration.
- [`nbd-wtf/nostr-tools`](https://github.com/nbd-wtf/nostr-tools/blob/master/nip77.ts) — TypeScript implementation.
- [`fiatjaf/khatru`](https://github.com/fiatjaf/khatru/blob/master/negentropy.go) — Go relay integration through `go-nostr`.

This is the strongest verified cross-language ecosystem in the survey.

##### `bitcoin-core/minisketch`

| Downstream repository | Verified usage |
|---|---|
| [`bitcoin/bitcoin`](https://github.com/bitcoin/bitcoin/tree/master/src/minisketch) | Vendored library, runtime implementation selection, tests and experimental Erlay integration. |
| [`MerosCrypto/Meros`](https://github.com/MerosCrypto/Meros/blob/master/src/lib/Sketcher.nim) | Nim integration using 64-bit sketches to reconcile verification packets, with explicit salt-collision handling. |
| [`MerosCrypto/Meros` Python test harness](https://github.com/MerosCrypto/Meros/blob/master/e2e/Libs/Minisketch.py) | Direct `ctypes` bindings to the Minisketch C ABI, demonstrating cross-language use of the native library. |
| [BIP-330](https://github.com/bitcoin/bips/blob/master/bip-0330.mediawiki) | Specifies the underlying 32-bit PinSketch construction and an extension-capable wire protocol. |

Meros provides concrete evidence for both 64-bit reconciliation keys and the value of a stable foreign-function interface. Current network-scale deployment of its reconciliation code was not independently established.

##### Adoption assessment

| Baseline | Strongest verified evidence | Principal lesson for Ocelot |
|---|---|---|
| Minisketch | Bitcoin Core integration and Meros verification-packet reconciliation | Small-difference efficiency, compact serialization, mature C ABI |
| Go RIBLT | Ifrit and rateless-hashpairs direct dependencies | Generic incremental symbols and directional recovery |
| Rust RIBLT | Peerbit shared-log synchronization | Batched WASM interoperability and practical rateless repair |
| Riblet | C++ CLI, direct fork and implementation discussion | Fixed-prefix construction without input-sized scheduling state |
| Negentropy | NIP-77, strfry and multiple client implementations | Ordered range locality, storage integration and frame-aware synchronization |

### 4.2 Consolidated Real-World Parameter Matrix — What Production Users Actually Need

Define the local and remote inventories as $`A`$ and $`B`$. Throughout the benchmark suite,

```math
N=\max(\lvert A\rvert,\lvert B\rvert)
```

```math
d=\lvert A\triangle B\rvert
=\lvert A\setminus B\rvert+\lvert B\setminus A\rvert
```

The distinction is essential. A million-record inventory may have only ten differences. A small but disconnected replica may have almost no overlapping entries with its peer.

#### 4.2.1 Key widths, inventory sizes and difference distributions

The following matrix combines verified key schemas with **modeled workload envelopes**. Production code generally exposes configured capacities and protocol limits. It rarely publishes representative cross-peer difference histograms.

| Domain | Verified key or record representation | Proposed $`N`$ range | Steady-state $`d`$ | Burst or reconnect $`d`$ | Distribution | Prior knowledge of $`d`$ |
|---|---|---:|---:|---:|---|---|
| Bitcoin Erlay | 4 B salted short `wtxid` | 16–3,000 | 1–32 | 64–1,000 | Recent arrivals, approximately random short IDs | Estimated through $`q`$ |
| Nostr relay synchronization | 8 B timestamp + 32 B ID | 10,000–10,000,000+ | 0–100 | 1,000–1,000,000 | Strong temporal clustering and historical gaps | Usually unknown |
| Iroh document replication | 64 B namespace/author prefix + variable key + record metadata | 1,000–1,000,000 | 0–50 | 1,000–100,000 | Key-range and temporal clustering | Usually unknown |
| Iroh blob inventory | 32 B BLAKE3 | 10,000–10,000,000 | 1–1,000 | 10,000–1,000,000 | Approximately random content IDs | Usually unknown |
| AT Protocol object caches | 32 B digest plus CID metadata | 10,000–10,000,000 | 1–100 | 1,000–100,000 | Repository and revision locality | Sometimes bounded by commit metadata |
| Dolt chunk inventory | 20 B truncated SHA-512 | 10,000–10,000,000 | 1–1,000 | 1,000–1,000,000 | Structural and edit locality | Often tree-assisted |
| Automerge | 32 B change hash | 100–1,000,000 | 0–10 | 1,000–100,000 | Causal bursts | Partially described by heads |
| Loro | 8 B peer ID + 4 B counter | 100–1,000,000 | 0–10 | 1,000–100,000 | Contiguous per-peer runs | Version-vector assisted |
| Yjs | Variable-length client ID and clock | 100–1,000,000 | 0–10 | 1,000–100,000 | Contiguous client histories | State-vector assisted |
| Ethereum transaction inventory | 32 B transaction hash | 10,000–1,000,000 | 10–1,000 | 1,000–100,000 | High churn, fee and arrival filtering | Usually unknown |
| GossipSub inventory | Variable, 20 B or 32 B | 1,000–100,000 | 1–100 | 100–10,000 | Sliding-window loss and eviction | Usually unknown |
| Agave CRDS | 32 B value hash | 10,000–1,000,000 | 10–1,000 | 1,000–100,000 | Masked partitions and expiry | Estimated from cache state |
| Aptos shared mempool | Signed transactions and broadcast metadata | 10,000–2,000,000 | 10–1,000 | 1,000–100,000 | Broadcast batches and retries | Partially tracked |
| Commonware / Sui inventories | Application-defined or 32 B digest | 1,000–1,000,000 | 1–1,000 | 1,000–100,000 | Application and consensus dependent | Protocol dependent |

The upper bound for the Bitcoin row comes from the experimental implementation. Aptos's upper bound is a configured capacity. Neither establishes a typical occupied set size.

#### 4.2.2 Mutation, transport and memory requirements

All throughput, RTT, bandwidth and working-memory values below are **benchmark operating points** unless explicitly identified as an implementation constant.

| Domain | Mutation pattern | Proposed mutation rate | RTT sweep | Bandwidth sweep | Framing constraint | Proposed working-memory budget |
|---|---|---:|---|---|---|---:|
| Bitcoin Erlay | Per-peer live set with frozen reconciliation snapshots | 7–100 inserts/s | 20–100 ms | 1–20 Mbit/s | TCP stream, compact sketches | 64 KiB–1 MiB per active peer |
| Nostr relay | Append-heavy ingestion, replacement and expiry | 10–10,000 ops/s | 20–100 ms | 5–100 Mbit/s | 60,000 B binary target in common NIP-77 clients | 32–512 MiB per large inventory |
| Iroh edge | Live updates plus cold catch-up | 1–5,000 ops/s | 1–100 ms | 1–100 Mbit/s | QUIC streams or negotiated datagrams | 8–128 MiB |
| ATProto / Dolt | Immutable snapshots and incremental commits | Snapshot-dominated | 1–100 ms | 10–1,000 Mbit/s | HTTP or application streams | 64–512 MiB |
| Browser CRDT | Sparse edits and reconnect bursts | 0–100 live ops/s | 20–100 ms | 1–20 Mbit/s | Typed arrays, WebSocket or WebTransport | 8–32 MiB |
| Ethereum / Aptos | Continuous insertion, confirmation, eviction and replacement | 1,000–50,000 ops/s | 1–100 ms | 10–1,000 Mbit/s | Protocol-specific batching | 32–256 MiB |
| GossipSub / Agave | Sliding windows and repeated expiry | 1,000–50,000 ops/s | 20–100 ms | 5–100 Mbit/s | Bounded gossip or datagram messages | 1–64 MiB |

Here `ops/s` counts insertions and removals together. Confirmed transaction throughput, received announcements and inventory mutations are different quantities.

##### QUIC framing

[RFC 9000](https://www.rfc-editor.org/rfc/rfc9000.html#section-14) establishes 1,200 bytes as a foundational QUIC UDP payload size. QUIC packet headers, authentication tags and frame metadata consume part of that space.

[RFC 9221](https://www.rfc-editor.org/rfc/rfc9221.html#section-5) additionally limits DATAGRAM frames through negotiated parameters and path MTU. DATAGRAM frames cannot be fragmented.

Ocelot should accept the transport's actual available application payload budget on every emission call.

Recommended benchmark configurations are

- 1,200 B codec-output buffers for a transport-independent framing microbenchmark.
- 1,150 B application payload budgets for a conservative modeled QUIC datagram experiment over 1,200 B UDP payloads.
- 16 KiB and 64 KiB application frames for reliable streams.
- 60,000 B binary payload targets for comparisons with Nostr's existing client implementations.

The 1,150 B value is a benchmark choice. A real integration must obtain the negotiated limit from its transport stack.

##### Latency and bandwidth

An initial approximation for end-to-end reconciliation time is

```math
T_{\mathrm{total}}
\approx
T_{\mathrm{build}}
+
T_{\mathrm{decode}}
+
r\cdot RTT
+
\frac{8W}{B}
```

Here $`r`$ is the number of sequential communication round trips, $`W`$ is total transmitted bytes, and $`B`$ is link bandwidth in bits per second.

One additional round trip consumes the same time as transmitting the following number of bytes.

| RTT | 1 Mbit/s | 10 Mbit/s | 100 Mbit/s |
|---:|---:|---:|---:|
| 1 ms | 125 B | 1,250 B | 12,500 B |
| 20 ms | 2,500 B | 25,000 B | 250,000 B |
| 100 ms | 12,500 B | 125,000 B | 1,250,000 B |

The table explains why a larger, progressively decodable first response can outperform a compact interactive protocol on some WAN workloads. Conversely, unnecessary rateless symbols can erase that advantage on bandwidth-limited links.

Both effects must be measured.

#### 4.2.3 Consolidated product requirements

| Priority | Required capability | Adopter evidence |
|---|---|---|
| P0 | Directional `have_only` and `need_only` results | Negentropy, Erlay, Ifrit, Peerbit |
| P0 | Incremental insertion and removal | Mempool, gossip and relay inventories |
| P0 | Immutable reconciliation snapshots | BIP-330 extension correctness |
| P0 | Batched cold construction | Nostr backfill, Iroh, Riblet |
| P0 | Rateless continuation after underestimation | RIBLT users and Erlay extension |
| P0 | Native 4 B, 8 B and 32 B keys | Bitcoin, Meros, Nostr, Ethereum, Iroh |
| P0 | Caller-provided memory and bounded decoding | Browsers, mobile devices and multi-peer servers |
| P0 | Byte-exact deterministic serialization | Cross-platform interoperability |
| P0 | Explicit collision and confirmation semantics | Short-ID transaction and content inventories |
| P1 | Native 16 B and 20 B keys | Riblet, Dolt and Ethereum consensus |
| P1 | Ordered-range partition adapters | Nostr and Iroh |
| P1 | Rust, Go, Python and WASM bindings | Verified downstream language diversity |
| P2 | Application-specific ALPN and relay extensions | Iroh and Nostr ecosystem integration |

### 4.3 Concrete Target API Surface for `catid/ocelot`

**Design status:** Proposed BSD-3-Clause Ocelot v1 interface. The declarations below specify a target API for implementation and benchmarking.

The API should let an application answer four questions efficiently.

1. Which identifiers exist exclusively on the local peer?
2. Which identifiers must be requested from the remote peer?
3. Can the same inventory serve repeated reconciliation sessions while mutations continue?
4. How many additional bytes can be generated or consumed within the current transport and memory budgets?

#### 4.3.1 Proposed `ocelot.h` — stable C99 ABI

The ABI uses opaque handles, fixed-width integer configuration fields, caller-provided arenas, explicit lengths and separate encoder and decoder lifetimes.

```c
#ifndef OCELOT_H
#define OCELOT_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define OCELOT_ABI_VERSION 1u
#define OCELOT_WIRE_VERSION 1u

typedef struct ocelot_set      ocelot_set;
typedef struct ocelot_snapshot ocelot_snapshot;
typedef struct ocelot_encoder  ocelot_encoder;
typedef struct ocelot_decoder  ocelot_decoder;

typedef int32_t ocelot_status;

#define OCELOT_OK                  0
#define OCELOT_NEED_MORE_SYMBOLS   1
#define OCELOT_SOLVED              2
#define OCELOT_COLLISION_DETECTED  3
#define OCELOT_BUFFER_TOO_SMALL    4
#define OCELOT_LIMIT_REACHED       5
#define OCELOT_EXISTS              6
#define OCELOT_NOT_FOUND           7

#define OCELOT_INVALID_ARGUMENT   (-1)
#define OCELOT_INVALID_FRAME      (-2)
#define OCELOT_INVALID_STATE      (-3)
#define OCELOT_INCOMPATIBLE       (-4)
#define OCELOT_NO_SPACE           (-5)
#define OCELOT_OVERFLOW           (-6)

#define OCELOT_RIBLT              1u
#define OCELOT_RIBLT_S3           2u
#define OCELOT_PINSKETCH_FIRST    3u

#define OCELOT_ROLE_SET           1u
#define OCELOT_ROLE_SNAPSHOT      2u
#define OCELOT_ROLE_ENCODER       3u
#define OCELOT_ROLE_DECODER       4u

#define OCELOT_FLAG_SHORT_ID      0x0001u
#define OCELOT_FLAG_STRICT_CHECK  0x0002u
#define OCELOT_FLAG_PAD_FRAME     0x0004u

typedef struct {
    uint32_t struct_size;
    uint32_t abi_version;

    uint32_t key_bytes;
    uint32_t check_bytes;
    uint32_t algorithm;
    uint32_t flags;

    uint64_t max_items;
    uint64_t max_differences;

    uint32_t prefix_cells;
    uint32_t max_cells;
    uint32_t pinsketch_capacity;
    uint32_t reserved;

    uint8_t mapping_seed[32];
    uint8_t short_id_salt[16];
} ocelot_config;

typedef struct {
    void *data;
    size_t bytes;
} ocelot_arena;

typedef struct {
    uint8_t *have_only;
    size_t have_capacity;
    size_t have_count;

    uint8_t *need_only;
    size_t need_capacity;
    size_t need_count;
} ocelot_diff;

typedef struct {
    uint64_t item_count;
    uint64_t symbols_emitted;
    uint64_t symbols_received;
    uint64_t symbols_peeled;
    uint64_t wire_bytes;
    uint64_t arena_high_water;
} ocelot_stats;

uint32_t ocelot_abi_version(void);

ocelot_status ocelot_config_init(
    ocelot_config *cfg,
    size_t struct_size);

ocelot_status ocelot_workspace_size(
    const ocelot_config *cfg,
    uint32_t role,
    size_t *out_bytes,
    size_t *out_alignment);

/* Mutable inventory. */

ocelot_status ocelot_set_init(
    const ocelot_config *cfg,
    ocelot_arena arena,
    ocelot_set **out_set);

ocelot_status ocelot_insert(
    ocelot_set *set,
    const uint8_t *key);

ocelot_status ocelot_remove(
    ocelot_set *set,
    const uint8_t *key);

ocelot_status ocelot_insert_many(
    ocelot_set *set,
    const uint8_t *keys,
    size_t count,
    size_t stride,
    size_t *out_processed);

ocelot_status ocelot_remove_many(
    ocelot_set *set,
    const uint8_t *keys,
    size_t count,
    size_t stride,
    size_t *out_processed);

/* Bulk construction and immutable snapshots. */

ocelot_status ocelot_build_from_slice(
    const ocelot_config *cfg,
    ocelot_arena arena,
    const uint8_t *keys,
    size_t count,
    size_t stride,
    ocelot_snapshot **out_snapshot);

ocelot_status ocelot_snapshot_create(
    const ocelot_set *set,
    ocelot_arena arena,
    ocelot_snapshot **out_snapshot);

/* Independent reconciliation sessions. */

ocelot_status ocelot_stream_init(
    const ocelot_snapshot *snapshot,
    uint64_t session_id,
    ocelot_arena arena,
    ocelot_encoder **out_encoder);

ocelot_status ocelot_decoder_init(
    const ocelot_snapshot *local,
    uint64_t session_id,
    ocelot_arena arena,
    ocelot_decoder **out_decoder);

ocelot_status ocelot_emit_symbols(
    ocelot_encoder *ctx,
    uint8_t *out_buf,
    size_t max_bytes,
    size_t *out_written);

ocelot_status ocelot_feed_symbols(
    ocelot_decoder *dec,
    const uint8_t *in_buf,
    size_t in_len);

ocelot_status ocelot_try_decode(
    ocelot_decoder *dec,
    ocelot_diff *out_diff);

/* Optional application-level confirmation. */

ocelot_status ocelot_snapshot_digest(
    const ocelot_snapshot *snapshot,
    uint8_t out_digest[32]);

ocelot_status ocelot_encoder_stats(
    const ocelot_encoder *ctx,
    ocelot_stats *out_stats);

ocelot_status ocelot_decoder_stats(
    const ocelot_decoder *dec,
    ocelot_stats *out_stats);

void ocelot_encoder_destroy(ocelot_encoder *ctx);
void ocelot_decoder_destroy(ocelot_decoder *dec);
void ocelot_snapshot_destroy(ocelot_snapshot *snapshot);
void ocelot_set_destroy(ocelot_set *set);

#ifdef __cplusplus
}
#endif

#endif
```

##### ABI contract

- `key_bytes` selects a fixed logical input width of 4, 8, 16, 20 or 32 bytes. Phase 0 prioritizes 4, 8 and 32.
- `check_bytes` selects a four-byte or eight-byte independent cell checksum.
- `OCELOT_FLAG_SHORT_ID` projects full input identities into the negotiated 64-bit wire domain. Recovered results in this mode contain eight-byte identifiers.
- `stride` permits direct traversal of packed arrays or larger application records.
- `have_capacity`, `need_capacity`, `have_count` and `need_count` count identifiers. The application allocates the corresponding number of bytes using the result width.
- The workspace sizing function reports both required size and alignment. Overflow is reported before initialization.
- Every handle resides in caller-supplied memory. Destroy operations release logical state without freeing caller-owned arenas.
- Snapshots remain immutable for the lifetime of referencing sessions.
- `insert_many` and `remove_many` report the successfully processed prefix on failure.
- Identifiers follow set semantics. Duplicate insertion and removal of absent elements return explicit statuses.
- Invalid algorithm and key-width combinations fail during initialization.
- The native implementation may use C++ internally while maintaining C99-compatible declarations, unmangled symbols and exception-free ABI boundaries.

#### 4.3.2 Directional recovery

The decoder must expose

```math
\mathrm{have\_only}=A\setminus B
```

```math
\mathrm{need\_only}=B\setminus A
```

where $`A`$ is the decoder's local inventory and $`B`$ is the remote inventory.

For each coded cell, maintain

- a signed count,
- the XOR of contributing identifiers,
- the XOR of independently derived checksums.

Choose the difference orientation $`A-B`$.

```math
C_i^{\Delta}=C_i^A-C_i^B
```

```math
X_i^{\Delta}=X_i^A\oplus X_i^B
```

```math
H_i^{\Delta}=H_i^A\oplus H_i^B
```

A verified singleton with count $`+1`$ identifies a local-only item. A verified singleton with count $`-1`$ identifies a remote-only item.

```c
if (cell.count == 1 &&
    check(cell.key_xor) == cell.check_xor) {
    append_have_only(cell.key_xor);
}

if (cell.count == -1 &&
    check(cell.key_xor) == cell.check_xor) {
    append_need_only(cell.key_xor);
}
```

The production implementation must additionally verify that the recovered identifier maps to the candidate cell, enforce membership consistency, reject contradictory recovery and update every affected materialized cell.

For BCH recovery, where characteristic-two algebra loses direction, classify recovered roots through the local membership index.

| Application | `have_only` | `need_only` |
|---|---|---|
| Bitcoin | Announce full transaction IDs | Request missing short IDs |
| Nostr | Publish local events | Request remote events |
| Iroh | Offer entries or blob hashes | Fetch missing entries or blobs |
| Peerbit | Offer local log records | Request remote log records |
| CRDT collection | Offer local changes or document summaries | Request remote changes or summaries |
| Object storage | Upload missing objects | Download missing objects |

The decoder should preserve its solved state when the caller provides insufficient output capacity. `OCELOT_BUFFER_TOO_SMALL` returns required counts and permits a second extraction call without repeating algebraic decoding.

`OCELOT_SOLVED` indicates successful recovery under the selected consistency checks. Applications requiring verified inventory equality must complete the confirmation protocol described in Section 4.3.5.

#### 4.3.3 Dual maintenance modes

##### Mode A — Incremental live inventory

**Target adopters:** transaction pools, gossip caches, persistent relay filters and actively replicated logs.

```c
ocelot_status rc;

rc = ocelot_insert(live_set, tx_hash);
if (rc != OCELOT_OK && rc != OCELOT_EXISTS) {
    return rc;
}

rc = ocelot_remove(live_set, expired_hash);
if (rc != OCELOT_OK && rc != OCELOT_NOT_FOUND) {
    return rc;
}
```

A rateless sketch contains a potentially extensible sequence of cells. Eagerly maintaining every future cell is impossible.

Ocelot should maintain a finite initial prefix of $`P`$ cells together with an inventory index capable of reconstructing later cells.

Under the proposed mapping law

```math
\rho(i)=\frac{2}{i+2}
```

the expected number of affected prefix cells per update is

```math
E[U(P)]
=
\sum_{i=0}^{P-1}\frac{2}{i+2}
=
2(H_{P+1}-1)
```

where $`H_n`$ is the harmonic number.

| Prefix length | Expected cell updates per insertion or removal | 16 B prefix memory | 44 B prefix memory |
|---:|---:|---:|---:|
| 32 | 6.18 | 512 B | 1,408 B |
| 128 | 8.88 | 2 KiB | 5.5 KiB |
| 512 | 11.64 | 8 KiB | 22 KiB |
| 1,024 | 13.02 | 16 KiB | 44 KiB |
| 4,096 | 15.79 | 64 KiB | 176 KiB |

At 50,000 mutations per second with a 512-cell prefix, the idealized model predicts approximately 582,000 cell updates per second, excluding membership lookup, hashing, synchronization and memory-management costs.

Each mutation must update

1. The unique-key membership index.
2. The materialized RIBLT prefix.
3. The optional BCH residual syndrome.
4. Any configured short-ID reverse mapping.
5. The inventory generation or mutation journal.

A reconciliation session freezes the current generation. Concurrent mutations continue against the next generation through versioned storage, copy-on-write pages, or a bounded journal.

When a peer requests additional symbols beyond the maintained prefix, the encoder must access the frozen inventory. Three strategies merit comparison.

| Strategy | Persistent memory | Continuation cost | Intended use |
|---|---|---|---|
| Prefix plus replayable inventory | $`O(N+P)`$ | Revisit the snapshot to construct additional windows | Memory-sensitive servers |
| Prefix plus per-key scheduling cursors | $`O(N+P)`$ with larger constants | Resume deferred cell hits directly | Frequent large differences |
| Prefix plus bounded mutation journal | Base inventory plus retained deltas | Reconstruct a frozen generation and schedule its suffix | High-churn replicated stores |

Maintaining a compact prefix alone does not provide unlimited continuation. The implementation needs the original keys, sufficient scheduling state, or a replayable application-owned snapshot.

##### Mode B — Bulk cold construction

**Target adopters:** relay backfill, database snapshots, offline reconciliation and object inventories.

```c
ocelot_snapshot *snapshot = NULL;

ocelot_status rc = ocelot_build_from_slice(
    &cfg,
    snapshot_arena,
    event_ids,
    event_count,
    32,
    &snapshot);

if (rc != OCELOT_OK) {
    return rc;
}
```

A packed Nostr record array containing eight timestamp bytes followed by 32 ID bytes can be traversed directly.

```c
rc = ocelot_build_from_slice(
    &cfg,
    snapshot_arena,
    records + 8,
    record_count,
    40,
    &snapshot);
```

This reconciles the event identifiers while allowing timestamps to remain application-owned ordering metadata.

The cold builder should support two internal execution strategies.

- **Known output prefix.** Scan each identifier, generate hits within the requested prefix and accumulate directly into a contiguous output buffer.
- **Unknown output extent.** Schedule future hits into cache-sized radix slabs, generating later windows on demand.

The Phase-0 target uses 512-cell windows and deterministic integer scheduling. For a million input IDs and 1,350 emitted cells, the ideal mapping law implies

```math
10^6\cdot2(H_{1351}-1)
\approx13.57\times10^6
```

cell updates.

Removing a binary heap does not eliminate these updates. The performance opportunity comes from contiguous state, cache locality, batching, efficient skip sampling and SIMD arithmetic.

##### Hybrid algebraic modes

The proposed interface permits three independently benchmarkable modes.

| Mode | Behavior | Primary workload |
|---|---|---|
| `OCELOT_RIBLT` | Pure rateless coded-cell stream | Unknown or large differences |
| `OCELOT_RIBLT_S3` | Rateless stream with an additional 64-bit cubic syndrome | Small residuals during peeling |
| `OCELOT_PINSKETCH_FIRST` | Fixed initial BCH sketch followed by rateless continuation if necessary | Bimodal small differences and reconnect bursts |

For the 64-bit BCH residual escape, all identifiers participate in cell zero. If exactly two distinct residual identifiers $`a`$ and $`b`$ remain, then

```math
S_1=a\oplus b
```

```math
S_3=a^3\oplus b^3
```

```math
ab=\frac{S_3\oplus S_1^3}{S_1}
```

The decoder solves

```math
z^2\oplus S_1z\oplus
\frac{S_3\oplus S_1^3}{S_1}=0
```

over the selected binary field.

The cubic syndrome costs eight additional wire bytes for the 64-bit profile. Both recovered roots must satisfy the residual checksums, counts, mappings and membership constraints. A stalled peel does not independently establish that exactly two differences remain.

The alternative initial 64-bit PinSketch capacity of 32 consumes 256 bytes before framing. If decoding fails, Ocelot resumes the rateless path using the same frozen inventory.

The native 32-byte profile should initially use pure RIBLT. A 64-bit BCH shortcut cannot directly recover arbitrary 256-bit identifiers without additional information.

#### 4.3.4 Zero-allocation streaming and transport framing

The transport-agnostic interface must support pull-based emission and incremental decoding.

##### Encoder

```c
uint8_t frame[1200];
size_t written = 0;

ocelot_status rc = ocelot_emit_symbols(
    encoder,
    frame,
    sizeof(frame),
    &written);

if (rc == OCELOT_OK) {
    transport_send(frame, written);
}
```

##### Decoder

```c
ocelot_status rc = ocelot_feed_symbols(
    decoder,
    received_frame,
    received_bytes);

if (rc != OCELOT_OK) {
    return rc;
}

rc = ocelot_try_decode(decoder, &diff);

switch (rc) {
case OCELOT_NEED_MORE_SYMBOLS:
    request_continuation();
    break;

case OCELOT_SOLVED:
    process_directional_difference(&diff);
    break;

case OCELOT_COLLISION_DETECTED:
    restart_with_full_identifiers();
    break;

case OCELOT_BUFFER_TOO_SMALL:
    prepare_larger_result_buffers(&diff);
    break;

default:
    abort_reconciliation(rc);
    break;
}
```

The transport functions in these examples represent application-owned operations.

##### Proposed binary framing

A provisional 24-byte frame header provides enough information to validate compatibility and locate a symbol interval.

| Offset | Width | Field |
|---:|---:|---|
| 0 | 1 B | Wire version |
| 1 | 1 B | Algorithm profile |
| 2 | 1 B | Wire key width |
| 3 | 1 B | Flags, including checksum and padding format |
| 4 | 8 B | Session identifier |
| 12 | 4 B | First symbol index |
| 16 | 4 B | Symbol count |
| 20 | 4 B | Auxiliary payload length |
| 24 | Variable | Auxiliary data, complete coded cells and optional trailing padding |

The session negotiation must establish the mapping seed, short-ID salt, algorithm parameters, cell format, snapshot identity and resource limits before accepting data frames.

All multibyte wire integers should use a specified canonical byte order. Serialization must be independent of compiler struct padding and host endianness.

Each frame carries complete symbols. With no auxiliary payload, the maximum number of cells fitting a frame budget $`F`$ is

```math
m_{\mathrm{frame}}
=
\left\lfloor\frac{F-24}{C}\right\rfloor
```

where $`C`$ is the packed cell width.

| Application frame budget | 16 B cells | 20 B cells | 40 B cells | 44 B cells |
|---:|---:|---:|---:|---:|
| 1,150 B | 70 | 56 | 28 | 25 |
| 1,200 B | 73 | 58 | 29 | 26 |
| 4,096 B | 254 | 203 | 101 | 92 |
| 60,000 B | 3,748 | 2,998 | 1,499 | 1,363 |
| 65,536 B | 4,094 | 3,275 | 1,637 | 1,488 |

`OCELOT_FLAG_PAD_FRAME` permits exact-size output when a transport benefits from fixed-size messages. Ordinary streaming returns only the bytes actually used.

For example, 73 sixteen-byte cells plus a 24-byte header occupy 1,192 bytes. Eight padding bytes produce an exact 1,200-byte codec frame.

##### Required stream semantics

- `ocelot_emit_symbols` writes no more than `max_bytes`.
- A buffer too small for the next complete symbol returns `OCELOT_BUFFER_TOO_SMALL` without advancing the encoder.
- `ocelot_feed_symbols` accepts a complete Ocelot frame. TCP and QUIC stream adapters assemble complete frames using their own length-delimited buffering.
- Indexed frames allow datagram adapters to identify duplicates, gaps and reordering.
- Each symbol index may contribute to a decoder at most once.
- A decoder retains unresolved cells and recovery state across calls.
- Recovered identifiers must be applied consistently to subsequently received symbols.
- A session cannot silently switch mapping seed, salt, key width or snapshot generation.
- `max_cells`, `max_differences` and arena capacity bound resource consumption.
- Exceeding a resource bound returns `OCELOT_LIMIT_REACHED` or `OCELOT_NO_SPACE`.
- A failed initial BCH decode ordinarily means more symbols are needed. It does not establish an identifier collision.

The rateless property permits continuation until recovery succeeds or the application stops. A one-RTT completion is possible when the initial response contains sufficient information. Additional rounds remain necessary under some flow-control and underestimation policies.

#### 4.3.5 Native cryptographic hashes versus salted short identifiers

This is the most consequential API decision for Nostr, Ethereum, Iroh and object-storage adopters.

##### Packed cell widths

| Wire key | Key XOR | Signed count | Checksum | Packed cell |
|---|---:|---:|---:|---:|
| 32-bit short ID | 4 B | 4 B | 4 B | 12 B |
| 32-bit short ID, strong check | 4 B | 4 B | 8 B | 16 B |
| 64-bit short ID | 8 B | 4 B | 4 B | **16 B** |
| 64-bit short ID, strong check | 8 B | 4 B | 8 B | 20 B |
| 128-bit identifier | 16 B | 4 B | 4 B | 24 B |
| 160-bit identifier | 20 B | 4 B | 4 B | 28 B |
| Native 256-bit hash | 32 B | 4 B | 4 B | **40 B** |
| Native 256-bit hash, strong check | 32 B | 4 B | 8 B | **44 B** |

These are serialized sizes. An internal SIMD implementation may use wider aligned structures.

A 16-byte short-ID cell requires 40% of the bytes of a 40-byte native-hash cell, corresponding to a **2.5× reduction in coded-cell bandwidth**. Relative to a 44-byte cell, the reduction is 2.75×.

Using the familiar approximate RIBLT model of $`1.35d`$ coded cells from [Practical Rateless Set Reconciliation](https://arxiv.org/abs/2402.02668), the payload comparison becomes

| Difference $`d`$ | Modeled cells | 16 B short-ID cells | 40 B full-hash cells | 44 B full-hash cells |
|---:|---:|---:|---:|---:|
| 16 | 22 | 352 B | 880 B | 968 B |
| 100 | 135 | 2,160 B | 5,400 B | 5,940 B |
| 1,000 | 1,350 | 21,600 B | 54,000 B | 59,400 B |
| 10,000 | 13,500 | 216,000 B | 540,000 B | 594,000 B |
| 100,000 | 135,000 | 2.16 MB | 5.40 MB | 5.94 MB |

The factor 1.35 is an asymptotic modeling assumption. Small-difference variance, framing, retransmissions and confirmation bytes must be measured separately.

##### Exact birthday-collision analysis

Assume independent, uniformly distributed identifiers mapped into a space of size $`M=2^{64}`$.

For $`n`$ distinct original identifiers, the exact probability of at least one short-ID collision is

```math
p_{\mathrm{coll}}(n)
=
1-
\prod_{i=0}^{n-1}
\left(1-\frac{i}{2^{64}}\right)
```

For numerical evaluation,

```math
p_{\mathrm{coll}}(n)
=
-\operatorname{expm1}
\left(
\sum_{i=0}^{n-1}
\operatorname{log1p}
\left(-\frac{i}{2^{64}}\right)
\right)
```

The low-probability approximation is

```math
p_{\mathrm{coll}}(n)
\approx
\frac{n(n-1)}{2^{65}}
\approx
\frac{n^2}{2^{65}}
```

If zero is excluded for BCH compatibility, substitute $`2^{64}-1`$ for the mapping-space size, assuming uniform sampling over the remaining values.

**Within-set collisions**

For one million distinct original identifiers,

```math
p_{\mathrm{coll}}(10^6)
\approx
2.710502684\times10^{-8}
```

That is approximately one collision-bearing inventory per 36.9 million independent salted mappings of a million-item set.

**Difference-only collisions**

For $`d`$ distinct full identifiers in the symmetric difference, the probability that two difference identifiers share a short ID is

```math
p_{\Delta}
=
1-
\prod_{i=0}^{d-1}
\left(1-\frac{i}{2^{64}}\right)
\approx
\frac{d(d-1)}{2^{65}}
```

| Cardinality | 64-bit collision probability |
|---:|---:|
| 10 | $`2.4395\times10^{-18}`$ |
| 100 | $`2.6834\times10^{-16}`$ |
| 1,000 | $`2.7078\times10^{-14}`$ |
| 10,000 | $`2.7102\times10^{-12}`$ |
| 100,000 | $`2.7105\times10^{-10}`$ |
| 1,000,000 | $`2.7105\times10^{-8}`$ |
| 10,000,000 | $`2.7105\times10^{-6}`$ |

At $`N=10^6`$ and $`d=1{,}000`$, the within-inventory and difference-only probabilities differ by approximately six orders of magnitude.

The smaller quantity cannot serve as an unconditional system-wide failure probability.

Common inventory elements can collide with difference elements, reverse mappings can become ambiguous, and two different objects on opposite sides can cancel when projected to the same short ID.

For a conservative analysis, use the cardinality of the union,

```math
u=\lvert A\cup B\rvert
=
\frac{\lvert A\rvert+\lvert B\rvert+d}{2}
```

and evaluate $`p_{\mathrm{coll}}(u)`$.

Another useful quantity is the expected number of collisions between a difference identifier and a common identifier.

```math
E[C_{\Delta,\cap}]
=
\frac{d\lvert A\cap B\rvert}{2^{64}}
```

For two million-element inventories with $`d=1{,}000`$, this is approximately $`5.42\times10^{-11}`$.

These estimates assume independent uniform mappings. A public salt does not establish adversarial collision resistance. Protocols accepting untrusted peer inputs require independent verification and bounded decoding.

##### Short-ID confirmation protocol

The proposed compact-key integration uses six steps.

1. **Negotiate a session salt.** Derive a fresh domain-separated short-ID mapping from the session context and both peers' contributions.
2. **Construct reverse mappings.** Maintain `short_id → full_identifier` mappings or equivalent application-provided lookup indexes. Preserve duplicate buckets.
3. **Detect local ambiguity.** On a known collision, use explicit full identifiers for exceptional entries or restart with a different mapping.
4. **Reconcile short IDs.** Recover directional differences using compact cells.
5. **Resolve and verify full identities.** Exchange the requested full identifiers or retrieve objects whose independently computed hashes establish their identities.
6. **Confirm the resulting inventory.** Compare a canonical digest of full identifiers or verify against an existing authenticated snapshot root. On mismatch, retry with a new salt or native full-hash reconciliation.

A canonical digest should bind the inventory scope, cardinality and sorted full identifiers to an explicitly versioned hash construction. Its construction cost must be included in end-to-end benchmarks unless the application already maintains an equivalent commitment.

A local short-ID collision can produce `OCELOT_COLLISION_DETECTED`. An undetectable cross-peer cancellation may produce an apparently solved compact sketch. Only independent full-identity confirmation can resolve that remaining uncertainty.

##### Confirmation bandwidth changes the economics

If both peers explicitly exchange all $`d`$ full 32-byte identifiers following compact reconciliation, the approximate cost becomes

```math
W_{\mathrm{short+confirm}}
\approx1.35d\cdot16+32d
=53.6d
```

The native 40-byte profile costs approximately

```math
W_{\mathrm{native}}
\approx1.35d\cdot40
=54d
```

Thus the apparent 2.5× compact-cell advantage almost disappears when every recovered identifier requires a separate full-hash confirmation exchange.

Compact IDs are most attractive when full identifiers are already transmitted during normal object retrieval, when a trusted root provides constant-size confirmation, or when only one direction requires explicit resolution.

**Recommended defaults**

| Application | Recommended profile |
|---|---|
| Bitcoin-compatible experiments | Native nonzero 32-bit short IDs with application collision handling |
| Nostr event discovery | Native 32-byte IDs, with optional compact mode |
| Ethereum inventory repair | Salted 64-bit IDs when full transaction hashes are independently resolved |
| Iroh blob synchronization | Native 32-byte BLAKE3 hashes |
| High-throughput trusted replication | 64-bit IDs with independent inventory confirmation |
| Dolt chunk inventory | Native 20-byte identifiers |
| Browser collection discovery | Compact mode where memory and confirmation costs justify it |

#### 4.3.6 Rust, Go, Python and WASM ergonomics

##### Rust — `ocelot-sys` and `ocelot`

Recommended crate structure

```text
ocelot-sys       Native C ABI declarations and build integration
ocelot           Safe Rust API and caller-supplied workspaces
iroh-ocelot      Optional asynchronous Iroh protocol adapter
ocelot-wasm      Browser and JavaScript bindings
```

Proposed Rust API

```rust
use ocelot::{Config, Inventory, Profile, Progress};

let config = Config::new(Profile::Native256)
    .max_items(1_000_000)
    .max_differences(100_000)
    .prefix_cells(512);

let mut inventory =
    Inventory::<32>::new_in(config, &mut inventory_arena)?;

inventory.insert(&event_id)?;
inventory.remove(&expired_id)?;

let snapshot = inventory.snapshot_in(&mut snapshot_arena)?;

let mut encoder =
    snapshot.encoder_in(session_id, &mut encoder_arena)?;

let written = encoder.emit_into(&mut frame)?;

let mut decoder =
    local_snapshot.decoder_in(session_id, &mut decoder_arena)?;

decoder.feed(&received_frame)?;

match decoder.try_decode_into(&mut have, &mut need)? {
    Progress::NeedMoreSymbols => {}
    Progress::Solved { have, need } => {
        publish(have);
        request(need);
    }
    Progress::CollisionDetected => {
        restart_native();
    }
}
```

The safe wrapper should enforce the following ownership model.

| Type | Thread-safety contract |
|---|---|
| `Config` | `Send + Sync` |
| `Snapshot<'a, K>` | `Send + Sync` when underlying storage is immutable and thread-safe |
| `Inventory<'a, K>` | `Send`, mutable operations require exclusive access |
| `Encoder<'a, K>` | `Send`, emission requires exclusive access |
| `Decoder<'a, K>` | `Send`, feeding and decoding require exclusive access |
| Shared asynchronous service | `Send + Sync` through immutable snapshots and appropriate synchronization around mutable state |

Every unsafe `Send` or `Sync` implementation must correspond to an audited native ownership guarantee.

The core crate should support `#![no_std]` with caller-provided storage, an optional `alloc` feature for owned workspaces, and a `std` feature for ordinary server applications.

Tokio and Iroh support belong in adapters. Large cold builds should execute on bounded worker threads or through cooperative processing, avoiding long synchronous stalls on the asynchronous executor.

##### Go — amortize cgo crossings

```go
cfg := ocelot.Config{
    KeyBytes:       32,
    CheckBytes:     8,
    MaxItems:       1_000_000,
    MaxDifferences: 100_000,
    PrefixCells:    512,
}

set, err := ocelot.NewSet(cfg)
if err != nil {
    return err
}
defer set.Close()

if err := set.InsertMany256(hashes); err != nil {
    return err
}

snapshot, err := set.Snapshot()
if err != nil {
    return err
}
defer snapshot.Close()

enc, err := snapshot.Encoder(sessionID)
if err != nil {
    return err
}
defer enc.Close()

n, err := enc.Emit(frame)
```

Binding requirements include

- `[][32]byte`, `[]uint64`, `[]uint32` and contiguous `[]byte` batch interfaces.
- One cgo crossing per batch or frame.
- No retained Go slice pointers after a synchronous native call unless the storage is explicitly pinned and satisfies [cgo pointer rules](https://pkg.go.dev/cmd/cgo).
- Native-owned persistent arenas or appropriately managed pinned storage.
- Deterministic `Close()` semantics.
- Reusable output buffers through `DecodeInto`.

The million-key cold-build benchmark should incur a bounded number of batch calls. Individual cgo calls for every identifier would obscure codec performance.

##### Python — buffer protocol and NumPy

```python
import numpy as np
import ocelot

ids = np.ascontiguousarray(event_ids, dtype=np.uint8)
assert ids.ndim == 2 and ids.shape[1] == 32

cfg = ocelot.Config(
    key_bytes=32,
    check_bytes=8,
    max_items=1_000_000,
    max_differences=100_000,
    prefix_cells=512,
)

snapshot = ocelot.Snapshot.from_buffer(
    memoryview(ids),
    config=cfg,
)

encoder = snapshot.encoder(session_id=42)
frame = bytearray(65536)

written = encoder.emit_into(frame)
payload = memoryview(frame)[:written]
```

The Python binding should use the [Python buffer protocol](https://docs.python.org/3/c-api/buffer.html), accepting contiguous buffers without constructing Python objects for individual identifiers.

`decode_into()` should populate writable NumPy arrays or `memoryview` buffers. Long-running native construction and decoding should release the GIL when the wrapper can guarantee buffer lifetime and exclusive mutation.

##### WASM — browser-compatible streaming

The browser build should offer scalar and SIMD128 variants targeting [`wasm32-unknown-unknown`](https://doc.rust-lang.org/rustc/platform-support/wasm32-unknown-unknown.html).

```typescript
const inventory = Ocelot.inventory({
  keyBytes: 32,
  maxItems: 100_000,
  maxDifferences: 20_000,
  prefixCells: 128,
});

inventory.insertMany(eventIds);

const snapshot = inventory.snapshot();
const encoder = snapshot.encoder(42n);

const frame = new Uint8Array(16_384);
const written = encoder.emitInto(frame);

socket.send(frame.subarray(0, written));
```

The implementation should expose typed-array views into WASM linear memory for high-throughput callers. Ordinary JavaScript-owned arrays may require copying across the WASM boundary, and those copies must be reported in benchmarks.

Peerbit's [batched coded-symbol interface](https://github.com/dao-xyz/peerbit/blob/master/packages/programs/data/shared-log/src/sync/rateless-iblt.ts) provides a concrete precedent for `BigUint64Array` transfers.

Required browser properties include

- Runtime selection between scalar and SIMD128 modules.
- No mandatory WebAssembly threads or shared memory.
- Optional Web Worker execution.
- Explicit workspace limits and predictable memory growth.
- No dependency on operating-system entropy inside deterministic coding operations.
- Identical encoded bytes across scalar, x86-64, ARM64 and WASM implementations.

### 4.4 Four Named Production Benchmark Profiles

The following four profiles define reproducible Phase-0 workloads for the head-to-head comparisons in Sections 5–7.

They are **production-informed synthetic fixtures** derived from the inspected implementations. Their numerical differences, mutation distributions and network parameters are benchmark choices. No unverified production traces are presented as measurements.

#### 4.4.1 Canonical profile matrix

| Parameter | Profile A — Bitcoin Erlay | Profile B — Nostr NIP-77 | Profile C — P2P Mempool & Gossip | Profile D — Local-First CRDT & Edge |
|---|---:|---:|---:|---:|
| Primary reference | BIP-330 / Bitcoin Core | strfry / Negentropy | Geth / libp2p / Agave | Iroh / Automerge / Loro |
| Local inventory size | 210 | 1,000,000 | 250,000 | 100,000 |
| Remote inventory size | 210 | 1,000,000 | 250,000 | 100,000 |
| Primary $`d`$ | 16 | 1,000 | 2,000 | 10,000 |
| `have_only` | 8 | 500 | 1,000 | 5,000 |
| `need_only` | 8 | 500 | 1,000 | 5,000 |
| Logical key width | 4 B | 32 B | 32 B | 32 B |
| Additional metadata | 32 B original `wtxid` | 8 B timestamp | Arrival and expiry times | Document ID and revision |
| Primary Ocelot wire key | 4 B | 32 B | 8 B salted | 32 B |
| Alternative wire key | 8 B | 8 B salted | 32 B | 8 B salted |
| Difference distribution | Uniform hashed arrivals | Temporally clustered | Sliding-window churn | Offline causal bursts |
| Mutation rate | 7 inserts/s before freeze | 100 ops/s | 20,000 ops/s | 10 ops/s while online |
| Primary RTT | 100 ms | 100 ms | 20 ms | 100 ms |
| Bandwidth | 10 Mbit/s | 10 Mbit/s | 100 Mbit/s | 5 Mbit/s |
| Application frame limit | 4,096 B | 60,000 B binary | 1,150 B datagram | 16,384 B |
| Transport model | Reliable TCP | WebSocket | QUIC datagram | Reliable QUIC stream |
| Initial prefix | 32 cells | 512 cells | 1,024 cells | 128 cells |
| Additional scratch budget | 256 KiB | 128 MiB | 64 MiB | 8 MiB |
| Primary maintenance mode | Mutable snapshot | Cold and preindexed | Incremental live | Cold reconnect |
| Difference known to encoder | No | No | No | No |

The scratch budget excludes the application's original objects and independently maintained persistent inventory. Benchmark reports must separately disclose all allocations, including reverse maps, retained key copies, snapshot state and scheduler metadata.

#### 4.4.2 Profile A — `Bitcoin Erlay (BIP-330)`

**Purpose:** Determine whether a rateless hybrid can justify its framing, arithmetic and continuation costs against compact BCH reconciliation at small differences.

**Reference implementations:** [BIP-330](https://github.com/bitcoin/bips/blob/master/bip-0330.mediawiki), [Bitcoin Core PR #35591](https://github.com/bitcoin/bitcoin/pull/35591), [`bitcoin-core/minisketch`](https://github.com/bitcoin-core/minisketch).

| Parameter | Exact configuration |
|---|---|
| $`N`$ | 210 per peer |
| $`d`$ | 16 primary |
| Keys | Nonzero 32-bit salted SipHash projections of synthetic 32-byte `wtxid` values |
| Arrival model | 7 transactions/s over 30 seconds |
| Difference selection | Uniformly selected distinct transaction identities |
| Churn | Append during collection, immutable snapshot during reconciliation |
| Initial estimator | $`q=0.25`$, additive margin 1 |
| RTT | 100 ms |
| Bandwidth | 10 Mbit/s |
| Frame limit | 4,096 B application payload |
| Loss | 0% |
| Initial Ocelot prefix | 32 cells |

**Difference sweep**

```math
d\in\{0,2,4,8,16,32,64,128,256\}
```

Add a separate unequal-cardinality test for odd differences and strongly asymmetric announcement sets.

**Mandatory comparisons**

1. Minisketch with oracle capacity, reported as an optimistic lower-bound baseline.
2. Minisketch with the BIP-330 estimator, false-positive sizing and one extension.
3. Minisketch with the original paper's bisection strategy.
4. Pure Ocelot 32-bit RIBLT.
5. Ocelot with 64-bit cubic residual completion.
6. Ocelot with a fixed initial PinSketch and rateless continuation.

The 64-bit hybrid modes must report their additional identifier width and bytes explicitly.

**Primary metrics:** Serialized bytes, initial success probability, encoder CPU time, decoder CPU time, extension frequency, fallback frequency and p95 completion latency.

**Decision criterion:** Establish the small-difference region where Minisketch remains preferable and determine whether Ocelot's hybrid improves the unknown-difference tail.

---

#### 4.4.3 Profile B — `Nostr NIP-77 Relay Sync (strfry / Negentropy)`

**Purpose:** Measure the trade-off between ordered range reconciliation and progressive rateless discovery over a WAN.

**Reference implementations:** [`hoytech/strfry`](https://github.com/hoytech/strfry), [`hoytech/negentropy`](https://github.com/hoytech/negentropy), [NIP-77](https://github.com/nostr-protocol/nips/blob/master/77.md).

| Parameter | Exact configuration |
|---|---|
| $`N`$ | 1,000,000 per peer |
| $`d`$ | 1,000 primary |
| Keys | 32-byte synthetic event hashes |
| Ordering metadata | Unsigned 64-bit timestamps |
| Time horizon | 86,400 seconds |
| Difference clustering | 90% within the newest 1% of the time horizon, remainder uniform |
| Churn | 50 insertions and 50 removals per second |
| Snapshot | Frozen before initial reconciliation |
| RTT | 100 ms |
| Bandwidth | 10 Mbit/s |
| Frame target | 60,000 B binary |
| WebSocket model | Hexadecimal NIP-77 envelopes and separate negotiated binary Ocelot transport |
| Loss | 0% |
| Initial Ocelot prefix | 512 cells |

**Cardinality sweep**

```math
N\in\{10^4,10^5,10^6,10^7\}
```

**Difference sweep**

```math
d\in\{0,2,10,100,1000,10000,100000\}
```

Discard combinations with $`d\gt2N`$. For the 10-million-event experiment, partition the inventory where required by the reference relay's configured query limits.

**Mandatory distribution variants**

- **Recent-tail divergence.** Most missing events occur near the newest timestamps.
- **Historical holes.** Differences occupy ten disjoint, equal-duration historical windows.
- **Uniform divergence.** Differing identities are sampled uniformly throughout the full inventory.
- **One-sided backfill.** One relay has a strict subset of the other's inventory.

**Mandatory comparisons**

1. Negentropy with vector construction and sorting included.
2. Negentropy with a precomputed ordered B-tree inventory.
3. Go RIBLT.
4. Riblet fixed-prefix construction.
5. Ocelot native 32-byte mode.
6. Ocelot salted 64-bit mode with full-identity confirmation.
7. Ocelot pre-maintained prefix and cold construction.

Report binary codec bytes, hexadecimal expansion, JSON envelope bytes, WebSocket framing and object retrieval independently.

**Primary metrics:** Cold-build time, preindexed reconciliation time, range queries, peak RSS, serialized bytes, sequential round trips and p95 completion latency.

**Decision criterion:** Demonstrate whether rateless reconciliation can offset Negentropy's advantage on clustered inventories through lower interaction count and efficient cold construction.

---

#### 4.4.4 Profile C — `P2P Mempool & Gossip Sync (Ethereum / libp2p / Solana)`

**Purpose:** Determine whether continuous inventory maintenance remains inexpensive enough for a high-churn node and whether rateless repair can complete within a WAN latency budget.

**Reference implementations:** [Geth transaction propagation](https://github.com/ethereum/go-ethereum/blob/master/eth/handler.go), [Go GossipSub](https://github.com/libp2p/go-libp2p-pubsub/blob/master/gossipsub.go), [Agave CRDS pull](https://github.com/anza-xyz/agave/blob/master/gossip/src/crds_gossip_pull.rs).

| Parameter | Exact configuration |
|---|---|
| $`N`$ | 250,000 per peer |
| $`d`$ | 2,000 primary |
| Logical key | 32-byte cryptographic identifier |
| Compact wire key | 64-bit salted projection |
| Mutation rate | 10,000 insertions and 10,000 removals per second |
| Inventory policy | Constant cardinality, sliding-window expiry |
| Distribution | 80% of differing IDs from the newest 10% of arrivals, 20% uniform |
| Snapshot cadence | 1 second |
| RTT | 20 ms |
| Bandwidth | 100 Mbit/s |
| UDP payload | 1,200 B |
| Ocelot application frame | 1,150 B |
| Primary loss | 0% |
| Initial prefix | 1,024 cells |

**Mutation-rate sweep**

```math
\lambda\in\{1000,5000,20000,50000\}
\quad\text{operations/s}
```

**Difference sweep**

```math
d\in\{10,100,1000,2000,10000,50000\}
```

**Transport impairment sweep**

| Scenario | Independent frame loss | Reordering |
|---|---:|---:|
| C0 | 0% | 0 frames |
| C1 | 1% | Up to 4 frames |
| C2 | 5% | Up to 16 frames |
| C3 | 10% | Up to 32 frames |

For lossy tests, the transport simulation must preserve symbol indices. Missing datagrams may be replaced by later independent coded symbols where the decoder supports sparse indices. Otherwise, explicit retransmission and its cost must be included.

**Mandatory comparisons**

1. Explicit 32-byte hash inventory exchange.
2. GossipSub-style identifier announcements and requests.
3. Bloom-filter inventory repair with repeated exchanges and verified completion.
4. Fixed-capacity Minisketch over salted 64-bit IDs.
5. Go RIBLT and optimized Rust RIBLT.
6. Ocelot live prefix maintenance with frozen generations.
7. Ocelot cold rebuild on every synchronization round.

These comparisons model inventory discovery and repair. They must preserve equivalent completeness requirements when comparing approximate and exact approaches.

**Primary metrics:** Insertions/s, removals/s, cycles per mutation, p99 mutation latency, snapshot creation latency, retained snapshot memory, datagrams transmitted, completion latency and confirmation cost.

**Decision criterion:** Establish the churn rate at which maintaining reusable prefixes becomes cheaper than rebuilding inventories and identify the continuation overhead under packet loss.

---

#### 4.4.5 Profile D — `Local-First CRDT & Edge Sync (iroh / Automerge / Loro)`

**Purpose:** Evaluate unknown-difference recovery under bimodal workloads, constrained memory and browser-compatible execution.

**Reference implementations:** [`iroh-docs`](https://github.com/n0-computer/iroh-docs), [Automerge synchronization](https://github.com/automerge/automerge/blob/main/rust/automerge/src/sync.rs), [Loro](https://github.com/loro-dev/loro), [Yjs synchronization](https://github.com/yjs/y-protocols/blob/master/src/sync.js), [DXOS experimental RIBLT synchronization](https://github.com/dxos/dxos/pull/13524).

| Parameter | Exact configuration |
|---|---|
| $`N`$ | 100,000 per peer |
| Reconnect $`d`$ | 10,000 primary |
| Logical key | 32-byte change, entry or document-state digest |
| Additional metadata | Document identity and monotonic revision |
| Online mutation rate | 10 operations/s |
| Offline history | Ten independent writer histories |
| Distribution | Contiguous missing suffixes distributed across writer histories |
| RTT | 100 ms |
| Bandwidth | 5 Mbit/s |
| Transport | Reliable QUIC stream |
| Frame limit | 16,384 B |
| Initial prefix | 128 cells |
| Additional scratch budget | 8 MiB |
| Execution targets | Native scalar, native SIMD, WASM scalar, WASM SIMD128 |

**Declared bimodal workload**

| Workload class | Probability | Difference values |
|---|---:|---|
| Already synchronized | 20% | 0 |
| Active editing | 60% | Uniform selection from 2, 4, 6, 8, 10 |
| Short interruption | 10% | 1,000 |
| Offline reconnect | 8% | 10,000 |
| Extended offline reconnect | 2% | 100,000 |

These weights define a reproducible benchmark distribution. They are independent of any unverified production frequency estimate.

**Mandatory comparisons**

1. Existing state-vector synchronization for contiguous histories.
2. Automerge-style Bloom-filter and heads discovery.
3. Iroh-style range fingerprint exchange.
4. Pure RIBLT.
5. Ocelot with the eight-byte cubic syndrome.
6. Ocelot with a 256-byte initial 64-bit PinSketch and rateless continuation.
7. Explicit inventory transfer for small browser-resident sets.

The vector-based baselines should receive the causal information available in their native application model. A separate unordered inventory benchmark should isolate the case where such information is unavailable.

**Primary metrics:** Median, p95 and p99 completion time, additional RTT probability, peak linear memory, WASM module size, JavaScript-to-WASM bytes copied, allocation count, longest uninterrupted browser processing interval and transmitted bytes.

**Decision criterion:** Determine whether the hybrid reduces the cost of common small differences while preserving bounded memory and efficient recovery from large reconnects.

---

#### 4.4.6 Common reproducibility and reporting requirements

All four profiles use the same deterministic fixture-generation contract.

1. Use the ASCII domain separator `ocelot-audit-v1`.
2. Encode the profile letter, trial number and item index in canonical fixed-width fields.
3. Generate synthetic 32-byte object identities with BLAKE3 over the domain-separated input.
4. Derive independent streams for common records, local-only records, remote-only records, timestamps, mutation choices and transport impairments.
5. Generate exactly $`N-d/2`$ common identifiers and $`d/2`$ exclusive identifiers on each side for equal-cardinality fixtures.
6. When testing unequal cardinalities, explicitly record both exclusive counts.
7. Generate short IDs using the profile's declared mapping and salt. Record every detected collision and its handling.
8. Preserve a sorted full-identifier ground truth for both recovered directions.
9. Run each profile with at least 100 independent fixture seeds for latency and byte distributions. Use additional trials for rare-event correctness testing.
10. Run network simulations at 1 ms, 20 ms and 100 ms RTT while holding the inventory fixture constant.

The benchmark harness should assign deterministic trial identifiers and publish the exact generator implementation, algorithm versions, compiler flags and machine configuration with the results.

##### Required output metrics

| Metric | Measurement |
|---|---|
| Cold construction | Wall time, CPU cycles, nanoseconds per input identifier |
| Incremental maintenance | Insertions/s, removals/s, cycles per mutation |
| Snapshot cost | Time, copied bytes, retained memory |
| Symbol generation | Coded cells/s and serialized bytes/s |
| Symbol consumption | Cells/s, peel operations and residual-solver invocations |
| Recovery | Decode time, success probability, additional symbols required |
| Wire efficiency | Total bytes, bytes per difference, headers, padding, negotiation and confirmation |
| Network behavior | Sequential round trips, in-flight overshoot, retransmission and completion latency |
| Memory | Peak RSS, arena high-water mark, scheduler state and reverse-map cost |
| Cross-language overhead | FFI calls, copies, wrapper CPU time and allocations |
| Correctness | Both directional outputs compared against full-identifier ground truth |
| Failure handling | Underestimation, collision detection, resource exhaustion, retry and fallback |

For $`d=0`$, report absolute transmitted bytes and latency because bytes per difference is undefined.

##### Phase-0 acceptance gates

| Gate | Required result |
|---|---|
| Correctness | Zero silent incorrect reconciliations across at least 1,000,000 randomized and deliberately constructed collision trials, with independent full-identity verification enabled. |
| Determinism | Byte-identical test vectors across scalar, x86-64, ARM64 and WASM implementations. |
| Cold construction | ≤100 ms single-core at $`N=10^6`$, $`d=1000`$, with a 30 ms stretch target. |
| Coded-cell throughput | ≥5× the measured Go/Rust reference throughput under equivalent key widths and checks. |
| Streaming memory | ≤24 KiB active 512-cell working slab, with all additional inventory and scheduling memory disclosed separately. |
| Hybrid advantage | ≥20% improvement in p95 end-to-end latency or ≥10% fewer transmitted bytes at matched one-RTT completion against the better tuned pure alternative. |
| Allocation behavior | Zero hot-path heap allocations after workspace initialization. |
| Interoperability | C99, Rust, Go, Python and WASM adapters recover identical directional results from shared fixtures. |

Zero failures in one million trials is an empirical acceptance test. It does not prove the absence of silent failures or establish a cryptographic failure bound.

**Production recommendation:** Prioritize a directional, bounded-memory reconciliation engine with reusable snapshots and efficient native 32-byte identifiers. Treat the eight-byte BCH residual solver and initial PinSketch as independently removable optimizations. Their inclusion in Ocelot v1 should depend on measured end-to-end improvements across these four workload profiles, particularly against extensible Minisketch, optimized Riblet construction, and preindexed Negentropy.

---

## 5. Reproducible `ocelot/bench/` Architecture & `competitors.lock` Specification

### 5.1. Benchmark contract

The Phase-0 benchmark must answer one question before Ocelot commits to a stable C99 ABI, language bindings, and a production wire format.

**Does the hybrid design improve reconciliation completion time enough to justify its additional algebra, implementation complexity, and wire overhead?**

Every implementation receives identical input sets, operates in its native language, produces independently verifiable reconciliation results, and emits the same machine-readable measurement format.

| Principle | Enforcement |
|---|---|
| Reproducibility | Immutable source commits, dependency locks, toolchain versions, workload hashes and machine manifests |
| Native execution | Separate optimized C++, Go and Rust executables |
| Equivalent inputs | One canonical binary workload shared across languages |
| Comparable outcomes | Recover both directional set differences and verify against independent ground truth |
| Honest accounting | Measure construction, maintenance, decoding, serialization, complete protocol transcripts and memory |
| Deployment relevance | Evaluate known and unknown difference sizes, mutable sets and realistic network conditions |
| Falsifiability | Freeze acceptance thresholds and workload weights before collecting publishable results |

The following is an implementation blueprint grounded in upstream source inspection. The build recipes describe the proposed benchmark adapters. Compilation, execution and performance measurements remain Phase-0 work.

### 5.2. Directory layout

```text
ocelot/
├── CMakeLists.txt
├── include/
├── src/
└── bench/
    ├── README.md
    ├── competitors.lock
    ├── toolchains.lock
    ├── requirements.lock
    ├── scripts/
    │   ├── bootstrap_toolchains.sh
    │   ├── fetch_and_build_competitors.sh
    │   ├── capture_machine_info.sh
    │   ├── verify_workloads.py
    │   ├── validate_results.py
    │   └── plot_benchmarks.py
    ├── datasets/
    │   ├── gen_workload.cpp
    │   ├── workload_format.md
    │   ├── splitmix64.h
    │   ├── golden_vectors.json
    │   └── generated/
    ├── common/
    │   ├── workload.h
    │   ├── measurement.h
    │   ├── transcript.h
    │   └── result.schema.json
    ├── adapters/
    │   ├── ocelot/
    │   │   └── main.cpp
    │   ├── minisketch/
    │   │   └── main.cpp
    │   ├── riblet/
    │   │   ├── main.cpp
    │   │   └── adapter.mk
    │   ├── negentropy/
    │   │   └── main.cpp
    │   ├── riblt_go/
    │   │   ├── go.mod
    │   │   ├── go.sum
    │   │   └── main.go
    │   ├── riblt_rust/
    │   │   ├── Cargo.toml
    │   │   ├── Cargo.lock
    │   │   └── src/main.rs
    │   ├── riblt_rust_stream/
    │   │   ├── Cargo.toml
    │   │   ├── Cargo.lock
    │   │   └── src/main.rs
    │   ├── fixed_iblt/
    │   │   └── main.cpp
    │   └── sorted_exchange/
    │       └── main.cpp
    ├── runner/
    │   ├── run_suite.py
    │   ├── matrix.toml
    │   ├── profiles.toml
    │   ├── simulate_wan.py
    │   ├── aggregate.py
    │   └── evaluate_gates.py
    ├── vendor/
    ├── build/
    ├── bin/
    ├── results/
    │   ├── manifests/
    │   ├── raw/
    │   ├── transcripts/
    │   ├── cpu.csv
    │   ├── wire.csv
    │   ├── wan.csv
    │   ├── correctness.csv
    │   └── gates.json
    └── charts/
        ├── wire-efficiency.svg
        ├── cpu-speed.svg
        ├── wan-completion.svg
        └── regime-map.svg
```

Keep `vendor/`, `build/`, downloaded toolchains, generated workloads and raw measurement files outside ordinary Git history. Commit their reconstruction instructions, checksums, aggregated results and publication-ready SVGs.

Publish the complete raw result archive alongside each benchmark release.

### 5.3. Verified competitor inventory

The upstream repositories were inspected through live GitHub source and repository metadata. The lock below uses concrete Git commits observed on their default branches.

| Implementation | Default branch | Verified revision | Build mechanism | License |
|---|---|---|---|---|
| [bitcoin-core/minisketch](https://github.com/bitcoin-core/minisketch) | `master` | [`d44dca4`](https://github.com/bitcoin-core/minisketch/commit/d44dca4e3f64a8db6335e444fdbb6da2d15a028b) | CMake or Autotools | MIT |
| [hoytech/riblet](https://github.com/hoytech/riblet) | `master` | [`bfdb52a`](https://github.com/hoytech/riblet/commit/bfdb52a4727a8fdfcb59ce2e03d2118e73a329a2) | GNU Make and `golpe` submodule | MIT |
| [yangl1996/riblt](https://github.com/yangl1996/riblt) | `master` | [`4afa6bc`](https://github.com/yangl1996/riblt/commit/4afa6bc06cb2237d9ea273a51d97a7e05b3f573b) | Go modules | MIT |
| [hoytech/negentropy](https://github.com/hoytech/negentropy) | `master` | [`fe0bb8a`](https://github.com/hoytech/negentropy/commit/fe0bb8ad4d636776e2e16c4f2369c4eae47f1b34) | Header-only C++ and OpenSSL | MIT |
| [samWighton/rateless_iblt](https://github.com/samWighton/rateless_iblt) | `main` | [`e71c26b`](https://github.com/samWighton/rateless_iblt/commit/e71c26b48bbc8eac917e24b63d0c11f5cd076681) | Cargo, package `riblt` | MIT |
| [ngerakines/riblt-rs](https://github.com/ngerakines/riblt-rs) | `main` | [`d0737ae`](https://github.com/ngerakines/riblt-rs/commit/d0737aeeac0f705ea0f26ebf7421a8b9f307b7d0) | Cargo, package `riblt` | MIT |

#### Rust baseline selection

There are two relevant Rust implementations with the same Cargo package name.

- **`samWighton/rateless_iblt`** is the Rust implementation referenced by the original Go repository. Its Git manifest declares `riblt` version `0.1.3`, edition 2024. Its published [docs.rs release history](https://docs.rs/crate/riblt/latest) lists `0.1.1`. The benchmark must use the pinned Git source to obtain the inspected API. [Cargo manifest](https://github.com/samWighton/rateless_iblt/blob/main/Cargo.toml)
- **`ngerakines/riblt-rs`** declares `riblt` version `0.1.0`, edition 2024, and exposes streaming encoder and decoder interfaces. Its observed March 2026 development is more recent than the April 2025 head of `samWighton/rateless_iblt`. [Cargo manifest](https://github.com/ngerakines/riblt-rs/blob/main/Cargo.toml) and [public API](https://github.com/ngerakines/riblt-rs/blob/main/src/lib.rs)

Include both. Use the faster correct Rust implementation when evaluating Ocelot's performance gate. Recent activity establishes a useful selection criterion, but ongoing maintenance cannot be guaranteed from commit history alone.

The Go reference also has a published [`v0.1.2`](https://pkg.go.dev/github.com/yangl1996/riblt@v0.1.2) module version. The lock intentionally selects its inspected `master` commit.

The [minisketch](https://github.com/bitcoin-core/minisketch/releases), [riblet](https://github.com/hoytech/riblet/releases), [negentropy](https://github.com/hoytech/negentropy/releases), [Go RIBLT](https://github.com/yangl1996/riblt/releases), [Sam Wighton Rust](https://github.com/samWighton/rateless_iblt/releases) and [Gerakines Rust](https://github.com/ngerakines/riblt-rs/releases) GitHub release pages do not provide a consistent release-based pinning mechanism. Record tags separately during lock refresh. A GitHub release, a Git tag and a package-registry version are distinct identifiers.

### 5.4. Concrete `competitors.lock`

Use TOML with immutable Git revisions and explicit build commands.

The following proposed lock is interpreted from the `bench/` directory by `scripts/fetch_and_build_competitors.sh`. All `adapters/` paths and `ocelot-bench-*` binaries belong to this suite.

```toml
schema = 1
source_snapshot = "2026-12-16"
root = "bench"
vendor_dir = "vendor"
build_dir = "build"
bin_dir = "bin"

[policy]
require_full_commit = true
allow_floating_refs = false
verify_clean_checkout = true
record_submodules = true
record_binary_sha256 = true
record_dependency_locks = true
allow_network_during_measurement = false

[build]
cpp_standard = "c++20"
cpp_release = "-O3 -DNDEBUG"
linux_amd64_native = "-march=native"
darwin_arm64_native = "-mcpu=native"
rustflags = "-C target-cpu=native"
cargo_profile = "release"
go_cgo_enabled = "0"
go_linux_amd64 = "v4"
go_darwin_arm64 = "v8.0"

[[competitor]]
id = "minisketch"
language = "C++"
license = "MIT"
repo = "https://github.com/bitcoin-core/minisketch.git"
branch = "master"
ref_kind = "commit"
commit = "d44dca4e3f64a8db6335e444fdbb6da2d15a028b"
source = "vendor/minisketch"
build_system = "cmake"
include = ["vendor/minisketch/include"]
link = ["build/minisketch/lib/libminisketch.a"]
binary = "bin/ocelot-bench-minisketch"
modes = ["oracle", "bip330-single-extension", "doubling"]
commands = [
  '''cmake -S vendor/minisketch -B build/minisketch -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_CXX_COMPILER="$CXX" -DCMAKE_CXX_FLAGS_RELEASE="$CXXFLAGS" -DBUILD_SHARED_LIBS=OFF -DMINISKETCH_BUILD_TESTS=ON -DMINISKETCH_BUILD_BENCHMARK=ON -DMINISKETCH_INSTALL=OFF -DMINISKETCH_FIELDS="32;64"''',
  '''cmake --build build/minisketch --parallel "$JOBS"''',
  '''ctest --test-dir build/minisketch --output-on-failure''',
  '''"$CXX" $CXXFLAGS -std=c++20 -Icommon -Ivendor/minisketch/include adapters/minisketch/main.cpp build/minisketch/lib/libminisketch.a $CRYPTO_FLAGS -o bin/ocelot-bench-minisketch'''
]

[[competitor]]
id = "riblet"
language = "C++"
license = "MIT"
repo = "https://github.com/hoytech/riblet.git"
branch = "master"
ref_kind = "commit"
commit = "bfdb52a4727a8fdfcb59ce2e03d2118e73a329a2"
source = "vendor/riblet"
build_system = "gnu-make-golpe"
submodules = ["golpe"]
include = [
  "vendor/riblet/src",
  "vendor/riblet/build",
  "vendor/riblet/golpe/external"
]
link = ["crypto", "ssl", "pthread", "dl"]
upstream_binary = "vendor/riblet/riblet"
binary = "bin/ocelot-bench-riblet"
modes = ["fixed-prefix", "streaming", "riblt0"]
commands = [
  '''git -C vendor/riblet submodule update --init''',
  '''make -C vendor/riblet setup-golpe''',
  '''make -C vendor/riblet -j"$JOBS" CXX="$CXX" OPT="$CXXFLAGS" XCXXFLAGS="$SSL_CFLAGS" XLDFLAGS="$SSL_LDFLAGS"''',
  '''make -C vendor/riblet -f Makefile -f "$ROOT/adapters/riblet/adapter.mk" bench-adapter ROOT="$ROOT" CXX="$CXX" OPT="$CXXFLAGS" XCXXFLAGS="$SSL_CFLAGS" XLDFLAGS="$SSL_LDFLAGS"'''
]

[[competitor]]
id = "riblt_go"
language = "Go"
license = "MIT"
repo = "https://github.com/yangl1996/riblt.git"
branch = "master"
ref_kind = "commit"
commit = "4afa6bc06cb2237d9ea273a51d97a7e05b3f573b"
published_module_version = "v0.1.2"
source = "vendor/riblt_go"
build_system = "go-modules"
module = "github.com/yangl1996/riblt"
module_go_version = "1.21"
adapter_manifest = "adapters/riblt_go/go.mod"
binary = "bin/ocelot-bench-riblt-go"
modes = ["sketch", "streaming"]
commands = [
  '''(cd vendor/riblt_go && go test ./...)''',
  '''(cd adapters/riblt_go && go mod verify)''',
  '''(cd adapters/riblt_go && CGO_ENABLED=0 go build -mod=readonly -trimpath -buildvcs=false -o "$ROOT/bin/ocelot-bench-riblt-go" .)'''
]

[[competitor]]
id = "negentropy"
language = "C++"
license = "MIT"
repo = "https://github.com/hoytech/negentropy.git"
branch = "master"
ref_kind = "commit"
commit = "fe0bb8ad4d636776e2e16c4f2369c4eae47f1b34"
source = "vendor/negentropy"
build_system = "header-only"
include = ["vendor/negentropy/cpp"]
link = ["crypto"]
binary = "bin/ocelot-bench-negentropy"
modes = ["vector", "btree-mem"]
commands = [
  '''"$CXX" $CXXFLAGS -std=c++20 -Icommon -Ivendor/negentropy/cpp adapters/negentropy/main.cpp $CRYPTO_FLAGS -o bin/ocelot-bench-negentropy'''
]

[[competitor]]
id = "riblt_rust"
language = "Rust"
license = "MIT"
repo = "https://github.com/samWighton/rateless_iblt.git"
branch = "main"
ref_kind = "commit"
commit = "e71c26b48bbc8eac917e24b63d0c11f5cd076681"
source = "vendor/riblt_rust"
build_system = "cargo"
package = "riblt"
source_version = "0.1.3"
edition = "2024"
adapter_manifest = "adapters/riblt_rust/Cargo.toml"
binary = "bin/ocelot-bench-riblt-rust"
modes = ["block", "progressive-prefix"]
commands = [
  '''cargo test --release --locked --manifest-path vendor/riblt_rust/Cargo.toml --lib''',
  '''cargo build --release --locked --offline --manifest-path adapters/riblt_rust/Cargo.toml --target-dir build/riblt_rust''',
  '''cp build/riblt_rust/release/ocelot-bench-riblt-rust bin/'''
]

[[competitor]]
id = "riblt_rust_stream"
language = "Rust"
license = "MIT"
repo = "https://github.com/ngerakines/riblt-rs.git"
branch = "main"
ref_kind = "commit"
commit = "d0737aeeac0f705ea0f26ebf7421a8b9f307b7d0"
source = "vendor/riblt_rust_stream"
build_system = "cargo"
package = "riblt"
source_version = "0.1.0"
edition = "2024"
adapter_manifest = "adapters/riblt_rust_stream/Cargo.toml"
binary = "bin/ocelot-bench-riblt-rust-stream"
modes = ["streaming", "checked-sketch"]
commands = [
  '''cargo test --release --locked --manifest-path vendor/riblt_rust_stream/Cargo.toml --lib''',
  '''cargo build --release --locked --offline --manifest-path adapters/riblt_rust_stream/Cargo.toml --target-dir build/riblt_rust_stream''',
  '''cp build/riblt_rust_stream/release/ocelot-bench-riblt-rust-stream bin/'''
]

[[reference]]
id = "fixed_iblt"
language = "C++"
license = "BSD-3-Clause"
source = "adapters/fixed_iblt"
revision = "suite-git-commit"
binary = "bin/ocelot-bench-fixed-iblt"
commands = [
  '''"$CXX" $CXXFLAGS -std=c++20 -Icommon adapters/fixed_iblt/main.cpp $CRYPTO_FLAGS -o bin/ocelot-bench-fixed-iblt'''
]

[[reference]]
id = "sorted_exchange"
language = "C++"
license = "BSD-3-Clause"
source = "adapters/sorted_exchange"
revision = "suite-git-commit"
binary = "bin/ocelot-bench-sorted-exchange"
commands = [
  '''"$CXX" $CXXFLAGS -std=c++20 -Icommon adapters/sorted_exchange/main.cpp $CRYPTO_FLAGS -o bin/ocelot-bench-sorted-exchange'''
]
```

#### Build-script environment

The script must establish an absolute `ROOT` pointing to `bench/`, create output directories and resolve all toolchain variables before executing recipes.

```bash
set -euo pipefail

export ROOT="$(pwd -P)"
export CXX="${CXX:-c++}"
export JOBS="${JOBS:-8}"
export CGO_ENABLED=0
export GOTOOLCHAIN=local
export RUSTFLAGS="-C target-cpu=native"

mkdir -p vendor build bin results/manifests

case "$(uname -s)-$(uname -m)" in
  Linux-x86_64)
    export CXXFLAGS="-O3 -DNDEBUG -march=native"
    export GOAMD64=v4
    ;;
  Darwin-arm64)
    export CXXFLAGS="-O3 -DNDEBUG -mcpu=native"
    export GOARM64=v8.0
    ;;
  *)
    echo "Unsupported benchmark host" >&2
    exit 1
    ;;
esac

export SSL_CFLAGS="$(pkg-config --cflags openssl)"
export SSL_LDFLAGS="$(pkg-config --libs-only-L openssl)"
export CRYPTO_FLAGS="$(pkg-config --cflags --libs libcrypto)"
```

The compiler choices follow the documented [GCC native architecture options](https://gcc.gnu.org/onlinedocs/gcc/x86-Options.html), [Rust CPU code-generation options](https://doc.rust-lang.org/rustc/codegen-options/index.html) and [Go architecture build settings](https://go.dev/doc/install/source#environment).

On Apple Silicon, record the compiler's resolved CPU target and verify PMULL code generation. On Zen 5, verify that the host actually exposes the selected Go v4 instruction set before building.

Failure to locate OpenSSL headers, libraries or `pkg-config` must produce an actionable diagnostic. Permit an explicitly configured local OpenSSL prefix through `PKG_CONFIG_PATH`.

#### Immutable source acquisition

Ordinary benchmark execution must never silently advance a dependency.

```bash
fetch_pinned_repo() {
    local url="$1"
    local directory="$2"
    local revision="$3"

    if [ ! -d "$directory/.git" ]; then
        git clone --no-checkout "$url" "$directory"
    fi

    git -C "$directory" fetch --tags origin
    git -C "$directory" checkout --detach "$revision"

    test "$(git -C "$directory" rev-parse HEAD)" = "$revision"
    test -z "$(git -C "$directory" status --porcelain)"
}
```

Provide a separate explicit `--refresh-lock` operation.

1. Discover the default branch with `git ls-remote --symref`.
2. Fetch all branch and tag references.
3. Record the latest applicable release and tag, if available.
4. Resolve the selected reference to its complete commit hash.
5. Capture recursive submodule revisions, dependency locks and source-tree hashes.
6. Require an explicit lockfile diff before accepting the refreshed benchmark cohort.

The initial Go and Cargo dependency-resolution stage generates adapter `go.sum` and `Cargo.lock` files. Commit these files before collecting results. Pre-fetch locked dependencies so repeated builds can execute offline.

For Riblet, preserve the upstream `golpe` Git link and recursively record the submodules initialized by `setup-golpe`. Its upstream [`Makefile`](https://github.com/hoytech/riblet/blob/master/Makefile) delegates compilation to [`golpe/rules.mk`](https://github.com/hoytech/golpe/blob/111d13f/rules.mk).

### 5.5. Clean toolchain bootstrap

Bare benchmark hosts should require no system-wide Go or Rust installation.

```text
bench/.toolchains/
├── go/
├── go-cache/
├── go-mod-cache/
├── cargo/
├── rustup/
├── downloads/
└── manifests/
```

A practical initial toolchain lock is:

```toml
schema = 1

[go]
version = "1.26.6"
linux_amd64_archive = "go1.26.6.linux-amd64.tar.gz"
linux_amd64_sha256 = "708effb774be8237570d0add163225abbdfaf4fca28b2611df167beba4feef89"
darwin_arm64_archive = "go1.26.6.darwin-arm64.tar.gz"
darwin_arm64_sha256 = "2dc95ce4675829f2df0e86b28bcef3283635902062a5f0580ca659bf570f3204"

[rust]
toolchain = "1.94.0"
rustup_version = "1.28.2"
profile = "minimal"
linux_target = "x86_64-unknown-linux-gnu"
darwin_target = "aarch64-apple-darwin"
```

The Go archive digests are published in the [official Go download archive](https://go.dev/dl/). The selected Rust compiler and installer have official [Rust 1.94.0](https://blog.rust-lang.org/2026/03/05/Rust-1.94.0/) and [rustup 1.28.2](https://blog.rust-lang.org/2025/05/05/Rustup-1.28.2/) release announcements.

```bash
export TOOLROOT="$ROOT/.toolchains"

export GOROOT="$TOOLROOT/go"
export GOPATH="$TOOLROOT/gopath"
export GOCACHE="$TOOLROOT/go-cache"
export GOMODCACHE="$TOOLROOT/go-mod-cache"

export CARGO_HOME="$TOOLROOT/cargo"
export RUSTUP_HOME="$TOOLROOT/rustup"

export PATH="$GOROOT/bin:$CARGO_HOME/bin:$PATH"
export GOTOOLCHAIN=local
export RUSTUP_TOOLCHAIN=1.94.0
```

Download the platform-specific installer from the [versioned rustup archive](https://rust-lang.github.io/rustup/installation/other.html).

```text
https://static.rust-lang.org/rustup/archive/1.28.2/{target}/rustup-init
```

Capture and commit its corresponding `.sha256` digest before making the bootstrap lock authoritative. Those two installer digests remain to be independently verified.

```bash
./rustup-init \
    -y \
    --no-modify-path \
    --profile minimal \
    --default-toolchain 1.94.0
```

The bootstrap stage must also capture:

```bash
"$CXX" --version
cmake --version
ninja --version
go version
go env
rustc -vV
cargo --version
openssl version -a
python3 --version
```

Use a local Python virtual environment with pinned plotting and analysis dependencies. Keep the timed executables independent of Python.

### 5.6. Common native-runner interface

Every implementation exposes the same command-line contract.

```bash
bin/ocelot-bench-riblt-go \
    --workload datasets/generated/workload.bin \
    --mode streaming \
    --threads 1 \
    --warmup 3 \
    --repetitions 7 \
    --trial-start 0 \
    --trial-count 100 \
    --transcript results/transcripts/go.jsonl \
    --output results/raw/go.jsonl
```

The Python runner orchestrates processes, controls affinity, executes the network simulator and aggregates measurements. Construction and decoding timers live inside the native executables.

#### Unified JSONL schema

Each line represents one measured trial. The following is an illustrative schema record. Its zero-valued measurements are placeholders.

```json
{
  "schema": 1,
  "run_id": "zen5-phase0-001",
  "implementation": "riblt_go",
  "revision": "4afa6bc06cb2237d9ea273a51d97a7e05b3f573b",
  "mode": "streaming",
  "profile": "p2p_mempool",
  "host": "ripper",
  "architecture": "x86_64",
  "threads": 1,
  "trial": 0,
  "repetition": 0,
  "seed_hex": "0x6a09e667f3bcc909",
  "workload_sha256": null,
  "distribution": "uniform",
  "n_a": 1000000,
  "n_b": 1000000,
  "d": 1000,
  "key_bytes": 8,
  "short_id_bits": 64,
  "build_a_ns": 0,
  "build_b_ns": 0,
  "encode_ns": 0,
  "serialize_ns": 0,
  "deserialize_ns": 0,
  "decode_ns": 0,
  "verify_ns": 0,
  "insert_ns": 0,
  "delete_ns": 0,
  "insert_count": 0,
  "delete_count": 0,
  "cells_generated": 0,
  "cell_updates": 0,
  "cells_transmitted": 0,
  "cells_consumed": 0,
  "bytes_a_to_b": 0,
  "bytes_b_to_a": 0,
  "application_bytes": 0,
  "round_trips": 0,
  "extensions": 0,
  "fallbacks": 0,
  "peak_rss_bytes": 0,
  "allocator_peak_bytes": null,
  "hot_allocations": null,
  "status": "unmeasured",
  "verification": "unmeasured",
  "transcript_id": null
}
```

Use integer nanoseconds and bytes throughout the raw dataset. Convert units during aggregation.

Unsupported measurements use `null`. A measured zero is reserved for an operation that actually consumed zero counted units.

Every successful result must provide both directional difference sets or a canonical digest of each independently verifiable set.

### 5.7. Adapter A — `bitcoin-core/minisketch`

#### Verified build and API

The upstream project supports CMake 3.22 or later, selectable field widths, test and benchmark targets, and architecture-dependent carryless multiplication detection.

The actual library target is `minisketch`. Its public header is `include/minisketch.h`. The CMake configuration places static archives under the build directory's `lib/` subdirectory.

Sources include the [top-level CMake configuration](https://github.com/bitcoin-core/minisketch/blob/master/CMakeLists.txt), [library target definitions](https://github.com/bitcoin-core/minisketch/blob/master/src/CMakeLists.txt), [CPU feature detection](https://github.com/bitcoin-core/minisketch/blob/master/cmake/SystemIntrospection.cmake) and [C API](https://github.com/bitcoin-core/minisketch/blob/master/include/minisketch.h).

The adapter must enumerate available implementation numbers.

```cpp
#include <minisketch.h>

#include <cstdint>
#include <vector>

std::vector<uint32_t> supported(uint32_t bits)
{
    std::vector<uint32_t> implementations;

    for (uint32_t i = 0;
         i <= minisketch_implementation_max();
         ++i) {
        if (minisketch_implementation_supported(bits, i)) {
            implementations.push_back(i);
        }
    }

    return implementations;
}
```

Benchmark every supported implementation on a separate calibration corpus. Freeze the fastest verified configuration for each field width and host.

The upstream CMake probe specifically checks x86 CLMUL support. Record the actual implementation selected on Apple Silicon. Do not attribute PMULL acceleration to an upstream path without verifying the generated code.

#### Mode A — Oracle difference capacity

Use known $`d`$ to construct an exact-capacity sketch.

```cpp
#include <minisketch.h>

#include <cstdint>
#include <memory>
#include <stdexcept>
#include <vector>

using Sketch = std::unique_ptr<
    minisketch,
    decltype(&minisketch_destroy)>;

Sketch build_sketch(
    const std::vector<uint64_t>& keys,
    uint32_t bits,
    uint32_t implementation,
    size_t capacity,
    uint64_t seed)
{
    Sketch s(
        minisketch_create(bits, implementation, capacity),
        minisketch_destroy);

    if (!s) {
        throw std::runtime_error("minisketch_create failed");
    }

    minisketch_set_seed(s.get(), seed);

    for (uint64_t key : keys) {
        minisketch_add_uint64(s.get(), key);
    }

    return s;
}
```

For an exchanged sketch:

```cpp
auto sender = build_sketch(A, bits, impl, d, seed);
auto local  = build_sketch(B, bits, impl, d, seed);

std::vector<unsigned char> wire(
    minisketch_serialized_size(sender.get()));

minisketch_serialize(sender.get(), wire.data());

Sketch received(
    minisketch_create(bits, impl, d),
    minisketch_destroy);

if (!received) {
    throw std::runtime_error("receiver allocation failed");
}

minisketch_deserialize(received.get(), wire.data());

if (minisketch_merge(local.get(), received.get()) != d) {
    throw std::runtime_error("unexpected merge capacity");
}

std::vector<uint64_t> output(d);

const auto recovered = minisketch_decode(
    local.get(),
    output.size(),
    output.data());
```

For $`d=0`$, record the oracle's empty-payload special case separately. Realistic unknown-difference modes must still establish equality.

The exact sketch payload is:

```math
B_{\mathrm{oracle}} =
\left\lceil\frac{b d}{8}\right\rceil
```

| Field | Sketch payload per difference | Payload at $`d=1,000`$ |
|---|---:|---:|
| 32-bit | 4 B | 4,000 B |
| 64-bit | 8 B | 8,000 B |

These are valuable algebraic baseline measurements. They exclude framing and verification, and assume the correct capacity is already known.

The adapter must also account for the following properties.

- Zero is excluded from the minisketch element space.
- Adding an element twice removes it.
- Decoding produces the symmetric difference. Determine direction through local set membership and include that work in the reconciliation measurement.
- Decoding beyond the supported difference size can produce a failure or an incorrect candidate. Verify candidates independently.
- Wider application identifiers require a documented short-ID mapping or a different comparable baseline.

#### Mode B — BIP-330-style unknown-difference extension

[BIP-330](https://github.com/bitcoin/bips/blob/master/bip-0330.mediawiki) explicitly describes estimating capacity from reconciliation-set sizes, retaining a sketch prefix and transmitting additional syndromes after failure.

Let the two set sizes be $`n_A`$ and $`n_B`$. Estimate the discrepancy coefficient from the previous successful exchange.

```math
q_t =
\frac{
d_{t-1} -
\lvert n_{A,t-1}-n_{B,t-1}\rvert
}{
\min(n_{A,t-1},n_{B,t-1})
}
```

Use zero when the denominator vanishes, and clamp the coefficient to the representable range.

For the BIP-style mode, quantize the coefficient using the specified precision of 32,767. Compute the initial capacity using the quantized value $`\widehat q_t`$.

```math
c_0 =
\max\left(
1,
\left\lceil
\lvert n_A-n_B\rvert
+
\widehat q_t\min(n_A,n_B)
+
1
\right\rceil
\right)
```

Use a frozen training-corpus coefficient for the first exchange of each peer.

Run two extension policies.

| Policy | Behavior |
|---|---|
| `bip330-single-extension` | Initial estimate, one requested extension, then explicit full-exchange fallback after another failure |
| `doubling` | Repeated geometric extension until verified success or a declared resource limit |

For the doubling policy:

```math
c_{j+1} = 2c_j
```

The doubling rule is a suite policy. BIP-330 permits a larger second sketch without mandating this particular growth factor.

For every extension:

1. Preserve the original immutable set snapshots.
2. Retain the previously received serialized prefix.
3. Construct the larger sketch for the same elements.
4. Serialize the larger sketch.
5. Assert that its original prefix matches the bytes already transmitted.
6. Send only the newly required suffix.
7. Concatenate the received bytes, deserialize at the new capacity and retry decoding.
8. Charge the larger construction, failed decode, extension request and subsequent response.

The serialization order is visible in the upstream [sketch implementation](https://github.com/bitcoin-core/minisketch/blob/master/src/sketch_impl.h).

For byte-aligned fields:

```math
B_{\mathrm{extension},j}
=
\frac{b(c_{j+1}-c_j)}{8}
```

**`minisketch_set_seed()` controls randomized decoder choices.** Capacity extension is implemented through additional power-sum syndromes.

Also benchmark a cached-capacity variant that maintains a larger sketch in advance and transmits only the required prefix. Charge its full maintenance, memory and initial construction costs.

For the Bitcoin-specific profile, implement the BIP's salted 32-bit nonzero short-ID mapping. For larger abstract datasets that exceed BIP-330's 16-bit reconciliation-set-size field, use an explicitly labeled generalized protocol with wider size fields.

### 5.8. Adapter B — `hoytech/riblet`

#### Verified build and API

Riblet is a C++20 command-line implementation built with GNU Make, OpenSSL and the `golpe` framework.

Its reconciliation implementation is exposed by [`src/RIBLT.h`](https://github.com/hoytech/riblet/blob/master/src/RIBLT.h).

The central types are:

```cpp
riblet::RIBLT
riblet::CodedSymbol
riblet::Hash
riblet::IndexGenerator
```

**The inspected implementation has no `RIBLT<uint64_t>` or `RIBLT<std::array<uint8_t,32>>` template.** It accepts byte strings through `riblet::CodedSymbol(std::string_view)`.

Represent fixed-width values using canonical binary encodings.

```cpp
#include <array>
#include <cstdint>
#include <string_view>

#include "RIBLT.h"

template<std::size_t K>
void add_key(
    riblet::RIBLT& table,
    const std::array<uint8_t, K>& key)
{
    const std::string_view bytes(
        reinterpret_cast<const char*>(key.data()),
        key.size());

    table.add(riblet::CodedSymbol(bytes));
}
```

Encode `uint64_t` keys explicitly as eight little-endian bytes. Preserve all 32 bytes of wider identifiers, including embedded zero bytes.

Riblet's [`Crypto.h`](https://github.com/hoytech/riblet/blob/master/src/Crypto.h) computes a truncated 16-byte SHA-256 hash and seeds its mapping generator from that hash.

#### Native adapter build

Use the original Makefile to initialize and generate the required configuration headers.

```bash
git submodule update --init
make setup-golpe
make -j
```

Add the following suite-owned `adapters/riblet/adapter.mk` to reuse upstream include and linker settings.

```makefile
.PHONY: bench-adapter

bench-adapter: build/golpe.h golpe/logging.o
	$(CXX) $(CXXFLAGS) $(INCS) \
	    -I$(ROOT)/common \
	    $(ROOT)/adapters/riblet/main.cpp \
	    golpe/logging.o \
	    $(LDFLAGS) $(LDLIBS) \
	    -o $(ROOT)/bin/ocelot-bench-riblet
```

This preserves the upstream generated headers and dependency paths without linking its command-line `main()` into the benchmark executable.

#### Fast fixed-prefix construction

The upstream [`cmd_build.cpp`](https://github.com/hoytech/riblet/blob/master/src/cmd_build.cpp) supports a construction path that allocates a known prefix in advance.

```cpp
riblet::RIBLT table;

table.expand(m);
table.setDoneExpanding();

for (const auto& key : keys) {
    add_key(table, key);
}
```

Use this path in matched-prefix construction benchmarks. It avoids retaining a continuation queue for a table whose output length is already known.

#### Streaming reconciliation

Build expandable encoders and advance their prefixes as needed.

```cpp
riblet::RIBLT a;
riblet::RIBLT b;
riblet::RIBLT residual;

for (const auto& key : A) {
    add_key(a, key);
}

for (const auto& key : B) {
    add_key(b, key);
}

for (size_t i = 0; i < cell_limit; ++i) {
    a.expand(1);
    b.expand(1);

    auto cell = a.codedSymbols[i];
    cell.sub(b.codedSymbols[i]);

    residual.push(cell);

    residual.peel([&](const riblet::CodedSymbol& item) {
        record_difference(item.count, item.getVal());
    });

    if (residual.isBalanced()) {
        break;
    }
}
```

The benchmark should additionally test batched expansion, including the 100-symbol chunks used by upstream's streaming command.

When benchmarking a real transfer, serialize the sender's cells before subtraction. The example above illustrates the core reconciliation calls.

#### Exact Riblet wire accounting

The upstream [`FileFormat.h`](https://github.com/hoytech/riblet/blob/master/src/FileFormat.h) defines `RIBLT0`, including:

- Six-byte magic.
- Four-byte header length.
- Optional header TLVs.
- Four-byte per-symbol length.
- Variable-length signed count delta.
- A 16-byte hash for nonempty symbols.
- Encoded symbol data, including the original record-length information.
- A four-byte representation for zero symbols.

Use `riblet::FileWriter::writeHeader()` and `writeSymbol()` as the reference serializer. Verify the in-memory benchmark serializer against byte-for-byte golden files generated by upstream.

Publish upstream `RIBLT0` results and a separately labeled compact transport experiment if desired. Never assign Riblet Ocelot's proposed 16-byte cell size.

### 5.9. Adapter C — `yangl1996/riblt` in native Go

#### Verified module

The upstream [`go.mod`](https://github.com/yangl1996/riblt/blob/master/go.mod) declares:

```go
module github.com/yangl1996/riblt

go 1.21

require github.com/dchest/siphash v1.2.3
```

Use the following proposed adapter manifest.

```go
module ocelot.local/bench/riblt_go

go 1.26

require (
    github.com/yangl1996/riblt v0.1.2
    github.com/dchest/siphash v1.2.3
)

replace github.com/yangl1996/riblt => ../../vendor/riblt_go
```

The local replacement selects the locked Git checkout. Preserve the adapter's generated `go.sum`.

#### Native symbol representation

The upstream [`Symbol`](https://github.com/yangl1996/riblt/blob/master/symbol.go) interface requires XOR and a 64-bit hash.

```go
package main

import (
    "encoding/binary"
    "time"

    "github.com/dchest/siphash"
    "github.com/yangl1996/riblt"
)

type Key64 uint64

func (x Key64) XOR(y Key64) Key64 {
    return x ^ y
}

func (x Key64) Hash() uint64 {
    var b [8]byte
    binary.LittleEndian.PutUint64(b[:], uint64(x))
    return siphash.Hash(123, 456, b[:])
}
```

Use fixed-size `[4]byte`, `[16]byte` and `[32]byte` variants for the other key widths.

The SipHash constants follow the upstream [example](https://github.com/yangl1996/riblt/blob/master/example_test.go). Add a separately labeled optimized hash configuration for measuring implementation sensitivity.

#### Streaming execution

```go
var enc riblt.Encoder[Key64]
var dec riblt.Decoder[Key64]

start := time.Now()

for _, x := range A {
    enc.AddSymbol(x)
}

buildA := time.Since(start).Nanoseconds()

start = time.Now()

for _, x := range B {
    dec.AddSymbol(x)
}

buildB := time.Since(start).Nanoseconds()

for i := 0; i < cellLimit; i++ {
    cell := enc.ProduceNextCodedSymbol()

    dec.AddCodedSymbol(cell)
    dec.TryDecode()

    if dec.Decoded() {
        remote := dec.Remote()
        local := dec.Local()

        consumeResult(remote, local)
        break
    }
}

consumeTimes(buildA, buildB)
```

For fine-grained timing, batch repeated operations within a timed region. Avoid a pair of clock reads around every individual cell.

The upstream [`Encoder`](https://github.com/yangl1996/riblt/blob/master/encoder.go) and [`Decoder`](https://github.com/yangl1996/riblt/blob/master/decoder.go) implement the streaming path.

#### Fast fixed-prefix execution

The upstream [`Sketch`](https://github.com/yangl1996/riblt/blob/master/sketch.go) implementation explicitly supports efficient predetermined-prefix construction and mutable updates.

```go
a := make(riblt.Sketch[Key64], m)
b := make(riblt.Sketch[Key64], m)

for _, x := range A {
    a.AddSymbol(x)
}

for _, x := range B {
    b.AddSymbol(x)
}

a.Subtract(b)

forward, reverse, ok := a.Decode()

consumeSketchResult(forward, reverse, ok)
```

The incremental maintenance benchmark uses:

```go
a.AddSymbol(x)
a.RemoveSymbol(x)
```

This fixed-prefix path is mandatory in the fivefold construction-throughput comparison.

#### Zero FFI overhead

```bash
CGO_ENABLED=0 \
GOAMD64=v4 \
go build \
    -mod=readonly \
    -trimpath \
    -buildvcs=false \
    -o ../../bin/ocelot-bench-riblt-go \
    .
```

Use `GOMAXPROCS=1` for single-thread experiments. Record garbage-collection settings and process allocation statistics.

Run default garbage collection in the primary benchmark. A preallocated or GC-disabled sensitivity experiment may accompany it when memory consumption remains bounded and fully reported.

The Go runner reads the canonical workload itself, performs all timed loops internally and writes JSONL after timing completes.

### 5.10. Adapter D — `hoytech/negentropy`

#### Verified storage and API

The C++ reference implementation is header-only and depends on OpenSSL for SHA-256.

```cpp
#include <unordered_map>

#include "negentropy.h"
#include "negentropy/storage/Vector.h"
#include "negentropy/storage/BTreeMem.h"
```

Its verified storage implementations include:

| Storage | Construction | Maintenance | Benchmark role |
|---|---|---|---|
| `negentropy::storage::Vector` | Insert records, then `seal()` | Expensive modifications | Cold snapshot and static-set baseline |
| `negentropy::storage::BTreeMem` | Incremental B+ tree insertion | Logarithmic insertion and removal | Mutable relay and persistent-index baseline |

See the upstream [C++ documentation](https://github.com/hoytech/negentropy/blob/master/cpp/README.md), [Vector implementation](https://github.com/hoytech/negentropy/blob/master/cpp/negentropy/storage/Vector.h) and [BTreeMem implementation](https://github.com/hoytech/negentropy/blob/master/cpp/negentropy/storage/BTreeMem.h).

The upstream [type definitions](https://github.com/hoytech/negentropy/blob/master/cpp/negentropy/types.h) require **32-byte identifiers**.

For narrower key workloads, use an injective fixed-width embedding into 32 bytes, report the original application key width and preserve the actual 32-byte wire cost.

#### Snapshot construction

```cpp
negentropy::storage::Vector storageA;
negentropy::storage::Vector storageB;

for (const auto& item : A) {
    storageA.insert(item.timestamp, item.id32);
}

for (const auto& item : B) {
    storageB.insert(item.timestamp, item.id32);
}

storageA.seal();
storageB.seal();
```

For an incrementally maintained relay:

```cpp
negentropy::storage::BTreeMem storage;

storage.insert(timestamp, id32);
storage.erase(timestamp, id32);
```

#### Complete multi-round exchange

The two `reconcile()` overloads have different roles. The responder always returns a binary response. The initiator returns an optional next request and directional difference lists.

```cpp
using Storage = negentropy::storage::Vector;

negentropy::Negentropy<Storage> client(storageA, frame_limit);
negentropy::Negentropy<Storage> server(storageB, frame_limit);

std::string request = client.initiate();

uint64_t bytes_ab = 0;
uint64_t bytes_ba = 0;
uint64_t round_trips = 0;

for (;;) {
    bytes_ab += request.size();
    record_message("A", "B", request);

    std::string response = server.reconcile(request);

    bytes_ba += response.size();
    record_message("B", "A", response);

    ++round_trips;

    std::vector<std::string> have;
    std::vector<std::string> need;

    auto next = client.reconcile(response, have, need);

    append_unique(have_all, have);
    append_unique(need_all, need);

    if (!next) {
        break;
    }

    request = std::move(*next);
}
```

The actual exchange is defined by [`cpp/negentropy.h`](https://github.com/hoytech/negentropy/blob/master/cpp/negentropy.h).

Important measurement rules:

- Count every request and response, including the initial message, version bytes and final response.
- Deduplicate `have` and `need` across rounds.
- Capture CPU time independently for each initiator and responder invocation.
- Preserve the message dependency chain for WAN simulation.
- Test unlimited frame size with `frame_limit=0` and bounded frames at 4,096 and 50,000 bytes. The upstream implementation rejects nonzero limits below 4,096.
- Measure the sealed-vector and maintained-tree configurations separately.

For Nostr-specific experiments, add the actual hexadecimal encoding and JSON/WebSocket envelope prescribed by [NIP-77](https://github.com/nostr-protocol/nips/blob/master/77.md).

Publish both binary Negentropy protocol costs and NIP-77 transport costs.

### 5.11. Adapter E — Native Rust `samWighton/rateless_iblt`

#### Verified Cargo package

The repository directory and Rust package have different names. The adapter manifest must import the package as `riblt`.

```toml
[package]
name = "ocelot-bench-riblt-rust"
version = "0.1.0"
edition = "2024"

[dependencies]
riblt = { path = "../../vendor/riblt_rust" }
serde = { version = "1", features = ["derive"] }
serde_json = "1"

[profile.release]
opt-level = 3
lto = "thin"
codegen-units = 1
```

The upstream [public exports](https://github.com/samWighton/rateless_iblt/blob/main/src/lib.rs) include:

```rust
use riblt::{
    RatelessIBLT,
    UnmanagedRatelessIBLT,
    Symbol,
    CodedSymbol,
    Local,
    Remote,
    NotPeelable,
};
```

#### Exact symbol interface

```rust
#[derive(Clone, Debug)]
struct Key64(u64);

impl riblt::Symbol for Key64 {
    const BYTE_ARRAY_LENGTH: usize = 8;

    fn encode_to_bytes(&self) -> Vec<u8> {
        self.0.to_le_bytes().to_vec()
    }

    fn decode_from_bytes(bytes: &Vec<u8>) -> Self {
        let raw: [u8; 8] = bytes.as_slice().try_into().unwrap();
        Self(u64::from_le_bytes(raw))
    }
}
```

The trait's default `hash_()` implementation and the coded-symbol fields are defined in [`src/symbol.rs`](https://github.com/samWighton/rateless_iblt/blob/main/src/symbol.rs).

#### Construction and peeling

```rust
use riblt::{RatelessIBLT, UnmanagedRatelessIBLT};

let mut sender = RatelessIBLT::new(a.iter().cloned());
let mut receiver = RatelessIBLT::new(b.iter().cloned());

let mut received = UnmanagedRatelessIBLT::<Key64>::new();

for i in 0..prefix_len {
    let cell = sender.get_coded_symbol_ref(i);
    received.add_coded_symbol(cell);
}

let mut residual = receiver.collapse(&received);
let recovered = residual.peel_all_symbols();
let complete = residual.is_empty();
```

Here the receiver's local set is B. Directional results must be normalized to the suite's common A/B orientation.

The inspected [`encoder.rs`](https://github.com/samWighton/rateless_iblt/blob/main/src/encoder.rs) generates at least 1,024 additional coded symbols when it needs to extend its cache.

Record separately:

- Requested prefix length.
- Materialized coded-symbol count.
- Transmitted coded-symbol count.
- Repeated scans of the original input.
- Allocations incurred by the upstream `Vec<u8>` representation.
- Repeated collapse and peeling costs when progressively extending the remote prefix.

Use the upstream block-generation API directly. Its batching behavior is part of the implementation being measured.

### 5.12. Additional Rust baseline — `ngerakines/riblt-rs`

This implementation supplies a useful streaming counterpart to the block-oriented Rust baseline.

```toml
[package]
name = "ocelot-bench-riblt-rust-stream"
version = "0.1.0"
edition = "2024"

[dependencies]
riblt = { path = "../../vendor/riblt_rust_stream" }
serde = { version = "1", features = ["derive"] }
serde_json = "1"

[profile.release]
opt-level = 3
lto = "thin"
codegen-units = 1
```

Its actual [`Symbol`](https://github.com/ngerakines/riblt-rs/blob/main/src/symbol.rs) trait supports fixed-width application-defined symbol types.

```rust
#[derive(Clone, Default, Debug, PartialEq)]
struct Key64(u64);

impl riblt::Symbol for Key64 {
    type Checksum = u64;

    fn xor(&self, other: &Self) -> Self {
        Self(self.0 ^ other.0)
    }

    fn hash(&self) -> u64 {
        mix64(self.0)
    }

    fn mapping_seed(&self) -> u64 {
        self.hash()
    }
}
```

Here `mix64()` is the suite's deterministic SplitMix64 finalizer defined in Section 6.1. A separately labeled SipHash configuration provides a matched-hash comparison.

```rust
use riblt::{Decoder, Encoder};

let mut encoder = Encoder::<Key64>::new();
let mut decoder = Decoder::<Key64>::new();

for x in a.iter().cloned() {
    encoder.add_symbol(x);
}

for x in b.iter().cloned() {
    decoder.add_symbol(x);
}

for _ in 0..cell_limit {
    let cell = encoder.produce_next_coded_symbol();

    decoder.add_coded_symbol(cell);
    decoder.try_decode();

    if decoder.decoded() {
        consume_result(decoder.remote(), decoder.local());
        break;
    }
}
```

See the upstream [encoder](https://github.com/ngerakines/riblt-rs/blob/main/src/encoder.rs) and [decoder](https://github.com/ngerakines/riblt-rs/blob/main/src/decoder.rs).

**Required correctness preflight.** The inspected [`Sketch`](https://github.com/ngerakines/riblt-rs/blob/main/src/sketch.rs) advances its mapping with `next_index()` before applying each update, while the streaming [coding window](https://github.com/ngerakines/riblt-rs/blob/main/src/window.rs) begins at the mapping's current index. The [mapping implementation](https://github.com/ngerakines/riblt-rs/blob/main/src/mapping.rs) initializes that current index to zero.

Test whether the two paths produce equivalent prefixes and correctly handle a one-cell, one-difference workload before admitting the fixed-prefix mode into the competitive results. Preserve any discrepancy as an upstream reproducibility finding.

Both Rust executables use `std::time::Instant`, the canonical workload file and the unified JSONL schema.

```bash
RUSTFLAGS="-C target-cpu=native" \
cargo build --release --locked --offline
```

### 5.13. Optional reference baselines

#### Fixed-size IBLT

Use a small, suite-owned implementation with a fully specified configuration. This avoids conflating a particular historical C++ library's engineering choices with the fixed-size IBLT algorithm.

The historical [gavinandresen/IBLT_Cplusplus](https://github.com/gavinandresen/IBLT_Cplusplus) repository provides an additional reference for the conventional construction.

Specify the suite implementation as follows.

| Property | Definition |
|---|---|
| Hash locations | Three disjoint equal-sized partitions |
| Key | Fixed-width canonical bytes |
| Counter | Signed little-endian 32-bit integer |
| Checksum | 64-bit XOR of a nonhomomorphic hash |
| Key accumulator | Bytewise XOR |
| Location hash | SplitMix64 finalization of a 64-bit key hash combined with three published salts |
| Pure cell | Absolute count of one and a matching checksum |
| Decode | Queue-based peeling with complete residual validation |
| Overflow | Explicit failure on counter overflow |
| Load ratios | 1.25, 1.35, 1.50, 1.75 and 2.00 cells per estimated difference |
| Failure policy | Double the table and rebuild, or use the declared full-exchange fallback |

Use three fixed salts:

```text
0x243f6a8885a308d3
0x13198a2e03707344
0xa4093822299f31d0
```

For partition length $`p`$, key hash $`h`$ and partition index $`j`$:

```math
i_j =
jp +
\left(
\operatorname{mix64}(h \oplus s_j)
\bmod p
\right)
```

Serialize each cell using exactly $`K+12`$ bytes for a $`K`$-byte key. Report complete frame sizes, including empty cells.

Benchmark both oracle-sized and estimated-capacity configurations.

#### Sorted-list full exchange

Implement two variants.

1. **Cold bulk exchange.** Sort the source keys, send the complete sorted source set and perform a linear merge against the receiver's sorted set.
2. **Maintained sorted index.** Start with an existing ordered index, measure incremental maintenance separately, and stream its ordered keys directly.

For canonical fixed-width keys, the one-direction payload is:

```math
B_{\mathrm{full}} = K n_A
```

Charge the list count, framing, verification and any required reverse communication.

This provides a practical upper bound on sensible reconciliation expenditure when the sets differ substantially.

### 5.14. Ocelot configurations under test

The Ocelot adapter should expose independently selectable design components.

| Mode | Purpose |
|---|---|
| `scalar-heap` | Conventional scalar construction reference |
| `scalar-slab` | Isolate the impact of the radix-slab scheduling strategy |
| `simd-slab` | Measure SIMD construction without algebraic completion |
| `simd-slab-s3` | Measure the eight-byte two-key BCH escape |
| `packet0-32` | Measure the 256-byte, capacity-32 PinSketch path |
| `hybrid` | Evaluate the complete proposed deployment policy |

All variants must use the same validated sampler and checksum profile where mathematically applicable.

The initial 16-byte cell proposal for 64-bit keys should use an explicitly serialized layout such as:

| Field | Bytes |
|---|---:|
| `key_xor` | 8 |
| `checksum_xor` | 4 |
| `signed_count` | 4 |
| **Total** | **16** |

Publish a stronger-checksum configuration alongside it.

A four-byte checksum has different false-acceptance properties from Riblet's 16-byte hash and the Go implementation's eight-byte hash. The final protocol must therefore include independent set verification, with measured CPU and serialized-byte costs.

---

## 6. The Fair 6-Axis Benchmark Matrix & Experimental Methodology

### 6.1. Deterministic cross-language workload generation

Generate each workload once and distribute the identical binary artifact to every executable.

The generator is independent of all competitor implementations. Its PRNG controls benchmark inputs only. Each competitor retains its own internal mapping, hashing and decoding algorithms.

#### SplitMix64 reference implementation

Use unsigned 64-bit arithmetic with wraparound modulo $`2^{64}`$.

```cpp
#include <cstdint>

static inline uint64_t mix64(uint64_t z)
{
    z = (z ^ (z >> 30)) * UINT64_C(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27)) * UINT64_C(0x94d049bb133111eb);
    return z ^ (z >> 31);
}

static inline uint64_t splitmix64(uint64_t& state)
{
    state += UINT64_C(0x9e3779b97f4a7c15);
    return mix64(state);
}
```

Go implementation:

```go
func mix64(z uint64) uint64 {
    z = (z ^ (z >> 30)) * 0xbf58476d1ce4e5b9
    z = (z ^ (z >> 27)) * 0x94d049bb133111eb
    return z ^ (z >> 31)
}

func splitmix64(state *uint64) uint64 {
    *state += 0x9e3779b97f4a7c15
    return mix64(*state)
}
```

Rust implementation:

```rust
fn mix64(mut z: u64) -> u64 {
    z = (z ^ (z >> 30))
        .wrapping_mul(0xbf58476d1ce4e5b9);
    z = (z ^ (z >> 27))
        .wrapping_mul(0x94d049bb133111eb);
    z ^ (z >> 31)
}

fn splitmix64(state: &mut u64) -> u64 {
    *state = state.wrapping_add(0x9e3779b97f4a7c15);
    mix64(*state)
}
```

Golden outputs for initial state zero:

```text
e220a8397b1dcdaf
6e789e6aa1b965f4
06c45d188009454f
f88bb8a8724c81ec
1b39896a51a8749b
```

Use the following master seed:

```text
0x6a09e667f3bcc909
```

Derive independent streams for every trial and workload component.

```cpp
uint64_t trial_seed = mix64(
    master_seed ^ mix64(trial_id));

uint64_t key_state   = mix64(trial_seed ^ 1);
uint64_t time_state  = mix64(trial_seed ^ 2);
uint64_t diff_state  = mix64(trial_seed ^ 3);
uint64_t order_state = mix64(trial_seed ^ 4);
uint64_t churn_state = mix64(trial_seed ^ 5);
```

The runner assigns a stable numeric trial ID from the frozen matrix manifest.

#### Canonical key generation

1. Produce successive 64-bit SplitMix64 outputs.
2. Encode each output in little-endian order.
3. Concatenate enough outputs to obtain the required key width.
4. Truncate the final word when generating four-byte keys.
5. Reject duplicate full-width logical keys.
6. Reserve the all-zero key in the native minisketch-compatible corpus.
7. Maintain separate datasets that explicitly test zero and short-ID collisions.

Use unbiased bounded sampling for shuffle indices and integer-valued distributions. Avoid language-specific random-number libraries and floating-point transformations in the canonical generator.

#### Canonical binary workload format

All integers are little-endian. Fields are written individually without compiler padding.

| Header field | Type | Bytes |
|---|---|---:|
| Magic `OCELOT01` | `byte[8]` | 8 |
| Format version | `u16` | 2 |
| Distribution ID | `u8` | 1 |
| Key width | `u8` | 1 |
| Flags | `u32` | 4 |
| Trial seed | `u64` | 8 |
| Set A count | `u64` | 8 |
| Set B count | `u64` | 8 |
| Ground-truth difference | `u64` | 8 |
| Churn operation count | `u64` | 8 |
| Reserved | `u64` | 8 |
| **Total** | | **64** |

The header is followed by:

```text
A records:
    timestamp:u64
    key:byte[key_bytes]

B records:
    timestamp:u64
    key:byte[key_bytes]

Churn records:
    logical_time:u64
    endpoint:u8
    operation:u8
    timestamp:u64
    key:byte[key_bytes]
```

Store ground-truth directional sets separately from the timed input.

For an unknown-difference protocol, the adapter's algorithm must never receive the ground-truth difference, even though the dataset verifier can read it.

Generate a SHA-256 digest for every workload and require all native adapters to reproduce the same input digest before timing.

### 6.2. Exact set-size and difference semantics

Define the workload parameters as:

```math
N = \max(\lvert A\rvert,\lvert B\rvert)
```

```math
d =
\lvert A \triangle B\rvert =
\lvert A\setminus B\rvert +
\lvert B\setminus A\rvert
```

For the default balanced workload:

```math
a = \left\lceil d/2 \right\rceil,
\qquad
b = \left\lfloor d/2 \right\rfloor
```

```math
\lvert A\cap B\rvert = N-a
```

Construct:

- $`N-a`$ shared records.
- $`a`$ records exclusive to A.
- $`b`$ records exclusive to B.

This gives exactly $`N`$ records in A and either $`N`$ or $`N-1`$ records in B.

Odd differences remain valid. They cannot occur when both set cardinalities are identical.

Also test directional asymmetry ratios of `90:10` and `100:0` when feasible. These workloads expose estimator behavior when set-size differences accurately predict reconciliation size.

Mark impossible combinations with $`d\gt2N`$ as `infeasible`. Never silently replace an infeasible difference with a smaller value.

### 6.3. Four mandatory workload distributions

#### Distribution 1 — Uniform random

Model independent transaction hashes, DHT identifiers and randomly distributed missing records.

- Select exclusive records uniformly without replacement.
- Assign timestamps from an independent deterministic stream.
- Shuffle input order using deterministic Fisher–Yates.
- Use the same timestamps for shared records at both endpoints.
- Publish an additional presorted-input experiment for all implementations.

This is the primary construction-throughput and wire-efficiency workload.

#### Distribution 2 — Time-clustered recent window with exponential tail

Model a relay or peer that already shares most historical records and has missed a recent sequence of updates.

Assign ordered timestamps before choosing the exclusive records.

For the standard clustered case:

| Component | Probability | Placement |
|---|---:|---|
| Recent window | 90% | Newest 1% of the global timeline |
| Historical tail | 10% | Geometrically decaying older time buckets |

Let the recent window contain at least enough positions to accommodate the intended number of distinct recent differences.

Partition the older timeline into consecutive equal-width buckets, starting immediately before the recent window. For each tail sample, select bucket $`j`$ using the number of consecutive zero bits before the first one in a fresh random word.

```math
\Pr[J=j] = 2^{-(j+1)}
```

Clamp overflow to the oldest available bucket and sample unused positions uniformly within the selected bucket. If exhausted, search older buckets first and then wrap toward newer buckets.

This integer construction provides an exponential tail without cross-platform floating-point differences.

Additional clustering sweeps:

```math
f_{\mathrm{recent}}
\in
\{0,0.25,0.50,0.75,0.90,0.99,1.00\}
```

```math
w_{\mathrm{recent}}
\in
\{0.001,0.01,0.10\}
```

Negentropy receives real `(timestamp, id)` pairs and can exploit range locality, cached fingerprints and ordered storage.

Include a maintained-index experiment in which its B+ tree already exists when synchronization starts. Charge incremental indexing on Axis 2.

**This distribution deliberately measures the regime where range-based reconciliation has its strongest architectural advantage.**

#### Distribution 3 — Bimodal unknown difference

Model ordinary heartbeat synchronization followed by partition recovery or traffic bursts.

Freeze the primary prior before measuring:

```math
d \sim
\begin{cases}
\operatorname{UniformInteger}(1,16)
& \text{with probability } 0.8 \\
\operatorname{UniformInteger}(256,4096)
& \text{with probability } 0.2
\end{cases}
```

For the primary workload, use $`N=10^6`$ and eight-byte keys.

Add two sensitivity experiments:

1. A log-uniform difference prior spanning 1 through 100,000.
2. A stateful peer sequence with occasional consecutive bursts, allowing previous-round capacity estimates to become useful.

For deterministic log-uniform sampling, choose a power-of-two bucket uniformly and then choose an integer uniformly inside that bucket. Record the exact resulting discrete distribution.

Run every competitor on the same ordered sequence.

- Minisketch may learn its estimator from previous successful exchanges.
- Fixed IBLT may use the same estimated difference.
- Ocelot may choose its predeclared initial packet policy.
- Pure RIBLT may use streaming or a predeclared chunking policy.
- Negentropy may reuse its maintained index.

The oracle baseline remains visible but is excluded from the deployment-policy winner.

#### Distribution 4 — Adversarial and high-churn streams

Maintain an independent exact set at each endpoint and apply an identical deterministic update trace.

| Test family | Required cases |
|---|---|
| Insert/delete churn | 50:50 insert/delete and 90:10 insert-heavy |
| Update intensity | 1, 10, 100, 1,000 and 10,000 operations between synchronization attempts |
| Short-ID collisions | Deliberately shared 16-bit and 32-bit prefixes among distinct full identifiers |
| Opposite-direction collisions | Distinct exclusive records that map to the same short ID |
| Zero element | All-zero logical key and zero-valued projected short ID |
| Two-key residual | Differences that share their first several coded-cell placements |
| Larger residual | Three-, four- and eight-key peeling stalls |
| Capacity miss | Actual difference far above the previous estimate |
| Snapshot consistency | Insertions and removals while a reconciliation snapshot is active |
| Boundary behavior | Maximum configured cell index, counters and capacity growth |

For collision tests, the canonical logical identifier must remain distinguishable from its short-ID projection.

A decoder reporting success after two different full identifiers cancel through the same short ID constitutes a silent false reconciliation unless the complete protocol detects and resolves it.

For the two-key BCH escape, verify:

- The zero-denominator case.
- Both recovered roots.
- Root distinctness.
- Directional consistency.
- Residual cell counts and checksums.
- Full-set verification after reinserting the recovered differences.

A successful algebraic solve alone cannot establish reconciliation correctness.

### 6.4. Full parameter grid

| Parameter | Values |
|---|---|
| Set size $`N`$ | 1,000 · 10,000 · 100,000 · 1,000,000 · 10,000,000 |
| Difference $`d`$ | 0 · 1 · 2 · 4 · 8 · 16 · 32 · 64 · 256 · 1,000 · 10,000 · 100,000 |
| Key width | 4 · 8 · 16 · 32 bytes |
| Distribution | Uniform · Time-clustered · Bimodal · Adversarial/churn |
| Construction threads | 1 · 2 · 4 · 8 · 16 · 32 · All physical cores |
| RTT | 1 ms · 20 ms · 100 ms |
| Link rate | 100 Mbps · 1 Gbps |
| Transport | QUIC · TCP |
| Hardware | Threadripper 9980X · Threadripper PRO 9985WX · Apple Silicon ARM64 |

The initial Cartesian grid contains 960 combinations of set size, nominal difference, key width and distribution before feasibility filtering.

For the unknown-difference distribution, distinguish forced-difference diagnostic strata from samples drawn from the actual prior. The latter determine the unknown-difference latency gate.

Use explicit result states:

```text
ok
unsupported
infeasible
timeout
memory_limit
decode_failed
verification_failed
silent_mismatch
```

A timeout remains part of the published result matrix.

### 6.5. Four named production profiles

These are proposed synthetic production profiles. Their parameters are workload assumptions to validate with real traces before making deployment-specific claims.

| Profile | Default $`N`$ | Logical identifier | Difference model | Maintained state | Primary WAN |
|---|---:|---|---|---|---|
| Bitcoin Erlay | 10,000 | 32-byte transaction hash with 32-bit salted short IDs | 80% heartbeat, 20% burst | Incremental reconciliation set | 100 Mbps |
| Nostr NIP-77 Relay Sync | 1,000,000 | 32-byte event ID | 90% recent-window differences | Timestamp index and B+ tree | 100 Mbps |
| P2P Mempool / Gossip | 1,000,000 | 8-byte native or projected identifier | Bimodal unknown difference | Mutable mempool | 1 Gbps |
| Local-First CRDT / iroh | 100,000 | 16-byte or 32-byte operation ID | Recent changes with partition-recovery bursts | Persistent operation index | 100 Mbps |

Run each profile at 20 ms and 100 ms RTT for README publication. Retain all transport, bandwidth and RTT combinations in the raw matrix.

The Bitcoin profile must distinguish actual BIP-330 short-ID behavior from generic 64-bit minisketch experiments.

The Nostr profile must distinguish binary range reconciliation from the additional NIP-77 JSON and hexadecimal encoding overhead.

For all profiles, the primary completion event is the initiator learning the verified directional identifiers. Event bodies, transaction bodies and CRDT payload transfer are separate application-level measurements.

### 6.6. Axis 1 — Cold construction speed

Measure independently:

1. Input-to-ready-state construction.
2. Construction of a predetermined coded prefix.
3. Construction and emission of a streaming prefix.
4. First usable packet latency.
5. Total CPU and wall time to produce the prefix actually required for successful reconciliation.

Report:

| Metric | Unit |
|---|---|
| Wall-clock construction | ms |
| Input throughput | M items/s |
| Completed coded-symbol throughput | M coded cells/s |
| Individual key-to-cell update throughput | M cell updates/s |
| First packet availability | µs |
| Parallel speedup | Ratio |
| Parallel efficiency | Percentage |

For measured construction time $`T_b`$ in seconds:

```math
R_{\mathrm{items}} =
\frac{N}{10^6 T_b}
```

```math
R_{\mathrm{cells}} =
\frac{m}{10^6 T_b}
```

```math
R_{\mathrm{updates}} =
\frac{
\sum_{i=1}^{N}u_i
}{
10^6 T_b
}
```

Here $`m`$ is the number of completed output cells and $`u_i`$ is the actual number of updates performed for input item $`i`$.

These quantities must remain distinct.

For the proposed rateless inclusion probability:

```math
\rho(k)=\frac{2}{k+2}
```

The expected number of update operations for $`m`$ cells is:

```math
\mathbb{E}[U]
=
2N(H_{m+1}-1)
```

At $`N=10^6`$ and $`m=1,350`$, the expected construction work is approximately 13.57 million cell updates.

Consequently, a 100 ms construction corresponds approximately to:

| Metric | Required throughput |
|---|---:|
| Input items | 10 M items/s |
| Completed cells | 0.0135 M cells/s |
| Key-to-cell updates | 135.7 M updates/s |

#### Primary cold-build gate

```math
N=10^6,\qquad d=1,000,\qquad m=1,350,\qquad K=8
```

```math
T_{\mathrm{build,1T}}\le100\ \mathrm{ms}
```

Stretch target:

```math
T_{\mathrm{build,1T}}\le30\ \mathrm{ms}
```

Use the same requested prefix length for matching RIBLT implementations. Report each implementation's actual materialized cell count when internal batching generates additional work.

For the fivefold speed gate, compare against the fastest correct matched-prefix implementation of each reference language.

```math
\frac{R_{\mathrm{Ocelot}}}
{\max(R_{\mathrm{Go}},R_{\mathrm{Rust}})}
\ge5
```

Also publish the ratio against C++ Riblet.

For implementations without a coded-cell abstraction, including Negentropy and minisketch, report construction time, input throughput and implementation-specific work units separately.

#### Multithreaded execution

Measure thread counts through the number of physical cores. Include partitioning, thread coordination, reduction and final serialization.

For a multithreaded extension of a scalar upstream implementation:

- Label it as a suite-owned parallel adapter.
- Validate equivalence against the original implementation.
- Include reduction overhead and memory consumption.
- Preserve the native single-thread result.

Do not present parallel independent reconciliation sessions as single-session multithreaded construction.

### 6.7. Axis 2 — Incremental insert/delete maintenance

Measure mutation cost against persistent state at a fixed declared prefix length or capacity.

| Implementation | Native maintenance strategy |
|---|---|
| Ocelot fixed materialized prefix | Update mapped cells and optional maintained syndromes |
| Minisketch | Add an element again to remove it |
| Go RIBLT `Sketch` | `AddSymbol()` and `RemoveSymbol()` |
| Go streaming encoder | Rebuild or retain a separate mutable representation when required |
| Riblet fixed prefix | Add signed coded symbols against the materialized prefix, with differential validation |
| Riblet streaming | Measure continuation-state handling and rebuilds explicitly |
| Sam Wighton Rust | Reconstruct the source-dependent encoder when the input changes |
| Gerakines Rust | Validate `Sketch` update semantics before admitting its maintenance results |
| Negentropy `Vector` | Rebuild or reseal the ordered snapshot |
| Negentropy `BTreeMem` | `insert()` and `erase()` |
| Fixed IBLT | Three partition updates per operation |
| Sorted exchange | Ordered-index update or deferred bulk rebuild |

Report both steady-state updates and synchronization-amortized costs.

```math
T_{\mathrm{maintenance/op}}
=
\frac{
T_{\mathrm{updates}}
+
T_{\mathrm{required\ rebuilds}}
}{
n_{\mathrm{insert}}+n_{\mathrm{delete}}
}
```

Measure separately:

- Insert nanoseconds per operation.
- Delete nanoseconds per operation.
- Median and p99 update latency.
- Batch throughput.
- Memory retained to support updates.
- Deferred reconstruction work.
- Snapshot creation and copy-on-write costs.

A fixed three-hash IBLT supports constant-count updates. A rateless prefix has expected update work proportional to its harmonic inclusion sum. Minisketch maintenance grows with sketch capacity. These distinctions must be reflected in the results.

### 6.8. Axis 3 — Decode latency and tail stability

Measure the receiver from the availability of each incoming message through verified recovery.

Record:

- Deserialization.
- Local sketch generation required during decoding.
- Subtraction or merging.
- Peeling.
- Queue management.
- BCH root finding.
- Minisketch polynomial decoding.
- Failed attempts.
- Extension processing.
- Directional classification.
- Final verification.

Report a CPU-only breakdown and a complete receiver-side total.

```math
T_{\mathrm{decode,total}}
=
\sum_j
\left(
T_{\mathrm{parse},j}
+
T_{\mathrm{local},j}
+
T_{\mathrm{solve},j}
+
T_{\mathrm{verify},j}
\right)
```

For $`d\gt0`$:

```math
C_{\mathrm{decode/diff}}
=
\frac{10^9 T_{\mathrm{decode,total}}}{d}
```

Report:

| Metric | Statistic |
|---|---|
| Decode latency | Median, p95, p99 in ms |
| Cost per recovered difference | Median, p95, p99 in ns/diff |
| Successful completion | Fraction of attempted trials |
| Streaming requirement | Median, p95, p99 cells consumed |
| Peeling stalls | Frequency and residual-size distribution |
| BCH rescue | Attempts, verified successes and failed candidates |
| Extensions | Distribution of additional rounds |
| Resource failures | Timeouts, memory limits and declared failures |

For $`d=0`$, report absolute equality-detection latency.

Do not discard failed trials when calculating completion distributions. Publish conditional successful latency alongside unconditional completion outcomes and capped failure statistics.

### 6.9. Axis 4 — Exact serialized wire bytes per difference

The suite must record a byte-accurate transcript for every measured protocol exchange.

Each message record contains its causal predecessor, direction, CPU availability time, serialized length, payload class and checksum of the emitted buffer.

```json
{
  "message": 3,
  "parent": 2,
  "direction": "B_to_A",
  "kind": "sketch_extension",
  "ready_ns": 0,
  "payload_bytes": 0,
  "header_bytes": 0,
  "verification_bytes": 0,
  "total_bytes": 0
}
```

Publish three distinct byte totals.

| Layer | Counted bytes |
|---|---|
| Algorithm payload | Syndromes, cells, key accumulators, counts, range bounds, fingerprints and explicit identifiers |
| Application protocol | Payload plus negotiation, framing, extension requests, verification and fallback messages |
| Transport | Application bytes plus packet-related headers, authentication tags, acknowledgments and retransmissions |

The primary application-wire metric is:

```math
W =
\frac{
\sum_j B_{\mathrm{message},j}
}{
d
}
```

For $`d=0`$, report total synchronization bytes.

#### Common benchmark transport profile

For libraries that expose coded symbols without a standardized interoperable transport, define a versioned suite envelope.

| Field | Size |
|---|---:|
| Protocol version | 1 B |
| Message type | 1 B |
| Flags | 2 B |
| Sequence or prefix index | 4 B |
| Payload length | 4 B |
| **Header** | **12 B** |

Declare additional fields explicitly for negotiated key widths, seeds, capacity estimates and verification.

For the normalized fixed-width Go and Rust coded-symbol transport, serialize the key accumulator, 64-bit hash and signed 64-bit count in little-endian order. This produces $`K+16`$ bytes per cell. Also evaluate a lossless compact-count encoding to ensure that Ocelot is compared with an optimized transport baseline.

Use Riblet's genuine `RIBLT0` representation and Negentropy's actual binary messages in their upstream-format experiments.

A proposed common verification mechanism is a 16-byte independent set commitment computed over the full logical identifiers. Define its construction, domain separation and incremental maintenance in the benchmark specification. Include every transmitted commitment and all computation required to maintain it.

#### Model-level sanity check

The following table illustrates payload arithmetic at $`d=1,000`$, with a hypothetical successful prefix of 1,350 coded cells.

These are analytical examples. They are not benchmark results.

| Encoding | Payload calculation | Payload | B/diff |
|---|---:|---:|---:|
| Minisketch oracle, 32-bit | $`4\times1,000`$ | 4,000 B | 4.000 |
| Minisketch oracle, 64-bit | $`8\times1,000`$ | 8,000 B | 8.000 |
| Ocelot proposed 16-byte cell | $`16\times1,350`$ | 21,600 B | 21.600 |
| Ocelot cell plus cubic syndrome | $`16\times1,350+8`$ | 21,608 B | 21.608 |
| Generic 20-byte cell | $`20\times1,350`$ | 27,000 B | 27.000 |
| Generic 24-byte cell | $`24\times1,350`$ | 32,400 B | 32.400 |

All actual results must include framing, control messages, retries, speculative excess transmission and verification.

The primary Ocelot wire gate is:

```math
\mathbb{E}[W] \le 24\ \mathrm{B/diff}
\qquad
\text{for } d\ge1,000
```

The associated cell-efficiency target is:

```math
\mathbb{E}\left[\frac{m}{d}\right]\le1.50
```

The two thresholds are independently binding. At exactly 1.50 cells per difference, a 16-byte cell already consumes the entire 24-byte allowance before framing.

### 6.10. Axis 5 — Simulated end-to-end WAN completion latency

A reconciliation protocol's completion time depends on the causal ordering of CPU work, transmitted bytes, feedback and transport congestion control.

Record that ordering explicitly and replay it through a discrete-event simulator.

#### Network matrix

| Parameter | Primary values |
|---|---|
| RTT | 1 ms, 20 ms, 100 ms |
| Link bandwidth per direction | 100 Mbps, 1 Gbps |
| QUIC maximum UDP datagram | 1,200 B |
| TCP MSS | 1,460 B |
| Initial congestion window | IW10 |
| Baseline packet loss | 0% |
| Sensitivity packet loss | 0.1%, 1% |
| Connection state | Established connection with initial congestion window |
| Additional sensitivity | Warm congestion window and fresh handshake |

QUIC's specified initial congestion window is based on ten maximum-sized datagrams with an upper bound described in [RFC 9002, Section 7.2](https://www.rfc-editor.org/rfc/rfc9002.html#section-7.2). TCP's larger initial window is described in [RFC 6928](https://www.rfc-editor.org/rfc/rfc6928.html).

A 1,200-byte QUIC UDP datagram includes QUIC framing and authentication overhead. It does not provide 1,200 bytes of application payload.

#### Analytical lower-bound model

For a serialized message of $`B`$ bytes traversing a link of $`R`$ bits per second:

```math
T_{\mathrm{transmit}} = \frac{8B}{R}
```

One-way propagation delay:

```math
T_{\mathrm{propagate}}=\frac{\mathrm{RTT}}{2}
```

For a sequential exchange without CPU overlap, congestion-window stalls or transport overhead:

```math
T_{\mathrm{ideal}}
=
T_{\mathrm{build}}
+
T_{\mathrm{encode}}
+
T_{\mathrm{serialize}}
+
\frac{8B_{\mathrm{total}}}{R}
+
r\cdot\mathrm{RTT}
+
T_{\mathrm{decode}}
+
T_{\mathrm{verify}}
```

Use this expression as a diagnostic sanity check for that sequential execution model.

The packet simulator determines the actual modeled completion time.

#### Discrete-event packet simulator

Implement the following event types:

```text
CPU_START
CPU_COMPLETE
MESSAGE_READY
PACKET_SEND
PACKET_SERIALIZED
PACKET_ARRIVE
ACK_READY
ACK_ARRIVE
LOSS_DETECTED
RETRANSMIT
DECODE_PROGRESS
EXTENSION_REQUEST
STOP_RECEIVED
VERIFIED_COMPLETE
```

Maintain independent state for each endpoint and transmission direction.

```text
cpu_available_time
link_available_time
congestion_window
bytes_in_flight
acknowledged_bytes
next_packet_number
pending_messages
receiver_stream_offset
decoded_prefix
verified_result
```

For a packet of wire size $`L_i`$ bytes:

```math
t_{\mathrm{start},i}
=
\max\left(
t_{\mathrm{ready},i},
t_{\mathrm{link\ free},i},
t_{\mathrm{window\ available},i}
\right)
```

```math
t_{\mathrm{finish},i}
=
t_{\mathrm{start},i}
+
\frac{8L_i}{R}
```

```math
t_{\mathrm{arrival},i}
=
t_{\mathrm{finish},i}
+
\frac{\mathrm{RTT}}{2}
```

Use integer nanosecond timestamps, deterministic event ordering and separate full-duplex queues.

#### Reproducible transport configuration

Freeze a transport model in `runner/profiles.toml`.

| Component | Initial model |
|---|---|
| IPv4 | 20-byte header |
| UDP | 8-byte header |
| TCP | 20-byte base header |
| TCP MSS | 1,460 bytes without TCP options |
| QUIC datagram | 1,200-byte UDP payload ceiling |
| QUIC short header | Explicit fixed connection-ID and packet-number lengths |
| QUIC authentication | 16-byte AEAD tag |
| QUIC stream frame | Actual encoded stream ID, offset and length fields |
| Acknowledgments | Every second full-sized packet or a declared delayed-ACK timeout |
| Slow start | Increase the congestion window according to acknowledged bytes |
| Loss and recovery | Deterministic seeded loss traces with declared retransmission and congestion-response rules |

Label this a controlled transport model. A simulator does not reproduce every operating-system TCP stack or QUIC implementation.

Validate selected runs using a real transport and controlled network emulation before claiming deployment-grade WAN results.

#### Streaming and stop-feedback accounting

Rateless transmission has an important tradeoff between completion latency and excess bytes.

A sender may produce or transmit additional cells while the receiver processes a sufficient prefix and returns a stop message.

Record:

```math
m_{\mathrm{consumed}}
\le
m_{\mathrm{transmitted}}
\le
m_{\mathrm{generated}}
```

Evaluate three policies:

1. **Request-driven chunks.** The receiver requests more cells after an unsuccessful prefix.
2. **Continuous streaming.** The sender continues until it receives stop feedback.
3. **Bounded speculative streaming.** The sender releases a predeclared maximum amount of additional data before waiting for feedback.

Charge all transmitted cells, including cells that arrive after verification.

Report both:

- Time until the initiator has verified the difference.
- Time until both endpoints have stopped producing or transmitting reconciliation data.

A one-round-trip claim is valid only for the measured policy and completion definition.

#### Packet-0 BCH comparison

Evaluate the following matched alternatives:

| Strategy | Initial payload | Continuation |
|---|---|---|
| Minisketch estimated | Estimated capacity | Requested syndrome suffix |
| Pure RIBLT | Initial coded-cell prefix | Additional coded cells |
| Ocelot `S3` | Initial prefix plus eight-byte cubic syndrome | Additional coded cells |
| Ocelot Packet-0 | Capacity-32 PinSketch, 256 B | Requested rateless continuation |
| Ocelot speculative hybrid | Capacity-32 PinSketch plus initial RIBLT cells | Bounded or continuous continuation |
| Negentropy | Initial range fingerprint message | Adaptive range exchange |

The 256-byte Packet-0 payload is the 64-bit, capacity-32 syndrome payload before headers.

Measure the crossover where a successful small-difference decode compensates for its construction and transmission cost on every synchronization attempt.

#### Primary WAN gate

For the frozen bimodal unknown-difference workload:

```math
L_{\mathrm{reference}}
=
\min\left(
L_{95,\mathrm{pure\ RIBLT}},
L_{95,\mathrm{extensible\ minisketch}}
\right)
```

```math
G_{\mathrm{WAN}}
=
1-
\frac{
L_{95,\mathrm{Ocelot\ hybrid}}
}{
L_{\mathrm{reference}}
}
```

The primary acceptance criterion is:

```math
G_{\mathrm{WAN}}\ge0.20
```

Use the median, p95 and p99 of the per-trial simulated completion times. Never construct a synthetic p95 by adding independent p95 CPU and network measurements.

The predeclared primary WAN cell should be the P2P bimodal profile at $`N=10^6`$, eight-byte identifiers, 100 ms RTT and 100 Mbps, with the remaining network conditions published alongside it.

### 6.11. Axis 6 — Correctness, collision behavior and memory

#### Independent correctness oracle

Use a trusted sorted full-identifier set difference outside the timed algorithm.

```math
D_A=A\setminus B
```

```math
D_B=B\setminus A
```

A successful reconciliation requires both recovered directional sets to match exactly.

Check:

- Correct identifier bytes.
- Correct direction.
- No duplicates.
- No missing differences.
- No spurious differences.
- Correct reconstruction of the opposite endpoint's logical set.
- Correct behavior after retries and fallback.

#### One-million-trial campaign

| Trial family | Minimum trials |
|---|---:|
| Uniform random sets | 250,000 |
| Time-clustered sets | 100,000 |
| Bimodal and underestimated differences | 150,000 |
| Two-key and small peeling residuals | 150,000 |
| Forced short-ID collisions | 100,000 |
| High-churn mutable streams | 150,000 |
| Empty, zero, duplicate and numerical boundary cases | 100,000 |
| **Total** | **1,000,000** |

Exercise at least:

```math
d\in\{0,1,2,4,16,256,1,000,10,000\}
```

Use smaller randomized instances for broad correctness coverage and separately validate the full-scale performance matrix.

Require a complete million-trial campaign for each Ocelot configuration proposed for deployment. Differentially test the external implementations across applicable workloads, recording unsupported capabilities and any disagreements independently.

Classify outcomes as follows.

| Outcome | Meaning |
|---|---|
| Verified success | Exact agreement with ground truth |
| Detected failure | Decoder correctly reports insufficient information |
| Verification rejection | Candidate rejected by the protocol's independent verifier |
| Recovered failure | Retry or fallback eventually returns the correct result |
| Silent false reconciliation | Protocol reports final success with an incorrect result |

**Any silent false reconciliation blocks a GO decision.**

With zero observed failures across one million independent trials, the approximate one-sided 95% upper bound on the per-trial failure probability is:

```math
p_{95}
=
1-0.05^{1/10^6}
\approx
2.996\times10^{-6}
```

This confidence statement applies to the sampled independent trial distribution. It does not establish cryptographic collision resistance or prove correctness for all adversarial inputs.

#### Memory instrumentation

Measure:

| Metric | Linux | Apple Silicon |
|---|---|---|
| Process peak RSS | `getrusage()` and `/proc` high-water metrics | `getrusage()` with platform-specific units |
| Allocator high-water mark | Allocator instrumentation | Allocator instrumentation |
| Hot-loop allocations | Instrumented allocation counter | Instrumented allocation counter |
| Working-set size | Explicit buffer and scratch accounting | Explicit buffer and scratch accounting |
| Go allocation behavior | `runtime.MemStats`, allocation counters and GC statistics | Same |
| Rust allocations | Counting global allocator | Counting global allocator |

Use isolated child processes for peak-RSS measurements.

Report absolute peak RSS and separately measured input-only process overhead. Never assume a process-wide high-water mark can be reset between trials.

For Ocelot's allocation-free claim:

1. Allocate and initialize all required workspace.
2. Reset the hot-path allocation counter.
3. Execute the declared construction, update or decode region.
4. Assert zero allocation calls within that region.
5. Publish the workspace size and each operation's maximum capacity.

```math
A_{\mathrm{hot\ path}}=0
```

Collect allocation instrumentation in dedicated runs and quantify its overhead before using those results for performance claims.

### 6.12. Benchmark hygiene and anti-cherry-picking rules

#### Hardware isolation

Primary machines:

- Idle AMD Threadripper 9980X.
- Idle AMD Threadripper PRO 9985WX.
- Apple Silicon ARM64 with PMULL support.

Record the exact processor model, firmware, operating system, compiler, memory configuration and CPU features for every run.

On Linux:

```bash
lscpu
lscpu -e=CPU,CORE,SOCKET,NODE,ONLINE
numactl --hardware
uname -a

cat /sys/devices/system/cpu/smt/active
cat /sys/devices/system/cpu/cpu0/cpufreq/scaling_governor
```

Select an idle physical core from the topology output.

```bash
taskset -c "$CPU" \
    bin/ocelot-bench-minisketch \
    --workload "$WORKLOAD" \
    --mode doubling \
    --threads 1
```

For multithreaded tests, construct an explicit physical-core affinity mask. Keep SMT siblings unused during primary measurements.

Record:

- Boost and turbo configuration.
- Frequency governor.
- SMT state.
- NUMA placement and first-touch memory allocation.
- CPU temperature and effective frequency.
- Background load.
- Context switches and CPU migrations.
- Thermal throttling.
- Compiler version and resolved native CPU features.

On Apple Silicon:

```bash
system_profiler SPHardwareDataType
sysctl -n machdep.cpu.brand_string
sysctl -a | grep -E 'hw.perflevel|hw.optional.arm'
sw_vers
```

Use an appropriate high-priority quality-of-service class and record performance-core residency where available. Apple scheduling does not provide the same deterministic affinity guarantees as Linux `taskset`.

#### Cache-state definitions

| Mode | Definition |
|---|---|
| Cold construction | Fresh algorithm state, canonical input already resident in memory |
| Cold-cache sensitivity | Explicit cache eviction or validated cache-pressure procedure |
| Warm rebuild | Reused allocated storage with cleared contents |
| Maintained state | Persistent sketch or index updated between synchronizations |
| Decode-only | Preconstructed, serialized inputs with construction excluded |
| End-to-end | All protocol-required CPU and communication work |

Exclude workload generation and file I/O from core algorithm timings. Include algorithm-required sorting, hashing, allocation, initialization and serialization in their declared measurement regions.

#### Repetition policy

| Parameter | Minimum |
|---|---:|
| Warmup iterations | 3 |
| Independent outer repetitions | 5 |
| Recommended outer repetitions | 7–11 |
| Independent workload seeds per ordinary performance cell | 30 |
| Samples for published p95 WAN scenarios | 1,000 |
| Samples for published p99 WAN scenarios | 10,000 |
| Correctness trials | 1,000,000 |

Use adaptive batching for very fast operations until each timed region is long enough to make clock overhead negligible.

Randomize competitor execution order within each paired workload block. Preserve the randomization seed and record all raw observations.

Publish:

- Median.
- Interquartile range.
- p95.
- p99 where adequately sampled.
- Paired bootstrap confidence intervals for speedups.
- Trial counts, failures and exclusions.

Use bootstrap resampling over independent workload seeds or independent peer sequences. Avoid treating repeated timings of one identical input as independent workload observations.

#### Hardware-counter diagnostics

Use Linux `perf stat` where supported:

```bash
perf stat \
    -e cycles,instructions,branches,branch-misses \
    -e cache-references,cache-misses \
    -e context-switches,cpu-migrations \
    -- \
    taskset -c "$CPU" \
    bin/ocelot-bench-riblet \
    --workload "$WORKLOAD" \
    --mode fixed-prefix \
    --threads 1
```

Collect supported architecture-specific L1D, L2, LLC and vector-instruction counters separately.

Inspect generated machine code for the intended acceleration paths.

- Zen 5 `VPCLMULQDQ`.
- AVX-512 vector operations.
- VAES where actually used by the selected hash design.
- Apple Silicon `PMULL` and NEON.

A speedup attribution to cache locality or vectorization requires corroborating ablation and counter evidence.

#### Zero-tolerance anti-strawman checklist

- [ ] Minisketch uses the fastest verified supported implementation for each host and field width.
- [ ] Oracle and capacity-extensible minisketch are both included.
- [ ] Extension transmits only missing syndromes.
- [ ] Minisketch receives a realistic stateful estimator.
- [ ] Go RIBLT includes both `Sketch` and streaming paths.
- [ ] Riblet includes predetermined-prefix construction.
- [ ] Rust includes both verified repositories and their distinct execution models.
- [ ] Negentropy receives timestamp ordering, maintained-tree results and realistic recent-window workloads.
- [ ] Every implementation runs with equivalent release optimization and its supported native CPU settings.
- [ ] No competitor is timed through a language bridge.
- [ ] All implementations receive identical logical inputs.
- [ ] Hash strength, key projection and verification differences are disclosed.
- [ ] All network messages, failed attempts, speculative bytes and fallback transfers are charged.
- [ ] Timeout and memory-limit policies are declared before testing.
- [ ] Competitor wins remain visible in summary tables and README charts.
- [ ] Calibration datasets are disjoint from final measurement datasets.
- [ ] Raw data and source revisions are sufficient to regenerate every published point.

### 6.13. Phase-0 GO / NARROW / KILL decision

The following gates operationalize the original Ocelot Phase-0 recommendation.

| Gate | Acceptance threshold | Evaluation |
|---|---|---|
| Correctness | Zero silent mismatches in at least 1,000,000 trials | Mandatory |
| Cold construction | At most 100 ms, 1T, $`N=10^6`$, $`d=1,000`$ | Mandatory |
| Stretch construction | At most 30 ms under the same conditions | Aspirational |
| Construction throughput | At least 5× the faster correct Go/Rust reference | Mandatory |
| Cell efficiency | Mean at most 1.50 cells/diff for $`d\ge1,000`$ | Mandatory |
| Serialized wire efficiency | Mean at most 24 B/diff for the validated 16-byte profile | Mandatory |
| Hot-path allocation | Zero allocation calls in declared Ocelot hot regions | Mandatory for allocation-free claims |
| Hybrid WAN benefit | At least 20% lower p95 against the better pure-RIBLT or extensible-minisketch baseline | Primary hybrid gate |
| Alternative hybrid benefit | At least 10% fewer wire bytes at matched one-RTT completion | Alternative hybrid gate from the planning document |

Evaluate performance thresholds on the declared primary Zen 5 host. Report the second Zen 5 host and Apple Silicon independently, preserving architecture-specific regressions.

#### GO — Full hybrid implementation

Proceed toward `v1.0` when correctness, construction, throughput and wire gates pass, and the hybrid establishes its predeclared WAN or matched-latency bandwidth advantage.

Require a confidence interval supporting the claimed improvement. Report insufficient statistical resolution as inconclusive.

#### NARROW — Retain the winning component

| Observed outcome | Recommended scope |
|---|---|
| SIMD radix-slab wins, BCH provides no useful improvement | Ship a fast pure rateless reconciliation library |
| Cubic syndrome improves small-residual tails, Packet-0 does not | Retain the eight-byte escape and remove Packet-0 |
| Packet-0 wins only in heartbeat-heavy profiles | Offer it as an explicit optional policy |
| Minisketch dominates small known differences | Document and support that crossover |
| Negentropy dominates strongly clustered maintained sets | Position Ocelot for less ordered workloads |
| Only one architecture reaches the acceleration target | Narrow the performance claims and optimize the other backend separately |

#### KILL — Stop the proposed design

Stop the affected configuration immediately after any silent false reconciliation until the defect is understood and fixed.

Remove the BCH or Packet-0 layer when it fails to improve completion latency or bytes relative to pure SIMD RIBLT.

Stop the broader project if tuned extensible minisketch, C++ Riblet and existing range-based reconciliation collectively cover the realistic performance frontier without a meaningful Ocelot advantage.

---

## 7. Blueprint for Four High-Impact README Charts

The README should contain exactly four primary benchmark figures. Each must answer a distinct engineering question.

All four are generated from the same frozen result archive by `scripts/plot_benchmarks.py`.

### 7.1. Shared visual specification

Use SVG as the primary publication format, with a high-resolution PNG fallback.

| Property | Specification |
|---|---|
| Canvas | 1,200 px wide, 600–760 px high |
| Background | White |
| Text | `#222222` |
| Grid | `#E6E6E6`, major ticks only |
| Typeface | Inter, DejaVu Sans or equivalent |
| Title | 24–28 px, semibold |
| Axis labels | 16–18 px |
| Tick labels | 14–16 px |
| Line width | 2.2 px for competitors, 3.5 px for Ocelot |
| Error intervals | Thin whiskers or restrained translucent bands |
| Output | Deterministic SVG with text preserved |
| Accessibility | Color, marker shape, line style and direct labels |

Use a colorblind-safe palette based on the Okabe–Ito colors.

| Series | Color | Secondary encoding |
|---|---|---|
| Ocelot hybrid | `#0072B2` | Thick solid line, circles |
| Ocelot pure RIBLT | `#56B4E9` | Dashed line, circles |
| Minisketch oracle | `#222222` | Thin solid line |
| Minisketch extensible | `#D55E00` | Dashed line, squares |
| C++ Riblet | `#009E73` | Solid line, triangles |
| Go RIBLT | `#CC79A7` | Dotted line |
| Rust RIBLT | `#E69F00` | Dash-dot line |
| Negentropy | `#6A3D9A` | Diamonds |
| Analytical lower bound | `#777777` | Thin dotted line |

This palette identifies implementations consistently across the four figures.

Avoid large legends inside the plotting region. Use direct labels, aligned panels and short legends above the axes.

Every caption must identify hardware, input width, workload distribution, sample count, timing scope and source revision manifest.

### 7.2. Chart 1 — Wire Efficiency vs Unknown Difference

**Engineering question:** How many bytes must cross the network when the difference is unknown?

#### Plot design

| Property | Specification |
|---|---|
| Type | Two aligned log–log line panels |
| X-axis | Symmetric difference $`d`$, 1 through 100,000 |
| Y-axis | Total serialized application bytes per recovered difference |
| Fixed set size | $`N=10^6`$ |
| Primary key width | Eight-byte logical keys |
| Left panel | Uniform random differences |
| Right panel | Time-clustered differences |
| Primary statistic | Median per-trial B/diff |
| Supporting uncertainty | p95 wire markers at selected differences |

Both panels use identical axis limits.

#### Curves

**Left panel**

- Ocelot hybrid.
- Minisketch oracle.
- Minisketch extensible.
- C++ Riblet.
- Fastest correct Go/Rust RIBLT implementation.
- Negentropy uniform.
- Analytical information bound.

**Right panel**

- Ocelot hybrid.
- Minisketch oracle.
- Minisketch extensible.
- Negentropy clustered.
- Fastest correct pure RIBLT.
- Analytical bound where the stated assumptions apply.

Include the separate Go, Rust and C++ measurements in the linked CSV. Label the aggregate competitor with the implementation actually selected.

#### Analytical reference

For a receiver with a known local set of size $`n_B`$, a universe of size $`U`$, $`a`$ incoming identifiers and $`b`$ outgoing identifiers, the uniform conditional counting bound is:

```math
B_{\mathrm{information}}
=
\frac{
\log_2\binom{U-n_B}{a}
+
\log_2\binom{n_B}{b}
}{
8(a+b)
}
```

For the native eight-byte identifier universe:

```math
U=2^{64}
```

Calculate the logarithmic binomial terms using stable summation or an appropriate high-precision implementation.

The eight-byte raw-identifier line is a useful reference, but it is distinct from the information-theoretic bound.

Do not apply the uniform conditional bound to a clustered distribution with additional shared temporal information without labeling the underlying assumptions.

#### Annotations

Show the following only when supported by the measured data:

- The 64-bit oracle minisketch payload floor.
- The measured Ocelot large-difference plateau.
- The first observed minisketch extension penalty.
- The region where timestamp clustering benefits Negentropy.
- A faint horizontal line at 24 B/diff.

Place annotations in reserved whitespace and connect them with short leader lines. Use logarithmic major ticks at powers of ten. Avoid labeling every sampled difference.

If curves overlap, direct-label their endpoints using a minimum vertical separation and draw connector lines.

**Single takeaway:** Engineers can see the bandwidth cost of uncertainty, the exact-capacity minisketch reference, and the workload regions where streaming or range-based reconciliation pays off.

### 7.3. Chart 2 — Cold Build & Decode CPU Speed at One Million Items

**Engineering question:** Which implementation spends the least CPU time preparing and solving the reconciliation?

#### Plot design

| Property | Specification |
|---|---|
| Type | Three aligned horizontal dot-and-whisker panels |
| Y-axis | Implementation and mode |
| X-axis | Wall-clock milliseconds, logarithmic |
| Panel A | Single-thread cold build |
| Panel B | Multithreaded cold build |
| Panel C | Receiver decode |
| Fixed workload | $`N=10^6`$, $`d=1,000`$, eight-byte logical keys |
| Construction prefix | 1,350 cells for matched-prefix RIBLT construction |
| Main marker | Median |
| Whisker | Interquartile range |
| Secondary marker | p95 |

Use a shared row order across all panels.

```text
Ocelot SIMD slab + BCH
Ocelot pure SIMD slab
Ocelot scalar slab
C++ Riblet
Go RIBLT
Rust RIBLT — streaming
Rust RIBLT — block
Minisketch oracle
Minisketch extensible
Negentropy Vector
Negentropy BTreeMem
```

Use the fastest verified applicable construction path for each competitor.

Plot unsupported multithreaded modes as `N/A`. Use an arrow and an explicit time limit for timed-out configurations.

#### Primary annotations

- Vertical 100 ms construction gate.
- Lighter 30 ms stretch target.
- Measured speedup versus the faster valid Go/Rust reference.
- Measured scalar-to-SIMD improvement.
- Measured heap-to-slab improvement in the accompanying caption or a compact inset.

Include the actual thread count in Panel B's title.

For example:

```text
1 thread build        64 threads build        Decode
```

Avoid a conventional logarithmic bar chart whose apparent bar lengths depend on an arbitrary nonzero baseline. Horizontal point positions communicate large time ratios directly.

Use one text label per implementation row. Place numeric median values in a narrow right-aligned column beside each panel.

**Single takeaway:** Readers can separate construction cost from decode cost and judge whether SIMD and cache-local construction establish a meaningful CPU advantage.

### 7.4. Chart 3 — End-to-End WAN Completion Across Four Production Profiles

**Engineering question:** Which protocol completes synchronization fastest under realistic network conditions?

#### Plot design

Use a four-row, two-column small-multiple figure.

| Row | Production profile |
|---|---|
| 1 | Bitcoin Erlay |
| 2 | Nostr NIP-77 Relay Sync |
| 3 | P2P Mempool / Gossip |
| 4 | Local-First CRDT / iroh |

| Column | RTT |
|---|---:|
| Left | 20 ms |
| Right | 100 ms |

Every panel contains a compact horizontal interval plot.

- X-axis shows end-to-end completion time in milliseconds.
- A filled marker identifies p50.
- A line extends from p50 to p95.
- An open marker identifies p95.
- Smaller values appear toward the left.

Use the same time scale within each RTT column. Select a logarithmic scale if observed times span more than an order of magnitude.

#### Series

Limit each panel to five deployment strategies.

1. Ocelot hybrid.
2. Ocelot pure SIMD RIBLT.
3. Extensible minisketch.
4. Best correct external RIBLT implementation.
5. Negentropy using the appropriate storage backend.

Display the oracle minisketch reference in Chart 1 and the CPU figure. Exclude it from the unknown-difference deployment-policy ranking.

#### Presentation rules

- Annotate the fastest measured p95 in each panel.
- Use a small percentage label for Ocelot's paired improvement or regression against the better pure-RIBLT/minisketch baseline.
- Add faint vertical guides at one, two and three RTTs.
- Identify whether each result uses established or fresh connections.
- Show failure-rate annotations when any strategy exhausts its declared fallback budget.
- Include the actual bandwidth and key width beside each profile name.

For the Nostr row, use matched application semantics. If the NIP-77 JSON envelope is included, account for the other strategies' deployment envelopes as well.

Only attribute a tail-latency improvement to Packet-0 BCH when the pure-RIBLT ablation corroborates the improvement.

**Single takeaway:** The chart reveals whether lower CPU cost and fewer feedback rounds translate into useful p95 synchronization improvements for real deployment profiles.

### 7.5. Chart 4 — Reconciliation Regime Dominance Map

**Engineering question:** Given the expected workload, which algorithm should an engineer choose?

#### Plot design

| Property | Specification |
|---|---|
| Type | Categorical two-dimensional heatmap |
| X-axis | Difference $`d`$, logarithmic from 1 through 100,000 |
| Y-axis | Fraction of differences concentrated in the recent window |
| Set size | $`N=10^6`$ |
| Recent window | Newest 1% of timeline, expanded only when required for feasibility |
| Link | 100 Mbps |
| RTT | 100 ms |
| Primary objective | Lowest verified p95 WAN completion |
| Secondary objective | Fewer serialized bytes when latency is practically tied |

Use two adjacent facets within the same figure.

- **Predictable difference.** A stable peer sequence with useful capacity estimates.
- **Uncertain difference.** A bimodal or highly variable peer sequence.

Both facets retain the same axes and color meanings.

#### Candidate algorithms

| Winner | Color |
|---|---|
| Ocelot hybrid | Blue |
| Pure RIBLT | Sky blue |
| Extensible minisketch | Vermilion |
| Negentropy | Purple |
| C++ Riblet or other external RIBLT | Green |
| Full exchange | Gray |
| Statistically unresolved tie | Light-gray hatching |
| Unsupported or insufficient measurements | White with crosshatching |

#### Winner-selection rule

Exclude implementations that fail correctness or exceed the declared resource budget.

For the remaining implementations:

```math
i^* =
\underset{i\in\mathcal{V}}{\arg\min}
\;L_{95,i}
```

Here $`\mathcal{V}`$ is the set of eligible implementations for the workload cell.

Define a practical latency-equivalence band of 5%.

```math
\mathcal{T}
=
\left\{
i:
L_{95,i}
\le
1.05\min_j L_{95,j}
\right\}
```

When paired confidence intervals support practical equivalence, select the lowest-wire eligible strategy within that band. Mark unresolved comparisons as ties.

#### Readability rules

- Use discrete measured cells without smoothing categorical boundaries.
- Place implementation names directly inside sufficiently large contiguous regions.
- Label only major difference ticks and selected clustering percentages.
- Keep the color legend outside the heatmap.
- Use hatching to distinguish ties independently of color.
- Avoid printing a numeric value inside every cell.
- Link the full underlying result grid and confidence intervals.

The visualization must allow minisketch, Negentropy, pure RIBLT and full exchange to win wherever the measurements support them.

**Single takeaway:** Engineers can identify the measured crossover between predictable algebraic reconciliation, temporally localized range synchronization and adaptive rateless reconciliation.

---

## 8. Implementation Checklist for Week 1–2 Phase-0 Execution

| Step | Schedule | Action | Completion criterion |
|---:|---|---|---|
| 1 | Week 1, Day 1 | Bootstrap `bench/`, immutable competitor sources, isolated toolchains, dependency locks and host manifests | Both Zen 5 and ARM64 environments can reconstruct the selected source cohort |
| 2 | Week 1, Day 1 | Implement the deterministic workload generator, canonical binary format, SHA-256 manifests and independent sorted-set oracle | C++, Go and Rust reproduce identical golden vectors and workload digests |
| 3 | Week 1, Day 2 | Implement native minisketch, Riblet, Go RIBLT, both Rust RIBLT and Negentropy adapters | Every adapter passes small hand-verified directional reconciliation tests |
| 4 | Week 1, Day 3 | Implement Ocelot scalar construction, exact integer sampler, radix-slab builder and cross-ISA test vectors | Scalar and accelerated implementations produce identical valid coded-cell streams |
| 5 | Week 1, Day 4 | Implement incremental peeling, eight-byte cubic-syndrome escape, Packet-0 PinSketch and independent result verification | Pure and hybrid configurations pass differential tests, including forced two-key residuals |
| 6 | Week 1, Day 5 | Run the million-trial randomized and adversarial correctness campaign, sanitizers and allocation instrumentation | Zero silent mismatches and documented memory requirements for every eligible Ocelot mode |
| 7 | Week 2, Days 1–2 | Execute the cold-build, multithreaded, incremental-maintenance, decode and memory matrices on idle pinned hardware | Reproducible median, IQR, p95 and applicable p99 results with complete failure accounting |
| 8 | Week 2, Day 3 | Capture byte-exact protocol transcripts and execute the deterministic WAN simulator across all network profiles | Every message and retry is accounted for, with simulator validation against selected real transfers |
| 9 | Week 2, Day 4 | Run paired statistical analysis, evaluate all gates, inspect competitor wins and generate the four README SVG figures | Every published claim traces to raw measurements, source locks and workload hashes |
| 10 | Week 2, Day 5 | Publish the reproducibility archive and write the Phase-0 GO / NARROW / KILL decision | Explicit decision on the radix-slab engine, cubic-syndrome escape, Packet-0 policy and `v1.0` scope |

### Phase-0 exit artifact

```text
results/phase0/
├── competitors.lock
├── toolchains.lock
├── requirements.lock
├── suite-revision.txt
├── machine-manifests/
├── workload-manifest.json
├── adapter-validation.json
├── correctness.csv
├── cpu.csv
├── wire.csv
├── wan.csv
├── memory.csv
├── gates.json
├── raw-results.tar.zst
├── transcripts.tar.zst
├── charts/
│   ├── wire-efficiency.svg
│   ├── cpu-speed.svg
│   ├── wan-completion.svg
│   └── regime-map.svg
├── SHA256SUMS
└── PHASE0_DECISION.md
```

**The final decision must be reproducible from this archive.** Ocelot earns its `v1.0` commitment by demonstrating a measurable advantage against tuned, correctly implemented alternatives on explicitly declared workloads.
