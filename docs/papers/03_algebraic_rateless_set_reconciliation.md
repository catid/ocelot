# Algebraic Rateless Set Reconciliation: Scale-Free Integer Samplers, Artin–Schreier Peeling, Banded Ribbon Subspace-MUSIC Sketches, and Two-Plane Haar-Wavelet Unknown-Difference Reconciliation

**Author:** Christopher A. Taylor  
**Date:** 2026

> PurrFEC Technical Whitepaper Portfolio — Paper 3 of 4  
> Permanent Disclosure Identifiers INV-O1 through INV-O7

**Open Defensive Disclosure Notice.** This manuscript is an open defensive technical disclosure intended for public dissemination, archival indexing, and patent examination. Its purpose is to establish accessible technical prior art under 35 U.S.C. § 102, Article 54 of the European Patent Convention, and the applicable Patent Cooperation Treaty rules, including Rules 33.1 and 64.1 [10, 11, 12]. The numbered disclosures identify algorithms, mathematical constructions, implementation techniques, parameterizations, and combinations for independent reproduction. The legal effect of publication depends on the applicable jurisdiction, dates, public accessibility, and subject matter. This disclosure provides **no legal warranty of global patent freedom**, noninfringement, patent validity, or freedom to operate. It makes no representation that a patent office has already indexed this manuscript.

## Abstract

Two parties holding large, nearly equal sets seek their directional differences without first knowing the difference cardinality. This paper discloses seven algebraic set-reconciliation constructions spanning coded-cell rateless streaming, two-plane dyadic-Haar rateless synchronization, and archived two-flight short-label synchronization. First, coded-cell rateless streaming combines exact integer skip sampling, cache-resident radix-slab ingestion, degree-two Artin–Schreier recovery over $`\mathbb{F}_{2^{64}}`$, deterministic Packet-0 BCH decoding, and verification before output mutation; at $`N=10^6`$ and $`d=1000`$, its certified Zen 5 benchmark records $`13.14`$ bytes per difference ($`16.96`$ ms one-thread sender, $`0.25`$ ms decode) for the 20-byte pair profile and $`13.77`$ bytes per difference ($`16.89`$ ms one-thread / $`2.33`$ ms eight-thread sender, $`0.24`$–$`0.27`$ ms decode) for the 21-byte pair profile on 8-byte keys, and $`44.84`$ bytes per difference ($`30.00`$ ms one-thread / $`4.09`$ ms eight-thread sender, $`0.34`$–$`0.36`$ ms decode) on 32-byte keys. Second, two-plane dyadic-Haar rateless synchronization separates locator discovery from payload recovery via four-round `AESENC` Feistel bijections ($`(48,16)`$, $`(48,80)`$, and lossless $`(48,208)`$ splits for 8-, 16-, and 32-byte keys), odd-valued dual modular verification (`DualVtc128`, where two independently sampled uniform odd-valued pairs coincide with probability $`2^{-126}`$), two depth-15 prefix-free dyadic Haar trees over $`\mathbb{F}_{2^{48}}`$ (`0x2D`) with a 12- or 24-moment BCH head and zero-bit parent-parity deduction, a 128-group ($`Q=1024`$) top-down disjoint-leaf Haar row transform, 512-column slab-major M4RI elimination plus 11 dense $`\mathbb{F}_{256}`$ completion rows inside a checked $`\lt 16.00`$ MiB combined decoder and eight-thread worker workspace (excluding optional owned key index), and three orientation modes including one-bit modulo-4 stateless cancellation. Third, archived two-flight synchronization profiles combine short-label Reed–Solomon sketches, binary ribbon equations, $`\mathbb{F}_{4}`$ subspace identification, and directional wide-key recovery, reaching $`7.95`$ and $`33.20`$ bytes per difference at $`d=1000`$ ($`7,858`$ bytes one-flight at $`d=996`$).

In certified quiet pinned Zen 5 benchmarks of the unified `ocelot_sync_*` (`OCSY` 1.0) C99 library at $`N\approx 10^6`$ (fixed `max_diff` $`=100{,}000`$, oracle-free `blind_geom16` retry schedule, 1,408-byte MTU, zero feedback packets), borrowed-slice consumed payload reaches $`9.728`$ / $`9.325`$ / $`9.187`$ bytes per difference on 8-byte keys ($`8.718`$ B/diff minimum at $`d=36{,}721`$; $`9.856`$ / $`9.434`$ / $`9.293`$ B/diff full datagrams) and $`34.784`$ / $`34.102`$ / $`33.046`$ bytes per difference ($`1.033\times`$ raw width; $`33.426`$ B/diff full datagrams) on lossless 32-byte keys at $`d=1{,}000`$ / $`10{,}000`$ / $`100{,}000`$ ($`9.187`$ and $`34.669`$ B/diff payload stateless at $`d=100{,}000`$), keeping combined decoder plus eight-worker workspace at $`12.42`$–$`15.75`$ MiB (zero internal key index) with $`6.6\times`$ / $`8.1\times`$ single-thread AVX-512/GFNI/VAES encoder speedup over scalar. In pre-integration standalone Zen 5 AVX-512 scaling studies at $`d=100{,}000`$, 128-group scaling records $`8.89`$ B/diff headline ($`8.92`$ mean, $`1.11\times`$) on 8-byte keys ($`9.03`$ stateless) and $`33.31`$ B/diff headline ($`33.32`$ mean, $`1.041\times`$) on 32-byte keys ($`33.44`$ stateless), cutting eight-thread arena memory to $`13.10`$–$`15.53`$ MiB and accelerating single-thread best-of-run 8-byte decoding by $`2.44\times`$–$`3.14\times`$ over a 32-group baseline ($`2.05\times`$ on 32-byte stateful; $`1.31\times`$ by mean on 32-byte stateless). The active coded-cell streaming (`ocelot_stream_*`) and one-way rateless two-plane synchronization (`ocelot_sync_*`, `OCSY` 1.0) engines are implemented in the open-source Ocelot C/C++ library (<https://github.com/catid/ocelot>) behind a unified 61-function C99 interface, accompanied by 34 audited Lean 4 theorems in `OcelotBounds` (31 primary and three supplemental across nine modules, plus five archived two-flight theorems in revision `42faa370`), exact wire specifications, and explicit collision, rank, and verification hypotheses.

---

**Keywords.** Set reconciliation, rateless coding, invertible Bloom lookup tables, BCH syndromes, Artin–Schreier equations, Reed–Solomon codes, additive FFT, subspace identification, Haar refinement, sparse linear systems, formal verification, defensive disclosure.

## 1. Introduction and Motivation

Let $`A,B\subseteq\{0,1\}^{b}`$ be finite, duplicate-free sets. The sender holds $`A`$, and the receiver holds $`B`$. Define

```math
\Delta=A\triangle B,\qquad d=\left\lvert \Delta\right\rvert,\qquad
 D(x)=\mathbf{1}_{A}(x)-\mathbf{1}_{B}(x).
```

The required output is the ordered pair $`(A\setminus B,B\setminus A)`$. Let $`N`$ denote the larger input cardinality. The regime of particular interest has $`d\ll N`$, with $`d`$ unavailable to the sender.

A one-way rateless encoder produces a sequence whose prefix length can grow without changing previous symbols. The receiver subtracts its own sketch, attempts recovery, and accepts a sufficiently informative prefix. A transport may communicate a stop acknowledgement. Alternatively, a receiver consuming a broadcast or stored stream can stop locally. An adaptive second sender flight following a sizing request is a different protocol, treated separately below.

Three engineering objectives interact. First, a full scan of millions of keys should have bounded work per key for a configured operating range. Second, the number of transmitted bits should approach the information in the difference. Third, an unsuccessful or inconsistent decode must leave caller-visible output unchanged.

Classical invertible Bloom lookup tables (IBLTs) remove singleton cells until no singleton remains [27, 28]. A capacity-two algebraic cell also removes doubletons. Both approaches incur occupancy, metadata, and framing costs. In the continuum model examined in [5, Sec. 1.1], the optimized scale-free payload-only thresholds for capacities one and two are approximately $`1.306884`$ and $`1.206838`$ raw payload units per difference. These model-specific thresholds motivate higher-capacity cells and separate payload equations. They are not universal information-theoretic lower bounds.

The active coded-cell streaming (`ocelot_stream_*`) and one-way rateless two-plane dyadic-Haar synchronization (`ocelot_sync_*`, wire format `OCSY` 1.0) constructions are implemented together in the open-source Ocelot C/C++ set-reconciliation library (<https://github.com/catid/ocelot>) behind a unified 61-function C99 interface, while the earlier two-flight short-label synchronization profiles (**INV-O3**–**INV-O4**) are preserved in archived repository snapshot `42faa370`. Coded-cell streaming targets sub-millisecond decoding and live incremental updates at selected million-key operating points, whereas the two-plane dyadic-Haar engine pursues near-$`1\times`$ unknown-$`d`$ one-way wire overhead with bounded ingestion work, sub-16 MiB eight-thread decoder workspace, and verification before commitment; its algebraic analysis, prototype evaluations, and unified implementation details are presented in Sections 7–9.

### 1.1. Historical Context – Patent Encumbrances in Error-Correction Coding

Berrou, Glavieux, and Thitimajshima presented turbo codes in 1993 [13]. Claude Berrou's US5446747A, originally assigned to France Telecom and Telediffusion de France, claimed French priority 91 05280 of April 23, 1991, was filed on April 16, 1992, and issued on August 29, 1995. Its recorded anticipated expiration in 2012 illustrates a roughly two-decade interval from filing during which implementers faced patent considerations [14]. Digital Fountain's Raptor and Qualcomm's RaptorQ appear in RFCs 5053 and 6330, with corresponding IETF intellectual-property disclosures [15, 16, 17]. Licensing terms matter when selecting default implementations for browsers, WebRTC, Linux distributions, and independent open-source software. The available records establish licensing considerations, but do not establish a single causal explanation for adoption decisions across those ecosystems [18].

Intel's parallel SIMD table-lookup application US20040054879A1 was filed July 1, 2003, published March 18, 2004, and granted June 15, 2010 as US7739319B2 [19]. In February 2013, Plank, Greenan, and Miller published split-nibble SIMD `PSHUFB` Galois-field multiplication techniques at USENIX FAST alongside the open-source GF-Complete library [20] (subsequently adopted in Jerasure 2.0 in January 2014). StreamScale, Inc. filed application 13/341,833 on December 30, 2011, receiving US8683296B2 on March 25, 2014 [21]. Plank and Greenan's Jerasure notice records StreamScale's subsequent assertion concerning GF-Complete and Jerasure, and the patent owner's regulatory filings identify *StreamScale, Inc. v. Cloudera, Inc.* as related litigation [22, 23]. Modern 3GPP LDPC and polar coding, declared standard-essential patent portfolios, and proprietary storage erasure-coding techniques likewise make implementation and licensing choices consequential [24, 25]. For peer-to-peer networks, blockchain mempools, conflict-free replicated data types (CRDTs), distributed databases, and open synchronization protocols, accessible descriptions of wire formats, algorithms, proofs, and SIMD realizations support independent implementation and informed patent examination.

In response to this patent history, the author hereby releases all new methods, algorithms, wire formats, and mathematical constructions originated in this paper into the public domain as open defensive prior art. The author seeks no patent rights over any disclosed method, so that engineers, researchers, standards bodies, and independent projects may implement, adapt, and extend these techniques freely without royalties or patent-licensing barriers imposed by the author. The accompanying reference C/C++ source code and machine-checked Lean 4 formalizations (`OcelotBounds`) are distributed under the permissive BSD-3-Clause license, and this manuscript text under Creative Commons Attribution 4.0 International (CC BY 4.0); as noted in the opening disclosure notice, defensive prior-art publication establishes public technical disclosure and does not constitute a legal opinion or warranty regarding third-party patents or freedom to operate.

## 2. Architectural Taxonomy and Innovation Index

The primary implementation examined here is the unified Ocelot source tree at certified technical reference revision `4018a7f61ca586337714d5d2314ace001072d799` (short `4018a7f6`), whose public C99 header `include/ocelot/ocelot.h` (forwarding to `include/ocelot.h`) exports 61 unified C99 functions: four common runtime and alignment helpers, 35 `ocelot_stream_*` rateless coded-cell streaming functions (**INV-O1**–**INV-O2**), and 22 `ocelot_sync_*` one-way rateless two-plane dyadic-Haar synchronization functions (`OCSY` 1.0, **INV-O5**–**INV-O7**) [1]. The historical two-flight short-label synchronization embodiments (**INV-O3**–**INV-O4**, exporting 20 earlier `ocelot_sync_*` functions across `SLPB8`, `INDEXED46`, `CYCLIC32`, and `LOOKUP32`) are preserved in the archived repository snapshot at Git revision

```math
\texttt{42faa37083b1f7f53dbff0ec86128bf249fd1866},
```

and comparative two-plane design evaluations also reference the pre-integration standalone C++20/AVX-512 prototype studies (`Gold G12`, $`G_{\mathrm{grp}}\in\{32,128\}`$) [8, 9].

**Evidence conventions.** The following distinctions apply throughout.

- **Production measurement.** A timing or empirical wire quantity from the archived benchmark records, with the measured configuration identified.
- **Production construction.** A property of source code, a serialized format, a planner calculation, or an implementation test. A calculated frame length alone supplies no execution-time measurement.
- **Machine-checked result.** An audited theorem declaration in the specified Lean project, subject to its actual hypotheses.
- **Two-plane prototype and analytical result.** An analytical theorem, Monte Carlo study, or verified Zen 5 C++20/AVX-512 prototype measurement from the two-plane dyadic-Haar rateless design studies and prototype verification suite [5, 6, 7, 8, 9].

**Table 1:** Permanent innovation index. Each identifier denotes the
construction and the associated variations disclosed in its section.

| ID | Regime | Algebraic domain | Central result | Application |
| :--- | :--- | :--- | :--- | :--- |
| **INV-O1** | Coded-cell stream | Integer brackets, Q24/Q15 | Survival telescoping and cursor progress | Mempool ingestion |
| **INV-O2** | Coded-cell stream | $`\mathbb{F}_{2^{64}}`$, $`\mathbb{Z}/2^{128}\mathbb{Z}`$ | Unique pair and conditional commitment | Directional P2P reconciliation |
| **INV-O3** | Two-flight sync | $`\mathbb{F}_{256}`$, $`\mathbb{F}_{4}`$, $`\mathbb{F}_{2^{48}}`$ | RS symmetry, triangular bridge, MUSIC | Shard and RPC synchronization |
| **INV-O4** | Two-flight wide | $`\mathbb{F}_{2^{64}}`$, $`\mathbb{F}_{2^{192}}`$ | Projected rank and cancelled-pair recovery | Digest and object stores |
| **INV-O5** | Two-plane Feistel | `AESENC` Feistel, $`(\mathbb{Z}/2^{64}\mathbb{Z})^\times`$ | Lossless $`(48,16)`$, $`(48,80)`$, $`(48,208)`$ split, odd-valued `DualVtc128`, minimax prefix | Metered WAN transport |
| **INV-O6** | Two-plane locator | $`\mathbb{F}_{2^{48}}`$ (`0x2D`), 2-tree Haar | `SPLIT-HAAR-BCH3` (`G12/G24`), 0-bit right deduction, GFNI delayed reduction | Low-overhead rateless sync |
| **INV-O7** | Two-plane payload | $`\mathbb{F}_{2}`$, $`\mathbb{F}_{256}`$, $`\mathbb{Z}/4\mathbb{Z}`$ ($`G_{\mathrm{grp}}=128`$) | Top-down disjoint-leaf M4RI, $`\lt 16`$ MiB workspace, 1-bit mod-4 stateless orientation | Large snapshot reconciliation |

**Wire normalization.** For $`d \gt 0`$, reported wire cost divides counted bytes by $`d`$, and any multiplier divides that ratio by the raw key width $`b/8`$. Three accounting conventions are kept distinct throughout: acknowledged streaming totals for `ocelot_stream_*` (which include the 8-byte stop acknowledgement alongside Peer A frames), actual emitted datagram bytes on wire (including frame headers and any short terminal frame), and consumed stream-prefix bytes (stopping prefix charged through the final decoded bit plus framing headers in Table 12). The raw-key ratio is distinct from a counting bound such as $`\log_2\binom{2^b}{d}`$ bits for an unrestricted symmetric difference of fixed size; structured or enumerative encodings can use fewer than $`b`$ bits per difference without contradicting that bound.

**Three complementary architectures.** Coded-cell streaming (`ocelot_stream_*`) defines a mathematically unbounded one-way sequence of algebraic degree-two cells; the shipped production API provisions a finite prefix up to `max_cells` $`\in[1,16{,}777{,}216]`$, returning `OCELOT_CAPACITY` on out-of-range emission requests and distinguishing two non-committing decoder outcomes once the anchor is received (`src/core/ocelot_peel_decoder.cpp`): `OCELOT_STALLED` when peeling hits the stall boundary before the provisioned cell budget is spent, and at full provisioned-cell receipt (`rx_cell_count` $`\ge`$ `max_cells`) selecting `OCELOT_STALLED` if received cells reach or exceed the stall threshold (`rx_c` $`\ge`$ `stall_cells`) and `OCELOT_EXHAUSTED` when the provisioned budget is below that threshold. Shipped one-way rateless two-plane synchronization (`ocelot_sync_*`, `OCSY` 1.0, `OCELOT_SYNC_PROFILE_GOLD`, `max_diff` $`\in[1,100{,}000]`$) interleaves a prefix-free two-tree dyadic Haar locator stream over $`\mathbb{F}_{2^{48}}`$ with a 128-group sparse-plus-dense payload stream inside MTU-framed one-way datagrams with zero feedback packets (earlier developed and benchmarked against a 32-group baseline in standalone Zen 5 C++20/AVX-512 prototypes [8, 9]). Archived two-flight algebraic synchronization (revision `42faa370`) offers configured single-flight frames and a zero-oracle two-flight probing protocol (`OCSY`/`OCSR`) for compact low-latency RPC synchronization.

## 3. [INV-O1] Scale-Free Integer Skip Samplers, Universal Cell Zero, and Radix-Slab Ingestion

### 3.1. The Innovation

A coded-cell sketch can be constructed by generating only the cells that each key actually visits. The encoder attaches a deterministic cursor to a session-dependent item digest. The same cursor can be regenerated during subtraction and peeling.

Let $`F:\mathbb{N}\rightarrow\mathbb{N}_{ \gt 0}`$ be strictly increasing. Define an ideal inclusion schedule by

```math
\rho(0)=1,\qquad \rho(k)=1-\frac{F(k-1)}{F(k)},\quad k\ge1.
```

For the harmonic schedule associated with rateless IBLTs [33], choose $`F(k)=(k+1)(k+2)`$. Then $`\rho(k)=2/(k+2)`$.

**Exact integer jump.** Let $`i`$ be the current hit and let $`W`$ be a nonzero unsigned 64-bit deviate. Define

```math
N_i=2^{64}F(i)-1,\qquad
 q=\left\lfloor \frac{N_i}{W}\right\rfloor,\qquad
 M=(2^{32}-1)2^{32}. \tag{1}
```

The maximum legal cell is $`2^{32}-2`$, and $`2^{32}-1`$ denotes exhaustion. Reject $`W \lt F(i)`$ or $`q\ge M`$. Otherwise, with $`s=\left\lfloor \sqrt q\right\rfloor`$, calculate

```math
j=
 \begin{cases}
 s,&s(s+1)\le q,\\
 s-1,&s(s+1)>q.
 \end{cases} \tag{2}
```

The production numerator is represented by the two words $`(F(i)-1,2^{64}-1)`$. The upper-word test ensures the division quotient fits in 64 bits. The implementation also detects immediate hits by an equivalent high-product comparison for small indices [2, Ch. 1].

**Q24 multiplied by Q15.** The faster schedules approximate a power-law inverse using two integer lookup tables. For an unsigned nonzero word $`u`$, calculate

```math
e=\operatorname{clz}_{64}(u),\qquad
 m=((u\ll e)\gg55)\mathbin{\&}\mathtt{0xFF}.
```

Here shifts operate on unsigned words. Each schedule contains 64 64-bit exponent entries $`E[e]`$ and 256 16-bit mantissa entries $`M[m]`$. The nominal generating expressions are

```math
E[e]\simeq\min(2^{63},2^{24}2^{e/\beta}),\qquad
 M[m]\simeq2^{15}
 \left(\frac{2}{1+(m+1/2)/256}\right)^{1/\beta}.
```

The stored integers determine compatibility. In particular, the `Beta120` exponent entry at index 26 is `0x000032CBFD4A7ADD`. Thus an implementation should reproduce the pinned tables instead of relying on local floating-point rounding.

Set

```math
\begin{align}
I&=\left\lfloor \frac{E[e]M[m]}{2^{15}}\right\rfloor, \tag{3} \\
a&=\left\lfloor \frac{(2i+2c)\max(0,I-2^{24})}{2^{25}}\right\rfloor, \tag{4} \\
j&=i+1+a. \tag{5}
\end{align}
```

An out-of-range result yields the exhaustion sentinel. The implementation uses a 64-bit product for $`e \lt 28`$ and a widened product otherwise. If the upper product word shifted right by 15 is nonzero, the quantized inverse is out of range. A second upper-word test at shift 25 protects the scaled jump. The comparison $`a\ge(2^{32}-2)-i`$ prevents an out-of-domain next cell.

| Schedule | Selector | $`(\beta,2c)`$ | Primary use |
| :--- | :--- | :--- | :--- |
| Beta150 | Automatic PAIR3 | $`(1.50,2)`$ | Degree-two peeling |
| Beta120 | `0x10` | $`(1.20,2)`$ | Alternative PAIR3 density |
| Beta162 | `0x20` | $`(1.62,3)`$ | Automatic singleton density |
| Harmonic | `0x30` | Exact $`F(k)`$ | Integer square-root jump |

The automatic selector is zero. The fixed-point schedules use 1,024 bytes each for the primary tables. Widened mantissa arrays support vector gathers.

**Cursor generation.** For the 128-bit item digest $`(h_{\rm lo},h_{\rm hi})`$, initialize $`s=h_{\rm lo}`$ and $`a_h=h_{\rm hi}\mathbin{\vert}1`$. At each step update $`s\leftarrow s+a_h\bmod2^{64}`$ and calculate

```math
\begin{aligned}
z&=(s\oplus(s\gg30))\cdot\mathtt{0xBF58476D1CE4E5B9},\\
 z&=(z\oplus(z\gg27))\cdot\mathtt{0x94D049BB133111EB},\\
 u&=z\oplus(z\gg31).
\end{aligned}
```

The products wrap at 64 bits. An odd increment has period $`2^{64}`$ in the additive state. The default item digest uses SipHash-2-4-128, with an optional AES-128-MMO implementation. SplitMix64 supplies the inner cursor sequence.

**Cache-resident ingestion.** The builder first accounts for cell zero. For Q24 sketches with `max_cells`$`{}\times{}`$`stride`$`{}\le 524288`$ bytes, it dispatches to the fused streaming kernel when available. Persistent vector lanes advance independent cursors and refill completed lanes. Larger sketches and harmonic sketches use 512-cell slabs. A 64-key chunk first processes cells $`0,\ldots,511`$, saves surviving cursors in an arena, and sweeps successively higher slabs. The implementation may skip empty slabs using the minimum outstanding cell index.

### 3.2. Algorithmic Impact

The ideal harmonic schedule has expected hit count

```math
1+\sum_{k=1}^{m-1}\frac{2}{k+2}=O(\log m)
```

per key for an $`m`$-cell prefix. The resulting ingestion complexity is $`O(N\log m)`$ in the variable-prefix model and $`O(N)`$ for fixed configured prefix capacity. Each individual jump has bounded word-arithmetic cost. The fixed-point sampler avoids implementation differences between floating-point transcendental functions.

A 512-cell tile occupies 8–40 KiB over the supported 16–80-byte RAM strides. The deferred-cursor arena occupies $`64\cdot128=8192`$ bytes. Multiple workers construct private sketches and merge them homomorphically without a shared priority queue.

**Table 2:** Certified `ocelot_stream_*` results at $`N=10^6`$,
$`d=1000`$, uniform differences, AES-round PRF. Times are independent
medians of five repetitions in milliseconds [3].

| Profile | Key B | Threads | B/diff | Sender | Local build | Decode |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| `PAIR3_20B` | 8 | 1 | 13.14 | 16.96 | 16.93 | 0.25 |
| `PAIR3_21B` | 8 | 1 | 13.77 | 16.89 | 16.84 | 0.24 |
| `PAIR3_21B` | 8 | 8 | 13.77 | 2.33 | 18.40 | 0.27 |
| `SINGLETON_13B`+$`S_3`$ | 8 | 1 | 18.86 | 18.46 | 18.31 | 0.20 |
| `KEY256_PAIR3` | 32 | 1 | 44.84 | 30.00 | 30.24 | 0.34 |
| `KEY256_PAIR3` | 32 | 8 | 44.84 | 4.09 | 32.43 | 0.36 |

The certified measurements use an AMD Ryzen Threadripper 9980X, GCC 13.3, release optimization, PGO disabled, and pinned CPU cores. The eight-thread shootout entries parallelize sender ingestion while keeping receiver ingestion single-threaded. The streaming benchmark dataset records fresh pinned certification run `ocelot_9980x_344f4348` at revision `4018a7f6` across 343 validated `OCELOT01` JSONL records (215 fresh Ocelot records spliced with 128 immutable pinned competitor records over identical SHA-256-verified workloads), with 100% exact verification across all 343 records and zero hot-path heap allocations across all 215 Ocelot records [3].

The million-key streaming adapter starts with 2,048 configured cells. The narrow PAIR3 storage therefore occupies $`2048\cdot32=65536`$ bytes for the cell array. This is one component of the workspace. The archived process peak resident-set measurements include the workload and benchmark infrastructure.

### 3.3. Downstream Application(s)

A blockchain peer can scan its million-entry transaction-ID set, construct a sketch, and stream a prefix without first negotiating the mempool difference size. A distributed database can maintain comparable per-shard sketches and merge worker contributions during anti-entropy scans. Integer cursor reproducibility permits independently compiled peers to regenerate the same incidence graph.

### 3.4. Proved Theorems and Machine-Checked Formalizations

The `Sampler.lean` audit includes five primary results and one supplemental result [4].

**Theorem 3.1 (Survival telescoping and universal cell zero).** For the ideal schedule above and $`s\ge0`$,

```math
\prod_{k=i+1}^{i+s}(1-\rho(k))
 =\frac{F(i)}{F(i+s)}
 =\frac{(i+1)(i+2)}{(i+s+1)(i+s+2)} \tag{6}
```

where the final equality specializes to the harmonic schedule. Every initial cursor contributes to cell zero. Consequently,

```math
C_0^{\rm xor}=\bigoplus_{x\in\Delta}\widetilde x_0,\qquad
 C_0^{\rm count}=\left\lvert A\right\rvert-\left\lvert B\right\rvert
```

in the exact signed-count model, with the corresponding congruence for packed counts.

*Proof.* Each non-hit factor is $`F(k-1)/F(k)`$, and all intermediate denominators cancel. Each cursor starts at index zero. Common keys cancel under XOR and signed subtraction. ∎

`sampler_monotone_telescopes`

The formal statement gives the cross-multiplied general product identity on natural numbers.

`sampler_nonhit_telescopes`

The harmonic specialization establishes the corresponding exact numerator-denominator identity.

`sampler_cell_zero_universal`

The initial index equals zero, and folding every signed item at that index yields the universal summary.

**Theorem 3.2 (Integer bracket and range).** For strictly increasing $`F`$, positive $`W`$, and a numerator $`N'`$ satisfying $`WF(i+1)\le N'`$, any two solutions to $`WF(j)\le N' \lt WF(j+1)`$ coincide and satisfy $`j\ge i+1`$. For the harmonic implementation, equation (2) gives the equivalent shifted bracket

```math
WF(j-1)\le N_i<WF(j).
```

If $`0 \lt W\le2^{64}`$, $`N_i \lt WM`$, and $`j(j+1)\le\left\lfloor N_i/W\right\rfloor`$, then

```math
M<2^{64},\quad WM<2^{128},\quad
 \left\lfloor N_i/W\right\rfloor<M,\quad j\le2^{32}-2.
```

*Proof.* Strict increase makes adjacent half-open brackets disjoint. The lower bound on $`N'`$ rules out earlier brackets. For the implementation, $`s^2\le q \lt (s+1)^2`$ leaves only $`s`$ and $`s-1`$ as possible solutions. The product $`M=(2^{32}-1)2^{32}`$ lies below $`2^{64}`$. A candidate $`j\ge2^{32}-1`$ would have $`j(j+1)\ge M`$. ∎

`sampler_isqrt_step_monotone`

This is the abstract uniqueness and progress statement for valid adjacent brackets.

`sampler_step_no_overflow`

This proves the explicit product, quotient, and sentinel bounds.

`q24_step_progress_and_monotone`

The supplemental theorem establishes forward progress below the maximum cell, monotonicity in the supplied quantized inverse, and an upper bound by the exhaustion sentinel. The formal statement takes the quantized inverse as input. Statistical approximation of the continuous distribution is a separate question.

### 3.5. Broad Parametric and Hardware Generalizations

A schedule may use any strictly increasing positive denominator sequence supporting an efficient inverse bracket. Polynomial, piecewise-dyadic, and other cumulative schedules permit different density profiles. The cursor width, fixed-point precision, mantissa resolution, and tile size can vary with the negotiated wire version.

Scalar implementations can use count-leading-zero instructions and widened integer products. SIMD implementations can employ lane compaction, gathers, and private partial sketches. GPU implementations can group cursors by destination slab. FPGA, ASIC, and SmartNIC implementations can use independently advancing cursor pipelines, banked accumulators, and fixed read-only tables. The interoperability requirement is equality of the complete integer transition function, including exhaustion behavior.

## 4. [INV-O2] PAIR3 Artin–Schreier Peeling, Odd Modular Tags, Deterministic BCH Escape, and Atomic Verification

### 4.1. The Innovation

The `ocelot_stream_*` degree-two cell stores a linear and a cubic power sum over

```math
K=\mathbb{F}_{2}[T]/(T^{64}+T^4+T^3+T+1). \tag{7}
```

The low polynomial word is `0x1B`. For two remaining field elements $`a,b`$, define

```math
s_1=a\oplus b,\qquad s_3=a^3\oplus b^3.
```

When $`s_1\ne0`$, compute

```math
h=1\oplus s_3s_1^{-3},\qquad
 u^2\oplus u=h,\qquad
 \{a,b\}=\{s_1u,s_1(u\oplus1)\}. \tag{8}
```

This reduces degree-two recovery to an inversion, field products, one trace test, and a fixed binary linear map.

**Carryless multiplication and reduction.** For a 128-bit polynomial $`C=L+T^{64}H`$, let $`R=T^4+T^3+T+1`$ and write $`HR=Q_0+T^{64}Q_1`$, where $`\deg Q_1\le3`$. Then

```math
\operatorname{red}(C)=L\oplus Q_0\oplus Q_1R. \tag{9}
```

The low part of $`HR`$ is obtained by XORing $`H`$, $`H\ll1`$, $`H\ll3`$, and $`H\ll4`$, with word truncation. The correction indexed by $`H\gg60`$ is the following 16-entry hexadecimal table [2, Ch. 2].

```math
\begin{array}{rrrrrrrr}
00&1B&2D&36&5A&41&77&6C\\
AF&B4&82&99&F5&EE&D8&C3
\end{array}
```

Here the hexadecimal letters denote digits. The production scalar table `kGf64RedTopNib[16]` uses 16-bit entries. The AVX-512 eight-lane product kernel issues two `VPCLMULQDQ` operations for the even and odd lane products, unpacks their halves, and implements the fold with shifts, XORs, and a byte shuffle. A $`64`$-by-$`64`$ polynomial product has degree at most 126, permitting a reduced shuffle table on that path.

Scalar squaring spreads the bits of input bytes using 256 16-bit entries. The scalar Itoh–Tsujii addition chain for the exponents $`2^j-1`$ uses

```math
j=1,2,3,6,7,14,15,30,31,62,63.
```

One final square gives exponent $`2^{64}-2`$. The chain uses ten multiplications and 63 squarings. The vectorized inversion strategy uses an eight-multiplication chain and grouped Frobenius operations. The decoder batches up to 24 candidate pair cells, or 48 candidate keys, with Montgomery inversion.

**A 512-byte Artin–Schreier solver.** The trace test is especially simple in the chosen polynomial basis.

```math
\operatorname{Tr}(h)=\bigoplus_{j=0}^{63}h^{2^j}=h_{63}\oplus h_{61}. \tag{10}
```

The mask is `0xA000000000000000`. For trace-zero $`h`$, the solution with bit zero cleared is $`H_{\mathrm{AS}} h`$.

The complete production table can be generated without listing 64 large constants. For each polynomial-basis vector $`e_i=T^i`$, solve the following binary linear system for $`v_i`$.

```math
v_i^2+v_i=e_i+\operatorname{Tr}(e_i)e_{63},\qquad (v_i)_0=0. \tag{11}
```

Using equation (7), form the matrix whose column $`j`$ is $`e_j^2+e_j`$. Restrict its domain to inputs with bit zero clear and solve for the right-hand sides in (11). The resulting columns reproduce the stored `kArtinSchreierH[64]` array. In particular,

```math
v_0=\mathtt{0x19C9369F278ADC02},\quad
 v_{61}=\mathtt{0xC041E55948FBFDCE},\quad v_{63}=0.
```

The solver XORs the columns selected by the set bits of $`h`$. The GFNI implementation expresses this map as byte-sized binary affine tiles. The AVX-512 implementation uses eight `VGF2P8AFFINEQB` operations for eight solves [2, 4].

**Direction and purity.** For an item digest with high word $`h_{\rm hi}`$, use the odd tag

```math
t(x)=\bigl((h_{\rm hi}\gg32)\mathbin{\vert}1\bigr)\bmod2^\tau,
 \qquad \tau\in\{24,32\}.
```

Each cell contains the modular signed tag sum and the signed count. A singleton candidate must have the appropriate count, matching tag, valid key representation, and a regenerated cursor that visits the source cell. A pair candidate has count in $`\{-2,0,2\}`$ and nonzero $`s_1`$. Its two reconstructed keys must both pass cursor membership and tag checks. Local membership can determine direction. In its absence, the decoder tests the two mixed-sign orientations and defers an ambiguous pair.

For multiword keys, write the low word as $`x_0`$ and the remaining words as $`x_\ell`$. Apply the reversible transformation

```math
\widetilde x_0=x_0\oplus F_{\rm mix}(x_1,\ldots,x_{w-1}).
```

For each higher word retain $`\Delta_\ell=\bigoplus x_\ell`$ and $`M_\ell=\bigoplus\widetilde x_0x_\ell`$. For distinct recovered low words $`a,b`$, the two higher words are

```math
a_\ell=(M_\ell\oplus b\Delta_\ell)(a\oplus b)^{-1},
 \qquad b_\ell=a_\ell\oplus\Delta_\ell. \tag{12}
```

Unwhitening completes reconstruction.

**Deterministic Packet-0 recovery.** The optional narrow-key PinSketch contains $`S_1,S_3,\ldots,S_{63}`$, each eight bytes, where $`S_j=\bigoplus_{x\in A}x^j`$. The receiver subtracts its own syndromes and reconstructs $`S_{2j}=S_j^2`$. It first checks small-degree Newton identities. For $`u=S_1`$, $`v=S_3`$, and $`w=u^3`$, the singleton test includes $`v=w`$ and $`S_5=u^5`$. The two-root test includes $`v\ne w`$ and

```math
uS_5=(v\oplus w)^2\oplus wv.
```

The solver recomputes the complete syndrome block before accepting either shortcut.

The general solver performs inversion-free Berlekamp–Massey over 64 syndrome positions and normalizes once. It checks splitting using $`X^{2^{64}}\equiv X\bmod\Lambda(X)`$ and factors deterministically using trace-polynomial GCDs, with the first eight trace polynomials accumulated in a batch and the remaining basis directions available as fallback. This requires no random factor-selection procedure. The positive power sums omit the zero key, which is recovered through the residual count, membership, and verification machinery.

The capacity is 32 nonzero keys, with a possible additional zero key subject to configured output capacity. The stateless Packet-0 orientation procedure uses parity propagation, binary row reduction, and bounded meet-in-the-middle search. Its published limits are eight unfixed positive-cell variables and 16 unfixed cell-zero-only items [2, Ch. 3].

A separate singleton escape uses the residual cell zero and one global $`S_3`$ extension. When two keys remain, equation (8) solves them. Wide singleton profiles include the necessary higher-word cross-products in this extension.

**Verify-then-commit.** Define the `ocelot_stream_*` global accumulator by

```math
G_{\mathrm{vtc}}(A)=\sum_{x\in A}H_{\rm vtc}(x)\pmod{2^{128}}. \tag{13}
```

Digest contributions use an independent verification domain. The decoder maintains tentative outputs internally. The functions `check_vtc_barrier_no_commit` and `try_vtc_and_commit` enforce the following sequence.

1. Require the anchor and received cells.
2. Require every received residual cell to be zero, including its XOR words, modular tag and count.
3. Require the optional global cubic and cross-product residuals to vanish.
4. Require every enabled Packet-0 syndrome residual to vanish.
5. Require both words of the wrapping 128-bit residual to vanish.
6. If configured, compare the reconstructed 256-bit whole-set commitment against the supplied remote commitment.

Only after successful checks does the decoder populate its final directional output and mark reconciliation complete. The two-flight `ocelot_sync_*` verifier additionally incorporates sender cardinality and a dependent 32-bit guard, described in Section 5.

### 4.2. Algorithmic Impact

The following table specifies the `ocelot_stream_*` per-cell layouts. Payload words are serialized little-endian, followed by the indicated tag and count. RAM padding is excluded from the wire.

**Table 3:** Production `ocelot_stream_*` coded-cell layouts [1, 2].

| Profile | Key bytes | Wire bytes | RAM bytes | Tag / count bits |
| :--- | :--- | :--- | :--- | :--- |
| `PAIR3_21B` | 4,8 | 21 | 32 | 32 / 8 |
| `PAIR3_20B` | 4,8 | 20 | 32 | 24 / 8 |
| `PAIR3_24B` | 4,8 | 24 | 32 | 32 / 32 |
| `SINGLETON_13B` | 4,8 | 13 | 16 | 32 / 8 |
| `SINGLETON_16B` | 4,8 | 16 | 16 | 32 / 32 |
| `KEY128_24B` | 16 | 24 | 32 | 32 / 32 |
| `KEY128_PAIR3` | 16 | 37 | 48 | 32 / 8 |
| `KEY256_40B` | 32 | 40 | 48 | 32 / 32 |
| `KEY256_PAIR3` | 32 | 69 | 80 | 32 / 8 |

The `OCL1` anchor is 48 bytes. Offsets $`0,4,5,6,7,8,12,16,32`$ contain the four-byte magic, major and minor version bytes, profile, flags, 32-bit starting cell, 32-bit cell count, 16-byte session identifier, and 16-byte verification sum. The start index is zero. The optional 256-byte PinSketch follows the header. The optional singleton extension then occupies 8, 16, or 32 bytes according to key width. Packed cells follow these blocks.

The 16-byte `OCLC` continuation contains magic at offset 0, profile and flags at 4 and 5, a 16-bit cell count at 6, the low 32 session-identifier bits at 8, and a 32-bit starting index at 12. The optional PinSketch and 16 cells of `PAIR3_21B` give $`48+256+16\cdot21=640`$ bytes.

For the 20-byte production measurement in Table 2, 624 cells arrive in 39 groups of 16. The exact accounting is

```math
48+624\cdot20+38\cdot16=13136\ \mathrm{B}
```

from sender to receiver, plus an eight-byte stop acknowledgement. The total is 13,144 bytes. Replacing 20 by 21 gives 13,768 bytes. The 32-byte-key AES measurement uses 640 cells in 40 groups of 16 and gives $`48+640\cdot69+39\cdot16+8=44840`$ bytes (656 cells, $`45,960`$ bytes, under SipHash).

The archived Go streaming rateless IBLT comparison on the narrow workload reports 33.42 B/difference. The fixed-capacity Minisketch oracle comparison reports 8.00 B/difference. These represent different sizing policies [3].

Under independent uniform odd tags, a mixed pair has ambiguous tag orientation with probability $`2^{-30}`$ for 32-bit tags and $`2^{-22}`$ for 24-bit tags. For independently uniform `ocelot_stream_*` verification digests, a fixed nonzero signed discrepancy containing an odd coefficient has collision probability $`2^{-128}`$. A discrepancy containing exclusively coefficients $`\pm2`$ has probability $`2^{-127}`$. These are conditional checksum bounds. The repository reports zero silent false reconciliations in one million adversarial fuzz trials [2]. An observed zero count does not establish an unconditional zero-error theorem.

### 4.3. Downstream Application(s)

Degree-two peeling is suitable for transaction announcements, blockchain mempools, replica operation identifiers, and CRDT anti-entropy exchanges where a single streaming flight is desirable. A stateful peer can orient recovered identifiers by membership. A constrained peer can use the count and tag equations and request additional cells when orientation remains ambiguous.

The verification barrier permits callers to distinguish a completed difference from a tentative calculation. In an authenticated transport, a secret channel exporter can bind the sketch session to the channel. Public session identifiers and unkeyed whole-set commitments alone provide no authenticated-peer guarantee.

### 4.4. Proved Theorems and Machine-Checked Formalizations

The following statements identify the relevant declarations in four algebraic modules and the summary module. Together with the sampler module and the three rateless two-plane sync modules, they form the active 34-theorem `OcelotBounds` audit (while archived revision `42faa370` additionally audits the five two-flight theorems in `V2SlpbSrIrs.lean`) [4].

**Theorem 4.1 (Binary field and canonical quadratic solution).** The polynomial in (7) is irreducible. Reduction (9) agrees with polynomial remainder for every 128-bit input. The trace is given by (10), and $`u^2+u=h`$ is soluble exactly when $`\operatorname{Tr}(h)=0`$. Its kernel is $`\{0,1\}`$, and $`H_{\mathrm{AS}} h`$ gives the solution with low bit zero.

*Proof.* The formal development establishes multiplication, squaring, Frobenius identities, and inversion for nonzero field elements. A nontrivial factorization of the degree-64 modulus would give a nonzero product equal to zero in the quotient, contradicting inversion. The trace and the Artin–Schreier map are binary linear. The basis identities underlying the trace mask and stored inverse extend to every input by linearity. The nonzero kernel element is 1. ∎

The six audited declarations in `Gf64Poly0x1B.lean` are

- `irreducible_x64_x4_x3_x_1`, excluding nontrivial 64-bit polynomial factors of the specified modulus.
- `gf64_0x1b_clmul_reduction_exact`, proving reduction, multiplication, and squaring equivalence.
- `gf64_0x1b_frobenius_linear`, establishing both $`(a+b)^2=a^2+b^2`$ and $`(ab)^2=a^2b^2`$.
- `gf64_0x1b_trace_eq_bit63_xor_bit61`, establishing the exact trace mask.
- `gf64_0x1b_artin_schreier_right_inverse`, certifying solvability, the pinned inverse and kernel.
- `gf64_0x1b_field_mul_inv`, proving $`a\,\operatorname{inv}(a)=1`$ for $`a\ne0`$.

**Theorem 4.2 (Unique degree-two recovery).** For $`a,b\in K`$,

```math
a\ne b\iff s_1\ne0,\qquad
 s_3+s_1^3=s_1ab=s_1a^2+s_1^2a.
```

For distinct $`a,b`$, equation (8) recovers their unordered pair uniquely, including a pair containing zero.

*Proof.* Expand $`(a+b)^3`$ in characteristic two. Dividing the resulting identity by $`s_1^3`$ gives the Artin–Schreier equation with $`u=a/s_1`$. Its two solutions differ by one. Multiplication by $`s_1`$ gives precisely $`a`$ and $`b`$. Equation (12) follows by eliminating one higher limb from its two linear equations. ∎

The five audited declarations in `BchPairCell.lean` are

- `bch_cubic_identity_and_nonzero_sum`.
- `bch_artin_schreier_unique_pair`.
- `additive_checksum_breaks_swap_symmetry`, proving $`t_a-t_b\ne t_b-t_a`$ exactly when $`2(t_a-t_b)\ne0`$ in $`\mathbb{Z}/2^{32}\mathbb{Z}`$.
- `vtc128_breaks_f2_kernel`, proving the existence of four distinct values, concretely $`4,7,9,10`$, with zero XOR and nonzero wrapping sum for all 16 independent sign assignments.
- `multi_limb_whitened_linear_recovery`, proving whitening involutivity and the two-limb separation identity.

The modular orientation ambiguity occurs exactly when $`t_a-t_b\in\{0,2^{\tau-1}\}`$ modulo $`2^\tau`$. There are $`2^{\tau-1}`$ equally likely even differences under the odd-tag model, giving probability $`2^{2-\tau}`$. The four-value witness establishes a separation between two aggregation operations. It supplies no general collision-free property for modular addition.

**Theorem 4.3 (BCH identities).** Let $`R`$ be a finite set of nonzero difference roots and $`C(Z)=\prod_{r\in R}(1+rZ)=\sum_{j=0}^{d'}C_j Z^j`$, where $`d'=\left\lvert R\right\rvert`$. Then

```math
C(z^{-1})=0\iff z\in R,\qquad z\ne0,
```

and, for all $`s\ge0`$,

```math
\bigoplus_{j=0}^{d'}C_jS_{s+1+d'-j}(R)=0. \tag{14}
```

The even syndromes are squares of their half-index syndromes.

*Proof.* For each $`r\in R`$, substitute $`r^{-1}`$ into $`C`$, multiply by $`r^{s+1+d'}`$, and sum. Frobenius linearity gives the even-syndrome identity. Common input elements cancel independently in every characteristic-two syndrome. ∎

The four primary declarations and supplemental declaration in `PinSketch.lean` are

- `pinsketch_odd_sum_cancel_and_even_square`.
- `pinsketch_distinct_roots_unique`.
- `pinsketch_bch_key_equation`.
- `pinsketch_zero_key_and_cell0_crosscheck`, proving invisibility of zero to positive power sums and the identity $`D(0)=\sum_xD(x)-\sum_{x\ne0}D(x)`$ once nonzero signed multiplicities are recovered.
- `cnt8_signed_unit_injective`, proving that reduction to eight bits is injective on $`\{-1,0,1\}`$.

**Theorem 4.4 (Residual invariant and conditional commitment).** Let $`S`$ be the projected algebraic sketch, $`D`$ the true signed difference, and $`C`$ the candidate signed difference over the modeled universe $`U`$. Subtraction of each correctly oriented residual item preserves the invariant $`R=S(D-C)`$ and decreases residual support by one. Peeling two distinct correctly oriented residual items with their exact nonzero residual multiplicities preserves $`R=S(D-C)`$ and decreases residual support by two. If $`C=D`$ on $`U`$, the residual sketch vanishes. Conversely, a vanishing residual implies $`C=D`$ under

```math
\operatorname{Sep}_H(D,C):
 \quad
 \bigl(\exists x\in U,\ D(x)\ne C(x)\bigr)
 \Longrightarrow S(D-C)\ne0.
```

An accepted well-formed transcript is exact or exhibits a nonzero signed discrepancy whose wrapping 128-bit verification sum is zero.

*Proof.* The sketch components are homomorphisms from signed item weights into their respective additive groups. Subtracting a candidate column therefore subtracts its signed delta function. Correct multiplicities remove exactly their support positions. The reverse implication follows by contradiction using $`\operatorname{Sep}_H`$. Disjoint candidate lists turn equality of signed weights into exact directional membership. ∎

The four `Peeling.lean` declarations are `sketch_difference_cancel`, `peel_singleton_preserves_residual`, `peel_pair_preserves_residual`, and `zero_residual_complete`. The primary `Summary.lean` declaration is `decoder_commit_exact_or_collision`. Its supplemental declaration is `candDiffWeight_eq_iff_exact_sets`.

### 4.5. Broad Parametric and Hardware Generalizations

For $`\mathbb{F}_{2^w}`$, a suitable irreducible modulus and basis determine a corresponding trace vector and a binary right inverse on the trace-zero subspace. The canonical solution can be selected with any linear functional taking value one on the kernel generator. Multiword keys can use different locator widths and additional bilinear moments, subject to the required nonzero determinant.

Possible implementations include bit-sliced scalar arithmetic, carryless multiplication, GFNI panels, ARM polynomial multiplication, GPU batches, and pipelined FPGA or ASIC XOR networks. A SmartNIC can maintain the sketch and verification sum while transferring only committed differences to host memory. Stateful and stateless decoders may share the same payload algebra while using different directional checks.

## 5. [INV-O3] SLPB-8 Banded Ribbon Sketches, Subspace-MUSIC, and Hybrid Self-Reciprocal RS and Cantor-LCH Encoding

### 5.1. The Innovation

The archived Short-Label Pooled-Band two-flight profile from Ocelot revision `42faa370`, `OCELOT_SYNC_PROFILE_SLPB8` (`0x03`), accepts 8-byte keys. It combines a short-label locator sketch, a pooled binary payload band, extension-field heavy rows, folded cubic syndromes, a PinSketch-24 residual mechanism, and modular orientation [1, 2]. (In the subsequent unified runtime, `ocelot_sync_*` supersedes these two-flight profiles with the one-way rateless two-plane `OCSY` 1.0 engine of Sections 7–9, while `42faa370` preserves the complete two-flight reference embodiment disclosed here.)

**Key decomposition.** Apply the four-round AES-Feistel permutation $`y=\pi_K(x)`$. In small mode, define

```math
L_{16}=y\gg48,\quad u=L_{16}\gg8,\quad
 z=L_{16}\bmod256,\quad x_p=y\bmod2^{48}.
```

The large tier additionally takes $`g=(y\gg44)\bmod 16`$, $`e=g\gg1`$, $`\eta=g\bmod 2`$, and $`L_{17}=2L_{16}+\eta`$. It uses 16 short-label groups, eight pooled payload groups, and 44-bit residual payloads embedded in $`\mathbb{F}_{2^{48}}`$.

Each of the 256 short-label buckets accumulates parity and odd power sums

```math
c_{u,j}=\bigoplus_{z\in\Delta_u}z^{2j+1}
```

in the AES field $`\mathbb{F}_{256}`$ with modulus $`X^8+X^4+X^3+X+1`$, encoded by `0x11B`. The primitive element used by the tables is `0x03`. A layer compresses its 256 bucket symbols into $`m`$ check bytes. The decoder predicts subsequent moments from already solved buckets, subtracts their predicted sketch, treats unsolved buckets as known erasures, and identifies inconsistent predictions. It retries a bucket root solve at matching parity and verifies the resulting roots against all recovered layers.

**Small-width self-reciprocal RS.** For small sketch widths, Stage 1 replaces general polynomial evaluation with systematic division by a centered self-reciprocal Reed–Solomon generator and retimed 128-byte plane updates [1]. For $`m=1`$, transmit the XOR of the 256 symbols. For $`2\le m\le32`$, let $`r=m-1`$ and define

```math
b_r=
 \begin{cases}
 (255-\left\lfloor r/2\right\rfloor)\bmod255,&r\text{ odd},\\
 128-r/2,&r\text{ even}.
 \end{cases}
```

With $`\alpha=\mathtt{0x03}`$, use the generator

```math
g_r(Z)=\prod_{j=0}^{r-1}
 \left(Z+\alpha^{(b_r+j)\bmod255}\right). \tag{15}
```

For a layer $`c_0,\ldots,c_{255}`$, form $`C(Z)=\sum_{u=0}^{254}c_uZ^u`$. The scalar small-width encoder emits

```math
C(\alpha^{(b_r+r)\bmod255})+c_{255}
 \quad\text{and the $r$ coefficients of}\quad
 C(Z)\bmod g_r(Z).
```

The encoder evaluates the first expression by descending Horner updates while maintaining the remainder register. For each feedback symbol, symmetric generator coefficients share one product.

**Cantor-basis wide layers.** For $`33\le m\le255`$, the normal hybrid layer path uses a pruned transposed additive FFT derived from the Lin–Chung–Han polynomial basis [34]. The implementation fixes the following Cantor basis, in hexadecimal.

```math
(\beta_0,\ldots,\beta_7)=
 (\mathtt{01},\mathtt{BC},\mathtt{5C},\mathtt{0C},
  \mathtt{AE},\mathtt{5A},\mathtt{0E},\mathtt{84}).
```

It satisfies $`\beta_0=1`$ and $`\beta_k^2+\beta_k=\beta_{k-1}`$ for $`k\ge1`$. Define

```math
p(u)=\sum_{i=0}^7u_i\beta_i,\quad
 W_0(X)=X,\quad W_{k+1}(X)=W_k(X)^2+W_k(X).
```

Writing $`r=\sum r_k2^k`$, set $`\widetilde W_r(X)=\prod_{k:r_k=1}W_k(X)`$. The transform supplies the first $`m`$ coordinates

```math
T_r=\sum_{u=0}^{255}c_u\widetilde W_r(p(u)).
```

The butterfly maps a pair $`(a,b)`$ to $`(a+b,b+w(a+b))`$ with the corresponding skew coefficient $`w`$. The upper stages can be pruned at the 64- and 128-coordinate boundaries. At $`m=256`$, the layer representation is the untransformed bucket array.

**Factored Frobenius bridge.** The monomial syndromes needed by the locator-assisted decoder are $`\mathrm{Syn}_r=\sum_uc_up(u)^r`$. Write $`W_k(X)=\sum_{j=0}^kc_{k,j}X^{2^j}`$. For the specified basis,

```math
c_{k,j}=\binom{k}{j}\bmod2,\qquad c_{k,k}=1.
```

The bridge stores an $`8\times8`$ byte coefficient array and eight inverse diagonals. Its physical size is exactly $`64+8=72`$ bytes.

Initialize $`S=T`$. For $`k=0,\ldots,7`$, let $`h=2^k`$ and process blocks of length $`2h`$ in increasing order. For increasing $`j \lt h`$ whose destination is in the received prefix, update

```math
S_{a+h+j}\leftarrow c_{k,k}^{-1}
 \left(S_{a+h+j}+
 \sum_{t=0}^{k-1}c_{k,t}S_{a+j+2^t}\right). \tag{16}
```

All source positions have lower indices than their destination. The ascending traversal therefore uses previously converted values. The transform choice follows from $`m`$, requiring no additional per-layer selector.

**Banded payload and Subspace-MUSIC.** For the small tier, a short label $`L`$ selects $`s=L\bmod996`$ and $`q=\left\lfloor L/996\right\rfloor`$. A deterministic, 11-tap stencil from row $`q`$ of the read-only stencil table selects cyclic payload rows. Offset zero is present, nine subsequent offsets lie in successive nine-position intervals, and the final offset lies in $`82,\ldots,95`$. The stencil generator uses the initial word `0x7825050CAFEBABE` and the SplitMix64 transition with increment `0x9E3779B97F4A7C15`. For each of 108 stencil indices, the nine offsets have the form

```math
1+9k+(\operatorname{next}()\bmod9),\quad 0\le k<9,
```

followed by $`82+(\operatorname{next}()\bmod14)`$ and a four-bit rotation value. The full table occupies 1,344 bytes.

Each key also contributes to 18 dense rows over $`\mathbb{F}_{4}=\mathbb{F}_{2}[\omega]/(\omega^2+\omega+1)`$, treating the payload as 24 or 22 two-bit field coordinates. In the small tier the 18 coefficients are read consecutively from the low two-bit groups of

```math
\operatorname{mix64}\bigl(s_{\rm final}+
 \mathtt{0x9E3779B97F4A7C15}(L+1)\bigr),
```

with wrapping arithmetic and $`s_{\rm final}`$ the stencil generator's final state.

The decoder first solves the visible odd-multiplicity labels. Let $`A_o`$ be their coefficient matrix and let $`Y`$ contain the received payload coordinates. For hidden columns $`A_h`$ and payload rows $`X_h`$,

```math
Y=A_oX_o+A_hX_h. \tag{17}
```

Construct left-nullspace rows $`W`$ of $`[A_o,Y]`$ and scan candidate short-label columns $`a_L`$ for $`Wa_L=0`$. This is the subspace identification step. It exploits multiple payload coordinates observing the same unknown support.

The implementation requires at least four orthogonal rows for this scan, uses up to four scan rows, bounds the candidate set at 64, and checks the rank and consistency of the augmented solve. It retains at most 32 nonzero hidden payload columns. The search domain contains 65,536 small labels or 131,072 eighth-local labels.

**Cubic disambiguation.** For the corresponding short-label integer $`\ell`$, define $`\lambda=\ell+1`$ and collect

```math
C_j=\bigoplus x_p^3\lambda^j,\qquad 0\le j<n_{\rm cube},
```

over $`\mathbb{F}_{2^{48}}`$ with low polynomial word `0x2D`. Known hidden positions are erasures. Unknown higher-multiplicity errors consume two syndrome positions each. The locator-assisted budget is $`2e+n_{\rm hid}\le n_{\rm cube}\le24`$. After cubic recovery, degree-two splitting uses the Artin–Schreier identity. A residual PinSketch-24 over the complete transformed 64-bit keys can resolve remaining small differences.

**Orientation and two-flight verification.** Three families of modulo-four counters support directional recovery. The small serialization packs the high bit of each of $`3\cdot436`$ counters plus 32 dense counter bits into 168 bytes. The large mode adds nine fine counter high bits per coarse bin, giving 1,639 bytes.

For full-key verification, `ocelot_sync_*` accumulates the signed cardinality, an odd-forced wrapping 128-bit contribution $`(h_{\rm lo},h_{\rm hi})`$, and an odd 32-bit guard. The narrow guard is

```math
g_{32}=\operatorname{lo}_{32}
 \bigl((h_{\rm lo}\oplus(h_{\rm hi}\gg32))\mathbin{\vert}1\bigr).
```

The wide guard is

```math
g_{32}=\operatorname{lo}_{32}\left(
 \left(((h_{\rm lo}C)\bmod2^{64})\gg32\right)
 \oplus h_{\rm hi}\right)\mathbin{\vert}1,\quad
 C=\mathtt{0x9E3779B97F4A7C15}.
```

The primary low word is odd-forced before these operations. The additional guard is derived from the same contribution. Consequently its width cannot be added independently to the primary checksum strength.

### 5.2. Algorithmic Impact

The 18 small-tier 1K layer widths are

```math
(256,256,256,174,110,68,40,23,14,8,5,3,2,2,1,1,1,1).
```

Layer zero omits a byte recoverable from the corresponding bits of the global first syndrome. The 1K stage therefore occupies 1,220 bytes. The XOR of all binary band rows equals the XOR of payloads because the stencil has odd weight. The final small-tier band row can consequently be recovered from the unshifted low 48 bits of the global first syndrome and all other band rows.

The exact 1K byte formulas are

```math
\begin{align}
B_{\rm probe}&=48+192+168+32+1220=1660, \tag{18} \\
B_{\rm one}(R,n_c)&=1660+6\bigl((R-1)+18+n_c\bigr). \tag{19}
\end{align}
```

Thus $`(R,n_c)=(996,20)`$ gives 7,858 bytes, or 7.89 B/difference when the actual difference is 996. The choice $`(996,24)`$ gives 7,882 bytes.

The 10K layer vector is

```math
(256,256,256,164,96,56,32,18,10,6,4,3,2,2,1,1).
```

With $`S_{10}`$ its sum, the specified large-tier one-flight size is

```math
48+192+1639+512+16S_{10}
 +8\left(\left\lceil \frac{44(R_e+18)}8\right\rceil+6n_c\right).
```

For $`R_e=420`$ and $`n_c=20`$ this yields 41,231 bytes.

**Table 4:** Production SLPB-8 automatic one-flight planner.
The selection variable is configured `max_diff`
[1, 2].

| Configured range | Band parameter | Cubic rows | Frame bytes |
| :--- | :--- | :--- | :--- |
| 0 | 0 | 0 | 48 |
| 1–24 | 0 | 0 | 408 |
| 25–64 | 84 | 6 | 1,175 |
| 65–256 | 316 | 12 | 2,927 |
| 257–996 | 996 | 20 | 7,858 |
| 997–2,500 | 420 per eighth | 20 per eighth | 41,231 |

The small-regime self-reciprocal coefficient cache has 110 populated half-coefficient bytes across 20 cached widths. The ideal sum across $`r=1,\ldots,31`$ is 240 bytes. The complete cache populates 790 coefficient bytes across 34 widths inside an 896-byte coefficient array. Including offsets, exponent metadata, the usage counter and alignment, its physical size is 1,984 bytes.

Under the independently uniform odd-contribution model for a cardinality-balanced incorrect candidate, the primary verification sum collides with probability $`2^{-127}`$ when the discrepancy contains an odd coefficient and $`2^{-126}`$ for discrepancies consisting exclusively of coefficients $`\pm2`$. These conditional probabilities differ from the `ocelot_stream_*` model.

In addition to these exact wire formulas, `BENCHMARKS.md` at revision `42faa370` certifies end-to-end two-flight `ocelot_sync_*` execution on the 9980X: at $`N=10^6`$ and $`d=1000`$, `SLPB8` transmits $`7,946`$ bytes ($`7.95`$ B/difference) and solves in $`7.00`$ ms ($`20.2~\mu`$s at $`d=0`$, $`71.7~\mu`$s in one RTT at $`d=16`$), while across the 20,440-trial zero-oracle evaluation grid, $`20,438/20,440`$ ($`99.990\%`$) total trials and $`100\%`$ of two-flight `SLPB8` cells solve exactly [3].

### 5.3. Downstream Application(s)

Configured SLPB-8 frames support low-latency RPC synchronization when a service has a credible upper difference budget. Examples include exchanging recently modified key-value records, reconciling small CRDT operation sets, and synchronizing bounded storage shards.

The probing mode avoids requiring the exact difference count before transmission. Its first 1,660-byte frame can resolve a sufficiently small difference directly. Larger recoverable instances can request additional information within the two-flight protocol.

### 5.4. Proved Theorems and Machine-Checked Formalizations

In archived revision `42faa370`, the five declarations in `V2SlpbSrIrs.lean` were primary audited theorems covering this two-flight construction [4].

**Theorem 5.1 (Self-reciprocal generator).** For $`1\le r\le31`$, the polynomial (15) satisfies

```math
g_{r,0}=g_{r,r}=1,\qquad g_{r,k}=g_{r,r-k}.
```

The paired interior feedback coefficients require at most $`\left\lfloor r/2\right\rfloor\le15`$ distinct products per feedback step.

*Proof.* For odd degree, the selected exponents occur in inverse pairs together with exponent zero. For even degree, the two endpoint exponents sum to 255, and the same holds for each inward pair. The root set is invariant under inversion and its product is one. The reversed generator is therefore the same monic polynomial. ∎

`v2_sr_irs_palindrome_halves_muls`

The formal result constructs the concrete generator, proves the coefficient symmetry and paired-product equality, and verifies the 240-, 110-, 790-, and 1,984-byte quantities.

**Theorem 5.2 (Factored bridge).** The eight Cantor stages have invertible diagonal coefficients. The forward and inverse factored maps round-trip, and restricting the decoded vector to a prefix commutes with decoding that prefix. The formal 256-coordinate multiplication bound is 4,608.

*Proof.* The Cantor recurrence gives $`W_k(\beta_k)=1`$. The leading term of $`W_k`$ is $`X^{2^k}`$. The transform is therefore unit lower triangular. At each stage, equation (16) eliminates the lower monomials with already available entries. An ascending stage cannot read beyond its destination prefix. Summing the formal stage bounds gives $`4608 \lt 256^2`$. ∎

`v2_factored_frobenius_bridge_invertible`

The declaration verifies the literal basis, normalization, diagonal inversion, eight-stage round-trip, prefix property and 72-byte storage identity.

**Theorem 5.3 (Conditional Subspace-MUSIC identification).** In (17), suppose $`WA_o=0`$, $`WY=0`$, and the hidden payload matrix $`X_h`$ has full row rank. Then every hidden coefficient column satisfies $`Wa_i=0`$.

*Proof.* The hypotheses imply $`WA_hX_h=0`$. For any hidden position $`i`$, choose a right-selector $`u_i`$ such that $`X_hu_i=e_i`$. Multiplication gives $`WA_he_i=0`$. The isolated-column case requires only a nonzero payload coordinate. Dependent hidden payload rows need not admit these selectors. ∎

`v2_gf4_nullspace_orthogonality_soundness`

The formal statement derives projected cancellation from the per-coordinate decomposition and proves identification under its selector hypothesis. It also verifies a dependent-payload counterexample. Orthogonality is a necessary candidate test, and extraneous candidates still require a consistent full-rank joint solve.

`v2_mod4_sign_delta_recovers_orientation`

Shared contributions cancel modulo four, the two directional singletons are $`1`$ and $`3`$, and two equal signs sum to $`2\ne0`$.

`v2_oc20_slpb8_1rtt_wire_bytes_exact`

The formal statement verifies equation (19), the 1,220-byte layer sum, the 1,660-byte probe, both 996-row examples, and the specified 41,231-byte large-tier configuration.

An implementation test separately constructs 54 short-label columns forming a rank-53 matrix with 1,014 rows. This is concrete evidence that a full-rank assumption cannot be removed from the general solver [1].

### 5.5. Broad Parametric and Hardware Generalizations

The short-label width, group count, ribbon width, check-field degree, heavy-row count and local collision order can be varied. An extension field $`\mathbb{F}_{q^m}`$ can support a related subspace representation whenever the coefficient subfield and the payload coordinates are specified consistently.

The centered RS construction extends to inverse-closed evaluation sets. Additive transforms can use other normalized bases, provided the bridge coefficients and wire interpretation change together. GFNI panels, byte-shuffle multiplication, ARM polynomial arithmetic, GPU column processing, and fixed-function remainder pipelines can implement these operations. The rank assumptions apply independently of the hardware used.

## 6. [INV-O4] Indexed 46-Bit Locators, 256-Bit Whitening, Short Multiplication, and Cancelled-Pair Healing

### 6.1. The Innovation

Three additional archived two-flight profiles from Ocelot revision `42faa370` reuse the compact Stage-A machinery while changing the Stage-B payload system. Their assignments are `T3_INDEXED46` (`0x04`), `T5A_CYCLIC32` (`0x05`), and `T5C_LOOKUP32` (`0x07`).

The distinction between three similarly named mechanisms is material. The $`\mathbb{F}_{2^{48}}`$ short multiplier and $`\{0,U\}`$ pair splitter belong to the shared SLPB-8 machinery. T3 adds a PinSketch-12 cancelled-locator procedure. T5C adds a separate 96-byte extension-field anchor and a directional auxiliary band lane [1, 2].

**Common Stage-B system.** Let $`B_r`$ denote the binary incidence matrix of the cyclic ribbon, $`V`$ the matrix with entries $`V_{j,i}=\ell_i^j`$ for $`j=1,\ldots,24`$, and $`X`$ the remaining payloads. The receiver solves

```math
B_rX=Y,\qquad VX=H.
```

A binary solution has the form $`X=X_0+NZ`$, where the columns of $`N`$ span $`\ker B_r`$. The extension-field solve is

```math
(VN)Z=H-VX_0. \tag{20}
```

The normal scalar route requires nullity $`\nu\le24`$ and $`\operatorname{rank}(VN)=\nu`$. The ribbon uses 11 taps. In the range $`136\le R \lt 4000`$ the offset set consists of zero and ten distinct offsets selected from $`1,\ldots,126`$. The large configuration uses a full band of 10,800 rows with a divisor-based folding planner for the large requested capacities.

**T3 indexed locator.** Unlike SLPB-8's four-round AES-Feistel permutation $`\pi_K`$, T3 applies a separate four-round SplitMix64 Feistel permutation $`y=\psi_K(x)`$ (`v2_t3_key_to_loc46`): split a 64-bit key $`x`$ into low and high 32-bit halves $`(L,R)`$. Let $`\mu`$ denote the SplitMix64 finalizer given in Section 3, and let $`C=\mathtt{0x9E3779B97F4A7C15}`$. For $`r=0,\ldots,3`$, use

```math
k_r=\mu(k_{\rm seed}+C(r+1)),\qquad
 (L,R)\leftarrow
 \left(R,L\oplus\operatorname{hi}_{32}(\mu(R\oplus k_r))\right).
```

The resulting $`y=(R\ll32)\mathbin{\vert}L`$ is split into

```math
q=y\gg18,\qquad p=y\bmod2^{18},\qquad \ell=2q+1.
```

The 46-bit value $`q`$ occupies the following Stage-A transformed positions.

```math
\begin{aligned}
y_{\rm small}&=((q\gg30)\ll48)\mathbin{\vert}(q\bmod2^{30}),\\
 y_{\rm large}&=((q\gg26)\ll44)\mathbin{\vert}(q\bmod2^{26}).
\end{aligned}
```

The Stage-B field locator is the odd integer $`\ell`$. A local full-key table with prefix chains resolves the receiver-only keys. Their contributions are removed, leaving $`n_r`$ remote locators and 18-bit directional payloads.

With post-local-peel directional ribbon nullity $`\nu=n_r-\operatorname{rank}_{\mathbb{F}_2}(B_r)`$, if the ordinary scalar projection fails, T3 can expand the 18-bit unknowns into binary coordinates. The implemented fallback requires

```math
n_r\le1024,\quad 0<R_{\rm send}\le10800,\quad
 0<\nu\le80,\quad \operatorname{rank}_{\mathbb{F}_2}(\text{expanded system})=18\nu.
```

**T3 cancelled-pair recovery.** The sender includes the two full-key moments $`\bigoplus x`$ and $`\bigoplus x^3`$ in 16 bytes. Two distinct keys sharing $`\ell`$ cancel in the locator sketch. Their Stage-B payload difference can remain visible.

For $`m_{\rm vis}\le23`$, form $`P(Z)=\prod_{i=1}^{m_{\rm vis}}(Z+\ell_i)=\sum_jP_jZ^j`$. Given moments $`M_0,\ldots,M_{24}`$, including the zeroth moment derived from the odd-weight band, calculate

```math
Z_0=\sum_jP_jM_j,\qquad Z_1=\sum_jP_jM_{j+1}.
```

A single hidden locator $`\ell_*`$ with payload difference $`p_*`$ satisfies $`Z_0=p_*P(\ell_*)`$ and $`Z_1=\ell_*Z_0`$. A nonzero $`Z_0`$ therefore exposes $`\ell_*`$.

For larger visible sets, direct binary residual extraction applies when the hidden incidence column lies outside the visible span. For a dependent hidden incidence column, the implementation forms residual moments $`R_j`$ and visible-nullspace moments $`V_{j,i}`$. With visible nullity $`k`$, it solves the following $`12`$-row system over $`\mathbb{F}_{2^{64}}`$.

```math
\gamma_0R_{2j}+\sum_{i=0}^{k-1}\gamma_{i+1}V_{2j,i}
 =R_j^2,\qquad 1\le j\le12. \tag{21}
```

The leading solution supplies the nonzero 18-bit payload difference. Artin–Schreier recovery then supplies admissible nullspace corrections. The normalized moments must satisfy $`P_{2j}=P_j^2`$ and a consistent zeroth parity. Their 12 odd terms are passed to PinSketch-12.

The implemented span-dependent route requires 24 heavy rows, $`0 \lt R_{\rm send}\le10800`$, $`n_r\le1024`$, $`k\le11`$, and full column rank of the $`12\times(k+1)`$ system. It enumerates all $`2^k`$ cosets for $`k\le8`$. For $`9\le k\le11`$, it tests the base and individual basis toggles. Direct and visible-complement factoring cover corresponding weights at most 11. For the first 16 cosets the bounded one-visible-flip procedure probes the first $`\min(64,n_r)`$ visible locators for weight-12 boundary cases. All reconstructed candidates face the full-key moments and verification checks.

**T5A whitening.** Write a 256-bit key as $`(h_0,w_1,w_2,w_3)`$ in little-endian 64-bit words. The reversible map is

```math
(h_0,w_1,w_2,w_3)\longmapsto
 (h_0\oplus M_K(w_1,w_2,w_3),w_1,w_2,w_3). \tag{22}
```

The generic kernel applies an AES round to $`(w_1,w_2)`$ with its second-index round key and a further round with $`w_3`$ XORed into the low half of the third-index round key. The XOR of the two resulting words supplies the mask. The transformed first word feeds Stage A and the three remaining words form the 24-byte payload. This profile requires no retained local full-key index.

**T5C lookup and extension-field anchor.** T5C uses the actual leading little-endian word $`h_0`$ as its Stage-A key. The receiver can maintain an index or invoke `ocelot_sync_lookup_key_fn_t`. The callback supplies up to eight distinct keys with the requested leading word. The designated failure value is `0xFFFFFFFF`. A failed callback, mismatched prefix, or duplicate returned candidate causes `OCELOT_BAD_STATE`.

Represent the suffix by $`v=w_1+w_2U+w_3U^2`$ in

```math
K_{192}=K[U]/(U^3+U+1).
```

The defining polynomial is irreducible over $`K`$ because its roots have extension degree three over $`\mathbb{F}_2`$, and $`3`$ does not divide 64. For a raw product with coefficients $`c_0,\ldots,c_4`$, reduction returns

```math
(c_0+c_3,\quad c_1+c_3+c_4,\quad c_2+c_4).
```

The anchor comprises four consecutive 24-byte quantities

```math
S_1=\bigoplus v,\quad S_3=\bigoplus v^3,\quad
 H_1=\bigoplus h_0v,\quad H_3=\bigoplus h_0v^3. \tag{23}
```

Their offsets relative to the anchor are 0, 24, 48, and 72. For a single residual prefix, $`H_j=h_0S_j`$. A nonzero coordinate of $`S_1`$ or $`S_3`$ therefore recovers $`h_0`$ by division. All coordinates must then agree.

A 32-byte band row contains the 24-byte suffix and an additional 64-bit value $`h_0\Phi_r(v)`$. With $`g=1+(r\bmod16)`$ and nonzero session-derived $`a_1,a_2,a_3`$,

```math
\Phi_r(v)=a_1w_1+ga_2w_2+g^2a_3w_3. \tag{24}
```

The implementation derives the $`a_i`$ by applying $`\mu`$ to the session seed XORed with, respectively, `0x243F6A8885A308D3`, `0x13198A2E03707344`, and `0xA4093822299F31D0`, then forcing bit zero. A nonzero suffix vanishes under at most two of the 16 evaluation functionals.

For wide hidden-prefix extraction, a nonzero residual suffix difference defines a quotient by its binary span. Eliminating one pivot bit leaves 191 binary coordinate planes. The decoder solves the visible quotient, subtracts its auxiliary-lane contributions, and divides surviving auxiliary rows by $`\Phi_r`$ of the suffix difference. The method requires full visible ribbon column rank and an active-row rank increase upon adjoining the hidden column when this extraction route is needed.

The documented collision procedures handle up to four jointly ambiguous local buckets of at most eight keys each, and a single-prefix configuration with zero through two remote-only and zero through eight local-only keys under the stated rank and nonvanishing-anchor conditions. An even collision with both $`S_1=S_3=0`$ lies outside the anchor guarantee. A $`(2,2)`$ collision with $`S_1=0`$ and $`S_3\ne0`$ remains accessible.

**Shared short multiplication and zero-component splitting.** The Stage-A cubic engine uses

```math
K_{48}=\mathbb{F}_2[T]/(T^{48}+T^5+T^3+T^2+1).
```

For a 48-bit factor $`a`$ and an 18-bit factor $`b`$, their unreduced product has degree at most 64. Its sole possible degree-64 coefficient is $`c=a_{47}b_{17}`$. Let $`p`$ be the 64-bit field product of the embedded operands. Reconstruct the unreduced low 64 bits as $`p\oplus c\cdot\mathtt{0x1B}`$ and restore the degree-64 bit before reducing modulo the 48-bit modulus. The production function is `v2_gf48_mul_short18_batch_hw`.

For a doubleton with sum $`U`$ and cubic sum $`C_3`$, the function `v2_gf48_split_cubic_pair` rejects $`U=0`$. It returns $`\{0,U\}`$ directly if $`C_3=U^3`$. Otherwise it solves

```math
z^2+z=(C_3+U^3)/U^3
```

using the stored 48-bit Artin–Schreier elimination basis.

### 6.2. Algorithmic Impact

**Table 5:** Archived `42faa370` two-flight `ocelot_sync_*` profile sizes in bytes. The one-flight
columns use configured maximum differences. The final column is
the documented total sender traffic for a two-flight $`500+500`$
example with `max_diff` $`=1000`$ [1, 2].

| Profile | 996 | 1,098 | 2,500 | Probe | $`500+500`$ |
| :--- | :--- | :--- | :--- | :--- | :--- |
| SLPB-8 | 7,858 | 41,231 | 41,231 | 1,660 | 7,930 |
| T3 indexed | 8,147 | 65,795 | 65,795 | 1,728 | 10,546 |
| T5A cyclic | 33,067 | 70,664 | 106,664 | 1,712 | 33,186 |
| T5C lookup | 41,355 | 80,360 | 128,360 | 1,808 | 41,474 |

At actual $`d=996`$, the T3, T5A and T5C one-flight examples cost approximately 8.18, 33.20 and 41.52 B/difference. The 1K T3 frame uses a 30-bit packed inner band and heavy-row representation, 18-bit outer band entries, and 64-bit outer heavy entries. A complete T5 frame uses

```math
48+B_{\rm anchor}+4+B_{\rm StageA}+5+
 R_{\rm send}B_{\rm row}+24H_{\rm send}
```

bytes, where $`(B_{\rm anchor},B_{\rm row})=(0,24)`$ for T5A and $`(96,32)`$ for T5C. For example, T5A with 1,024 band rows, 24 heavy rows and a 7,858-byte Stage A gives 33,067 bytes.

The short multiplication optimization reduces the construction of a 24-row cubic sequence from 72 to 26 calls to the underlying 64-bit batch multiplication primitive. Three calls form the initial cubic product by the general Karatsuba path, and 23 calls perform the successive short multiplications. These are source-level operation counts.

Under an ideal uniform mask model, two distinct keys with different suffixes have T5A projected-locator collision probability $`2^{-64}`$. Equal suffixes and different leading words remain distinct under (22). T5C has no corresponding distribution-independent raw-prefix collision bound. Its additional anchor and directional lane address such collisions algebraically.

The complete-frame T3 and T5 serializers each reserve a 131,072-byte temporary Stage-A buffer in their arena before encoding. This is a temporary allocation component. Total encoder and decoder workspace also depends on the tier, profile, index capacity and scratch plan.

### 6.3. Downstream Application(s)

T3 suits indexed 64-bit record identifiers for which a local lookup can eliminate receiver-only payloads before an expensive solve. T5A suits independent peers exchanging complete 32-byte cryptographic identifiers without a local prefix index.

T5C is useful where the receiver already maintains a database indexed by a leading digest word, including UTXO indexes, content-addressed objects, and 32-byte Git object or pack inventories. An implementation can invoke the cold-storage callback only when directional reconstruction requires it. Payload reconciliation identifies objects to transfer. It does not replace object-content validation or the storage system's consistency protocol.

### 6.4. Proved Theorems and Machine-Checked Formalizations

**Proposition 6.1 (Projected payload uniqueness).** Let $`B_r X=Y`$ be consistent with particular solution $`X_0`$, let $`N`$ have full column rank $`\nu`$ with image $`\ker B_r`$ over the coefficient field, and suppose the stacked system $`(B_r X=Y,\; VX=H)`$ is jointly consistent, equivalently $`H-VX_0\in\operatorname{im}(VN)`$. Then the stacked system has a unique solution if and only if $`\operatorname{rank}(VN)=\nu`$. (Without joint consistency, full projected rank $`\operatorname{rank}(VN)=\nu`$ still guarantees at most one solution, while existence fails whenever $`H-VX_0\notin\operatorname{im}(VN)`$.)

*Proof.* Because $`H-VX_0\in\operatorname{im}(VN)`$, there exists $`z_0`$ such that $`V(X_0+Nz_0)=H`$, and $`B_r(X_0+Nz_0)=Y`$, establishing existence. Any two solutions of the stacked system differ by $`Nz`$ for some $`z`$, and their heavy observations agree exactly when $`VNz=0`$. This kernel is trivial precisely when $`\operatorname{rank}(VN)=\nu`$. ∎

**Proposition 6.2 (Single hidden-prefix recovery).** For a single residual prefix in (23), $`h_0`$ is uniquely determined whenever $`(S_1,S_3)\ne(0,0)`$. For $`v\ne0`$, at least 14 of the 16 functionals in (24) are nonzero.

*Proof.* Choose a nonzero coordinate in either unweighted moment and divide the corresponding weighted coordinate by it. The remaining equalities verify the result. Equation (24) evaluates a nonzero polynomial of degree at most two at 16 distinct points. ∎

**Proposition 6.3 (Short-product correction).** The one-call short multiplier above computes the exact product in $`K_{48}`$. For $`U\ne0`$, a two-root cubic syndrome with $`C_3=U^3`$ has the unique unordered solution $`\{0,U\}`$.

*Proof.* The only information folded by the $`K`$ multiplication outside the low 64 bits is $`cT^{64}`$. Its remainder is $`cR`$, so XOR restores the exact low polynomial. The remaining reduction is ordinary division by the 48-bit modulus. The pair identity gives $`Uab=C_3+U^3=0`$, hence $`ab=0`$ and the other root equals $`U`$. ∎

These propositions state the algebra supporting the inspected implementation. The existing audited Lean declarations `bch_cubic_identity_and_nonzero_sum`, `bch_artin_schreier_unique_pair`, and `multi_limb_whitened_linear_recovery` establish related 64-bit identities. No additional audited theorem in the active 34-entry `OcelotBounds` ledger (nor in the five archived `V2SlpbSrIrs.lean` theorems at `42faa370`) certifies the entire T3 search, the T5C extension-field anchor, or the 191-plane quotient algorithm.

### 6.5. Broad Parametric and Hardware Generalizations

A key can be divided into a $`b`$-bit reversible representation with an $`L`$-bit locator and $`b-L`$ payload bits. Suitable extensions include multiple independent locator projections, variable-width directional bands, and lookup callbacks returning bounded candidate sets. A degree-$`s`$ extension of a base field can represent $`s`$ payload limbs. Evaluation functionals of degree $`s-1`$ provide corresponding nonvanishing guarantees on sufficiently many distinct row classes.

Short multiplication generalizes whenever the operand degree bound makes the polynomial overflow reconstructible from a few leading coefficients. A hardware design can share one wider carryless multiplier across several embedded fields, followed by modulus-specific reduction circuits.

## 7. [INV-O5] Two-Plane Bijective AES-Feistel Whitening, Odd-Valued Dual Modular Verification, Collision Cancellation, and Shared-Prefix Scheduling

### 7.1. The Innovation

The two-plane rateless architecture (`OCELOT_SYNC_PROFILE_GOLD`, default `G12` or optional `G24` head, shipped in `ocelot_sync_*`) separates the extension-field algebra that discovers difference locators from the binary-plus-byte-field algebra that reconstructs the remaining payload bits of each key [1, 2, 5, 7, 8, 9].

For a session-seeded bijection $`\pi:\{0,1\}^b\to\{0,1\}^L\times\{0,1\}^V`$ with $`L+V=b`$, write

```math
\pi(x)=(u(x),v(x)),\qquad
 u\in\mathbb{F}_{2^L}\cong\{0,1\}^L,\quad v\in\mathbb{F}_{2}^{V}.
```

Because $`\pi`$ is an exact permutation on $`\{0,1\}^b`$, recovering the pair $`(u(x),v(x))`$ inverts $`\pi^{-1}(u,v)=x`$ losslessly with zero full-key information loss. Across all three supported widths $`K\in\{8,16,32\}`$ bytes ($`b=8K`$), both peers derive an immutable 320-byte session context (`OcelotSyncPrpCtx`) via HKDF-SHA-256 (`sync_prp_init`, `src/core/ocelot_sync_prp.cpp`): HKDF-Extract takes salt `session_id[16]` and 32-byte IKM (`channel_exporter[32]` if `exporter_bytes` $`=32`$, else 32 zero bytes), and HKDF-Expand binds the 13-byte `info` string $`\mathtt{"OCSY"}\Vert\mathrm{U8}(1)\Vert\mathrm{U8}(0)\Vert \mathrm{U8}(\mathtt{wire\_flags})\Vert\mathrm{U8}(\mathtt{key\_bytes})\Vert \mathrm{U8}(\mathtt{exporter\_bytes})\Vert\mathrm{LE32}(\mathtt{max\_diff})`$ to produce 320 bytes of OKM whose first 304 bytes populate bytes 0–303 of `OcelotSyncPrpCtx` (288 bytes of AES round-key material for `feistel`, `vtc`, `coords`, and `dense`, plus 16 bytes of `session_tag` whose low 4 bytes form `session_tag32`), while direct configuration assignments populate the final 16 bytes (offsets 304–319: `key_bytes`, `pv_bytes`, `g_head`, `stateless`). Both peers partition each key into two balanced $`(4K)`$-bit halves and execute four Feistel rounds applying two sequential AES round transformations (`AESENC`) per Feistel stage:

1. *64-bit keys ($`K=8\to L=48,\; V=16`$, $`P_v=2`$ B):* a four-round balanced $`(32,32)`$ Feistel bijection splitting each whitened 8-byte word into a 6-byte locator $`u_{48}\in\mathbb{F}_{2^{48}}`$ and a 2-byte residual $`v_{16}\in\mathbb{F}_{2}^{16}`$.
2. *128-bit keys ($`K=16\to L=48,\; V=80`$, $`P_v=10`$ B):* a four-round balanced $`(64,64)`$ Feistel bijection splitting each whitened 16-byte key into $`u_{48}\in\mathbb{F}_{2^{48}}`$ and a 10-byte residual $`v_{80}\in\mathbb{F}_{2}^{80}`$.
3. *256-bit keys ($`K=32\to L=48,\; V=208`$, $`P_v=26`$ B):* a four-round balanced $`(128,128)`$ Feistel bijection mapping each 32-byte key losslessly into $`u_{48}\in\mathbb{F}_{2^{48}}`$ and a 26-byte Plane-2 payload $`v_{208}\in\mathbb{F}_{2}^{208}`$ ($`48+208=256`$ bits; a 240-bit $`(48,192)`$ $`P_v=24`$ B projection was also evaluated in the standalone prototype as a bandwidth-floor control, while initial analytical models examined $`(64,192)`$ and $`52/56/64`$-bit narrow splits).

In the unified `ocelot_sync_*` library, hardware-AES tiers (`AVX2`, `AVX2_GFNI`, `AVX512`, `AVX512_GFNI_VAES`, `NEON_PMULL`) evaluate the AES round transformations with hardware `AESENC`/`VAESENC`/`vaeseq_u8` instructions, while non-AES tiers evaluate the identical algebraic round function using tier-specific software realizations in `ocelot_sync_aes_impl.hpp`: scalar 4-table T-tables (`SCALAR`), SIMD composite-field arithmetic (pure `SSSE3` and `WASM_SIMD128`), and 4-table `vqtbl4q_u8` register-table S-box plus SIMD `ShiftRows`/`MixColumns` on baseline `ARMv8.0-A` NEON (`NEON_V80`, zero hardware crypto opcodes). No hardware side-channel constant-time claim is made for software T-table paths; the earlier standalone `Gold G12` prototype implemented only the hardware AES-NI/`VAESENC` path. The collision probability calculations below use an ideal-permutation model for $`\pi`$.

**Odd-valued dual modular `DualVtc128` verification.** To detect false early acceptance across arbitrary unknown cardinalities $`|A\setminus B|`$ and $`|B\setminus A|`$—including raw key $`x=0`$ and whitened locator $`u_{48}=0`$—both peers accumulate a 16-byte dual modular verification digest

```math
\mathrm{DualVtc}_{128}(S) =
 \left(
   \sum_{x\in S} h_0(x)\bmod 2^{64},\;
   \sum_{x\in S} h_1(x)\bmod 2^{64}
 \right),\qquad
 h_j(x) = \operatorname{PRF}_j(x)\mathbin{\mathrm{OR}} 1 \in (\mathbb{Z}/2^{64}\mathbb{Z})^{\times}. \tag{25}
```

Forcing bit 0 of each 64-bit `AESENC`-derived term to $`1`$ makes every individual key contribution an odd multiplicative unit in $`(\mathbb{Z}/2^{64}\mathbb{Z})^{\times}`$: no single key can have a zero digest ($`h_j(x)\ne 0`$) or equal the additive order-2 element $`2^{63}`$ ($`2\cdot h_j(x)\not\equiv 0\pmod{2^{64}}`$). Because the finite additive group $`\mathbb{Z}/2^{64}\mathbb{Z}`$ itself retains additive torsion and bit 0 of each lane is pinned to $`1`$, each coordinate ranges over $`2^{63}`$ odd values, yielding $`2^{126}`$ possible ordered pairs. Two independently sampled uniform odd-valued digest pairs therefore coincide with probability $`2^{-126}`$ (not $`2^{-128}`$). The collision probability of an arbitrary incorrect signed candidate depends on its discrepancy coefficients: for example, an oppositely oriented pair contributes $`2(h_j(x)-h_j(y))\pmod{2^{64}}`$, which vanishes iff $`h_j(x)\equiv h_j(y)\pmod{2^{63}}`$ (probability $`2^{-62}`$ per lane, or $`2^{-124}`$ across independent lanes), whereas a single reversed contribution $`2h_j(x)`$ cannot vanish modulo $`2^{64}`$. `DualVtc128` is an algebraic reconciliation consistency check rather than a cryptographic MAC; untrusted networks require an authenticated transport (such as TLS 1.3, QUIC, Noise, or WireGuard) bound via `channel_exporter`.

Plane 1 transmits a rateless locator sketch. Plane 2 transmits payload equations

```math
Y_r(A)=\bigoplus_{x\in A}M_r(u(x))v(x). \tag{26}
```

The multiplication is binary selection or a specified extension-field linear transformation. All row choices and coefficients are functions of the locator and shared session parameters. The receiver computes the same equations over $`B`$ and subtracts.

A one-way implementation must generate each transmitted equation without knowing $`\Delta`$ or $`d`$. A fixed-source-count fountain encoder whose intermediate precode depends on the unknown number of difference items does not directly provide this property. Equation (26) is explicitly item-wise computable.

**Shared stopping prefix.** Let $`X`$ be the required locator bits, $`Y`$ the required payload rows, and $`A(p)`$ the cumulative locator bits emitted immediately before completing payload row $`p`$. Set $`A(0)=0`$. A schedule emits successive locator increments followed by a payload row. The exact shared-prefix stopping length in bits is

```math
Z=\max(X,A(Y))+
 V\max\left(Y,\min\{p:A(p)\ge X\}-1\right). \tag{27}
```

The independent accounting $`Z_{\rm oracle}=X+VY`$ is a lower bound. The shared stream may deliver excess equations from either plane.

For a continuous fixed ratio of $`r`$ locator bits per payload row,

```math
Z_r=(r+V)\max(X/r,Y).
```

With sampled requirements $`(X_i,Y_i)`$, the stationary point between consecutive breakpoints $`X_i/Y_i`$ satisfies

```math
r^2=V\frac{\sum_{X_i>rY_i}X_i}
                 {\sum_{X_i\le rY_i}Y_i}
```

when the denominator is positive. Sorting the breakpoints and testing the clipped stationary points gives an empirical mean-optimal fixed ratio.

A data-independent integer schedule can instead use calibration knots $`(p_i,a_i)`$ satisfying $`p_{i+1} \gt p_i`$ and $`a_{i+1}\ge a_i`$. Between knots, calculate

```math
A(p)=a_i+
 \left\lfloor \frac{(p-p_i)(a_{i+1}-a_i)}{p_{i+1}-p_i}\right\rfloor. \tag{28}
```

The independent audit calibrates these lengths using a quantile near $`\alpha=V/(V+cL)`$, with $`c=1.20`$ for Haar and $`c=1.15`$ for radial designs. This is an empirical selection rule.

### 7.2. Algorithmic Impact

**Exact locator-collision model.** For a uniformly random permutation of the $`2^b`$ possible keys followed by projection onto $`L`$ bits, each locator has $`2^{b-L}`$ preimages. Conditional on $`i`$ previous distinct locators, there are $`i(2^{b-L}-1)`$ remaining forbidden transformed keys. For $`d\le2^L`$,

```math
P_{\rm coll}=1-\prod_{i=0}^{d-1}
 \left(1-\frac{i(2^{b-L}-1)}{2^b-i}\right). \tag{29}
```

For $`d \gt 2^L`$ a collision is certain.

**Table 6:** Ideal-permutation internal locator collision probabilities.
Values follow equation (29) and
[7, Sec. 6.1].

| Key / locator bits | $`d=1000`$ | $`d=10000`$ | $`d=100000`$ |
| :--- | :--- | :--- | :--- |
| 64 / 48 | $`1.775\cdot10^{-9}`$ | $`1.776\cdot10^{-7}`$ | $`1.776\cdot10^{-5}`$ |
| 64 / 52 | $`1.109\cdot10^{-10}`$ | $`1.110\cdot10^{-8}`$ | $`1.110\cdot10^{-6}`$ |
| 64 / 56 | $`6.905\cdot10^{-12}`$ | $`6.911\cdot10^{-10}`$ | $`6.912\cdot10^{-8}`$ |
| 64 / 64 | 0 | 0 | 0 |
| 256 / 64 | $`2.708\cdot10^{-14}`$ | $`2.710\cdot10^{-12}`$ | $`2.710\cdot10^{-10}`$ |

A 64-bit locator for a 256-bit key has a small but nonzero truncation-collision probability. The full-width 64-bit narrow-key variant has no truncation collision. This corrects the zero-collision description applied to the wide-key projection in the initial research synthesis.

Possible policies include a configured escape epoch using full-width narrow locators, or a second independently seeded projection. For two independent 48-bit epochs at $`d=100000`$, the ideal probability that both projections encounter a collision is approximately $`3.1552\cdot10^{-10}`$. The second epoch has a real wire cost and may require an additional ingestion pass. The receiver can also report a detected failure.

**Transport accounting.** The independent audit charges a 48-byte anchor and 16-byte continuation headers within a 1,408-byte packet limit. For $`z`$ delivered payload bits it defines

```math
\begin{align}
U(z)&=48+\left\lceil z/8\right\rceil, \tag{30} \\
F_{\rm wire}(z)&=U(z)+16\max\left(0,
                  \left\lceil \frac{U(z)-1408}{1392}\right\rceil\right). \tag{31}
\end{align}
```

The last packet is charged through the required stopping prefix. In the shipped unified `OCSY` 1.0 wire format (`ocelot_sync_wire_header_t`, magic `0x5953434F`, little-endian `"OCSY"`), every MTU-bounded frame (`mtu_bytes` $`\in[96,8192]`$, default $`1,408`$ B) begins with a 16-byte header (offsets 0–3 `magic`, 4 `version_major=1`, 5 `version_minor=0`, 6 `key_bytes` $`\in\{8,16,32\}`$, 7 `flags` with `0x01` stateless and `0x02` `G24`, 8–11 `session_tag32`, 12–13 `frame_seq`, 14–15 `bit_len`), and Frame 0 places the 16-byte `DualVtc128` digest (`vtc0`, `vtc1` LE64) immediately at offsets 16–31 *preceding* the packed bitstream body (yielding 32 B of opening overhead and 16 B per continuation frame, or $`\lceil z/8\rceil + 16 N_{\mathrm{MTU}} + 16`$ consumed prefix bytes across $`N_{\mathrm{MTU}}`$ frames, whereas emitted wire datagrams carry up to the full configured MTU). The earlier standalone `Gold G12` standalone C++20 prototype used the same 16-byte header and opening-offset-16..31 `DualVtc128` placement with a 16-bit magic `0x4F57` (little-endian bytes `57 4F` at offsets 0–1, followed by 1-byte `flags`, 1-byte `key_bytes`, and 4-byte `seed_lo`, `frame_seq`, and `bit_len`). This continuous bit-packed framing differs from `ocelot_stream_*`'s 16-cell frame policy.

**Table 7:** Research interleaving penalties. The first two columns
are mean additional framed B/difference over independently stopped
planes, equally weighting each integer $`d=10,\ldots,200`$.
The final columns give worst relative excess over the sampled
requirement collection [7, Sec. 3].

| Design | Fixed | Adaptive | Best fixed | Minimax |
| :--- | :--- | :--- | :--- | :--- |
| Haar, 8 B | 0.324 | 0.187 | 15.51% | 9.22% |
| Radial, 8 B | 0.496 | 0.239 | 14.77% | 10.57% |
| Haar, 32 B | 3.687 | 0.913 | 23.25% | 18.49% |
| Radial, 32 B | 5.069 | 1.219 | 21.42% | 17.18% |

The initial synthesis reported independently stopped 1K Haar means of 9.66 and 35.82 B/difference for 8- and 32-byte keys. The subsequent audits separately model the actual shared prefix. Their revised constructions also change the locator head, checking policy, and payload graph, so their numerical differences cannot be attributed solely to scheduling.

### 7.3. Downstream Application(s)

A satellite broadcast can generate successive equations for receivers with unequal local sets. A cellular peer can stop consuming an interleaved stream after a verified solve. A wide-area blockchain synchronizer can allocate most transmitted bits to 192-bit payloads while generating locator redundancy independently.

The schedule in (28) requires a common protocol version and row counter. Its sender does not need the receiver's difference size or intermediate decoding state. A feedback-capable alternative can request the deficient plane explicitly, trading additional interaction for potentially lower excess transmission.

### 7.4. Proved Theorems and Machine-Checked Formalizations

**Theorem 7.1 (Three-case homomorphic collision cancellation).** Suppose both planes are additive item-wise sketches and the payload coefficient column is determined by the locator. A collision of two common keys contributes zero to the difference sketch. A collision between a common key and a difference key leaves the difference key's contribution unchanged. A collision of two distinct difference keys creates identical payload columns and cancels their locator-only characteristic-two moment contributions.

*Proof.* Write $`A=C\cup A'`$ and $`B=C\cup B'`$ with $`C=A\cap B`$ and disjoint residual sets. Every $`x\in C`$ contributes the same column and value to both sketches. Subtraction cancels it before considering any other key with that locator. This proves the first two cases.

For two residual keys $`(u,v_1)`$ and $`(u,v_2)`$, every odd locator moment contains $`u^{2j+1}+u^{2j+1}=0`$. Their payload sum is $`M_r(u)(v_1+v_2)`$ for every row $`r`$. The vector with ones in these two column positions lies in the payload matrix kernel. Additional rows determined solely by $`u`$ preserve this relation. ∎

This theorem explains why the collision calculation depends on $`d`$ rather than $`N`$ for the stated homomorphic construction. It also shows why neither ordinary global locator syndromes nor additional ordinary payload heavy rows universally separate an internal collision.

**Theorem 7.2 (Universal early-acceptance bound).** Consider a finite sender family $`\mathcal A`$ and a receiver family of the same cardinality $`a=\left\lvert \mathcal A\right\rvert`$. Suppose each sender has $`M_d \gt 0`$ admissible receiver partners at difference $`d`$, and the correct directional output determines the sender given the receiver. A one-way protocol using shared randomness, under a prefix-only observation model with no separately observable out-of-band termination signal, succeeds by a prefix of $`L_d`$ bits on a fraction at least $`1-\delta_d`$ (with $`\delta_d \lt 1`$) of these distance-$`d`$ instances in expectation. Suppose its average probability of an incorrect early acceptance on a uniformly selected sender-receiver pair is at most $`\epsilon`$. Then

```math
L_d\ge
 \log_2 M_d+
 \log_2\frac{1}{\epsilon+M_d/a}
 +2\log_2(1-\delta_d). \tag{32}
```

*Proof.* Fix the random coins and partition senders by their transmitted $`L_d`$-bit prefix, padding any stopped prefix consistently (which is valid because the receiver observes only the transmitted prefix without an out-of-band termination signal). Let $`s_y`$ be the number of senders with prefix $`y`$, and let $`g_y`$ count successful distance-$`d`$ instances with that prefix. Because each sender has $`M_d`$ eligible partners, $`g_y\le M_d s_y`$, hence $`s_y\ge g_y/M_d`$.

For each correct instance counted by $`g_y`$, every other sender in the same prefix class produces the identical $`L_d`$-bit prefix, triggering the same early receiver decision and an incorrect directional result. Because a receiver admits at most one correct sender for a fixed prefix, these erroneous sender-receiver pairs are distinct. The erroneous pair count $`E_{\rm bad}`$ therefore satisfies

```math
E_{\rm bad}\ge\sum_y(s_y-1)g_y
 \ge\frac{1}{M_d}\sum_yg_y^2-\sum_yg_y.
```

Writing $`G=\sum_yg_y`$ and applying Cauchy–Schwarz over at most $`2^{L_d}`$ prefixes gives

```math
E_{\rm bad}\ge\frac{G^2}{M_d2^{L_d}}-G.
```

Taking expectations over the random coins, applying Jensen's inequality $`\mathbb{E}[G^2]\ge(\mathbb{E} G)^2`$, and substituting $`\mathbb{E} G\ge(1-\delta_d)aM_d`$, $`\mathbb{E} G\le aM_d`$, and $`\mathbb{E} E_{\rm bad}\le\epsilon a^2`$ yields

```math
\epsilon a^2
 \ge\frac{(1-\delta_d)^2a^2M_d^2}{M_d 2^{L_d}}-aM_d
 \quad\Longrightarrow\quad
 2^{L_d}\ge\frac{(1-\delta_d)^2 M_d}{\epsilon+M_d/a}.
```

Taking base-two logarithms gives (32). ∎

**Corollary 7.3 (Normalized collision-experiment refinement).** Under the setting of Theorem 7.2, let $`T=2^{L_d}`$ and let $`q_y`$ denote the normalized successful distance-$`d`$ mass in prefix class $`y`$ satisfying $`\sum_{y=1}^{T}q_y\ge 1-\delta_d`$. If the early-acceptance collision experiment additionally satisfies the stronger diagonal-normalized condition

```math
M_d\sum_{y=1}^{T}q_y^2\le\epsilon+\frac{1}{a}, \tag{33}
```

then Cauchy–Schwarz yields the sharper lower bound

```math
L_d\ge
 \log_2 M_d+
 \log_2\frac{1}{\epsilon+1/a}
 +2\log_2(1-\delta_d). \tag{34}
```

*Proof.* By Cauchy–Schwarz over $`T=2^{L_d}`$ prefix classes, $`M_d(1-\delta_d)^2/T \le M_d\sum_{y=1}^T q_y^2 \le \epsilon + 1/a`$. Solving for $`T=2^{L_d}`$ and taking base-two logarithms proves (34). ∎

**Distinction between the two denominators.** The $`M_d/a`$ term in Theorem 7.2 cannot be unconditionally replaced by $`1/a`$: for the power set of a two-element universe ($`a=4`$, $`M_1=2`$), transmitting the sender's two-bit characteristic vector gives exact recovery at $`L_1=2`$ with $`\epsilon=\delta_1=0`$, which satisfies (32) ($`2\ge \log_2 2+\log_2(4/2)=2`$) whereas (34) would require $`L_1\ge 3`$. Thus (32) is the unconditional consequence of the uniform-pair error model, while (34) (proposed in [5, Sec. 3.3]) holds specifically under the explicit diagonal-normalized collision-experiment premise (33) supplied here. Both expressions coincide asymptotically whenever $`M_d/a\ll\epsilon`$.

For the unrestricted power-set family, $`a=2^{2^b}`$ and $`M_d=\binom{2^b}{d}`$. At $`d=1`$, negligible $`\delta_1`$, and $`\epsilon=2^{-64}`$, the resulting lower bound approaches $`b+64`$ bits. With 64-bit keys, this explains the approximately twofold small-difference floor before ordinary packet framing.

**Theorem 7.4 (Exact minimax shared-prefix interleaving).** Let a finite collection of nonzero requirements $`(x_i,y_i)`$ be expressed in bits. Sort by $`t_i=x_i+y_i`$ and define

```math
P_i=\max_{j\le i}x_j,\qquad Q_i=\max_{j\le i}y_j.
```

Among monotone interleavers with independently divisible bit increments, the minimum possible maximum relative excess is

```math
\rho^*=\max_i\left(\frac{P_i+Q_i}{t_i}-1\right). \tag{35}
```

*Proof.* To complete all requirements with total demand at most $`t_i`$, a monotone stream must have supplied at least $`P_i`$ locator bits and $`Q_i`$ payload bits. Its worst relative excess is therefore at least the right-hand side of (35). Visit the points $`(P_i,Q_i)`$ successively by monotone paths. Every requirement $`i`$ is satisfied by its corresponding point, so the same bound is attained. Equal-demand requirements may be grouped. Discrete symbol boundaries require rounding to the allowed emission units. ∎

The minimax result applies to the specified stopping collection. A sampled collection establishes an empirical minimax envelope. These information-theoretic stopping and minimax-interleaving theorems remain analytical results outside the 34-theorem `OcelotBounds` Lean 4 audit (which formalizes the concrete Plane-1 Haar split, $`\mathbb{F}_{2^{48}}`$ field arithmetic, zero-locator parity, and Plane-2 mod-4 orientation algebra in Sections 8–10).

### 7.5. Broad Parametric and Hardware Generalizations

The two-plane decomposition extends to arbitrary $`b`$, $`L`$, and payload symbol widths, or to several nested locator and payload planes. Rank and collision accounting must include every projected coordinate. Independent escape epochs can use distinct permutations or different locator widths.

A sender can construct several planes concurrently, maintain them incrementally, or rebuild an escape plane only when required by a multi-round protocol. A hardware interleaver requires a cumulative integer counter, a knot table, and queues for the next available symbols. Separate engines can implement locator arithmetic and payload accumulation on a CPU, GPU, FPGA, ASIC, or SmartNIC.

## 8. [INV-O6] Stationary Haar Refinement, Exact Syndrome Elision, Capped BCH Rescue, and Transactional Algebraic Peeling

### 8.1. The Innovation

The proposed `SPLIT-HAAR-BCH3-G24` locator plane uses two stationary partition trees and capacity-three odd-syndrome cells. The competing `SPLIT-RAD-BCH6-G24` design uses capacity-six cells with a scale-free radial inclusion schedule [5, 6, 7].

**Stationary unit-stride Haar refinement.** For a partition interval $`I`$, define the additive tuple

```math
S(I)=\left(P(I),S_1(I),S_3(I),S_5(I)\right),
 \qquad P(I)=\left\lvert \Delta\cap I\right\rvert\bmod2.
```

For disjoint children $`I_0,I_1`$,

```math
S(I)=S(I_0)\oplus S(I_1),\qquad
 S(I_0)=S(I)\oplus S(I_1). \tag{36}
```

Once the parent is available, one child suffices to refine both. The encoder deposits each locator into one finest-level leaf per tree and then forms the parent hierarchy by contiguous XOR passes. In the analytical stationary array layout, a new child at index $`2^\ell+j`$ updates its parent at $`j`$; in shipped `ocelot_sync_*` (`src/core/ocelot_sync_ingest.cpp`), physical rollup runs in-place level-by-level over zero-based level arrays ($`\mathrm{arr}[j]\leftarrow\mathrm{arr}[2j]\oplus\mathrm{arr}[2j+1]`$ for $`0\le j \lt 2^{h_{\mathrm{par}}}`$), while logical parent identifiers ($`\mathrm{par\_id}=2^{h_{\mathrm{par}}}+j\ge 1`$) and emitted split ordinals ($`s_{\mathrm{ord}}=2\,\mathrm{par\_id}-1+t\in\{1,\ldots,S_{\max}\}`$) use one-based numbering. The receiver alternates the two trees and processes their breadth-first refinements.

A prefix with $`M=2^\ell+s`$ leaves, $`0\le s \lt 2^\ell`$, has $`2^\ell-s`$ leaves of probability $`2^{-\ell}`$ and $`2s`$ leaves of probability $`2^{-\ell-1}`$. Thus an intermediate level has a bimodal load distribution. Triadic initial forests, followed by binary refinement, shift the points at which this imbalance occurs.

**Odd-tag prefix elision.** Let a depth-$`h`$ child have a known $`h`$-bit prefix $`a`$ in its locator coordinates. With any odd item tag $`t`$ accumulated modulo an even power of two,

```math
\left(\sum_{x\in I} D(x)t(x)\right)\bmod2
 =\left\lvert \Delta\cap I\right\rvert\bmod2=P(I). \tag{37}
```

Consequently the high $`h`$ bits of $`S_1(I)`$ are $`P(I)a`$. For the child emitted at $`2^\ell+j`$, this saves exactly $`h=\ell+1`$ first-syndrome bits.

The higher bits of a signed modular tag generally cannot be validated before recovering payload and orientation. The independent audit therefore proposes a sign-independent three-bit locator checksum $`\bigoplus h_3(u)`$ and separate or inferred parity. For a right child, its cardinality parity is precisely the splitting bit of the parent's first syndrome. The other child's parity follows by XOR with the parent parity. Under the analytical three-check-bit construction, the Haar body cost is

```math
(L-h)+L+L+3=3L-h+3\quad\text{bits per split}. \tag{38}
```

In both the shipped `ocelot_sync_*` (`OCSY` 1.0) engine and the standalone `SPLIT-HAAR-BCH3-G12` prototype [1, 2, 8, 9], Plane 1 materializes two depth-$`D_{\max}=15`$ (up to $`32{,}768`$ leaves per tree, scaled to `max_diff`) prefix-free dyadic Haar trees over $`\mathbb{F}_{2^{48}} = \mathbb{F}_{2}[x]/(x^{48}+x^5+x^3+x^2+1)`$ (irreducible pentanomial `0x2D`, with $`\operatorname{ord}(x)=(2^{48}-1)/45`$, not primitive): Tree 0 routes by the high bits of $`u_{48}`$ directly, while Tree 1 routes by the high bits of the invertible map $`\pi_1(u_{48}) = \operatorname{bitrev}_{48}(C_1\cdot u_{48})`$ with $`C_1=\mathtt{0x9E3779B97F4B}`$ ($`C_1^{-1}=\mathtt{0x5096475F8E67}`$), whose 48-bit bit-reversal step vectorizes in two instructions via `VGF2P8AFFINEQB` and `VPSHUFB`. Each cell stores the unshifted 48-bit tree-routed first moment $`s_1^{(t)}`$, raw locator moments $`(s_3,s_5)`$, a separate 1-bit occupancy parity $`p`$, and a 3-bit nonlinear check $`\operatorname{chk}_3(u)=\operatorname{SplitMix64}(u\oplus\mathtt{0x00C4EC4B175A17E5})\mathbin{\&}7`$. At child depth $`h\in\{1,\ldots,15\}`$, the implemented wire split (`sync_describe_split`) transmits only the low $`(48-h)`$ bits of $`s_{1,L}^{(t)}`$, 96 bits for $`(s_{3,L},s_{5,L})`$, and a depth-dependent check width $`\mathrm{cb}(h)`$—with zero explicit parity bits on the wire—for an exact implemented split cost of

```math
(48-h)+96+\mathrm{cb}(h)
 = 144 - h + \begin{cases} 3, & 1\le h\le 3,\\ 1, & 4\le h\le 15, \end{cases}
 \quad\text{bits per split}. \tag{39}
```

The receiver infers right-child and left-child parities with zero extra bits via $`p_R=(s_{1,P}^{(t)}\gg(48-h))\mathbin{\&}1`$ and $`p_L=p_P\oplus p_R`$, restores the high $`h`$ prefix bits of $`s_{1,L}^{(t)}`$ when $`p_L=1`$, and reconstructs the entire right child via $`R = P\oplus L`$ with check mask `0x7` ($`h\le 3`$) or `0x1` ($`h\ge 4`$). Shipped `ocelot_sync_*` (`sync_enc_pump_bits`, `src/core/ocelot_sync_wire.cpp`) packs all fields least-significant-bit-first (`SyncBitCursor::append_bits`) into the bitstream deterministically across provisioned budgets determined by $`D=\max(1024,\mathtt{max\_diff})`$:

```math
R_{\max}=D+651\quad(D+640\text{ binary rows plus }11\text{ dense rows}),
 \qquad
 S_{\max}=2\min\bigl(32767,\;\left\lfloor D/4\right\rfloor+512\bigr).
```

Indexing Plane-2 rows by 1-based $`r\in\{1,\ldots,R_{\max}\}`$ (rows $`1,\ldots,11`$ are the 11 dense $`\mathbb{F}_{256}`$ (`0x11B`) rows carrying $`8P_v`$ value bits plus 8 sign bits if stateless; rows $`r\ge 12`$ are binary Haar rows carrying $`8P_v`$ value bits plus 1 sign bit if stateless) and initializing the emitted Plane-1 split counter to $`s=0`$:

1. *Opening head ($`k=1,\ldots,g_{\mathrm{head}}`$):* immediately before $`k=1`$, emit 1-bit `root_parity` followed by 3-bit `root_chk3`; for each $`k=1,\ldots,g_{\mathrm{head}}`$, emit the 48-bit global moment $`S_{2k-1}`$ followed by Plane-2 row $`r=k`$.
2. *Post-head Bresenham interleave:* initialize accumulator $`\mathrm{acc}=0`$. While $`r \lt R_{\max}`$, increment $`r\leftarrow r+1`$, emit Plane-2 row $`r`$, and update $`\mathrm{acc}\leftarrow\mathrm{acc}+w_s(r,P_v)`$, where $`w_s=48`$ for $`r \lt 128`$, $`w_s=42`$ ($`P_v\le 4`$) or $`43`$ ($`P_v \gt 4`$) for $`128\le r \lt 1024`$, and $`w_s=40`$ ($`P_v\le 4`$) or $`42`$ ($`P_v \gt 4`$) for $`r\ge 1024`$. Whenever $`\mathrm{acc}\ge 100`$, subtract $`100`$ and, if $`s \lt S_{\max}`$, increment $`s\leftarrow s+1`$ and emit Plane-1 split $`s`$ via equation (39).
3. *Terminal split drain:* once $`r=R_{\max}`$, increment $`s\leftarrow s+1`$ and emit every remaining split sequentially through $`s=S_{\max}`$ inclusive (for example, at $`D=1024`$, `G12`, and 8-byte keys, 692 splits interleave across $`1{,}675`$ rows followed by 844 drained splits through $`S_{\max}=1{,}536`$).

The standalone prototype used an equivalent threshold-scheduled interleave. An alternative research variant transmits one parity bit with implicit neighbor witness checks [6].

For an affine partition, the first syndrome must be expressed in coordinates compatible with the splitting functional. A linear coordinate transformation commutes with XOR. An affine translation also requires the known parity term.

**Global BCH rescue.** The original synthesis proposes

```math
G(M)=\min\left(24,12+\left\lfloor \frac{3M}{32}\right\rfloor\right) \tag{40}
```

global odd syndromes after $`M`$ sparse body slots. The cap prevents global work from growing linearly with the number of transmitted body slots. A residual set of sufficiently few distinct nonzero locators can be factored from the remaining global moments. The global first three moments can also supply compatible Haar root moments. In `Gold G12` (and optionally `G24` via `OCELOT_SYNC_FLAG_G24` in shipped `ocelot_sync_*`), the opening interleave pairs $`g_{\mathrm{head}}\in\{12,24\}`$ global odd-power BCH moments $`(S_1,S_3,\ldots,S_{2g_{\mathrm{head}}-1})`$ with opening Plane-2 equations. An independently checked empty residual (zero nonzero residual leaves, zero parity, zero root check bits, and zero received head moments) can terminate as early as $`h_{\mathrm{rx}}\ge 1`$. For nonempty residuals, the general BCH head solver (`sync_solve_head` / `sync_core_solve_bch_head`) is invoked once at least $`h_{\mathrm{rx}}\ge 3`$ global odd moments are received, imposing the degree restriction $`r\le h_{\mathrm{rx}}-2\le g_{\mathrm{head}}-2`$ ($`r\le 10`$ for `G12`, $`r\le 22`$ for `G24`) and executing Berlekamp–Massey, deterministic Frobenius-trace Cantor–Zassenhaus polynomial splitting (`JTC`), root extraction and zero-locator parity handling, and finally forward syndrome verification against every received odd moment (plus the 3-bit root check)—conditional on collision-free distinct locators, sufficient Plane-2 payload rank, valid zero-locator parity handling, and successful `DualVtc128` verification before commit. Tested small-difference configurations ($`d\le 10`$ in `G12`) completed in one frame with zero Haar splits ($`0.071`$ ms 1T / $`0.094`$ ms 8T in the standalone `G128` 8-byte stateful prototype; $`0.044`$ ms 1T / $`0.054`$ ms 8T in the `G32` prototype), while larger instances use the same global moments for algebraic endgame rescue after two-tree degree-3 Haar peeling reaches its empirical completion threshold $`\lambda^*\approx 4.85`$ items per leaf [1, 8]. A 24-moment head, a fixed 12-moment head, and equation (40) remain distinct schedules.

**Delayed reduction and shared powers.** Polynomial reduction is binary linear.

```math
\operatorname{red}\left(\bigoplus_i a_ib_i\right)
 =\bigoplus_i\operatorname{red}(a_ib_i). \tag{41}
```

An odd power needed only for a global accumulator can remain unreduced until the end of ingestion. The independent audit gives the following constructive reduced-power sets [7, Sec. 13.2].

```math
\begin{aligned}
{\cal E}_{12}&=\{1,2,3,5,7,9,11,12\},\\
 {\cal E}_{24}&=\{1,2,3,5,7,9,11,13,16,21,22,23,25\}.
\end{aligned}
```

Each reduced exponent greater than one can be constructed as a sum of previously available exponents. For the 12-moment schedule the remaining odd exponents $`13,15,17,19,21,23`$ are products of powers in $`{\cal E}_{12}`$. The 24-moment construction has fourteen remaining odd powers. Under a cost model charging three carryless products per reduced product and one per unreduced product, the totals are

```math
7\cdot3+6=27,\qquad 12\cdot3+14=50
```

carryless products per key. In the shipped AVX-512/GFNI pipeline (`ocelot_sync_gf48_impl.hpp`), polynomial squaring in $`\mathbb{F}_{2^{48}}`$ executes via bit-interleave `VGF2P8AFFINEQB` matrices without contending on the `VPCLMULQDQ` pipe, followed by two-pass `0x2D` folding (`sync_zmm_gf48_fold`) using four `VPTERNLOGQ` (`_mm512_ternarylogic_epi64`) operations total (two per fold pass), while unreduced 96-bit `VPCLMULQDQ` accumulators delay reduction of higher global moments across each 64-key L1d tile. Across the two GFNI tiers, specialization differs by operation (`src/kernels/ocelot_sync_gf48_impl.hpp`): `AVX512_GFNI_VAES` uses `VGF2P8AFFINEQB` for bit-interleave ingestion squaring, 48-bit bit-reversal in $`\pi_1(u)=\operatorname{bitrev}_{48}(C_1\cdot u)`$, and specialized 6-byte Artin–Schreier right-inverse panels (`tbl.as_gfni` for $`H_{\mathrm{AS},48}`$ on the trace-zero subspace of the even-degree field $`\mathbb{F}_{2^{48}}`$); `AVX2_GFNI` uses `VGF2P8AFFINEQB` for bit-reversal in $`\pi_1`$, carryless `VPCLMULQDQ` for ingestion squaring, and 12-nibble indexed tables (`tbl.as_nibble`) for Artin–Schreier right inversion; Frobenius jumps (`frob_nibble`) and non-GFNI tiers evaluate 12-nibble indexed lookup tables (`g_sync_tbl.pi1_nibble`, `frob_nibble`, and `as_nibble`) [1, 2]. Multiplicative inversion in $`\mathbb{F}_{2^{48}}`$ uses a Lean-certified 9-multiply plus final square Itoh–Tsujii chain ($`1\to 2\to 3\to 6\to 12\to 5\to 11\to 23\to 24\to 47`$ followed by squaring). On baseline `ARMv8.0-A` NEON (`+simd+nocrypto`, `OCELOT_ISA_NEON_V80`), `sync_neon_v80_clmul8` splits each 48-bit operand into two 24-bit (3-byte) halves and invokes `sync_neon_v80_mul3_kara` three times (six `vmull_p8` instructions per helper call, totaling 18 `vmull_p8` instructions per unreduced batch of eight parallel 48-bit products), followed by shift-and-XOR two-pass `0x2D` folding (with zero additional polynomial multiplications in the shipped path).

**Closed-form cubic and quartic procedures.** For a monic cubic in characteristic two, translation gives the depressed equation

```math
X^3+pX+q=0.
```

Writing $`X=u+v`$, $`uv=p`$, reduces the problem to $`Z^2+qZ+p^3=0`$ for $`Z=u^3,v^3`$. For an available cube, write $`2^L-1=3^eM`$ with $`\gcd(M,3)=1`$. Exponentiation by $`3^{-1}\bmod M`$ followed by selection in the small $`3^e`$-order subgroup gives a fixed-field cube-root procedure. The audit reports $`3^e=9`$ for $`L=48`$ and $`3^e=3`$ for $`L=64`$. The candidate roots must satisfy the original equation. Repeated-root, zero-coefficient, and nonsplitting cases require explicit handling. This closed-form three-root cubic decoder is implemented in shipped `ocelot_sync_*` (`sync_bch3_batch` in `src/kernels/ocelot_sync_gf48_impl.hpp`, called from `ocelot_sync_plane1.cpp`), distinguishing it from streaming `PAIR3` (which performs degree-two Artin–Schreier recovery over $`\mathbb{F}_{2^{64}}`$) and archived `42faa370`'s two-root cubic-sum helper.

For BCH-4, let

```math
f(X)=X^4+\sigma_1X^3+\sigma_2X^2+\sigma_3X+\sigma_4.
```

A characteristic-two Ferrari resolvent is

```math
P^3+\sigma_2P^2+\sigma_1\sigma_3P+
 \sigma_1^2\sigma_4+\sigma_3^2=0. \tag{42}
```

A suitable resolvent root yields two quadratic factors. Their normalized equations can use Artin–Schreier solves. An exploratory study reports 500 successful random four-root tests [6, Sec. 1.3]. This sample tests the construction on split inputs. It does not certify all possible quartics.

An alternative for square-free quartics with $`\sigma_1\ne0`$ translates by $`t^2=\sigma_3/\sigma_1`$. The translated linear coefficient vanishes, and reciprocal substitution gives a linearized quartic plus a constant. The homogeneous binary-linear map has kernel dimension at most two. A complete four-root split requires a two-dimensional kernel and consistency.

**Radial BCH-6.** The audit defines a body inclusion law

```math
p_i=1-\left(\frac{i+a-1}{i+a}\right)^{1.14},
 \qquad i\ge1. \tag{43}
```

Its optimized starting offset is $`a=3`$, compared with the baseline $`a=1`$. Each cell holds the six odd moments through $`S_{11}`$. The four-bit checking variant uses one XOR parity bit and three locator-only check bits. The local cost is $`6L+4`$ bits. The conservative decoder uses 12 syndrome positions, Berlekamp–Massey, split-field testing, deterministic trace factorization, and full reconstruction. The real-valued simulation law in (43) still requires a wire-pinned integer realization for production.

**Multi-edge-type gear changes.** An exploratory multi-edge-type proposal freezes the initial full-field layer and begins a later group of Haar subbands [6, Sec. 2.1]. For $`L=48`$, a proposed second gear uses 2,048 subbands selected by 11 high bits. Within each subband, encode the 37-bit suffix in its own $`\mathbb{F}_{2^{37}}`$ arithmetic. Recover the original locator by concatenating the subband identifier with the suffix.

This changes the field in which later observations are generated. It saves 11 bits in each of the three moments, or 33 bits per cell before additional first-syndrome elision. The two gears represent the same underlying variables, allowing joint peeling across both incidence graphs. The proposed handoff positions include 1,024 and 2,048 initial cells. An encoder providing this feature must provision the later subband accumulators or explicitly account for a further scan.

**Transactional peeler.** A locally soluble polynomial can describe an incorrect residual support. The following receiver procedure preserves the information needed to recover from such proposals.

1. Retain immutable received equations and a tentative support with a version number.
2. Reconstruct the residual from those equations and the tentative support. Maintain dirty-cell generations.
3. Prefer verified candidates below the maximum local degree. Reject candidates that violate bucket membership, the available syndromes, or required parity.
4. For a full-degree proposal, test whether subtracting a root creates an independently checkable lower-degree neighbor. An inconsistent empty neighbor can reject a proposal.
5. Journal speculative changes or retain a replayable decision log. On branch failure restore the preceding residual exactly and suppress that proposal for that residual version.
6. Commit only after complete residual replay, payload rank, directional validation, and independent global verification. Return a request for more equations or a terminal stall when the bounded branch budget is exhausted.

A companion neighbor-witness experiment evaluated a two-step checkpoint policy for otherwise unwitnessed proposals. Exhaustive history search has a different, potentially exponential worst-case cost.

### 8.2. Algorithmic Impact

**Table 8:** Comparative two-plane shared-stream Monte Carlo simulation results.
Entries are framed mean / empirical P99 in B/difference. The
optimized Haar design uses 12 global moments and grouped payload
recovery. The radial design uses 24 global moments and offset three
[7, Sec. 16].

|  | 8-byte keys |  | 32-byte keys |  |
| :--- | :--- | :--- | :--- | :--- |
| $`d`$ | Haar | Radial | Haar | Radial |
| 10 | 12.81 / 12.80 | 12.81 / 12.80 | 36.82 / 36.80 | 36.82 / 36.80 |
| 50 | 12.25 / 14.48 | 12.09 / 16.46 | 38.53 / 44.00 | 38.71 / 49.90 |
| 100 | 11.11 / 13.36 | 11.32 / 14.82 | 37.16 / 44.34 | 37.61 / 46.94 |
| 350 | 9.86 / 11.00 | 10.24 / 12.72 | 35.15 / 38.39 | 35.89 / 43.37 |
| 1,000 | 9.42 / 9.77 | 9.59 / 11.46 | 34.35 / 35.20 | 34.76 / 40.95 |
| 10,000 | 8.80 / 8.93 | 9.02 / 9.24 | 33.47 / 33.83 | 33.66 / 34.24 |
| 100,000 | 8.96 / 9.01 | 8.92 / 8.99 | 33.73 / 33.84 | 33.48 / 33.65 |

The independent audit's main experiment uses 1,000 locator trials at selected sizes through 350, 500 trials at 500, 700 and 1,000, 250 at 1,500 through 3,000 on its grid, 120 at 5,000 and 10,000, 40 at 30,000, and 204 at 100,000. At the largest size it cycles 12 independently solved payload stopping positions over the 204 locator trials. P99 uses the nearest-rank convention. The results exclude optional stateless orientation traffic and rare collision escape epochs. These sample sizes do not resolve extremely rare terminal failures.

**Table 9:** Exploratory single-stream simulation results for alternative
locator and checking designs. Entries are framed mean / P99
B/difference [6, Sec. 3].

| Design | Key B | $`d=1000`$ | $`d=10000`$ |
| :--- | :--- | :--- | :--- |
| Optimized triadic Haar BCH-3, G24 | 8 | 9.32 / 9.77 | 9.17 / 9.28 |
| Optimized radial BCH-6 | 8 | 9.72 / 11.86 | 8.96 / 9.12 |
| Optimized BCH-4 Ferrari | 8 | 9.92 / 11.65 | 9.09 / 9.20 |
| MET-GearHaar | 8 | 9.32 / 9.77 | 8.66 / 8.82 |
| Optimized triadic Haar BCH-3, G24 | 32 | 34.72 / 36.01 | 34.21 / 34.61 |
| Optimized radial BCH-6 | 32 | 35.72 / 43.54 | 33.85 / 33.85 |
| MET-GearHaar | 32 | 34.72 / 36.01 | 34.44 / 35.13 |

At $`d=100000`$, the multi-edge-type simulation study reports a MET-GearHaar narrow-key mean of 7.79 B/difference and P99 of 7.81 B/difference for the 1,024-cell handoff. The 2,048-cell handoff gives 8.19 and 8.20 respectively. The reported wide-key MET result is 33.22 and 33.31. These constitute a separate simulation track. The values depend on the proposed subband representation and interleaver. No production wire format or independently measured executable implements these results in the supplied source snapshot.

**Spurious local decoding.** For a uniformly distributed vector of $`k`$ field syndromes over $`q=2^L`$, the probability of representing exactly $`j`$ distinct nonzero roots, $`1\le j\le k`$, is

```math
P_{k,j}=\binom{q-1}{j}q^{-k}. \tag{44}
```

A full-capacity candidate therefore has approximate probability $`1/k!`$. An independent three-bit check reduces the model probability by eight. For a depth-$`h`$ Haar interval containing $`M_h`$ eligible nonzero roots, conditional on compatible high first-syndrome bits, the corresponding idealized expression is

```math
P^{\rm Haar}_{k,j,h}=
 \frac{\binom{M_h}{j}}{2^{kL-h}},
 \qquad
 P^{\rm Haar}_{k,k,h}\simeq\frac{2^{-(k-1)h}}{k!}.
```

Actual overloaded cells need not have uniform syndrome distributions. The independent finite-field stress test found 28 passing proposals in 4,096 trials for a depth-one BCH-3 cell containing five items, and one in 2,048 at depth three [7, Sec. 4.2].

The local-cascade simulation at $`d=1000`$ reports 68.33% spurious cascades for untagged radial BCH-6, 5.67% for its four-bit variant, and 0.33% for four-bit Haar BCH-3. With the proposed one-bit neighbor-witness procedure, it reports no observed cascades in 300 radial trials and 600 Haar trials across $`d=100`$ and $`1000`$ [6, Sec. 1.1]. These are observed proposal and cascade outcomes. They are not silent-corruption probabilities after the global verification barrier.

For the radial independence approximation, $`\sum_{i=1}^{20000}p_i^6/720`$ is approximately $`4.142\cdot10^{-5}`$ at offset one and $`9.510\cdot10^{-7}`$ at offset three. Dirty retries and correlated roots prevent interpreting these sums as certified session bounds.

**Zen 5 prototype execution versus analytical projections.** Pre-implementation Zen 5 cycle models at $`N=10^6,d=1000`$ projected $`11.58`$ ms ingestion and $`0.88`$ ms decoding for narrow Haar ($`15.64`$ ms and $`1.06`$ ms for wide Haar) [7, Sec. 13.7]. In the standalone C++20/AVX-512 prototypes at $`d=1000`$ (stateful mode), the 128-group executable (`G128`) measured $`0.574`$ ms 1T / $`0.804`$ ms 8T decode on 8-byte keys and $`0.818`$ ms 1T / $`0.700`$ ms 8T decode on 32-byte keys (with $`3.93`$ ms 8-byte / $`6.61`$ ms 32-byte eight-thread $`N=10^6`$ ingestion), while the 32-group executable (`G32`) measured $`0.601`$ ms 1T / $`0.466`$ ms 8T decode on 8-byte keys [8, 9]; large-$`d`$ ($`d=100{,}000`$) back-to-back comparisons appear in Table 13 of Section 9. In the certified unified `ocelot_sync_*` (`OCSY` 1.0) 9980X dataset under fixed `max_diff` $`=100{,}000`$ and oracle-free `blind_geom16` retry scheduling (Table 14, Section 9), eight-worker borrowed-slice synchronization achieves $`9.728`$ B/diff payload ($`9.856`$ B/diff datagram; $`28.48`$ ms encode, $`14.65`$ ms local ingest, $`24.67`$ ms decode) at $`d=1{,}000`$ and $`9.187`$ B/diff payload ($`9.293`$ B/diff datagram; $`32.21`$ ms encode, $`14.58`$ ms local ingest, $`221.75`$ ms decode) at $`d=100{,}000`$ on 8-byte keys, and $`34.784`$ B/diff payload ($`39.02`$ ms encode, $`15.14`$ ms local ingest, $`81.25`$ ms decode) at $`d=1{,}000`$ and $`33.046`$ B/diff payload ($`50.32`$ ms encode, $`15.21`$ ms local ingest, $`389.56`$ ms decode) at $`d=100{,}000`$ on 32-byte keys (stateless mode cuts $`d=100{,}000`$ decode to $`119.71`$ ms on 8-byte and $`148.04`$ ms on 32-byte keys by eliminating borrowed-slice binary-search lookups during orientation).

### 8.3. Downstream Application(s)

Haar refinement is suited to bandwidth-constrained WAN synchronization where the marginal cost of another transmitted byte is high and a stable upper tail is desirable. At $`d=1000`$, the independent narrow-key Haar mean corresponds to approximately $`1.18`$ times the raw key width. The wide-key mean corresponds to approximately $`1.07`$ times its raw width. These outcomes motivate a sub-$`1.2`$ design objective over appropriate operating ranges.

An intermittently connected endpoint can preserve the immutable prefix, advance its decoder when another packet arrives, and discard speculative work without disturbing application state. The small-difference results show why a universal sub-$`1.2`$ guarantee would be inappropriate.

### 8.4. Proved Theorems and Machine-Checked Formalizations

**Theorem 8.1 (Exact Haar reconstruction and bit elision).** For a fixed binary-coordinate prefix of length $`h`$, the high $`h`$ bits of a child's first power sum are determined by its cardinality parity. Odd signed modular item tags determine this parity even when the signed count is zero. For a linear binary split, the right-child parity is also determined by the parent first syndrome.

*Proof.* All child elements have the same high coordinates. Their XOR is zero at even cardinality and the common prefix at odd cardinality. Reducing an odd signed contribution modulo two removes its sign and gives one. For a splitting functional $`f`$, binary linearity gives

```math
f\left(\bigoplus_{x\in I}x\right)
 =\bigoplus_{x\in I}f(x)
 =\left\lvert I_1\right\rvert\bmod2.
```

The other child's complete tuple follows from (36). ∎

**Proposition 8.2 (Exact dyadic occupancy inflation).** For $`M=2^\ell+s`$ as above, the probability that two independently uniform locators share a leaf is

```math
\sum_i p_i^2=\frac{2^\ell-s/2}{2^{2\ell}}.
```

Relative to an equiprobable $`M`$-leaf partition, the inflation is $`(1+x)(1-x/2)`$ with $`x=s/2^\ell`$, and its maximum is $`9/8`$.

*Proof.* Sum the squared probabilities of the $`2^\ell-s`$ unsplit leaves and the $`2s`$ half-width leaves. The resulting concave quadratic attains its maximum at $`x=1/2`$. ∎

**Higher-syndrome compression.** Fix a depth-$`h`$ affine bucket and write its elements as $`a+y`$, where $`y\in W`$, $`\dim_{\mathbb{F}_2}W=m=L-h`$. Let $`Y_j=\bigoplus y^j`$ and let $`P`$ denote parity. Direct binomial expansion gives

```math
\begin{align}
S_1&=Pa+Y_1, \tag{45} \\
S_3&=Pa^3+a^2Y_1+aY_1^2+Y_3, \tag{46} \\
S_5&=Pa^5+a^4Y_1+aY_1^4+Y_5. \tag{47}
\end{align}
```

A child stored in shifted coordinates can be translated back before the parent-child XOR operation. These identities alone do not show that the higher moments can be shortened.

**Theorem 8.3 (Higher-syndrome linear-compression criterion).** Define

```math
B_3(y,z)=y^2z+yz^2,\qquad
 B_5(y,z)=y^4z+yz^4,
```

and

```math
r(W)=\dim_{\mathbb{F}_2}\operatorname{span}
 \{(B_3(y,z),B_5(y,z)):y,z\in W\}.
```

For unrestricted additive bucket contents, conditional on the available parity and $`Y_1`$, the exact number of linearly removable bits of $`(Y_3,Y_5)`$ is $`2L-r(W)`$. For the fields considered here,

```math
m>L/2+2\quad\Longrightarrow\quad r(W)=2L. \tag{48}
```

*Proof.* The two power maps are quadratic Boolean maps. Their additive defects are precisely the displayed polarizations. Modulo their joint span, the maps become binary linear and their sums are therefore determined by $`Y_1`$. Conversely, the four-element configuration $`\{0,y,z,y+z\}`$ has zero parity and first sum and realizes the two polarizations. Taking binary combinations generates the complete conditional variation space.

If this span is proper, trace duality gives $`c,e`$, not both zero, such that the polarization of

```math
f(y)=\operatorname{Tr}(cy^3+ey^5)
```

vanishes on $`W`$. The radical of its alternating form is the kernel of

```math
cy^2+(cy)^{2^{L-1}}+ey^4+(ey)^{2^{L-2}}.
```

Raising to the fourth power and using $`y^{2^L}=y`$ yields

```math
e^4y^{16}+c^4y^8+c^2y^2+ey.
```

This nonzero linearized polynomial has at most 16 roots and radical dimension at most four. A totally isotropic subspace of an $`L`$-dimensional alternating form with radical dimension at most four has dimension at most $`(L+4)/2`$. This contradicts the hypothesis in (48). ∎

For the low-polynomial-bit subspaces, the independent audit obtains joint rank 96 at $`(L,m)=(48,20)`$ and $`(48,33)`$, and rank 128 at $`(64,24)`$ and $`(64,49)`$. At $`(48,16)`$ it obtains rank 90, leaving six linearly removable bits [7, Sec. 8.5]. A genuine embedded subfield of dimension $`m\mid L`$ is another exception. Each power remains in that subfield. Proper subfields have dimension at most $`L/2`$. The MET construction changes the later field and partitions before encoding, so it is outside the flat-field hypothesis of Theorem 8.3.

**Proposition 8.4 (Quartic resolvent).** A factorization $`f(X)=(X^2+aX+b)(X^2+cX+d)`$ over a characteristic-two field implies that $`P=b+d`$ satisfies (42).

*Proof.* Coefficient comparison gives $`a+c=\sigma_1`$, $`ac+P=\sigma_2`$, $`ad+bc=\sigma_3`$, and $`bd=\sigma_4`$. Expansion yields

```math
\sigma_3^2+\sigma_1\sigma_3P+\sigma_1^2\sigma_4=acP^2.
```

Substitute $`ac=\sigma_2+P`$ and collect terms. For a candidate $`P`$ with $`\sigma_1\ne0`$, solve $`Z^2+\sigma_1Z+\sigma_2+P=0`$ for $`a,c`$, then obtain $`b=(\sigma_3+aP)/\sigma_1`$ and $`d=P+b`$. Check $`bd=\sigma_4`$ and both quadratic factors. The $`\sigma_1=0`$ case can use the linearized quartic form. ∎

**Proposition 8.5 (Exact overload counting and rollback).** Let $`H`$ be the binary syndrome matrix of an eligible domain of size $`M`$, including parity when required. Write $`A_w`$ for the number of weight-$`w`$ words in $`\ker H`$. For a uniformly selected true support of size $`n`$, the probability of a distinct candidate of degree $`j\le k`$ is

```math
\frac{1}{\binom Mn}\sum_{w>0}A_w
 \binom{w}{n-h_w}\binom{M-w}{h_w},
 \qquad h_w=\frac{n+j-w}{2}, \tag{49}
```

provided candidate supports through degree $`k`$ are unique. Invalid binomial arguments contribute zero. A speculative peeler with exact residual restoration preserves the received-equation invariant independently of whether its proposals are correct.

*Proof.* The symmetric difference of the true and candidate supports is a kernel word of weight $`w`$. Their intersection has size $`h_w`$. Choose the $`n-h_w`$ true-only positions inside the kernel word and the intersection outside it. Candidate uniqueness prevents double counting. With parity and the BCH distance condition, every nonzero kernel word has weight at least $`2k+2`$. Hence an actual degree $`k+1`$ cannot masquerade as a degree at most $`k`$.

For rollback, let $`Y`$ be the immutable received equations, $`S`$ the sketch map, and $`C`$ the tentative support. Store the invariant $`R=Y-S(C)`$. A tentative extension $`T`$ changes this to $`R-S(T)=Y-S(C+T)`$. Exact restoration of the previous decision log restores both $`C`$ and $`R`$. No candidate need be exposed to the caller while this invariant is maintained. ∎

There are concrete ambiguous inputs. In polynomial-basis integer notation, the eight elements $`8,\ldots,15`$ have $`S_1=S_3=S_5=0`$. Thus $`\{8,9,10,11,12\}`$ and $`\{13,14,15\}`$ have equal syndromes and parity. The audit supplies an analogous degree-six example using the 16 elements $`16,\ldots,31`$ [7, Sec. 4.3]. A checkpoint policy must allow for these local ambiguities.

Two independently sampled uniform odd-valued digest pairs coincide with probability $`2^{-126}`$. The probability that an incorrect signed candidate passes `DualVtc128` verification depends on its discrepancy coefficients and their dependence on the verification terms; no general per-candidate or multi-retry probability bound is established here.

Within the active 34-theorem `OcelotBounds` Lean 4 suite, four primary declarations directly formalize core Plane-1 wire and field identities of this section [4]:

- `OcelotBounds/SyncSplitParity.lean`: `sync_haar_split_right_child_conservation` certifies exact zero-bit child parity recovery, prefix restoration, right-child XOR conservation, and depth-dependent `0x7`/`0x1` check masking across all depths $`h\in\{1,\ldots,15\}`$; `sync_zero_locator_parity_disambiguation` certifies exact separation of $`\varnothing`$ vs. $`\{0\}`$ and $`\{u\}`$ vs. $`\{0,u\}`$.
- `OcelotBounds/SyncGf48Poly0x2D.lean`: `gf48_0x2d_two_pass_clmul_reduction_exact` certifies exact two-pass `0x2D` carryless folding across all $`2^{96}`$ 96-bit inputs and exact nibble-spread squaring across all $`2^{48}`$ 48-bit inputs; `irreducible_x48_x5_x3_x2_1` certifies irreducibility of $`x^{48}+x^5+x^3+x^2+1`$ and the exact 9-multiply plus final square Itoh–Tsujii multiplicative inverse chain.

The remaining two-plane analytical results in this section (Proposition 8.2, Theorem 8.3, Proposition 8.4, and Proposition 8.5) remain outside the 34-theorem Lean 4 audit.

### 8.5. Broad Parametric and Hardware Generalizations

The refinement tuple may include any additive collection of moments and metadata. A parent with $`m`$ children generally needs $`m-1`$ independent child tuples, with the remaining child derived by subtraction. Binary, triadic-root binary, radial, and mixed multi-edge-type schedules can coexist when each equation has an unambiguous prefix interpretation.

Polynomial-basis multiplication permits delayed reduction on CPUs and programmable logic. SIMD implementations can partition keys into radix tiles, accumulate lowest-level moments locally, and perform unit-stride rollup. GPU implementations can use independent blocks for partition leaves. FPGA and ASIC designs can separate the power-generation pipeline from the aggregation banks. A SmartNIC can maintain the immutable prefix and a finite rollback log, reporting failure when its journal capacity is exceeded.

## 9. [INV-O7] Prefix-Compatible Partition Trees, Aggregate Buckets, Nullspace Projection, and Stateless Orientation

### 9.1. The Innovation

After locator discovery, the receiver knows the payload matrix columns. Plane 2 can therefore employ sparse equations that would not independently identify their contributing items.

**One-child partition forest.** For the original eight-tree construction, let $`H_0(u),\ldots,H_7(u)`$ be deterministic locator-dependent paths. Accumulate one global XOR of payloads and one finest-level payload bucket per path. Following bottom-up rollup, emit one shared root and then one child per binary split, alternating among the eight trees. The other child is

```math
Y_{\rm right}=Y_{\rm parent}\oplus Y_{\rm left}.
```

Each prefix refines a partition while retaining all previous equations. Eleven independent dense $`\mathbb{F}_{256}`$ rows supply extension-field rank completion.

**Peeling and degree-two chain inactivation.** Reconstruct the current leaf partition matrix and queue degree-one rows. Each such row directly determines one payload. Remove that column from its other equations. When this process stalls, choose an inactive variable, preferentially from a degree-two row. A degree-two equation then expresses the other variable in terms of the inactive variable. Continue along the resulting chains, retaining symbolic expressions for the final substitution pass.

If the reduced binary system has nullspace basis $`N`$ and a particular solution $`X_0`$, solve the dense equations using equation (20), now over $`\mathbb{F}_{256}`$. Sparse elimination, inactivation and extension-field rank completion are separate operations. Their measured costs depend on the variable-selection policy.

**Two-block vectorized Haar-ribbon.** An alternative `2x8-VHR` design uses two stationary Haar arrays [6, Sec. 2.2]. Each key selects an aligned block of eight slots in each array. Within each block, an eight-bit mask of weight at least three selects payload XOR destinations. The reported experimental mean mask weight is 4.6, corresponding to effective mean column degree 9.2.

At dyadic levels $`\ell\ge3`$,

```math
(2^\ell+j)\bmod8=j\bmod8.
```

The stationary parent mapping therefore preserves the lane index. The construction can refine blockwise while retaining the relevant binary row spaces. The two block selections are distinct from the number of physical cache lines touched. An eight-slot 16-bit payload block occupies 16 bytes, whereas eight 192-bit payloads occupy 192 bytes.

**Slot-invariant 128-group three-write aggregate-bucket construction and top-down disjoint-leaf Haar transform.** The initial grouped design used $`(G_{\mathrm{grp}},Q)=(32,4096)`$, while the 128-group architecture scales to $`(G_{\mathrm{grp}},Q)=(128,1024)`$, preserving the exact total sparse slot count with zero aggregate-table expansion (and, in the historical standalone prototypes using depth-9 local trees at $`G_{\mathrm{grp}}=32`$ vs. depth-7 local trees at $`G_{\mathrm{grp}}=128`$, preserving the exact allocated local-tree node slot count):

```math
G_{\mathrm{grp}}\cdot 3\cdot Q
 = 128\cdot 3\cdot 1024 = 32\cdot 3\cdot 4096 = 393{,}216\text{ slots},\quad
 128\cdot 18\cdot 256 = 32\cdot 18\cdot 1024 = 589{,}824\text{ prototype node slots}. \tag{50}
```

In shipped `ocelot_sync_*` at $`G_{\mathrm{grp}}=128`$, each group $`g\in\{0,\ldots,127\}`$ allocates three aggregate tables of $`Q=1{,}024`$ entries (covered by the 48 KiB lazy dirty bitset `p2_dirty[6144]`), backing 18 depth-8 ($`256`$-leaf) local trees per group ($`128\cdot 18\cdot 256 = 589{,}824`$ total local *leaves*, expanded six trees at a time in reusable scratch) and nine depth-10 ($`1{,}024`$-leaf) global coupling trees total. Every item computes

```math
g(u)\in\{0,\ldots,G_{\mathrm{grp}}-1\},\qquad
 i_0(u),i_1(u),i_2(u)\in\{0,\ldots,Q-1\},
```

and performs exactly three sparse updates

```math
T[g(u),j,i_j(u)]\leftarrow
 T[g(u),j,i_j(u)]\oplus v,\qquad j=0,1,2. \tag{51}
```

The dense equations are accumulated separately.

After ingestion each aggregate address contributes to three global and six local logical trees. Across the three tables this yields nine global trees and 18 local trees per group. The expansion paths are functions of the group, table, address, and tree number. If $`T_s`$ denotes the linear aggregation matrix and $`E`$ the subsequent expansion, the actual binary payload matrix is

```math
M_{\rm payload}=ET_s.
```

The three ingestion writes consequently implement more logical incidences than three ordinary independent partition trees.

For $`b_r`$ transmitted binary equations, the shipped unified `ocelot_sync_*` engine (`sync_p2_global_budget`, zero floating-point instructions) allocates

```math
G_{\mathrm{prod}}(b_r)
 =\min\Bigl(b_r,\; 6133,\; \max\bigl(2048,\;\left\lceil 32\sqrt{b_r}\right\rceil\bigr)\Bigr) \tag{52}
```

global equations (computed via pure-integer $`\operatorname{isqrt}(1024 b_r)`$), mapping global ordinal $`k\in\{1,\ldots,6133\}`$ to its 1-based binary row index by the division-free piecewise rule $`b_{\mathrm{glob}}(k)=k`$ for $`1\le k\le 2048`$ and $`b_{\mathrm{glob}}(k)=\left\lfloor (k-1)^2/1024\right\rfloor+1`$ for $`2049\le k\le 6133`$ (`sync_p2_glob_ord_to_b`). Distinct parameterizations were used in the earlier standalone studies: the `G128` prototype used $`G_{128}(b_r)=\min(b_r,\;208+\left\lceil \sqrt{324 b_r}\right\rceil)`$ (base 208, $`a=18`$), the `G32` prototype used $`G_{32}(b_r)=\min(b_r,\;\left\lceil \sqrt{256 b_r}\right\rceil)`$ ($`a=16`$), and the initial analytical study evaluated $`G_{20}(b_r)=\min(b_r,\;\left\lceil \sqrt{400 b_r}\right\rceil)`$ ($`a=20`$, computed via integer square root of $`400 b_r`$). Across all schedules, the remaining equations are local: the first $`G_{\mathrm{grp}}-1`$ local equations establish the independent group roots (with the final group root deduced from the global XOR), subsequent local refinements alternate among groups and their 18 local trees, and global refinements alternate among the nine global trees.

**Top-down disjoint-leaf Haar transform and ZMM-slab-major block elimination.** After ordering columns by group, the local system is block diagonal, $`L=\operatorname{diag}(L_0,\ldots,L_{G_{\mathrm{grp}}-1})`$. Because Stage-2A dense block elimination costs $`O(G_{\mathrm{grp}}(d/G_{\mathrm{grp}})^3) = O(d^3/G_{\mathrm{grp}}^2)`$, raising $`G_{\mathrm{grp}}`$ from $`32`$ to $`128`$ shrinks per-group occupancy at $`d=100{,}000`$ from $`n_g\approx 3125`$ (seven 512-bit ZMM slabs) to $`n_g\approx 781.25`$ ($`\mu+8\sigma=1004\le 1024`$, two ZMM slabs), reducing leading-order Stage-2A dense bit-operation count by a model-predicted factor of $`16\times`$ under the balanced $`O(d^3/G_{\mathrm{grp}}^2)`$ cubic cost model. Furthermore, before assembling each local or global binary matrix, an invertible $`O(\text{leaves})`$ top-down $`\mathbb{F}_{2}`$ row transform subtracts each refined left-child row from its parent in place ($`R_{\mathrm{right}}\leftarrow R_{\mathrm{parent}}\oplus R_{\mathrm{left}}`$), converting nested Haar prefix equations into pairwise-disjoint active leaf intervals with zero row-space change and eliminating the $`1.44`$ MiB/worker bottom-up `w_gmat` buffer. Each group stores its 64-byte-contiguous ZMM-slab-major matrix and performs `VPTERNLOGQ` ($`k=6`$/$`k=4`$ Gray-table) M4RI elimination to obtain

```math
v_i=v_i^{(0)}+N_iz_i,
```

packing each item's local nullspace row inline in a 128-bit `item_ng2` descriptor (backed by a shared 256 KiB overflow pool `kSyncNgHiPoolBytes` in shipped `ocelot_sync_*`, or 64 KiB in the earlier prototype, for the rare $`128 \lt c_g\le 256`$ tail, mean $`c_g\approx 46`$). Substituting into the global rows and the 11 dense $`\mathbb{F}_{256}`$ completion rows yields

```math
\sum_iG_iN_iz_i=y_G-\sum_iG_iv_i^{(0)}, \tag{53}
```

with reduced core dimension

```math
c=d-\sum_i\operatorname{rank}(L_i). \tag{54}
```

To hold combined decoder engine arena plus eight-thread worker scratch strictly below $`16.00`$ MiB up to `max_diff` $`=100{,}000`$ (excluding optional owned key-index storage), shipped `SyncArenaPlan` (`src/core/ocelot_sync_arena.cpp`) overlays transient Plane-1 peeling buffers (`J`) and Plane-2 solving buffers (`Q2`) inside a single 64-byte-aligned caller workspace (sized to approximately $`15.75`$ MiB—exact $`16{,}515{,}776`$ B $`=15.7507`$ MiB, leaving $`261{,}440`$ B below $`16.00`$ MiB—on 32-byte stateless mode, using 128 KiB per encoder worker and 256 KiB per decoder worker scratch). In the earlier standalone `G128` C++20 prototype, `DecoderArena` instead used an aligned bump allocator restoring its cursor to `persist_mark` between phases, with role-dependent pre-alignment worker array sizes at capacity $`100{,}000`$ of $`188{,}792`$ B (ordinary worker) / $`428{,}552`$ B (Worker 0) for 8-byte keys and $`184{,}552`$ B / $`408{,}376`$ B for 32-byte keys.

**Orientation modes and one-bit modulo-4 stateless cancellation.** The recovered locator and payload vectors alone identify $`\Delta=A\triangle B`$ without distinguishing $`A\setminus B`$ from $`B\setminus A`$. Shipped `ocelot_sync_*` supports three orientation modes: (1) stateful owned arena hash table (`max_keys > 0`, default flags), (2) stateful borrowed sorted slice (`max_keys > 0` with `OCELOT_SYNC_FLAG_BORROW_SORTED`, zero internal key-index RAM, $`O(\log\left\lvert B\right\rvert)`$ binary search), and (3) stateless one-bit modulo-4 cancellation (`max_keys == 0`, zero local key table). The standalone prototype implemented stateful lookup via its own `LocalSetIndex`, whereas cold-database callback lookup (`ocelot_sync_lookup_key_fn_t`) is a separate interface from archived revision `42faa370`'s `LOOKUP32` profile that can likewise be adapted to classify recovered candidate keys.

In stateless mode, the sender appends one modulo-4 orientation bit $`a_{\mathrm{hi},r}=\lfloor(|A\cap C_r|\bmod 4)/2\rfloor\in\mathbb{F}_{2}`$ to each Plane-2 binary support $`C_r`$ (and to the eight bit-sliced supports of each of the 11 $`\mathbb{F}_{256}`$ dense rows, contributing at most 88 binary equations) [1, 2, 7, 8]. Once Plane 1 recovers $`\Delta`$, the receiver knows $`n_r=|\Delta\cap C_r|`$ and its own two-bit counter $`b_{4,r}=|B\cap C_r|\bmod 4`$. Writing $`z_i=\mathbf{1}_{B\setminus A}(x_i)\in\mathbb{F}_{2}`$ for $`x_i\in\Delta`$, every shared key $`x\in A\cap B\cap C_r`$ cancels identically modulo 4 in $`|A\cap C_r|-|B\cap C_r| = n_r - 2\sum_{i\in\Delta\cap C_r} z_i`$. Since $`|A\cap C_r|+|B\cap C_r|\equiv n_r\pmod 2`$, the receiver reconstructs $`a_{4,r}=(2\,a_{\mathrm{hi},r})\mathbin{\mid}((b_{4,r}+n_r)\bmod 2) \equiv |A\cap C_r|\pmod 4`$ and obtains the exact $`\mathbb{F}_{2}`$ RHS bit (`sync_stateless_rhs_bit`)

```math
\bigoplus_{i\in\Delta\cap C_r} z_i
 = e_r
 := a_{\mathrm{hi},r}\oplus
    \left\lfloor\frac{(b_{4,r}+n_r)\bmod 4}{2}\right\rfloor
 = \left\lfloor\frac{(n_r - a_{4,r} + b_{4,r})\bmod 4}{2}\right\rfloor
 \in \mathbb{F}_{2}. \tag{55}
```

Appending $`e_r`$ as one extra bit ($`P_v+1`$ RHS bytes) shares the binary M4RI elimination pass across both payload and orientation equations for the $`B_r`$ binary rows, after which dense completion (`sync_dense_complete`) solves the up to $`H=11`$ dense $`\mathbb{F}_{256}`$ payload equations and a separate binary orientation system of up to $`8H\le 88`$ rows. The exact pre-framing orientation cost is $`B_r+8H`$ bits (measured in Table 12 as $`+1.10`$ B/difference at $`d=10`$, $`+0.22`$ B/difference at $`d=100`$, and $`+0.13`$–$`0.14`$ B/difference across $`d\in[1{,}000,100{,}000]`$).

### 9.2. Algorithmic Impact

The original synthesis attributed approximately 62.4% ordinary singleton recovery to an eight-tree design. The later audits distinguish ordinary peeling from inactivation. With roughly $`d`$ total binary rows, eight incidences per column give mean row degree near eight. The Poisson singleton fraction is approximately $`8e^{-8}=0.002684`$. The independent measurement at $`d=1000`$ finds 0.308% ordinary singleton recovery and a mean 383.37 inactive variables [7, Sec. 9].

**Table 10:** Independent research measurements of original eight-tree
and grouped payload systems. RAM is approximate square binary-core
storage, in decimal units. The grouped experiment uses $`Q=4096`$
[7, Secs. 9–10].

| $`d`$ | Trials | Eight-tree core | Eight-tree RAM | Grouped core | Grouped RAM |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 100 | 1,000 | 39.16 | 192 B | 100 | 1.25 KB |
| 1,000 | 500 | 383.37 | 18.37 KB | 640.01 | 51.2 KB |
| 10,000 | 120 | 3,425.81 | 1.47 MB | 2,010 | 505 KB |
| 100,000 | 12 | 33,453.25 | 139.89 MB | 6,344.58 | 5.03 MB |

At $`d=100000`$ ($`G_{\mathrm{grp}}=32`$, $`Q=4096`$), equation (54) gives a measured mean of 6,344.58 remaining variables. The corresponding square bit-matrix estimate is

```math
\frac{6344.58^2}{8\cdot10^6}\simeq5.03\ \mathrm{MB}.
```

The mean total payload-row count is 100,008.583. At $`d=1000`$, the grouped design has mean total 1,000.070 rows. At a starting budget of 989 binary rows, 466 of 500 grouped trials have nullity 11, 33 have nullity 12, and one has nullity 13. The original eight-tree distribution has 352, 127, 17, and four trials at nullities 11 through 14 respectively.

The combined grouped architecture requires its structured decoder. At $`d=100000`$, applying generic global inactivation to the expanded graph gives a mean core of 59,646.3 variables in the same audit. The block elimination is central to the smaller result.

**Table 11:** Proposed grouped Haar arena model, in decimal MB.
These are prospective allocation calculations, excluding a separate
local membership index [7, Sec. 11].

| Capacity | Key B | Aggregate $`Q`$ | Encoder | Decoder |
| :--- | :--- | :--- | :--- | :--- |
| 1,000 | 8 | 64 | 0.042 | 0.361 |
| 1,000 | 32 | 64 | 0.217 | 0.728 |
| 100,000 | 8 | 4,096 | 2.590 | 28.77 |
| 100,000 | 32 | 4,096 | 13.673 | 51.15 |

The 5.03 MB reduced matrix is only part of the proposed decoder workspace. The larger allocation includes sketches, residuals, locator records, queues, and elimination scratch. The large model reserves 7,040 reduced variables and 4,096 variables for the largest local group.

For $`Q=4096`$, aggregate expansion can perform $`3\cdot32\cdot4096\cdot9=3538944`$ updates. At $`Q=64`$ it can perform 55,296. The resulting work is

```math
O(N)+O(32Q\cdot27)+O(M)
```

for $`M`$ encoded tree positions. Three writes per key describes the sparse ingestion phase.

With $`B_r`$ binary equations and $`H`$ dense $`\mathbb{F}_{256}`$ equations, the one-bit modulo-4 stateless extension costs at most $`B_r+8H`$ bits before framing ($`23`$, $`135`$, $`1,260`$, and $`12,510`$ bytes at $`d=100,1000,10000,100000`$ for $`H=11`$, $`B_r=d-11`$, versus $`0.210`$ B/difference for an alternative $`\mathbb{F}_{3}`$ sign-plane study [6]).

Tables 12 and 13 summarize the standalone Zen 5 (`AMD Ryzen Threadripper 9980X`) C++20/AVX-512 prototype evaluation comparing $`G_{\mathrm{grp}}=128`$ ($`Q=1024`$) against $`G_{\mathrm{grp}}=32`$ ($`Q=4096`$). The historical prototype verification reports recorded 98 `ASan+UBSan` sessions, 448 release stress sessions with an armed zero-allocation trap, and 540 wire trials (totaling 1,086 recorded sessions in the original report snapshot; the later standalone prototype harness expanded the wire sweep to 860 configured trials across five modes) covering $`d\in\{0,1,10,100,1000,10000,100000\}`$, four directional skews, all-zero raw key $`x=0`$, zero whitened locator $`u_{48}=0`$, and `DualVtc128` tamper rejection, with zero `%zmm` stack spills in the audited hot kernels and zero floating-point instructions [8, 9].

**Table 12:** Standalone `Gold G12` ($`G_{\mathrm{grp}}=128`$, $`Q=1024`$,
$`1,408`$ B MTU, $`16`$ B header, $`16`$ B opening `DualVtc128`)
consumed stream-prefix wire accounting (B at $`d=0`$ and B/difference
for $`d \gt 0`$: final-repetition latency-sweep points for the four lossless
columns, multi-trial wire-sweep means for the 30 B $`P_v=24`$ control
column; lossless multi-trial means noted below) and peak eight-thread
`DecoderArena` memory (MiB $`=2^{20}`$ B) [8, 9].
Full emitted MTU datagrams occupy multiples of $`1,408`$ B (e.g., one
$`1,408`$ B datagram for $`d\le 100`$ on 8-byte keys).

| $`d`$ | 8B Stf | 8B Stl | 32B Stf ($`P_v\!=\!26`$) | 32B Stl | 30B Ctrl ($`P_v\!=\!24`$) | 8T DecArena (8B / 32B) |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 0 | 41.0 B | 42.0 B | 65.0 B | 66.0 B | 63.0 B | — |
| 10 | 12.90 | 14.00 | 41.70 | 42.80 | 39.30 | — |
| 100 | 10.50 | 10.72 | 34.82 | 35.04 | 33.75 | — |
| 1,000 | 9.52 | 9.65 | 34.01 | 34.15 | 32.00 | 0.83–0.84 / 0.63 MiB |
| 10,000 | 8.91 | 9.04 | 33.54 | 33.67 | 31.54 | 1.96–1.98 / 2.09–2.11 MiB |
| 100,000 | 8.89 | 9.03 | 33.31 | 33.44 | 31.30 | 13.10–13.30 / 15.34–15.53 MiB |

Table 12 reports consumed stream-prefix bytes (charging the stopping prefix plus 16-byte frame headers and the 16-byte opening `DualVtc128`; at $`d=0`$, the 41.0 B charged stopping prefix resides inside one emitted 1,408 B MTU datagram): the four lossless columns (`8B Stf/Stl`, `32B Stf/Stl`) report final-repetition wire measurements from the latency sweep, whereas the 30 B control column ($`P_v=24`$) reports the multi-trial wire-sweep mean. The corresponding multi-trial stateful / stateless means in [9] are $`10.83`$ / $`11.05`$ (8 B) and $`35.75`$ / $`35.97`$ (32 B) at $`d=100`$, $`9.53`$ / $`9.66`$ (8 B) and $`34.04`$ / $`34.18`$ (32 B) at $`d=1{,}000`$, $`8.92`$ / $`9.04`$ (8 B) and $`33.54`$ / $`33.67`$ (32 B) at $`d=10{,}000`$, and $`8.92`$ / $`9.05`$ (8 B) and $`33.32`$ / $`33.44`$ (32 B) at $`d=100{,}000`$. At $`d=100{,}000`$, default $`G_{\mathrm{grp}}=128`$ ($`a=18`$) matches $`G_{\mathrm{grp}}=32`$ on 8-byte keys ($`8.89`$ B/difference $`=1.111\times`$ stateful headline; $`9.03`$ B/difference $`=1.129\times`$ stateless) and is within $`+0.02`$ B/difference ($`+0.06\%`$) on lossless 32-byte keys ($`33.31`$ / $`33.44`$ B/difference $`=1.041\times`$ / $`1.045\times`$ vs. $`33.29`$ / $`33.42`$ for $`G_{\mathrm{grp}}=32`$, while the separate $`a=20`$ parameterization attains $`33.29`$ B/difference). At matching cardinality $`d=1{,}000`$, these standalone stateful consumed prefixes ($`9.52`$ and $`34.01`$ B/difference) are $`30.9\%`$ below acknowledged `ocelot_stream_*` `PAIR3_21B` ($`13.77`$ B/difference) and $`24.2\%`$ below `KEY256_PAIR3` ($`44.84`$ B/difference); as an illustrative cross-cardinality comparison, the $`d=100{,}000`$ prefixes are $`35.4\%`$ and $`25.7\%`$ below those $`d=1{,}000`$ acknowledged streaming figures. Moving from $`G_{\mathrm{grp}}=32`$ to $`G_{\mathrm{grp}}=128`$ cuts eight-thread `DecoderArena` memory by $`48.0\%`$–$`52.2\%`$ (from $`27.39`$–$`29.88`$ MiB to $`13.10`$–$`15.53`$ MiB, strictly below $`16.00`$ MiB) with zero change to $`N=10^6`$ `EncArena` memory ($`5.97`$ MiB 1T / $`8.60`$ MiB 8T for 8 B; $`34.62`$ MiB 1T / $`39.88`$ MiB 8T for 32 B). Across all 128 local solves plus the global core solve at $`d=100{,}000`$, hardware `RDTSC` counts $`83.5`$ Mcyc total M4RI work ($`\approx 20`$ ms on an uncontended Zen 5 core).

**Table 13:** Standalone Zen 5 back-to-back $`G_{\mathrm{grp}}=128`$ ($`Q=1024`$)
versus $`G_{\mathrm{grp}}=32`$ ($`Q=4096`$) best-of-run latencies at
$`d=100{,}000`$ and $`N=10^6`$ ingestion under concurrent host background
CPU load ($`\approx 1.67\times`$–$`2.30\times`$ wall-clock inflation),
paired with `RDTSC`-calibrated quiet-host estimates
[8, 9]. Single-thread best-of-run speedup is
$`2.44\times`$–$`3.14\times`$ on 8-byte keys and $`2.05\times`$ on 32-byte
stateful ($`1.31\times`$ by mean on 32-byte stateless: $`175.20\to 134.00`$ ms mean, $`145.34\to 123.70`$ ms best).

| Workload | $`G_{\mathrm{grp}}=32`$ | $`G_{\mathrm{grp}}=128`$ | Measured | Quiet-host estimate |
| :--- | :--- | :--- | :--- | :--- |
| 1T Decode 8B Stateful ($`d=100\text{k}`$) | 182.19 ms | 74.68 ms | $`2.44\times`$ | $`109.4 \to 44.8`$ ms |
| 1T Decode 8B Stateless ($`d=100\text{k}`$) | 188.82 ms | 60.17 ms | $`3.14\times`$ | $`109.5 \to 34.9`$ ms |
| 1T Decode 32B Stateful ($`d=100\text{k}`$) | 199.69 ms | 97.59 ms | $`2.05\times`$ | $`122.0 \to 59.6`$ ms |
| 8T Decode 8B Stateful ($`d=100\text{k}`$) | 50.01 ms | 34.17 ms | $`1.46\times`$ | $`32.4 \to 13.8`$ ms (est. $`2.35\times`$; proj. $`9.5`$ ms) |
| 8T Decode 32B Stateless ($`d=100\text{k}`$) | 91.36 ms | 46.01 ms | $`1.99\times`$ | $`40.0 \to 20.1`$ ms |
| 8T Ingest $`N=10^6`$ (8B Stateful) | 9.11 ms | 3.93 ms | $`2.32\times`$ | $`\approx 2.8`$ ms |
| 8T Ingest $`N=10^6`$ (32B Stateful) | 15.82 ms | 6.61 ms | $`2.39\times`$ | $`\approx 5.2`$ ms |

**Table 14:** Certified quiet pinned Zen 5 (`AMD Ryzen Threadripper 9980X`,
single-CCD `taskset -c 56--63`, GCC 13.3 `-O3`, PGO off)
one-way rateless synchronization (`ocelot_sync_*`, `OCSY` 1.0,
`OCELOT_SYNC_PROFILE_GOLD`, $`\mathrm{MTU}=1{,}408`$ B, zero feedback
packets, $`N\approx 10^6`$, workload-independent fixed `max_diff`
$`=100{,}000`$, oracle-free `blind_geom16` retry schedule, 5
repetitions/cell, 100% `exact_match`) from
`results/ocelot_sync_9980x.jsonl` [3]. Datagram bytes
include 16 B frame headers (+16 B `DualVtc128` on Frame 0); payload
bytes exclude headers. Times (`Enc`, `Loc`, `Dec`) are medians in milliseconds. All four modes use $`0.00`$ MiB internal key index;
`Dec+8T` reports combined decoder engine plus 8-worker scratch.

| Key / Mode | $`d`$ | Fr. | Dgram (B/d) | Payload (B/d) | Enc | Loc | Dec | Dec+8T |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 8B Borrowed | 0 | 1 | 1,408 (—) | 1,376 (—) | 28.60 | 14.65 | 15.00 | 12.42 MiB |
| 8B Borrowed | 100 | 1 | 1,408 (14.080) | 1,376 (13.760) | 28.46 | 14.64 | 14.96 | 12.42 MiB |
| 8B Borrowed | 1,000 | 7 | 9,856 (9.856) | 9,728 (9.728) | 28.48 | 14.65 | 24.67 | 12.42 MiB |
| 8B Borrowed | 10,000 | 67 | 94,336 (9.434) | 93,248 (9.325) | 29.22 | 14.64 | 74.45 | 12.42 MiB |
| 8B Borrowed | 36,721 | 230 | 323,840 (8.819) | 320,144 (8.718) | 29.88 | 14.47 | 138.31 | 12.42 MiB |
| 8B Borrowed | 100,000 | 660 | 929,280 (9.293) | 918,704 (9.187) | 32.21 | 14.58 | 221.75 | 12.42 MiB |
| 8B Stateless | 0 | 1 | 1,408 (—) | 1,376 (—) | 33.25 | 17.56 | 15.10 | 12.51 MiB |
| 8B Stateless | 100 | 1 | 1,408 (14.080) | 1,376 (13.760) | 33.37 | 17.57 | 15.86 | 12.51 MiB |
| 8B Stateless | 1,000 | 7 | 9,856 (9.856) | 9,728 (9.728) | 33.79 | 17.95 | 16.80 | 12.51 MiB |
| 8B Stateless | 10,000 | 67 | 94,336 (9.434) | 93,248 (9.325) | 33.17 | 17.84 | 27.09 | 12.51 MiB |
| 8B Stateless | 100,000 | 660 | 929,280 (9.293) | 918,704 (9.187) | 36.37 | 17.84 | 119.71 | 12.51 MiB |
| 32B Borrowed | 0 | 1 | 1,408 (—) | 1,376 (—) | 39.12 | 15.17 | 27.15 | 15.56 MiB |
| 32B Borrowed | 100 | 3 | 4,224 (42.240) | 4,160 (41.600) | 39.37 | 15.14 | 35.56 | 15.56 MiB |
| 32B Borrowed | 1,000 | 25 | 35,200 (35.200) | 34,784 (34.784) | 39.02 | 15.14 | 81.25 | 15.56 MiB |
| 32B Borrowed | 10,000 | 245 | 344,960 (34.496) | 341,024 (34.102) | 40.18 | 15.48 | 182.40 | 15.56 MiB |
| 32B Borrowed | 100,000 | 2,374 | 3,342,592 (33.426) | 3,304,592 (33.046) | 50.32 | 15.21 | 389.56 | 15.56 MiB |
| 32B Stateless | 0 | 1 | 1,408 (—) | 1,376 (—) | 44.36 | 18.37 | 25.08 | 15.75 MiB |
| 32B Stateless | 100 | 3 | 4,224 (42.240) | 4,160 (41.600) | 43.80 | 18.48 | 25.03 | 15.75 MiB |
| 32B Stateless | 1,000 | 25 | 35,200 (35.200) | 34,784 (34.784) | 43.75 | 18.40 | 26.72 | 15.75 MiB |
| 32B Stateless | 10,000 | 245 | 344,960 (34.496) | 341,024 (34.102) | 44.89 | 18.42 | 37.88 | 15.75 MiB |
| 32B Stateless | 100,000 | 2,491 | 3,506,793 (35.068) | 3,466,921 (34.669) | 56.17 | 18.25 | 148.04 | 15.75 MiB |

**Unified `ocelot_sync_*` (`OCSY` 1.0) certified 9980X summary.** Across all 194 unique records in `results/ocelot_sync_9980x.jsonl` (schema `ocelot_sync_v1`, 100% `exact_match`, fixed `max_diff` $`=100{,}000`$, and oracle-free `blind_geom16` retry scheduling with zero peeking at true $`d`$), combined decoder engine arena plus eight-thread worker scratch stays strictly below $`16.00`$ MiB ($`12.42`$ MiB = $`13{,}019{,}200`$ B on 8-byte borrowed, $`12.51`$ MiB = $`13{,}119{,}872`$ B on 8-byte stateless, $`15.56`$ MiB = $`16{,}312{,}256`$ B on 32-byte borrowed, and $`15.75`$ MiB = $`16{,}515{,}776`$ B on 32-byte stateless, with $`0.00`$ MiB internal key index) [1, 3]. In Table 14, sender encoding (`Enc`, encompassing encoder initialization, batch ingestion, and accumulated frame emission) and local receiver ingestion (`Loc`) run across eight pinned CCD-7 workers, while `Dec` uses up to eight workers (running sub-stages serially below $`d=512`$ for local group elimination, $`\lt 2{,}048`$ items for global substitution, and $`\lt 1{,}024`$ items for commit recovery) and includes all `blind_geom16` retry checkpoints up to convergence. On single-thread execution (`taskset -c 1`), decoder engine arenas occupy $`10.67`$ MiB (8-byte borrowed), $`10.76`$ MiB (8-byte stateless), $`13.81`$ MiB (32-byte borrowed), and $`14.00`$ MiB (32-byte stateless); selecting the optional owned hash index on 8-byte keys at workload cardinality $`N\approx 1{,}000{,}000`$ with configured benchmark capacity `max_keys` $`=1{,}100{,}064`$ ($`N+\mathtt{max\_diff}+64`$, sizing the power-of-two table to $`4{,}194{,}304`$ slots = $`37{,}748{,}736`$ B) adds $`36.00`$ MiB reported separately under `dec_index_bytes` and yields $`202.31`$ ms 1T decode at $`d=100{,}000`$ (versus $`295.10`$ ms 1T borrowed and $`191.84`$ ms 1T stateless). Across runtime x86-64 ISA tiers at $`N\approx 10^6`$, $`d=1{,}000`$ (1T, borrowed mode), `OCELOT_ISA_AVX512_GFNI_VAES` accelerates `ocelot_sync_*` encoding (`Enc`: initialization, batch ingestion, and frame emission) from $`237.21`$ ms (8-byte) and $`404.36`$ ms (32-byte) scalar to $`35.99`$ ms ($`6.6\times`$) and $`50.04`$ ms ($`8.1\times`$), with `AVX2` at $`98.21`$/$`116.82`$ ms, `AVX2_GFNI` at $`92.47`$/$`109.14`$ ms, and `AVX512` at $`44.01`$/$`63.59`$ ms. Implementation source auditing and guarded full-scale adversarial qualification recorded zero hot-path heap allocations and zero silent false reconciliations across $`2{,}000{,}000`$ `ocelot_sync_*` sessions ($`3{,}000{,}000`$ combined sessions across both engines) [1, 2, 3].

### 9.3. Downstream Application(s)

A geo-replicated database can derive a group number from an immutable record identifier, update three aggregate locations per item, and reuse the aggregate representation during snapshot reconciliation. The receiver can schedule independent local solves across worker threads and retain a smaller global coupling system.

The same approach applies to content inventories, replicated object metadata, archival catalogs, and large CRDT histories. A lightweight receiver that cannot retain a full local key index can still recover the direction of each difference using (55). At large difference sizes, the application should provision explicit limits for group overflow, rank deficiency and rollback work.

### 9.4. Proved Theorems and Machine-Checked Formalizations

**Theorem 9.1 (Prefix-compatible partition equivalence).** A shared global XOR followed by one transmitted child for every binary split spans the same binary row space as the current leaf partitions of all trees, accounting for their common root. Refinement preserves every previously available row.

*Proof.* Initially each tree root equals the common XOR. Replace a parent row $`p`$ by two children $`l,r`$ with $`p=l+r`$. The old parent and one new child span both new children, and conversely the two children span the old parent and the transmitted child. Induct over the ordered splits of every tree. ∎

**Theorem 9.2 (Dense nullspace completion).** For a binary matrix with nullity $`\nu`$, $`H`$ independent uniformly distributed $`\mathbb{F}_{2^w}`$ rows complete its column rank with probability

```math
P_{\rm full}(\nu,H)=
 \begin{cases}
 \displaystyle\prod_{i=0}^{\nu-1}(1-2^{w(i-H)}),&\nu\le H,\\
 0,&\nu>H.
 \end{cases}
```

*Proof.* A full-column-rank binary nullspace basis remains full column rank over the extension field. Projection of a uniform dense row through that basis is uniform on the $`\nu`$-dimensional coordinate space. The projected $`H\times\nu`$ matrix has independent uniform entries. Its successive columns must avoid spans of sizes $`1,2^w,\ldots,2^{w(\nu-1)}`$ inside an ambient space of size $`2^{wH}`$. ∎

At $`w=8`$ and $`\nu=H=11`$, the probability is approximately 0.99607849. Theorem 9.2 is strictly an analytical uniform-field model: both the standalone prototype (`gf48_bch.hpp`) and shipped `ocelot_sync_*` (`sync_locator_batch`) map zero dense coefficient bytes to nonzero elements of $`\mathbb{F}_{256}^\times`$, so this uniform-field expression does not directly establish an implementation success probability. In the large simulation the binary ranks are calculated by packed elimination, while extension-field completion is sampled from this conditional distribution using nested stopping events; the reported simulation overhead is therefore a statistical result under the uniform-heavy-row model.

**Theorem 9.3 (Jensen empty-row bound).** Consider a Poissonized forest of disjoint-partition trees with $`R`$ rows, tree row fractions $`\alpha_t \gt 0`$ summing to one, and per-item participation probabilities $`p_t`$, assuming equiprobable assignment among rows within each tree $`t`$. Let $`\overline K=\sum_tp_t`$. The expected empty-row fraction satisfies

```math
f_0=\sum_t\alpha_t
       \exp\left(-\frac{dp_t}{R\alpha_t}\right)
 \ge\exp\left(-\frac{d\overline K}{R}\right). \tag{56}
```

*Proof.* Under equiprobable assignment within tree $`t`$, each row in tree $`t`$ has Poisson mean $`dp_t/(R\alpha_t)`$ and empty probability $`\exp(-dp_t/(R\alpha_t))`$ (with heterogeneous within-tree row probabilities, convexity of $`e^{-x}`$ turns the first equality in (56) into a lower bound $`\ge`$, preserving the final inequality). Because $`e^{-x}`$ is strictly convex, Jensen's inequality with weights $`\alpha_t`$ yields the bound, with equality when all within-tree assignments are uniform and all normalized loads $`p_t/\alpha_t`$ are equal. ∎

For $`R=d`$, reaching an empty fraction of at most $`0.25\%`$ requires $`\overline K\ge\log400\simeq5.9915`$. An integer regular design therefore needs at least six incidences in this model. The exact expected empty leaves of a dyadic partition with $`2^\ell+s`$ leaves are

```math
(2^\ell-s)(1-2^{-\ell})^d+
 2s(1-2^{-\ell-1})^d.
```

Empty rows cannot increase rank. The grouped and vectorized constructions change the relation between physical writes and logical incidences, which is why the ordinary one-slot-per-scatter interpretation of (56) does not directly bound them.

**Theorem 9.4 (Stateless orientation from payload rank).** Suppose all difference keys are recovered and the stacked binary and extension-field payload matrix has full column rank over $`\mathbb{F}_{2^w}`$. One high count bit per binary support, together with $`w`$ such bits for each dense coefficient row, determines every direction uniquely.

*Proof.* Modulo four,

```math
a_C-b_C\equiv n_C-2\sum_{i\in C}z_i.
```

The receiver reconstructs the missing low bit from parity, so division of the even difference by two produces the well-defined binary equation (55).

Suppose two sign vectors satisfy all these equations. Their binary difference annihilates every binary payload row and every bit plane of every dense coefficient row. It therefore annihilates the entire extension-field matrix when regarded as a binary vector inside $`\mathbb{F}_{2^w}`$. Full column rank forces the difference to be zero. ∎

The independent audit verified 16 small arithmetic sessions using actual field operations, nonzero random payloads, forced zero locators, three common keys, alternating signs, modulo-four orientation and simulated wrapping verification. All 16 recovered the specified support, payload and direction. These tests used the original eight-tree payload arrangement to isolate arithmetic and orientation correctness [7, Sec. 14].

Within the active 34-theorem `OcelotBounds` Lean 4 suite, `OcelotBounds/SyncMod4Orient.lean` directly formalizes the stateless modulo-4 orientation core of this section via two primary theorems [4]:

- `sync_stateless_1bit_mod4_rhs_exact` proves equation (55) identically for all nonnegative counts $`(c,r,\ell)\in\mathbb{N}^3`$ (cancelling arbitrary shared multiplicity $`c`$);
- `sync_haar_disjoint_leaf_and_m4ri_orientation_sound` proves disjoint-leaf XOR parity preservation, equal-dimension $`\mathbb{F}_{2}`$ row-elimination invariance, exact unit-pivot orientation projection, and algebraic inconsistency of an all-zero row paired with RHS $`1`$.

(Archived revision `42faa370` separately included a related elementary modulo-4 theorem in `V2SlpbSrIrs.lean`.) Theorems 9.1–9.3 and the full two-plane extension-field matrix-rank completion step of Theorem 9.4 remain analytical results outside the 34-theorem Lean 4 audit.

### 9.5. Broad Parametric and Hardware Generalizations

A forest can use an arbitrary number of partition trees, nonuniform participation, different branching factors, multilevel aggregates, or heterogeneous local group sizes. A general $`m`$-ary split can transmit $`m-1`$ independent children. Dense equations can operate over other extension degrees or on several payload coordinate systems. The bit-plane sign proof extends directly to binary extension fields.

A CPU implementation can use word-packed elimination and cache-resident multiplication tables. GPUs can execute local systems concurrently. FPGA designs can implement streaming sparse updates and a reusable dense elimination unit. ASIC and SmartNIC realizations can place aggregate tables in banked memory, separate expansion from ingestion, and expose only verified reconciliation results. The group count, table capacity, dense-row count and maximum reduced core must be included in the implementation's resource model.

## 10. Cross-Cutting Machine-Checked Formal Verification Ledger and Hardware/Protocol Generalization Matrix

### 10.1. Lean 4 verification ledger

The active proof project (`proofs/ocelot_bounds/`, distributed under `BSD-3-Clause`) specifies `leanprover/lean4:v4.35.0-rc2`, has zero Mathlib dependency, and enables warning-as-error checking. Its `AxiomAudit.lean` explicitly inventories 31 primary and three supplemental declarations (34 audited theorems across nine modules). It checks declaration type, uniqueness, expected list length, and transitive axioms using `Lean.collectAxioms`; the only permitted standard axioms are `propext`, `Classical.choice`, and `Quot.sound` [4].

**Table 15:** Complete active `OcelotBounds` audited module ledger
(31 primary + 3 supplemental = 34 theorems across nine modules).
Declaration identifiers and hypotheses appear in
Sections 3, 4, 8, and
9. Archived revision `42faa370` separately audited
five two-flight theorems in `V2SlpbSrIrs.lean`
(Section 5).

| Module | Primary | Supplemental | Total | Scope |
| :--- | :--- | :--- | :--- | :--- |
| `Sampler.lean` | 5 | 1 | 6 | Products, initial cell, brackets, Q24 transition |
| `Gf64Poly0x1B.lean` | 6 | 0 | 6 | $`\mathbb{F}_{2^{64}}`$ (`0x1B`), reduction, trace, inverse |
| `Peeling.lean` | 4 | 0 | 4 | Signed residual preservation |
| `BchPairCell.lean` | 5 | 0 | 5 | PAIR3, modular symmetry, whitening |
| `PinSketch.lean` | 4 | 1 | 5 | Power sums, locator recurrence, zero key |
| `Summary.lean` | 1 | 1 | 2 | Conditional directional commitment |
| `SyncSplitParity.lean` | 2 | 0 | 2 | Haar wire split parity, zero-locator parity |
| `SyncGf48Poly0x2D.lean` | 2 | 0 | 2 | $`\mathbb{F}_{2^{48}}`$ (`0x2D`) fold, irreducibility, 9-mul inverse |
| `SyncMod4Orient.lean` | 2 | 0 | 2 | 1-bit mod-4 RHS, disjoint-leaf and M4RI soundness |
| **Total (active)** | **31** | **3** | **34** | Nine modules (zero Mathlib) |

The audit's primary order assigns entries 1–5 to `Sampler`, 6–11 to `Gf64Poly0x1B`, 12–15 to `Peeling`, 16–20 to `BchPairCell`, 21–24 to `PinSketch`, 25 to `Summary`, 26–27 to `SyncSplitParity`, 28–29 to `SyncGf48Poly0x2D`, and 30–31 to `SyncMod4Orient`. Supplemental entries 32–34 are respectively `q24_step_progress_and_monotone`, `cnt8_signed_unit_injective`, and `candDiffWeight_eq_iff_exact_sets`. Archived revision `42faa370` instead carried the five two-flight theorems of `V2SlpbSrIrs.lean` (Section 5) in primary positions 26–30 (33 audited theorems in that snapshot).

The repository reports zero admitted proofs (`sorry`), zero custom axioms, and zero `Lean.ofReduceBool`/`native_decide` compiler-trust axioms across all 34 audited declarations [4].

### 10.2. Two-plane rateless analytical proof portfolio

**Table 16:** Research proof boundaries and conditions for reproduction.

| Construction | Established property | Essential condition |
| :--- | :--- | :--- |
| Two-plane subtraction | Common-key cancellation | Identical item maps at both peers |
| Projected locator collision | Exact probability (29) | Uniform random permutation without replacement |
| Early acceptance | Cauchy–Schwarz counting bound | Specified error experiment and normalization |
| Shared interleaving | Exact minimax formula (35) | Specified finite requirement collection |
| Haar refinement | One-child recovery and first-sum elision | Known coordinate prefix and parity |
| Higher moments | Full conditional linear rank in (48) | Flat binary-extension field and subspace dimension |
| Transactional peeling | Exact restoration of residual equations | Immutable input and complete rollback state |
| Payload projection | Conditional dense completion probability | Independent uniform extension-field rows |
| Grouped payload | Reduced dimension (54) | Consistent local systems and correct factorization |
| Stateless signs | Unique directional recovery | Complete support and full payload column rank |

While `SyncSplitParity.lean`, `SyncGf48Poly0x2D.lean`, and `SyncMod4Orient.lean` now formally verify the concrete Plane-1 wire split, $`\mathbb{F}_{2^{48}}`$ field arithmetic, zero-locator parity, and stateless mod-4 orientation equations, the broader synthesis targets `UniversalUnknownDStoppingBound`, `TwoPlaneHomomorphicCancellation`, and `PrefixMonotoneDyadicNullspaceProjection` remain analytical results outside the 34 audited Lean 4 declarations.

The separately established correction for a zero locator is

```math
b_0=(\left\lvert A\right\rvert\bmod2)\oplus(\left\lvert B\right\rvert\bmod2)
       \oplus(\left\lvert R_{\rm nz}\right\rvert\bmod2),
```

where $`R_{\rm nz}`$ is the recovered nonzero locator support and the ordinary projection is collision-free on the difference. If $`b_0=1`$, the decoder adds the zero-locator column. Its payload mappings must be defined at zero. A zero payload is itself valid. The original zero key and the transformed zero locator are separate cases.

### 10.3. Production framing and protocol boundaries

**Table 17:** Wire headers for shipped one-way rateless `ocelot_sync_*`
(`OCSY` 1.0), streaming `ocelot_stream_*` (`OCL1`/`OCLC`),
and archived `42faa370` two-flight synchronization. Multibyte
integers are little-endian [1, 2].

| Frame | Offsets | Fields in order |
| :--- | :--- | :--- |
| `OCSY` 1.0, 16 B | 0, 4, 5, 6, 7 | Magic `0x5953434F` (`"OCSY"`), major 1, minor 0, `key_bytes` ($`8/16/32`$), wire flags (`0x01` stateless, `0x02` `G24`) |
| (active rateless) | 8, 12, 14 | 32-bit HKDF `session_tag32`, 16-bit `frame_seq`, 16-bit `bit_len` |
|  | 16–31 (Frame 0) | 16-byte opening `DualVtc128` (`vtc0`, `vtc1` LE64) preceding packed bitstream body |
| `OCL1` / `OCLC` | 0..47 / 0..15 | Streaming anchor (`0x314C434F`, 48 B) and continuation (`0x434C434F`, 16 B) coded-cell headers |
| `OCSY`, 48 B | 0, 4, 5, 6, 7 | Archived `42faa370` two-flight magic `OCSY`, major 1, minor 0, profile, flight flags |
| (archived 2-flight) | 8, 12, 16 | 32-bit parameters, 32-bit payload length, 64-bit sender count |
|  | 24, 28, 32, 40 | 32-bit odd-forced guard, 32-bit session tag, low and high 64-bit VTC words |
| `OCSR`, 16 B | 0, 4, 5, 6 | Archived `42faa370` request magic `OCSR` (`0x5253434F`), profile, request flags, 16-bit auxiliary |
| (archived 2-flight) | 8, 12 | 32-bit request parameters, 32-bit request MAC |

In the shipped one-way rateless `OCSY` 1.0 format, Frame 0 carries the 16-byte `DualVtc128` digest at offsets 16–31 immediately before the packed bitstream body (32 B opening overhead; 16 B header on continuation frames, zero trailing bytes beyond `ceil(bit_len/8)`). The earlier standalone `Gold G12` prototype used the same opening digest placement with a 16-bit magic `0x4F57` (little-endian bytes `57 4F` at offsets 0–1). In the archived `42faa370` two-flight protocol, the decoded feedback structure occupies 32 bytes in the C99 interface (serialized to 16 bytes on wire), the `SLPB8` parameter word packs band (bits 0–11), cubes (12–17), layers (18–22), and tier (23–25), and a 32-byte exporter binds the keyed header and request tags. In both engines, an algebraically insoluble or verifier-mismatched instance fails closed without mutating caller output.

### 10.4. Hardware and parametric implementation matrix

**Table 18:** Implementation alternatives and invariant interfaces.
GPU and dedicated hardware columns describe disclosed design
possibilities.

| ID | Scalar and SIMD | GPU or dedicated hardware | Interoperability invariant |
| :--- | :--- | :--- | :--- |
| O1 | Integer square root, vector gathers | Cursor pipelines, slab banks | Integer rounding and sentinel |
| O2 | CLMUL, GFNI, polynomial arithmetic | Fixed XOR solver, inversion engine | Field basis, trace and tag width |
| O3 | RS feedback, additive FFT, GF4 scan | Retimed remainder registers and parallel projections | Layer ordering and transform basis |
| O4 | Packed payloads, lookup chains | Wide multiplier and quotient lanes | Locator packing and collision policy |
| O5 | Permutation and row scheduler | Independent plane engines | Session mapping and cumulative schedule |
| O6 | Shared powers, contiguous XOR | Leaf accumulators and rollback journal | Subband identity, parity and equations |
| O7 | Packed elimination and dense projection | Parallel local solvers and banked aggregates | Column construction and sign supports |

The unified production source isolates nine ISA backends—scalar, SSSE3 (`ocelot_kernels_ssse3.cpp`, compiled with `-mssse3 -mpclmul` populating all 15 stream and sync slots on SSSE3+PCLMUL hosts), AVX2, AVX2 with GFNI, AVX-512, AVX-512 with GFNI and VAES, baseline `ARMv8.0-A` NEON (`+simd+nocrypto`), ARM64 with PMULL and AES, and WebAssembly SIMD128—plus a dedicated pure-SSSE3 fallback translation unit (`ocelot_sync_ssse3.cpp`, compiled with `-mssse3 -mno-pclmul -mno-aes`) used when `PCLMULQDQ` is absent so `ocelot_sync_*` still accelerates on pure-SSSE3 hosts while delegating streaming slots to scalar fallbacks. The unified `OcelotKernelTable` has 15 function slots: nine `ocelot_stream_*` slots (1–9) and six `ocelot_sync_*` slots (10–15: `sync_ingest_tile`, `sync_locator_batch`, `sync_bch3_batch`, `sync_binary_factor`, `sync_binary_backsub`, and `sync_recover_tile`) [1, 2]. The receiver can select a local implementation independently of its peer, provided arithmetic and serialization agree.

The formal results certify algebraic models. CPU dispatch, release binary behavior, parser safety, allocation discipline, runtime callback behavior, and concrete pseudorandom-distribution assumptions remain separate engineering obligations. Similarly, the original and grouped research payload solvers require independent rank and resource testing at the supported capacities.

## 11. Prior Art Positioning, Academic Citations, and Attribution

**Polynomial and sparse reconciliation.** Minsky, Trachtenberg, and Zippel developed characteristic-polynomial set reconciliation with nearly optimal communication [26]. Goodrich and Mitzenmacher introduced IBLTs [27]. Eppstein, Goodrich, Uyeda, and Varghese studied efficient reconciliation without prior context [28]. The present disclosures retain homomorphic subtraction while specifying integer cursor arithmetic, additional local moments, and conditional verification mechanisms.

**BCH sketches and transaction relay.** The secure-sketch literature establishes the algebraic context for PinSketch [29]. Minisketch implements BCH-based set reconciliation, and Erlay and BIP 330 apply reconciliation to Bitcoin transaction announcements [30, 31, 32]. This paper identifies the particular combination of Packet-0 syndromes, universal cell-zero accounting, deterministic trace splitting, bounded orientation, and continued rateless peeling.

**Rateless and rate-compatible sketches.** Yang, Gilad, and Alizadeh's SIGCOMM 2024 work supplies the rateless IBLT foundation [33]. Lázaro and Matuz study rate-compatible set reconciliation [35]. Klausen, Pagh, and Walzer's Stuffed IBLTs and the linear sketches of Liu, Xu, Yang, and Zhou provide relevant contemporary comparisons for low-redundancy reconciliation [36, 37]. The two-plane dyadic-Haar disclosures address the specific interaction of unknown-size prefix generation, bijective key whitening into coupled locator and payload planes, odd-valued dual modular verification, and 128-group disjoint-leaf binary elimination.

**Finite-field transforms and historical context.** The wider Stage-1 transform follows the additive polynomial-basis approach of Lin, Chung, and Han [34], paired at small widths with centered self-reciprocal Reed–Solomon polynomial division and 128-byte wide-plane SIMD retiming [1]. The published SIMD table-lookup, patent, and litigation references in Section 1 [19, 20, 21, 22, 23] are included to document the engineering motivation for public defensive disclosure. No conclusion about infringement, patent validity, or the legal priority of a particular claim is drawn here.

**Reproducibility and scope.** The unified `catid/ocelot` repository (certified technical reference revision `4018a7f61ca586337714d5d2314ace001072d799`, short `4018a7f6`) provides the 61-export `ocelot_stream_*` and one-way rateless `ocelot_sync_*` (`OCSY` 1.0) C99/C++20 implementation, benchmark adapters, certified quiet pinned 9980X JSONL datasets (`results/ocelot_shootout_9980x.jsonl`, run `ocelot_9980x_344f4348`, 343 records; and `results/ocelot_sync_9980x.jsonl`, schema `ocelot_sync_v1`, 194 unique records), six mathematical chapters, the 34-theorem `OcelotBounds` Lean 4 formalization, and sanitizer/ISA audits [1, 2, 3, 4]. The archived repository snapshot `42faa370` preserves the two-flight `SLPB8`/`INDEXED46`/`CYCLIC32`/`LOOKUP32` reference implementation and five `V2SlpbSrIrs.lean` theorems, while the pre-integration design studies and standalone Zen 5 AVX-512 prototype reports (`G128` vs. `G32`) supply the analytical comparisons and comparative prototype measurements cited with explicit provenance in Sections 7–9 [5, 6, 7, 8, 9].

The exact integer tables, finite-field right inverse, published wire formulas, production benchmark aggregates, and audited theorem names have been checked against their respective supplied sources. Future deployments should repeat the implementation tests and benchmark measurements on their target hardware and validate collision recovery, rank failure, and bounded rollback independently.

**Closing disclosure.** The seven numbered constructions disclose complementary ways of reducing the communication and computation required for directional set reconciliation. Their reusable mathematical interfaces are deterministic incidence generation, algebraic subtraction, conditional root recovery, prefix-compatible refinement, rank-tested payload reconstruction, and verification before commitment. These interfaces permit independent implementations to evaluate each construction and its combinations under explicit correctness, resource, and wire-format conditions.

## References

1. C. A. Taylor. *Ocelot: SIMD-Accelerated Set Reconciliation*. Open-source C/C++ library (`BSD-3-Clause`), 2026, [https://github.com/catid/ocelot](https://github.com/catid/ocelot) (certified technical reference revision `4018a7f61ca586337714d5d2314ace001072d799`; archived two-flight snapshot at [github.com/catid/ocelot @ 42faa370](https://github.com/catid/ocelot/tree/42faa37083b1f7f53dbff0ec86128bf249fd1866)). Active unified implementation files include `README.md`, `include/ocelot.h`, `include/ocelot/ocelot.h`, `cmake/ocelot.map`, `src/core/ocelot_api.cpp`, `src/core/ocelot_sampler.hpp`, `src/core/ocelot_slab_builder.cpp`, `src/core/ocelot_gf64.hpp`, `src/core/ocelot_peel_decoder.cpp`, `src/core/ocelot_pinsketch.cpp`, `src/core/ocelot_wire.cpp`, `src/core/ocelot_sync_api.cpp`, `src/core/ocelot_sync_arena.cpp`, `src/core/ocelot_sync_prp.cpp`, `src/core/ocelot_sync_bch.cpp`, `src/core/ocelot_sync_plane1.cpp`, `src/core/ocelot_sync_plane2.cpp`, `src/core/ocelot_sync_m4ri.cpp`, `src/core/ocelot_sync_commit.cpp`, `src/internal/ocelot_kernels.hpp`, `src/internal/ocelot_sync_kernels.hpp`, and `src/kernels/ocelot_sync_ssse3.cpp`; archived two-flight reference files at `42faa370` include `src/core/ocelot_v2_slpb8.cpp`, `src/core/ocelot_v2_sr_irs.cpp`, and `src/core/ocelot_v2_t3_t5.cpp`.
2. C. A. Taylor. *Ocelot Mathematical Documentation*. Public repository documentation ([github.com/catid/ocelot](https://github.com/catid/ocelot)), 2026: `math.md`, `math_details.md`, `code_math.md`, and six active chapters under `docs/math/`: (1) `01-skip-samplers-and-radix-slab.md`, (2) `02-gf64-pair3-and-artin-schreier.md`, (3) `03-pinsketch-peeling-and-vtc.md`, (4) `04-lean4-theorems-isa-and-references.md`, (5) `05-rateless-sync-haar-bch3.md`, and (6) `06-grouped-payload-and-orientation.md`; plus archived two-flight chapter `05-algebraic-sync-slpb8-sr-irs-and-gf4.md` at revision `42faa370`.
3. C. A. Taylor. *Ocelot Benchmark Report*. `BENCHMARKS.md`, `results/ocelot_shootout_9980x.jsonl` (343 validated `OCELOT01` records, certified streaming run `ocelot_9980x_344f4348`), and `results/ocelot_sync_9980x.jsonl` (194 unique validated `ocelot_sync_v1` records, `OCELOT_SYNC_PROFILE_GOLD`, fixed `max_diff` $`=100{,}000`$, `blind_geom16` schedule) in [github.com/catid/ocelot](https://github.com/catid/ocelot), 2026; with archived two-flight shootout reports at revision `42faa370`.
4. C. A. Taylor. *OcelotBounds: Zero-Mathlib Lean 4 Formalization of Ocelot Algebraic Set Reconciliation*. `proofs/ocelot_bounds/` (`BSD-3-Clause`, [github.com/catid/ocelot](https://github.com/catid/ocelot)), 2026: `README.md`, `AxiomAudit.lean`, `lakefile.toml`, `lean-toolchain`, and nine active modules (34 audited theorems: `Sampler`, `Gf64Poly0x1B`, `Peeling`, `BchPairCell`, `PinSketch`, `Summary`, `SyncSplitParity`, `SyncGf48Poly0x2D`, and `SyncMod4Orient`); plus archived `V2SlpbSrIrs.lean` (five theorems) at revision `42faa370`.
5. C. A. Taylor. *Two-Plane Architecture Synthesis for Unknown-$`d`$ One-Way Rateless Set Reconciliation*. Author's pre-integration technical design study, 2026 (archival SHA-256 `640d86681c4c71b11a0740ec849b3f74abb970dee4befdc261d9d9da9e8df116`; surviving derivations, density-evolution thresholds, and two-plane equations are summarized in Sections 7–9 and realized in [1, 2]).
6. C. A. Taylor. *Algorithmic and SIMD Limit Study for Dyadic-Haar BCH-3 and Radial BCH-6 Set Reconciliation*. Author's pre-integration technical design study, 2026 (archival SHA-256 `57a615db70802b50be321d596ba59b94cc6b3a8817474a35b24eb63db193f83b`; exploratory neighbor-witness, Ferrari quartic, MET-GearHaar, and `2x8-VHR` simulation results are summarized in Sections 8–9).
7. C. A. Taylor. *Mathematical and Shared-Prefix Optimization Analysis for Two-Plane Rateless Set Reconciliation*. Author's pre-integration technical design study, 2026 (archival SHA-256 `7946a1aa7b95174c305796bccbaaa913b5e075ac3a99a9afc3f70b21ecc48b4b`; shared-prefix minimax interleaving, spurious local-proposal bounds, modulo-4 orientation, and grouped payload simulation summaries appear in Sections 7–9 and [2]).
8. C. A. Taylor. *Two-Plane Dyadic-Haar Rateless Set Reconciliation (`Gold G12`): Standalone Zen 5 C++20/AVX-512 Prototype Notes*. Author's pre-integration prototype verification notes, 2026 (archival SHA-256 `bcdfbe5d5122ecbf247cadb889f73afb53fc2b23d9ff3c00b9465cffcefeb1b0`; production realization shipped in `src/core/ocelot_sync_*.cpp` and documented in `docs/math/05--06` of [1, 2]).
9. C. A. Taylor. *128-Group Top-Down Disjoint-Leaf Haar Basis Transform and Multi-ISA Architecture for Two-Plane Set Reconciliation*. Author's pre-integration prototype verification notes, 2026 (archival SHA-256 `b2a7a81fcd72f1557c2f8a0f3408dad22939c0ab5aacb7274ff394b29019c204`; covers $`(G_{\mathrm{grp}},Q)=(128,1024)`$ vs. $`(32,4096)`$ comparison tables summarized in Section 9, with the unified 9-ISA implementation shipped in [1, 2]).
10. United States Code. [35 U.S.C. § 102, Conditions for Patentability: Novelty](https://www.law.cornell.edu/uscode/text/35/102).
11. European Patent Office. [European Patent Convention, Article 54, Novelty](https://www.epo.org/en/legal/epc/2020/a54.html).
12. World Intellectual Property Organization. Regulations under the Patent Cooperation Treaty. [Rule 33, Relevant Prior Art for the International Search](https://www.wipo.int/en/web/pct-system/texts/rules/r33), and [Rule 64, Prior Art for International Preliminary Examination](https://www.wipo.int/en/web/pct-system/texts/rules/r64).
13. C. Berrou, A. Glavieux, and P. Thitimajshima. *Near Shannon Limit Error-Correcting Coding and Decoding: Turbo-Codes. 1*. Proceedings of IEEE ICC, 1993. [doi:10.1109/ICC.1993.397441](https://doi.org/10.1109/ICC.1993.397441).
14. C. Berrou. *Error-Correction Coding Method with at Least Two Systematic Convolutional Codings in Parallel, Corresponding Iterative Decoding Method, Decoding Module and Decoder*. [US5446747A](https://patents.google.com/patent/US5446747A/en), August 29, 1995. Application 07/870,614. French priority 91 05280.
15. M. Luby et al. *Raptor Forward Error Correction Scheme for Object Delivery*. IETF [RFC 5053](https://www.rfc-editor.org/rfc/rfc5053), October 2007.
16. M. Luby et al. *RaptorQ Forward Error Correction Scheme for Object Delivery*. IETF [RFC 6330](https://www.rfc-editor.org/rfc/rfc6330), August 2011.
17. Digital Fountain, Inc. [IETF Intellectual Property Disclosure 734](https://datatracker.ietf.org/ipr/734/). Qualcomm Incorporated. [IETF Intellectual Property Disclosure 1958 concerning RFC 6330](https://datatracker.ietf.org/ipr/1958/).
18. Internet Engineering Task Force. *WebRTC Forward Error Correction Requirements*. [RFC 8854](https://www.rfc-editor.org/rfc/rfc8854.html), 2021.
19. W. Macy, E. Debes, Y.-K. Chen, and M. Yeung. *Method and Apparatus for Parallel Table Lookup Using SIMD Instructions*. Application 10/612,592, filed July 1, 2003. [US20040054879A1](https://patents.google.com/patent/US20040054879A1/en), March 18, 2004. [US7739319B2](https://patents.google.com/patent/US7739319B2/en), June 15, 2010.
20. J. S. Plank, K. M. Greenan, and E. L. Miller. "Screaming fast Galois field arithmetic using Intel SIMD instructions." *11th USENIX Conference on File and Storage Technologies (FAST '13)*, February 2013, pp. 299–306. [FAST 2013 paper](https://www.usenix.org/conference/fast13/technical-sessions/presentation/plank_james_simd).
21. M. H. Anderson and S. Mann. *Accelerated Erasure Coding System and Method*. StreamScale, Inc., application 13/341,833, filed December 30, 2011. [US8683296B2](https://patents.google.com/patent/US8683296B2/en), March 25, 2014.
22. J. S. Plank and K. M. Greenan. *Jerasure: A Library in C Facilitating Erasure Coding for Storage Applications, Version 2.0*. University of Tennessee Technical Report UT-EECS-14-721, 2014. [Revised public notice concerning GF-Complete and Jerasure](https://library.eecs.utk.edu/files/ut-eecs-14-721.pdf).
23. StreamScale, Inc. [Patent Owner's Notice Pursuant to 37 C.F.R. 42.8](https://ptacts.uspto.gov/ptacts/public-informations/petitions/1548093/download-documents?artifactId=mRbko9EGpMsbwHUEfDYY8dMDR1VEOoRmhXKnXYsWpyALjLMFcriqw9M), IPR2021-01408, December 13, 2021. Related matter identified as *StreamScale, Inc. v. Cloudera, Inc., et al.*, No. 6:21-cv-00198-ADA, Western District of Texas.
24. 3GPP. [NR: Multiplexing and Channel Coding](https://www.etsi.org/deliver/etsi_ts/138200_138299/138212/18.04.00_60/ts_138212v180400p.pdf). TS 38.212, version 18.4.0, Release 18.
25. European Telecommunications Standards Institute. [Intellectual Property Rights Policy and Standard Essential Patent Declarations](https://www.etsi.org/intellectual-property-rights). See also WIPO, [Standard Essential Patents](https://www.wipo.int/en/web/patents/topics/sep).
26. Y. Minsky, A. Trachtenberg, and R. Zippel. *Set Reconciliation with Nearly Optimal Communication Complexity*. IEEE Transactions on Information Theory, 2003. [doi:10.1109/TIT.2003.815784](https://doi.org/10.1109/TIT.2003.815784). See also the [CPISync implementation](https://github.com/trachten/cpisync).
27. M. T. Goodrich and M. Mitzenmacher. *Invertible Bloom Lookup Tables*. Allerton Conference on Communication, Control, and Computing, 2011. [doi:10.1109/Allerton.2011.6120248](https://doi.org/10.1109/Allerton.2011.6120248).
28. D. Eppstein, M. T. Goodrich, F. Uyeda, and G. Varghese. *What's the Difference? Efficient Set Reconciliation without Prior Context*. ACM SIGCOMM, 2011. [doi:10.1145/2043164.2018462](https://doi.org/10.1145/2043164.2018462).
29. Y. Dodis, L. Reyzin, and A. Smith. *Fuzzy Extractors: How to Generate Strong Keys from Biometrics and Other Noisy Data*. EUROCRYPT, LNCS 3027, pp. 523–540, 2004.
30. Bitcoin Core contributors. [Minisketch: PinSketch Set-Reconciliation Library](https://github.com/bitcoin-core/minisketch). Source and mathematical implementation documentation.
31. G. Naumenko, G. Maxwell, P. Wuille, A. Fedorova, and I. Beschastnikh. *Bandwidth-Efficient Transaction Relay for Bitcoin*. ACM CCS, 2019. [arXiv:1905.10518](https://arxiv.org/abs/1905.10518).
32. G. Naumenko and P. Wuille. [BIP 330: Transaction Announcements Reconciliation](https://bips.dev/330/). Bitcoin Improvement Proposal, assigned September 25, 2019.
33. L. Yang, Y. Gilad, and M. Alizadeh. *Practical Rateless Set Reconciliation*. ACM SIGCOMM, 2024. [doi:10.1145/3651890.3672219](https://doi.org/10.1145/3651890.3672219). [arXiv:2402.02668](https://arxiv.org/abs/2402.02668).
34. S.-J. Lin, W.-H. Chung, and Y. S. Han. *Novel Polynomial Basis and Its Application to Reed-Solomon Erasure Codes*. IEEE Symposium on Foundations of Computer Science, pp. 316–325, 2014. [doi:10.1109/FOCS.2014.41](https://doi.org/10.1109/FOCS.2014.41).
35. F. Lázaro and B. Matuz. *A Rate-Compatible Solution to the Set Reconciliation Problem*. [arXiv:2211.05472](https://arxiv.org/abs/2211.05472), 2022.
36. J. Klausen, R. Pagh, and S. Walzer. *Stuffed IBLTs: Optimal Linear Multiset Sketches*. [arXiv:2609.17487](https://arxiv.org/abs/2609.17487), September 2026.
37. T. Liu, R. Xu, T. Yang, and K. Zhou. *Linear Set Reconciliation with $`O(d)`$ Additive Redundancy*. [arXiv:2611.11409](https://arxiv.org/abs/2611.11409), November 2026.
