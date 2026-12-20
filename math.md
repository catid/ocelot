# Ocelot Mathematics — 5-Minute Overview

This page summarizes the algebraic, combinatorial, and cryptographic foundations behind **Ocelot** (`OCELOT_1.0`). Full derivations, concrete worked examples, all `33` audited Lean 4 theorems (`30` primary + `3` supplemental), and hardware kernel mappings live in [`math_details.md`](math_details.md), [`code_math.md`](code_math.md), and the five split chapters under [`docs/math/`](docs/math/).

---

## 1. The Set-Reconciliation Problem

Two peers hold finite sets $`A, B \subset \{0,1\}^{8K}`$ ($`K \in \{4, 8, 16, 32\}`$ bytes per key) whose symmetric difference $`\Delta = A \bigtriangleup B = (A \setminus B) \cup (B \setminus A)`$ has **unknown** cardinality $`d = \lvert \Delta \rvert \ll \lvert A \rvert, \lvert B \rvert`$.

Assigning sign $`\epsilon(x) = +1`$ to $`x \in A`$ and $`\epsilon(x) = -1`$ to $`x \in B`$, any additive homomorphism $`\Phi`$ into an Abelian group cancels the shared intersection $`A \cap B`$ automatically:

```math
\Phi(A) - \Phi(B) = \sum_{x \in A \setminus B} \Phi(x) - \sum_{x \in B \setminus A} \Phi(x).
```

Ocelot instantiates $`\Phi`$ across **three coordinated layers** carried in a 1-RTT frame stream (with optional continuation frames whenever $`d`$ exceeds the initial prefix):

1. **Scale-free integer skip sampling** (no prior guess of $`d`$, zero floating-point instructions).
2. **3-Core degree-2 algebraic `PAIR3` cells over $`\mathbb{F}_{2^{64}}`$** (resolving both 1-item and 2-item collisions in closed form via an Artin–Schreier linear solver).
3. **Optional Packet-0 `PinSketch` + $`\mathbb{Z}/2^{128}\mathbb{Z}`$ Verify-Then-Commit (`VTC`) barrier** (preventing pure-XOR kernel cancellations from committing caller outputs).

---

## 2. Scale-Free Pure-Integer Skip Sampling

Every item $`x`$ deterministically generates a strictly increasing finite sequence of coded-cell indices $`0 = c_0 \lt c_1 \lt \dots \le \mathtt{0xFFFFFFFE}`$ (terminating at `OCELOT_CELL_END = 0xFFFFFFFF`) via a session-keyed PRF (`SipHash-2-4-128` by default, or opt-in 10-round FIPS-197 `AES-128-MMO`) seeding a `SplitMix64` stream $`u_t \in [0, 2^{64} - 1]`$.

- **Universal Cell-0 Invariant:** Every item hits cell $`0`$. In the exact integer model (and in `cnt32` profiles, or `cnt8` profiles modulo `256`), subtracting Peer B's cell $`0`$ from Peer A's yields $`\mathrm{cell}[0].\mathrm{keyXor} = S_1(\Delta)`$ and $`\mathrm{cell}[0].\mathrm{count} \equiv \lvert A \rvert - \lvert B \rvert`$.
- **Telescoping Survival Probabilities:** If cell $`k`$ is hit independently with marginal probability $`\rho(k) = 1 - F(k-1)/F(k)`$ for a strictly increasing cumulative denominator $`F(k)`$, the non-hit survival probability from cell $`i`$ through $`i + s`$ telescopes cleanly:

```math
\prod_{k=i+1}^{i+s} \bigl(1 - \rho(k)\bigr) = \frac{F(i)}{F(i + s)}.
```

Ocelot provides four wire-pinned pure-integer schedules (zero IEEE-754 floating-point ops):

- **`PAIR3` default ($`\beta = 1.50`$, $`c = 1.0`$)**, **`BETA_120` ($`\beta = 1.20`$, $`c = 1.0`$)**, and **`SINGLETON` default (`BETA_162`, $`\beta = 1.62`$, $`c = 1.5`$):** Each approximates the ideal power-law inverse CDF with a deterministic `1.0 KiB` `Q24*Q15` table (`E[64]` indexed by `clz64(u)` times `M[256]` indexed by the top 8 fractional bits of $`u`$), executing two integer multiplications on nontrivial jumps.
- **`HARMONIC` ($`\beta = 2.00`$):** Exact Yang et al. denominator $`F(k) = (k+1)(k+2)`$ inverted via 128-bit division and 64-bit integer square root (`isqrt64`).

To keep random updates cache-hot without heap priority queues, Ocelot dispatches two zero-allocation ingestion paths: **L2-resident `Q24` sketches ($`\le 512\,\text{KiB}`$)** execute `ingest_q24_stream` (linear Cell-0 register hoisting + persistent 16-lane AVX-512 `VPEXPANDQ/D` streaming directly across `[1, max_cells)` followed by a final drain), while **larger sketches ($`\gt 512\,\text{KiB}`$) and `HARMONIC` schedules** sweep sequential **512-cell L1D radix slabs** backed by an `8 KiB` (`64 × 128 B`) arena cursor scratch buffer.

---

## 3. 3-Core Degree-2 `PAIR3` Cells over $`\mathbb{F}_{2^{64}}`$

Classical Rateless IBLTs only peel degree-1 cells, stalling on the **2-core** (the residual subhypergraph left after degree-1 peeling). Enabling direct degree-2 peeling lowers the stopping set to the **3-core**, cutting transmitted cells on `N = 1,000,000, d = 1,000` (`AMD Ryzen Threadripper 9980X`) to `624` cells (`13.77 B/diff`, or `13.14 B/diff` in `PAIR3_20B`) on `8 B` AES keys and `640` cells (`44.84 B/diff` with `AES-128-MMO`; `656` cells / `45.96 B/diff` with default `SipHash-2-4-128`) on `32 B` keys.

### Finite Field & Cubic Collision Equations

Ocelot fixes the canonical irreducible pentanomial over $`\mathbb{F}_2`$:

```math
P(T) = T^{64} + T^4 + T^3 + T + 1 \qquad (\mathtt{0x1B}).
```

For each key $`x`$, let $`\tilde{x}_0 \in \mathbb{F}_{2^{64}}`$ be its whitened 64-bit lane 0 (zero-extended identity for `4 B`/`8 B` keys, or a 1-round invertible Feistel whitening $`\tilde{x}_0 = x_0 \oplus F_{\mathrm{mix}}(x_{\text{upper}})`$ for `16 B`/`32 B` keys). Each `PAIR3` cell stores:

- Lane-0 sum $`s_1 = \bigoplus \tilde{x}_0`$ and cubic power sum $`s_3 = \bigoplus \tilde{x}_0^3`$ over $`\mathbb{F}_{2^{64}}`$.
- For `16 B`/`32 B` keys, upper-limb XOR sums $`\Delta_\ell = \bigoplus x_\ell`$ and cross-products $`M_\ell = \bigoplus \tilde{x}_0 x_\ell`$ ($`\ell \in \{1\}`$ or $`\{1,2,3\}`$).
- An **odd-forced** modular checksum $`\mathrm{tagSum} = \sum \epsilon(x) \cdot (\mathrm{tag}(x) \mathbin{\mid} 1) \pmod{2^{32}}`$ (or $`\bmod 2^{24}`$ in `PAIR3_20B`) and signed count $`\mathrm{cnt} = \sum \epsilon(x)`$ (stored modulo `256` on `cnt8` wire profiles).

When two colliding keys have **distinct whitened low limbs** $`a \ne b \in \mathbb{F}_{2^{64}}`$, $`s_1 = a \oplus b \ne 0`$ and characteristic-2 expansion yields:

```math
s_3 = a^3 \oplus (a \oplus s_1)^3 = s_1 a^2 \oplus s_1^2 a \oplus s_1^3.
```

Setting $`a = s_1 u`$ and dividing by $`s_1^3`$ collapses the cubic into an **Artin–Schreier linear equation** over $`\mathbb{F}_2^{64}`$:

```math
u^2 \oplus u = h, \qquad h = 1 \oplus s_3 s_1^{-3}.
```

Because $`u \mapsto u^2 \oplus u`$ is $`\mathbb{F}_2`$-linear with kernel $`\{0, 1\}`$ and image equal to the trace-zero hyperplane:

1. **Two-bit trace filter:** For `0x1B`, $`\mathrm{Tr}_{\mathbb{F}_{2^{64}}/\mathbb{F}_2}(h) = h_{63} \oplus h_{61}`$ (`0xA000000000000000`). If $`\mathrm{Tr}(h) = 1`$, no pair in $`\mathbb{F}_{2^{64}}`$ satisfies the cell equations and the candidate is rejected immediately.
2. **`512 B` Artin–Schreier linear solve:** If $`\mathrm{Tr}(h) = 0`$, multiplying by the rank-63 right-inverse matrix $`H_{\mathrm{AS}}`$ (`kArtinSchreierH[64]`) yields $`u = H_{\mathrm{AS}} h`$ with canonical bit pinning $`(H_{\mathrm{AS}} h)_0 = 0`$, recovering $`\{a, b\} = \{s_1 u,\; s_1(u \oplus 1)\}`$. `AVX-512+GFNI` evaluates `8` solves in `8` `VGF2P8AFFINEQB` instructions (`16` instructions for `8` solves on `AVX2+GFNI`), and the decoder batches up to `24` pair candidates through one fused 8-lane SIMD Montgomery batch inversion.
3. **Closed-form upper limbs (`16 B`/`32 B`):** When $`\tilde{a}_0 \ne \tilde{b}_0`$, each upper limb separates in two multiplications and two XORs:

```math
a_\ell = (M_\ell \oplus \tilde{b}_0 \Delta_\ell)\, s_1^{-1}, \qquad b_\ell = a_\ell \oplus \Delta_\ell.
```

4. **Orientation of `count == 0` mixed-sign pairs:** Over $`\mathbb{Z}/2^{32}\mathbb{Z}`$, $`t_a - t_b \not\equiv t_b - t_a`$ whenever $`t_a - t_b \notin \{0, 2^{31}\}`$ (or $`\{0, 2^{23}\}`$ for 24-bit tags in `PAIR3_20B`). Under independent uniform odd tags, this orients mixed-sign pairs with probability $`1 - 2^{-30}`$ (`1 - 2^{-22}` in `PAIR3_20B`), backed by local-set membership lookup in stateful mode (`max_keys > 0`).

---

## 4. Packet-0 `PinSketch` & 6-Step $`\mathbb{Z}/2^{128}\mathbb{Z}`$ Verification

- **Optional Packet-0 `PinSketch` (`OCELOT_STREAM_FLAG_PINSKETCH_D32`):** Embeds `32` odd power-sum syndromes (`256 B`) at offset `48` of Frame 0 alongside up to `16` coded cells (`640 B` total for `PAIR3_21B`). Expanding even syndromes via $`S_{2k} = S_k^2`$, running `64`-step inversion-free Berlekamp–Massey (`1` terminal field inversion), checking $`x^{2^{64}} \equiv x \pmod{\Lambda(x)}`$ in one fused Frobenius chain that simultaneously precomputes `8` batch Berlekamp trace polynomials (`b = 0..7` with `8..63` fallback, `0` RNG), and splitting deterministically via modular GCD solves up to `32` nonzero differences (`33` if `key == 0` is present) within `max_diff` in one datagram.
- **6-Step Zero-Mutation Verify-Then-Commit (`VTC`) Barrier:** Frame 0 carries the sender's `128`-bit wrapping modular aggregate $`G_{\mathrm{vtc}}(A) = \sum_{x \in A} H_{\mathrm{vtc}}(x) \pmod{2^{128}}`$, from which Peer B subtracts $`G_{\mathrm{vtc}}(B)`$ locally. Before mutating any caller output buffer, the decoder enforces: (1) Frame-0 anchor received, (2) all received cells zero, (3) Frame-0 global `S_3` extension block zero, (4) `PinSketch` odd syndromes zero, (5) $`G_{\mathrm{vtc}}(\text{residual}) \equiv 0 \pmod{2^{128}}`$, and (6) optional 256-bit `remote_commitment` match. Vanishing cells with non-zero residual $`G_{\mathrm{vtc}}`$ return `OCELOT_CORRUPT`.

---

## 5. Algebraic Sync (`OCSY`/`OCSR`): `SLPB-8`, Hybrid Stage-1 Sketch & `GF(4)` Subspace-MUSIC

Within the unified `59`-symbol `OCELOT_1.0` C99 ABI (`4` common `ocelot_*` + `35` rateless `ocelot_stream_*` + `20` algebraic `ocelot_sync_*` exports across `SLPB8`, `INDEXED46`, `CYCLIC32`, and `LOOKUP32`), `ocelot_sync_*` operates in **self-contained `1-RTT`** (`7,858 B` at `max_diff = 996` on `SLPB-8`, `8,147 B` `T3`, `33,067 B` `T5A`, `41,355 B` `T5C`; piecewise `10K` tier above `996`) and **zero-oracle `2-Flight` (`OCSY <-> OCSR`, $`\le 2`$ sender frames)** modes (`7,930 B` `OCSY` + `16 B` `OCSR` at `500+500` on `SLPB-8`, or `42,891 B` when `10K`-escalated; `33.2 B/diff` on stateless `T5A`; `3,584–41,474 B` `small` on `T5C` — or `82,168 B` at `max_diff = 1,000` and up to `432,312 B` at `max_diff = 10,000` when `10K`-escalated — with its `96 B` $`\mathbb{F}_{2^{192}}`$ zero-kernel collision anchor):

1. **Zero-Header-Bit Hybrid Stage-1 Sketch over $`\mathbb{F}_{2^8}`$ (`0x11B`):** After mapping each `8 B` key through a 4-round AES-Feistel PRP $`y = \pi_K(k)`$, Stage 1 compresses `256`-bucket odd power-sum layers into $`m \in [1, 256]`$ check bytes (`0` extra wire bits):
   - **$`1 \le m \le 32`$ (`< 2 KiB` `SR-IRS`):** Centered self-reciprocal Reed–Solomon division ($`g_{r,k} = g_{r,r-k}`$) halves wide-plane interior constant multiplications in `Slot 11` (`110 B` cached small-regime / `240 B` ideal small-regime / `790 B` total populated half-coefficients inside the `1,984 B` physical `kJrIrsRoCache`; `Correspondence with Jeff Reid <jeffareid@jeffareid.net>`).
   - **$`33 \le m \le 255`$ (Literal Cantor-LCH Pruned Transposed Additive FFT + `72 B` Factored Frobenius Bridge):** The encoder evaluates literal 8-step Cantor-basis (`{0x01, 0xBC, 0x5C, 0x0C, 0xAE, 0x5A, 0x0E, 0x84}`) syndrome sums $`T_r`$ in `8` pruned butterfly stages, while the decoder converts $`T_r`$ in-place into monomial RS power sums $`\mathrm{Syn}_r = \bigoplus c_u p(u)^r`$ via an exact **`72 B` (`sizeof(kV2FrobLch) == 72`) 8-stage unit lower-triangular Factored Frobenius solve** in $`O(m \log^2 m)`$ operations (`m = 256` uses raw identity with `0` multiplies).
2. **Conditional `GF(4)` Subspace-MUSIC, `{0, U}`-Complete `GF(2^48)` (`0x2D`) Split & `PinSketch-24`:** Stage 2 pairs an `11`-tap $`\mathbb{F}_2`$ ribbon band (offsets `0..95`, final tap in `82..95` inside `1,344 B` `kV2Slpb8Stencils`) with `18` $`\mathbb{F}_4`$ heavy check rows (`Slot 13` `v2_gf4_nullspace_scan` locates hidden even-multiplicity short-label collisions under full hidden-payload row rank), splits `2`-way payload collisions (including $`\{0, U\}`$ under $`2e + n_{\mathrm{hid}} \le n_{\mathrm{cube}}`$) over $`\mathbb{F}_{2^{48}}`$ (`0x2D`), heals up to `24` residual multi-collision items via `PinSketch-24`, orients signs modulo `4`, and verifies exact signed cardinality plus `128`-bit wrapping `DualVtc` ($`2^{-127}`$ conditional primary-sum collision bound with odd multiplicity, $`2^{-126}`$ pure $`\pm 2`$, plus path-specific derived `32`-bit odd `g32` prefilter and optional exporter MAC) before touching caller outputs.

---

## 6. Machine-Checked Lean 4 Formalization (`33` Audited Theorems)

All `33` audited algebraic, sampler, and abstract VTC theorems (`30` primary advertised theorems + `3` supplemental audited theorems) live in [`proofs/ocelot_bounds/`](proofs/ocelot_bounds/README.md) (`leanprover/lean4:v4.35.0-rc2`, zero Mathlib, **`0` `sorry`s**, built with `-DwarningAsError=true` and checked by a compile-time `AxiomAudit.lean` `Lean.collectAxioms` metaprogram enforcing strictly `[propext, Quot.sound, Classical.choice]`). Note that Lean certifies the mathematical field, sampler, peeling, and abstract residual-sketch soundness (`Sep_H`), while C++ memory safety, SIMD parity, and runtime API behavior are tested separately by `ctest` and `test_simd_kats`:

| Module | Theorems | Certified Core Property |
| :--- | :---: | :--- |
| `Sampler.lean` | `6` | Telescoping survival, abstract Cell-0 model, bracket & `Q24*Q15` step monotonicity (`q24_step_progress_and_monotone`), no-overflow bounds |
| `Gf64Poly0x1B.lean` | `6` | Irreducibility of `0x1B`, 2-CLMUL reduction, Frobenius, `Tr(h) = h[63]^h[61]`, `kArtinSchreierH[64]`, `gf64_inv` |
| `Peeling.lean` | `4` | Abstract projected-sketch cancellation of $`A \cap B`$, singleton & pair residual invariants, conditional termination |
| `BchPairCell.lean` | `5` | Cubic identity, unique Artin–Schreier recovery, modular swap orientation, `(4, 7, 9, 10)` all-16-sign XOR-kernel rejection by $`\mathbb{Z}/2^{128}\mathbb{Z}`$, Feistel multi-limb |
| `PinSketch.lean` | `5` | Odd-sum cancellation & even squaring, reciprocal roots, Newton/BCH key equation, `cnt8` signed-unit injectivity (`cnt8_signed_unit_injective`), `key == 0` count identity |
| `Summary.lean` | `2` | Well-formed directional set equivalence (`WellFormedDiffLists`, `candDiffWeight_eq_iff_exact_sets`) & exact-or-collision VTC commit (`decoder_commit_exact_or_collision`) |
| `V2SlpbSrIrs.lean` | `5` | Constructed self-reciprocal RS symmetry (`240/110/790/1,984 B`), literal Cantor `72 B` Factored Frobenius roundtrip & prefix invariance, derived multi-crumb `GF(4)` MUSIC projection, `Mod-4` sign, fixed-config `7,858 / 7,882 / 41,231 B` `OCSY` wire sizes |

---

## Next Reading

- **[`BENCHMARKS.md`](BENCHMARKS.md)** — Full 7-stage benchmark report across all 9 workloads.
- **[`math_details.md`](math_details.md)** — Notation hub, wire/RAM cell layouts, and index to Chapters 1–5.
- **[`code_math.md`](code_math.md)** — Code-to-mathematics map linking every table, KDF tag, and wire offset to source.
- **[Chapter 1 — Skip Samplers & Dual Ingestion](docs/math/01-skip-samplers-and-radix-slab.md)** · **[Chapter 2 — $`\mathbb{F}_{2^{64}}`$ & `PAIR3`](docs/math/02-gf64-pair3-and-artin-schreier.md)** · **[Chapter 3 — `PinSketch`, Peeling & `VTC`](docs/math/03-pinsketch-peeling-and-vtc.md)** · **[Chapter 4 — Lean 4, ISAs & Wire Format](docs/math/04-lean4-theorems-isa-and-references.md)** · **[Chapter 5 — `OCELOT_1.0` `SLPB-8` & Hybrid Stage-1](docs/math/05-algebraic-sync-slpb8-sr-irs-and-gf4.md)**
