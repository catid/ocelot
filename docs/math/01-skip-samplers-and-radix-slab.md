# Chapter 1 — Scale-Free Integer Skip Samplers & Dual Cache-Hot SIMD Ingestion

*[Back to `math_details.md`](../../math_details.md) | [Overview](../../math.md) | [Next: Chapter 2](02-gf64-pair3-and-artin-schreier.md)*

---

## 1.1 Ideal Scale-Free Telescoping Survival Identity

In rateless set reconciliation ([Yang–Gilad–Alizadeh 2024](04-lean4-theorems-isa-and-references.md#ref-yang24)) — extending fixed-capacity Invertible Bloom Lookup Tables ([Eppstein–Goodrich–Uyeda–Varghese 2011](04-lean4-theorems-isa-and-references.md#ref-eguv11)) without the multi-round ordering assumptions of Range-Based Set Reconciliation ([Meyer 2022](04-lean4-theorems-isa-and-references.md#ref-rbsr22)) — an encoder emits coded cells $`c = 0, 1, 2, \dots`$ without knowing the symmetric difference cardinality $`d = \lvert A \bigtriangleup B \rvert`$ in advance. To remain scale-free across orders of magnitude in $`d`$, item $`x`$ maps into cell $`k`$ with marginal hit probability decaying as $`\rho(k) = \Theta(1 / k)`$.

Let $`F : \mathbb{N} \to \mathbb{N}_{\gt 0}`$ be any strictly increasing cumulative denominator sequence ($`0 \lt F(0) \lt F(1) \lt \dots`$ with $`\lim_{k \to \infty} F(k) = \infty`$, e.g., polynomial growth $`F(k) = \Theta((k + c)^\beta)`$). Under the ideal independent conditional-hazard model where, conditional on no hit in $`(i, k)`$, an item hits cell $`k \ge 1`$ with hazard

```math
\rho(k) = 1 - \frac{F(k-1)}{F(k)} = \frac{F(k) - F(k-1)}{F(k)}, \qquad \rho(0) = 1.
```

**Theorem 1.1 (Telescoping Survival & Abstract Cell-0 Invariant; Lean `sampler_monotone_telescopes`, `sampler_cell_zero_universal`).**
*For any item cursor currently at hit cell $`i \ge 0`$ and any step length $`s \ge 1`$, the probability of skipping cells $`i+1, \dots, i+s`$ without hitting any of them telescopes identically to:*

```math
\mathbb{P}\bigl[\text{next hit} \gt i + s \mid \text{hit at } i\bigr] = \prod_{k=i+1}^{i+s} \bigl(1 - \rho(k)\bigr) = \frac{F(i)}{F(i + s)}.
```

*Furthermore, because every item starts deterministically at cell $`c_0 = 0`$ ($`\rho(0) = 1`$), in the exact integer model (and in `cnt32` profiles; modulo `256` for compact `cnt8` wire counts) subtracting cell $`0`$ yields:*

```math
\mathrm{cell}[0].\mathrm{keyXor} = \bigoplus_{x \in A \bigtriangleup B} \tilde{x}_0 = S_1(\Delta), \qquad \mathrm{cell}[0].\mathrm{count} \equiv \lvert A \rvert - \lvert B \rvert.
```

**Inverse-Transform Sampling Without Loops.** Drawing a continuous uniform deviate $`U \in (0, 1)`$ and selecting the unique integer $`j \ge i + 1`$ satisfying:

```math
\frac{F(i)}{F(j)} \le U \lt \frac{F(i)}{F(j - 1)} \quad \Longleftrightarrow \quad F(j - 1) \lt \frac{F(i)}{U} \le F(j)
```

jumps directly to the next hit cell in $`O(1)`$ work per emitted hit. In Ocelot's discrete 64-bit integer realization over the full sample space $`u \in \{0, 1, \dots, 2^{64} - 1\}`$ (`2^{64}` outcomes, where $`u = 0`$ exits immediately to `OCELOT_CELL_END` and nonzero $`u`$ tests $`u \cdot F(j) \ge 2^{64} F(i)`$), the exact discrete survival probability $`\Pr[\text{next} \gt j] = \Pr[u \lt \lceil 2^{64} F(i) / F(j) \rceil]`$ is $`\lceil 2^{64} F(i) / F(j) \rceil / 2^{64}`$ (within $`\lt 2^{-64}`$ of the continuous ratio $`F(i)/F(j)`$ for `HARMONIC`), while the `Q24*Q15` schedules additionally quantize $`U^{-1/\beta}`$ onto the `16,384`-bucket `(e, m)` lookup grid and round `step >= 1` via integer floor — an average of $`O(\log m)`$ hits per item across a prefix of $`m`$ cells. In the finite 32-bit cell domain, every cursor terminates at the exhaustion sentinel `OCELOT_CELL_END = 0xFFFFFFFF` once a jump exceeds `OCELOT_MAX_CELL = 0xFFFFFFFE`.

---

## 1.2 Role B Deterministic `SplitMix64` Cursor Stepper

For every item $`x`$, Role A (default session-keyed `AES-128-MMO` or optional `SipHash-2-4-128`; [Chapter 3](03-pinsketch-peeling-and-vtc.md)) produces a 128-bit digest $`(h_{\mathrm{lo}}, h_{\mathrm{hi}})`$. Role B initializes a per-item cursor:

- Initial state $`s_0 = h_{\mathrm{lo}}`$, odd Weyl increment $`\mathrm{inc} = h_{\mathrm{hi}} \mathbin{\mid} 1`$ (forcing period $`2^{64}`$), and starting cell $`i = 0`$.
- Each jump evaluates one `SplitMix64` step (`splitmix64_step_one` in `src/internal/ocelot_q24_tables.hpp`, and `splitmix64_step_batch` across all 9 kernel TUs):

```math
\begin{aligned}
s &\leftarrow s + \mathrm{inc} \pmod{2^{64}}, \\
z_1 &= \bigl(s \oplus (s \gg 30)\bigr) \cdot \mathtt{0xBF58476D1CE4E5B9} \pmod{2^{64}}, \\
z_2 &= \bigl(z_1 \oplus (z_1 \gg 27)\bigr) \cdot \mathtt{0x94D049BB133111EB} \pmod{2^{64}}, \\
u   &= z_2 \oplus (z_2 \gg 31).
\end{aligned}
```

Because `u` uses strictly unsigned 64-bit integer arithmetic, every CPU architecture produces the exact same finite sequence of cell indices for every key.

---

## 1.3 Four Wire-Deterministic Pure-Integer Skip Schedules

Floating-point `pow()` / `sqrt()` / `fma()` calls can diverge by 1 ULP across libm implementations and ISAs, causing silent sketch desynchronization across peers. Ocelot bans **all floating-point operations** from the library and defines four wire-pinned pure-integer schedules (`ocelot_resolve_schedule` in `src/core/ocelot_sampler.hpp`):

| Schedule ID & Wire Flag | Target Profile | Approximate Power Law | Exact Wire-Pinned Integer Mechanism |
| :--- | :--- | :--- | :--- |
| `kSchedBeta150` (`OCELOT_SCHED_AUTO` for `PAIR3`) | All `PAIR3` profiles | $`\beta = 1.50`$, $`c = 1.0`$ ($`2c = 2`$) | `1.0 KiB` `Q24*Q15` table (`kSchedE_Beta150Est`, `kSchedM_Beta150Est`) |
| `kSchedBeta120` (`OCELOT_SCHED_BETA_120`) | Asymptotic `PAIR3` | $`\beta = 1.20`$, $`c = 1.0`$ ($`2c = 2`$) | `1.0 KiB` `Q24*Q15` table (`kSchedE_Beta120`, `kSchedM_Beta120`) |
| `kSchedBeta162` (`OCELOT_SCHED_BETA_162`) | Steeper finite-$`d`$ `PAIR3` option | $`\beta = 1.62`$, $`c = 1.5`$ ($`2c = 3`$) | `1.0 KiB` `Q24*Q15` table (`kSchedE_Beta162`, `kSchedM_Beta162`) |
| `kSchedHarmonic` (`OCELOT_SCHED_HARMONIC`) | Classical Yang compatibility | $`\beta = 2.00`$ ($`\rho(k) = 2/(k+2)`$) | Exact 128-bit division + `isqrt64` bracket on $`F(k) = (k+1)(k+2)`$ |

### Empirical Schedule Selection (`PAIR3`)

Under an ideal independent power-law schedule with $`F(k) \approx (k + c)^\beta`$, the number of difference items landing in cell $`k`$ is well approximated for large $`d`$ by a Poisson distribution with mean $`\lambda(k) \approx d \cdot \beta / (k + c)`$. At fixed offset $`c`$, lowering $`\beta`$ reduces per-cell mean occupancy $`\lambda(k) \approx d \cdot \beta / (k + c)`$ while making longer skips more likely, keeping fewer early prefix cells overloaded at degree $`\ge 3`$ so degree-2 `PAIR3` peeling finishes within `624` cells (`13.77 B/diff`, or `13.14 B/diff` in `PAIR3_20B`) on `N = 1,000,000, d = 1,000` (`AMD Ryzen Threadripper 9980X`, AES `PAIR3`). Choosing $`\beta = 1.50`$ (`OCELOT_SCHED_AUTO`) for `PAIR3` balances low wire overhead against reliable finite-$`d`$ 3-core peeling, while `OCELOT_SCHED_BETA_120` ($`\beta = 1.20`$) and `OCELOT_SCHED_BETA_162` ($`\beta = 1.62, c = 1.5`$) remain explicitly selectable.

### Piecewise-Constant `Q24*Q15` `clz64` Jump Formula (`next_cell_q24`)

For $`U = u / 2^{64} \in (0, 1)`$ with $`u \in [1, 2^{64}-1]`$, writing $`u = 2^{63 - e} \cdot (1 + f)`$ where $`e = \mathrm{clz64}(u) \in \{0, \dots, 63\}`$ and $`m = \lfloor 256 f \rfloor = ((u \ll e) \gg 55) \mathbin{\&} \mathtt{0xFF}`$ approximates $`U^{-1/\beta}`$ via two rounded fixed-point tables:

```math
U^{-1/\beta} = 2^{(e + 1)/\beta} \cdot (1 + f)^{-1/\beta} \;\approx\; \frac{E[e] \cdot M[m]}{2^{39}},
```

where `E[64]` (`uint64_t`, `512 B`) stores rounded $`2^{24} \cdot 2^{e/\beta}`$ capped at `2^63` (`0x8000000000000000`) for extreme $`e`$ (preserving the frozen `BETA_120` wire entry `E[26] = 55851709266653` in `src/core/ocelot_dispatch.cpp:129`, 1 ULP above the correctly rounded value `55851709266652`), and `M[256]` (`uint16_t`, `512 B`) stores rounded $`2^{15} \cdot 2^{1/\beta} (1 + (m + 0.5)/256)^{-1/\beta}`$. Together they occupy **exact `1.0 KiB` of `.rodata`** (`kSchedM64_*` widens `M[256]` to `uint64_t` for AVX-512 `VPGATHERQQ`).

Given $`i \lt \mathtt{OCELOT\_MAX\_CELL}`$ and $`u \ne 0`$, `next_cell_q24` executes a fast 64-bit `(E[e] * M[m]) >> 15` path for $`e \lt 28`$ and a cold 128-bit `mul64x64_128` path for $`e \ge 28`$ (trapping `(inv_hi >> 15) != 0` to `OCELOT_CELL_END`). Lean theorem `q24_step_progress_and_monotone` proves strictly positive step progress and transition monotonicity for any ordered inverse-deviate pair $`\mathrm{inv}_1 \le \mathrm{inv}_2`$ (while the few rounded adjacent `(E[e], M[m])` table decreases in `BETA_120`/`BETA_150` occur strictly beyond `OCELOT_CELL_END` saturation, producing zero `next_cell_q24` regressions across all `16,384` buckets):

```math
\begin{aligned}
q_{24} &= \left\lfloor \frac{E[e] \cdot M[m]}{2^{15}} \right\rfloor, \\
\mathrm{step} &= \begin{cases}
1, & q_{24} \le 2^{24}, \\
1 + \left\lfloor \dfrac{(2i + 2c)\,(q_{24} - 2^{24})}{2^{25}} \right\rfloor, & q_{24} \gt 2^{24},
\end{cases} \\
i_{\text{next}} &= \begin{cases}
i + \mathrm{step}, & \text{no product overflow and } i + \mathrm{step} \le \mathtt{0xFFFFFFFE}, \\
\mathtt{OCELOT\_CELL\_END}\;(\mathtt{0xFFFFFFFF}), & \text{otherwise.}
\end{cases}
\end{aligned}
```

Two distinct guards enforce exact 32-bit bounds: `(p_hi >> 25) != 0` traps products whose shifted value $`\mathrm{add}`$ would exceed 64 bits, and `add >= OCELOT_MAX_CELL - idx` traps jumps past the maximum cell index `0xFFFFFFFE` to `OCELOT_CELL_END`.

### Exact `HARMONIC` ($`\beta = 2.00`$) & `isqrt64` Bracket

For `OCELOT_SCHED_HARMONIC`, $`F(k) = (k+1)(k+2)`$ satisfies Yang's exact survival ratio $`F(i)/F(i+s) = (i+1)(i+2)/((i+s+1)(i+s+2))`$ (Lean `sampler_nonhit_telescopes`). Setting $`W = u`$, $`N = 2^{64} F(i) - 1`$, and $`q = \lfloor N / W \rfloor`$ (`div128_by_64(F(i) - 1, UINT64_MAX, u)`), Ocelot enforces the exact upper bracket $`q \lt F_{\max} = F(2^{32} - 2) = (2^{32} - 1) 2^{32} = \mathtt{0xFFFFFFFF00000000}`$ (`src/core/ocelot_sampler.hpp:155-159`, returning `OCELOT_CELL_END` whenever $`u \lt F(i)`$ or $`q \ge F_{\max}`$), then solves $`j(j+1) \le q \lt (j+1)(j+2)`$ via $`s = \lfloor \sqrt{q} \rfloor`$ (`isqrt64`) and one test $`s(s+1) \le q`$.

**Theorem 1.2 (Harmonic Bracket Monotonicity & No-Overflow Preconditions; Lean `sampler_isqrt_step_monotone`, `sampler_step_no_overflow`).**
*Let $`F(k) = (k+1)(k+2)`$, $`0 \le i \le 2^{32} - 2`$, $`W = u \in [F(i), 2^{64} - 1]`$, $`N = 2^{64} F(i) - 1`$, and $`F_{\max} = (2^{32} - 1) 2^{32} = \mathtt{0xFFFFFFFF00000000}`$. Whenever the non-exhausted condition $`q = \lfloor N / W \rfloor \lt F_{\max}`$ holds (equivalently $`N \lt W F_{\max}`$), there is a unique integer $`j`$ satisfying the bracket:*

```math
W F(j - 1) \le N \lt W F(j), \qquad i + 1 \le j \le 2^{32} - 2 \lt \mathtt{0xFFFFFFFF},
```

*with $`F_{\max} = M = (2^{32} - 1) 2^{32} \lt 2^{64}`$, $`W M \lt 2^{128}`$, and $`q \lt M \lt 2^{64}`$ (so e.g. $`i = \mathtt{0xFFFFFFFD}, u = 2^{64} - 1`$ cleanly reaches $`j = \mathtt{0xFFFFFFFE}`$). When $`u \lt F(i)`$ or $`q \ge F_{\max}`$ (for example $`i = 0, u = 2`$, which yields $`q = 2^{64} - 1 \ge F_{\max}`$), the production sampler returns `OCELOT_CELL_END`.*

---

## 1.4 Concrete Numerical Trace (`Q24*Q15`, `BETA_150`)

Take `PAIR3` default (`kSchedBeta150`, $`2c = 2`$), starting at $`i = 0`$ with deviate $`u = \mathtt{0x1800000000000000}`$:

1. Leading zeros: $`e = \mathrm{clz64}(\mathtt{0x1800000000000000}) = 3`$.
2. Mantissa byte: $`((u \ll 3) \gg 55) \mathbin{\&} \mathtt{0xFF} = (\mathtt{0xC000000000000000} \gg 55) \mathbin{\&} \mathtt{0xFF} = \mathtt{0x80} = 128`$.
3. Table lookup (`ocelot_q24_tables.hpp`):
   - `kSchedE_Beta150Est[3] = 0x0000000004000000` ($`= 4 \cdot 2^{24} = 67{,}108{,}864`$, exact since $`2^{3 / 1.5} = 2^2 = 4`$).
   - `kSchedM_Beta150Est[128] = 39{,}661`.
4. Product: $`q_{24} = \lfloor 67{,}108{,}864 \cdot 39{,}661 / 32{,}768 \rfloor = 81{,}225{,}728`$, so $`q_{24} / 2^{24} \approx 4.841`$, closely matching the ideal power-law value $`(3/32)^{-2/3} \approx 4.846`$.
5. Jump from $`i = 0`$: $`\mathrm{fac} = 81{,}225{,}728 - 16{,}777{,}216 = 64{,}448{,}512`$, $`2i + 2c = 2`$, so $`\mathrm{add} = \lfloor 2 \cdot 64{,}448{,}512 / 2^{25} \rfloor = 3`$, giving $`\mathrm{step} = 4`$ and $`i_{\text{next}} = 4`$.

---

## 1.5 Dual Cache-Hot Ingestion: `ingest_q24_stream` & 512-Cell L1D Radix Slab

Naively scattering $`N = 1{,}000{,}000`$ keys across thousands of coded cells thrashes caches or forces heap-allocated priority queues. `ocelot_accum_keys_into_sketch` (`src/core/ocelot_slab_builder.cpp:369-472`) achieves **`0` heap allocations** by dispatching two specialized cache-hot paths:

```text
  Input key batch (0 heap allocations)
        |
        +---> [Path A: Q24 schedules & max_cells * stride <= 512 KiB (L2-resident)]
        |       `kt->ingest_q24_stream` (128-key narrow / 64-key wide chunks):
        |         1. Vectorized PRF + GF(2^64) x^3 + VTC128 + PinSketch
        |         2. Linear Cell-0 register hoist (v16_stage_hop0_*, 0 scatter!)
        |         3. Persistent 16-lane AVX-512 SplitMix64 + nibble-LUT CLZ + VPGATHERQQ
        |            + VPEXPANDQ/D refill loop streaming directly across [1, max_cells)
        |            in L2 cache followed by final drain (no 512-cell cutoff, 0 SlabCursor spill)
        |
        +---> [Path B: Large sketches > 512 KiB OR HARMONIC (beta = 2.00)]
                `slab_step_chunk_specialized` (64-key chunks):
                  1. 8-slot `splitmix64_step_batch` inside Slab 0 (cells 0..511, 8-40 KiB L1D)
                  2. Defer surviving cursors (idx >= 512) into 8 KiB arena `SlabCursor[64]` (128 B each)
                  3. Sweep higher 512-cell L1D tiles [512..1023], [1024..1535], ... in order
```

- **Path A — L2-Resident Fused Streaming (`ingest_q24_stream`):** Active for all `Q24` schedules (`sched_id <= kSchedBeta162`) whenever `max_cells * stride <= 524,288 B` (`512 KiB`, covering standard sessions including the `N = 1,000,000, d = 1,000` benchmark). Linear Cell-0 register hoisting removes $`N`$ random writes, while persistent 16-lane `VPEXPANDQ`/`VPEXPANDD` lane compaction with full 64-bit `_mm512_mullo_epi64` jump arithmetic (followed by a short final drain once the batch ends) achieves **`16.89 ms` (`AUTO`) / `16.96 ms` (forced `AVX-512+GFNI+VAES`, `17.9×` over scalar `303.22 ms`)** at `1T` (`2.33 ms` at `8T` sender) on `8 B` keys and **`30.00 ms` (`AUTO`) / `30.11 ms` (forced `AVX-512+GFNI+VAES`, `31.6×` over scalar `953.01 ms`)** at `1T` (`4.09 ms` at `8T` sender) on `32 B` keys (`AMD Ryzen Threadripper 9980X` pinned shootout baseline; [`BENCHMARKS.md`](../../BENCHMARKS.md)).
- **Path B — Two-Pass `512`-Cell L1D Radix Slab (`kL1SlabCells = 512`):** Active for giant sketches exceeding `512 KiB` or exact `HARMONIC` sessions. Keeps random cell updates inside a `512`-cell L1D tile (`8–40 KiB` across `16–80 B` RAM strides) using an 8-slot SIMD stepper and an **`8 KiB` (`64 × 128 B`)** caller-arena `SlabCursor` buffer before sweeping higher `512`-cell tiles.
- **Lock-Free Worker Sketch Accumulation (`ocelot_stream_encoder_ingest_batch` with bound `ocelot_exec_t`):** Splits keys across $`T`$ threads into caller-provided aligned per-thread sketches inside `exec->scratch` (using atomics only for worker-completion tracking and synchronous callback validation in `src/core/ocelot_slab_builder.cpp`), then reduces thread partials deterministically with `cells_combine_homomorphic` — zero mutexes, bit-identical to `1T`.
