# Chapter 5 — `OCELOT_2.0` (`OC20`/`OR20`): `SLPB-8`, Hybrid Stage-1 Sketch & `GF(4)` Subspace-MUSIC

*[Back to `math_details.md`](../../math_details.md) | [Prev: Chapter 4](04-lean4-theorems-isa-and-references.md) | [Overview](../../math.md)*

---

## 5.1 Architectural Overview of `OCELOT_2.0` (`OC20` / `OR20`)

While `OCELOT_1.0` (`OCL1`/`OCLC`, `31` frozen C99 exports) streams rateless 3-core `PAIR3` cells with `13.14–13.77 B/diff` wire cost on `8 B` keys and `45.96 B/diff` on `32 B` keys, **`OCELOT_2.0`** adds `20` C99 exports (`51` total exports under `SOVERSION 1`) implementing **Short-Label Pooled-Band (`SLPB-8`)** and three companion indexed/32-byte profiles (`T3_INDEXED46`, `T5A_CYCLIC32`, `T5C_LOOKUP32`) in both **1-RTT** and **zero-oracle 2-flight (`OC20 <-> OR20`)** modes:

| `OCELOT_2.0` Profile | ID | Key Width | Core Algebraic Structure | Target Wire Cost (`d = 1,000`) |
| :--- | :---: | :---: | :--- | :--- |
| `OCELOT_V2_PROFILE_SLPB8` | `0x03` | `8 B` | 4-round AES-Feistel PRP $`y = \pi_K(k)`$, hybrid $`\mathbb{F}_{2^8}`$ Stage-1 short-label sketch + $`\mathbb{F}_2/\mathbb{F}_4`$ Subspace-MUSIC band + $`\mathbb{F}_{2^{48}}`$ (`0x2D`) cubic split + `PinSketch-24` + `Mod-4` sign + `DualVtc` | **`~7.9 B/diff`** (`1-RTT` / `2-Flight`, approaching the `8.0 B` payload entropy floor on large sets) |
| `OCELOT_V2_PROFILE_T3_INDEXED46` | `0x04` | `8 B` | `46`-bit locator Stage-A `SLPB-8` + `18`-bit directional payload band + `16 B` $`\mathbb{F}_{2^{64}}`$ $`(S_1, S_3)`$ cancelled-pair healer | **`~9.6 B/diff`** (local `loc46 -> key8` index) |
| `OCELOT_V2_PROFILE_T5A_CYCLIC32` | `0x05` | `32 B` | Feistel-whitened `64`-bit Stage-A `SLPB-8` + cyclic $`W \le 127`$ exact-divisor folded `24 B` payload band | **`~35.8 B/diff`** (stateless `32 B` keys, `max_keys == 0`) |
| `OCELOT_V2_PROFILE_T5C_LOOKUP32` | `0x07` | `32 B` | Stage-A `SLPB-8` on leading `64`-bit $`h_0`$ + local/cold-DB lookup peel of $`B \setminus A`$ + directional $`A \setminus B`$ `24 B` band + `Subcase C/B` $`h_0`$-collision armor | **`~22–34 B/diff`** (scales only with $`\lvert A \setminus B \rvert`$ payload words!) |

---

## 5.2 Zero-Header-Bit Hybrid Stage-1 Sketch over $`\mathbb{F}_{2^8}`$ (`0x11B`)

Every `SLPB-8` item $`y \in \{0,1\}^{64}`$ splits into a short group/bucket locator (`16`-bit $`L_{16} = (u_8, z_8)`$ in `small` mode $`d \le 996`$, or `16` parallel groups of `16`-bit locators plus `1` eighth-select bit $`L_{17}`$ in `10K` mode $`d \le 10,000`$) and a `48`-bit (`small`) or `47`-bit (`10K`) residual payload $`x \in \mathbb{F}_{2^{48}}`$.

Inside each Stage-1 group, `256` buckets $`u \in \{0, \dots, 255\}`$ accumulate odd power sums $`s_{u,j} = \bigoplus_{z \in \Delta_u} z^{2j+1}`$ over the AES field:

```math
\mathbb{F}_{2^8} = \mathbb{F}_2[X] / (X^8 + X^4 + X^3 + X + 1) \qquad (\mathtt{0x11B}).
```

Layer $`j`$ compresses the `256`-byte column $`c = (c_0, \dots, c_{255}) \in \mathbb{F}_{2^8}^{256}`$ into $`m_j \in [1, 256]`$ check bytes according to a fixed tier profile (`kV2Slpb8Prof64`, `kV2Slpb8Prof256`, `kV2Slpb8Prof1K`, or `kV2Slpb8Prof10K`). Because $`m_j`$ is already fixed by the layer index and tier parameter, `OCELOT_2.0` dispatches the fastest algebraic encoder and decoder deterministically from $`m_j`$ alone (**zero extra wire header bits**):

### Regime A ($`1 \le m \le 32`$): `< 2 KiB` Self-Reciprocal RS Remainder Sketch (`SR-IRS`)

*(Stage-1 `< 2 KiB` self-reciprocal RS construction and `128 B` wide-plane retiming: Correspondence with Jeff Reid `<jeffareid@jeffareid.net>`.)*

For $`m = 1`$, the sketch is the single global XOR byte $`\bigoplus_{u=0}^{255} c_u`$. For $`2 \le m \le 32`$, let $`r = m - 1 \in [1, 31]`$ and choose the narrow/centered consecutive-root exponent offset

```math
b_{\mathrm{exp}}(r) = \begin{cases}
(255 - \lfloor r/2 \rfloor) \bmod 255, & r \text{ odd}, \\
128 - r/2, & r \text{ even},
\end{cases}
```

so that the degree-$`r`$ Reed–Solomon generator polynomial over $`\mathbb{F}_{2^8}`$ with primitive root $`\alpha = \mathtt{0x03}`$ is **monic and self-reciprocal (palindromic)**:

```math
g_r(Z) = \prod_{k=0}^{r-1} \bigl(Z \oplus \alpha^{(b_{\mathrm{exp}}(r) + k) \bmod 255}\bigr) = \sum_{k=0}^{r} g_{r,k} Z^k, \qquad g_{r,0} = g_{r,r} = 1,\quad g_{r,k} = g_{r,r-k}.
```

1. **Halved Constant Multiplications & `240 B` `.rodata` Cache (`Theorem 26`):** Because $`g_{r,k} = g_{r,r-k}`$, each step of systematic polynomial division multiplies the feedback byte $`q`$ by at most $`\lfloor r/2 \rfloor \le 15`$ distinct interior constants and XORs each product into two symmetric tap registers $`(k, r - k)`$. Packing all half-coefficients for $`1 \le r \le 31`$ into `kJrIrsRoCache` requires only $`\sum_{r=1}^{31} \lfloor r/2 \rfloor = 240\,\text{B}`$ (`< 2 KiB` total including root metadata).
2. **`128 B` Wide-Plane SIMD Retiming (`Slot 11` `v2_sr_irs_encode_planes128`):** In `10K` mode (`16` groups) and batched `small` layers, `128` independent byte columns are interleaved into `256 x 128 B` planes (`2` ZMM registers per row) and divided in register-resident multi-step blocks (`AVX-512+GFNI` `vgf2p8affineqb` and `AVX-512BW` `vpshufb`) with `0` ZMM stack spills. The `m`-byte wire signature stores the pinned boundary evaluation $`c_{255} \oplus \bigoplus_{u=0}^{254} c_u \beta^u`$ ($`\beta = \alpha^{(b_{\mathrm{exp}}+r) \bmod 255}`$) followed by the `r`-byte remainder, achieving full $`m`$-erasure / $`\lfloor(m-1)/2\rfloor`$-error MDS recovery (`v2_jr_decode_1b_small`).

### Regime B ($`33 \le m \le 255`$): Cantor-Basis LCH Pruned Transposed Additive FFT + `+72 B` Factored Frobenius Bridge

Above $`m = 32`$, LFSR division scales as $`O(256 \cdot m)`$ sequential dependencies, whereas an $`8`$-level binary butterfly scales as $`O(256 \log_2 m)`$. It is essential to distinguish the **two separate mathematical components** that make Regime B both fast on encode and compatible with standard Berlekamp–Massey / Forney RS decoding:

#### 1. Encoder Transform — Cantor-Basis Lin–Chung–Han (LCH) Pruned Transposed Additive FFT (`v2_lch_encode_1b_wide`)

Let $`\{v_0, \dots, v_7\}`$ be the normalized Cantor subspace basis over $`\mathbb{F}_{2^8}`$ (`0x11B`) with normalized linearized subspace polynomials $`W_k(x) = \bigoplus_{d=0}^{k} c_{k,d}\, x^{2^d}`$ satisfying $`W_k(2^k) = 1`$ (`k = 0..7`). The **transposed** LCH Additive FFT evaluates all Cantor-basis syndrome sums

```math
T_r = \bigoplus_{u=0}^{255} c_u \cdot \widetilde{W}_r(u), \qquad \widetilde{W}_r(x) = \prod_{k : r_k = 1} W_k(x), \qquad r \in \{0, \dots, m - 1\},
```

in `8` in-place butterfly stages ($`y_0 = a \oplus b`$, $`y_1 = b \oplus w_{k,\mathrm{base}} \cdot y_0`$ using `kV2Gf256.afft_skew`). When $`m \le 64`$ or $`m \le 128`$, the top butterfly stages prune immediately to pure XORs without skew multiplications! On Layer `0` ($`m_0 \ge 33`$), $`T_0 = \bigoplus_{u=0}^{255} c_u`$ equals the top byte of `ps24[0]`, so only $`m_0 - 1`$ bytes ($`T_1, \dots, T_{m_0-1}`$) are sent on the wire (`Theorem 30`).
#### 2. Decoder Basis-Change Bridge — `+72 B` Factored Frobenius `T -> Syn` Conversion (`kV2FrobLch`, `Theorem 27`)

Standard RS erasure+error Berlekamp–Massey requires **monomial** power-sum syndromes $`\mathrm{Syn}_r = \bigoplus_{u=0}^{255} c_u \cdot u^r`$ ($`0 \le r \lt m`$), *not* Cantor-basis evaluations $`T_r`$. Because $`\widetilde{W}_r(x)`$ is a product of linearized Frobenius polynomials $`W_k(x) = \bigoplus_{d=0}^{k} c_{k,d}\, x^{2^d}`$, the basis-change matrix $`M_{\mathrm{Cantor} \leftarrow \mathrm{Mono}}`$ ($`T = M \cdot \mathrm{Syn}`$) factors into **`8` sparse upper-triangular Kronecker Frobenius stages** parameterized strictly by the `72`-byte table `kV2FrobLch` (`frob_c[8][8]` = `64 B` plus diagonal inverses `inv_ckk[8]` = `8 B`). At stage $`k \in \{0, \dots, 7\}`$ ($`\text{half} = 2^k \lt m`$), each high block entry $`\mathrm{Syn}_{\text{base}+\text{half}+j}`$ relates to lower power sums via

```math
T_{\text{base}+\text{half}+j} = c_{k,k}\, \mathrm{Syn}_{\text{base}+\text{half}+j} \oplus \bigoplus_{d=0}^{k-1} c_{k,d}\, \mathrm{Syn}_{\text{base}+j+2^d},
```

which inverts **in-place** in $`O(m \log^2 m)`$ operations (`<= 4,608` field multiplies at $`m = 256`$, vs `65,536` for a dense `64 KiB` matrix) with `0` spills and `72 B` of `.rodata`!

### Regime C ($`m = 256`$): Raw Identity

When $`m_j = 256`$, the wire carries the literal byte vector $`c_0, \dots, c_{255}`$ ($`c_1, \dots, c_{255}`$ on Layer `0`, reconstructing $`c_0`$ from `ps24[0]`) with **`0` field multiplications**.

### Multi-Layer Locator-Assisted Peeling (`ocelot_v2_slpb8_recover_short_group`)

Across layers $`j = 0, \dots, L - 1`$, the `256`-bit bucket parity bitmap `par[4]` immediately marks even-count buckets (`parity == 0`, typically empty) as `solved` with predicted value `0` and odd-count buckets (`parity == 1`) as **known erasures** for Layer `0`. After Hybrid Stage-1 decodes Layer $`j`$:
- Any bucket whose decoded power sum diverges from its predicted odd power sum (an even-multiplicity bucket collision!) is detected as an **unknown error** via Locator-Assisted Berlekamp–Massey over the `solved` candidate set.
- Whenever $`(j + 1) \equiv \mathrm{parity}_u \pmod 2`$, odd-syndrome $`\mathbb{F}_{2^8}`$ BCH root finding (`v2_gf256_pin_odd`) solves bucket $`u`$'s distinct `8`-bit intra-bucket locators $`z \in \Delta_u`$ and **forward-projects** their exact odd power sums $`\bigoplus z^{2f+1}`$ into future layers $`f \gt j`$, shrinking the erasure count rapidly so shallow trailing layers ($`m_j \in \{8, 5, 3, 2, 1\}`$) resolve high-multiplicity buckets!

---

## 5.3 Pooled Band, `GF(4)` Subspace-MUSIC & `GF(2^48)` + `PinSketch-24` Healing

Stage 1 recovers all short locators $`L`$ with **odd** multiplicity in $`\Delta`$ (or up to bucket BCH capacity), leaving at most a handful of **hidden even-multiplicity short-label collisions** (two distinct keys sharing the exact same `16`-bit/`17`-bit short label $`L`$, whose Stage-1 $`\mathbb{F}_2`$ parity vanishes if $`z_1 = z_2`$). Stage 2 resolves both the `48`-bit payloads of known odd locators and any hidden `2`-way/`3`-way/`4`-way short-label collisions:

1. **Ribbon Band + `18` Heavy $`\mathbb{F}_4`$ Check Rows (`ocelot_v2_slpb8_solve_band_gf4`):**
   Each short label $`L`$ maps deterministically (`kV2Slpb8Stencils`) to an `11`-tap cyclic ribbon stencil of width $`W = 128`$ over $`R`$ pure-$`\mathbb{F}_2`$ band rows (`48`-bit payload XORs, with row `0` omitted on wire and reconstructed from `ps24[0]`), plus **`H = 18` dense $`\mathbb{F}_4 = \mathbb{F}_2[u]/(u^2 + u + 1)`$ heavy rows** (`heavy24[0..17]`), where each `48`-bit payload splits into `24` parallel $`\mathbb{F}_4`$ `2`-bit crumb columns (`22` crumbs in `10K` eighth mode).
#### `GF(4)` Subspace-MUSIC Heavy-Nullspace Scan (`Slot 13` `v2_gf4_nullspace_scan`, `Theorem 28`)

Eliminating the known odd columns $`A_{\mathrm{odd}}`$ from the combined $`(R + H)`$-row system over $`\mathbb{F}_4`$ leaves residual right-hand side $`Z_{\mathrm{rhs}} \in \mathbb{F}_4^{m_{\mathrm{rem}} \times P}`$. If $`Z_{\mathrm{rhs}} \ne 0`$ (`n_hid > 0` hidden even collisions exist!), Gauss–Jordan elimination across the $`P \in \{22, 24\}`$ $`\mathbb{F}_4`$ payload columns extracts $`K_{\mathrm{orth}}`$ exact left-nullspace vectors $`W \in \mathrm{LeftNull}([A_{\mathrm{odd}}, Y])`$:

```math
W A_{\mathrm{odd}} = 0 \quad \text{and} \quad W Y = 0 \implies W (A_{\mathrm{hid}} X_{\mathrm{hid}}) = 0 \quad \text{over } \mathbb{F}_4.
```

Because $`\mathbb{F}_4`$ has `3` nonzero scalars $`\{1, u, u+1\}`$ with zero zero-divisors, `Slot 13` (`AVX-512` bit-sliced `64`-column parallel stencil+affine-table scan) sweeps all $`65,536`$ (`small`) or $`131,072`$ (`10K`) candidate short labels $`L`$ and identifies every hidden collision locator whose column satisfies $`W a_L = 0`$, followed by a joint $`(R + H) \times (n_{\mathrm{odd}} + n_{\mathrm{cand}})`$ re-solve!
- **`GF(2^48)` (`0x2D`) Cubic Erasure+Error Split & `PinSketch-24` Residual Healer:**
   - Each recovered `48`-bit lane XOR sum $`s_1(L) = x_1 \oplus x_2 \in \mathbb{F}_{2^{48}} = \mathbb{F}_2[T]/(T^{48} + T^5 + T^3 + T^2 + 1)`$ (`0x2D`) is paired with `n_cube` (`<= 24`) folded cubic syndrome rows $`s_3 = \bigoplus x^3`$. Erasure+Unknown-Error Berlekamp–Massey over $`\mathbb{F}_{2^{48}}`$ isolates `3`-way odd collisions from `2`-way even collisions, and a compile-time `48`-bit Artin–Schreier solver (`kV2Gf48As`) splits every `2`-way collision $`(s_1, s_3)`$ into $`\{x_1, x_2\}`$!
   - Any residual unresolved `3`-way/`4`-way multi-collision items (`<= 24` items total up to $`d = 10,000`$) are healed algebraically in closed form by **`PinSketch-24`** (`24` odd power sums `ps24[0..23]` over $`\mathbb{F}_{2^{64}}`$ `0x1B`, `ocelot_v2_pinsketch_solve_cap`)!
- **`Mod-4` Sign Orientation (`Theorem 29`) & `DualVtc` Commit Barrier:**
   A `3`-hash $`\mathbb{Z}/4\mathbb{Z}`$ (`2`-bit counter) sign sketch (`168 B` in `small` mode, `1,639 B` in `10K` mode) separates $`+1 \equiv 1 \pmod 4`$ ($`A \setminus B`$) from $`-1 \equiv 3 \pmod 4`$ ($`B \setminus A`$) and flags same-sign pairs ($`2 \pmod 4`$) via iterative `Mod-4` peeling + `RREF` back-substitution. Finally, `Slot 10` (`OCELOT_V2_PRP_INV8_VTC`) inverts the 4-round AES-Feistel PRP $`k = \pi_K^{-1}(y)`$ and verifies the exact `160`-bit **`DualVtc`** commitment (`128`-bit wrapping $`vtc_{\mathrm{lo}}:vtc_{\mathrm{hi}}`$ + `32`-bit odd-forced $`g_{32}`$ + exact signed cardinality $`\lvert A \rvert - \lvert B \rvert`$) **before** writing a single byte to caller output buffers!

---

## 5.4 Zero-Oracle 2-Flight `OC20 <-> OR20` & Profiles `T3` / `T5A` / `T5C`

- **Zero-Oracle 2-Flight Escalation (`OCELOT_V2_FLAG_TWO_FLIGHT`):**
  - **`Flight-1` (`OC20`, `1,660 B` fixed for `SLPB-8`):** Carries the authenticated `48 B` header, `192 B` `PinSketch-24`, `168 B` `Mod-4` sign sketch, `32 B` parity bitmap, and `1,220 B` `1K` Stage-1 sketch. If $`d \le 24`$, `PinSketch-24` finishes immediately in **`1 RTT`** (`OCELOT_OK`)! Otherwise Stage 1 counts the exact odd locator cardinality $`n_{\mathrm{odd}}`$ (`0` prior guess of $`d`$!) and emits an authenticated **`16 B` or `32 B` `OR20` request** (`OCELOT_NEED_MORE`) specifying the exact band row count $`R_{\mathrm{req}}`$ and cubic check count $`n_{\mathrm{cube}}`$ (or escalating seamlessly to `10K` Stage-1 when $`n_{\mathrm{odd}} \gt 996`$).
  - **`Flight-2` (`OC20`):** Transmits only the requested $`6 \cdot ((R_{\mathrm{req}} - 1) + 18 + n_{\mathrm{cube}})`$ Stage-2 bytes, achieving near-oracle wire efficiency without knowing $`d`$ in advance!
- **`T3_INDEXED46` (`0x04`, `8 B` keys):** Maps each key $`k`$ to a `46`-bit locator $`\mathrm{loc}_{46}`$ and `18`-bit payload tag (`yloc = (tag18 << 46) | loc46`), runs Stage-A `SLPB-8` on `46`-bit locators (`20`-bit + `26`-bit in `10K` mode), looks up local $`B \setminus A`$ keys in `V2LocalKeyHt`, recovers $`A \setminus B`$ upper bits from a folded `18`-bit directional band (using a `24`-divisor exact modulo ladder of `10,800` so cyclic stencil width $`W = 127`$ never collapses!), and heals up to `1` cancelled same-`loc46` $`(a \in A \setminus B,\, b \in B \setminus A)`$ collision via `16 B` $`\mathbb{F}_{2^{64}}`$ $`(S_1, S_3)`$ Artin–Schreier recovery.
- **`T5A_CYCLIC32` (`0x05`, `32 B` keys, stateless):** Applies invertible Feistel whitening (`OCELOT_V2_PRP_KEY32_WHITEN`) so `64`-bit lane `0` is collision-free across `256`-bit keys, recovers all $`d`$ whitened lane-0 locators via Stage-A `SLPB-8`, and solves the remaining `24 B` (`w1..w3`) per difference key from a cyclic $`W \le 127`$ `11`-tap band + `H <= 24` $`\mathbb{F}_{2^8}`$ Cauchy-flush heavy rows (`ocelot_v2_t5_solve_cyclic_band`), verified against full-`256`-bit `DualVtc`.
- **`T5C_LOOKUP32` (`0x07`, `32 B` keys, directional $`A \setminus B`$ band + Cold-DB Callback):** Runs Stage-A `SLPB-8` on raw `64`-bit $`h_0 = \mathrm{LE64}(k[0..7])`$, looks up local $`B \setminus A`$ keys via either the arena hash table (`max_keys > 0`) or the zero-allocation **`ocelot_v2_lookup_key_fn_t` cold-DB callback** (`max_keys == 0`), and sizes the `24 B` payload band strictly to $`\lvert A \setminus B \rvert`$ (`0` `24 B` wire rows spent on $`B \setminus A`$!), with `Subcase C` (`2`-way $`(a \in A \setminus B, b \in B \setminus A)`$ shared-$`h_0`$ cancellation healed via `24 B` XOR + `24 B` $`\mathbb{F}_{2^{64}}^3`$ cubic anchor) and `Subcase B` (arbitrary multi-way $`h_0`$ collisions transported as literal `32 B` keys in `Flight-2`).
