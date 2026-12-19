# Chapter 5 — `OCELOT_2.0` (`OC20`/`OR20`): `SLPB-8`, Hybrid Stage-1 Sketch & `GF(4)` Subspace-MUSIC

*[Back to `math_details.md`](../../math_details.md) | [Prev: Chapter 4](04-lean4-theorems-isa-and-references.md) | [Overview](../../math.md)*

---

## 5.1 Architectural Overview & Exact Wire Budgets (`OC20` / `OR20`)

Alongside `OCELOT_1.0` (`OCL1`/`OCLC`, `31` frozen C99 exports), **`OCELOT_2.0`** adds `20` C99 exports (`51` total exports under `SOVERSION 1`) implementing **Short-Label Pooled-Band (`SLPB-8`)** and three companion indexed/32-byte profiles (`T3_INDEXED46`, `T5A_CYCLIC32`, `T5C_LOOKUP32`) in **self-contained `1-RTT`** and **zero-oracle `2-Flight` (`OC20 <-> OR20`, guaranteed $`\le 2`$ sender `OC20` frames and $`\le 1`$ `OR20` feedback request up to $`d = 10,000`$)** modes.

**Session Set Uniqueness Contract:** Callers supply a duplicate-free mathematical set across the entire encoder or decoder session (including split `ingest_batch`, `ingest_batch_mt`, and `merge_partial` partitions). Indexed decoder modes (`T3_INDEXED46`, `T5C_LOOKUP32` with `max_keys > 0`) reject duplicate local keys transactionally with `OCELOT_INVALID_INPUT` before mutating sketch or index state; stateless ingestion modes (`max_keys == 0`) accumulate algebraic multiset homomorphisms directly without a key history table.

| Profile (`ocelot_v2_profile_t`) | Key | `1-RTT` (`max_diff = 996`) | `1-RTT` (`max_diff = 997..2,500`) | `2-Flight` `Flight-1` | `2-Flight` Total Sender `OC20` (`d = 1,000`, `500+500`) |
| :--- | :---: | ---: | ---: | ---: | ---: |
| `OCELOT_V2_PROFILE_SLPB8` (`0x03`) | `8 B` | **`7,858 B`** (`7.89 B/diff`) | **`41,231 B`** (`10K` tier) | `1,660 B` (`1 RTT` for $`d \le 24`$) | **`7,930 B`** (`+16 B` `OR20`, `7.93 B/diff`) |
| `OCELOT_V2_PROFILE_T3_INDEXED46` (`0x04`) | `8 B` | **`8,027 B`** (`8.06 B/diff`) | **`65,675 B`** (`10K` tier) | `1,728 B` (`1 RTT` for $`\lvert A \setminus B \rvert = 0, d \le 24`$) | **`10,426 B`** (`8,167 B` when $`\lvert A \setminus B \rvert = 0`$) |
| `OCELOT_V2_PROFILE_T5A_CYCLIC32` (`0x05`) | `32 B` | **`33,067 B`** (`33.20 B/diff`) | **`70,664 B`** (`10K` tier) | `1,712 B` | **`33,186 B`** (`+16 B` `OR20`, `33.19 B/diff`) |
| `OCELOT_V2_PROFILE_T5C_LOOKUP32` (`0x07`) | `32 B` | **`41,315 B`** (tier-sized) | **`80,320 B`** (tier-sized) | `1,768 B` (includes `56 B` anchor) | **`9,530 B`** ($`\lvert A \setminus B \rvert = 0`$) to **`41,434 B`** (`500+500`) |

> [!NOTE]
> **Self-Contained `1-RTT` vs Feedback `2-Flight` Sizing (`T3` & `T5C`):** At `max_diff <= 996`, `AUTO` selects the `small` (`1K`) tier; at `max_diff >= 997` (including `max_diff = 1,000`), `1-RTT` `AUTO` must provision the `10K` tier because no feedback flight exists. Likewise, `T5C`'s self-contained `1-RTT` frame sizes its `32 B` band to the provisioned `tier_budget`, whereas `OCELOT_V2_FLAG_TWO_FLIGHT` uses `Flight-1`'s recovered odd count and signed cardinality delta $`\lvert A \rvert - \lvert B \rvert`$ to size `Flight-2`'s Stage-B band strictly to $`\lvert A \setminus B \rvert`$ (dropping total `OC20` wire bytes at $`d = 996`$ to `9,530 B` when $`\lvert A \setminus B \rvert = 0`$ and `~22.7 KiB` when $`\lvert A \setminus B \rvert = 400`$).

---

## 5.2 Zero-Header-Bit Hybrid Stage-1 Sketch over $`\mathbb{F}_{2^8}`$ (`0x11B`)

Every `SLPB-8` item passes through a 4-round AES-Feistel PRP $`y = \pi_K(k) \in \{0,1\}^{64}`$ (`Slot 10`) and splits into:
- **`small` mode ($`d \le 996`$):** an upper `16`-bit short label $`L_{16} = (u_8, z_8)`$ (`y >> 48`, with bucket `u_8 = y >> 56` and root `z_8 = (y >> 48) & 0xFF` in bits `48..55`) and a low **`48`-bit** residual payload $`x = y \mathbin{\&} ((1 \ll 48) - 1) \in \mathbb{F}_{2^{48}}`$.
- **`10K` mode ($`d \le 10,000`$):** `16` parallel groups (`g_4 = (y >> 44) & 0xF`, splitting into `3`-bit eighth index `e = g_4 >> 1` and `1`-bit parity `b_1 = g_4 & 1` combined with `L_{16} = y >> 48` into `17`-bit eighth-local label $`L_{17} = (L_{16} \ll 1) \mathbin{\mid} b_1`$), and a low **`44`-bit** residual payload $`x = y \mathbin{\&} ((1 \ll 44) - 1) \in \mathbb{F}_{2^{48}}`$ (`ocelot_v2_slpb8.cpp:768-800`).

Inside each group, `256` buckets $`u \in \{0, \dots, 255\}`$ accumulate odd power sums $`s_{u,j} = \bigoplus_{z \in \Delta_u} z^{2j+1}`$ over the AES field $`\mathbb{F}_{2^8} = \mathbb{F}_2[X]/(X^8 + X^4 + X^3 + X + 1)`$ (`0x11B`). Layer $`j`$ compresses column $`c = (c_0, \dots, c_{255}) \in \mathbb{F}_{2^8}^{256}`$ into $`m_j \in [1, 256]`$ check bytes according to the tier profile (`kV2Slpb8Prof64`, `kV2Slpb8Prof256`, `kV2Slpb8Prof1K`, or `kV2Slpb8Prof10K`), dispatching deterministically from $`m_j`$ (`kV2HybridLchMinM = 33`, **zero extra wire bits**):

### Regime A ($`1 \le m \le 32`$): `< 2 KiB` Self-Reciprocal RS Remainder Sketch (`SR-IRS`)

*(Stage-1 `< 2 KiB` self-reciprocal RS construction and `128 B` wide-plane retiming: `Correspondence with Jeff Reid <jeffareid@jeffareid.net>`.)*

For $`m = 1`$, the check byte is $`\bigoplus_{u=0}^{255} c_u`$. For $`2 \le m \le 32`$, let $`r = m - 1 \in [1, 31]`$ and set $`b_{\mathrm{exp}}(r) = (255 - \lfloor r/2 \rfloor) \bmod 255`$ for odd $`r`$ and $`128 - r/2`$ for even $`r`$. With primitive element $`\alpha = \mathtt{0x03}`$, the degree-$`r`$ generator polynomial is monic and self-reciprocal (`Theorem 26`, proved directly on `jrSrGenPoly r` without assuming `h_pal`):

```math
g_r(Z) = \prod_{k=0}^{r-1} \bigl(Z \oplus \alpha^{(b_{\mathrm{exp}}(r) + k) \bmod 255}\bigr) = \sum_{k=0}^{r} g_{r,k} Z^k, \qquad g_{r,0} = g_{r,r} = 1,\quad g_{r,k} = g_{r,r-k}.
```

1. **Logical vs Physical `.rodata` Footprint & Wide-Plane Multiplication Halving (`Theorem 26`):**
   - **Logical vs ELF sizes:** Storing half-coefficients across all ideal small degrees $`1 \le r \le 31`$ totals $`\sum_{r=1}^{31} \lfloor r/2 \rfloor = 240\,\text{B}`$. Production `kJrIrsRoCache` (`make_jr_self_recip_ro_cache`) precomputes `20` small-regime widths (`m <= 32`, occupying **`110 B`**) plus `14` legacy `JR_IRS`-flag widths (`34` cached widths total, populating **`790 B`** inside `half_coefs[896]`), for a physical `64`-byte-aligned `sizeof(JrSelfRecipRoCache)` of **`1,984 B`** ($`\lt 2,048\,\text{B} = 2\,\text{KiB}`$) in `.rodata`.
   - **Wide-plane vs single-column arithmetic:** In the `128 B`-plane SIMD kernel (`Slot 11` `v2_sr_irs_encode_planes128`), symmetric tap pairs $`(k, r - k)`$ share one vector constant multiplication (`<= 15` interior multiplies per step for $`r \le 31`$). The `128 B` stride aligns `2` ZMM registers per row (`16` active group columns in `10K` mode; `1` active column on `small` layers `0` and `3`), whereas the single-column scalar helper (`v2_jr_encode_1b_small`) expands $`g_r`$ into a `32 B` local stack array for scalar LFSR division.

### Regime B ($`33 \le m \le 255`$): Literal Cantor-Basis LCH Additive FFT + `72 B` Factored Frobenius Bridge

Regime B combines two distinct linear transforms over $`\mathbb{F}_{2^8}`$ (`0x11B`):

1. **Encoder — Literal 8-Step Cantor (1989) Basis LCH Pruned Transposed Additive FFT (`v2_lch_encode_1b_wide`):**
   `OCELOT_2.0` fixes the **literal 8-step Cantor recurrence** $`\beta_0 = \mathtt{0x01}`$, $`\beta_k^2 \oplus \beta_k = \beta_{k-1}`$ (canonical root with bit `0 == 0` for $`k = 1..7`$):

```math
(\beta_0, \dots, \beta_7) = (\mathtt{0x01},\, \mathtt{0xBC},\, \mathtt{0x5C},\, \mathtt{0x0C},\, \mathtt{0xAE},\, \mathtt{0x5A},\, \mathtt{0x0E},\, \mathtt{0x84}).
```

   Mapping index $`u \in \{0, \dots, 255\}`$ to field point $`p(u) = \bigoplus_{b=0}^{7} u_b \beta_b`$, the normalized subspace polynomials $`W_0(x) = x`$, $`W_k(x) = W_{k-1}(x)^2 \oplus W_{k-1}(x) = \bigoplus_{d=0}^{k} \bigl(\binom{k}{d} \bmod 2\bigr) x^{2^d}`$ satisfy $`W_k(\beta_j) = 0`$ ($`j \lt k`$) and $`W_k(\beta_k) = \mathtt{0x01}`$ automatically (`c_{k,k} = 0x01` at every stage!). The transposed LCH butterfly evaluates $`T_r = \bigoplus_{u=0}^{255} c_u \widetilde{W}_r(p(u))`$ ($`0 \le r \lt m`$) in `8` stages, pruning top stages at $`m \le 64, 128`$.
   - **Omitted Layer-0 Byte (`small` mode only):** On `small`-mode Layer `0` ($`m_0 \ge 33`$), $`T_0 = \bigoplus_{u=0}^{255} c_u = \bigoplus_{y \in \Delta} z_8(y)`$ equals **bits `48..55`** of `ps24[0]` (`(uint8_t)(ps24[0] >> 48)` after `v2_slpb8_key_for_ps24` places `z_8` in bits `48..55`), so only $`m_0 - 1`$ bytes ($`T_1, \dots, T_{m_0-1}`$) are transmitted (`ocelot_v2_slpb8.cpp:2009-2011, 2236`). In `10K` mode, `ps24[0]` aggregates across all `16` groups, so every group transmits all $`m_j`$ Stage-1 bytes.

2. **Decoder — Exact `72 B` Factored Frobenius `T -> Syn` Basis-Change Bridge (`kV2FrobLch`, `Theorem 27`):**
   Locator-assisted Berlekamp–Massey requires monomial power sums $`\mathrm{Syn}_r = \bigoplus_{u=0}^{255} c_u \cdot p(u)^r`$ ($`0 \le r \lt m`$). Under index ordering $`0 \le r \lt m`$, $`T = M \cdot \mathrm{Syn}`$ is **unit lower-triangular** ($`c_{k,k} = c_{k,k}^{-1} = \mathtt{0x01}`$, with `kV2FrobLch` occupying exact **`72 B`** both logically and physically: `alignas(8) V2FrobLchRoBridge`, `sizeof == 72`). In `v2_lch_decode_1b_wide` (`ocelot_v2_sr_irs.cpp:351-372`), ascending stages $`k = 0 \dots 7`$ ($`\mathrm{half} = 2^k \lt m`$) and ascending offsets $`j = 0 \dots \min(\mathrm{half}, m - \mathrm{base} - \mathrm{half}) - 1`$ update `Syn` **in-place** using intermediate already-converted entries at strictly smaller indices $`\mathrm{base} + j + 2^d \lt \mathrm{base} + \mathrm{half} + j`$:

```math
\mathrm{Syn}^{(k+1)}[\mathrm{base} + \mathrm{half} + j] = \left(\mathrm{Syn}^{(k)}[\mathrm{base} + \mathrm{half} + j] \oplus \bigoplus_{d=0}^{k-1} c_{k,d}\, \mathrm{Syn}^{(\text{cur})}[\mathrm{base} + j + 2^d]\right) \cdot c_{k,k}^{-1},
```

   completing in $`O(m \log^2 m)`$ operations (`<= 4,608 < 256^2` multiplies) with exact prefix commutation (`Theorem 27`). When $`m = 256`$ (**Regime C**), raw bucket bytes are sent directly (`0` multiplies; `255` bytes on `small` Layer `0`).

---

## 5.3 Pooled Band, Conditional `GF(4)` Subspace-MUSIC, `{0, U}` Cubic Split & `DualVtc`

1. **Ribbon Band (`0..95` Offsets) + `18` Heavy $`\mathbb{F}_4`$ Rows:**
   Each short label $`L`$ maps (`kV2Slpb8Stencils`) to an `11`-tap cyclic ribbon stencil whose generated offsets span **`0..95`** (`off = 95` pinned sentinel, width $`\le 96 \lt 128`$) across $`R`$ $`\mathbb{F}_2`$ band rows (`48`-bit in `small`, `44`-bit in `10K`), plus `H = 18` dense $`\mathbb{F}_4 = \mathbb{F}_2[u]/(u^2 + u + 1)`$ heavy rows. In `small` mode, the **last band row `R - 1`** is omitted on wire and reconstructed via $`Y_{R-1} = ((\mathrm{ps24}[0] \gg 8) \mathbin{\&} \mathtt{0xFFFF00000000}) \mathbin{\mid} (\mathrm{ps24}[0] \mathbin{\&} \mathtt{0xFFFFFFFF}) \oplus \bigoplus_{r=0}^{R-2} Y_r`$ (`ocelot_v2_slpb8.cpp:2022, 2299-2301`).
2. **Conditional `GF(4)` Subspace-MUSIC Identification (`Slot 13`, `Theorem 28`) & Palomar Witness:**
   Eliminating known odd columns $`A_{\mathrm{odd}}`$ yields residual $`Z_{\mathrm{rhs}} = \widetilde{A}_{\mathrm{hid}} X_{\mathrm{hid}}`$ over $`P \in \{22, 24\}`$ $`\mathbb{F}_4`$ payload crumbs. `Slot 13` (`v2_gf4_nullspace_scan`) extracts $`K_{\mathrm{orth}}`$ left-nullspace rows $`W \in \mathrm{LeftNull}([A_{\mathrm{odd}}, Y])`$ ($`W A_{\mathrm{hid}} X_{\mathrm{hid}} = 0`$) and scans all $`65,536`$ (`small`) or $`131,072`$ (`10K`) candidate short labels for $`W a_L = 0`$. Complete hidden-label identification is **conditional** on:
   - $`K_{\mathrm{orth}} \ge 4`$ extracted orthogonal $`\mathbb{F}_4`$ rows;
   - Active hidden collision columns $`c_{\mathrm{hid}} \le P`$ having **full row rank $`c_{\mathrm{hid}}`$ in $`X_{\mathrm{hid}}`$** over $`\mathbb{F}_4`$ (`Theorem 28` proves both sufficiency under a $`\mathbb{F}_4`$ right-selector and necessity via an explicit equal-payload counterexample), and $`c_{\mathrm{hid}} \le 32`$;
   - At most `64` candidate short labels satisfying $`W a_L = 0`$, followed by a full-rank consistent joint $`(R + H) \times (n_{\mathrm{odd}} + n_{\mathrm{cand}})`$ solve.
   - **Deterministic `GF(4)` Griesmer/Projective Rank-53 Boundary (`PALOMAR-2026-11-29-000110 v1`, `WardGriesmer.griesmer_bound`):** Even though $`R + H = 1,014 \gg 54`$, the $`\mathbb{F}_2`$ ribbon rows are restricted to subfield scalars $`\{0, 1\} \subset \mathbb{F}_4`$ while `kV2Slpb8Stencils` hashes $`s = L \bmod 996`$. Consequently, `54` adversarially chosen short labels concentrated across `3` cyclic shifts $`s \in \{0, 1, 2\}`$ can form a `54`-column `GF(4)` submatrix of rank `53` (verified by permanent CTest witness in `test_adversarial_fuzz`). Because all keys first pass through the session-salted 4-round AES-Feistel PRP $`y = \pi_K(k)`$, any rank-deficient or overloaded configuration fails closed (`OCELOT_NEED_MORE` / `OCELOT_STALLED` with **`0` output mutation**) and resolves with `OCELOT_OK` immediately upon retrying under a fresh `session_id`.
3. **`{0, U}`-Complete `GF(2^48)` (`0x2D`) Cubic Split & `PinSketch-24` Budget:**
   `n_cube` (`<= 24`, default `20`) folded cubic syndrome rows over $`\mathbb{F}_{2^{48}}`$ (`0x2D`) isolate `3`-way from `2`-way short-label collisions via Berlekamp–Massey (`<= n_cube / 2` unknown error locators) and split every `2`-way pair $`(s_1, s_3)`$ via `v2_gf48_split_pair` — explicitly including the **zero-component pair $`\{0, U\}`$** ($`s_1 = U \ne 0, s_3 = U^3`$, validated against `48`-bit `small` and `44`-bit `10K` width bounds!). Up to **`24`** remaining unresolved multi-collision items are healed in closed form by `PinSketch-24` (`ps24[0..23]` over $`\mathbb{F}_{2^{64}}`$ `0x1B`).
4. **Precise `DualVtc` Verification Model:**
   Before writing any caller output, `OCELOT_2.0` checks exact signed cardinality $`\lvert A \rvert - \lvert B \rvert`$, `128`-bit wrapping modular $`vtc_{\mathrm{lo}}:vtc_{\mathrm{hi}} \in \mathbb{Z}/2^{128}\mathbb{Z}`$ (per-item AES-derived `lo` odd-forced via `lo |= 1`), and `32`-bit odd-forced $`g_{32} \in \mathbb{Z}/2^{32}\mathbb{Z}`$. Because each item's `g32` term is derived deterministically by folding its `128`-bit `(lo, hi)` contribution (`((lo ^ hi ^ (lo >> 32) ^ (hi >> 32)) | 1)`), `g32` provides fast header/32-bit prefiltering rather than `32` independent bits beyond `(lo, hi)`: under the conditional uniform 128-bit digest model, any fixed nonzero discrepancy with an odd multiplicity collides in $`\mathbb{Z}/2^{128}\mathbb{Z}`$ with probability $`2^{-128}`$ ($`2^{-127}`$ for pure $`\pm 2`$ discrepancies). When `exporter_bytes == 32`, `session_tag32` (`OC20`) and `req_mac32` (`OR20`) authenticate headers with a 32-bit AES-derived MAC.

---

## 5.4 `2-Flight` Escalation & Profiles `T3_INDEXED46`, `T5A_CYCLIC32`, `T5C_LOOKUP32`

- **Guaranteed $`\le 2`$ Sender Frames in `OCELOT_V2_FLAG_TWO_FLIGHT`:** `Flight-1` sends a fixed probe (`1,660 B` `SLPB-8`, `1,728 B` `T3`, `1,712 B` `T5A`, `1,768 B` `T5C`). Either `Flight-1` solves immediately in `1 RTT` (`OCELOT_OK`), or the decoder emits **at most one** `16 B`/`32 B` `OR20` request (`OCELOT_NEED_MORE`) and `Flight-2` delivers either the exact requested `small` Stage-2/Stage-B rows or a self-contained `10K` `Flight-2` frame (`0` third sender flights).
- **`T3_INDEXED46` (`0x04`, `8 B` keys):** Permutes $`y = \pi_K(k)`$ and assigns the **upper `46` bits** (`y >> 18`) as `loc46` and **low `18` bits** (`y & 0x3FFFF`) as `pay18` (`ocelot_v2_t3_t5.cpp:111-149`). Stage-A recovers `loc46`, `V2LocalKeyHt` peels $`B \setminus A`$, an `11`-tap cyclic ribbon (`R_send >= 36` over exact divisors of `10,800`) + `232 x 24` $`\mathbb{F}_{2^8}`$ **Cauchy matrix** `kV2T5AFlushMat` ($`M_{b,r} = (b \oplus (232 + r))^{-1}`$) recovers $`A \setminus B`$ `pay18` tags, and `16 B` $`(S_1, S_3) \in \mathbb{F}_{2^{64}}^2`$ heals a cancelled same-`loc46` $`(a \in A \setminus B, b \in B \setminus A)`$ pair even alongside arbitrary other differences (enforcing duplicate-free, disjoint, local-consistent outputs).
- **`T5A_CYCLIC32` (`0x05`, `32 B` keys, stateless):** Applies a **reversible `256`-bit Feistel whitening bijection** $`(h_0 \oplus M_K(w_1, w_2, w_3), w_1, w_2, w_3)`$ whose projected `64`-bit first word $`\tilde{h}_0`$ serves as the Stage-A locator (distinct `256`-bit keys map bijectively in `256`-bit space, while `64`-bit $`\tilde{h}_0`$ collisions occur only at the $`2^{-64}`$ birthday rate), then solves `24 B` (`w1..w3`) via the cyclic ribbon (`R_send >= 36`) + `232 x 24` Cauchy heavy rows.
- **`T5C_LOOKUP32` (`0x07`, `32 B` keys, directional band + Cold-DB Callback):** Runs Stage-A on raw `64`-bit $`h_0 = \mathrm{LE64}(k[0..7])`$, peels $`B \setminus A`$ via `V2LocalKeyHt` (`max_keys > 0`) or synchronous `ocelot_v2_lookup_key_fn_t` (`max_keys == 0`; candidates validated for exact `32 B` length, matching `h0` LE prefix, uniqueness, clamped to `8`, `0` matches -> `OCELOT_MISSING_KEY`), and heals prefix collisions statelessly via a **`56 B` $`\mathbb{F}_{2^{192}} \times \mathbb{F}_{2^{64}}`$ anchor** (`24 B` XOR + `24 B` $`\mathbb{F}_{2^{192}}`$ `0x87` cubic + `8 B` $`h_0 \cdot \phi(w_{1..3})`$) plus `32 B` locator-weighted directional band rows:
  - **Subcase A:** Up to `4` shared-`h0` local buckets ($`\le 8`$ local keys each) disambiguated jointly.
  - **Subcase C & Subcase B:** Any single colliding `h0` bucket with **up to `2` remote-only keys and up to `8` local-only keys** (including `(1, 1)` opposite-side cancellation and `(2, 2)` multi-way collisions alongside arbitrary non-colliding differences) recovered algebraically in closed form in both `1-RTT` and `2-Flight` without storing keys on the encoder.
