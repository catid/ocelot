# OcelotBounds — Zero-Mathlib Lean 4 Formalization of Ocelot Algebraic Set Reconciliation

Machine-checked Lean 4 (`leanprover/lean4:v4.35.0-rc2`, zero external dependencies / zero Mathlib) formalization of the `30` primary (`33` total audited) algebraic, number-theoretic, and Verify-Then-Commit (`VTC`) soundness theorems governing `Ocelot` (`OCELOT_1.0` + `OCELOT_2.0`).

Every theorem is checked directly inside the pure Lean 4 kernel with **`0` `sorry`s**, **`0` warnings** (`warningAsError = true` enforced in `lakefile.toml` and CI), **`0` `Lean.ofReduceBool` / `Lean.trustCompiler` native-evaluation axioms**, and **`0` custom axioms** (`#print axioms` strictly within `[propext, Quot.sound, Classical.choice]`).

## Principal Results (`30` Primary + `3` Supplemental = `33` Audited Theorems Across `7` Modules)

1. **Scale-Free Integer Skip Samplers (`OcelotBounds/Sampler.lean`, `5` primary + `1` supplemental = `6` theorems):**
   - `sampler_monotone_telescopes` & `sampler_nonhit_telescopes`: General survival telescoping and exact Yang Harmonic non-hit telescoping identity:

```math
\prod_{k=i+1}^{i+s} \left(1 - \frac{2}{k+2}\right) = \frac{(i+1)(i+2)}{(i+s+1)(i+s+2)}.
```

   - `sampler_cell_zero_universal`: Every item cursor deterministically hits `cell[0]`, establishing `cell[0].keyXor` $`= S_1`$ and `cell[0].count` $`= \lvert A \rvert - \lvert B \rvert`$.
   - `sampler_isqrt_step_monotone` & `q24_step_progress_and_monotone`: Uniqueness and strict forward progress ($`i + 1 \le j`$) of the integer bracket $`W F(j) \le N \lt W F(j+1)`$ and production `Q24*Q15` transition monotonicity.
   - `sampler_step_no_overflow`: Exact 64/128-bit range bounds $`M = (2^{32}-1)2^{32} \lt 2^{64}`$, $`W M \lt 2^{128}`$, $`Q = \lfloor N/W \rfloor \lt M \lt 2^{64}`$, and exhaustion-sentinel separation $`j \le 2^{32} - 2 \lt \mathtt{0xFFFFFFFF}`$.

2. **`GF(2^64)` (`0x1B`) Field Algebra, `2`-CLMUL Reduction & `H_AS` (`OcelotBounds/Gf64Poly0x1B.lean`, `6` theorems):**
   - `irreducible_x64_x4_x3_x_1`: $`P(T) = T^{64} + T^4 + T^3 + T + 1 \in \mathbb{F}_2[T]`$ admits no nontrivial polynomial factorization.
   - `gf64_0x1b_clmul_reduction_exact`: Exact polynomial equivalence of Ocelot's `2`-`VPCLMULQDQ` + 4-bit top-nibble reduction (`kGf64RedTopNib[16]`) and $`O(1)`$ SWAR spread-squaring with Euclidean division modulo $`T^{64} + T^4 + T^3 + T + 1`$.
   - `gf64_0x1b_frobenius_linear`: Characteristic-2 Frobenius endomorphism $`(a \oplus b)^2 = a^2 \oplus b^2`$ and $`(a \cdot b)^2 = a^2 \cdot b^2`$.
   - `gf64_0x1b_trace_eq_bit63_xor_bit61`: Certifies $`\mathrm{Tr}_{\mathbb{F}_{2^{64}}/\mathbb{F}_2}(h) = \sum_{k=0}^{63} h^{2^k} = h_{63} \oplus h_{61}`$ (`0xA000000000000000`) across all $`2^{64}`$ elements.
   - `gf64_0x1b_artin_schreier_right_inverse`: Certifies the verbatim production `512 B` `kArtinSchreierH[64]` `.rodata` matrix: $`\exists u,\, u^2 \oplus u = h \iff \mathrm{Tr}(h) = 0`$, $`(H_{\mathrm{AS}} h)^2 \oplus (H_{\mathrm{AS}} h) = h`$ with canonical pinning $`(H_{\mathrm{AS}} h)_0 = 0`$, and $`\ker(u \mapsto u^2 \oplus u) = \{0, 1\}`$.
   - `gf64_0x1b_field_mul_inv`: Certifies Ocelot's 10-multiply + 63-squaring Itoh–Tsujii inversion chain (`gf64_inv`): $`\forall a \ne 0,\, a \cdot a^{-1} = 1`$ and zero zero-divisors.

3. **Homomorphic Sketch Subtraction & Peeling Invariants (`OcelotBounds/Peeling.lean`, `4` theorems):**
   - `sketch_difference_cancel`: Exact cancellation of $`A \cap B`$ across `keyXor`, `s3Xor`, modular `tagSum` ($`\mathbb{Z}/2^{32}\mathbb{Z}`$), signed `count`, `globalS3`, and 128-bit `globalVtc` ($`\mathbb{Z}/2^{128}\mathbb{Z}`$).
   - `peel_singleton_preserves_residual`: Subtracting a verified singleton $`(x_0, \epsilon)`$ preserves the exact signed residual sketch invariant and decreases residual support size by `1`.
   - `peel_pair_preserves_residual`: Subtracting a verified degree-2 pair $`\{(x_0, \epsilon_x), (y_0, \epsilon_y)\}`$ ($`x_0 \ne y_0`$) preserves the exact signed residual sketch invariant and decreases residual support size by `2`.
   - `zero_residual_complete`: Completeness of zero-residual termination and conditional soundness under the explicit checksum-separation boundary $`\operatorname{Sep}_H(D, C)`$.

4. **`PAIR3` Degree-2 Recovery, `riblt#3` Defense & Multi-Limb Feistel (`OcelotBounds/BchPairCell.lean`, `5` theorems):**
   - `bch_cubic_identity_and_nonzero_sum`: For all $`a, b \in \mathbb{F}_{2^{64}}`$ (including $`0`$), $`a \ne b \iff s_1 = a \oplus b \ne 0`$ and $`s_3 \oplus s_1^3 = s_1 a b = s_1 a^2 \oplus s_1^2 a`$.
   - `bch_artin_schreier_unique_pair`: Exact pair recovery $`\{a, b\} = \{s_1 u, s_1(u \oplus 1)\}`$ via $`H_{\mathrm{AS}}`$ with guaranteed $`\mathrm{Tr}(h) = 0`$ and quadratic root uniqueness.
   - `additive_checksum_breaks_swap_symmetry`: Over $`\mathbb{Z}/2^{32}\mathbb{Z}`$, $`t_a - t_b \not\equiv t_b - t_a \iff 2(t_a - t_b) \not\equiv 0 \pmod{2^{32}}`$, orienting `count == 0` mixed-sign pairs.
   - `vtc128_breaks_f2_kernel`: Existential 4-distinct-element $`\mathbb{F}_2`$-XOR kernel witness $`(4, 7, 9, 10)`$ ($`4 \oplus 7 \oplus 9 \oplus 10 = 0`$, `yangl1996/riblt#3`) rejected across all $`2^4 = 16`$ independent $`\pm 1`$ sign orientations by $`\mathbb{Z}/2^{128}\mathbb{Z}`$ wrapping $`G_{\mathrm{vtc}}`$.
   - `multi_limb_whitened_linear_recovery`: 1-round Feistel lane-0 whitening bijection and closed-form linear upper-limb recovery $`x_\ell = (M_\ell \oplus \tilde{y}_0 \Delta_\ell) s_1^{-1}`$ for `128/256`-bit keys.

5. **Packet-0 `PinSketch` Algebra (`OcelotBounds/PinSketch.lean`, `4` primary + `1` supplemental = `5` theorems):**
   - `pinsketch_odd_sum_cancel_and_even_square`: $`S_k(A) \oplus S_k(B) = S_k(A \bigtriangleup B)`$ and $`S_{2k}(\Delta) = S_k(\Delta)^2`$.
   - `pinsketch_distinct_roots_unique`: Exact reciprocal locator root characterization $`\Lambda_R(z^{-1}) = 0 \iff z \in R`$ over $`\mathbb{F}_{2^{64}}^\times`$.
   - `pinsketch_bch_key_equation`: Newton/BCH syndrome annihilation $`\bigoplus_{j=0}^{d} \Lambda_j S_{s + 1 + d - j}(R) = 0`$ for all $`s \ge 0`$.
   - `pinsketch_zero_key_and_cell0_crosscheck` & `cnt8_signed_unit_injective`: Invisibility of `key == 0` to positive power sums $`S_{k+1}`$ and exact recovery of $`D(0) \in \{-1, 0, +1\}`$ from `cell[0].count` (including mod-`256` `cnt8` injectivity) once nonzero difference multiplicities are known.

6. **End-to-End VTC Commit Soundness (`OcelotBounds/Summary.lean`, `1` primary + `1` supplemental = `2` theorems):**
   - `decoder_commit_exact_or_collision` & `candDiffWeight_eq_iff_exact_sets`: Any well-formed duplicate-free disjoint transcript (`WellFormedDiffLists`) accepted by Ocelot's VTC barrier satisfies exact directional set equality $`(A \setminus B, B \setminus A)`$ across $`U`$ or witnesses a nonzero signed collision in 128-bit $`G_{\mathrm{vtc}} \in \mathbb{Z}/2^{128}\mathbb{Z}`$.

7. **`OCELOT_2.0` (`OC20`/`OR20`) `SLPB-8` Hybrid Stage-1, Factored Frobenius & `GF(4)` Subspace-MUSIC (`OcelotBounds/V2SlpbSrIrs.lean`, `5` theorems):**
   - `v2_sr_irs_palindrome_halves_muls`: Constructs the production centered Reed–Solomon generator polynomial $`g_r(Z)`$ over $`\mathbb{F}_{2^8}`$ (`0x11B`, primitive root `0x03`) and proves directly (without assuming `h_pal`) that $`g_{r,0} = g_{r,r} = 1`$ and $`g_{r,k} = g_{r,r-k}`$ for all $`1 \le r \le 31`$ ($`2 \le m \le 32`$), halving wide-plane interior constant multiplications ($`\lfloor r/2 \rfloor \le 15`$) and certifying ideal small-regime (`240 B`), cached small-regime (`110 B` across `20` widths), total populated (`790 B` across `34` widths in `896 B`), and physical `alignas(64)` `sizeof(JrSelfRecipRoCache)` (`1,984 B` $`\lt 2,048`$ B; `Correspondence with Jeff Reid <jeffareid@jeffareid.net>`).
   - `v2_factored_frobenius_bridge_invertible`: Certifies the literal 8-step Cantor (1989) basis `{0x01, 0xBC, 0x5C, 0x0C, 0xAE, 0x5A, 0x0E, 0x84}` ($`\beta_0 = 1`$, $`\beta_k^2 \oplus \beta_k = \beta_{k-1}`$, $`W_k(\beta_k) = 1`$), concrete diagonal invertibility of the exact `72 B` `kV2FrobLch` (`sizeof(V2FrobLchRoBridge) == 72`) Factored Frobenius `T -> Syn` bridge without assuming `h_inv`, complete 8-stage ascending in-place triangular roundtrip and prefix invariance across any $`m \le 256`$, and the $`\le 4,608 \lt 256^2`$ operation bound.
   - `v2_gf4_nullspace_orthogonality_soundness`: Exact $`\mathbb{F}_4 = \mathbb{F}_2[u]/(u^2+u+1)`$ field laws, Subspace-MUSIC residual cancellation, isolated column identification ($`x_c \ne 0 \implies W a_c = 0`$), multi-column identification deriving projected cancellation $`W A_{\mathrm{hid}} X_{\mathrm{hid}} u = 0`$ by linearity from the explicit hidden-contribution matrix decomposition (`gf4HidCrumb`) and per-crumb nullspace equations before applying the $`\mathbb{F}_4`$ right-selector, plus an explicit equal-payload counterexample demonstrating that unconditional identification fails under linearly dependent payload rows.
   - `v2_mod4_sign_delta_recovers_orientation`: Over $`\mathbb{Z}/4\mathbb{Z}`$ (`BitVec 2`), shared items cancel identically, directional singletons separate ($`1 \not\equiv 3 \pmod 4`$), and same-sign `2`-way collisions remain nonzero ($`1+1 \equiv 3+3 \equiv 2 \not\equiv 0 \pmod 4`$).
   - `v2_oc20_slpb8_1rtt_wire_bytes_exact`: Certifies fixed-configuration `SLPB-8` wire sizes: zero-header-bit hybrid Stage-1 `1K` byte count (`1,220 B`), `Flight-1` size (`1,660 B` = `48 B` + `1,612 B`), parameterized `1K`-tier `1-RTT` `(R, n_cube)` formula (`(996, 20) -> 7,858 B` $`\lt 8 \cdot 996`$ B and `(996, 24) -> 7,882 B`), and fixed `10K`-tier configuration `(R_e = 420, n_cube = 20) -> 41,231 B` (piecewise `AUTO` planner thresholds across all four profiles are tested directly against the C++ planner in `test_scalar_core`).

## Local Verification

```bash
cd proofs/ocelot_bounds
lake build
lake env lean -DwarningAsError=true AxiomAudit.lean
```
