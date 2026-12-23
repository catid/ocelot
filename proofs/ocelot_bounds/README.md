# `OcelotBounds`: Lean 4 Formal Proofs for Ocelot Set, KV & Page Reconciliation

Self-contained Lean 4 (`v4.35.0-rc2`, zero external `Mathlib` dependencies) formalization certifying **`42` audited theorems** (**`39` primary + `3` supplemental**) across **`11` modules** for `catid/ocelot` (`OCELOT_2.0`), covering:
- Streaming coded-cell peeling (`ocelot_stream_*`),
- One-way rateless two-plane set reconciliation (`ocelot_sync_*`, `OCSY` 1.0),
- Rateless Key–Value Map & Arbitrary-Multiplicity Multiset reconciliation (`ocelot_kv_*`, `OCKV`), and
- `4/8/16 KiB` SQLite & B-Tree Page reconciliation (`ocelot_page_*`, `OCPG`).

`AxiomAudit.lean` verifies at compile time via `Lean.collectAxioms` that every theorem depends **only** on Lean's standard logical foundation (`propext`, `Classical.choice`, `Quot.sound`) — **`0` `sorry`**, **`0` custom `axiom`**, and **`0` `Lean.ofReduceBool` / `native_decide` trust-compiler axioms**.

---

## Theorem Inventory (`39` Primary + `3` Supplemental = `42` Audited Theorems)

1. **Integer Skip Samplers (`OcelotBounds/Sampler.lean`, `5` primary + `1` supplemental = `6` theorems):**
   - `sampler_monotone_telescopes`, `sampler_nonhit_telescopes`, `sampler_cell_zero_universal`, `sampler_isqrt_step_monotone`, `sampler_step_no_overflow`, and `q24_step_progress_and_monotone`: Certify exact integer bracket telescoping, universal Cell-0 coverage, overflow-free `HARMONIC` `isqrt` progression, and strict progress plus monotonicity of the `Q24 * Q15` step map whenever the supplied inverse deviates satisfy $`\mathrm{inv}_1 \le \mathrm{inv}_2`$.

2. **$`\mathbb{F}_{2^{64}}`$ (`0x1B`) Field Algebra, Artin–Schreier & Byte-Spread LUTs (`OcelotBounds/Gf64Poly0x1B.lean`, `6` theorems):**
   - `irreducible_x64_x4_x3_x_1`, `gf64_0x1b_clmul_reduction_exact`, `gf64_0x1b_frobenius_linear`, `gf64_0x1b_trace_eq_bit63_xor_bit61`, `gf64_0x1b_artin_schreier_right_inverse`, and `gf64_0x1b_field_mul_inv`: Certify irreducibility of $`T^{64} + T^4 + T^3 + T + 1`$, exact 2-`VPCLMULQDQ` + 4-bit top-nibble reduction, `0xA000000000000000` 2-bit trace identity, the verbatim `512 B` `kArtinSchreierH[64]` right-inverse table, the verbatim `512 B` `kGf64SqByte[256]` squaring table (`gf64SqLut_eq_gf64Sq`), and 10-multiply (plus 63 squarings) Itoh–Tsujii inversion.

3. **Sketch Cancellation & Peeling Soundness (`OcelotBounds/Peeling.lean`, `4` theorems):**
   - `sketch_difference_cancel`, `peel_singleton_preserves_residual`, `peel_pair_preserves_residual`, and `zero_residual_complete`: Certify common-key cancellation, residual sketch invariance across singleton and degree-2 `PAIR3` peeling steps, and zero-residual completeness under the observation-separation hypothesis `Sep_H` (every nonempty residual discrepancy yields a nonzero observation).

4. **Degree-2 `PAIR3` BCH & `VTC-128` Kernel Rejection (`OcelotBounds/BchPairCell.lean`, `5` theorems):**
   - `bch_cubic_identity_and_nonzero_sum`, `bch_artin_schreier_unique_pair`, `additive_checksum_breaks_swap_symmetry`, `vtc128_breaks_f2_kernel`, and `multi_limb_whitened_linear_recovery`: Certify unique degree-2 pair recovery (`gf64_solve_pair3_lane0`), additive tag orientation uniqueness whenever $`2(\mathrm{tag}_a - \mathrm{tag}_b) \not\equiv 0 \pmod{2^{32}}`$ (production declines ambiguous 32-bit or 24-bit tag differences), rejection of the 4-element $`\mathbb{F}_2`$-XOR kernel witness $`(4, 7, 9, 10)`$ across all $`2^4 = 16`$ sign patterns by wrapping $`\mathbb{Z}/2^{128}\mathbb{Z}`$ `VTC-128`, and linear upper-limb recovery for `128/256`-bit keys.

5. **Packet-0 `PinSketch` Algebra (`OcelotBounds/PinSketch.lean`, `4` primary + `1` supplemental = `5` theorems):**
   - `pinsketch_odd_sum_cancel_and_even_square`, `pinsketch_distinct_roots_unique`, `pinsketch_bch_key_equation`, `pinsketch_zero_key_and_cell0_crosscheck`, and `cnt8_signed_unit_injective`: Certify odd-moment cancellation, reciprocal locator root uniqueness, Newton/BCH key-equation annihilation, and zero-key recovery via `cell[0].count` (`cnt8` unit injectivity modulo `256`).

6. **End-to-End VTC Commit Soundness & `PACKED8` / Remote-Commitment Refinements (`OcelotBounds/Summary.lean`, `1` primary + `1` supplemental = `2` audited theorems + `PACKED8` refinement):**
   - `decoder_commit_exact_or_collision` and `candDiffWeight_eq_iff_exact_sets` (plus `packed8_production_commit_exact_or_collision`): Any well-formed duplicate-free disjoint candidate pair (`WellFormedDiffLists`) accepted by Ocelot's 5-step VTC barrier — in both unbounded `ALIGNED32` and mod-256 `int8_t` `PACKED8` wire cells with optional 32-byte remote whole-set commitment verification — either equals $`(A \setminus B, B \setminus A)`$ identically or witnesses a nonzero signed collision in 128-bit wrapping modular verification.

7. **Rateless Sync Plane-1 Haar Wire Split Reconstruction & Zero-Locator Parity (`OcelotBounds/SyncSplitParity.lean`, `2` theorems):**
   - `sync_haar_split_right_child_conservation`: Certifies the exact production Plane-1 Haar split wire format and decoder reconstruction across all split depths $`h \in \{1, \dots, 15\}`$: unshifted 48-bit `s1`, separate 1-bit `par`, zero-bit child parity recovery $`p_R = (s_{1,P} \gg (48 - h)) \mathbin{\&} 1`$ and $`p_L = p_P \oplus p_R`$, full 48-bit left-child prefix restoration from the transmitted low $`48 - h`$ bits of $`s_{1,L}`$, zero-bit right-child recovery $`R = P \oplus L`$ across $`(s_1, s_3, s_5)`$, and depth-dependent SplitMix64 check-bit conservation (`3` bits / mask `0x7` at depths `1..3`, `1` bit / mask `0x1` at depths `4..15`).
   - `sync_zero_locator_parity_disambiguation`: Proves that explicit 1-bit occupancy parity with unshifted 48-bit `s1` separates empty $`\varnothing`$ `(0, 0)` from singleton $`\{0\}`$ `(0, 1)`, separates singleton $`\{u\}`$ `(u, 1)` from zero-pair $`\{0, u\}`$ `(u, 0)` for every $`u \ne 0`$, and uniquely recovers zero-locator membership when recovered nonzero roots cancel $`s_1`$.

8. **$`\mathbb{F}_{2^{48}}`$ (`0x2D`) Two-Pass Carryless Reduction, LUTs & Irreducibility (`OcelotBounds/SyncGf48Poly0x2D.lean`, `2` theorems):**
   - `gf48_0x2d_two_pass_clmul_reduction_exact`: Proves that `sync_gf48_fold96` (two-pass carryless fold by `0x2D`), `sync_gf48_sqr_ce`, `kSyncSqSpreadNib[16]`, `clmul4x4` diagonal squaring, and `pack_nibble48_lut` Frobenius panels (`frobNibble48Lut_eq_iterSq48`) match Euclidean polynomial remainder modulo $`P_{48}(x) = x^{48} + x^5 + x^3 + x^2 + 1`$ identically across all $`2^{96}`$ 96-bit binary polynomials, and satisfy Frobenius ring-endomorphism laws.
   - `irreducible_x48_x5_x3_x2_1`: Certifies the exact production 9-multiply (plus squarings) Itoh–Tsujii multiplicative inverse `gf48Inv` (`1 -> 2 -> 3 -> 6 -> 12 -> 5 -> 11 -> 23 -> 24 -> 47` + final square) across $`\mathbb{F}_{2^{48}}`$, zero-divisor freedom, and full irreducibility of $`P_{48}(x) = x^{48} + x^5 + x^3 + x^2 + 1`$ over $`\mathbb{F}_2[x]`$.

9. **Rateless Sync Stateless 1-Bit $`\mathbb{Z}/4\mathbb{Z} \to \mathbb{F}_2`$ Orientation (`OcelotBounds/SyncMod4Orient.lean`, `2` theorems):**
   - `sync_stateless_1bit_mod4_rhs_exact`: Certifies `sync_stateless_rhs_bit(n_inc, rx_a_hi, local_b4)`: for all raw Haar incidences $`c = \lvert A \cap B \rvert`$, $`r = \lvert A \setminus B \rvert`$, and $`\ell = \lvert B \setminus A \rvert`$, transmitting only the single bit `rx_a_hi = ((c + r) / 2) mod 2` reconstructs $`(c + r) \bmod 4`$ from local $`(c + \ell) \bmod 4`$ and Plane-1 resolved $`(r + \ell) \bmod 4`$, and evaluates $`((n_{\mathrm{inc}} - a_4 + b_4) \bmod 4) \gg 1 = \ell \bmod 2 \in \mathbb{F}_2`$, cancelling arbitrary shared-item multiplicity $`c`$ completely.
   - `sync_haar_disjoint_leaf_and_m4ri_orientation_sound`: Proves disjoint-leaf XOR parity preservation (`rhs_P ^^^ rhs_L`), equal-dimension $`\mathbb{F}_2`$ row-elimination invariance, exact unit-pivot direction recovery (`syncF2UnitRow s.length p · s = s[p]` for `p < s.length`), and algebraic inconsistency of any all-zero row paired with RHS `1`.

10. **KV Map ($`\mathbb{F}_{2^{64}}`$ `0x1B`) & Multiset ($`\mathbb{F}_{2^{61}-1}`$) Rank-1 Cauchy–Schwarz Purity (`OcelotBounds/KvCauchySchwarz.lean`, `5` theorems):**
    - `kv_rank1_cauchy_schwarz_singleton`: Certifies that for any nonzero field weight $`w \ne 0`$ and locator $`\tau \in \mathbb{F}_{2^{64}}`$ (`0x1B`), $`(S_0, S_1, S_2) = (w, w\tau, w\tau^2)`$ satisfies $`S_0 \ne 0`$, $`S_1^2 \oplus S_0 S_2 = 0`$, and $`S_1 S_0^{-1} = \tau`$.
    - `kv_rank1_two_key_collision_rejected`: Certifies the exact cross-term identity $`S_1^2 \oplus S_0 S_2 = w_1 w_2 (\tau_1 \oplus \tau_2)^2 \ne 0`$ for every 2-key collision $`\tau_1 \ne \tau_2`$ with $`w_1, w_2 \ne 0`$, unconditionally rejecting `+1 / -1` (`INSERT` + `DELETE`, $`\Delta c = 0`$) and 2-mutation ($`\Delta c = 0`$) cell collisions with `0` false singletons.
    - `kv_multilimb_horner_key_recovery`: Proves zero-$`K_0`$-wire-storage exact linear limb recovery for `16 B` ($`L = 2`$) and `32 B` ($`L = 4`$) keys from $`(S_0, S_1, K_1, \dots, K_{L-1})`$ plus the distinct-key polynomial root bound ($`\le L - 1`$ colliding session scalars $`\alpha \in \mathbb{F}_{2^{64}}`$).
    - `kv_mersenne61_multiset_cauchy_schwarz`: Certifies exact two-step `61`-bit shift-and-add reduction modulo Mersenne prime $`p = 2^{61} - 1`$ (`kv_fp61_mul`), even-multiplicity ($`\Delta \mu = \pm 2`$) survival, singleton purity, and unconditional 2-key collision rejection $`S_1^2 - S_0 S_2 = -\Delta\mu_1 \Delta\mu_2 w_1 w_2 (\tau_1 - \tau_2)^2 \not\equiv 0 \pmod p`$.
    - `kv_vtc_commit_exact_or_collision`: Proves unchanged-record cancellation (`0` wire churn when $`A(k) = B(k)`$) and end-to-end `DualVtc128` commit soundness across `(INSERT, DELETE, MUTATE)` KV maps and signed `int32` multisets.

11. **`4/8/16 KiB` Page Sub-Block `GF(256)` (`0x11D`) Cauchy Uniqueness & Heavy-Split Peeling (`OcelotBounds/PageSubblockCauchy.lean`, `3` theorems):**
    - `page_heavy_mutation_singleton_peel_exact`: Proves that for **any** dirty sub-block Hamming weight $`u \in [0, 64]`$ (including `64/64`-cacheline B-tree page splits with $`u \gt t`$) and any $`\mathbb{F}_2`$-linear sub-page syndrome map $`Y`$, isolating page $`p_0`$ yields $`Y(X_A(p_0) \oplus X_B(p_0))`$ identically and peels $`p_0`$ cleanly from every other visited cell with `0` cascade stall.
    - `page_gf256_0x11d_vandermonde_unique_subblock`: Certifies that all `64` sub-block locators $`x_j = \alpha^j`$ ($`\alpha = \text{0x02}`$) in primitive Reed–Solomon $`\mathrm{GF}(256)`$ (`0x11D`: $`x^8 + x^4 + x^3 + x^2 + 1`$) are nonzero and distinct, and any two $`\le t`$-sub-block edits with matching $`2t`$ syndrome rows are bit-identical across all `64` sub-blocks and all $`B_s`$ byte columns.
    - `page_tag_plus_rescue_exact_recovery`: Certifies `OCELOT_PAGE_MODE_PATCH_1RTT`: patching tag-mismatch set $`E`$ isolates strictly the `12`-bit tag-collision support $`\mathrm{supp}(X_A \oplus X_B) \setminus E`$, preserves syndrome linearity $`Y_r(X_A) \oplus Y_r(\tilde{X}) = Y_r(X_A \oplus \tilde{X})`$, and deterministically heals up to $`t_{\mathrm{rescue}}`$ tag-collided dirty sub-blocks to exact bit-identity $`\tilde{X} \oplus \Delta = X_A`$.

*(Empirical coded-cell peeling thresholds and two-tree `BCH(3)` Monte Carlo residual-rank tail bounds are validated experimentally in `tests/` and [`BENCHMARKS.md`](../../BENCHMARKS.md) rather than asserted as asymptotic formal theorems.)*

---

## Local Verification

```bash
cd proofs/ocelot_bounds
lake build -KleanArgs=-DwarningAsError=true
lake env lean -DwarningAsError=true AxiomAudit.lean
lake env lean -DwarningAsError=true Solution.lean
```
