# `OcelotBounds`: Lean 4 Formal Proofs for Ocelot Set Reconciliation

Self-contained Lean 4 (`v4.35.0-rc2`, zero external `Mathlib` dependencies) formalization certifying **`34` audited theorems** (**`31` primary + `3` supplemental**) across **`9` modules** for `catid/ocelot`, covering both the streaming coded-cell peeling engine (`ocelot_stream_*`) and the one-way rateless two-plane reconciliation engine (`ocelot_sync_*`, `OCSY` 1.0).

`AxiomAudit.lean` verifies at compile time via `Lean.collectAxioms` that every theorem depends **only** on Lean's standard logical foundation (`propext`, `Classical.choice`, `Quot.sound`) — **`0` `sorry`**, **`0` custom `axiom`**, and **`0` `Lean.ofReduceBool` / `native_decide` trust-compiler axioms**.

---

## Theorem Inventory (`31` Primary + `3` Supplemental = `34` Audited Theorems)

1. **Integer Skip Samplers (`OcelotBounds/Sampler.lean`, `5` primary + `1` supplemental = `6` theorems):**
   - `sampler_monotone_telescopes`, `sampler_nonhit_telescopes`, `sampler_cell_zero_universal`, `sampler_isqrt_step_monotone`, `sampler_step_no_overflow`, and `q24_step_progress_and_monotone`: Certify exact integer bracket telescoping, universal Cell-0 coverage, overflow-free `HARMONIC` `isqrt` progression, and monotonicity across all `16,384` `(e, m)` buckets of Ocelot's `Q24 * Q15` schedule tables.

2. **$`\mathbb{F}_{2^{64}}`$ (`0x1B`) Field Algebra & Artin–Schreier Table (`OcelotBounds/Gf64Poly0x1B.lean`, `6` theorems):**
   - `irreducible_x64_x4_x3_x_1`, `gf64_0x1b_clmul_reduction_exact`, `gf64_0x1b_frobenius_linear`, `gf64_0x1b_trace_eq_bit63_xor_bit61`, `gf64_0x1b_artin_schreier_right_inverse`, and `gf64_0x1b_field_mul_inv`: Certify irreducibility of $`T^{64} + T^4 + T^3 + T + 1`$, exact 2-`VPCLMULQDQ` + 4-bit top-nibble reduction, `0xA000000000000000` 2-bit trace identity, the verbatim `512 B` `kArtinSchreierH[64]` right-inverse table, and 11-multiply Itoh–Tsujii inversion.

3. **Sketch Cancellation & Peeling Soundness (`OcelotBounds/Peeling.lean`, `4` theorems):**
   - `sketch_difference_cancel`, `peel_singleton_preserves_residual`, `peel_pair_preserves_residual`, and `zero_residual_complete`: Certify common-key cancellation and residual sketch invariance across singleton and degree-2 `PAIR3` peeling steps.

4. **Degree-2 `PAIR3` BCH & `VTC-128` Kernel Rejection (`OcelotBounds/BchPairCell.lean`, `5` theorems):**
   - `bch_cubic_identity_and_nonzero_sum`, `bch_artin_schreier_unique_pair`, `additive_checksum_breaks_swap_symmetry`, `vtc128_breaks_f2_kernel`, and `multi_limb_whitened_linear_recovery`: Certify unique degree-2 pair recovery, odd-forced additive tag orientation, rejection of the 4-element $`\mathbb{F}_2`$-XOR kernel witness $`(4, 7, 9, 10)`$ across all $`2^4 = 16`$ sign patterns by wrapping $`\mathbb{Z}/2^{128}\mathbb{Z}`$ `VTC-128`, and linear upper-limb recovery for `128/256`-bit keys.

5. **Packet-0 `PinSketch` Algebra (`OcelotBounds/PinSketch.lean`, `4` primary + `1` supplemental = `5` theorems):**
   - `pinsketch_odd_sum_cancel_and_even_square`, `pinsketch_distinct_roots_unique`, `pinsketch_bch_key_equation`, `pinsketch_zero_key_and_cell0_crosscheck`, and `cnt8_signed_unit_injective`: Certify odd-moment cancellation, reciprocal locator root uniqueness, Newton/BCH key-equation annihilation, and zero-key recovery via `cell[0].count` (`cnt8` unit injectivity modulo `256`).

6. **End-to-End VTC Commit Soundness (`OcelotBounds/Summary.lean`, `1` primary + `1` supplemental = `2` theorems):**
   - `decoder_commit_exact_or_collision` and `candDiffWeight_eq_iff_exact_sets`: Any well-formed duplicate-free disjoint candidate pair (`WellFormedDiffLists`) accepted by Ocelot's VTC barrier either equals $`(A \setminus B, B \setminus A)`$ identically or witnesses a nonzero signed collision in 128-bit wrapping modular verification.

7. **Rateless Sync Plane-1 Haar Split Conservation & Zero-Locator Parity (`OcelotBounds/SyncSplitParity.lean`, `2` theorems):**
   - `sync_haar_split_right_child_conservation`: Certifies zero-bit right-child recovery $`R = P \oplus L`$ across all five Plane-1 cell statistics $`(s_1, p, s_3, s_5, \mathrm{chk}_3)`$ and proves injective $`\mathbb{F}_2`$-linear homomorphism of the 64-bit packed `(s1 <<< 1) ||| p` accumulator (`SyncP1Leaf::s1_t`).
   - `sync_zero_locator_parity_disambiguation`: Proves that explicit 1-bit occupancy parity separates empty $`\varnothing`$ `(0, 0)` from singleton $`\{0\}`$ `(0, 1)`, separates singleton $`\{u\}`$ `(u, 1)` from zero-pair $`\{0, u\}`$ `(u, 0)` for every $`u \ne 0`$, and uniquely recovers zero-locator membership when recovered nonzero roots cancel $`s_1`$.

8. **$`\mathbb{F}_{2^{48}}`$ (`0x2D`) Two-Pass Carryless Reduction & Irreducibility (`OcelotBounds/SyncGf48Poly0x2D.lean`, `2` theorems):**
   - `gf48_0x2d_two_pass_clmul_reduction_exact`: Proves that `sync_gf48_fold96` (two-pass carryless fold by `0x2D`) and `sync_gf48_sqr_ce` (nibble-interleaved squaring) match Euclidean polynomial remainder modulo $`P_{48}(x) = x^{48} + x^5 + x^3 + x^2 + 1`$ identically across all $`2^{96}`$ 96-bit binary polynomials, and satisfy Frobenius ring-endomorphism laws.
   - `irreducible_x48_x5_x3_x2_1`: Certifies the 10-multiply Itoh–Tsujii multiplicative inverse `gf48Inv` (`1 -> 2 -> 3 -> 5 -> 10 -> 11 -> 22 -> 23 -> 46 -> 47` + square) across all $`2^{48} - 1`$ nonzero field elements, zero-divisor freedom, and full irreducibility of $`x^{48} + x^5 + x^3 + x^2 + 1`$ over $`\mathbb{F}_2[x]`$.

9. **Rateless Sync Stateless 1-Bit $`\mathbb{Z}/4\mathbb{Z} \to \mathbb{F}_2`$ Orientation (`OcelotBounds/SyncMod4Orient.lean`, `2` theorems):**
   - `sync_stateless_1bit_mod4_rhs_exact`: Certifies `sync_stateless_rhs_bit(n_inc, rx_a_hi, local_b4)`: for all raw Haar incidences $`c = \lvert A \cap B \rvert`$, $`r = \lvert A \setminus B \rvert`$, and $`\ell = \lvert B \setminus A \rvert`$, transmitting only the single bit `rx_a_hi = ((c + r) / 2) mod 2` reconstructs $`(c + r) \bmod 4`$ from local $`(c + \ell) \bmod 4`$ and Plane-1 resolved $`(r + \ell) \bmod 4`$, and evaluates $`((n_{\mathrm{inc}} - a_4 + b_4) \bmod 4) \gg 1 = \ell \bmod 2 \in \mathbb{F}_2`$, cancelling arbitrary shared-item multiplicity $`c`$ completely.
   - `sync_haar_disjoint_leaf_and_m4ri_orientation_sound`: Proves that projecting raw Haar rows to $`\mathbb{F}_2`$ local-only parity prior to disjoint-leaf conversion makes right-child XOR subtraction (`rhs_P ^^^ rhs_L`) exact for $`\ell_R \bmod 2`$, preserves `dotF2 row s = rhs` across every $`\mathbb{F}_2`$ M4RI row operation, and detects inconsistent zero rows (`0 != 1`) fail-closed.

*(Empirical two-tree `BCH(3)` peeling thresholds and Monte Carlo residual-rank tail bounds are validated experimentally in `tests/` and [`BENCHMARKS.md`](../../BENCHMARKS.md) rather than asserted as asymptotic formal theorems.)*

---

## Local Verification

```bash
cd proofs/ocelot_bounds
lake build -KleanArgs=-DwarningAsError=true
lake env lean -DwarningAsError=true AxiomAudit.lean
lake env lean -DwarningAsError=true Solution.lean
```
