# What does Lean prove about Ocelot?

If a cell really contains two distinct 64-bit locators, does the quadratic solver get both back? **Yes, in either order.**

Does finding two roots prove the cell held only those keys? **No.** That's a different question, and it's why the decoder also checks the residual and the whole-set sum.

This directory contains **42 audited theorems across 11 Lean modules**. They describe mathematical models of the codec. The [proof guide](../../docs/math/04-lean4-theorems-isa-and-references.md) connects them to the [scalar examples](../../codec_details.md), [wire formats](../../code_math.md) and [implementation tests](../../tests).

## How do I run the checks?

Use the Lean toolchain pinned in [lean-toolchain](lean-toolchain). The project uses Lean's own libraries and has no Mathlib dependency. From the repository root, run

```bash
cd proofs/ocelot_bounds
lake build
lake env lean -DwarningAsError=true AxiomAudit.lean
lake env lean -DwarningAsError=true Solution.lean
```

[Lake](lakefile.toml) treats warnings as errors. Its default targets include the [module imports](OcelotBounds.lean), the [solution entry point](Solution.lean) and the [axiom audit](AxiomAudit.lean).

The audit checks 39 primary names, 3 supplemental names and their concatenation. Each name must occur once in its list and resolve to a theorem. The [comparator manifest](comparator.json) lists the 42 qualified names under `OcelotBounds`.

`Lean.collectAxioms` follows transitive dependencies. The only permitted axioms are `propext`, `Classical.choice` and `Quot.sound`. A dependency on `sorryAx`, a custom axiom or a compiler-trust axiom fails the check.

## Where is each statement?

Click a module to see its definitions and hypotheses. Expand a group to find the exact theorem names. An entry marked † belongs to the supplemental list.

### Which cells does a key visit?

[Sampler.lean](OcelotBounds/Sampler.lean) · 6 statements · [Skip equations](../../docs/math/01-skip-samplers-and-radix-slab.md)

<details>
<summary>What does a valid integer bracket tell us?</summary>

| Theorem | Result |
| --- | --- |
| `sampler_monotone_telescopes` | Cross-multiplying the survival factors cancels intermediate terms. |
| `sampler_nonhit_telescopes` | The harmonic product has the same endpoint form. |
| `sampler_cell_zero_universal` | Every item starts at cell 0, whose fold is the universal summary. |
| `sampler_isqrt_step_monotone` | For a strictly increasing scale and the stated bounds, the bracket is unique and advances. |
| `sampler_step_no_overflow` | The bounded products, quotient and next index fit their stated widths. |
| `q24_step_progress_and_monotone` † | Ordered inverse factors give ordered, capped steps with progress below the index bound. |

The bracket theorem assumes valid brackets. The fixed-point theorem takes the inverse factors as inputs. Neither checks every instruction that computes those inputs.

</details>

### Why can a pair be recovered?

[Gf64Poly0x1B.lean](OcelotBounds/Gf64Poly0x1B.lean) · 6 statements · [BchPairCell.lean](OcelotBounds/BchPairCell.lean) · 5 statements · [PAIR3 derivation](../../docs/math/02-gf64-pair3-and-artin-schreier.md)

<details>
<summary>Which identities does the pair solver use?</summary>

| Theorem | Result |
| --- | --- |
| `irreducible_x64_x4_x3_x_1` | No two nonzero polynomials of degree below 64 multiply to the modulus. |
| `gf64_0x1b_clmul_reduction_exact` | The 128-bit reduction agrees with polynomial remainder. Multiplication and squaring agree with that model. |
| `gf64_0x1b_frobenius_linear` | Squaring preserves both XOR and multiplication. |
| `gf64_0x1b_trace_eq_bit63_xor_bit61` | The trace is bit 63 XOR bit 61. |
| `gf64_0x1b_artin_schreier_right_inverse` | Exactly the trace-zero inputs have solutions to u² ⊕ u = h. The chosen root has low bit zero. |
| `gf64_0x1b_field_mul_inv` | Each nonzero element times its computed inverse is one. |
| `bch_cubic_identity_and_nonzero_sum` | The first and third sums determine the product when the first is nonzero. |
| `bch_artin_schreier_unique_pair` | Two distinct input locators are exactly the roots returned up to order. |
| `additive_checksum_breaks_swap_symmetry` | Swapping opposite signs changes a 32-bit tag difference exactly when doubling it gives a nonzero result. |
| `vtc128_breaks_f2_kernel` | Four distinct words can XOR to zero while all 16 signed sums are nonzero modulo 2¹²⁸. |
| `multi_limb_whitened_linear_recovery` | Whitening is reversible. Two distinct whitened low limbs let us solve for each upper limb. |

The checksum theorem uses `BitVec 32`. The shorter wire tag has its own width. The four-word witness is an existence result.

</details>

### When can the stream decoder publish an answer?

[Peeling.lean](OcelotBounds/Peeling.lean) · 4 statements · [PinSketch.lean](OcelotBounds/PinSketch.lean) · 5 statements · [Summary.lean](OcelotBounds/Summary.lean) · 2 statements · [Peeling and verification](../../docs/math/03-pinsketch-peeling-and-vtc.md)

<details>
<summary>Which steps need a correct candidate or an extra hypothesis?</summary>

| Theorem | Result |
| --- | --- |
| `sketch_difference_cancel` | Subtracting the sketches encodes the signed difference. Common keys cancel. |
| `peel_singleton_preserves_residual` | Subtracting one contribution preserves the residual equation. A correct nonzero peel removes one key. |
| `peel_pair_preserves_residual` | The analogous statement removes two distinct keys for a correct pair. |
| `zero_residual_complete` | Exact answers clear the sketch. The converse uses the separation hypothesis `Sep_H`. |
| `pinsketch_odd_sum_cancel_and_even_square` | Common powers cancel. Squaring obtains the sum at twice the exponent. |
| `pinsketch_distinct_roots_unique` | For nonzero inputs, evaluating the reciprocal locator at an inverse tests root membership. |
| `pinsketch_bch_key_equation` | The locator coefficients annihilate the syndrome sequence. |
| `pinsketch_zero_key_and_cell0_crosscheck` | Positive powers miss zero. After the other weights agree, the count difference reveals its weight. |
| `cnt8_signed_unit_injective` † | −1, 0 and +1 have distinct byte encodings. |
| `decoder_commit_exact_or_collision` | Acceptance gives well-formed lists and either exact differences or a nonzero discrepancy with zero modular sum. |
| `candDiffWeight_eq_iff_exact_sets` † | With disjoint candidate lists, a correct signed weight implies both membership statements for that key. |

`Summary.lean` also contains `packed8_production_commit_exact_or_collision`. It is a separate refinement outside the 42-name inventory. The count includes only named audit entries, regardless of how many supporting lemmas a file contains.

</details>

### How can one-way sync leave bits out?

[SyncSplitParity.lean](OcelotBounds/SyncSplitParity.lean) · 2 statements · [SyncGf48Poly0x2D.lean](OcelotBounds/SyncGf48Poly0x2D.lean) · 2 statements · [SyncMod4Orient.lean](OcelotBounds/SyncMod4Orient.lean) · 2 statements · [Haar splits](../../docs/math/05-rateless-sync-haar-bch3.md) · [Direction bits](../../docs/math/06-grouped-payload-and-orientation.md)

<details>
<summary>What can the receiver reconstruct?</summary>

| Theorem | Result |
| --- | --- |
| `sync_haar_split_right_child_conservation` | Given valid prefixes at depths 1–15, decoding restores both children's parity, three moments and retained check bits. |
| `sync_zero_locator_parity_disambiguation` | A zero locator preserves the first moment and flips occupancy parity. |
| `gf48_0x2d_two_pass_clmul_reduction_exact` | Two folds give polynomial remainder for every 96-bit input. Multiplication and squaring satisfy the stated field identities. |
| `irreducible_x48_x5_x3_x2_1` | Nonzero elements have the computed inverse. The degree-48 modulus has no proper polynomial factorization. |
| `sync_stateless_1bit_mod4_rhs_exact` | One high bit, the local count and the incident count give local-only parity. |
| `sync_haar_disjoint_leaf_and_m4ri_orientation_sound` | Disjoint leaf parity and equal-width row XOR preserve solutions. A unit row gives a direction. A zero row cannot equal one. |

Row operations preserve a solution when it exists. They don't guarantee that a particular frame prefix supplies enough independent rows.

</details>

### How do changed values and pages behave?

[KvCauchySchwarz.lean](OcelotBounds/KvCauchySchwarz.lean) · 5 statements · [PageSubblockCauchy.lean](OcelotBounds/PageSubblockCauchy.lean) · 3 statements · [Maps, counts and pages](../../docs/math/07-kv-multiset-and-page-delta-sync.md)

<details>
<summary>What assumptions do purity and sparse repair need?</summary>

| Theorem | Result |
| --- | --- |
| `kv_rank1_cauchy_schwarz_singleton` | A nonzero weight gives a zero determinant and a recoverable locator. |
| `kv_rank1_two_key_collision_rejected` | Two nonzero weights at distinct locators give a nonzero determinant. |
| `kv_multilimb_horner_key_recovery` | A singleton determines the two or four key limbs. Distinct keys give the stated bound on colliding evaluation points. |
| `kv_mersenne61_multiset_cauchy_schwarz` | The product fold is exact and ±2 survive. The locator and rejection claims use the stated inverse and divisibility hypotheses. |
| `kv_vtc_commit_exact_or_collision` | Equal map records cancel. A matching modular sum implies exact record weights or a signed collision. |
| `page_heavy_mutation_singleton_peel_exact` | An isolated page's linear sketch can be subtracted regardless of how many sub-blocks changed. |
| `page_gf256_0x11d_vandermonde_unique_subblock` | The 64 locators are distinct and nonzero. Equal 2t syndromes identify at most one change affecting at most t sub-blocks. |
| `page_tag_plus_rescue_exact_recovery` | Overwriting selected blocks clears them. If the residual and candidate each fit the rescue bound, matching syndromes force exact repair. |

The page proof takes the overwrite set as input. It makes no assumption about how often a short tag collides. Neither the C++ implementation nor its performance is verified by `lake build`.

</details>
