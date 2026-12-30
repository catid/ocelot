import Lean
import OcelotBounds

namespace OcelotBounds.AxiomAudit

open Lean Elab Command

def expected39Theorems : List Name := [
  `OcelotBounds.sampler_monotone_telescopes,
  `OcelotBounds.sampler_nonhit_telescopes,
  `OcelotBounds.sampler_cell_zero_universal,
  `OcelotBounds.sampler_isqrt_step_monotone,
  `OcelotBounds.sampler_step_no_overflow,
  `OcelotBounds.irreducible_x64_x4_x3_x_1,
  `OcelotBounds.gf64_0x1b_clmul_reduction_exact,
  `OcelotBounds.gf64_0x1b_frobenius_linear,
  `OcelotBounds.gf64_0x1b_trace_eq_bit63_xor_bit61,
  `OcelotBounds.gf64_0x1b_artin_schreier_right_inverse,
  `OcelotBounds.gf64_0x1b_field_mul_inv,
  `OcelotBounds.sketch_difference_cancel,
  `OcelotBounds.peel_singleton_preserves_residual,
  `OcelotBounds.peel_pair_preserves_residual,
  `OcelotBounds.zero_residual_complete,
  `OcelotBounds.bch_cubic_identity_and_nonzero_sum,
  `OcelotBounds.bch_artin_schreier_unique_pair,
  `OcelotBounds.additive_checksum_breaks_swap_symmetry,
  `OcelotBounds.vtc128_breaks_f2_kernel,
  `OcelotBounds.multi_limb_whitened_linear_recovery,
  `OcelotBounds.pinsketch_odd_sum_cancel_and_even_square,
  `OcelotBounds.pinsketch_distinct_roots_unique,
  `OcelotBounds.pinsketch_bch_key_equation,
  `OcelotBounds.pinsketch_zero_key_and_cell0_crosscheck,
  `OcelotBounds.decoder_commit_exact_or_collision,
  `OcelotBounds.sync_haar_split_right_child_conservation,
  `OcelotBounds.sync_zero_locator_parity_disambiguation,
  `OcelotBounds.gf48_0x2d_two_pass_clmul_reduction_exact,
  `OcelotBounds.irreducible_x48_x5_x3_x2_1,
  `OcelotBounds.sync_stateless_1bit_mod4_rhs_exact,
  `OcelotBounds.sync_haar_disjoint_leaf_and_m4ri_orientation_sound,
  `OcelotBounds.kv_rank1_cauchy_schwarz_singleton,
  `OcelotBounds.kv_rank1_two_key_collision_rejected,
  `OcelotBounds.kv_multilimb_horner_key_recovery,
  `OcelotBounds.kv_mersenne61_multiset_cauchy_schwarz,
  `OcelotBounds.kv_vtc_commit_exact_or_collision,
  `OcelotBounds.page_heavy_mutation_singleton_peel_exact,
  `OcelotBounds.page_gf256_0x11d_vandermonde_unique_subblock,
  `OcelotBounds.page_tag_plus_rescue_exact_recovery
]

def permittedStandardAxioms : List Name := [
  `propext,
  `Classical.choice,
  `Quot.sound
]

def verifyTheoremList (names : List Name) (expectedCount : Option Nat := some 39) : CommandElabM Unit := do
  if let some exp := expectedCount then
    if names.length != exp then
      throwError "AxiomAudit: expected {exp} theorems, got {names.length}"
  let mut seen : List Name := []
  let env ← getEnv
  for thm in names do
    if seen.contains thm then
      throwError "AxiomAudit: duplicate theorem entry {thm}"
    seen := thm :: seen
    match env.find? thm with
    | none =>
      throwError "AxiomAudit: missing theorem {thm} in environment"
    | some (ConstantInfo.thmInfo _) =>
      let axs ← liftCoreM (Lean.collectAxioms thm)
      for ax in axs do
        if !permittedStandardAxioms.contains ax then
          throwError "AxiomAudit: forbidden axiom '{ax}' in transitive dependencies of '{thm}'"
    | some _ =>
      throwError "AxiomAudit: declaration '{thm}' is not a theorem (must be ConstantInfo.thmInfo)"

def expectedSupplementTheorems : List Name := [
  `OcelotBounds.q24_step_progress_and_monotone,
  `OcelotBounds.cnt8_signed_unit_injective,
  `OcelotBounds.candDiffWeight_eq_iff_exact_sets
]

def expectedAll42Theorems : List Name :=
  expected39Theorems ++ expectedSupplementTheorems

elab "#run_ocelot_axiom_audit" : command => do
  verifyTheoremList expected39Theorems (some 39)
  verifyTheoremList expectedSupplementTheorems (some 3)
  verifyTheoremList expectedAll42Theorems (some 42)

#run_ocelot_axiom_audit

theorem all_39_public_theorems_verified : True := trivial
theorem all_42_audited_theorems_verified : True := trivial

end OcelotBounds.AxiomAudit
