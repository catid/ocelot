import Lean
import OcelotBounds

namespace OcelotBounds.AxiomAudit

open Lean Elab Command

def expected30Theorems : List Name := [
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
  `OcelotBounds.v2_sr_irs_palindrome_halves_muls,
  `OcelotBounds.v2_factored_frobenius_bridge_invertible,
  `OcelotBounds.v2_gf4_nullspace_orthogonality_soundness,
  `OcelotBounds.v2_mod4_sign_delta_recovers_orientation,
  `OcelotBounds.v2_oc20_slpb8_1rtt_wire_bytes_exact
]

def permittedStandardAxioms : List Name := [
  `propext,
  `Classical.choice,
  `Quot.sound
]

def verifyTheoremList (names : List Name) (expectedCount : Option Nat := some 30) : CommandElabM Unit := do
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

def expected613SupplementTheorems : List Name := [
  `OcelotBounds.q24_step_progress_and_monotone,
  `OcelotBounds.cnt8_signed_unit_injective,
  `OcelotBounds.candDiffWeight_eq_iff_exact_sets
]

def expectedAll33Theorems : List Name :=
  expected30Theorems ++ expected613SupplementTheorems

elab "#run_ocelot_axiom_audit" : command => do
  verifyTheoremList expected30Theorems (some 30)
  verifyTheoremList expected613SupplementTheorems (some 3)
  verifyTheoremList expectedAll33Theorems (some 33)

#run_ocelot_axiom_audit

theorem all_30_public_theorems_verified : True := trivial
theorem all_33_audited_theorems_verified : True := trivial

end OcelotBounds.AxiomAudit
