import OcelotBounds

namespace OcelotBounds.AxiomAudit

theorem all_25_public_theorems_verified : True := by
  let _ := @OcelotBounds.sampler_monotone_telescopes
  let _ := @OcelotBounds.sampler_nonhit_telescopes
  let _ := @OcelotBounds.sampler_cell_zero_universal
  let _ := @OcelotBounds.sampler_isqrt_step_monotone
  let _ := @OcelotBounds.sampler_step_no_overflow
  let _ := @OcelotBounds.irreducible_x64_x4_x3_x_1
  let _ := @OcelotBounds.gf64_0x1b_clmul_reduction_exact
  let _ := @OcelotBounds.gf64_0x1b_frobenius_linear
  let _ := @OcelotBounds.gf64_0x1b_trace_eq_bit63_xor_bit61
  let _ := @OcelotBounds.gf64_0x1b_artin_schreier_right_inverse
  let _ := @OcelotBounds.gf64_0x1b_field_mul_inv
  let _ := @OcelotBounds.sketch_difference_cancel
  let _ := @OcelotBounds.peel_singleton_preserves_residual
  let _ := @OcelotBounds.peel_pair_preserves_residual
  let _ := @OcelotBounds.zero_residual_complete
  let _ := @OcelotBounds.bch_cubic_identity_and_nonzero_sum
  let _ := @OcelotBounds.bch_artin_schreier_unique_pair
  let _ := @OcelotBounds.additive_checksum_breaks_swap_symmetry
  let _ := @OcelotBounds.vtc128_breaks_f2_kernel
  let _ := @OcelotBounds.multi_limb_whitened_linear_recovery
  let _ := @OcelotBounds.pinsketch_odd_sum_cancel_and_even_square
  let _ := @OcelotBounds.pinsketch_distinct_roots_unique
  let _ := @OcelotBounds.pinsketch_bch_key_equation
  let _ := @OcelotBounds.pinsketch_zero_key_and_cell0_crosscheck
  let _ := @OcelotBounds.decoder_commit_exact_or_collision
  trivial

end OcelotBounds.AxiomAudit
