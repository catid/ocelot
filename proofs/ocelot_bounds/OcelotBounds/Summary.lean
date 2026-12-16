/-
  OcelotBounds/Summary.lean
  End-to-end Verify-Then-Commit (`VTC`) soundness theorem for `Ocelot`:
    `decoder_commit_exact_or_collision`:
      Any reconciliation transcript accepted by `Ocelot`'s 6-step zero-mutation VTC commit
      barrier either recovers the exact symmetric difference `(A \ B, B \ A)` across the entire
      universe `U`, OR witnesses a non-zero discrepancy vector `D - C != 0` whose 128-bit
      wrapping `G_vtc` commitment in `Z / 2^128 Z` collides with `0` (probability `<= 2^{-128}`
      under random-oracle / PRF security, and impossible under `Sep_H`).
-/

import OcelotBounds.Sampler
import OcelotBounds.Gf64Poly0x1B
import OcelotBounds.Peeling
import OcelotBounds.BchPairCell
import OcelotBounds.PinSketch

namespace OcelotBounds

/-- Candidate signed difference weight emitted by decoder `(candAOnly, candBOnly)`. -/
def candDiffWeight {Key : Type} [DecidableEq Key] (candAOnly candBOnly : List Key) (x : Key) : Int :=
  (if decide (x ∈ candAOnly) then 1 else 0) - (if decide (x ∈ candBOnly) then 1 else 0)

/-- Ocelot's Verify-Then-Commit (`VTC`) acceptance barrier: subtracting local set `B` and the
    candidate difference `(candAOnly, candBOnly)` from remote frame `A` yields `zeroSketchObs m`
    (all `m` cells zero, `globalS3 == 0`, and 128-bit `globalVtc == 0` in `Z / 2^128 Z`). -/
def vtcCommitAccepts {Key : Type} [DecidableEq Key]
    (U : List Key) (proj : ItemProjection Key) (m : Nat)
    (A B : Key → Bool) (candAOnly candBOnly : List Key) : Prop :=
  subSketchObs
    (subSketchObs (encodeSet U proj m A) (encodeSet U proj m B))
    (evalSketch U proj m (candDiffWeight candAOnly candBOnly)) = zeroSketchObs m

/-- End-to-End Composition Theorem (`decoder_commit_exact_or_collision`):
    Whenever `vtcCommitAccepts` holds:
      1. Either `candDiffWeight` equals the exact ground-truth `diffWeight A B` on all `x ∈ U`,
         OR there is an explicit non-zero signed collision in 128-bit `G_vtc` (`Z / 2^128 Z`)
         (and simultaneously in all `m` cells and `globalS3`).
      2. Under `Sep_H`, acceptance guarantees 100% exact reconciliation (`C x = D x` for all `x ∈ U`). -/
theorem decoder_commit_exact_or_collision {Key : Type} [DecidableEq Key]
    (U : List Key) (proj : ItemProjection Key) (m : Nat)
    (A B : Key → Bool) (candAOnly candBOnly : List Key)
    (h_accept : vtcCommitAccepts U proj m A B candAOnly candBOnly) :
    ((∀ x ∈ U, candDiffWeight candAOnly candBOnly x = diffWeight A B x) ∨
     ((∃ x ∈ U, diffWeight A B x ≠ candDiffWeight candAOnly candBOnly x) ∧
      sumMod (fun x => zsmulMod (diffWeight A B x - candDiffWeight candAOnly candBOnly x) (proj.vtc128 x)) U = 0#128)) ∧
    (Sep_H U proj m (diffWeight A B) (candDiffWeight candAOnly candBOnly) →
      ∀ x ∈ U, candDiffWeight candAOnly candBOnly x = diffWeight A B x) := by
  unfold vtcCommitAccepts at h_accept
  rw [(sketch_difference_cancel U proj m A B).1] at h_accept
  constructor
  · by_cases h_all : ∀ x ∈ U, candDiffWeight candAOnly candBOnly x = diffWeight A B x
    · exact Or.inl h_all
    · right
      have hex : ∃ x ∈ U, diffWeight A B x ≠ candDiffWeight candAOnly candBOnly x := by
        clear h_accept
        induction U with
        | nil =>
          exfalso
          apply h_all
          intro x hx; cases hx
        | cons y ys ih =>
          by_cases hy : candDiffWeight candAOnly candBOnly y = diffWeight A B y
          · have hnot_ys : ¬(∀ x ∈ ys, candDiffWeight candAOnly candBOnly x = diffWeight A B x) := by
              intro hys
              apply h_all
              intro x hx
              rcases List.mem_cons.mp hx with rfl | hmem
              · exact hy
              · exact hys x hmem
            rcases ih hnot_ys with ⟨w, hw_mem, hw_ne⟩
            exact ⟨w, List.Mem.tail y hw_mem, hw_ne⟩
          · exact ⟨y, List.Mem.head ys, Ne.symm hy⟩
      rw [evalSketch_sub] at h_accept
      have hvtc : (evalSketch U proj m (fun x => diffWeight A B x - candDiffWeight candAOnly candBOnly x)).globalVtc =
          (zeroSketchObs m).globalVtc := congrArg SketchObs.globalVtc h_accept
      exact ⟨hex, hvtc⟩
  · intro hsep
    exact (zero_residual_complete U proj m (diffWeight A B) (candDiffWeight candAOnly candBOnly)).2 h_accept hsep

end OcelotBounds
