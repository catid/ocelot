/-
  OcelotBounds/Summary.lean
  End-to-end Verify-Then-Commit (`VTC`) soundness theorem for `Ocelot`:
    `decoder_commit_exact_or_collision`:
      Any well-formed reconciliation transcript (`UniqueKeys candAOnly`, `UniqueKeys candBOnly`,
      disjoint `candAOnly` / `candBOnly`, and universe-contained in `U`) accepted by `Ocelot`'s
      6-step zero-mutation VTC commit barrier either recovers the exact directional difference
      sets `(A \ B, B \ A)` across `U`, OR witnesses a non-zero discrepancy vector `D - C != 0`
      whose 128-bit wrapping `G_vtc` commitment in `Z / 2^128 Z` collides with `0`
      (probability `2^{-128}` for a fixed candidate with an odd discrepancy coefficient, or
      `2^{-127}` for a `(+2, -2)` directional swap due to 2-torsion in `Z / 2^128 Z`, and
      impossible under `Sep_H`).
-/

import OcelotBounds.Sampler
import OcelotBounds.Gf64Poly0x1B
import OcelotBounds.Peeling
import OcelotBounds.BchPairCell
import OcelotBounds.PinSketch

namespace OcelotBounds

/-- Structural well-formedness enforced by `try_vtc_and_commit` (`ocelot_peel_decoder.cpp:282-320`):
    `peeled_set` is a duplicate-free `ArenaKeySet` partitioned by `sgn > 0` vs `sgn < 0` into
    disjoint duplicate-free lists `candAOnly` and `candBOnly` over the key universe `U`. -/
def WellFormedDiffLists {Key : Type} (U candAOnly candBOnly : List Key) : Prop :=
  UniqueKeys candAOnly ∧
  UniqueKeys candBOnly ∧
  (∀ x, x ∈ candAOnly → x ∉ candBOnly) ∧
  (∀ x, x ∈ candAOnly → x ∈ U) ∧
  (∀ x, x ∈ candBOnly → x ∈ U)

/-- Candidate signed difference weight emitted by decoder `(candAOnly, candBOnly)`. -/
def candDiffWeight {Key : Type} [DecidableEq Key] (candAOnly candBOnly : List Key) (x : Key) : Int :=
  (if decide (x ∈ candAOnly) then 1 else 0) - (if decide (x ∈ candBOnly) then 1 else 0)

/-- Ocelot's Verify-Then-Commit (`VTC`) acceptance barrier: candidate lists satisfy
    `WellFormedDiffLists` and subtracting local set `B` plus `(candAOnly, candBOnly)` from
    remote frame `A` yields `zeroSketchObs m` (all `m` cells zero, `globalS3 == 0`, and
    128-bit `globalVtc == 0` in `Z / 2^128 Z`). -/
def vtcCommitAccepts {Key : Type} [DecidableEq Key]
    (U : List Key) (proj : ItemProjection Key) (m : Nat)
    (A B : Key → Bool) (candAOnly candBOnly : List Key) : Prop :=
  WellFormedDiffLists U candAOnly candBOnly ∧
  subSketchObs
    (subSketchObs (encodeSet U proj m A) (encodeSet U proj m B))
    (evalSketch U proj m (candDiffWeight candAOnly candBOnly)) = zeroSketchObs m

/-- For disjoint candidate lists, equality of `candDiffWeight` and `diffWeight` at `x`
    implies exact directional set-membership equivalence `(x ∈ candAOnly ↔ A x ∧ ¬B x)`
    and `(x ∈ candBOnly ↔ ¬A x ∧ B x)`. -/
theorem candDiffWeight_eq_iff_exact_sets {Key : Type} [DecidableEq Key]
    (A B : Key → Bool) (candAOnly candBOnly : List Key)
    (h_disj : ∀ z, z ∈ candAOnly → z ∉ candBOnly)
    (x : Key)
    (hw : candDiffWeight candAOnly candBOnly x = diffWeight A B x) :
    (x ∈ candAOnly ↔ (A x = true ∧ B x = false)) ∧
    (x ∈ candBOnly ↔ (A x = false ∧ B x = true)) := by
  unfold candDiffWeight diffWeight setIndicator at hw
  by_cases ha : x ∈ candAOnly
  · have hb : x ∉ candBOnly := h_disj x ha
    simp only [ha, hb, decide_true, decide_false] at hw ⊢
    cases hAx : A x <;> cases hBx : B x <;> simp_all
  · by_cases hb : x ∈ candBOnly
    · simp only [ha, hb, decide_true, decide_false] at hw ⊢
      cases hAx : A x <;> cases hBx : B x <;> simp_all
    · simp only [ha, hb, decide_false] at hw ⊢
      cases hAx : A x <;> cases hBx : B x <;> simp_all

/-- End-to-End Composition Theorem (`decoder_commit_exact_or_collision`):
    Whenever `vtcCommitAccepts` holds:
      1. `candAOnly` and `candBOnly` are duplicate-free, mutually disjoint, and contained in `U`.
      2. Either `candDiffWeight` (and exact directional set membership `candAOnly = A \ B`,
         `candBOnly = B \ A`) matches ground truth on all `x ∈ U`, OR there is an explicit
         non-zero signed collision in 128-bit `G_vtc` (`Z / 2^128 Z`).
      3. Under `Sep_H`, acceptance guarantees 100% exact directional set reconciliation. -/
theorem decoder_commit_exact_or_collision {Key : Type} [DecidableEq Key]
    (U : List Key) (proj : ItemProjection Key) (m : Nat)
    (A B : Key → Bool) (candAOnly candBOnly : List Key)
    (h_accept : vtcCommitAccepts U proj m A B candAOnly candBOnly) :
    WellFormedDiffLists U candAOnly candBOnly ∧
    (((∀ x ∈ U, candDiffWeight candAOnly candBOnly x = diffWeight A B x ∧
        (x ∈ candAOnly ↔ (A x = true ∧ B x = false)) ∧
        (x ∈ candBOnly ↔ (A x = false ∧ B x = true))) ∨
     ((∃ x ∈ U, diffWeight A B x ≠ candDiffWeight candAOnly candBOnly x) ∧
      sumMod (fun x => zsmulMod (diffWeight A B x - candDiffWeight candAOnly candBOnly x) (proj.vtc128 x)) U = 0#128)) ∧
    (Sep_H U proj m (diffWeight A B) (candDiffWeight candAOnly candBOnly) →
      ∀ x ∈ U, candDiffWeight candAOnly candBOnly x = diffWeight A B x ∧
        (x ∈ candAOnly ↔ (A x = true ∧ B x = false)) ∧
        (x ∈ candBOnly ↔ (A x = false ∧ B x = true)))) := by
  rcases h_accept with ⟨hwf, h_obs⟩
  rcases hwf with ⟨hNodupA, hNodupB, hDisj, hSubA, hSubB⟩
  have hwf_full : WellFormedDiffLists U candAOnly candBOnly := ⟨hNodupA, hNodupB, hDisj, hSubA, hSubB⟩
  rw [(sketch_difference_cancel U proj m A B).1] at h_obs
  refine ⟨hwf_full, ?_, ?_⟩
  · by_cases h_all : ∀ x ∈ U, candDiffWeight candAOnly candBOnly x = diffWeight A B x
    · left
      intro x hx
      have hw := h_all x hx
      exact ⟨hw, candDiffWeight_eq_iff_exact_sets A B candAOnly candBOnly hDisj x hw⟩
    · right
      have hex : ∃ x ∈ U, diffWeight A B x ≠ candDiffWeight candAOnly candBOnly x := by
        clear h_obs hSubA hSubB hwf_full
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
      rw [evalSketch_sub] at h_obs
      have hvtc : (evalSketch U proj m (fun x => diffWeight A B x - candDiffWeight candAOnly candBOnly x)).globalVtc =
          (zeroSketchObs m).globalVtc := congrArg SketchObs.globalVtc h_obs
      exact ⟨hex, hvtc⟩
  · intro hsep x hx
    have hw := (zero_residual_complete U proj m (diffWeight A B) (candDiffWeight candAOnly candBOnly)).2 h_obs hsep x hx
    exact ⟨hw, candDiffWeight_eq_iff_exact_sets A B candAOnly candBOnly hDisj x hw⟩

end OcelotBounds
