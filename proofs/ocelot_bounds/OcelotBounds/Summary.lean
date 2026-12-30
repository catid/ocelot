/-
  OcelotBounds/Summary.lean
  End-to-end Verify-Then-Commit (`VTC`) soundness theorem for `Ocelot`:
    `decoder_commit_exact_or_collision`:
      Any well-formed reconciliation transcript (`UniqueKeys candAOnly`, `UniqueKeys candBOnly`,
      disjoint `candAOnly` / `candBOnly`, and universe-contained in `U`) accepted by `Ocelot`'s
      5-step zero-mutation VTC commit barrier either recovers the exact directional difference
      sets `(A \ B, B \ A)` across `U`, OR witnesses a non-zero discrepancy vector `D - C != 0`
      whose 128-bit wrapping `G_vtc` commitment in `Z / 2^128 Z` collides with `0`
      (probability `2^{-128}` for a fixed candidate with an odd discrepancy coefficient, or
      `2^{-127}` for a `(+2, -2)` directional swap due to 2-torsion in `Z / 2^128 Z`, and
      impossible under `Sep_H`).
    Also includes production refinements `vtcCommitAcceptsProduction` and
    `vtcCommitAcceptsPacked8Production` (`packed8_production_commit_exact_or_collision`) modeling
    `OCELOT_WIRE_PACKED8` mod-256 `int8_t` count / 24-bit tag serialization wraparound (`O2-11`)
    and optional 32-byte remote whole-set commitment verification (`O2-14`).
-/

import OcelotBounds.Sampler
import OcelotBounds.Gf64Poly0x1B
import OcelotBounds.Peeling
import OcelotBounds.BchPairCell
import OcelotBounds.PinSketch

namespace OcelotBounds

/-- Structural well-formedness enforced by `try_vtc_and_commit` (`src/core/ocelot_peel_decoder.cpp`):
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

/-- Abstract unbounded-integer (`ALIGNED32` no-wrap) Verify-Then-Commit (`VTC`) acceptance predicate:
    candidate lists satisfy `WellFormedDiffLists` and subtracting local set `B` plus
    `(candAOnly, candBOnly)` from remote frame `A` yields `zeroSketchObs m` (`0` across all `m`
    cell observations and 128-bit `globalVtc == 0` in `Z / 2^128 Z`).
    For `OCELOT_WIRE_PACKED8` mod-256 `int8_t` count wraparound and optional 32-byte remote
    commitment verification, see `vtcCommitAcceptsProduction` and `vtcCommitAcceptsPacked8Production`. -/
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

/-! ### Production Refinements: `PACKED8` Mod-256 Count Wrap (`O2-11`) & Optional 32-Byte Remote Commitment (`O2-14`) -/

/-- `OCELOT_WIRE_PACKED8` wire cell observation (`count` serialized modulo `256` as `int8_t`,
    `tag` truncated modulo `2^24` as 24-bit odd additive tag; `src/core/ocelot_wire.cpp:51-65`). -/
structure Packed8CellObs where
  keyXor : BitVec 64
  s3Xor  : BitVec 64
  tag24  : BitVec 24
  count8 : BitVec 8
  deriving DecidableEq, Repr

def zeroPacked8CellObs : Packed8CellObs :=
  { keyXor := 0#64, s3Xor := 0#64, tag24 := 0#24, count8 := 0#8 }

def subPacked8CellObs (a b : Packed8CellObs) : Packed8CellObs :=
  { keyXor := a.keyXor ^^^ b.keyXor
    s3Xor  := a.s3Xor ^^^ b.s3Xor
    tag24  := a.tag24 - b.tag24
    count8 := a.count8 - b.count8 }

def pack8CellObs (c : CellObs) : Packed8CellObs :=
  { keyXor := c.keyXor
    s3Xor  := c.s3Xor
    tag24  := c.tagSum.truncate 24
    count8 := BitVec.ofInt 8 c.count }

structure Packed8SketchObs where
  cells     : List Packed8CellObs
  globalVtc : BitVec 128
  deriving DecidableEq, Repr

def zeroPacked8SketchObs (m : Nat) : Packed8SketchObs :=
  { cells := (List.range m).map (fun _ => zeroPacked8CellObs)
    globalVtc := 0#128 }

def subPacked8SketchObs (a b : Packed8SketchObs) : Packed8SketchObs :=
  { cells := List.zipWith subPacked8CellObs a.cells b.cells
    globalVtc := a.globalVtc - b.globalVtc }

def pack8SketchObs (s : SketchObs) : Packed8SketchObs :=
  { cells := s.cells.map pack8CellObs
    globalVtc := s.globalVtc }

/-- Optional 32-byte remote whole-set commitment check (`ocelot_decoder_set_remote_commitment`). -/
def optRemoteCommitAccepts (optExpected : Option (BitVec 256)) (reconstructedRemote : BitVec 256) : Prop :=
  match optExpected with
  | none     => True
  | some exp => exp = reconstructedRemote

/-- Production refinement of `vtcCommitAccepts` (`ALIGNED32` no-wrap + optional 32-byte remote
    commitment + optional Packet-0 PinSketch parity check). -/
def vtcCommitAcceptsProduction {Key : Type} [DecidableEq Key]
    (U : List Key) (proj : ItemProjection Key) (m : Nat)
    (A B : Key → Bool) (candAOnly candBOnly : List Key)
    (optExpectedCommit : Option (BitVec 256)) (reconstructedCommit : BitVec 256)
    (pinSketchOk : Prop := True) : Prop :=
  vtcCommitAccepts U proj m A B candAOnly candBOnly ∧
  optRemoteCommitAccepts optExpectedCommit reconstructedCommit ∧
  pinSketchOk

/-- Production `OCELOT_WIRE_PACKED8` VTC acceptance barrier (`O2-11` + `O2-14`):
    models mod-256 `count8` and mod-`2^24` `tag24` wraparound on wire cells alongside 128-bit
    `globalVtc` and optional 32-byte remote whole-set commitment verification. -/
def vtcCommitAcceptsPacked8Production {Key : Type} [DecidableEq Key]
    (U : List Key) (proj : ItemProjection Key) (m : Nat)
    (A B : Key → Bool) (candAOnly candBOnly : List Key)
    (optExpectedCommit : Option (BitVec 256)) (reconstructedCommit : BitVec 256) : Prop :=
  WellFormedDiffLists U candAOnly candBOnly ∧
  subPacked8SketchObs
    (subPacked8SketchObs (pack8SketchObs (encodeSet U proj m A)) (pack8SketchObs (encodeSet U proj m B)))
    (pack8SketchObs (evalSketch U proj m (candDiffWeight candAOnly candBOnly))) = zeroPacked8SketchObs m ∧
  optRemoteCommitAccepts optExpectedCommit reconstructedCommit

/-- Soundness of `vtcCommitAcceptsPacked8Production` (`O2-11` + `O2-14`):
    1. Any explicitly supplied 32-byte remote commitment MUST equal `reconstructedCommit` (rejecting
       mismatched commitments even when `A = B = ∅`).
    2. Even when `PACKED8` cell counts wrap modulo `256` (e.g., `256` remote items wrapping
       `cell[0].count8` to `0x00`), acceptance still implies exact directional set recovery
       `candAOnly = A \ B`, `candBOnly = B \ A` across `U`, OR a non-zero signed collision in
       128-bit `Z / 2^128 Z` `globalVtc`! -/
theorem packed8_production_commit_exact_or_collision {Key : Type} [DecidableEq Key]
    (U : List Key) (proj : ItemProjection Key) (m : Nat)
    (A B : Key → Bool) (candAOnly candBOnly : List Key)
    (optExpectedCommit : Option (BitVec 256)) (reconstructedCommit : BitVec 256)
    (h_accept : vtcCommitAcceptsPacked8Production U proj m A B candAOnly candBOnly optExpectedCommit reconstructedCommit) :
    WellFormedDiffLists U candAOnly candBOnly ∧
    (∀ exp, optExpectedCommit = some exp → exp = reconstructedCommit) ∧
    ((∀ x ∈ U, candDiffWeight candAOnly candBOnly x = diffWeight A B x ∧
        (x ∈ candAOnly ↔ (A x = true ∧ B x = false)) ∧
        (x ∈ candBOnly ↔ (A x = false ∧ B x = true))) ∨
     ((∃ x ∈ U, diffWeight A B x ≠ candDiffWeight candAOnly candBOnly x) ∧
      sumMod (fun x => zsmulMod (diffWeight A B x - candDiffWeight candAOnly candBOnly x) (proj.vtc128 x)) U = 0#128)) := by
  rcases h_accept with ⟨hwf, h_p8, h_rem⟩
  rcases hwf with ⟨hNodupA, hNodupB, hDisj, hSubA, hSubB⟩
  refine ⟨⟨hNodupA, hNodupB, hDisj, hSubA, hSubB⟩, ?_, ?_⟩
  · intro exp hsome
    rw [hsome] at h_rem
    exact h_rem
  · have hvtc_sub :
        ((encodeSet U proj m A).globalVtc - (encodeSet U proj m B).globalVtc) -
          (evalSketch U proj m (candDiffWeight candAOnly candBOnly)).globalVtc = 0#128 := by
      have hv := congrArg Packed8SketchObs.globalVtc h_p8
      simpa [subPacked8SketchObs, pack8SketchObs, zeroPacked8SketchObs] using hv
    have hvtc_res :
        (evalSketch U proj m (fun x => diffWeight A B x - candDiffWeight candAOnly candBOnly x)).globalVtc = 0#128 := by
      have h1 := congrArg SketchObs.globalVtc (sketch_difference_cancel U proj m A B).1
      have h2 := congrArg SketchObs.globalVtc (evalSketch_sub U proj m (diffWeight A B) (candDiffWeight candAOnly candBOnly))
      dsimp only [subSketchObs] at h1 h2
      rw [← h2, ← h1]
      exact hvtc_sub
    by_cases h_all : ∀ x ∈ U, candDiffWeight candAOnly candBOnly x = diffWeight A B x
    · left
      intro x hx
      have hw := h_all x hx
      exact ⟨hw, candDiffWeight_eq_iff_exact_sets A B candAOnly candBOnly hDisj x hw⟩
    · right
      have hex : ∃ x ∈ U, diffWeight A B x ≠ candDiffWeight candAOnly candBOnly x := by
        clear h_p8 hvtc_sub hvtc_res h_rem hSubA hSubB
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
      exact ⟨hex, hvtc_res⟩

end OcelotBounds
