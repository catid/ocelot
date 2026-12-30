/-
  OcelotBounds/Peeling.lean
  Formal verification of Ocelot homomorphic sketch subtraction, degree-1 & degree-2 peeling
  invariants, and Verify-Then-Commit (`VTC`) zero-residual completeness & soundness:
    1. `sketch_difference_cancel`: Exact cancellation of `A ∩ B` across `keyXor`, `s3Xor`,
       modular `tagSum` (`Z / 2^32 Z`), signed `count`, `globalS3`, and 128-bit `globalVtc`
       (`Z / 2^128 Z`).
    2. `peel_singleton_preserves_residual`: Subtracting a verified singleton `(x0, sgn)`
       preserves the exact signed sketch invariant on `D - delta(x0, sgn)` and strictly
       decreases residual support size by `1` when `sgn = D x0 != 0`.
    3. `peel_pair_preserves_residual`: Subtracting a verified degree-2 pair `{(x0, sx), (y0, sy)}`
       with `x0 != y0` preserves the exact signed sketch invariant and strictly decreases
       residual support size by `2` when `sx = D x0 != 0` and `sy = D y0 != 0`.
    4. `zero_residual_complete`: Empty true residual yields all-zero cells/syndromes/VTC;
       conversely all-zero observed residual implies `∀ x ∈ U, C x = D x` under `Sep_H`.
-/

import OcelotBounds.Gf64Poly0x1B

namespace OcelotBounds

/-! ### 1. Abelian Group Helpers on `BitVec w` (`Z / 2^w Z` & `F_2^w`) -/

theorem bv_add_neg_self {w : Nat} (x : BitVec w) : x + -x = 0#w := by
  rw [← BitVec.sub_eq_add_neg, BitVec.sub_self]

theorem bv_add_add_comm {w : Nat} (a b c d : BitVec w) :
    (a + b) + (c + d) = (a + c) + (b + d) := by
  rw [BitVec.add_assoc, ← BitVec.add_assoc b c d, BitVec.add_comm b c,
      BitVec.add_assoc c b d, ← BitVec.add_assoc]

theorem bv_neg_add {w : Nat} (a b : BitVec w) : -(a + b) = -a + -b := by
  have hcancel : (a + b) + (-a + -b) = 0#w := by
    rw [bv_add_add_comm, bv_add_neg_self, bv_add_neg_self, BitVec.add_zero]
  calc
    -(a + b) = -(a + b) + 0#w := (BitVec.add_zero _).symm
    _ = -(a + b) + ((a + b) + (-a + -b)) := by rw [hcancel]
    _ = ((a + b) + -(a + b)) + (-a + -b) := by
        rw [← BitVec.add_assoc, BitVec.add_comm (-(a + b)) (a + b)]
    _ = 0#w + (-a + -b) := by rw [bv_add_neg_self]
    _ = -a + -b := BitVec.zero_add _

theorem bv_sub_add_sub {w : Nat} (a1 b1 a2 b2 : BitVec w) :
    (a1 - b1) + (a2 - b2) = (a1 + a2) - (b1 + b2) := by
  rw [BitVec.sub_eq_add_neg, BitVec.sub_eq_add_neg, BitVec.sub_eq_add_neg,
      bv_neg_add, bv_add_add_comm]

/-- Signed scalar action on `F_2^w` (`BitVec w` under XOR). -/
def zsmulXor {w : Nat} (m : Int) (v : BitVec w) : BitVec w :=
  if m % 2 != 0 then v else 0#w

theorem zsmulXor_zero {w : Nat} (v : BitVec w) : zsmulXor 0 v = 0#w := rfl

theorem zsmulXor_add {w : Nat} (m1 m2 : Int) (v : BitVec w) :
    zsmulXor (m1 + m2) v = zsmulXor m1 v ^^^ zsmulXor m2 v := by
  unfold zsmulXor
  have h1 : m1 % 2 = 0 ∨ m1 % 2 = 1 := by omega
  have h2 : m2 % 2 = 0 ∨ m2 % 2 = 1 := by omega
  rcases h1 with hm1 | hm1 <;> rcases h2 with hm2 | hm2
  · have h12 : (m1 + m2) % 2 = 0 := by omega
    simp [hm1, hm2, h12]
  · have h12 : (m1 + m2) % 2 = 1 := by omega
    simp [hm1, hm2, h12]
  · have h12 : (m1 + m2) % 2 = 1 := by omega
    simp [hm1, hm2, h12]
  · have h12 : (m1 + m2) % 2 = 0 := by omega
    simp [hm1, hm2, h12]

theorem zsmulXor_neg {w : Nat} (m : Int) (v : BitVec w) :
    zsmulXor (-m) v = zsmulXor m v := by
  unfold zsmulXor
  have hm : m % 2 = 0 ∨ m % 2 = 1 := by omega
  rcases hm with h0 | h1
  · have hn : (-m) % 2 = 0 := by omega
    simp [h0, hn]
  · have hn : (-m) % 2 = 1 := by omega
    simp [h1, hn]

theorem zsmulXor_sub {w : Nat} (m1 m2 : Int) (v : BitVec w) :
    zsmulXor (m1 - m2) v = zsmulXor m1 v ^^^ zsmulXor m2 v := by
  have heq : m1 - m2 = m1 + (-m2) := by omega
  rw [heq, zsmulXor_add, zsmulXor_neg]

/-- Signed scalar action on `Z / 2^w Z` (`BitVec w` under wrapping addition). -/
def zsmulMod {w : Nat} (m : Int) (v : BitVec w) : BitVec w :=
  BitVec.ofInt w m * v

theorem zsmulMod_zero {w : Nat} (v : BitVec w) : zsmulMod 0 v = 0#w := by
  unfold zsmulMod
  change 0#w * v = 0#w
  exact BitVec.zero_mul

theorem zsmulMod_one {w : Nat} (v : BitVec w) : zsmulMod 1 v = v := by
  unfold zsmulMod
  change 1#w * v = v
  exact BitVec.one_mul v

theorem zsmulMod_add {w : Nat} (m1 m2 : Int) (v : BitVec w) :
    zsmulMod (m1 + m2) v = zsmulMod m1 v + zsmulMod m2 v := by
  unfold zsmulMod
  rw [BitVec.ofInt_add, BitVec.add_mul]

theorem zsmulMod_neg {w : Nat} (m : Int) (v : BitVec w) :
    zsmulMod (-m) v = -zsmulMod m v := by
  unfold zsmulMod
  rw [BitVec.ofInt_neg, BitVec.neg_mul]

theorem zsmulMod_sub {w : Nat} (m1 m2 : Int) (v : BitVec w) :
    zsmulMod (m1 - m2) v = zsmulMod m1 v - zsmulMod m2 v := by
  have heq : m1 - m2 = m1 + (-m2) := by omega
  rw [heq, zsmulMod_add, zsmulMod_neg, ← BitVec.sub_eq_add_neg]

/-! ### 2. Duplicate-Free Universe Sums & Homomorphic Sketch Model -/

inductive UniqueKeys {Key : Type} : List Key → Prop
  | nil  : UniqueKeys []
  | cons : ∀ {x : Key} {xs : List Key}, x ∉ xs → UniqueKeys xs → UniqueKeys (x :: xs)

def sumXor {Key : Type} {w : Nat} (f : Key → BitVec w) : List Key → BitVec w
  | [] => 0#w
  | x :: xs => f x ^^^ sumXor f xs

def sumMod {Key : Type} {w : Nat} (f : Key → BitVec w) : List Key → BitVec w
  | [] => 0#w
  | x :: xs => f x + sumMod f xs

def sumInt {Key : Type} (f : Key → Int) : List Key → Int
  | [] => 0
  | x :: xs => f x + sumInt f xs

theorem sumXor_zero {Key : Type} {w : Nat} (U : List Key)
    (f : Key → BitVec w) (hf : ∀ x ∈ U, f x = 0#w) : sumXor f U = 0#w := by
  induction U with
  | nil => rfl
  | cons x xs ih =>
    rw [sumXor, hf x (List.Mem.head xs), ih (fun y hy => hf y (List.Mem.tail x hy)), BitVec.zero_xor]

theorem sumMod_zero {Key : Type} {w : Nat} (U : List Key)
    (f : Key → BitVec w) (hf : ∀ x ∈ U, f x = 0#w) : sumMod f U = 0#w := by
  induction U with
  | nil => rfl
  | cons x xs ih =>
    rw [sumMod, hf x (List.Mem.head xs), ih (fun y hy => hf y (List.Mem.tail x hy)), BitVec.zero_add]

theorem sumInt_zero {Key : Type} (U : List Key)
    (f : Key → Int) (hf : ∀ x ∈ U, f x = 0) : sumInt f U = 0 := by
  induction U with
  | nil => rfl
  | cons x xs ih =>
    rw [sumInt, hf x (List.Mem.head xs), ih (fun y hy => hf y (List.Mem.tail x hy))]
    omega

theorem sumXor_xor {Key : Type} {w : Nat} (U : List Key) (f g : Key → BitVec w) :
    sumXor (fun x => f x ^^^ g x) U = sumXor f U ^^^ sumXor g U := by
  induction U with
  | nil => simp [sumXor]
  | cons x xs ih =>
    simp only [sumXor, ih]
    exact bv_xor_xor_comm _ _ _ _

theorem sumMod_sub {Key : Type} {w : Nat} (U : List Key) (f g : Key → BitVec w) :
    sumMod (fun x => f x - g x) U = sumMod f U - sumMod g U := by
  induction U with
  | nil => simp [sumMod, BitVec.sub_self]
  | cons x xs ih =>
    simp only [sumMod, ih]
    exact bv_sub_add_sub _ _ _ _

theorem sumInt_sub {Key : Type} (U : List Key) (f g : Key → Int) :
    sumInt (fun x => f x - g x) U = sumInt f U - sumInt g U := by
  induction U with
  | nil => rfl
  | cons x xs ih =>
    simp only [sumInt, ih]
    omega

theorem sumXor_congr {Key : Type} {w : Nat} (U : List Key) (f g : Key → BitVec w)
    (hfg : ∀ x ∈ U, f x = g x) : sumXor f U = sumXor g U := by
  induction U with
  | nil => rfl
  | cons x xs ih =>
    rw [sumXor, sumXor, hfg x (List.Mem.head xs), ih (fun y hy => hfg y (List.Mem.tail x hy))]

theorem sumMod_congr {Key : Type} {w : Nat} (U : List Key) (f g : Key → BitVec w)
    (hfg : ∀ x ∈ U, f x = g x) : sumMod f U = sumMod g U := by
  induction U with
  | nil => rfl
  | cons x xs ih =>
    rw [sumMod, sumMod, hfg x (List.Mem.head xs), ih (fun y hy => hfg y (List.Mem.tail x hy))]

theorem sumInt_congr {Key : Type} (U : List Key) (f g : Key → Int)
    (hfg : ∀ x ∈ U, f x = g x) : sumInt f U = sumInt g U := by
  induction U with
  | nil => rfl
  | cons x xs ih =>
    rw [sumInt, sumInt, hfg x (List.Mem.head xs), ih (fun y hy => hfg y (List.Mem.tail x hy))]

/-- Deterministic item-to-cell projection & PRF digests (`ocelot_kernels.hpp`). -/
structure ItemProjection (Key : Type) where
  keyWord  : Key → BitVec 64
  tagOdd32 : Key → BitVec 32
  vtc128   : Key → BitVec 128
  hitsCell : Key → Nat → Bool

/-- Per-cell homomorphic accumulator (`PAIR3` / `SINGLETON` cell). -/
structure CellObs where
  keyXor : BitVec 64
  s3Xor  : BitVec 64
  tagSum : BitVec 32
  count  : Int
  deriving DecidableEq, Repr

def zeroCellObs : CellObs :=
  { keyXor := 0#64, s3Xor := 0#64, tagSum := 0#32, count := 0 }

def subCellObs (a b : CellObs) : CellObs :=
  { keyXor := a.keyXor ^^^ b.keyXor
    s3Xor  := a.s3Xor ^^^ b.s3Xor
    tagSum := a.tagSum - b.tagSum
    count  := a.count - b.count }

/-- Complete observed sketch over `m` cells plus global `S_3` and 128-bit `G_vtc`. -/
structure SketchObs where
  cells     : List CellObs
  globalS3  : BitVec 64
  globalVtc : BitVec 128
  deriving DecidableEq, Repr

def zeroSketchObs (m : Nat) : SketchObs :=
  { cells := (List.range m).map (fun _ => zeroCellObs)
    globalS3 := 0#64
    globalVtc := 0#128 }

def subSketchObs (a b : SketchObs) : SketchObs :=
  { cells := List.zipWith subCellObs a.cells b.cells
    globalS3 := a.globalS3 ^^^ b.globalS3
    globalVtc := a.globalVtc - b.globalVtc }

def evalCell {Key : Type} (U : List Key) (proj : ItemProjection Key) (c : Nat) (D : Key → Int) : CellObs :=
  { keyXor := sumXor (fun x => if proj.hitsCell x c then zsmulXor (D x) (proj.keyWord x) else 0#64) U
    s3Xor  := sumXor (fun x => if proj.hitsCell x c then zsmulXor (D x) (gf64Cube (proj.keyWord x)) else 0#64) U
    tagSum := sumMod (fun x => if proj.hitsCell x c then zsmulMod (D x) (proj.tagOdd32 x) else 0#32) U
    count  := sumInt (fun x => if proj.hitsCell x c then D x else 0) U }

def evalSketch {Key : Type} (U : List Key) (proj : ItemProjection Key) (m : Nat) (D : Key → Int) : SketchObs :=
  { cells     := (List.range m).map (fun c => evalCell U proj c D)
    globalS3  := sumXor (fun x => zsmulXor (D x) (gf64Cube (proj.keyWord x))) U
    globalVtc := sumMod (fun x => zsmulMod (D x) (proj.vtc128 x)) U }

def setIndicator {Key : Type} (S : Key → Bool) (x : Key) : Int :=
  if S x then 1 else 0

def diffWeight {Key : Type} (A B : Key → Bool) (x : Key) : Int :=
  setIndicator A x - setIndicator B x

def encodeSet {Key : Type} (U : List Key) (proj : ItemProjection Key) (m : Nat) (S : Key → Bool) : SketchObs :=
  evalSketch U proj m (setIndicator S)

private theorem zipWith_map_range {α β γ : Type} (h : α → β → γ) (f : Nat → α) (g : Nat → β) (l : List Nat) :
    List.zipWith h (l.map f) (l.map g) = l.map (fun i => h (f i) (g i)) := by
  induction l with
  | nil => rfl
  | cons i is ih =>
    simp [List.map, ih]

theorem evalCell_sub {Key : Type} (U : List Key) (proj : ItemProjection Key) (c : Nat) (D1 D2 : Key → Int) :
    subCellObs (evalCell U proj c D1) (evalCell U proj c D2) =
      evalCell U proj c (fun x => D1 x - D2 x) := by
  unfold subCellObs evalCell
  dsimp only
  congr 1
  · rw [← sumXor_xor]
    apply sumXor_congr
    intro x _
    cases proj.hitsCell x c
    · simp
    · simp [zsmulXor_sub]
  · rw [← sumXor_xor]
    apply sumXor_congr
    intro x _
    cases proj.hitsCell x c
    · simp
    · simp [zsmulXor_sub]
  · rw [← sumMod_sub]
    apply sumMod_congr
    intro x _
    cases proj.hitsCell x c
    · simp [BitVec.sub_self]
    · simp [zsmulMod_sub]
  · rw [← sumInt_sub]
    apply sumInt_congr
    intro x _
    cases proj.hitsCell x c <;> simp

/-- Fundamental Homomorphism Theorem of `Ocelot` Sketches:
    Homomorphic subtraction (`cells_combine_homomorphic(..., -1)` + `vtc_sign = -1`) equals
    evaluating the sketch directly on the pointwise signed difference `D1 - D2`. -/
theorem evalSketch_sub {Key : Type} (U : List Key) (proj : ItemProjection Key) (m : Nat) (D1 D2 : Key → Int) :
    subSketchObs (evalSketch U proj m D1) (evalSketch U proj m D2) =
      evalSketch U proj m (fun x => D1 x - D2 x) := by
  unfold subSketchObs evalSketch
  dsimp only
  congr 1
  · rw [zipWith_map_range]
    exact List.map_congr_left (fun c _ => evalCell_sub U proj c D1 D2)
  · rw [← sumXor_xor]
    exact sumXor_congr U _ _ (fun x _ => (zsmulXor_sub (D1 x) (D2 x) _).symm)
  · rw [← sumMod_sub]
    exact sumMod_congr U _ _ (fun x _ => (zsmulMod_sub (D1 x) (D2 x) _).symm)

theorem evalSketch_congr {Key : Type} (U : List Key) (proj : ItemProjection Key) (m : Nat)
    (D1 D2 : Key → Int) (h : ∀ x ∈ U, D1 x = D2 x) :
    evalSketch U proj m D1 = evalSketch U proj m D2 := by
  unfold evalSketch
  congr 1
  · apply List.map_congr_left
    intro c _
    unfold evalCell
    congr 1
    · exact sumXor_congr U _ _ (fun x hx => by rw [h x hx])
    · exact sumXor_congr U _ _ (fun x hx => by rw [h x hx])
    · exact sumMod_congr U _ _ (fun x hx => by rw [h x hx])
    · exact sumInt_congr U _ _ (fun x hx => by rw [h x hx])
  · exact sumXor_congr U _ _ (fun x hx => by rw [h x hx])
  · exact sumMod_congr U _ _ (fun x hx => by rw [h x hx])

theorem evalSketch_zero {Key : Type} (U : List Key) (proj : ItemProjection Key) (m : Nat)
    (D : Key → Int) (hzero : ∀ x ∈ U, D x = 0) :
    evalSketch U proj m D = zeroSketchObs m := by
  unfold evalSketch zeroSketchObs
  congr 1
  · apply List.map_congr_left
    intro c _
    unfold evalCell zeroCellObs
    congr 1
    · exact sumXor_zero U _ (fun x hx => by rw [hzero x hx, zsmulXor_zero]; cases proj.hitsCell x c <;> rfl)
    · exact sumXor_zero U _ (fun x hx => by rw [hzero x hx, zsmulXor_zero]; cases proj.hitsCell x c <;> rfl)
    · exact sumMod_zero U _ (fun x hx => by rw [hzero x hx, zsmulMod_zero]; cases proj.hitsCell x c <;> rfl)
    · exact sumInt_zero U _ (fun x hx => by rw [hzero x hx]; cases proj.hitsCell x c <;> rfl)
  · exact sumXor_zero U _ (fun x hx => by rw [hzero x hx, zsmulXor_zero])
  · exact sumMod_zero U _ (fun x hx => by rw [hzero x hx, zsmulMod_zero])

/-- Theorem 1 (`sketch_difference_cancel`):
    Subtracting local sketch `encodeSet U proj m B` from remote sketch `encodeSet U proj m A`
    cancels `A ∩ B` identically across XOR, `s_3`, modular `tagSum`, signed `count`, and
    128-bit `G_vtc`, leaving weights `+1` on `A \ B`, `-1` on `B \ A`, and `0` elsewhere. -/
theorem sketch_difference_cancel {Key : Type} (U : List Key) (proj : ItemProjection Key) (m : Nat)
    (A B : Key → Bool) :
    subSketchObs (encodeSet U proj m A) (encodeSet U proj m B) =
      evalSketch U proj m (diffWeight A B) ∧
    (∀ x, A x = true → B x = true → diffWeight A B x = 0) ∧
    (∀ x, A x = true → B x = false → diffWeight A B x = 1) ∧
    (∀ x, A x = false → B x = true → diffWeight A B x = -1) := by
  refine ⟨evalSketch_sub U proj m (setIndicator A) (setIndicator B), ?_, ?_, ?_⟩
  · intro x hA hB; simp [diffWeight, setIndicator, hA, hB]
  · intro x hA hB; simp [diffWeight, setIndicator, hA, hB]
  · intro x hA hB; simp [diffWeight, setIndicator, hA, hB]

/-! ### 3. Single-Item & Pair Peeling Invariants -/

def deltaWeight {Key : Type} [DecidableEq Key] (x0 : Key) (sgn : Int) (x : Key) : Int :=
  if x = x0 then sgn else 0

def singleItemObs {Key : Type} (proj : ItemProjection Key) (m : Nat) (x0 : Key) (sgn : Int) : SketchObs :=
  { cells := (List.range m).map (fun c =>
      if proj.hitsCell x0 c then
        { keyXor := zsmulXor sgn (proj.keyWord x0)
          s3Xor  := zsmulXor sgn (gf64Cube (proj.keyWord x0))
          tagSum := zsmulMod sgn (proj.tagOdd32 x0)
          count  := sgn }
      else zeroCellObs)
    globalS3  := zsmulXor sgn (gf64Cube (proj.keyWord x0))
    globalVtc := zsmulMod sgn (proj.vtc128 x0) }

def peelSingleton {Key : Type} (obs : SketchObs) (proj : ItemProjection Key) (m : Nat)
    (x0 : Key) (sgn : Int) : SketchObs :=
  subSketchObs obs (singleItemObs proj m x0 sgn)

def peelPair {Key : Type} (obs : SketchObs) (proj : ItemProjection Key) (m : Nat)
    (x0 : Key) (sx : Int) (y0 : Key) (sy : Int) : SketchObs :=
  peelSingleton (peelSingleton obs proj m x0 sx) proj m y0 sy

def supportCount {Key : Type} (U : List Key) (D : Key → Int) : Nat :=
  match U with
  | [] => 0
  | x :: xs => (if D x != 0 then 1 else 0) + supportCount xs D

private theorem sumXor_point {Key : Type} [DecidableEq Key] {w : Nat}
    (U : List Key) (hU : UniqueKeys U) (x0 : Key) (hx0 : x0 ∈ U) (val : BitVec w) :
    sumXor (fun x => if x = x0 then val else 0#w) U = val := by
  induction hU with
  | nil => cases hx0
  | @cons x xs hnotmem _htail ih =>
    simp only [sumXor]
    by_cases hxx0 : x = x0
    · subst hxx0
      simp only [ite_true]
      rw [sumXor_zero xs _ (fun y hy => by
            have hyx : y ≠ x := fun heq => hnotmem (by rw [← heq]; exact hy)
            simp [hyx]),
          BitVec.xor_zero]
    · simp only [hxx0, ite_false]
      rcases List.mem_cons.mp hx0 with rfl | hmem_xs
      · exact False.elim (hxx0 rfl)
      · rw [ih hmem_xs, BitVec.zero_xor]

private theorem sumMod_point {Key : Type} [DecidableEq Key] {w : Nat}
    (U : List Key) (hU : UniqueKeys U) (x0 : Key) (hx0 : x0 ∈ U) (val : BitVec w) :
    sumMod (fun x => if x = x0 then val else 0#w) U = val := by
  induction hU with
  | nil => cases hx0
  | @cons x xs hnotmem _htail ih =>
    simp only [sumMod]
    by_cases hxx0 : x = x0
    · subst hxx0
      simp only [ite_true]
      rw [sumMod_zero xs _ (fun y hy => by
            have hyx : y ≠ x := fun heq => hnotmem (by rw [← heq]; exact hy)
            simp [hyx]),
          BitVec.add_zero]
    · simp only [hxx0, ite_false]
      rcases List.mem_cons.mp hx0 with rfl | hmem_xs
      · exact False.elim (hxx0 rfl)
      · rw [ih hmem_xs, BitVec.zero_add]

private theorem sumInt_point {Key : Type} [DecidableEq Key]
    (U : List Key) (hU : UniqueKeys U) (x0 : Key) (hx0 : x0 ∈ U) (val : Int) :
    sumInt (fun x => if x = x0 then val else 0) U = val := by
  induction hU with
  | nil => cases hx0
  | @cons x xs hnotmem _htail ih =>
    simp only [sumInt]
    by_cases hxx0 : x = x0
    · subst hxx0
      simp only [ite_true]
      rw [sumInt_zero xs _ (fun y hy => by
            have hyx : y ≠ x := fun heq => hnotmem (by rw [← heq]; exact hy)
            simp [hyx])]
      omega
    · simp only [hxx0, ite_false]
      rcases List.mem_cons.mp hx0 with rfl | hmem_xs
      · exact False.elim (hxx0 rfl)
      · rw [ih hmem_xs]
        omega

theorem singleItemObs_eq_eval {Key : Type} [DecidableEq Key]
    (U : List Key) (hU : UniqueKeys U) (proj : ItemProjection Key) (m : Nat)
    (x0 : Key) (hx0 : x0 ∈ U) (sgn : Int) :
    singleItemObs proj m x0 sgn = evalSketch U proj m (deltaWeight x0 sgn) := by
  unfold singleItemObs evalSketch
  congr 1
  · apply List.map_congr_left
    intro c _
    unfold evalCell
    cases hhit : proj.hitsCell x0 c
    · change zeroCellObs = _
      unfold zeroCellObs
      congr 1
      · symm
        apply sumXor_zero
        intro x _
        unfold deltaWeight
        by_cases hx : x = x0
        · subst hx; simp [hhit]
        · simp [hx, zsmulXor_zero]
      · symm
        apply sumXor_zero
        intro x _
        unfold deltaWeight
        by_cases hx : x = x0
        · subst hx; simp [hhit]
        · simp [hx, zsmulXor_zero]
      · symm
        apply sumMod_zero
        intro x _
        unfold deltaWeight
        by_cases hx : x = x0
        · subst hx; simp [hhit]
        · simp [hx, zsmulMod_zero]
      · symm
        apply sumInt_zero
        intro x _
        unfold deltaWeight
        by_cases hx : x = x0
        · subst hx; simp [hhit]
        · simp [hx]
    · change ({ keyXor := zsmulXor sgn (proj.keyWord x0)
                s3Xor  := zsmulXor sgn (gf64Cube (proj.keyWord x0))
                tagSum := zsmulMod sgn (proj.tagOdd32 x0)
                count  := sgn } : CellObs) = _
      congr 1
      · symm
        rw [← sumXor_point U hU x0 hx0 (zsmulXor sgn (proj.keyWord x0))]
        apply sumXor_congr
        intro x _
        unfold deltaWeight
        by_cases hx : x = x0
        · subst hx; simp [hhit]
        · simp [hx, zsmulXor_zero]
      · symm
        rw [← sumXor_point U hU x0 hx0 (zsmulXor sgn (gf64Cube (proj.keyWord x0)))]
        apply sumXor_congr
        intro x _
        unfold deltaWeight
        by_cases hx : x = x0
        · subst hx; simp [hhit]
        · simp [hx, zsmulXor_zero]
      · symm
        rw [← sumMod_point U hU x0 hx0 (zsmulMod sgn (proj.tagOdd32 x0))]
        apply sumMod_congr
        intro x _
        unfold deltaWeight
        by_cases hx : x = x0
        · subst hx; simp [hhit]
        · simp [hx, zsmulMod_zero]
      · symm
        calc
          sumInt (fun x => if proj.hitsCell x c = true then deltaWeight x0 sgn x else 0) U
              = sumInt (fun x => if x = x0 then sgn else 0) U := by
                  apply sumInt_congr
                  intro x _
                  unfold deltaWeight
                  by_cases hx : x = x0
                  · subst hx; simp [hhit]
                  · simp [hx]
          _ = sgn := sumInt_point U hU x0 hx0 sgn
  · symm
    rw [← sumXor_point U hU x0 hx0 (zsmulXor sgn (gf64Cube (proj.keyWord x0)))]
    apply sumXor_congr
    intro x _
    unfold deltaWeight
    by_cases hx : x = x0
    · subst hx; simp
    · simp [hx, zsmulXor_zero]
  · symm
    rw [← sumMod_point U hU x0 hx0 (zsmulMod sgn (proj.vtc128 x0))]
    apply sumMod_congr
    intro x _
    unfold deltaWeight
    by_cases hx : x = x0
    · subst hx; simp
    · simp [hx, zsmulMod_zero]

private theorem supportCount_congr {Key : Type} (U : List Key) (D1 D2 : Key → Int)
    (h : ∀ x ∈ U, D1 x = D2 x) : supportCount U D1 = supportCount U D2 := by
  induction U with
  | nil => rfl
  | cons x xs ih =>
    simp only [supportCount, h x (List.Mem.head xs), ih (fun y hy => h y (List.Mem.tail x hy))]

theorem supportCount_peel_one {Key : Type} [DecidableEq Key]
    (U : List Key) (hU : UniqueKeys U) (D : Key → Int)
    (x0 : Key) (hx0 : x0 ∈ U) (hnz : D x0 ≠ 0) :
    supportCount U D = supportCount U (fun x => D x - deltaWeight x0 (D x0) x) + 1 := by
  induction hU with
  | nil => cases hx0
  | @cons x xs hnotmem htail ih =>
    simp only [supportCount]
    by_cases hxx0 : x = x0
    · subst hxx0
      have hne_b : (D x != 0) = true := bne_iff_ne.mpr hnz
      have hzero_b : ((D x - deltaWeight x (D x) x) != 0) = false := by
        simp [deltaWeight]
      have htail_eq : supportCount xs D =
          supportCount xs (fun y => D y - deltaWeight x (D x) y) := by
        apply supportCount_congr
        intro y hy
        have hyx : y ≠ x := fun heq => hnotmem (by rw [← heq]; exact hy)
        simp [deltaWeight, hyx]
      rw [hne_b, hzero_b, htail_eq]
      simp
      omega
    · rcases List.mem_cons.mp hx0 with rfl | hmem_xs
      · exact False.elim (hxx0 rfl)
      · have hhead : (if ((D x - deltaWeight x0 (D x0) x) != 0) = true then 1 else 0) =
            (if (D x != 0) = true then 1 else 0) := by
          simp [deltaWeight, hxx0]
        rw [hhead, ih hmem_xs]
        omega

/-- Theorem 2 (`peel_singleton_preserves_residual`):
    Peeling a singleton `(x0, sgn)` (`x0 ∈ U`) from `evalSketch U proj m D` produces the exact
    sketch of `D - delta(x0, sgn)`; when `sgn = D x0 != 0`, `x0` vanishes from the residual
    and the residual support size strictly decreases by `1`. -/
theorem peel_singleton_preserves_residual {Key : Type} [DecidableEq Key]
    (U : List Key) (hU : UniqueKeys U) (proj : ItemProjection Key) (m : Nat)
    (D : Key → Int) (x0 : Key) (hx0 : x0 ∈ U) (sgn : Int) :
    let D' := fun x => D x - deltaWeight x0 sgn x
    peelSingleton (evalSketch U proj m D) proj m x0 sgn = evalSketch U proj m D' ∧
    (sgn = D x0 → D x0 ≠ 0 →
      D' x0 = 0 ∧ (∀ y, y ≠ x0 → D' y = D y) ∧ supportCount U D = supportCount U D' + 1) := by
  intro D'
  refine ⟨?_, ?_⟩
  · unfold peelSingleton
    rw [singleItemObs_eq_eval U hU proj m x0 hx0 sgn, evalSketch_sub]
  · intro hsgn hnz
    subst hsgn
    refine ⟨by simp [D', deltaWeight], ?_, supportCount_peel_one U hU D x0 hx0 hnz⟩
    intro y hy
    simp [D', deltaWeight, hy]

/-- Theorem 3 (`peel_pair_preserves_residual`):
    Peeling a degree-2 pair `{(x0, sx), (y0, sy)}` with `x0 != y0` preserves the exact signed
    sketch invariant and strictly decreases residual support size by `2` when `sx = D x0 != 0`
    and `sy = D y0 != 0`. -/
theorem peel_pair_preserves_residual {Key : Type} [DecidableEq Key]
    (U : List Key) (hU : UniqueKeys U) (proj : ItemProjection Key) (m : Nat)
    (D : Key → Int) (x0 y0 : Key) (hx0 : x0 ∈ U) (hy0 : y0 ∈ U) (hne : x0 ≠ y0)
    (sx sy : Int) :
    let D'' := fun z => D z - deltaWeight x0 sx z - deltaWeight y0 sy z
    peelPair (evalSketch U proj m D) proj m x0 sx y0 sy = evalSketch U proj m D'' ∧
    (sx = D x0 → sy = D y0 → D x0 ≠ 0 → D y0 ≠ 0 →
      D'' x0 = 0 ∧ D'' y0 = 0 ∧
      (∀ z, z ≠ x0 → z ≠ y0 → D'' z = D z) ∧
      supportCount U D = supportCount U D'' + 2) := by
  intro D''
  refine ⟨?_, ?_⟩
  · unfold peelPair peelSingleton
    rw [singleItemObs_eq_eval U hU proj m x0 hx0 sx,
        evalSketch_sub,
        singleItemObs_eq_eval U hU proj m y0 hy0 sy,
        evalSketch_sub]
  · intro hsx hsy hnzX hnzY
    subst hsx; subst hsy
    let D1 := fun z => D z - deltaWeight x0 (D x0) z
    have hD1_y0 : D1 y0 = D y0 := by
      simp [D1, deltaWeight, Ne.symm hne]
    have hstep1 := supportCount_peel_one U hU D x0 hx0 hnzX
    have hstep2 := supportCount_peel_one U hU D1 y0 hy0 (by rw [hD1_y0]; exact hnzY)
    have hD2_eq : ∀ z ∈ U, (D1 z - deltaWeight y0 (D1 y0) z) = D'' z := by
      intro z _
      simp only [D1, D'', hD1_y0]
    have hcnt_eq : supportCount U (fun z => D1 z - deltaWeight y0 (D1 y0) z) = supportCount U D'' :=
      supportCount_congr U _ _ hD2_eq
    have hcnt2 : supportCount U D = supportCount U D'' + 2 := by
      change supportCount U D = supportCount U D1 + 1 at hstep1
      omega
    refine ⟨?_, ?_, ?_, hcnt2⟩
    · simp [D'', deltaWeight, hne]
    · simp [D'', deltaWeight, Ne.symm hne]
    · intro z hzx hzy
      simp [D'', deltaWeight, hzx, hzy]

/-! ### 4. Checksum-Separation Hypothesis `Sep_H` & Zero-Residual Completeness -/

/-- Explicit checksum-separation trust boundary:
    Any non-empty residual discrepancy on `U` yields a non-zero observed sketch
    (in particular via the profile-invariant 128-bit `globalVtc` in `Z / 2^128 Z`, which
    is never truncated on `cnt8` or `tag24` wire profiles; note odd discrepancy weights
    collide at probability `2^{-128}` for a fixed candidate, while `(+2, -2)` directional
    swaps have 2-torsion probability `2^{-127}`). -/
def Sep_H {Key : Type} (U : List Key) (proj : ItemProjection Key) (m : Nat)
    (D C : Key → Int) : Prop :=
  (∃ x ∈ U, D x ≠ C x) → evalSketch U proj m (fun x => D x - C x) ≠ zeroSketchObs m

/-- Theorem 4 (`zero_residual_complete`):
    1. Completeness: if `C` agrees with `D` on `U`, the post-peel residual sketch is all-zero.
    2. Conditional Soundness: if the post-peel residual sketch is all-zero and `Sep_H` holds,
       then `C x = D x` for every `x ∈ U`. -/
theorem zero_residual_complete {Key : Type} (U : List Key) (proj : ItemProjection Key) (m : Nat)
    (D C : Key → Int) :
    ((∀ x ∈ U, C x = D x) →
      subSketchObs (evalSketch U proj m D) (evalSketch U proj m C) = zeroSketchObs m) ∧
    (subSketchObs (evalSketch U proj m D) (evalSketch U proj m C) = zeroSketchObs m →
      Sep_H U proj m D C →
      ∀ x ∈ U, C x = D x) := by
  constructor
  · intro heq
    rw [evalSketch_sub]
    apply evalSketch_zero
    intro x hx
    rw [heq x hx]
    omega
  · intro hzero hsep x hx
    rw [evalSketch_sub] at hzero
    by_cases hcx : C x = D x
    · exact hcx
    · exfalso
      exact hsep ⟨x, hx, Ne.symm hcx⟩ hzero

end OcelotBounds
