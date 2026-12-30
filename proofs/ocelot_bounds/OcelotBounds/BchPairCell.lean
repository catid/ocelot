/-
  OcelotBounds/BchPairCell.lean
  Machine-checked `PAIR3` degree-2 BCH algebraic recovery, swap-symmetry breaking,
  `yangl1996/riblt#3` F_2-kernel defense via Z/2^128Z `G_vtc`, and 128/256-bit multi-limb
  Feistel whitened linear recovery:
    1. `bch_cubic_identity_and_nonzero_sum`: For any `a, b : BitVec 64` (including `0`),
       `a != b <-> s_1 = a ^^^ b != 0` and `s_3 ^^^ s_1^3 = s_1 * (a * b) = s_1 * a^2 ^^^ s_1^2 * a`.
    2. `bch_artin_schreier_unique_pair`: Exact degree-2 `H_AS` pair solver recovering `{a, b}`
       uniquely from `(s_1, s_3)` with guaranteed `Tr(h) = 0` and field root uniqueness.
    3. `additive_checksum_breaks_swap_symmetry`: Over `Z / 2^32 Z`, `t_a - t_b != t_b - t_a`
       iff `2 * (t_a - t_b) != 0`, breaking `(+a, -b)` vs `(-a, +b)` `count == 0` swap symmetry.
    4. `vtc128_breaks_f2_kernel`: Explicit 4-distinct-element `F_2`-XOR-kernel witness
       (`v1 ^^^ v2 ^^^ v3 ^^^ v4 = 0`, `yangl1996/riblt#3`) rejected across all sign orientations
       by `Z / 2^128 Z` wrapping `G_vtc`.
    5. `multi_limb_whitened_linear_recovery`: 1-round Feistel lane-0 whitening involution/bijection
       and closed-form `O(1)` linear upper-limb recovery `x_l = (M_l ^^^ y0_tilde * Delta_l) * s_1^{-1}`.
-/

import OcelotBounds.Gf64Poly0x1B

namespace OcelotBounds

theorem bv_xor_ne_zero_iff {w : Nat} (a b : BitVec w) :
    (a ^^^ b ≠ 0#w) ↔ (a ≠ b) := by
  constructor
  · intro hne heq
    subst heq
    exact hne (BitVec.xor_self)
  · intro hne hxor
    apply hne
    calc
      a = a ^^^ (b ^^^ b) := by rw [BitVec.xor_self, BitVec.xor_zero]
      _ = (a ^^^ b) ^^^ b := by rw [← BitVec.xor_assoc]
      _ = 0#w ^^^ b := by rw [hxor]
      _ = b := BitVec.zero_xor

theorem bv_xor_cancel_left {w : Nat} (a b : BitVec w) : a ^^^ (a ^^^ b) = b := by
  rw [← BitVec.xor_assoc, BitVec.xor_self, BitVec.zero_xor]

theorem bv_xor_4_swap {w : Nat} (p q r s : BitVec w) :
    (p ^^^ q) ^^^ (r ^^^ s) = (p ^^^ s) ^^^ (r ^^^ q) := by
  apply BitVec.eq_of_getLsbD_eq
  intro i _hi
  simp only [BitVec.getLsbD_xor]
  cases p.getLsbD i <;> cases q.getLsbD i <;> cases r.getLsbD i <;> cases s.getLsbD i <;> rfl

theorem bv_xor_cancel_right {w : Nat} (a b : BitVec w) : (a ^^^ b) ^^^ b = a := by
  rw [BitVec.xor_assoc, BitVec.xor_self, BitVec.xor_zero]

/-- Theorem 1 (`bch_cubic_identity_and_nonzero_sum`):
    For all `a, b : BitVec 64` (including `a = 0` or `b = 0`),
      1. `a != b <-> s_1 = a ^^^ b != 0`,
      2. `(a^3 ^^^ b^3) ^^^ s_1^3 = s_1 * (a * b)`,
      3. `(a^3 ^^^ b^3) ^^^ s_1^3 = s_1 * a^2 ^^^ s_1^2 * a`. -/
theorem bch_cubic_identity_and_nonzero_sum (a b : BitVec 64) :
    let s1 := a ^^^ b
    let s3 := gf64Cube a ^^^ gf64Cube b
    ((a ≠ b) ↔ (s1 ≠ 0#64)) ∧
    (s3 ^^^ gf64Cube s1 = gf64Mul s1 (gf64Mul a b)) ∧
    (s3 ^^^ gf64Cube s1 = gf64Mul s1 (gf64Sq a) ^^^ gf64Mul (gf64Sq s1) a) := by
  dsimp only
  refine ⟨(bv_xor_ne_zero_iff a b).symm, ?_, ?_⟩
  · have hcube_sum : gf64Cube (a ^^^ b) =
        (gf64Cube a ^^^ gf64Cube b) ^^^ gf64Mul (a ^^^ b) (gf64Mul a b) := by
      unfold gf64Cube
      rw [gf64Sq_xor, gf64Mul_xor_left, gf64Mul_xor_right, gf64Mul_xor_right]
      have ha2b : gf64Mul (gf64Sq a) b = gf64Mul a (gf64Mul a b) := by
        rw [gf64Sq_eq_mul_self, gf64Mul_assoc]
      have hb2a : gf64Mul (gf64Sq b) a = gf64Mul b (gf64Mul a b) := by
        rw [gf64Sq_eq_mul_self, gf64Mul_assoc, gf64Mul_comm b a]
      rw [ha2b, hb2a, bv_xor_4_swap,
          BitVec.xor_comm (gf64Mul b (gf64Mul a b)) (gf64Mul a (gf64Mul a b)),
          ← gf64Mul_xor_left]
    rw [hcube_sum, bv_xor_cancel_left]
  · have h1 : (gf64Cube a ^^^ gf64Cube b) ^^^ gf64Cube (a ^^^ b) =
        gf64Mul (a ^^^ b) (gf64Mul a b) := by
      have hcube_sum : gf64Cube (a ^^^ b) =
          (gf64Cube a ^^^ gf64Cube b) ^^^ gf64Mul (a ^^^ b) (gf64Mul a b) := by
        unfold gf64Cube
        rw [gf64Sq_xor, gf64Mul_xor_left, gf64Mul_xor_right, gf64Mul_xor_right]
        have ha2b : gf64Mul (gf64Sq a) b = gf64Mul a (gf64Mul a b) := by
          rw [gf64Sq_eq_mul_self, gf64Mul_assoc]
        have hb2a : gf64Mul (gf64Sq b) a = gf64Mul b (gf64Mul a b) := by
          rw [gf64Sq_eq_mul_self, gf64Mul_assoc, gf64Mul_comm b a]
        rw [ha2b, hb2a, bv_xor_4_swap,
            BitVec.xor_comm (gf64Mul b (gf64Mul a b)) (gf64Mul a (gf64Mul a b)),
            ← gf64Mul_xor_left]
      rw [hcube_sum, bv_xor_cancel_left]
    rw [h1]
    have hb_eq : b = a ^^^ (a ^^^ b) := (bv_xor_cancel_left a b).symm
    calc
      gf64Mul (a ^^^ b) (gf64Mul a b)
          = gf64Mul (a ^^^ b) (gf64Mul a (a ^^^ (a ^^^ b))) := by rw [← hb_eq]
      _ = gf64Mul (a ^^^ b) (gf64Mul a a ^^^ gf64Mul a (a ^^^ b)) := by rw [gf64Mul_xor_right]
      _ = gf64Mul (a ^^^ b) (gf64Sq a ^^^ gf64Mul (a ^^^ b) a) := by
          rw [← gf64Sq_eq_mul_self, gf64Mul_comm a (a ^^^ b)]
      _ = gf64Mul (a ^^^ b) (gf64Sq a) ^^^ gf64Mul (a ^^^ b) (gf64Mul (a ^^^ b) a) := by
          rw [gf64Mul_xor_right]
      _ = gf64Mul (a ^^^ b) (gf64Sq a) ^^^ gf64Mul (gf64Sq (a ^^^ b)) a := by
          rw [← gf64Mul_assoc (a ^^^ b) (a ^^^ b) a, ← gf64Sq_eq_mul_self]

/-- Production `PAIR3` degree-2 quadratic solver (`src/core/ocelot_gf64.hpp:282`, `gf64_solve_pair3_lane0`). -/
def solvePairFromSyndromes (s1 s3 : BitVec 64) : Bool × BitVec 64 × BitVec 64 :=
  if s1 == 0#64 then (false, 0#64, 0#64)
  else
    let inv_s1 := gf64Inv s1
    let c0 := gf64Mul (s3 ^^^ gf64Cube s1) inv_s1
    let h := gf64Mul c0 (gf64Sq inv_s1)
    if gf64FastTraceBit h then (false, 0#64, 0#64)
    else
      let u := gf64ArtinSchreierH h
      let r0 := gf64Mul s1 u
      let r1 := r0 ^^^ s1
      (true, r0, r1)

/-- Theorem 2 (`bch_artin_schreier_unique_pair`):
    For any distinct `a != b : BitVec 64` with `s1 = a ^^^ b` and `s3 = a^3 ^^^ b^3`:
      1. `solvePairFromSyndromes s1 s3` succeeds (`valid = true`) and returns `{a, b}`
         (`(r0 = a ∧ r1 = b) ∨ (r0 = b ∧ r1 = a)`),
      2. Any root `z` of `z^2 ^^^ s1 * z ^^^ (s3 ^^^ s1^3) * s1^{-1} = 0` is uniquely `a` or `b`. -/
theorem bch_artin_schreier_unique_pair (a b : BitVec 64) (hab : a ≠ b) :
    let s1 := a ^^^ b
    let s3 := gf64Cube a ^^^ gf64Cube b
    let c0 := gf64Mul (s3 ^^^ gf64Cube s1) (gf64Inv s1)
    let res := solvePairFromSyndromes s1 s3
    res.1 = true ∧
    ((res.2.1 = a ∧ res.2.2 = b) ∨ (res.2.1 = b ∧ res.2.2 = a)) ∧
    (∀ z : BitVec 64, (gf64Sq z ^^^ gf64Mul s1 z ^^^ c0 = 0#64) ↔ (z = a ∨ z = b)) := by
  dsimp only
  let s1 := a ^^^ b
  let s3 := gf64Cube a ^^^ gf64Cube b
  have hs1_nz : s1 ≠ 0#64 := (bv_xor_ne_zero_iff a b).mpr hab
  have hs1_beq : (s1 == 0#64) = false := beq_false_of_ne hs1_nz
  have hs1_inv : gf64Mul s1 (gf64Inv s1) = 1#64 := gf64_0x1b_field_mul_inv s1 hs1_nz
  have hcub := (bch_cubic_identity_and_nonzero_sum a b).2.1
  change s3 ^^^ gf64Cube s1 = gf64Mul s1 (gf64Mul a b) at hcub
  let inv_s1 := gf64Inv s1
  have hc0_eq : gf64Mul (s3 ^^^ gf64Cube s1) inv_s1 = gf64Mul a b := by
    calc
      gf64Mul (s3 ^^^ gf64Cube s1) inv_s1
          = gf64Mul (gf64Mul s1 (gf64Mul a b)) inv_s1 := by rw [hcub]
      _ = gf64Mul (gf64Mul a b) (gf64Mul s1 inv_s1) := by
          rw [gf64Mul_comm s1 (gf64Mul a b), gf64Mul_assoc]
      _ = gf64Mul (gf64Mul a b) 1#64 := by rw [hs1_inv]
      _ = gf64Mul a b := gf64Mul_one_right _
  let v := gf64Mul a inv_s1
  have hv1 : v ^^^ 1#64 = gf64Mul b inv_s1 := by
    calc
      v ^^^ 1#64 = gf64Mul a inv_s1 ^^^ gf64Mul s1 inv_s1 := by rw [hs1_inv]
      _ = gf64Mul (a ^^^ s1) inv_s1 := (gf64Mul_xor_left a s1 inv_s1).symm
      _ = gf64Mul b inv_s1 := by
          have has1 : a ^^^ s1 = b := bv_xor_cancel_left a b
          rw [has1]
  have hh_eq : gf64Mul (gf64Mul (s3 ^^^ gf64Cube s1) inv_s1) (gf64Sq inv_s1) =
      gf64Sq v ^^^ v := by
    calc
      gf64Mul (gf64Mul (s3 ^^^ gf64Cube s1) inv_s1) (gf64Sq inv_s1)
          = gf64Mul (gf64Mul a b) (gf64Mul inv_s1 inv_s1) := by rw [hc0_eq, gf64Sq_eq_mul_self]
      _ = gf64Mul (gf64Mul a inv_s1) (gf64Mul b inv_s1) := by
          rw [gf64Mul_assoc a b _, ← gf64Mul_assoc b inv_s1 inv_s1,
              gf64Mul_comm b inv_s1, gf64Mul_assoc inv_s1 b inv_s1,
              gf64Mul_comm b inv_s1, ← gf64Mul_assoc a inv_s1 _]
      _ = gf64Mul v (v ^^^ 1#64) := by rw [← hv1]
      _ = gf64Mul v v ^^^ gf64Mul v 1#64 := gf64Mul_xor_right v v 1#64
      _ = gf64Sq v ^^^ v := by rw [← gf64Sq_eq_mul_self, gf64Mul_one_right]
  have htr_false : gf64FastTraceBit (gf64Mul (gf64Mul (s3 ^^^ gf64Cube s1) inv_s1) (gf64Sq inv_s1)) = false := by
    rw [hh_eq]
    exact gf64FastTraceBit_sq_xor_self v
  have hs1_v : gf64Mul s1 v = a := by
    calc
      gf64Mul s1 v = gf64Mul s1 (gf64Mul a inv_s1) := rfl
      _ = gf64Mul a (gf64Mul s1 inv_s1) := by rw [← gf64Mul_assoc, gf64Mul_comm s1 a, gf64Mul_assoc]
      _ = gf64Mul a 1#64 := by rw [hs1_inv]
      _ = a := gf64Mul_one_right a
  have hres : solvePairFromSyndromes s1 s3 =
      (true,
       gf64Mul s1 (gf64ArtinSchreierH (gf64Sq v ^^^ v)),
       gf64Mul s1 (gf64ArtinSchreierH (gf64Sq v ^^^ v)) ^^^ s1) := by
    unfold solvePairFromSyndromes
    dsimp only
    change (if (s1 == 0#64) = true then (false, 0#64, 0#64)
      else if gf64FastTraceBit (gf64Mul (gf64Mul (s3 ^^^ gf64Cube s1) inv_s1) (gf64Sq inv_s1)) = true
      then (false, 0#64, 0#64)
      else (true,
            gf64Mul s1 (gf64ArtinSchreierH (gf64Mul (gf64Mul (s3 ^^^ gf64Cube s1) inv_s1) (gf64Sq inv_s1))),
            gf64Mul s1 (gf64ArtinSchreierH (gf64Mul (gf64Mul (s3 ^^^ gf64Cube s1) inv_s1) (gf64Sq inv_s1))) ^^^ s1)) = _
    rw [hs1_beq, htr_false, hh_eq]
    rfl
  change (let r := solvePairFromSyndromes s1 s3; r.1 = true ∧ ((r.2.1 = a ∧ r.2.2 = b) ∨ (r.2.1 = b ∧ r.2.2 = a)) ∧ (∀ z : BitVec 64, (gf64Sq z ^^^ gf64Mul s1 z ^^^ gf64Mul (s3 ^^^ gf64Cube s1) inv_s1 = 0#64) ↔ (z = a ∨ z = b)))
  dsimp only
  rw [hres]
  dsimp only
  refine ⟨rfl, ?_, ?_⟩
  · rw [gf64ArtinSchreierH_left_inv v]
    cases hvb : v.getLsbD 0
    · have h0 : (if false = true then 1#64 else 0#64) = 0#64 := rfl
      rw [h0, BitVec.xor_zero, hs1_v]
      exact Or.inl ⟨rfl, bv_xor_cancel_left a b⟩
    · have h1 : (if true = true then 1#64 else 0#64) = 1#64 := rfl
      rw [h1, gf64Mul_xor_right, hs1_v, gf64Mul_one_right]
      have has1 : a ^^^ s1 = b := bv_xor_cancel_left a b
      have hbs1 : b ^^^ s1 = a := by
        show b ^^^ (a ^^^ b) = a
        rw [BitVec.xor_comm a b, bv_xor_cancel_left]
      rw [has1, hbs1]
      exact Or.inr ⟨rfl, rfl⟩
  · intro z
    rw [hc0_eq]
    have hfac : (gf64Sq z ^^^ gf64Mul s1 z) ^^^ gf64Mul a b = gf64Mul (z ^^^ a) (z ^^^ b) := by
      calc
        (gf64Sq z ^^^ gf64Mul s1 z) ^^^ gf64Mul a b
            = (gf64Mul z z ^^^ (gf64Mul a z ^^^ gf64Mul b z)) ^^^ gf64Mul a b := by
                rw [gf64Sq_eq_mul_self]
                change (gf64Mul z z ^^^ gf64Mul (a ^^^ b) z) ^^^ gf64Mul a b = _
                rw [gf64Mul_xor_left]
        _ = (gf64Mul z z ^^^ gf64Mul a z) ^^^ (gf64Mul z b ^^^ gf64Mul a b) := by
                rw [gf64Mul_comm b z, ← BitVec.xor_assoc (gf64Mul z z) (gf64Mul a z) (gf64Mul z b),
                    BitVec.xor_assoc (gf64Mul z z ^^^ gf64Mul a z)]
        _ = gf64Mul (z ^^^ a) z ^^^ gf64Mul (z ^^^ a) b := by
                rw [← gf64Mul_xor_left, ← gf64Mul_xor_left]
        _ = gf64Mul (z ^^^ a) (z ^^^ b) := (gf64Mul_xor_right (z ^^^ a) z b).symm
    rw [hfac, gf64Mul_eq_zero_iff]
    constructor
    · rintro (hza | hzb)
      · left
        by_cases heq : z = a
        · exact heq
        · exact False.elim (((bv_xor_ne_zero_iff z a).mpr heq) hza)
      · right
        by_cases heq : z = b
        · exact heq
        · exact False.elim (((bv_xor_ne_zero_iff z b).mpr heq) hzb)
    · rintro (rfl | rfl)
      · exact Or.inl (BitVec.xor_self)
      · exact Or.inr (BitVec.xor_self)

/-- Theorem 3 (`additive_checksum_breaks_swap_symmetry`):
    Over `Z / 2^32 Z` (`BitVec 32`), `t_a - t_b != t_b - t_a` iff `2 * (t_a - t_b) != 0`,
    uniquely orienting `(+a, -b)` vs `(-a, +b)` when `count == 0`. -/
theorem additive_checksum_breaks_swap_symmetry (ta tb : BitVec 32) :
    (ta - tb ≠ tb - ta) ↔ (2#32 * (ta - tb) ≠ 0#32) := by
  have hneg : tb - ta = -(ta - tb) := by
    have hsum : (ta - tb) + (tb - ta) = 0#32 := by
      rw [BitVec.sub_eq_add_neg, BitVec.sub_eq_add_neg,
          BitVec.add_assoc, ← BitVec.add_assoc (-tb) tb (-ta),
          BitVec.add_comm (-tb) tb, ← BitVec.sub_eq_add_neg tb tb, BitVec.sub_self,
          BitVec.zero_add, ← BitVec.sub_eq_add_neg ta ta, BitVec.sub_self]
    calc
      tb - ta = 0#32 + (tb - ta) := (BitVec.zero_add _).symm
      _ = (-(ta - tb) + (ta - tb)) + (tb - ta) := by
          rw [BitVec.add_comm (-(ta - tb)) (ta - tb), ← BitVec.sub_eq_add_neg, BitVec.sub_self]
      _ = -(ta - tb) + ((ta - tb) + (tb - ta)) := BitVec.add_assoc _ _ _
      _ = -(ta - tb) + 0#32 := by rw [hsum]
      _ = -(ta - tb) := BitVec.add_zero _
  have h2 : 2#32 * (ta - tb) = (ta - tb) + (ta - tb) := by
    have h11 : (2#32 : BitVec 32) = 1#32 + 1#32 := rfl
    rw [h11, BitVec.add_mul, BitVec.one_mul]
  rw [hneg, h2]
  let d := ta - tb
  change (d ≠ -d) ↔ (d + d ≠ 0#32)
  constructor
  · intro hne hsum0
    apply hne
    calc
      d = d + 0#32 := (BitVec.add_zero d).symm
      _ = d + (d + -d) := by rw [← BitVec.sub_eq_add_neg, BitVec.sub_self]
      _ = (d + d) + -d := (BitVec.add_assoc d d (-d)).symm
      _ = 0#32 + -d := by rw [hsum0]
      _ = -d := BitVec.zero_add _
  · intro hsum_nz heq
    apply hsum_nz
    calc
      d + d = d + -d := by rw [← heq]
      _ = d - d := (BitVec.sub_eq_add_neg d d).symm
      _ = 0#32 := BitVec.sub_self d

/-- Apply `+1` (`pos = true`) or `-1` (`pos = false`) sign over `Z / 2^128 Z`. -/
def signedBv128 (pos : Bool) (v : BitVec 128) : BitVec 128 :=
  if pos then v else -v

/-- Theorem 4 (`vtc128_breaks_f2_kernel`):
    Defeating `yangl1996/riblt#3`: exhibits 4 pairwise-distinct 128-bit items
    `(4, 7, 9, 10)` forming a non-trivial `F_2`-XOR kernel (`v1 ^^^ v2 ^^^ v3 ^^^ v4 = 0`,
    fooling every `F_2`-linear XOR checksum under every `+-1` sign orientation), yet
    rejected across ALL `2^4 = 16` independent `+-1` sign orientations `(s1, s2, s3, s4)`
    by Ocelot's `Z / 2^128 Z` wrapping `G_vtc`. -/
theorem vtc128_breaks_f2_kernel :
    ∃ (v1 v2 v3 v4 : BitVec 128),
      v1 ≠ v2 ∧ v1 ≠ v3 ∧ v1 ≠ v4 ∧ v2 ≠ v3 ∧ v2 ≠ v4 ∧ v3 ≠ v4 ∧
      (v1 ^^^ v2 ^^^ v3 ^^^ v4 = 0#128) ∧
      (∀ s1 s2 s3 s4 : Bool,
        signedBv128 s1 v1 + signedBv128 s2 v2 + signedBv128 s3 v3 + signedBv128 s4 v4 ≠ 0#128) := by
  refine ⟨4#128, 7#128, 9#128, 10#128, ?_⟩
  decide

/-- 1-round Feistel lane-0 whitening (`ocelot_kernels.hpp`: `whitened_x0 = x0 ^ PRF(tail)`). -/
def feistelWhiten {Tail : Type} (prf : Tail → BitVec 64) (k : BitVec 64 × Tail) : BitVec 64 × Tail :=
  (k.1 ^^^ prf k.2, k.2)

/-- Theorem 5 (`multi_limb_whitened_linear_recovery`):
    1. 1-round Feistel lane-0 whitening is an exact involution (hence bijective on `128/256`-bit keys).
    2. Given distinct whitened lane-0 roots `x0w != y0w` (`s1 = x0w ^^^ y0w != 0`), upper-limb
       XOR `deltaL = xl ^^^ yl`, and mixed moment `mixedM = (x0w * xl) ^^^ (y0w * yl)`,
       the closed-form linear formula `(mixedM ^^^ y0w * deltaL) * s1^{-1}` recovers `xl`
       and `yl = xl ^^^ deltaL` uniquely with zero extra quadratic solves. -/
theorem multi_limb_whitened_linear_recovery {Tail : Type}
    (prf : Tail → BitVec 64)
    (k : BitVec 64 × Tail)
    (x0w y0w xl yl : BitVec 64) (hne : x0w ≠ y0w) :
    let s1 := x0w ^^^ y0w
    let deltaL := xl ^^^ yl
    let mixedM := gf64Mul x0w xl ^^^ gf64Mul y0w yl
    let recXl := gf64Mul (mixedM ^^^ gf64Mul y0w deltaL) (gf64Inv s1)
    feistelWhiten prf (feistelWhiten prf k) = k ∧
    recXl = xl ∧
    (recXl ^^^ deltaL) = yl := by
  dsimp only
  refine ⟨?_, ?_, ?_⟩
  · unfold feistelWhiten
    dsimp only
    cases k with
    | mk x0 tail =>
      dsimp only
      rw [bv_xor_cancel_right]
  · have hs1_nz : x0w ^^^ y0w ≠ 0#64 := (bv_xor_ne_zero_iff x0w y0w).mpr hne
    have hnum : (gf64Mul x0w xl ^^^ gf64Mul y0w yl) ^^^ gf64Mul y0w (xl ^^^ yl) =
        gf64Mul (x0w ^^^ y0w) xl := by
      rw [gf64Mul_xor_right, bv_xor_xor_comm, BitVec.xor_self, BitVec.xor_zero, ← gf64Mul_xor_left]
    rw [hnum, gf64Mul_comm (x0w ^^^ y0w) xl, gf64Mul_assoc,
        gf64_0x1b_field_mul_inv (x0w ^^^ y0w) hs1_nz, gf64Mul_one_right]
  · have hs1_nz : x0w ^^^ y0w ≠ 0#64 := (bv_xor_ne_zero_iff x0w y0w).mpr hne
    have hnum : (gf64Mul x0w xl ^^^ gf64Mul y0w yl) ^^^ gf64Mul y0w (xl ^^^ yl) =
        gf64Mul (x0w ^^^ y0w) xl := by
      rw [gf64Mul_xor_right, bv_xor_xor_comm, BitVec.xor_self, BitVec.xor_zero, ← gf64Mul_xor_left]
    rw [hnum, gf64Mul_comm (x0w ^^^ y0w) xl, gf64Mul_assoc,
        gf64_0x1b_field_mul_inv (x0w ^^^ y0w) hs1_nz, gf64Mul_one_right, bv_xor_cancel_left]

end OcelotBounds
