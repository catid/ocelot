/-
  OcelotBounds/KvCauchySchwarz.lean
  Module 10 (`OCELOT_2.0`): Key-Value Map (`GF(2^64)` `0x1B`) & Arbitrary-Multiplicity Multiset
  (`F_{2^61 - 1}`) Cauchy-Schwarz Singleton Purity, Multi-Limb Horner Projection, and DualVtc128
  End-to-End Commit Soundness (`5` primary theorems):
    1. `kv_rank1_cauchy_schwarz_singleton`
    2. `kv_rank1_two_key_collision_rejected`
    3. `kv_multilimb_horner_key_recovery`
    4. `kv_mersenne61_multiset_cauchy_schwarz`
    5. `kv_vtc_commit_exact_or_collision`
-/

import OcelotBounds.Gf64Poly0x1B
import OcelotBounds.Peeling
import OcelotBounds.Summary

namespace OcelotBounds

/-! ### 1. Rank-1 Cauchy-Schwarz Singleton Purity & 2-Key Collision Rejection Over `GF(2^64)` (`0x1B`) -/

/-- Weighted degree-`0, 1, 2` cell moments `(S_0, S_1, S_2)` over `GF(2^64)` (`0x1B`)
    (`src/core/ocelot_kv.cpp` & `src/kernels/ocelot_v2_kernels_impl.hpp:tu_kv_moments_batch`). -/
def kvSingleMoments (w tau : BitVec 64) : BitVec 64 × BitVec 64 × BitVec 64 :=
  (w, gf64Mul w tau, gf64Mul w (gf64Sq tau))

/-- Two-item cell moment superposition `(S_0, S_1, S_2)` over `GF(2^64)` (`0x1B`), modeling any
    2-key cell collision including `+1 / -1` (`INSERT` + `DELETE`, `Delta c = 0`) and
    2-mutation (`Delta c = 0`) collisions. -/
def kvTwoKeyMoments (w1 tau1 w2 tau2 : BitVec 64) : BitVec 64 × BitVec 64 × BitVec 64 :=
  (w1 ^^^ w2,
   gf64Mul w1 tau1 ^^^ gf64Mul w2 tau2,
   gf64Mul w1 (gf64Sq tau1) ^^^ gf64Mul w2 (gf64Sq tau2))

/-- Gate-2 Rank-1 Cauchy-Schwarz residual `S_1^2 ^^^ (S_0 * S_2)` (`tu_kv_cells_xor_purity_scan`). -/
def kvCauchyResidual (s0 s1 s2 : BitVec 64) : BitVec 64 :=
  gf64Sq s1 ^^^ gf64Mul s0 s2

/-- Theorem 32 (`kv_rank1_cauchy_schwarz_singleton`):
    For every nonzero field weight `w != 0` and projected key `tau` in `GF(2^64)` (`0x1B`),
    the singleton moment triple `(s0, s1, s2) = kvSingleMoments w tau` satisfies:
      1. `s0 != 0` (clears Gate 1),
      2. `kvCauchyResidual s0 s1 s2 = 0` (`S_1^2 = S_0 * S_2`, clears Gate 2), and
      3. `gf64Mul s1 (gf64Inv s0) = tau` (exact linear recovery at Gate 3). -/
theorem kv_rank1_cauchy_schwarz_singleton (w tau : BitVec 64) (hw : w ≠ 0#64) :
    let m := kvSingleMoments w tau
    m.1 ≠ 0#64 ∧
    kvCauchyResidual m.1 m.2.1 m.2.2 = 0#64 ∧
    gf64Mul m.2.1 (gf64Inv m.1) = tau := by
  dsimp only [kvSingleMoments, kvCauchyResidual]
  refine ⟨hw, ?_, ?_⟩
  · have hsq : gf64Sq (gf64Mul w tau) = gf64Mul w (gf64Mul w (gf64Sq tau)) := by
      calc
        gf64Sq (gf64Mul w tau) = gf64Mul (gf64Sq w) (gf64Sq tau) := gf64Sq_mul w tau
        _ = gf64Mul (gf64Mul w w) (gf64Sq tau) := by rw [gf64Sq_eq_mul_self w]
        _ = gf64Mul w (gf64Mul w (gf64Sq tau)) := gf64Mul_assoc w w (gf64Sq tau)
    rw [hsq, BitVec.xor_self]
  · calc
      gf64Mul (gf64Mul w tau) (gf64Inv w)
          = gf64Mul (gf64Mul tau w) (gf64Inv w) := by rw [gf64Mul_comm w tau]
      _ = gf64Mul tau (gf64Mul w (gf64Inv w)) := gf64Mul_assoc tau w (gf64Inv w)
      _ = gf64Mul tau 1#64 := by rw [gf64_0x1b_field_mul_inv w hw]
      _ = tau := gf64Mul_one_right tau

private theorem kv_bv_xor_ne_zero_of_ne {w : Nat} {a b : BitVec w} (h : a ≠ b) : a ^^^ b ≠ 0#w := by
  intro h0
  apply h
  calc
    a = a ^^^ 0#w := BitVec.xor_zero.symm
    _ = a ^^^ (b ^^^ b) := by rw [BitVec.xor_self]
    _ = (a ^^^ b) ^^^ b := (BitVec.xor_assoc a b b).symm
    _ = 0#w ^^^ b := by rw [h0]
    _ = b := BitVec.zero_xor

private theorem kv_bv_xor_self_cancel {w : Nat} (a b : BitVec w) : (a ^^^ b) ^^^ b = a := by
  rw [BitVec.xor_assoc, BitVec.xor_self, BitVec.xor_zero]

/-- Theorem 33 (`kv_rank1_two_key_collision_rejected`):
    Whenever `m = 2` distinct projected keys `tau1 != tau2` with nonzero net field weights
    `w1 != 0`, `w2 != 0` collide in the same cell (including `+1 / -1` insert-delete collisions
    with `Delta c = 0` and 2-mutation collisions with `Delta c = 0`):
      1. Exact cross-term identity:
         `S_1^2 ^^^ (S_0 * S_2) = (w_1 * w_2) * (tau_1 ^^^ tau_2)^2`,
      2. Unconditional non-vanishing: `S_1^2 ^^^ (S_0 * S_2) != 0` (even when `w_1 != w_2`), and
      3. Joint Gate-1 + Gate-2 rejection: `¬(S_0 != 0 ∧ S_1^2 ^^^ (S_0 * S_2) = 0)` (`0` false singletons). -/
theorem kv_rank1_two_key_collision_rejected
    (w1 w2 tau1 tau2 : BitVec 64)
    (hw1 : w1 ≠ 0#64) (hw2 : w2 ≠ 0#64) (htau : tau1 ≠ tau2) :
    let m := kvTwoKeyMoments w1 tau1 w2 tau2
    kvCauchyResidual m.1 m.2.1 m.2.2 =
      gf64Mul (gf64Mul w1 w2) (gf64Sq (tau1 ^^^ tau2)) ∧
    kvCauchyResidual m.1 m.2.1 m.2.2 ≠ 0#64 ∧
    ¬(m.1 ≠ 0#64 ∧ kvCauchyResidual m.1 m.2.1 m.2.2 = 0#64) := by
  dsimp only [kvTwoKeyMoments, kvCauchyResidual]
  have hid :
      gf64Sq (gf64Mul w1 tau1 ^^^ gf64Mul w2 tau2) ^^^
        gf64Mul (w1 ^^^ w2) (gf64Mul w1 (gf64Sq tau1) ^^^ gf64Mul w2 (gf64Sq tau2)) =
      gf64Mul (gf64Mul w1 w2) (gf64Sq (tau1 ^^^ tau2)) := by
    have h_s1 :
        gf64Sq (gf64Mul w1 tau1 ^^^ gf64Mul w2 tau2) =
          gf64Mul (gf64Mul w1 w1) (gf64Sq tau1) ^^^
          gf64Mul (gf64Mul w2 w2) (gf64Sq tau2) := by
      rw [gf64Sq_xor, gf64Sq_mul, gf64Sq_mul, gf64Sq_eq_mul_self w1, gf64Sq_eq_mul_self w2]
    have h_s0s2 :
        gf64Mul (w1 ^^^ w2) (gf64Mul w1 (gf64Sq tau1) ^^^ gf64Mul w2 (gf64Sq tau2)) =
          (gf64Mul (gf64Mul w1 w1) (gf64Sq tau1) ^^^ gf64Mul (gf64Mul w1 w2) (gf64Sq tau2)) ^^^
          (gf64Mul (gf64Mul w1 w2) (gf64Sq tau1) ^^^ gf64Mul (gf64Mul w2 w2) (gf64Sq tau2)) := by
      rw [gf64Mul_xor_left, gf64Mul_xor_right, gf64Mul_xor_right,
          ← gf64Mul_assoc w1 w1, ← gf64Mul_assoc w1 w2,
          ← gf64Mul_assoc w2 w1, ← gf64Mul_assoc w2 w2,
          gf64Mul_comm w2 w1]
    let A := gf64Mul (gf64Mul w1 w1) (gf64Sq tau1)
    let B := gf64Mul (gf64Mul w2 w2) (gf64Sq tau2)
    let C := gf64Mul (gf64Mul w1 w2) (gf64Sq tau2)
    let D := gf64Mul (gf64Mul w1 w2) (gf64Sq tau1)
    have h_cancel : (A ^^^ B) ^^^ ((A ^^^ C) ^^^ (D ^^^ B)) = D ^^^ C := by
      apply BitVec.eq_of_getLsbD_eq
      intro i _hi
      simp only [BitVec.getLsbD_xor]
      cases A.getLsbD i <;> cases B.getLsbD i <;> cases C.getLsbD i <;> cases D.getLsbD i <;> rfl
    rw [h_s1, h_s0s2]
    change (A ^^^ B) ^^^ ((A ^^^ C) ^^^ (D ^^^ B)) = gf64Mul (gf64Mul w1 w2) (gf64Sq (tau1 ^^^ tau2))
    rw [h_cancel]
    dsimp only [D, C]
    rw [← gf64Mul_xor_right, ← gf64Sq_xor]
  have hnz : gf64Mul (gf64Mul w1 w2) (gf64Sq (tau1 ^^^ tau2)) ≠ 0#64 := by
    intro hz
    rcases (gf64Mul_eq_zero_iff (gf64Mul w1 w2) (gf64Sq (tau1 ^^^ tau2))).mp hz with hw12 | hsq0
    · rcases (gf64Mul_eq_zero_iff w1 w2).mp hw12 with rfl | rfl
      · exact hw1 rfl
      · exact hw2 rfl
    · rw [gf64Sq_eq_mul_self] at hsq0
      rcases (gf64Mul_eq_zero_iff (tau1 ^^^ tau2) (tau1 ^^^ tau2)).mp hsq0 with hdiff0 | hdiff0
      · exact kv_bv_xor_ne_zero_of_ne htau hdiff0
      · exact kv_bv_xor_ne_zero_of_ne htau hdiff0
  refine ⟨hid, ?_, ?_⟩
  · rw [hid]; exact hnz
  · rintro ⟨_, hres0⟩
    rw [hid] at hres0
    exact hnz hres0

/-! ### 2. Multi-Limb Horner Key Projection & Polynomial Root Bound (`128`-Bit & `256`-Bit Keys) -/

/-- General polynomial evaluation over `GF(2^64)` (`0x1B`): `P(x) = c_0 ^^^ x * P'(x)`. -/
def gf64PolyEval (x : BitVec 64) : List (BitVec 64) → BitVec 64
  | [] => 0#64
  | c :: cs => c ^^^ gf64Mul x (gf64PolyEval x cs)

theorem gf64PolyEval_xor :
    ∀ (p q : List (BitVec 64)), p.length = q.length →
      ∀ x : BitVec 64, gf64PolyEval x (List.zipWith (· ^^^ ·) p q) = gf64PolyEval x p ^^^ gf64PolyEval x q
  | [], [], _, _ => by simp [gf64PolyEval]
  | c :: cs, d :: ds, hlen, x => by
    simp only [List.length_cons, Nat.succ.injEq] at hlen
    simp only [List.zipWith, gf64PolyEval]
    rw [gf64PolyEval_xor cs ds hlen x, gf64Mul_xor_right, bv_xor_xor_comm]
  | [], _ :: _, hlen, _ => by simp at hlen
  | _ :: _, [], hlen, _ => by simp at hlen

/-- Synthetic division `(P(x) - P(r)) / (x - r)` over `GF(2^64)`. -/
def gf64PolyQuot (r : BitVec 64) : List (BitVec 64) → List (BitVec 64)
  | [] => []
  | [_] => []
  | _ :: c1 :: cs =>
    let qTail := gf64PolyQuot r (c1 :: cs)
    let qHead := gf64PolyEval r (c1 :: cs)
    qHead :: qTail

private theorem gf64PolyQuot_spec (r x : BitVec 64) :
    ∀ p : List (BitVec 64),
      gf64PolyEval x p ^^^ gf64PolyEval r p = gf64Mul (x ^^^ r) (gf64PolyEval x (gf64PolyQuot r p))
  | [] => by simp [gf64PolyEval, gf64PolyQuot, gf64Mul_zero_right]
  | [c0] => by simp [gf64PolyEval, gf64PolyQuot, gf64Mul_zero_right, BitVec.xor_self]
  | c0 :: c1 :: cs => by
    have ih := gf64PolyQuot_spec r x (c1 :: cs)
    simp only [gf64PolyEval, gf64PolyQuot]
    let Ex := gf64PolyEval x (c1 :: cs)
    let Er := gf64PolyEval r (c1 :: cs)
    let Qx := gf64PolyEval x (gf64PolyQuot r (c1 :: cs))
    change (c0 ^^^ gf64Mul x Ex) ^^^ (c0 ^^^ gf64Mul r Er) =
           gf64Mul (x ^^^ r) (Er ^^^ gf64Mul x Qx)
    have hsplit :
        (c0 ^^^ gf64Mul x Ex) ^^^ (c0 ^^^ gf64Mul r Er) =
        gf64Mul (x ^^^ r) Er ^^^ gf64Mul x (Ex ^^^ Er) := by
      rw [gf64Mul_xor_left x r Er, gf64Mul_xor_right x Ex Er]
      apply BitVec.eq_of_getLsbD_eq
      intro i _hi
      simp only [BitVec.getLsbD_xor]
      cases c0.getLsbD i <;> cases (gf64Mul x Ex).getLsbD i <;>
        cases (gf64Mul r Er).getLsbD i <;> cases (gf64Mul x Er).getLsbD i <;> rfl
    rw [hsplit, ih, gf64Mul_xor_right, ← gf64Mul_assoc x (x ^^^ r) Qx,
        gf64Mul_comm x (x ^^^ r), gf64Mul_assoc (x ^^^ r) x Qx]

/-- Trim trailing `0#64` coefficients without changing `gf64PolyEval`. -/
def gf64TrimZeros : List (BitVec 64) → List (BitVec 64)
  | [] => []
  | c :: cs =>
    let t := gf64TrimZeros cs
    match t with
    | [] => if c == 0#64 then [] else [c]
    | _ => c :: t

private theorem gf64TrimZeros_eval (x : BitVec 64) :
    ∀ p : List (BitVec 64), gf64PolyEval x (gf64TrimZeros p) = gf64PolyEval x p
  | [] => rfl
  | c :: cs => by
    have ih := gf64TrimZeros_eval x cs
    simp only [gf64TrimZeros]
    cases ht : gf64TrimZeros cs with
    | nil =>
      rw [ht] at ih
      simp only [gf64PolyEval] at ih ⊢
      rw [← ih, gf64Mul_zero_right, BitVec.xor_zero]
      by_cases hc : c = 0#64
      · subst hc; simp [gf64PolyEval]
      · have hb : (c == 0#64) = false := beq_false_of_ne hc
        simp [hb, gf64PolyEval, gf64Mul_zero_right, BitVec.xor_zero]
    | cons d ds =>
      rw [ht] at ih
      change c ^^^ gf64Mul x (gf64PolyEval x (d :: ds)) = c ^^^ gf64Mul x (gf64PolyEval x cs)
      rw [ih]

private theorem gf64TrimZeros_length :
    ∀ p : List (BitVec 64), (gf64TrimZeros p).length ≤ p.length
  | [] => Nat.le_refl 0
  | c :: cs => by
    have ih := gf64TrimZeros_length cs
    simp only [gf64TrimZeros]
    cases ht : gf64TrimZeros cs with
    | nil =>
      by_cases hc : c = 0#64
      · subst hc; simp
      · have hb : (c == 0#64) = false := beq_false_of_ne hc
        simp [hb]
    | cons d ds =>
      rw [ht] at ih
      simp only [List.length_cons] at ih ⊢
      omega

/-- Last coefficient of a non-empty polynomial list. -/
def gf64LastCoeff : List (BitVec 64) → BitVec 64
  | [] => 0#64
  | [c] => c
  | _ :: c1 :: cs => gf64LastCoeff (c1 :: cs)

private theorem gf64TrimZeros_nonempty_and_last_nz :
    ∀ p : List (BitVec 64), (∃ c ∈ p, c ≠ 0#64) →
      gf64TrimZeros p ≠ [] ∧ gf64LastCoeff (gf64TrimZeros p) ≠ 0#64
  | [], ⟨_, hc, _⟩ => by cases hc
  | c :: cs, hnz => by
    by_cases hcs : ∃ d ∈ cs, d ≠ 0#64
    · rcases gf64TrimZeros_nonempty_and_last_nz cs hcs with ⟨ht_ne, hlast⟩
      simp only [gf64TrimZeros]
      cases ht : gf64TrimZeros cs with
      | nil => exact False.elim (ht_ne ht)
      | cons d ds =>
        rw [ht] at hlast
        exact ⟨by simp, hlast⟩
    · have htnil_all : ∀ l : List (BitVec 64), (¬∃ d ∈ l, d ≠ 0#64) → gf64TrimZeros l = [] := by
        intro l
        induction l with
        | nil => intro _; rfl
        | cons a as iha =>
          intro hno
          have ha0 : a = 0#64 :=
            Classical.byContradiction (fun hane => hno ⟨a, List.Mem.head as, hane⟩)
          have has_no : ¬(∃ d ∈ as, d ≠ 0#64) :=
            fun ⟨d, hd, hdne⟩ => hno ⟨d, List.Mem.tail a hd, hdne⟩
          simp [gf64TrimZeros, iha has_no, ha0]
      rcases hnz with ⟨w, hw_mem, hw_ne⟩
      rcases List.mem_cons.mp hw_mem with rfl | hw_tail
      · have htnil : gf64TrimZeros cs = [] := htnil_all cs hcs
        have hb : (w == 0#64) = false := beq_false_of_ne hw_ne
        simp [gf64TrimZeros, htnil, hb, gf64LastCoeff, hw_ne]
      · exact False.elim (hcs ⟨w, hw_tail, hw_ne⟩)

private theorem gf64PolyQuot_len_and_last (r : BitVec 64) :
    ∀ p : List (BitVec 64), 2 ≤ p.length →
      (gf64PolyQuot r p).length + 1 = p.length ∧
      gf64LastCoeff (gf64PolyQuot r p) = gf64LastCoeff p
  | [], h => by simp at h
  | [_], h => by simp at h
  | [c0, c1], _ => by
    simp [gf64PolyQuot, gf64PolyEval, gf64Mul_zero_right, BitVec.xor_zero, gf64LastCoeff]
  | c0 :: c1 :: c2 :: cs, _ => by
    have ih := gf64PolyQuot_len_and_last r (c1 :: c2 :: cs) (by simp)
    rcases ih with ⟨hlen, hlast⟩
    change (gf64PolyEval r (c1 :: c2 :: cs) :: gf64PolyQuot r (c1 :: c2 :: cs)).length + 1 =
             (c0 :: c1 :: c2 :: cs).length ∧
           gf64LastCoeff (gf64PolyEval r (c1 :: c2 :: cs) :: gf64PolyQuot r (c1 :: c2 :: cs)) =
             gf64LastCoeff (c1 :: c2 :: cs)
    cases hq : gf64PolyQuot r (c1 :: c2 :: cs) with
    | nil =>
      rw [hq] at hlen; simp at hlen
    | cons q0 qs =>
      rw [hq] at hlen hlast
      simp only [List.length_cons, gf64LastCoeff] at hlen hlast ⊢
      exact ⟨by omega, hlast⟩

private theorem gf64Poly_roots_bound_monic :
    ∀ (n : Nat) (p : List (BitVec 64)),
      p.length = n + 1 →
      gf64LastCoeff p ≠ 0#64 →
      ∀ (roots : List (BitVec 64)),
        UniqueKeys roots →
        (∀ r ∈ roots, gf64PolyEval r p = 0#64) →
        roots.length ≤ n
  | 0, [], hlen, _ => by simp at hlen
  | 0, [c0], _, hc0 => by
    intro roots _ hroots
    cases roots with
    | nil => simp
    | cons r rs =>
      have hr0 := hroots r (List.Mem.head rs)
      simp [gf64PolyEval, gf64Mul_zero_right, BitVec.xor_zero] at hr0
      simp [gf64LastCoeff] at hc0
      exact False.elim (hc0 hr0)
  | 0, _ :: _ :: _, hlen, _ => by simp at hlen
  | n + 1, p, hlen, hlast => by
    intro roots huniq hroots
    cases roots with
    | nil => simp
    | cons r rs =>
      cases huniq with
      | cons hr_not_mem hrs_uniq =>
        have hr0 : gf64PolyEval r p = 0#64 := hroots r (List.Mem.head rs)
        have hp2 : 2 ≤ p.length := by omega
        rcases gf64PolyQuot_len_and_last r p hp2 with ⟨hq_len, hq_last⟩
        have hq_roots : ∀ s ∈ rs, gf64PolyEval s (gf64PolyQuot r p) = 0#64 := by
          intro s hs
          have hs0 : gf64PolyEval s p = 0#64 := hroots s (List.Mem.tail r hs)
          have hspec := gf64PolyQuot_spec r s p
          rw [hs0, hr0, BitVec.xor_self] at hspec
          have hsr_ne : s ≠ r := fun hEq => hr_not_mem (hEq ▸ hs)
          rcases (gf64Mul_eq_zero_iff (s ^^^ r) (gf64PolyEval s (gf64PolyQuot r p))).mp hspec.symm with hsr0 | hqs0
          · exact False.elim (kv_bv_xor_ne_zero_of_ne hsr_ne hsr0)
          · exact hqs0
        have ih_rs := gf64Poly_roots_bound_monic n (gf64PolyQuot r p) (by omega) (by rw [hq_last]; exact hlast) rs hrs_uniq hq_roots
        simp only [List.length_cons]
        omega

/-- `16 B` (`L = 2`) Horner projection `tau(k) = k_0 ^^^ alpha * k_1` (`ocelot_kv.cpp`). -/
def kvHorner2 (alpha k0 k1 : BitVec 64) : BitVec 64 :=
  gf64PolyEval alpha [k0, k1]

/-- `32 B` (`L = 4`) Horner projection `tau(k) = k_0 ^^^ alpha * (k_1 ^^^ alpha * (k_2 ^^^ alpha * k_3))`. -/
def kvHorner4 (alpha k0 k1 k2 k3 : BitVec 64) : BitVec 64 :=
  gf64PolyEval alpha [k0, k1, k2, k3]

/-- Theorem 34 (`kv_multilimb_horner_key_recovery`):
    1. Zero-`K_0`-storage exact linear recovery for `128`-bit (`L = 2`) and `256`-bit (`L = 4`) keys
       from `(s0 = w != 0, s1 = w * tau(k), K_ell = w * k_ell)` without transmitting `K_0` on the wire.
    2. Distinct-key Schwartz-Zippel root bound over `GF(2^64)`: for any two distinct `L`-limb keys
       `k != k'` (`L >= 1`), at most `L - 1` distinct session scalars `alpha in GF(2^64)` can collide
       `gf64PolyEval alpha k = gf64PolyEval alpha k'` (`<= 1` root for `16 B`, `<= 3` roots for `32 B`). -/
theorem kv_multilimb_horner_key_recovery :
    (∀ (w alpha k0 k1 : BitVec 64), w ≠ 0#64 →
      let s0 := w
      let s1 := gf64Mul w (kvHorner2 alpha k0 k1)
      let K1 := gf64Mul w k1
      let inv := gf64Inv s0
      let k1_hat := gf64Mul K1 inv
      let k0_hat := gf64Mul s1 inv ^^^ gf64Mul alpha k1_hat
      k0_hat = k0 ∧ k1_hat = k1) ∧
    (∀ (w alpha k0 k1 k2 k3 : BitVec 64), w ≠ 0#64 →
      let s0 := w
      let s1 := gf64Mul w (kvHorner4 alpha k0 k1 k2 k3)
      let K1 := gf64Mul w k1
      let K2 := gf64Mul w k2
      let K3 := gf64Mul w k3
      let inv := gf64Inv s0
      let k1_hat := gf64Mul K1 inv
      let k2_hat := gf64Mul K2 inv
      let k3_hat := gf64Mul K3 inv
      let k0_hat := gf64Mul s1 inv ^^^ gf64Mul alpha (k1_hat ^^^ gf64Mul alpha (k2_hat ^^^ gf64Mul alpha k3_hat))
      k0_hat = k0 ∧ k1_hat = k1 ∧ k2_hat = k2 ∧ k3_hat = k3) ∧
    (∀ (k k' : List (BitVec 64)) (alphas : List (BitVec 64)),
      k.length = k'.length →
      k ≠ k' →
      UniqueKeys alphas →
      (∀ a ∈ alphas, gf64PolyEval a k = gf64PolyEval a k') →
      alphas.length + 1 ≤ k.length) := by
  have hmul_inv_cancel : ∀ (w x : BitVec 64), w ≠ 0#64 → gf64Mul (gf64Mul w x) (gf64Inv w) = x := by
    intro w x hw
    calc
      gf64Mul (gf64Mul w x) (gf64Inv w)
          = gf64Mul (gf64Mul x w) (gf64Inv w) := by rw [gf64Mul_comm w x]
      _ = gf64Mul x (gf64Mul w (gf64Inv w)) := gf64Mul_assoc x w (gf64Inv w)
      _ = gf64Mul x 1#64 := by rw [gf64_0x1b_field_mul_inv w hw]
      _ = x := gf64Mul_one_right x
  refine ⟨?_, ?_, ?_⟩
  · intro w alpha k0 k1 hw
    dsimp only [kvHorner2, gf64PolyEval]
    rw [gf64Mul_zero_right, BitVec.xor_zero]
    rw [hmul_inv_cancel w k1 hw, hmul_inv_cancel w (k0 ^^^ gf64Mul alpha k1) hw]
    exact ⟨kv_bv_xor_self_cancel k0 (gf64Mul alpha k1), rfl⟩
  · intro w alpha k0 k1 k2 k3 hw
    dsimp only [kvHorner4, gf64PolyEval]
    rw [gf64Mul_zero_right, BitVec.xor_zero]
    rw [hmul_inv_cancel w k1 hw, hmul_inv_cancel w k2 hw, hmul_inv_cancel w k3 hw,
        hmul_inv_cancel w (k0 ^^^ gf64Mul alpha (k1 ^^^ gf64Mul alpha (k2 ^^^ gf64Mul alpha k3))) hw]
    exact ⟨kv_bv_xor_self_cancel k0 _, rfl, rfl, rfl⟩
  · intro k k' alphas hlen hne huniq hcoll
    have hdiff_nz : ∃ c ∈ List.zipWith (· ^^^ ·) k k', c ≠ 0#64 := by
      clear huniq hcoll
      induction k generalizing k' with
      | nil =>
        cases k' with
        | nil => exact False.elim (hne rfl)
        | cons _ _ => simp at hlen
      | cons a as ih =>
        cases k' with
        | nil => simp at hlen
        | cons b bs =>
          simp only [List.length_cons, Nat.succ.injEq] at hlen
          by_cases hab : a = b
          · subst hab
            have hbs_ne : as ≠ bs := fun hEq => hne (by rw [hEq])
            rcases ih bs hlen hbs_ne with ⟨c, hc_mem, hc_ne⟩
            exact ⟨c, List.Mem.tail (a ^^^ a) hc_mem, hc_ne⟩
          · exact ⟨a ^^^ b, List.Mem.head _, kv_bv_xor_ne_zero_of_ne hab⟩
    let diff := List.zipWith (· ^^^ ·) k k'
    have hdiff_len : diff.length = k.length := by simp [diff, List.length_zipWith, hlen]
    rcases gf64TrimZeros_nonempty_and_last_nz diff hdiff_nz with ⟨ht_ne, ht_last⟩
    have ht_len_pos : 1 ≤ (gf64TrimZeros diff).length := by
      cases ht : gf64TrimZeros diff with
      | nil => exact False.elim (ht_ne ht)
      | cons _ _ => simp
    have ht_roots : ∀ a ∈ alphas, gf64PolyEval a (gf64TrimZeros diff) = 0#64 := by
      intro a ha
      rw [gf64TrimZeros_eval, gf64PolyEval_xor k k' hlen a, hcoll a ha, BitVec.xor_self]
    have hbound := gf64Poly_roots_bound_monic ((gf64TrimZeros diff).length - 1) (gf64TrimZeros diff) (by omega) ht_last alphas huniq ht_roots
    have htle : (gf64TrimZeros diff).length ≤ diff.length := gf64TrimZeros_length diff
    omega

/-! ### 3. Arbitrary-Multiplicity Multiset Mode Over Mersenne `p = 2^61 - 1` (`OCELOT_KV_MODE_MULTISET`) -/

/-- Mersenne prime modulus `p_61 = 2^61 - 1 = 2305843009213693951` (`kKvFp61Prime` in `ocelot_kv.cpp`). -/
def kKvFp61Mod : Nat := (1 <<< 61) - 1

/-- Exact two-step `61`-bit shift-and-add reduction (`kv_fp61_mul` in `src/core/ocelot_kv.cpp:42-48`). -/
def kvFp61Fold122 (prod : Nat) : Nat :=
  let base := 1 <<< 61
  let lo := prod % base
  let hi := prod / base
  let s1 := lo + hi
  let s2 := (s1 % base) + (s1 / base)
  if s2 ≥ kKvFp61Mod then s2 - kKvFp61Mod else s2

/-- Theorem 35 (`kv_mersenne61_multiset_cauchy_schwarz`):
    1. Exact branch-minimal `61`-bit shift-and-add reduction: for all `a, b < 2^61 - 1`,
       `kvFp61Fold122 (a * b) = (a * b) % (2^61 - 1)`.
    2. Even-multiplicity survival: unlike characteristic-`2` (`2 mod 2 = 0`), even multiplicities
       `Delta mu = +- 2` are nonzero modulo `2^61 - 1`.
    3. Exact Multiset Cauchy-Schwarz singleton & 2-key collision algebraic laws over `Z / p Z`:
       - Singleton `(S_0, S_1, S_2) = (dmu * w, dmu * w * tau, dmu * w * tau^2)` satisfies
         `S_1^2 - S_0 * S_2 = 0`, and any inverse `s0_inv` with `(S_0 * s0_inv) % p = 1` recovers
         `(S_1 * s0_inv) % p = tau % p`.
       - Any 2-key superposition satisfies
         `S_1^2 - S_0 * S_2 = dmu_1 * dmu_2 * w_1 * w_2 * (tau_1 - tau_2)^2`,
         which is nonzero modulo any zero-divisor-free prime modulus `p` whenever `p` divides none of
         `dmu_1`, `dmu_2`, `w_1`, `w_2`, or `tau_1 - tau_2`. -/
theorem kv_mersenne61_multiset_cauchy_schwarz :
    (∀ a b : Nat, a < kKvFp61Mod → b < kKvFp61Mod →
      kvFp61Fold122 (a * b) = (a * b) % kKvFp61Mod) ∧
    ((2 : Int) % (kKvFp61Mod : Int) ≠ 0 ∧ (-2 : Int) % (kKvFp61Mod : Int) ≠ 0) ∧
    (∀ (p dmu w tau : Int),
      let s0 := dmu * w
      let s1 := (dmu * w) * tau
      let s2 := (dmu * w) * (tau * tau)
      s1 * s1 - s0 * s2 = 0 ∧
      (∀ s0_inv : Int, p > 1 → 0 ≤ tau → tau < p → (s0 * s0_inv) % p = 1 →
        (s1 * s0_inv) % p = tau)) ∧
    (∀ (p dmu1 dmu2 w1 w2 tau1 tau2 : Int),
      let s0 := dmu1 * w1 + dmu2 * w2
      let s1 := dmu1 * w1 * tau1 + dmu2 * w2 * tau2
      let s2 := dmu1 * w1 * (tau1 * tau1) + dmu2 * w2 * (tau2 * tau2)
      s1 * s1 - s0 * s2 = -((dmu1 * dmu2) * (w1 * w2) * ((tau1 - tau2) * (tau1 - tau2))) ∧
      ((∀ x y : Int, p ∣ x * y → p ∣ x ∨ p ∣ y) →
        ¬(p ∣ dmu1) → ¬(p ∣ dmu2) → ¬(p ∣ w1) → ¬(p ∣ w2) → ¬(p ∣ (tau1 - tau2)) →
        ¬(p ∣ (s1 * s1 - s0 * s2)))) := by
  refine ⟨?_, ?_, ?_, ?_⟩
  · intro a b ha hb
    have hfold_nat :
        ∀ (prod : Nat), prod ≤ 2305843009213693950 * 2305843009213693950 →
          kvFp61Fold122 prod = prod % kKvFp61Mod := by
      intro prod hprod_bound
      have hbase : (1 <<< 61 : Nat) = 2305843009213693952 := by decide
      have hp : kKvFp61Mod = 2305843009213693951 := by decide
      unfold kvFp61Fold122
      dsimp only
      rw [hbase, hp]
      let B : Nat := 2305843009213693952
      let P : Nat := 2305843009213693951
      let s1 := (prod % B) + (prod / B)
      let s2 := (s1 % B) + (s1 / B)
      change (if s2 ≥ P then s2 - P else s2) = prod % P
      have hdiv1 : prod = B * (prod / B) + (prod % B) := (Nat.div_add_mod prod B).symm
      have hdiv2 : s1 = B * (s1 / B) + (s1 % B) := (Nat.div_add_mod s1 B).symm
      have hs2_bound : s2 < 2 * P := by
        dsimp only [s2, s1, B, P] at *; omega
      have hmod_eq : prod % P = s2 % P := by
        have h1 : prod = P * (prod / B) + s1 := by
          dsimp only [s1, B, P] at *; omega
        have h2 : s1 = P * (s1 / B) + s2 := by
          dsimp only [s2, B, P] at *; omega
        have h3 : prod = s2 + P * ((prod / B) + (s1 / B)) := by
          rw [Nat.mul_add]; omega
        rw [h3, Nat.add_mul_mod_self_left]
      rw [hmod_eq]
      by_cases hge : s2 ≥ P
      · simp only [hge, ite_true]
        have hlt : s2 - P < P := by omega
        have hs2_split : s2 = (s2 - P) + P * 1 := by omega
        conv => rhs; rw [hs2_split, Nat.add_mul_mod_self_left, Nat.mod_eq_of_lt hlt]
      · simp only [hge, ite_false]
        have hlt : s2 < P := by omega
        exact (Nat.mod_eq_of_lt hlt).symm
    have hp : kKvFp61Mod = 2305843009213693951 := by decide
    have ha' : a ≤ 2305843009213693950 := by omega
    have hb' : b ≤ 2305843009213693950 := by omega
    exact hfold_nat (a * b) (Nat.mul_le_mul ha' hb')
  · constructor <;> decide
  · intro p dmu w tau
    dsimp only
    refine ⟨?_, ?_⟩
    · have hring : ((dmu * w) * tau) * ((dmu * w) * tau) = (dmu * w) * ((dmu * w) * (tau * tau)) := by
        rw [Int.mul_assoc (dmu * w) tau ((dmu * w) * tau),
            Int.mul_left_comm tau (dmu * w) tau,
            ← Int.mul_assoc (dmu * w) (dmu * w) (tau * tau)]
      rw [hring, Int.sub_self]
    · intro s0_inv hp htau0 htaup hinv
      have hassoc : ((dmu * w) * tau) * s0_inv = ((dmu * w) * s0_inv) * tau := by
        rw [Int.mul_assoc, Int.mul_comm tau s0_inv, ← Int.mul_assoc]
      rw [hassoc, Int.mul_emod, hinv, Int.one_mul, Int.emod_emod_of_dvd, Int.emod_eq_of_lt htau0 htaup]
      exact Int.dvd_refl p
  · intro p dmu1 dmu2 w1 w2 tau1 tau2
    dsimp only
    have hid :
        (dmu1 * w1 * tau1 + dmu2 * w2 * tau2) * (dmu1 * w1 * tau1 + dmu2 * w2 * tau2) -
          (dmu1 * w1 + dmu2 * w2) * (dmu1 * w1 * (tau1 * tau1) + dmu2 * w2 * (tau2 * tau2)) =
        -((dmu1 * dmu2) * (w1 * w2) * ((tau1 - tau2) * (tau1 - tau2))) := by
      let a := dmu1 * w1
      let b := dmu2 * w2
      have hab : a * b = (dmu1 * dmu2) * (w1 * w2) := by
        dsimp only [a, b]
        rw [Int.mul_assoc dmu1 w1 (dmu2 * w2), Int.mul_left_comm w1 dmu2 w2, ← Int.mul_assoc]
      change (a * tau1 + b * tau2) * (a * tau1 + b * tau2) -
             (a + b) * (a * (tau1 * tau1) + b * (tau2 * tau2)) =
             -((dmu1 * dmu2) * (w1 * w2) * ((tau1 - tau2) * (tau1 - tau2)))
      rw [← hab]
      have hexp1 :
          (a * tau1 + b * tau2) * (a * tau1 + b * tau2) =
          a * a * (tau1 * tau1) + a * b * (tau1 * tau2) + (a * b * (tau2 * tau1) + b * b * (tau2 * tau2)) := by
        rw [Int.add_mul, Int.mul_add, Int.mul_add]
        have h1 : (a * tau1) * (a * tau1) = a * a * (tau1 * tau1) := by
          rw [Int.mul_assoc a tau1 (a * tau1), Int.mul_left_comm tau1 a tau1, ← Int.mul_assoc]
        have h2 : (a * tau1) * (b * tau2) = a * b * (tau1 * tau2) := by
          rw [Int.mul_assoc a tau1 (b * tau2), Int.mul_left_comm tau1 b tau2, ← Int.mul_assoc]
        have h3 : (b * tau2) * (a * tau1) = a * b * (tau2 * tau1) := by
          rw [Int.mul_assoc b tau2 (a * tau1), Int.mul_left_comm tau2 a tau1, ← Int.mul_assoc, Int.mul_comm b a]
        have h4 : (b * tau2) * (b * tau2) = b * b * (tau2 * tau2) := by
          rw [Int.mul_assoc b tau2 (b * tau2), Int.mul_left_comm tau2 b tau2, ← Int.mul_assoc]
        rw [h1, h2, h3, h4]
      have hexp2 :
          (a + b) * (a * (tau1 * tau1) + b * (tau2 * tau2)) =
          a * a * (tau1 * tau1) + a * b * (tau2 * tau2) + (a * b * (tau1 * tau1) + b * b * (tau2 * tau2)) := by
        rw [Int.add_mul, Int.mul_add, Int.mul_add,
            ← Int.mul_assoc a a, ← Int.mul_assoc a b,
            ← Int.mul_assoc b a, ← Int.mul_assoc b b, Int.mul_comm b a]
      have hexp3 :
          -((a * b) * ((tau1 - tau2) * (tau1 - tau2))) =
          a * b * (tau1 * tau2) + a * b * (tau2 * tau1) - a * b * (tau2 * tau2) - a * b * (tau1 * tau1) := by
        rw [Int.sub_mul, Int.mul_sub, Int.mul_sub,
            Int.mul_sub, Int.mul_sub, Int.mul_sub]
        omega
      rw [hexp1, hexp2, hexp3, Int.mul_comm tau2 tau1]
      omega
    refine ⟨hid, ?_⟩
    intro hprime hd1 hd2 hw1 hw2 hdt hdvd
    rw [hid, Int.dvd_neg] at hdvd
    rcases hprime _ _ hdvd with h1234 | htau_sq
    · rcases hprime _ _ h1234 with h12 | h34
      · rcases hprime _ _ h12 with h1 | h2
        · exact hd1 h1
        · exact hd2 h2
      · rcases hprime _ _ h34 with h3 | h4
        · exact hw1 h3
        · exact hw2 h4
    · rcases hprime _ _ htau_sq with ht | ht
      · exact hdt ht
      · exact hdt ht

/-! ### 4. Generalized KV Map (`INSERT`/`DELETE`/`MUTATE`) & Signed Multiset `DualVtc128` Soundness -/

/-- Signed multiset / KV record commitment accumulator over universe `R : List Rec`:
    `Sigma_{128}(mu) = sum_{r in R} mu(r) * vtc128(r) mod 2^128` (`ocelot_kv.cpp:DualVtc128`). -/
def evalKvVtc128 {Rec : Type} (R : List Rec) (vtc : Rec → BitVec 128) (mu : Rec → Int) : BitVec 128 :=
  sumMod (fun r => zsmulMod (mu r) (vtc r)) R

theorem evalKvVtc128_sub {Rec : Type} (R : List Rec) (vtc : Rec → BitVec 128) (mu1 mu2 : Rec → Int) :
    evalKvVtc128 R vtc (fun r => mu1 r - mu2 r) =
    evalKvVtc128 R vtc mu1 - evalKvVtc128 R vtc mu2 := by
  unfold evalKvVtc128
  rw [← sumMod_sub]
  apply sumMod_congr
  intro r _
  exact zsmulMod_sub (mu1 r) (mu2 r) (vtc r)

/-- Exact signed discrepancy on `(Key × Val)` induced by a KV map transition `A, B : Key → Option Val`:
    - Unchanged `A k = B k`: `0` on all `(k, v)` (`0` wire churn!)
    - `INSERT` (`A k = some vA, B k = none`): `+1` on `(k, vA)`
    - `DELETE` (`A k = none, B k = some vB`): `-1` on `(k, vB)`
    - `MUTATE` (`A k = some vA, B k = some vB, vA != vB`): `+1` on `(k, vA)` and `-1` on `(k, vB)`. -/
def kvMapIndicator {Key Val : Type} [DecidableEq Val] (M : Key → Option Val) (kv : Key × Val) : Int :=
  if M kv.1 = some kv.2 then 1 else 0

/-- Theorem 36 (`kv_vtc_commit_exact_or_collision`):
    1. Unchanged KV Cancellation: For every key-value pair `(k, v)` where `A k = B k`,
       `kvMapIndicator A (k, v) - kvMapIndicator B (k, v) = 0`.
    2. End-to-End `DualVtc128` Soundness (covering `(INSERT, DELETE, MUTATE)` KV maps and
       arbitrary signed `int32` multisets `muA, muB : Rec → Int`): whenever a candidate delta
       `candDelta : Rec → Int` clears the `DualVtc128` commit barrier
       `evalKvVtc128 R vtc muA - evalKvVtc128 R vtc muB - evalKvVtc128 R vtc candDelta = 0#128`,
       EITHER `candDelta r = muA r - muB r` identically for every `r ∈ R`, OR there exists
       `r ∈ R` with non-zero residual discrepancy `(muA r - muB r) - candDelta r != 0` whose
       128-bit wrapping commitment sum collides with `0#128` modulo `2^128`. -/
theorem kv_vtc_commit_exact_or_collision {Key Val Rec : Type} [DecidableEq Val] :
    (∀ (A B : Key → Option Val) (k : Key) (v : Val),
      A k = B k → kvMapIndicator A (k, v) - kvMapIndicator B (k, v) = 0) ∧
    (∀ (R : List Rec) (vtc : Rec → BitVec 128) (muA muB candDelta : Rec → Int),
      (evalKvVtc128 R vtc muA - evalKvVtc128 R vtc muB) - evalKvVtc128 R vtc candDelta = 0#128 →
      ((∀ r ∈ R, candDelta r = muA r - muB r) ∨
       ((∃ r ∈ R, (muA r - muB r) - candDelta r ≠ 0) ∧
        evalKvVtc128 R vtc (fun r => (muA r - muB r) - candDelta r) = 0#128))) := by
  refine ⟨?_, ?_⟩
  · intro A B k v hEq
    simp [kvMapIndicator, hEq]
  · intro R vtc muA muB candDelta hbar
    have hres : evalKvVtc128 R vtc (fun r => (muA r - muB r) - candDelta r) = 0#128 := by
      rw [evalKvVtc128_sub, evalKvVtc128_sub]
      exact hbar
    by_cases hall : ∀ r ∈ R, candDelta r = muA r - muB r
    · exact Or.inl hall
    · right
      refine ⟨?_, hres⟩
      clear hbar hres
      induction R with
      | nil =>
        exfalso
        apply hall
        intro r hr; cases hr
      | cons y ys ih =>
        by_cases hy : candDelta y = muA y - muB y
        · have hnot_ys : ¬(∀ r ∈ ys, candDelta r = muA r - muB r) := by
            intro hys
            apply hall
            intro r hr
            rcases List.mem_cons.mp hr with rfl | hmem
            · exact hy
            · exact hys r hmem
          rcases ih hnot_ys with ⟨w, hw_mem, hw_ne⟩
          exact ⟨w, List.Mem.tail y hw_mem, hw_ne⟩
        · refine ⟨y, List.Mem.head ys, ?_⟩
          omega

end OcelotBounds
