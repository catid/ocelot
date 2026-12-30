/-
  OcelotBounds/PinSketch.lean
  Machine-checked Packet-0 `PinSketch` (`GF(2^64)` `0x1B`) formal verification:
    1. `pinsketch_odd_sum_cancel_and_even_square`: Symmetric-difference cancellation
       `S_k(A) ^^^ S_k(B) = S_k(A Δ B)` (in particular odd syndromes `S_{2j+1}`) and
       characteristic-2 Frobenius doubling `S_{2k}(Δ) = S_k(Δ)^2`.
    2. `pinsketch_bch_key_equation` & `pinsketch_distinct_roots_unique`: Exact reciprocal
       locator `Λ_R(Z) = \prod_{x \in R} (1 ^^^ x Z)` root characterization (`Λ_R(z^{-1}) = 0 <-> z \in R`),
       distinct-root uniqueness, and Newton/BCH syndrome recurrence
       `\sum_{j=0}^{d} Λ_j S_{s + 1 + d - j}(R) = 0` for all `s >= 0`.
    3. `pinsketch_zero_key_and_cell0_crosscheck`: `key == 0` invisibility to all positive power
       sums `S_{k+1}` and deterministic recovery of `D(0)` via `cell[0].count` cross-check.
-/

import OcelotBounds.Peeling
import OcelotBounds.BchPairCell

namespace OcelotBounds

/-- Field exponentiation `x^k` in `GF(2^64)` (`0x1B`). -/
def gf64Pow (x : BitVec 64) : Nat → BitVec 64
  | 0 => 1#64
  | k + 1 => gf64Mul x (gf64Pow x k)

theorem gf64Pow_zero_succ (k : Nat) : gf64Pow 0#64 (k + 1) = 0#64 := by
  simp [gf64Pow, gf64Mul_zero_left]

theorem gf64Pow_add (x : BitVec 64) (a b : Nat) :
    gf64Pow x (a + b) = gf64Mul (gf64Pow x a) (gf64Pow x b) := by
  induction a with
  | zero =>
    simp [gf64Pow, gf64Mul_one_left]
  | succ m ih =>
    have hadd : (m + 1) + b = (m + b) + 1 := by omega
    rw [hadd]
    simp only [gf64Pow, ih, gf64Mul_assoc]

theorem gf64Pow_double (x : BitVec 64) (k : Nat) :
    gf64Pow x (2 * k) = gf64Sq (gf64Pow x k) := by
  have h2k : 2 * k = k + k := by omega
  rw [h2k, gf64Pow_add, ← gf64Sq_eq_mul_self]

/-- Power-sum syndrome `S_k(S) = \bigoplus_{x \in U, S x} x^k` in `GF(2^64)` (`0x1B`). -/
def powerSum (U : List (BitVec 64)) (S : BitVec 64 → Bool) (k : Nat) : BitVec 64 :=
  sumXor (fun x => if S x then gf64Pow x k else 0#64) U

def symDiffPred (A B : BitVec 64 → Bool) (x : BitVec 64) : Bool :=
  A x != B x

/-- Theorem 1 (`pinsketch_odd_sum_cancel_and_even_square`):
    1. `S_k(A) ^^^ S_k(B) = S_k(A Δ B)` for all `k` (including all odd BCH indices `2*j + 1`).
    2. `S_{2k}(A Δ B) = (S_k(A Δ B))^2` in `GF(2^64)` (`0x1B`). -/
theorem pinsketch_odd_sum_cancel_and_even_square
    (U : List (BitVec 64)) (A B : BitVec 64 → Bool) (k : Nat) :
    (powerSum U A k ^^^ powerSum U B k = powerSum U (symDiffPred A B) k) ∧
    (powerSum U (symDiffPred A B) (2 * k) = gf64Sq (powerSum U (symDiffPred A B) k)) := by
  constructor
  · unfold powerSum
    rw [← sumXor_xor]
    apply sumXor_congr
    intro x _
    unfold symDiffPred
    cases A x <;> cases B x <;> simp
  · unfold powerSum
    induction U with
    | nil =>
      simp [sumXor, gf64Sq_zero]
    | cons x xs ih =>
      simp only [sumXor]
      rw [gf64Sq_xor, ← ih]
      cases symDiffPred A B x
      · simp [gf64Sq_zero]
      · simp [gf64Pow_double]

/-! ### 2. Polynomial Locator Algebra & Newton/BCH Key Recurrence over `GF(2^64)` (`0x1B`) -/

/-- Horner polynomial evaluation `p(z) = c_0 ^^^ z * (c_1 ^^^ z * ...)`. -/
def polyEval : List (BitVec 64) → BitVec 64 → BitVec 64
  | [], _ => 0#64
  | c :: cs, z => c ^^^ gf64Mul z (polyEval cs z)

def polyAdd : List (BitVec 64) → List (BitVec 64) → List (BitVec 64)
  | [], q => q
  | p, [] => p
  | a :: as, b :: bs => (a ^^^ b) :: polyAdd as bs

/-- Multiply polynomial `p(Z)` by linear reciprocal factor `(1 ^^^ x * Z)`. -/
def mulRecipFactor (x : BitVec 64) (p : List (BitVec 64)) : List (BitVec 64) :=
  polyAdd p (0#64 :: p.map (fun c => gf64Mul x c))

/-- Reciprocal BCH error-locator polynomial `Λ_R(Z) = \prod_{x \in R} (1 ^^^ x * Z)`. -/
def recipLocator : List (BitVec 64) → List (BitVec 64)
  | [] => [1#64]
  | x :: xs => mulRecipFactor x (recipLocator xs)

private theorem polyEval_add (p q : List (BitVec 64)) (z : BitVec 64) :
    polyEval (polyAdd p q) z = polyEval p z ^^^ polyEval q z := by
  induction p generalizing q with
  | nil => simp [polyAdd, polyEval]
  | cons a as ih =>
    cases q with
    | nil => simp [polyAdd, polyEval]
    | cons b bs =>
      simp only [polyAdd, polyEval, ih, gf64Mul_xor_right]
      exact bv_xor_xor_comm _ _ _ _

private theorem polyEval_scale (x : BitVec 64) (p : List (BitVec 64)) (z : BitVec 64) :
    polyEval (p.map (fun c => gf64Mul x c)) z = gf64Mul x (polyEval p z) := by
  induction p with
  | nil => simp [polyEval, gf64Mul_zero_right]
  | cons c cs ih =>
    simp only [List.map, polyEval, ih, gf64Mul_xor_right]
    rw [← gf64Mul_assoc z x _, gf64Mul_comm z x, gf64Mul_assoc x z _]

private theorem polyEval_mulRecipFactor (x : BitVec 64) (p : List (BitVec 64)) (z : BitVec 64) :
    polyEval (mulRecipFactor x p) z = gf64Mul (1#64 ^^^ gf64Mul x z) (polyEval p z) := by
  unfold mulRecipFactor
  rw [polyEval_add, polyEval, BitVec.zero_xor, polyEval_scale,
      gf64Mul_xor_left, gf64Mul_one_left]
  rw [← gf64Mul_assoc z x _, gf64Mul_comm z x, gf64Mul_assoc]

/-- Theorem 2a (`pinsketch_distinct_roots_unique`):
    For any list `roots` of nonzero `GF(2^64)` elements and any `z != 0`:
      1. `polyEval (recipLocator roots) (gf64Inv z) = 0 <-> z \in roots`,
      2. Consequently, any two nonzero sets with equal locator polynomials have identical elements. -/
theorem pinsketch_distinct_roots_unique
    (roots : List (BitVec 64))
    (h_nz : ∀ r ∈ roots, r ≠ 0#64)
    (z : BitVec 64) (hz : z ≠ 0#64) :
    polyEval (recipLocator roots) (gf64Inv z) = 0#64 ↔ z ∈ roots := by
  induction roots with
  | nil =>
    simp only [recipLocator, polyEval, gf64Mul_zero_right, BitVec.xor_zero]
    constructor
    · intro h10; exact False.elim ((by decide : (1#64 : BitVec 64) ≠ 0#64) h10)
    · intro hmem; cases hmem
  | cons r rs ih =>
    simp only [recipLocator, polyEval_mulRecipFactor, gf64Mul_eq_zero_iff, List.mem_cons]
    have ih_rs := ih (fun y hy => h_nz y (List.Mem.tail r hy))
    rw [ih_rs]
    have hfactor : (1#64 ^^^ gf64Mul r (gf64Inv z) = 0#64) ↔ (z = r) := by
      constructor
      · intro hzero
        have h1 : gf64Mul r (gf64Inv z) = 1#64 := by
          by_cases heq : 1#64 = gf64Mul r (gf64Inv z)
          · exact heq.symm
          · exact False.elim (((bv_xor_ne_zero_iff 1#64 _).mpr heq) hzero)
        calc
          z = gf64Mul 1#64 z := (gf64Mul_one_left z).symm
          _ = gf64Mul (gf64Mul r (gf64Inv z)) z := by rw [h1]
          _ = gf64Mul r (gf64Mul (gf64Inv z) z) := gf64Mul_assoc _ _ _
          _ = gf64Mul r (gf64Mul z (gf64Inv z)) := by rw [gf64Mul_comm (gf64Inv z) z]
          _ = gf64Mul r 1#64 := by rw [gf64_0x1b_field_mul_inv z hz]
          _ = r := gf64Mul_one_right r
      · intro hzr
        subst hzr
        rw [gf64_0x1b_field_mul_inv z hz, BitVec.xor_self]
    rw [hfactor]

/-- Reversed-exponent evaluation `\sum_{j=0}^{m-1} p_j x^{s + (m - 1 - j)}`. -/
def evalRevPoly : List (BitVec 64) → BitVec 64 → Nat → BitVec 64
  | [], _, _ => 0#64
  | c :: cs, x, s => gf64Mul c (gf64Pow x (s + cs.length)) ^^^ evalRevPoly cs x s

def listPowerSum (roots : List (BitVec 64)) (k : Nat) : BitVec 64 :=
  sumXor (fun x => gf64Pow x k) roots

/-- BCH syndrome recurrence dot-product `\sum_{j=0}^{m-1} Λ_j S_{s + (m - 1 - j)}(roots)`. -/
def bchSyndromeDot : List (BitVec 64) → List (BitVec 64) → Nat → BitVec 64
  | [], _, _ => 0#64
  | c :: cs, roots, s => gf64Mul c (listPowerSum roots (s + cs.length)) ^^^ bchSyndromeDot cs roots s

private theorem gf64Mul_sumXor {Key : Type} (c : BitVec 64) (f : Key → BitVec 64) (U : List Key) :
    gf64Mul c (sumXor f U) = sumXor (fun x => gf64Mul c (f x)) U := by
  induction U with
  | nil => simp [sumXor, gf64Mul_zero_right]
  | cons x xs ih =>
    simp only [sumXor, gf64Mul_xor_right, ih]

private theorem bchSyndromeDot_eq_sumXor (p : List (BitVec 64)) (roots : List (BitVec 64)) (s : Nat) :
    bchSyndromeDot p roots s = sumXor (fun x => evalRevPoly p x s) roots := by
  induction p with
  | nil =>
    simp only [bchSyndromeDot, evalRevPoly]
    exact (sumXor_zero roots _ (fun _ _ => rfl)).symm
  | cons c cs ih =>
    simp only [bchSyndromeDot, evalRevPoly, listPowerSum, ih, gf64Mul_sumXor, ← sumXor_xor]

private theorem evalRevPoly_eq_polyEval (p : List (BitVec 64)) (x : BitVec 64) (hx : x ≠ 0#64) (s : Nat) :
    evalRevPoly p x (s + 1) = gf64Mul (gf64Pow x (s + p.length)) (polyEval p (gf64Inv x)) := by
  induction p with
  | nil =>
    simp [evalRevPoly, polyEval, gf64Mul_zero_right]
  | cons c cs ih =>
    simp only [evalRevPoly, polyEval, List.length_cons, gf64Mul_xor_right]
    have hexp1 : (s + 1) + cs.length = s + (cs.length + 1) := by omega
    have hexp2 : s + (cs.length + 1) = 1 + (s + cs.length) := by omega
    rw [hexp1, gf64Mul_comm (gf64Pow x _) c]
    congr 1
    have hpow1 : gf64Pow x 1 = x := by simp [gf64Pow, gf64Mul_one_right]
    rw [ih, hexp2, gf64Pow_add x 1 (s + cs.length), hpow1]
    have hx_inv : gf64Mul x (gf64Inv x) = 1#64 := gf64_0x1b_field_mul_inv x hx
    calc
      gf64Mul (gf64Pow x (s + cs.length)) (polyEval cs (gf64Inv x))
          = gf64Mul (gf64Mul 1#64 (gf64Pow x (s + cs.length))) (polyEval cs (gf64Inv x)) := by
              rw [gf64Mul_one_left]
      _ = gf64Mul (gf64Mul (gf64Mul x (gf64Inv x)) (gf64Pow x (s + cs.length))) (polyEval cs (gf64Inv x)) := by
              rw [hx_inv]
      _ = gf64Mul (gf64Mul x (gf64Pow x (s + cs.length))) (gf64Mul (gf64Inv x) (polyEval cs (gf64Inv x))) := by
              rw [gf64Mul_assoc x (gf64Inv x) _, gf64Mul_comm (gf64Inv x) (gf64Pow x _),
                  ← gf64Mul_assoc x (gf64Pow x _) (gf64Inv x),
                  gf64Mul_assoc (gf64Mul x _) (gf64Inv x) _]

/-- Theorem 2b (`pinsketch_bch_key_equation`):
    Newton/BCH syndrome key equation: for any list `roots` of nonzero `GF(2^64)` elements and
    every shift `s >= 0`, the locator polynomial `Λ = recipLocator roots` annihilates the
    syndrome sequence (`bchSyndromeDot Λ roots (s + 1) = 0`). -/
theorem pinsketch_bch_key_equation
    (roots : List (BitVec 64))
    (h_nz : ∀ r ∈ roots, r ≠ 0#64)
    (s : Nat) :
    bchSyndromeDot (recipLocator roots) roots (s + 1) = 0#64 := by
  rw [bchSyndromeDot_eq_sumXor]
  apply sumXor_zero
  intro x hx
  have hx_nz : x ≠ 0#64 := h_nz x hx
  rw [evalRevPoly_eq_polyEval (recipLocator roots) x hx_nz s]
  have hroot : polyEval (recipLocator roots) (gf64Inv x) = 0#64 :=
    (pinsketch_distinct_roots_unique roots h_nz x hx_nz).mpr hx
  rw [hroot, gf64Mul_zero_right]

/-- Modular `cnt8` (`Z / 256 Z`) injectivity on `{ -1, 0, +1 }`: even on 8-bit packed-count wire
    profiles (`PAIR3_21B`, `PAIR3_20B`, `SINGLETON_13B`), `BitVec.ofInt 8 d0` uniquely identifies
    `d0 ∈ {-1, 0, 1}` once nonzero difference signs are accounted for. -/
theorem cnt8_signed_unit_injective (a b : Int)
    (ha : a = -1 ∨ a = 0 ∨ a = 1)
    (hb : b = -1 ∨ b = 0 ∨ b = 1)
    (heq : BitVec.ofInt 8 a = BitVec.ofInt 8 b) :
    a = b := by
  rcases ha with rfl | rfl | rfl <;> rcases hb with rfl | rfl | rfl <;>
    first | rfl | (exfalso; revert heq; decide)

/-- Theorem 3 (`pinsketch_zero_key_and_cell0_crosscheck`):
    1. `key == 0` is invisible to all positive power sums `S_{k+1}` (`0^{k+1} = 0`).
    2. Given exact nonzero difference multiplicities `C_nz` (`C_nz 0 = 0`, `C_nz x = D x` for `x != 0`),
       subtracting `sumInt C_nz U` from `cell[0].count = sumInt D U` recovers `D 0` (and by
       `cnt8_signed_unit_injective`, `D 0 ∈ {-1, 0, +1}` is likewise uniquely determined mod `256`). -/
theorem pinsketch_zero_key_and_cell0_crosscheck
    (U : List (BitVec 64)) (hU : UniqueKeys U) (h0 : 0#64 ∈ U)
    (D1 D2 : BitVec 64 → Bool) (h_agree_nz : ∀ x, x ≠ 0#64 → D1 x = D2 x)
    (k : Nat)
    (D C_nz : BitVec 64 → Int) (hC0 : C_nz 0#64 = 0)
    (hC_nz : ∀ x ∈ U, x ≠ 0#64 → C_nz x = D x) :
    powerSum U D1 (k + 1) = powerSum U D2 (k + 1) ∧
    sumInt D U - sumInt C_nz U = D 0#64 := by
  constructor
  · unfold powerSum
    apply sumXor_congr
    intro x _
    by_cases hx0 : x = 0#64
    · subst hx0
      rw [gf64Pow_zero_succ]
      cases D1 0#64 <;> cases D2 0#64 <;> rfl
    · rw [h_agree_nz x hx0]
  · rw [← sumInt_sub]
    have hpt : sumInt (fun x => if x = 0#64 then D 0#64 else 0) U = D 0#64 := by
      -- Reuse Peeling's unique-element sum via induction on hU
      clear h_agree_nz hC_nz
      induction hU with
      | nil => cases h0
      | @cons x xs hnotmem _htail ih =>
        simp only [sumInt]
        by_cases hx : x = 0#64
        · subst hx
          simp only [ite_true]
          rw [sumInt_zero xs _ (fun y hy => by
                have hy0 : y ≠ 0#64 := fun heq => hnotmem (by rw [← heq]; exact hy)
                simp [hy0])]
          omega
        · simp only [hx, ite_false]
          rcases List.mem_cons.mp h0 with rfl | hmem_xs
          · exact False.elim (hx rfl)
          · rw [ih hmem_xs]
            omega
    rw [← hpt]
    apply sumInt_congr
    intro x hx
    by_cases hx0 : x = 0#64
    · subst hx0
      simp [hC0]
    · simp [hx0, hC_nz x hx hx0]

end OcelotBounds
