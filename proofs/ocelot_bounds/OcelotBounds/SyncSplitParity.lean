/-
  OcelotBounds/SyncSplitParity.lean
  Machine-checked Plane-1 Haar binary-tree split conservation, 49-bit `s1_t` packing,
  and explicit zero-locator parity disambiguation (`src/core/ocelot_sync_plane1.cpp`).
-/
import OcelotBounds.Gf64Poly0x1B

namespace OcelotBounds

/-- Plane-1 Haar tree node tuple `(s1, parity, s3, s5, chk3)`. -/
structure SyncP1Node where
  s1   : BitVec 48
  par  : BitVec 1
  s3   : BitVec 48
  s5   : BitVec 48
  chk3 : BitVec 8
  deriving DecidableEq, Repr

def syncP1Xor (a b : SyncP1Node) : SyncP1Node :=
  { s1   := a.s1 ^^^ b.s1
    par  := a.par ^^^ b.par
    s3   := a.s3 ^^^ b.s3
    s5   := a.s5 ^^^ b.s5
    chk3 := a.chk3 ^^^ b.chk3 }

/-- Production 64-bit packed `(s1 <<< 1) ||| par` word (`SyncP1Leaf::s1_t` in `ocelot_sync_internal.hpp`). -/
def syncPackS1T (s1 : BitVec 48) (par : BitVec 1) : BitVec 64 :=
  (s1.zeroExtend 64 <<< 1) ||| par.zeroExtend 64

def syncUnpackS1 (w : BitVec 64) : BitVec 48 :=
  (w >>> 1).truncate 48

def syncUnpackPar (w : BitVec 64) : BitVec 1 :=
  w.truncate 1

private theorem bv_xor_cancel_left48 (a b : BitVec 48) : (a ^^^ b) ^^^ a = b := by
  rw [BitVec.xor_comm a b, BitVec.xor_assoc, BitVec.xor_self, BitVec.xor_zero]

private theorem bv_xor_cancel_left1 (a b : BitVec 1) : (a ^^^ b) ^^^ a = b := by
  rw [BitVec.xor_comm a b, BitVec.xor_assoc, BitVec.xor_self, BitVec.xor_zero]

private theorem bv_xor_cancel_left8 (a b : BitVec 8) : (a ^^^ b) ^^^ a = b := by
  rw [BitVec.xor_comm a b, BitVec.xor_assoc, BitVec.xor_self, BitVec.xor_zero]

private theorem bv1_getLsbD_ge1 (par : BitVec 1) (i : Nat) (hgt : ¬(i < 1)) :
    par.getLsbD i = false := by
  have hlt : par.toNat < 2 ^ 1 := par.isLt
  have hpow : 2 ^ 1 ≤ 2 ^ i := Nat.pow_le_pow_right (by omega) (by omega)
  exact Nat.testBit_lt_two_pow (Nat.lt_of_lt_of_le hlt hpow)

private theorem syncPackS1T_eq_xor (s1 : BitVec 48) (par : BitVec 1) :
    syncPackS1T s1 par = (s1.zeroExtend 64 <<< 1) ^^^ par.zeroExtend 64 := by
  unfold syncPackS1T
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  by_cases hi0 : i = 0
  · subst hi0
    simp
  · have hgt : ¬(i < 1) := by omega
    simp [hi, hgt, bv1_getLsbD_ge1 par i hgt]

/-- Theorem (`sync_haar_split_right_child_conservation`):
    1. Whenever `parent = syncP1Xor left right`, subtracting the transmitted `left` child recovers
       `right = syncP1Xor parent left` exactly with zero transmitted right-child bits, and
       `syncP1Xor left (syncP1Xor parent left) = parent`.
    2. Packing `(s1, par)` into 64-bit `s1_t` is an injective `F_2`-linear homomorphism:
       `syncPackS1T s1L pL ^^^ syncPackS1T s1R pR = syncPackS1T (s1L ^^^ s1R) (pL ^^^ pR)`
       with exact projections `syncUnpackS1` and `syncUnpackPar`. -/
theorem sync_haar_split_right_child_conservation
    (left right : SyncP1Node)
    (s1L s1R : BitVec 48) (pL pR : BitVec 1) :
    syncP1Xor (syncP1Xor left right) left = right ∧
    syncP1Xor left (syncP1Xor (syncP1Xor left right) left) = syncP1Xor left right ∧
    (syncPackS1T s1L pL ^^^ syncPackS1T s1R pR = syncPackS1T (s1L ^^^ s1R) (pL ^^^ pR)) ∧
    syncUnpackS1 (syncPackS1T s1L pL) = s1L ∧
    syncUnpackPar (syncPackS1T s1L pL) = pL := by
  have hrec : syncP1Xor (syncP1Xor left right) left = right := by
    cases left; cases right
    simp [syncP1Xor, bv_xor_cancel_left48, bv_xor_cancel_left1, bv_xor_cancel_left8]
  have hpack_xor : ∀ a b : BitVec 48, ∀ pa pb : BitVec 1,
      syncPackS1T a pa ^^^ syncPackS1T b pb = syncPackS1T (a ^^^ b) (pa ^^^ pb) := by
    intro a b pa pb
    rw [syncPackS1T_eq_xor a pa, syncPackS1T_eq_xor b pb, syncPackS1T_eq_xor (a ^^^ b) (pa ^^^ pb)]
    rw [bv_zeroExtend_xor, bv_shiftLeft_xor, bv_zeroExtend_xor, bv_xor_xor_comm]
  refine ⟨hrec, by rw [hrec], hpack_xor s1L s1R pL pR, ?_, ?_⟩
  · have hpar0 : syncUnpackS1 (syncPackS1T s1L pL) = syncUnpackS1 (syncPackS1T s1L 0#1) := by
      have hsplit : syncPackS1T s1L pL = syncPackS1T s1L 0#1 ^^^ syncPackS1T 0#48 pL := by
        rw [hpack_xor]; simp
      rw [hsplit]
      unfold syncUnpackS1
      rw [bv_ushiftRight_xor, bv_truncate_xor]
      have hz : ∀ p : BitVec 1, ((syncPackS1T 0#48 p) >>> 1).truncate 48 = 0#48 := by decide
      rw [hz pL, BitVec.xor_zero]
    rw [hpar0]
    refine f2_linear_eq_of_basis
      (fun x => syncUnpackS1 (syncPackS1T x 0#1))
      id
      (by decide) rfl
      (fun a b => by
        have hx : syncPackS1T (a ^^^ b) 0#1 = syncPackS1T a 0#1 ^^^ syncPackS1T b 0#1 := by
          rw [hpack_xor]; simp
        unfold syncUnpackS1; rw [hx, bv_ushiftRight_xor, bv_truncate_xor])
      (fun _ _ => rfl)
      ?_ s1L
    have hall : (List.range 48).all
        (fun i => syncUnpackS1 (syncPackS1T (bvBasis 48 i) 0#1) == bvBasis 48 i) = true := by
      decide
    intro i hi
    exact beq_iff_eq.mp (of_range_all hall i hi)
  · have hs10 : syncUnpackPar (syncPackS1T s1L pL) = syncUnpackPar (syncPackS1T 0#48 pL) := by
      have hsplit : syncPackS1T s1L pL = syncPackS1T s1L 0#1 ^^^ syncPackS1T 0#48 pL := by
        rw [hpack_xor]; simp
      rw [hsplit]
      unfold syncUnpackPar
      rw [bv_truncate_xor]
      have hz : (syncPackS1T s1L 0#1).truncate 1 = 0#1 := by
        refine f2_linear_eq_of_basis
          (fun x => (syncPackS1T x 0#1).truncate 1)
          (fun _ => 0#1)
          (by decide) rfl
          (fun a b => by
            have hx : syncPackS1T (a ^^^ b) 0#1 = syncPackS1T a 0#1 ^^^ syncPackS1T b 0#1 := by
              rw [hpack_xor]; simp
            rw [hx, bv_truncate_xor])
          (fun _ _ => by decide)
          ?_ s1L
        have hall : (List.range 48).all
            (fun i => (syncPackS1T (bvBasis 48 i) 0#1).truncate 1 == 0#1) = true := by
          decide
        intro i hi
        exact beq_iff_eq.mp (of_range_all hall i hi)
      rw [hz, BitVec.zero_xor]
    rw [hs10]
    have hp_id : ∀ p : BitVec 1, syncUnpackPar (syncPackS1T 0#48 p) = p := by decide
    exact hp_id pL

/-- Cell `(s1, par)` contribution of an optional zero locator (`hasZero`) XORed with a set of
    nonzero locators having aggregate `(s1Nz, parNz)`. -/
def syncZeroAugmentedS1 (hasZero : Bool) (s1Nz : BitVec 48) : BitVec 48 :=
  (if hasZero then 0#48 else 0#48) ^^^ s1Nz

def syncZeroAugmentedPar (hasZero : Bool) (parNz : BitVec 1) : BitVec 1 :=
  (if hasZero then 1#1 else 0#1) ^^^ parNz

/-- Theorem (`sync_zero_locator_parity_disambiguation`):
    Explicit 1-bit occupancy parity eliminates all zero-locator ambiguities over `GF(2^48)`:
      1. Empty cell `(0, 0)` != singleton `{0}` `(0, 1)`.
      2. For every `u != 0`, singleton `{u}` `(u, 1)` != zero-containing pair `{0, u}` `(u, 0)`.
      3. Adding/removing locator `0` leaves `s1` invariant and flips `par` by `1#1`, so
         `parTotal ^^^ parNz = 1#1 ↔ hasZero = true`. -/
theorem sync_zero_locator_parity_disambiguation
    (u s1Nz : BitVec 48) (parNz : BitVec 1) (hasZero : Bool) :
    ((0#48, 0#1) ≠ (0#48, 1#1)) ∧
    (u ≠ 0#48 → (u, 1#1) ≠ (0#48 ^^^ u, 1#1 ^^^ 1#1)) ∧
    syncZeroAugmentedS1 hasZero s1Nz = s1Nz ∧
    ((syncZeroAugmentedPar hasZero parNz ^^^ parNz == 1#1) = hasZero) := by
  refine ⟨by decide, ?_, ?_, ?_⟩
  · intro _hu hEq
    have hp : (1#1 : BitVec 1) = (1#1 ^^^ 1#1) := congrArg Prod.snd hEq
    revert hp
    decide
  · unfold syncZeroAugmentedS1
    cases hasZero <;> simp
  · unfold syncZeroAugmentedPar
    cases hasZero <;> (revert parNz; decide)

end OcelotBounds
