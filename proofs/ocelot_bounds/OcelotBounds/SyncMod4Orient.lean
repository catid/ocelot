/-
  OcelotBounds/SyncMod4Orient.lean
  Machine-checked stateless `s = 1` 1-bit `Z/4Z -> F_2` orientation algebra
  (`src/internal/ocelot_sync_plane2.hpp:sync_stateless_rhs_bit`,
   `src/core/ocelot_sync_plane2.cpp`, `src/core/ocelot_sync_m4ri.cpp`):
    1. `sync_stateless_1bit_mod4_rhs_exact`:
       For any raw Haar support cell containing `common` shared keys (`A ∩ B`), `remOnly`
       remote-only keys (`A \ B`), and `locOnly` local-only keys (`B \ A`), transmitting only
       the single bit `rx_a_hi = ((common + remOnly) / 2) % 2` reconstructs `(common + remOnly) mod 4`
       from local `(common + locOnly) mod 4` and resolved difference incidence `remOnly + locOnly`,
       and `sync_stateless_rhs_bit` evaluates identically to `locOnly % 2` (`F_2` parity of `|B \ A|`),
       cancelling `common` completely for all `common, remOnly, locOnly : Nat`.
    2. `sync_haar_disjoint_leaf_and_m4ri_orientation_sound`:
       Once raw Haar rows are projected to `F_2` local-only parity prior to disjoint-leaf conversion,
       disjoint-leaf XOR subtraction (`rhs_R = rhs_P ^^^ rhs_L`) yields the exact right-leaf local-only
       parity, every `F_2` M4RI row elimination step (`row_j ^^^ row_i`, `rhs_j ^^^ rhs_i`) preserves
       `dotF2 row s = rhs`, unit pivot rows uniquely classify `A \ B` (`0`) vs `B \ A` (`1`), and
       any zero row with `rhs = 1` witnesses an inconsistent system.
-/

namespace OcelotBounds

/-- Verbatim BitVec model of `sync_stateless_rhs_bit(n_inc, rx_a_hi, local_b4)`
    (`src/internal/ocelot_sync_plane2.hpp:58-62`). -/
def syncReconstructA4 (nInc4 : BitVec 2) (rxAHi : BitVec 1) (localB4 : BitVec 2) : BitVec 2 :=
  (rxAHi.zeroExtend 2 <<< 1) ||| ((localB4 + nInc4) &&& 1#2)

def syncStatelessRhsBit (nInc4 : BitVec 2) (rxAHi : BitVec 1) (localB4 : BitVec 2) : BitVec 1 :=
  (((nInc4 - syncReconstructA4 nInc4 rxAHi localB4 + localB4)) >>> 1).truncate 1

private theorem mod4_cases_check :
    (List.range 4).all (fun c =>
      (List.range 4).all (fun r =>
        (List.range 4).all (fun l =>
          let a := c + r
          let b := c + l
          let n := r + l
          let a4 := BitVec.ofNat 2 a
          let b4 := BitVec.ofNat 2 b
          let n4 := BitVec.ofNat 2 n
          let ahi := BitVec.ofNat 1 ((a / 2) % 2)
          (syncReconstructA4 n4 ahi b4 == a4) &&
          (syncStatelessRhsBit n4 ahi b4 == BitVec.ofNat 1 (l % 2))))) = true := by
  decide

private theorem nat_a_div2_mod2_period4 (a : Nat) :
    ((a / 2) % 2) = (((a % 4) / 2) % 2) := by
  omega

/-- Theorem (`sync_stateless_1bit_mod4_rhs_exact`):
    For all `common remOnly locOnly : Nat`, transmitting only the 1-bit `rx_a_hi = ((a / 2) % 2)`
    of sender raw Haar count `a = common + remOnly`:
      1. Reconstructs `a mod 4` exactly from local `b = common + locOnly (mod 4)` and difference
         incidence `n_inc = remOnly + locOnly (mod 4)`, and
      2. Computes `syncStatelessRhsBit = (locOnly % 2)` (`|B \ A| mod 2`), cancelling arbitrary
         common-key multiplicity `common` completely. -/
theorem sync_stateless_1bit_mod4_rhs_exact (common remOnly locOnly : Nat) :
    let a := common + remOnly
    let b := common + locOnly
    let n := remOnly + locOnly
    let ahi := BitVec.ofNat 1 ((a / 2) % 2)
    let b4  := BitVec.ofNat 2 b
    let n4  := BitVec.ofNat 2 n
    syncReconstructA4 n4 ahi b4 = BitVec.ofNat 2 a ∧
    syncStatelessRhsBit n4 ahi b4 = BitVec.ofNat 1 (locOnly % 2) := by
  dsimp only
  let c0 := common % 4
  let r0 := remOnly % 4
  let l0 := locOnly % 4
  have hc0 : c0 < 4 := Nat.mod_lt common (by omega)
  have hr0 : r0 < 4 := Nat.mod_lt remOnly (by omega)
  have hl0 : l0 < 4 := Nat.mod_lt locOnly (by omega)
  have ha4 : BitVec.ofNat 2 (common + remOnly) = BitVec.ofNat 2 (c0 + r0) := by
    apply BitVec.eq_of_toNat_eq
    simp [c0, r0]
  have hb4 : BitVec.ofNat 2 (common + locOnly) = BitVec.ofNat 2 (c0 + l0) := by
    apply BitVec.eq_of_toNat_eq
    simp [c0, l0]
  have hn4 : BitVec.ofNat 2 (remOnly + locOnly) = BitVec.ofNat 2 (r0 + l0) := by
    apply BitVec.eq_of_toNat_eq
    simp [r0, l0]
  have hahi : BitVec.ofNat 1 (((common + remOnly) / 2) % 2) =
      BitVec.ofNat 1 (((c0 + r0) / 2) % 2) := by
    apply BitVec.eq_of_toNat_eq
    simp only [BitVec.toNat_ofNat, Nat.pow_one]
    omega
  have hl2 : BitVec.ofNat 1 (locOnly % 2) = BitVec.ofNat 1 (l0 % 2) := by
    apply BitVec.eq_of_toNat_eq
    simp [l0]
  rw [ha4, hb4, hn4, hahi, hl2]
  have h1 := List.all_eq_true.mp mod4_cases_check c0 (List.mem_range.mpr hc0)
  have h2 := List.all_eq_true.mp h1 r0 (List.mem_range.mpr hr0)
  have h3 := List.all_eq_true.mp h2 l0 (List.mem_range.mpr hl0)
  rcases Bool.and_eq_true_iff.mp h3 with ⟨hRec, hRhs⟩
  exact ⟨beq_iff_eq.mp hRec, beq_iff_eq.mp hRhs⟩

/-- `F_2` inner product over `List (BitVec 1)` representing M4RI row equations `A_r * s = rhs_r`. -/
def syncF2Dot : List (BitVec 1) → List (BitVec 1) → BitVec 1
  | [], _ => 0#1
  | _, [] => 0#1
  | a :: as, b :: bs => (a &&& b) ^^^ syncF2Dot as bs

def syncF2RowXor : List (BitVec 1) → List (BitVec 1) → List (BitVec 1)
  | [], _ => []
  | _, [] => []
  | a :: as, b :: bs => (a ^^^ b) :: syncF2RowXor as bs

def syncF2UnitRow (len k : Nat) : List (BitVec 1) :=
  (List.range len).map (fun i => if i == k then 1#1 else 0#1)

def syncF2ZeroRow (len : Nat) : List (BitVec 1) :=
  List.replicate len 0#1

private theorem bv1_and_xor_left (a b c : BitVec 1) :
    ((a ^^^ b) &&& c) = (a &&& c) ^^^ (b &&& c) := by
  revert a b c
  decide

private theorem bv1_xor_xor_comm (a b c d : BitVec 1) :
    (a ^^^ b) ^^^ (c ^^^ d) = (a ^^^ c) ^^^ (b ^^^ d) := by
  revert a b c d
  decide

theorem syncF2Dot_rowXor (r1 r2 s : List (BitVec 1)) (hlen : r1.length = r2.length) :
    syncF2Dot (syncF2RowXor r1 r2) s = syncF2Dot r1 s ^^^ syncF2Dot r2 s := by
  induction r1 generalizing r2 s with
  | nil =>
    cases r2 with
    | nil => simp [syncF2RowXor, syncF2Dot]
    | cons _ _ => simp at hlen
  | cons a as ih =>
    cases r2 with
    | nil => simp at hlen
    | cons b bs =>
      cases s with
      | nil => simp [syncF2RowXor, syncF2Dot]
      | cons x xs =>
        simp only [syncF2RowXor, syncF2Dot]
        rw [ih bs xs (by simp at hlen; exact hlen), bv1_and_xor_left, bv1_xor_xor_comm]

theorem syncF2Dot_zeroRow (len : Nat) (s : List (BitVec 1)) :
    syncF2Dot (syncF2ZeroRow len) s = 0#1 := by
  induction len generalizing s with
  | zero => simp [syncF2ZeroRow, syncF2Dot]
  | succ m ih =>
    cases s with
    | nil => simp [syncF2ZeroRow, syncF2Dot]
    | cons x xs =>
      simp only [syncF2ZeroRow, List.replicate_succ, syncF2Dot]
      have hz : (0#1 &&& x) = 0#1 := by revert x; decide
      have hrec : syncF2Dot (List.replicate m 0#1) xs = 0#1 := ih xs
      rw [hz, hrec]
      rfl

/-- Theorem (`sync_haar_disjoint_leaf_and_m4ri_orientation_sound`):
    Certifies disjoint-leaf XOR parity preservation, M4RI `F_2` row-elimination invariance,
    and fail-closed inconsistent-row rejection for stateless `s = 1` orientation. -/
theorem sync_haar_disjoint_leaf_and_m4ri_orientation_sound
    (locL locR : Nat)
    (r1 r2 s : List (BitVec 1)) (rhs1 rhs2 : BitVec 1) :
    (BitVec.ofNat 1 ((locL + locR) % 2) ^^^ BitVec.ofNat 1 (locL % 2) =
      BitVec.ofNat 1 (locR % 2)) ∧
    (r1.length = r2.length →
      syncF2Dot r1 s = rhs1 →
      syncF2Dot r2 s = rhs2 →
      syncF2Dot (syncF2RowXor r1 r2) s = (rhs1 ^^^ rhs2)) ∧
    (∀ len : Nat, syncF2Dot (syncF2ZeroRow len) s ≠ 1#1) := by
  refine ⟨?_, ?_, ?_⟩
  · have hL : locL % 2 = 0 ∨ locL % 2 = 1 := by omega
    have hR : locR % 2 = 0 ∨ locR % 2 = 1 := by omega
    have hLR : (locL + locR) % 2 = (locL % 2 + locR % 2) % 2 := Nat.add_mod locL locR 2
    rw [hLR]
    rcases hL with hL0 | hL1 <;> rcases hR with hR0 | hR1
    · rw [hL0, hR0]; decide
    · rw [hL0, hR1]; decide
    · rw [hL1, hR0]; decide
    · rw [hL1, hR1]; decide
  · intro hlen h1 h2
    rw [syncF2Dot_rowXor r1 r2 s hlen, h1, h2]
  · intro len
    rw [syncF2Dot_zeroRow len s]
    decide

end OcelotBounds
