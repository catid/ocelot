/-
  OcelotBounds/SyncSplitParity.lean
  Machine-checked Plane-1 Haar binary-tree split conservation, (48 - h)-bit wire truncation,
  parent-derived child parity recovery, depth-dependent 3-bit / 1-bit SplitMix64 check projection,
  and explicit zero-locator parity disambiguation (`src/core/ocelot_sync_plane1.cpp`,
  `src/internal/ocelot_sync_wire.hpp`).
-/
import OcelotBounds.Gf64Poly0x1B

namespace OcelotBounds

/-- Production Plane-1 Haar tree node tuple: unshifted 48-bit `s1`, separate 1-bit `par`,
    48-bit `s3` and `s5`, and 3-bit SplitMix64 digest `chk3` (`ocelot_sync_plane1.hpp`). -/
structure SyncP1Node where
  s1   : BitVec 48
  par  : BitVec 1
  s3   : BitVec 48
  s5   : BitVec 48
  chk3 : BitVec 3
  deriving DecidableEq, Repr

def syncP1Xor (a b : SyncP1Node) : SyncP1Node :=
  { s1   := a.s1 ^^^ b.s1
    par  := a.par ^^^ b.par
    s3   := a.s3 ^^^ b.s3
    s5   := a.s5 ^^^ b.s5
    chk3 := a.chk3 ^^^ b.chk3 }

/-- Low `(48 - h)`-bit mask transmitted on the wire for the left child at split depth `h in 1..15`. -/
def syncSplitLowMask (h : Nat) : BitVec 48 :=
  (1#48 <<< (48 - h)) - 1#48

/-- Production depth-dependent SplitMix64 check-bit mask (`sync_split_chk_mask(h)` in
    `ocelot_sync_wire.hpp:44-52`): `3` bits (`0x7`) for child depths `1..3`, `1` bit (`0x1`) for `4..15`. -/
def syncSplitChkMask (h : Nat) : BitVec 3 :=
  if h ≤ 3 then 7#3 else 1#3

/-- Left-child high `h`-bit prefix `(pref_parent <<< 1) <<< (48 - h)` at split depth `h` (`bit (48 - h) = 0`). -/
def syncPrefixLeft (h : Nat) (pref : BitVec 48) : BitVec 48 :=
  (pref &&& ((1#48 <<< (h - 1)) - 1#48)) <<< (49 - h)

/-- Right-child high `h`-bit prefix `((pref_parent <<< 1) | 1) <<< (48 - h)` at split depth `h` (`bit (48 - h) = 1`). -/
def syncPrefixRight (h : Nat) (pref : BitVec 48) : BitVec 48 :=
  syncPrefixLeft h pref ^^^ (1#48 <<< (48 - h))

/-- Prefix-confinement invariant for a Plane-1 left child at depth `h`: every routed locator has high
    `h` bits equal to `syncPrefixLeft h pref`, so the accumulator's high `h` bits equal
    `if node.par == 1#1 then syncPrefixLeft h pref else 0#48` (noting `syncPrefixLeft h pref = 0#48`
    also yields `0#48` when `node.par == 0#1`). -/
def syncP1LeftPrefixInv (h : Nat) (pref : BitVec 48) (node : SyncP1Node) : Prop :=
  (node.s1 &&& ~~~(syncSplitLowMask h)) = (if node.par == 1#1 then syncPrefixLeft h pref else 0#48)

/-- Prefix-confinement invariant for a Plane-1 right child at depth `h`: every routed locator has high
    `h` bits equal to `syncPrefixRight h pref`, so the accumulator's high `h` bits equal
    `if node.par == 1#1 then syncPrefixRight h pref else 0#48`. -/
def syncP1RightPrefixInv (h : Nat) (pref : BitVec 48) (node : SyncP1Node) : Prop :=
  (node.s1 &&& ~~~(syncSplitLowMask h)) = (if node.par == 1#1 then syncPrefixRight h pref else 0#48)

/-- Wire payload of a Plane-1 Haar split (`48 - h` bits of `s1_L`, `96` bits of `(s3_L, s5_L)`,
    and `3` or `1` masked check bits `chk_L`, zero parity bits and zero right-child bits). -/
structure SyncP1WireSplit where
  s1Low   : BitVec 48
  s3Left  : BitVec 48
  s5Left  : BitVec 48
  chkLeft : BitVec 3
  deriving DecidableEq, Repr

def syncEncodeWireSplit (h : Nat) (left : SyncP1Node) : SyncP1WireSplit :=
  { s1Low   := left.s1 &&& syncSplitLowMask h
    s3Left  := left.s3
    s5Left  := left.s5
    chkLeft := left.chk3 &&& syncSplitChkMask h }

/-- Exact production Plane-1 split decoder (`ocelot_sync_plane1.cpp:509-539`):
      `p_R = (s1_P >> (48 - h)) & 1`, `p_L = p_P ^ p_R`,
      `s1_L = (s1_left_delta & low_mask) | (p_L ? pref_lc : 0)`, `s1_R = s1_P ^ s1_L`,
      `chk_L = chk_left_delta & cmask`, `chk_R = (chk_P & cmask) ^ chk_L`. -/
def syncDecodeWireSplit (h : Nat) (pref : BitVec 48)
    (parent : SyncP1Node) (wire : SyncP1WireSplit) : SyncP1Node × SyncP1Node :=
  let pR   : BitVec 1  := (parent.s1 >>> (48 - h)).truncate 1
  let pL   : BitVec 1  := parent.par ^^^ pR
  let s1L  : BitVec 48 := (wire.s1Low &&& syncSplitLowMask h) |||
                          (if pL == 1#1 then syncPrefixLeft h pref else 0#48)
  let s1R  : BitVec 48 := parent.s1 ^^^ s1L
  let chkM : BitVec 3  := syncSplitChkMask h
  let chkL : BitVec 3  := wire.chkLeft &&& chkM
  let chkR : BitVec 3  := (parent.chk3 &&& chkM) ^^^ chkL
  ( { s1 := s1L, par := pL, s3 := wire.s3Left, s5 := wire.s5Left, chk3 := chkL },
    { s1 := s1R, par := pR, s3 := parent.s3 ^^^ wire.s3Left,
      s5 := parent.s5 ^^^ wire.s5Left, chk3 := chkR } )

private theorem bv48_xor_cancel_left (a b : BitVec 48) : (a ^^^ b) ^^^ a = b := by
  rw [BitVec.xor_comm a b, BitVec.xor_assoc, BitVec.xor_self, BitVec.xor_zero]

private theorem bv1_xor_cancel_right (a b : BitVec 1) : (a ^^^ b) ^^^ b = a := by
  rw [BitVec.xor_assoc, BitVec.xor_self, BitVec.xor_zero]

private theorem bv3_masked_xor_cancel (a b m : BitVec 3) :
    ((a ^^^ b) &&& m) ^^^ ((a &&& m) &&& m) = (b &&& m) := by
  revert a b m
  decide

private theorem bv48_split_mask (x m : BitVec 48) :
    (x &&& m) ^^^ (x &&& ~~~m) = x := by
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_xor, BitVec.getLsbD_and, BitVec.getLsbD_not, hi, decide_true, Bool.true_and]
  cases x.getLsbD i <;> cases m.getLsbD i <;> rfl

private theorem bv48_or_eq_xor_of_disjoint (a b : BitVec 48) (hdisj : a &&& b = 0#48) :
    a ||| b = a ^^^ b := by
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  have h0 : (a &&& b).getLsbD i = false := by rw [hdisj]; simp
  simp only [BitVec.getLsbD_and] at h0
  simp only [BitVec.getLsbD_or, BitVec.getLsbD_xor]
  cases ha : a.getLsbD i <;> cases hb : b.getLsbD i
  · rfl
  · rfl
  · rfl
  · rw [ha, hb] at h0; cases h0

private theorem bv48_and_xor_left (a b m : BitVec 48) :
    ((a ^^^ b) &&& m) = (a &&& m) ^^^ (b &&& m) := by
  apply BitVec.eq_of_getLsbD_eq
  intro i _hi
  simp only [BitVec.getLsbD_and, BitVec.getLsbD_xor]
  cases a.getLsbD i <;> cases b.getLsbD i <;> cases m.getLsbD i <;> rfl

private theorem syncPrefixLeft_disjoint_lowMask (h : Nat) (hh1 : 1 ≤ h) (hh15 : h ≤ 15) (pref : BitVec 48) :
    ((syncPrefixLeft h pref) &&& syncSplitLowMask h) = 0#48 := by
  refine f2_linear_eq_of_basis
    (fun x => (syncPrefixLeft h x) &&& syncSplitLowMask h)
    (fun _ => 0#48)
    (by simp [syncPrefixLeft])
    rfl
    (fun a b => by
      unfold syncPrefixLeft
      rw [bv48_and_xor_left, bv_shiftLeft_xor, bv48_and_xor_left])
    (fun _ _ => by decide)
    ?_ pref
  have hall : (List.range 15).all (fun k =>
      let hk := k + 1
      (List.range 48).all (fun i =>
        ((syncPrefixLeft hk (bvBasis 48 i)) &&& syncSplitLowMask hk) == 0#48)) = true := by
    decide
  intro i hi
  have hk_lt : h - 1 < 15 := by omega
  have h1 := of_range_all hall (h - 1) hk_lt
  have hhk : (h - 1) + 1 = h := by omega
  dsimp only at h1
  rw [hhk] at h1
  exact beq_iff_eq.mp (of_range_all h1 i hi)

private theorem lowMask_bit_zero (h : Nat) (hh1 : 1 ≤ h) (hh15 : h ≤ 15) (x : BitVec 48) :
    (((x &&& syncSplitLowMask h) >>> (48 - h)).truncate 1) = 0#1 := by
  refine f2_linear_eq_of_basis
    (fun v => (((v &&& syncSplitLowMask h) >>> (48 - h)).truncate 1))
    (fun _ => 0#1)
    (by simp)
    rfl
    (fun a b => by rw [bv48_and_xor_left, bv_ushiftRight_xor, bv_truncate_xor])
    (fun _ _ => by decide)
    ?_ x
  have hall : (List.range 15).all (fun k =>
      let hk := k + 1
      (List.range 48).all (fun i =>
        ((((bvBasis 48 i) &&& syncSplitLowMask hk) >>> (48 - hk)).truncate 1) == 0#1)) = true := by
    decide
  intro i hi
  have hk_lt : h - 1 < 15 := by omega
  have h1 := of_range_all hall (h - 1) hk_lt
  have hhk : (h - 1) + 1 = h := by omega
  dsimp only at h1
  rw [hhk] at h1
  exact beq_iff_eq.mp (of_range_all h1 i hi)

private theorem syncPrefixLeft_bit_zero (h : Nat) (hh1 : 1 ≤ h) (hh15 : h ≤ 15) (pref : BitVec 48) :
    (((syncPrefixLeft h pref) >>> (48 - h)).truncate 1) = 0#1 := by
  refine f2_linear_eq_of_basis
    (fun v => (((syncPrefixLeft h v) >>> (48 - h)).truncate 1))
    (fun _ => 0#1)
    (by simp [syncPrefixLeft])
    rfl
    (fun a b => by
      unfold syncPrefixLeft
      rw [bv48_and_xor_left, bv_shiftLeft_xor, bv_ushiftRight_xor, bv_truncate_xor])
    (fun _ _ => by decide)
    ?_ pref
  have hall : (List.range 15).all (fun k =>
      let hk := k + 1
      (List.range 48).all (fun i =>
        (((syncPrefixLeft hk (bvBasis 48 i)) >>> (48 - hk)).truncate 1) == 0#1)) = true := by
    decide
  intro i hi
  have hk_lt : h - 1 < 15 := by omega
  have h1 := of_range_all hall (h - 1) hk_lt
  have hhk : (h - 1) + 1 = h := by omega
  dsimp only at h1
  rw [hhk] at h1
  exact beq_iff_eq.mp (of_range_all h1 i hi)

private theorem extract_split_bit_parent (h : Nat) (hh1 : 1 ≤ h) (hh15 : h ≤ 15)
    (pref : BitVec 48) (left right : SyncP1Node)
    (hL : syncP1LeftPrefixInv h pref left)
    (hR : syncP1RightPrefixInv h pref right) :
    (((left.s1 ^^^ right.s1) >>> (48 - h)).truncate 1) = right.par := by
  have hbitL_low := lowMask_bit_zero h hh1 hh15 left.s1
  have hbitR_low := lowMask_bit_zero h hh1 hh15 right.s1
  have hprefL_bit := syncPrefixLeft_bit_zero h hh1 hh15 pref
  have hbit_marker : (((1#48 <<< (48 - h)) >>> (48 - h)).truncate 1) = 1#1 := by
    have hall : (List.range 15).all (fun k =>
        let hk := k + 1
        (((1#48 <<< (48 - hk)) >>> (48 - hk)).truncate 1) == 1#1) = true := by decide
    have hk_lt : h - 1 < 15 := by omega
    have h1 := of_range_all hall (h - 1) hk_lt
    have hhk : (h - 1) + 1 = h := by omega
    dsimp only at h1
    rw [hhk] at h1
    exact beq_iff_eq.mp h1
  have hprefR_bit : ((syncPrefixRight h pref) >>> (48 - h)).truncate 1 = 1#1 := by
    unfold syncPrefixRight
    rw [bv_ushiftRight_xor, bv_truncate_xor, hprefL_bit, hbit_marker]
    rfl
  have hp_all : ∀ p : BitVec 1, p = 0#1 ∨ p = 1#1 := by decide
  have hbitL : (left.s1 >>> (48 - h)).truncate 1 = 0#1 := by
    have hEqL : (((left.s1 &&& syncSplitLowMask h) ^^^ (left.s1 &&& ~~~(syncSplitLowMask h))) >>> (48 - h)).truncate 1 =
                (left.s1 >>> (48 - h)).truncate 1 := by
      rw [bv48_split_mask]
    rw [← hEqL, bv_ushiftRight_xor, bv_truncate_xor, hbitL_low, hL]
    rcases hp_all left.par with hp0 | hp1
    · rw [hp0]; simp
    · rw [hp1]; simp [hprefL_bit]
  have hbitR : (right.s1 >>> (48 - h)).truncate 1 = right.par := by
    have hEqR : (((right.s1 &&& syncSplitLowMask h) ^^^ (right.s1 &&& ~~~(syncSplitLowMask h))) >>> (48 - h)).truncate 1 =
                (right.s1 >>> (48 - h)).truncate 1 := by
      rw [bv48_split_mask]
    rw [← hEqR, bv_ushiftRight_xor, bv_truncate_xor, hbitR_low, hR]
    rcases hp_all right.par with hp0 | hp1
    · rw [hp0]; simp
    · rw [hp1]; simp [hprefR_bit]
  rw [bv_ushiftRight_xor, bv_truncate_xor, hbitL, hbitR, BitVec.zero_xor]

/-- Non-vacuity / closure lemma: ingesting any locator routed to the left child (`u &&& ~~~lowMask = syncPrefixLeft`)
    into an accumulator satisfying `syncP1LeftPrefixInv` preserves `syncP1LeftPrefixInv`. -/
theorem syncP1LeftPrefixInv_step (h : Nat) (pref u s3u s5u : BitVec 48) (chku : BitVec 3)
    (node : SyncP1Node)
    (hinv : syncP1LeftPrefixInv h pref node)
    (hroute : (u &&& ~~~(syncSplitLowMask h)) = syncPrefixLeft h pref) :
    syncP1LeftPrefixInv h pref (syncP1Xor node { s1 := u, par := 1#1, s3 := s3u, s5 := s5u, chk3 := chku }) := by
  unfold syncP1LeftPrefixInv syncP1Xor at *
  dsimp only
  rw [bv48_and_xor_left, hinv, hroute]
  have hp_all : ∀ p : BitVec 1, p = 0#1 ∨ p = 1#1 := by decide
  rcases hp_all node.par with hp0 | hp1
  · rw [hp0]; simp
  · rw [hp1]; simp

/-- Theorem (`sync_haar_split_right_child_conservation`):
    Certifies the exact production Plane-1 wire split & reconstruction across all depths `h in 1..15`
    (`src/core/ocelot_sync_plane1.cpp:509-539`, `src/internal/ocelot_sync_wire.hpp:44-52`):
      1. Zero-bit child parity recovery: `p_R = (s1_P >>> (48 - h)) &&& 1` recovers `right.par`, and
         `p_L = p_P ^^^ p_R` recovers `left.par`;
      2. Truncated `(48 - h)`-bit wire `s1_L` plus `p_L`-gated prefix restoration recovers full 48-bit
         `left.s1` and zero-bit right-child `right.s1 = s1_P ^^^ left.s1`;
      3. Algebraic moments `s3` and `s5` conserve `right = parent ^^^ left` identically;
      4. Depth-dependent SplitMix64 check projection (`3` bits / `0x7` at depths `1..3`, `1` bit / `0x1`
         at depths `4..15`) conserves `(right.chk3 &&& syncSplitChkMask h)` identically. -/
theorem sync_haar_split_right_child_conservation
    (h : Nat) (hh1 : 1 ≤ h) (hh15 : h ≤ 15)
    (pref : BitVec 48) (left right : SyncP1Node)
    (hL : syncP1LeftPrefixInv h pref left)
    (hR : syncP1RightPrefixInv h pref right) :
    let decoded := syncDecodeWireSplit h pref (syncP1Xor left right) (syncEncodeWireSplit h left)
    decoded.2.par = right.par ∧
    decoded.1.par = left.par ∧
    decoded.1.s1  = left.s1 ∧
    decoded.2.s1  = right.s1 ∧
    decoded.1.s3  = left.s3 ∧
    decoded.2.s3  = right.s3 ∧
    decoded.1.s5  = left.s5 ∧
    decoded.2.s5  = right.s5 ∧
    decoded.1.chk3 = (left.chk3 &&& syncSplitChkMask h) ∧
    decoded.2.chk3 = (right.chk3 &&& syncSplitChkMask h) := by
  dsimp only [syncDecodeWireSplit, syncEncodeWireSplit, syncP1Xor]
  have hpR : (((left.s1 ^^^ right.s1) >>> (48 - h)).truncate 1) = right.par :=
    extract_split_bit_parent h hh1 hh15 pref left right hL hR
  have hpL : (left.par ^^^ right.par) ^^^ (((left.s1 ^^^ right.s1) >>> (48 - h)).truncate 1) = left.par := by
    rw [hpR]; exact bv1_xor_cancel_right left.par right.par
  have hlow_idem : ((left.s1 &&& syncSplitLowMask h) &&& syncSplitLowMask h) = (left.s1 &&& syncSplitLowMask h) := by
    rw [BitVec.and_assoc, BitVec.and_self]
  have hs1L :
      (((left.s1 &&& syncSplitLowMask h) &&& syncSplitLowMask h) |||
        (if ((left.par ^^^ right.par) ^^^ (((left.s1 ^^^ right.s1) >>> (48 - h)).truncate 1)) == 1#1
         then syncPrefixLeft h pref else 0#48)) = left.s1 := by
    rw [hlow_idem, hpL]
    have hdisj :
        ((left.s1 &&& syncSplitLowMask h) &&&
          (if left.par == 1#1 then syncPrefixLeft h pref else 0#48)) = 0#48 := by
      by_cases hp : (left.par == 1#1) = true
      · simp only [hp, ite_true]
        rw [BitVec.and_assoc, BitVec.and_comm (syncSplitLowMask h) (syncPrefixLeft h pref),
            syncPrefixLeft_disjoint_lowMask h hh1 hh15 pref, BitVec.and_zero]
      · simp [hp]
    rw [bv48_or_eq_xor_of_disjoint _ _ hdisj, ← hL, bv48_split_mask]
  have hs1R : (left.s1 ^^^ right.s1) ^^^ left.s1 = right.s1 := bv48_xor_cancel_left left.s1 right.s1
  refine ⟨hpR, hpL, hs1L, ?_, rfl, bv48_xor_cancel_left left.s3 right.s3,
          rfl, bv48_xor_cancel_left left.s5 right.s5, ?_, ?_⟩
  · rw [hs1L]; exact hs1R
  · rw [BitVec.and_assoc, BitVec.and_self]
  · exact bv3_masked_xor_cancel left.chk3 right.chk3 (syncSplitChkMask h)

/-- Cell `(s1, par)` contribution of an optional zero locator (`hasZero`) XORed with a set of
    nonzero locators having aggregate `(s1Nz, parNz)` (`SyncPlane1Cell::r_s1_t` & `r_parity`). -/
def syncZeroAugmentedS1 (hasZero : Bool) (s1Nz : BitVec 48) : BitVec 48 :=
  (if hasZero then 0#48 else 0#48) ^^^ s1Nz

def syncZeroAugmentedPar (hasZero : Bool) (parNz : BitVec 1) : BitVec 1 :=
  (if hasZero then 1#1 else 0#1) ^^^ parNz

/-- Theorem (`sync_zero_locator_parity_disambiguation`):
    Explicit 1-bit occupancy parity (`r_parity`) with unshifted 48-bit `s1` eliminates all
    zero-locator ambiguities over `GF(2^48)` (`ocelot_sync_bch.cpp:565-581`):
      1. Empty cell `(0, 0)` != singleton `{0}` `(0, 1)`.
      2. For every `u != 0`, singleton `{u}` `(u, 1)` != zero-containing pair `{0, u}` `(u, 0)`.
      3. Adding/removing locator `0` leaves unshifted `s1` invariant and flips `par` by `1#1`, so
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
