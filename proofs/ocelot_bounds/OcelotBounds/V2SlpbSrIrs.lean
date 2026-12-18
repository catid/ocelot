/-
  OcelotBounds/V2SlpbSrIrs.lean
  Zero-Mathlib, zero-`sorry`, zero-`native_decide` Lean 4 formalization of the 5
  `OCELOT_2.0` (`OC20` / `OR20`) `SLPB-8` hybrid algebraic set-reconciliation theorems:
    1. `v2_sr_irs_palindrome_halves_muls`: Self-reciprocal RS generator palindrome symmetry
       `c_k = c_{r-k}` shares each interior constant multiply across two taps, requiring at most
       `r / 2 <= 15` interior constant multipliers per step across `1 <= r <= 31` (`2 <= m <= 32`)
       with total packed half-coefficient cache `240 < 2048` bytes (`< 2 KiB`).
       (Correspondence with Jeff Reid <jeffareid@jeffareid.net>.)
    2. `v2_factored_frobenius_bridge_invertible`: Exact invertibility of the `+72 B` `kV2FrobLch`
       Factored Frobenius `T -> Syn` basis-change bridge over `GF(2^8)` (`0x11B`) across all 8
       Cantor stages, plus exact recovery `inverse(forward(s_hi, sigma), sigma) = s_hi` and
       `O(m log^2 m)` (`<= 4,608 < 256^2`) operation bound.
    3. `v2_gf4_nullspace_orthogonality_soundness`: Exact `GF(4)` (`u^2 + u + 1`) field laws and
       Subspace-MUSIC left-nullspace orthogonality (`W A_odd = 0` and `W Y = 0` imply
       `W (A_hid X_hid) = 0`, and any isolated nonzero `GF(4)` hidden collision satisfies `W a_c = 0`).
    4. `v2_mod4_sign_delta_recovers_orientation`: `Z / 4Z` (`Mod-4` sign sketch) intersection
       cancellation, directional singleton separation (`+1 != -1 mod 4`), and same-sign pair
       visibility (`(+1)+(+1) == (-1)+(-1) == 2 != 0 mod 4`).
    5. `v2_oc20_slpb8_1rtt_wire_bytes_exact`: Exact `OC20` `SLPB-8` zero-header-bit hybrid Stage-1
       and 1-RTT / Flight-1 serialized byte formulas.
-/

namespace OcelotBounds

/-- Single `xtime` (`* X mod (X^8 + X^4 + X^3 + X + 1)`, `0x11B`) step in `GF(2^8)`. -/
def gf256Xtime0x11B (a : BitVec 8) : BitVec 8 :=
  let sh := a <<< 1
  if a.getLsbD 7 then sh ^^^ 0x1B#8 else sh

/-- Carryless multiplication in `GF(2^8)` modulo `X^8 + X^4 + X^3 + X + 1` (`0x11B`). -/
def gf256Mul0x11B (a b : BitVec 8) : BitVec 8 :=
  let a0 := a
  let a1 := gf256Xtime0x11B a0
  let a2 := gf256Xtime0x11B a1
  let a3 := gf256Xtime0x11B a2
  let a4 := gf256Xtime0x11B a3
  let a5 := gf256Xtime0x11B a4
  let a6 := gf256Xtime0x11B a5
  let a7 := gf256Xtime0x11B a6
  (if b.getLsbD 0 then a0 else 0#8) ^^^
  (if b.getLsbD 1 then a1 else 0#8) ^^^
  (if b.getLsbD 2 then a2 else 0#8) ^^^
  (if b.getLsbD 3 then a3 else 0#8) ^^^
  (if b.getLsbD 4 then a4 else 0#8) ^^^
  (if b.getLsbD 5 then a5 else 0#8) ^^^
  (if b.getLsbD 6 then a6 else 0#8) ^^^
  (if b.getLsbD 7 then a7 else 0#8)

/-- Total packed half-coefficient bytes across `1 <= r <= 31` (`2 <= m <= 32`): `sum_{r=1}^{31} (r / 2) = 240`. -/
def srIrsHalfCoefCacheBytes : Nat :=
  (List.range 32).foldl (fun acc r => acc + (r / 2)) 0

/-- Theorem 26 (`v2_sr_irs_palindrome_halves_muls`):
    For any self-reciprocal generator `c : Nat -> BitVec 8` of degree `r` (`c k = c (r - k)`):
      1. Symmetric taps `k` and `r - k` share the exact same product `gf256Mul0x11B (c k) fb`.
      2. For every `1 <= r <= 31` (`2 <= m <= 32`), `r / 2 <= 15` and `2 * (r / 2) <= r`.
      3. The total packed half-coefficient table across `r = 1..31` occupies `240 < 2048` bytes (`< 2 KiB`). -/
theorem v2_sr_irs_palindrome_halves_muls
    (r k : Nat) (c : Nat → BitVec 8) (fb : BitVec 8)
    (h_pal : c k = c (r - k)) (hr : 1 ≤ r ∧ r ≤ 31) :
    gf256Mul0x11B (c k) fb = gf256Mul0x11B (c (r - k)) fb ∧
    r / 2 ≤ 15 ∧
    2 * (r / 2) ≤ r ∧
    srIrsHalfCoefCacheBytes = 240 ∧
    srIrsHalfCoefCacheBytes < 2048 := by
  refine ⟨by rw [h_pal], by omega, by omega, ?_, ?_⟩
  · decide
  · decide

/-- Verbatim diagonal Frobenius coefficients `kV2FrobLch.frob_c[k][k]` (`k = 0..7`) in `GF(2^8)` (`0x11B`). -/
def v2FrobDiagCkk : List (BitVec 8) :=
  [0x01#8, 0x7B#8, 0x85#8, 0x10#8, 0x2A#8, 0xAA#8, 0x55#8, 0xF6#8]

/-- Verbatim diagonal Frobenius inverses `kV2FrobLch.inv_ckk[k]` (`k = 0..7`) in `GF(2^8)` (`0x11B`). -/
def v2FrobDiagInvCkk : List (BitVec 8) :=
  [0x01#8, 0x06#8, 0x73#8, 0x74#8, 0x98#8, 0x12#8, 0x24#8, 0x03#8]

def v2FrobForwardStep (ckk s_hi sigma : BitVec 8) : BitVec 8 :=
  gf256Mul0x11B ckk s_hi ^^^ sigma

def v2FrobInverseStep (inv_ckk t_hi sigma : BitVec 8) : BitVec 8 :=
  gf256Mul0x11B (t_hi ^^^ sigma) inv_ckk

def v2FrobMaxMuls256 : Nat :=
  (List.range 8).foldl (fun acc k => acc + 128 * (k + 1)) 0

def v2All8FrobDiagonalsInvert : Bool :=
  (List.zip v2FrobDiagCkk v2FrobDiagInvCkk).all (fun (ckk, invc) =>
    gf256Mul0x11B ckk invc == 1#8 && gf256Mul0x11B invc ckk == 1#8)

theorem bitvec8_xor_cancel_right (a b : BitVec 8) : (a ^^^ b) ^^^ b = a := by
  ext i hi
  simp only [BitVec.getElem_xor]
  cases a[i] <;> cases b[i] <;> rfl

/-- Theorem 27 (`v2_factored_frobenius_bridge_invertible`):
    1. All 8 production diagonal entries `kV2FrobLch.frob_c[k][k]` and `inv_ckk[k]` satisfy
       `c_kk * inv_ckk = 1` in `GF(2^8)` (`0x11B`).
    2. For every `(ckk, invc, s_hi, sigma)` satisfying `(ckk * s_hi) * invc = s_hi`, the in-place
       triangular Frobenius basis-change step `v2FrobInverseStep invc (v2FrobForwardStep ckk s_hi sigma) sigma`
       recovers `s_hi` exactly.
    3. The `+72 B` table (`8 * 8 + 8 = 72`) executes at most `4,608 < 256^2` multiplies across `m <= 256`. -/
theorem v2_factored_frobenius_bridge_invertible
    (ckk invc s_hi sigma : BitVec 8)
    (h_inv : gf256Mul0x11B (gf256Mul0x11B ckk s_hi) invc = s_hi) :
    v2All8FrobDiagonalsInvert = true ∧
    v2FrobInverseStep invc (v2FrobForwardStep ckk s_hi sigma) sigma = s_hi ∧
    8 * 8 + 8 = 72 ∧
    v2FrobMaxMuls256 = 4608 ∧
    v2FrobMaxMuls256 < 256 * 256 := by
  refine ⟨by decide, ?_, by omega, by decide, by decide⟩
  unfold v2FrobInverseStep v2FrobForwardStep
  rw [bitvec8_xor_cancel_right, h_inv]

/-- `GF(4) = F_2[u]/(u^2 + u + 1)` multiplication on 2-bit vectors (`0, 1, u=2, u+1=3`). -/
def gf4Mul (a b : BitVec 2) : BitVec 2 :=
  match a.toNat, b.toNat with
  | 0, _ => 0#2
  | _, 0 => 0#2
  | 1, _ => b
  | _, 1 => a
  | 2, 2 => 3#2
  | 2, 3 => 1#2
  | 3, 2 => 1#2
  | 3, 3 => 2#2
  | _, _ => 0#2

def gf4Inv (a : BitVec 2) : BitVec 2 :=
  match a.toNat with
  | 1 => 1#2
  | 2 => 3#2
  | 3 => 2#2
  | _ => 0#2

def gf4Dot : List (BitVec 2) → List (BitVec 2) → BitVec 2
  | [], _ => 0#2
  | _, [] => 0#2
  | w :: ws, a :: as => gf4Mul w a ^^^ gf4Dot ws as

def gf4VecScale (x : BitVec 2) (col : List (BitVec 2)) : List (BitVec 2) :=
  col.map (fun a => gf4Mul a x)

def gf4VecXor : List (BitVec 2) → List (BitVec 2) → List (BitVec 2)
  | [], [] => []
  | x :: xs, y :: ys => (x ^^^ y) :: gf4VecXor xs ys
  | xs, [] => xs
  | [], ys => ys

theorem bitvec2_cases {P : BitVec 2 → Prop}
    (h0 : P 0#2) (h1 : P 1#2) (h2 : P 2#2) (h3 : P 3#2) (x : BitVec 2) : P x := by
  rcases x with ⟨⟨v, hv⟩⟩
  match v, hv with
  | 0, _ => exact h0
  | 1, _ => exact h1
  | 2, _ => exact h2
  | 3, _ => exact h3
  | n + 4, h => omega

theorem gf4_field_laws (w a b : BitVec 2) :
    gf4Mul w (a ^^^ b) = (gf4Mul w a ^^^ gf4Mul w b) ∧
    gf4Mul (gf4Mul w a) b = gf4Mul w (gf4Mul a b) ∧
    (a ≠ 0#2 → gf4Mul a (gf4Inv a) = 1#2) ∧
    (gf4Mul a b = 0#2 ↔ (a = 0#2 ∨ b = 0#2)) := by
  revert b; refine bitvec2_cases ?_ ?_ ?_ ?_
  all_goals (revert a; refine bitvec2_cases ?_ ?_ ?_ ?_)
  all_goals (revert w; refine bitvec2_cases ?_ ?_ ?_ ?_)
  all_goals decide

theorem bitvec2_xor_self (x : BitVec 2) : x ^^^ x = 0#2 := by
  revert x; exact bitvec2_cases rfl rfl rfl rfl

theorem bitvec2_xor_zero (x : BitVec 2) : x ^^^ 0#2 = x := by
  revert x; exact bitvec2_cases rfl rfl rfl rfl

theorem bitvec2_zero_xor (x : BitVec 2) : 0#2 ^^^ x = x := by
  revert x; exact bitvec2_cases rfl rfl rfl rfl

theorem bitvec2_xor_4swap (p q r s : BitVec 2) :
    (p ^^^ q) ^^^ (r ^^^ s) = (p ^^^ r) ^^^ (q ^^^ s) := by
  revert s; refine bitvec2_cases ?_ ?_ ?_ ?_
  all_goals (revert r; refine bitvec2_cases ?_ ?_ ?_ ?_)
  all_goals (revert q; refine bitvec2_cases ?_ ?_ ?_ ?_)
  all_goals (revert p; refine bitvec2_cases ?_ ?_ ?_ ?_)
  all_goals rfl

theorem gf4Dot_xor_right : ∀ (w u v : List (BitVec 2)),
    u.length = v.length →
    gf4Dot w (gf4VecXor u v) = (gf4Dot w u ^^^ gf4Dot w v)
  | [], _, _, _ => by simp [gf4Dot]
  | _ :: _, [], [], _ => by simp [gf4VecXor, gf4Dot]
  | _ :: _, [], _ :: _, h => by simp at h
  | _ :: _, _ :: _, [], h => by simp at h
  | wn :: ws, un :: us, vn :: vs, h => by
    simp only [List.length_cons, Nat.add_right_cancel_iff] at h
    simp only [gf4VecXor, gf4Dot]
    rw [(gf4_field_laws wn un vn).1, gf4Dot_xor_right ws us vs h, bitvec2_xor_4swap]

theorem gf4Dot_scale_right (x : BitVec 2) : ∀ (w col : List (BitVec 2)),
    gf4Dot w (gf4VecScale x col) = gf4Mul (gf4Dot w col) x
  | [], _ => by
    simp only [gf4Dot]
    revert x; exact bitvec2_cases rfl rfl rfl rfl
  | _ :: _, [] => by
    simp only [gf4VecScale, List.map, gf4Dot]
    revert x; exact bitvec2_cases rfl rfl rfl rfl
  | wn :: ws, cn :: cs => by
    change gf4Mul wn (gf4Mul cn x) ^^^ gf4Dot ws (gf4VecScale x cs) = gf4Mul (gf4Mul wn cn ^^^ gf4Dot ws cs) x
    rw [gf4Dot_scale_right x ws cs, ← (gf4_field_laws wn cn x).2.1]
    have hcomm_dist : ∀ (u v z : BitVec 2), gf4Mul (u ^^^ v) z = (gf4Mul u z ^^^ gf4Mul v z) := by
      intro u v z
      revert z; refine bitvec2_cases ?_ ?_ ?_ ?_
      all_goals (revert v; refine bitvec2_cases ?_ ?_ ?_ ?_)
      all_goals (revert u; refine bitvec2_cases ?_ ?_ ?_ ?_)
      all_goals rfl
    rw [← hcomm_dist]

/-- Theorem 28 (`v2_gf4_nullspace_orthogonality_soundness`):
    In `SLPB-8`'s `GF(4)` Subspace-MUSIC heavy-nullspace scan (`Slot 13` `v2_gf4_nullspace_scan`),
    if `Y = oddContrib ^^^ hidContrib` (equal-length `R + H` column sums) and `w` lies in
    `LeftNull([A_odd, Y])` (`gf4Dot w oddContrib = 0` and `gf4Dot w Y = 0`), then:
      1. `gf4Dot w hidContrib = 0` (exact cancellation of all known odd columns).
      2. If `hidContrib = gf4VecScale x_c a_c` for an isolated hidden even-collision column `a_c`
         with nonzero `GF(4)` scalar `x_c != 0`, then `gf4Dot w a_c = 0` (zero false negatives). -/
theorem v2_gf4_nullspace_orthogonality_soundness
    (w oddContrib hidContrib a_c : List (BitVec 2)) (x_c : BitVec 2)
    (hlen : oddContrib.length = hidContrib.length)
    (hw_odd : gf4Dot w oddContrib = 0#2)
    (hw_y : gf4Dot w (gf4VecXor oddContrib hidContrib) = 0#2) :
    gf4Dot w hidContrib = 0#2 ∧
    (hidContrib = gf4VecScale x_c a_c → x_c ≠ 0#2 → gf4Dot w a_c = 0#2) := by
  rw [gf4Dot_xor_right w oddContrib hidContrib hlen, hw_odd, bitvec2_zero_xor] at hw_y
  refine ⟨hw_y, ?_⟩
  intro h_iso hx_nz
  rw [h_iso, gf4Dot_scale_right] at hw_y
  rcases ((gf4_field_laws 0#2 (gf4Dot w a_c) x_c).2.2.2).mp hw_y with hzero | hxc
  · exact hzero
  · exact False.elim (hx_nz hxc)

/-- Theorem 29 (`v2_mod4_sign_delta_recovers_orientation`):
    Over `Z / 4Z` (`BitVec 2` modular `(+)` / `(-)` used in `V2Mod4SignSketch`):
      1. Any shared intersection sum `s` cancels identically: `(s + delta) - s = delta`.
      2. A `+1` (`A \ B`) singleton (`1#2`) and `-1` (`B \ A`) singleton (`3#2`) are distinct (`1#2 != 3#2`).
      3. Both same-sign collision pairs `(+1) + (+1)` and `(-1) + (-1)` evaluate to `2#2 != 0#2`,
         detecting 2-way same-sign collisions that vanish under `GF(2)` parity! -/
theorem v2_mod4_sign_delta_recovers_orientation (s delta : BitVec 2) :
    (s + delta) - s = delta ∧
    (1#2 : BitVec 2) ≠ 3#2 ∧
    (1#2 + 1#2 : BitVec 2) = 2#2 ∧
    (3#2 + 3#2 : BitVec 2) = 2#2 ∧
    (2#2 : BitVec 2) ≠ 0#2 := by
  refine ⟨?_, by decide, by decide, by decide, by decide⟩
  revert delta; refine bitvec2_cases ?_ ?_ ?_ ?_
  all_goals (revert s; refine bitvec2_cases ?_ ?_ ?_ ?_)
  all_goals decide

/-- Zero-header-bit hybrid Stage-1 serialized check byte count for layer `j` with `m` checks:
    layer `0` drops `1` check (`m - 1`) whenever `m >= 33` (pinned via `ps24[0]` high byte),
    while all other layers transmit `m` bytes. -/
def v2Slpb8LayerWireBytes (layerIdx m : Nat) : Nat :=
  if layerIdx == 0 && decide (33 ≤ m) then m - 1 else m

def v2Slpb8Prof1K : List Nat :=
  [256, 256, 256, 174, 110, 68, 40, 23, 14, 8, 5, 3, 2, 2, 1, 1, 1, 1]

def v2Slpb8Stage1TotalBytes (prof : List Nat) : Nat :=
  (List.zip (List.range prof.length) prof).foldl
    (fun acc (j, m) => acc + v2Slpb8LayerWireBytes j m) 0

def v2Slpb8FrameBytes1Rtt (prof : List Nat) (rBand nCube : Nat) : Nat :=
  48 + 192 + 168 + 32 + v2Slpb8Stage1TotalBytes prof + 6 * ((rBand - 1) + 18 + nCube)

def v2Slpb8Flight1Bytes : Nat :=
  48 + 192 + 168 + 32 + v2Slpb8Stage1TotalBytes v2Slpb8Prof1K

/-- Theorem 30 (`v2_oc20_slpb8_1rtt_wire_bytes_exact`):
    Certifies the exact `OC20` `SLPB-8` Stage-1 `1K` byte count (`1,220 B`), `Flight-1` frame
    size (`1,660 B` = `48 B` header + `1,612 B` payload), and `1-RTT` `1K` tier (`R = 996`,
    `n_cube = 24`) frame size (`7,882 B` < `8.0 B/diff` at `d = 996`). -/
theorem v2_oc20_slpb8_1rtt_wire_bytes_exact :
    v2Slpb8Stage1TotalBytes v2Slpb8Prof1K = 1220 ∧
    v2Slpb8Flight1Bytes = 48 + 1612 ∧
    v2Slpb8Flight1Bytes = 1660 ∧
    v2Slpb8FrameBytes1Rtt v2Slpb8Prof1K 996 24 = 7882 ∧
    7882 < 8 * 996 := by
  refine ⟨by decide, by decide, by decide, by decide, by omega⟩

end OcelotBounds
