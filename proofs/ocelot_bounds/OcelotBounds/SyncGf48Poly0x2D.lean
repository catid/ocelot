/-
  OcelotBounds/SyncGf48Poly0x2D.lean
  Machine-checked GF(2^48) algebra over P_48(x) = x^48 + x^5 + x^3 + x^2 + 1 (`0x2D`,
  `src/internal/ocelot_sync_tables.hpp`):
    1. `gf48_0x2d_two_pass_clmul_reduction_exact`:
       Exact polynomial equivalence of Wave 2's 2-pass `0x2D` carryless fold (`sync_gf48_fold96`)
       and nibble-spread squaring (`sync_gf48_sqr_ce`) with Euclidean remainder mod
       `(x^48 + x^5 + x^3 + x^2 + 1)` across all `2^96` 96-bit polynomials, plus Frobenius
       endomorphism laws.
    2. `irreducible_x48_x5_x3_x2_1` (with helper `gf48PowBin_eq_pow`):
       Certified 9-multiply production Itoh-Tsujii multiplicative inverse `gf48Inv` (`1 -> 2 -> 3
       -> 6 -> 12 -> 5 -> 11 -> 23 -> 24 -> 47` + final square), binary square-and-multiply
       equivalence `gf48PowBin_eq_pow`, zero-divisor freedom, and full irreducibility of
       `x^48 + x^5 + x^3 + x^2 + 1` over `F_2[x]` (`clmul48 a b != kPoly0x2D_96` for all `a, b != 0`).
-/
import OcelotBounds.Gf64Poly0x1B

namespace OcelotBounds

set_option maxRecDepth 200000
set_option maxHeartbeats 800000

def kGf48PolyLow : BitVec 48 := 0x2D#48
def kPoly0x2D_96 : BitVec 96 := (1#96 <<< 48) ^^^ 0x2D#96

/-- 48-entry Artin-Schreier left-inverse table satisfying `H(u^2 ^^^ u) = u ^^^ (u & 1)` on `GF(2^48)`. -/
def kGf48AsLeftInv : Array (BitVec 48) := #[
  0xC00442C284F0#48, 0xC16B7FDA410A#48, 0xC16B7FDA4108#48, 0xADA3B5C79FBE#48,
  0xC16B7FDA410C#48, 0x016F3C18D5B0#48, 0xADA3B5C79FB6#48, 0x07090A381F64#48,
  0xC16B7FDA411C#48, 0xCAFC15D179F8#48, 0x016F3C18D590#48, 0x6630880E534E#48,
  0xADA3B5C79FF6#48, 0xA13DD1F49826#48, 0x07090A381FE4#48, 0x0B87560F6A74#48,
  0xC16B7FDA401C#48, 0xAAAAFFFF0012#48, 0xCAFC15D17BF8#48, 0xAAFD15F07BF6#48,
  0x016F3C18D190#48, 0x60000020000E#48, 0x6630880E5B4E#48, 0xCB977FCB401C#48,
  0xADA3B5C78FF6#48, 0x06663420CAD0#48, 0xA13DD1F4B826#48, 0xC0045FC2F41C#48,
  0x07090A385FE4#48, 0x06762E24B834#48, 0x0B87560FEA74#48, 0xC6351FED241C#48,
  0xC16B7FDB401C#48, 0x60065622EA7A#48, 0xAAAAFFFD0012#48, 0x0DF9562BEA74#48,
  0xCAFC15D57BF8#48, 0x6657EA057BEA#48, 0xAAFD15F87BF6#48, 0xA79329DDAA66#48,
  0x016F3C08D190#48, 0xA39229F0AA66#48, 0x60000000000E#48, 0x175FB4468AD0#48,
  0x6630884E5B4E#48, 0x000000000000#48, 0xCB977F4B401C#48, 0x2630884E5B40#48
]

/-- Multiplication by `x` in `F_2[x] / (x^48 + x^5 + x^3 + x^2 + 1)`. -/
def gf48MulX (a : BitVec 48) : BitVec 48 :=
  (a <<< 1) ^^^ (if a.getLsbD 47 then kGf48PolyLow else 0#48)

theorem gf48MulX_zero : gf48MulX 0#48 = 0#48 := by rfl

theorem gf48MulX_xor (a b : BitVec 48) :
    gf48MulX (a ^^^ b) = gf48MulX a ^^^ gf48MulX b := by
  unfold gf48MulX
  rw [bv_shiftLeft_xor, bv_ite_xor_bit, bv_xor_xor_comm]

def iterMulX48 : Nat → BitVec 48 → BitVec 48
  | 0, x => x
  | k + 1, x => gf48MulX (iterMulX48 k x)

theorem iterMulX48_zero (k : Nat) : iterMulX48 k 0#48 = 0#48 := by
  induction k with
  | zero => rfl
  | succ m ih => simp [iterMulX48, ih, gf48MulX_zero]

theorem iterMulX48_xor (k : Nat) (a b : BitVec 48) :
    iterMulX48 k (a ^^^ b) = iterMulX48 k a ^^^ iterMulX48 k b := by
  induction k with
  | zero => rfl
  | succ m ih => simp [iterMulX48, ih, gf48MulX_xor]

theorem iterMulX48_comm (i j : Nat) (x : BitVec 48) :
    iterMulX48 i (iterMulX48 j x) = iterMulX48 j (iterMulX48 i x) := by
  induction i with
  | zero => simp [iterMulX48]
  | succ m ih =>
    simp only [iterMulX48, ih]
    clear ih
    induction j with
    | zero => rfl
    | succ n ihn => simp [iterMulX48, ihn]

def gf48MulAux (a b : BitVec 48) : Nat → BitVec 48
  | 0 => 0#48
  | k + 1 => gf48MulAux a b k ^^^ (if b.getLsbD k then iterMulX48 k a else 0#48)

def gf48Mul (a b : BitVec 48) : BitVec 48 :=
  gf48MulAux a b 48

private theorem gf48MulAux_zero_left (b : BitVec 48) (k : Nat) :
    gf48MulAux 0#48 b k = 0#48 := by
  induction k with
  | zero => rfl
  | succ m ih => simp [gf48MulAux, ih, iterMulX48_zero]

theorem gf48Mul_zero_left (b : BitVec 48) : gf48Mul 0#48 b = 0#48 :=
  gf48MulAux_zero_left b 48

private theorem gf48MulAux_zero_right (a : BitVec 48) (k : Nat) :
    gf48MulAux a 0#48 k = 0#48 := by
  induction k with
  | zero => rfl
  | succ m ih => simp [gf48MulAux, ih]

theorem gf48Mul_zero_right (a : BitVec 48) : gf48Mul a 0#48 = 0#48 :=
  gf48MulAux_zero_right a 48

private theorem gf48MulAux_xor_left (a1 a2 b : BitVec 48) (k : Nat) :
    gf48MulAux (a1 ^^^ a2) b k = gf48MulAux a1 b k ^^^ gf48MulAux a2 b k := by
  induction k with
  | zero => simp [gf48MulAux]
  | succ m ih =>
    simp only [gf48MulAux, ih]
    cases b.getLsbD m with
    | false => simp
    | true =>
      simp only [ite_true, iterMulX48_xor]
      exact bv_xor_xor_comm _ _ _ _

theorem gf48Mul_xor_left (a1 a2 b : BitVec 48) :
    gf48Mul (a1 ^^^ a2) b = gf48Mul a1 b ^^^ gf48Mul a2 b :=
  gf48MulAux_xor_left a1 a2 b 48

private theorem gf48MulAux_xor_right (a b1 b2 : BitVec 48) (k : Nat) :
    gf48MulAux a (b1 ^^^ b2) k = gf48MulAux a b1 k ^^^ gf48MulAux a b2 k := by
  induction k with
  | zero => simp [gf48MulAux]
  | succ m ih =>
    simp only [gf48MulAux, ih, bv_ite_xor_bit]
    exact bv_xor_xor_comm _ _ _ _

theorem gf48Mul_xor_right (a b1 b2 : BitVec 48) :
    gf48Mul a (b1 ^^^ b2) = gf48Mul a b1 ^^^ gf48Mul a b2 :=
  gf48MulAux_xor_right a b1 b2 48

private theorem iterMulX48_gf48MulAux (j : Nat) (a b : BitVec 48) (k : Nat) :
    iterMulX48 j (gf48MulAux a b k) = gf48MulAux (iterMulX48 j a) b k := by
  induction k with
  | zero => simp [gf48MulAux, iterMulX48_zero]
  | succ m ih =>
    simp only [gf48MulAux, iterMulX48_xor, ih]
    cases b.getLsbD m with
    | false => simp [iterMulX48_zero]
    | true => simp [iterMulX48_comm]

theorem iterMulX48_gf48Mul (j : Nat) (a b : BitVec 48) :
    iterMulX48 j (gf48Mul a b) = gf48Mul (iterMulX48 j a) b :=
  iterMulX48_gf48MulAux j a b 48

theorem gf48Mul_op_comm (x b c : BitVec 48) :
    gf48Mul (gf48Mul x b) c = gf48Mul (gf48Mul x c) b := by
  have haux : ∀ k, gf48MulAux (gf48Mul x b) c k = gf48Mul (gf48MulAux x c k) b := by
    intro k
    induction k with
    | zero => simp [gf48MulAux, gf48Mul_zero_left]
    | succ m ih =>
      simp only [gf48MulAux, gf48Mul_xor_left, ih]
      cases c.getLsbD m with
      | false => simp [gf48Mul_zero_left]
      | true => simp [iterMulX48_gf48Mul]
  exact haux 48

private theorem iterMulX48_one_eq_basis :
    ∀ i, i < 48 → iterMulX48 i 1#48 = bvBasis 48 i := by
  have hall : (List.range 48).all (fun i => iterMulX48 i 1#48 == bvBasis 48 i) = true := by
    decide
  intro i hi
  exact beq_iff_eq.mp (of_range_all hall i hi)

theorem gf48Mul_one_left (b : BitVec 48) : gf48Mul 1#48 b = b := by
  have haux : ∀ k, k ≤ 48 → gf48MulAux 1#48 b k = bvPrefix 48 b k := by
    intro k hk
    induction k with
    | zero => rfl
    | succ m ih =>
      simp only [gf48MulAux, bvPrefix]
      rw [ih (by omega), iterMulX48_one_eq_basis m (by omega)]
  have h48 := haux 48 (Nat.le_refl 48)
  rw [bvPrefix_full] at h48
  exact h48

theorem gf48Mul_comm (a b : BitVec 48) : gf48Mul a b = gf48Mul b a := by
  calc
    gf48Mul a b = gf48Mul (gf48Mul 1#48 a) b := by rw [gf48Mul_one_left]
    _ = gf48Mul (gf48Mul 1#48 b) a := gf48Mul_op_comm 1#48 a b
    _ = gf48Mul b a := by rw [gf48Mul_one_left]

theorem gf48Mul_one_right (a : BitVec 48) : gf48Mul a 1#48 = a := by
  rw [gf48Mul_comm, gf48Mul_one_left]

theorem gf48Mul_assoc (a b c : BitVec 48) :
    gf48Mul (gf48Mul a b) c = gf48Mul a (gf48Mul b c) := by
  calc
    gf48Mul (gf48Mul a b) c
        = gf48Mul (gf48Mul (gf48Mul 1#48 a) b) c := by rw [gf48Mul_one_left]
    _ = gf48Mul (gf48Mul (gf48Mul 1#48 b) a) c := by rw [gf48Mul_op_comm 1#48 a b]
    _ = gf48Mul (gf48Mul (gf48Mul 1#48 b) c) a := gf48Mul_op_comm (gf48Mul 1#48 b) a c
    _ = gf48Mul (gf48Mul b c) a := by rw [gf48Mul_one_left]
    _ = gf48Mul a (gf48Mul b c) := gf48Mul_comm _ _

/-- Exact 96-bit carryless product `a(x) * b(x)` in `F_2[x]` (`deg <= 94`). -/
def clmul48Aux (a96 : BitVec 96) (b : BitVec 48) : Nat → BitVec 96
  | 0 => 0#96
  | k + 1 => clmul48Aux a96 b k ^^^ (if b.getLsbD k then (a96 <<< k) else 0#96)

def clmul48 (a b : BitVec 48) : BitVec 96 :=
  clmul48Aux (a.zeroExtend 96) b 48

/-- Top-down 48-step Euclidean polynomial remainder `p(x) mod (x^48 + x^5 + x^3 + x^2 + 1)`. -/
def polyMod0x2DAux : Nat → BitVec 96 → BitVec 96
  | 0, p => p
  | k + 1, p =>
      let bit := 48 + k
      let pNext := if p.getLsbD bit then p ^^^ (kPoly0x2D_96 <<< k) else p
      polyMod0x2DAux k pNext

def polyMod0x2D (p : BitVec 96) : BitVec 48 :=
  (polyMod0x2DAux 48 p).truncate 48

private theorem polyMod0x2DAux_zero (k : Nat) : polyMod0x2DAux k 0#96 = 0#96 := by
  induction k with
  | zero => rfl
  | succ m ih => simp [polyMod0x2DAux, ih]

theorem polyMod0x2D_zero : polyMod0x2D 0#96 = 0#48 := by
  unfold polyMod0x2D
  rw [polyMod0x2DAux_zero]
  rfl

private theorem polyMod0x2DAux_xor (k : Nat) (p q : BitVec 96) :
    polyMod0x2DAux k (p ^^^ q) = polyMod0x2DAux k p ^^^ polyMod0x2DAux k q := by
  induction k generalizing p q with
  | zero => rfl
  | succ m ih =>
    simp only [polyMod0x2DAux, BitVec.getLsbD_xor]
    cases hp : p.getLsbD (48 + m) <;> cases hq : q.getLsbD (48 + m)
    · simp [ih]
    · simp only [Bool.false_bne, ite_true]
      have hrhs : (if false = true then p ^^^ (kPoly0x2D_96 <<< m) else p) = p := rfl
      rw [hrhs, BitVec.xor_assoc, ih]
    · simp only [Bool.bne_false, ite_true]
      have hrhs : (if false = true then q ^^^ (kPoly0x2D_96 <<< m) else q) = q := rfl
      have hswap : (p ^^^ q) ^^^ (kPoly0x2D_96 <<< m) = (p ^^^ (kPoly0x2D_96 <<< m)) ^^^ q := by
        rw [BitVec.xor_assoc, BitVec.xor_comm q _, ← BitVec.xor_assoc]
      rw [hrhs, hswap, ih]
    · have hlhs : (if (true != true) = true then (p ^^^ q) ^^^ (kPoly0x2D_96 <<< m) else p ^^^ q) = p ^^^ q := rfl
      have hr1 : (if true = true then p ^^^ (kPoly0x2D_96 <<< m) else p) = p ^^^ (kPoly0x2D_96 <<< m) := rfl
      have hr2 : (if true = true then q ^^^ (kPoly0x2D_96 <<< m) else q) = q ^^^ (kPoly0x2D_96 <<< m) := rfl
      have hcancel : (p ^^^ (kPoly0x2D_96 <<< m)) ^^^ (q ^^^ (kPoly0x2D_96 <<< m)) = p ^^^ q := by
        rw [bv_xor_xor_comm, BitVec.xor_self, BitVec.xor_zero]
      rw [hlhs, hr1, hr2, ← ih, hcancel]

theorem polyMod0x2D_xor (p q : BitVec 96) :
    polyMod0x2D (p ^^^ q) = polyMod0x2D p ^^^ polyMod0x2D q := by
  unfold polyMod0x2D
  rw [polyMod0x2DAux_xor, bv_truncate_xor]

/-- Verbatim 2-pass `0x2D` carryless fold (`sync_gf48_fold96` in `src/internal/ocelot_sync_tables.hpp:74-78`). -/
def gf48Mul0x2D64 (v : BitVec 64) : BitVec 64 :=
  v ^^^ (v <<< 2) ^^^ (v <<< 3) ^^^ (v <<< 5)

theorem gf48Mul0x2D64_xor (a b : BitVec 64) :
    gf48Mul0x2D64 (a ^^^ b) = gf48Mul0x2D64 a ^^^ gf48Mul0x2D64 b := by
  unfold gf48Mul0x2D64
  rw [bv_shiftLeft_xor, bv_shiftLeft_xor, bv_shiftLeft_xor]
  apply BitVec.eq_of_getLsbD_eq
  intro i _hi
  simp only [BitVec.getLsbD_xor]
  cases a.getLsbD i <;> cases b.getLsbD i <;>
  cases (a <<< 2).getLsbD i <;> cases (b <<< 2).getLsbD i <;>
  cases (a <<< 3).getLsbD i <;> cases (b <<< 3).getLsbD i <;>
  cases (a <<< 5).getLsbD i <;> cases (b <<< 5).getLsbD i <;> rfl

def gf48Fold96Step2 (m : BitVec 64) : BitVec 48 :=
  ((m &&& 0x0000FFFFFFFFFFFF#64) ^^^ gf48Mul0x2D64 (m >>> 48)).truncate 48

private theorem gf48Fold96Step2_xor (ma mb : BitVec 64) :
    gf48Fold96Step2 (ma ^^^ mb) = gf48Fold96Step2 ma ^^^ gf48Fold96Step2 mb := by
  unfold gf48Fold96Step2
  rw [bv_and_xor, bv_ushiftRight_xor, gf48Mul0x2D64_xor, bv_xor_xor_comm, bv_truncate_xor]

def gf48Fold96 (p : BitVec 96) : BitVec 48 :=
  let lo64 : BitVec 64 := (p.truncate 48).zeroExtend 64
  let hi64 : BitVec 64 := ((p >>> 48).truncate 48).zeroExtend 64
  gf48Fold96Step2 (lo64 ^^^ gf48Mul0x2D64 hi64)

theorem gf48Fold96_zero : gf48Fold96 0#96 = 0#48 := by rfl

theorem gf48Fold96_xor (p q : BitVec 96) :
    gf48Fold96 (p ^^^ q) = gf48Fold96 p ^^^ gf48Fold96 q := by
  unfold gf48Fold96
  dsimp only
  rw [bv_truncate_xor, bv_zeroExtend_xor, bv_ushiftRight_xor, bv_truncate_xor, bv_zeroExtend_xor,
      gf48Mul0x2D64_xor, bv_xor_xor_comm, gf48Fold96Step2_xor]

theorem gf48Fold96_eq_polyMod0x2D (p : BitVec 96) :
    gf48Fold96 p = polyMod0x2D p := by
  refine f2_linear_eq_of_basis gf48Fold96 polyMod0x2D
    gf48Fold96_zero polyMod0x2D_zero gf48Fold96_xor polyMod0x2D_xor ?_ p
  have hall : (List.range 96).all
      (fun i => gf48Fold96 (bvBasis 96 i) == polyMod0x2D (bvBasis 96 i)) = true := by
    decide
  intro i hi
  exact beq_iff_eq.mp (of_range_all hall i hi)

private theorem gf48Fold96_basis_zero :
    ∀ i, i < 48 → gf48Fold96 (bvBasis 96 i) = bvBasis 48 i := by
  have hall : (List.range 48).all (fun i => gf48Fold96 (bvBasis 96 i) == bvBasis 48 i) = true := by
    decide
  intro i hi
  exact beq_iff_eq.mp (of_range_all hall i hi)

private theorem gf48Fold96_basis_step :
    ∀ m, m < 95 → gf48Fold96 (bvBasis 96 (m + 1)) = gf48MulX (gf48Fold96 (bvBasis 96 m)) := by
  have hall : (List.range 95).all
      (fun m => gf48Fold96 (bvBasis 96 (m + 1)) == gf48MulX (gf48Fold96 (bvBasis 96 m))) = true := by
    decide
  intro m hm
  exact beq_iff_eq.mp (of_range_all hall m hm)

private theorem basis48_zeroExtend_shift (i k : Nat) (hi : i < 48) (hk : k < 48) :
    ((bvBasis 48 i).zeroExtend 96) <<< k = bvBasis 96 (i + k) := by
  have hall : (List.range 48).all (fun ii =>
      (List.range 48).all (fun kk =>
        (((bvBasis 48 ii).zeroExtend 96) <<< kk) == bvBasis 96 (ii + kk))) = true := by
    decide
  exact beq_iff_eq.mp (of_range_all (of_range_all hall i hi) k hk)

private theorem polyMod0x2D_shift (a : BitVec 48) (k : Nat) (hk : k < 48) :
    polyMod0x2D ((a.zeroExtend 96) <<< k) = iterMulX48 k a := by
  let f : BitVec 48 → BitVec 48 := fun x => polyMod0x2D ((x.zeroExtend 96) <<< k)
  let g : BitVec 48 → BitVec 48 := fun x => iterMulX48 k x
  have hf0 : f 0#48 = 0#48 := by
    show polyMod0x2D (((0#48).zeroExtend 96) <<< k) = 0#48
    have hz : ((0#48).zeroExtend 96) <<< k = 0#96 := by
      apply BitVec.eq_of_getLsbD_eq; intro i _; simp
    rw [hz, polyMod0x2D_zero]
  have hfx : ∀ x y, f (x ^^^ y) = f x ^^^ f y := by
    intro x y
    show polyMod0x2D (((x ^^^ y).zeroExtend 96) <<< k) = _
    rw [bv_zeroExtend_xor, bv_shiftLeft_xor, polyMod0x2D_xor]
  refine f2_linear_eq_of_basis f g hf0 (iterMulX48_zero k) hfx (iterMulX48_xor k) ?_ a
  intro i hi
  show polyMod0x2D (((bvBasis 48 i).zeroExtend 96) <<< k) = iterMulX48 k (bvBasis 48 i)
  rw [basis48_zeroExtend_shift i k hi hk, ← gf48Fold96_eq_polyMod0x2D]
  have hind : ∀ kk, kk < 48 → gf48Fold96 (bvBasis 96 (i + kk)) = iterMulX48 kk (bvBasis 48 i) := by
    intro kk hkk
    induction kk with
    | zero => simp [iterMulX48, gf48Fold96_basis_zero i hi]
    | succ m ih =>
      have hsum : i + (m + 1) = (i + m) + 1 := by omega
      rw [hsum, gf48Fold96_basis_step (i + m) (by omega), ih (by omega)]
      rfl
  exact hind k hk

theorem gf48Mul_eq_polyMod_clmul (a b : BitVec 48) :
    gf48Mul a b = polyMod0x2D (clmul48 a b) := by
  have haux : ∀ k, k ≤ 48 →
      gf48MulAux a b k = polyMod0x2D (clmul48Aux (a.zeroExtend 96) b k) := by
    intro k hk
    induction k with
    | zero => simp [gf48MulAux, clmul48Aux, polyMod0x2D_zero]
    | succ m ih =>
      simp only [gf48MulAux, clmul48Aux, polyMod0x2D_xor]
      rw [ih (by omega)]
      cases b.getLsbD m with
      | false => simp [polyMod0x2D_zero]
      | true =>
        simp only [ite_true]
        rw [polyMod0x2D_shift a m (by omega)]
  exact haux 48 (Nat.le_refl 48)

/-- O(1) SWAR bit-interleaved 24->48 spread + 2-pass `0x2D` fold (`sync_gf48_sqr_ce`). -/
def gf48Spread24 (x : BitVec 24) : BitVec 48 :=
  let v0 : BitVec 64 := x.zeroExtend 64
  let v1 := gf64SpreadStep v0 16 0x0000FFFF0000FFFF#64
  let v2 := gf64SpreadStep v1 8  0x00FF00FF00FF00FF#64
  let v3 := gf64SpreadStep v2 4  0x0F0F0F0F0F0F0F0F#64
  let v4 := gf64SpreadStep v3 2  0x3333333333333333#64
  let v5 := gf64SpreadStep v4 1  0x5555555555555555#64
  v5.truncate 48

theorem gf48Spread24_xor (a b : BitVec 24) :
    gf48Spread24 (a ^^^ b) = gf48Spread24 a ^^^ gf48Spread24 b := by
  unfold gf48Spread24
  dsimp only
  rw [bv_zeroExtend_xor, gf64SpreadStep_xor, gf64SpreadStep_xor,
      gf64SpreadStep_xor, gf64SpreadStep_xor, gf64SpreadStep_xor, bv_truncate_xor]

def gf48Sq (a : BitVec 48) : BitVec 48 :=
  let lo : BitVec 48 := gf48Spread24 (a.truncate 24)
  let hi : BitVec 48 := gf48Spread24 ((a >>> 24).truncate 24)
  gf48Fold96 (lo.zeroExtend 96 ^^^ (hi.zeroExtend 96 <<< 48))

theorem gf48Sq_zero : gf48Sq 0#48 = 0#48 := by decide

theorem gf48Sq_xor (a b : BitVec 48) :
    gf48Sq (a ^^^ b) = gf48Sq a ^^^ gf48Sq b := by
  unfold gf48Sq
  dsimp only
  rw [bv_truncate_xor, gf48Spread24_xor, bv_ushiftRight_xor, bv_truncate_xor, gf48Spread24_xor,
      bv_zeroExtend_xor, bv_zeroExtend_xor, bv_shiftLeft_xor, bv_xor_xor_comm, gf48Fold96_xor]

theorem gf48Mul_self_xor (a b : BitVec 48) :
    gf48Mul (a ^^^ b) (a ^^^ b) = gf48Mul a a ^^^ gf48Mul b b := by
  rw [gf48Mul_xor_left, gf48Mul_xor_right, gf48Mul_xor_right, gf48Mul_comm b a]
  rw [BitVec.xor_assoc (gf48Mul a a) (gf48Mul a b) _,
      ← BitVec.xor_assoc (gf48Mul a b) (gf48Mul a b) (gf48Mul b b),
      BitVec.xor_self, BitVec.zero_xor]

theorem gf48Sq_eq_mul_self (a : BitVec 48) : gf48Sq a = gf48Mul a a := by
  refine f2_linear_eq_of_basis gf48Sq (fun x => gf48Mul x x)
    gf48Sq_zero (gf48Mul_zero_left 0#48) gf48Sq_xor gf48Mul_self_xor ?_ a
  have hall : (List.range 48).all
      (fun i => gf48Sq (bvBasis 48 i) == gf48Mul (bvBasis 48 i) (bvBasis 48 i)) = true := by
    decide
  intro i hi
  exact beq_iff_eq.mp (of_range_all hall i hi)

theorem gf48Sq_mul (a b : BitVec 48) :
    gf48Sq (gf48Mul a b) = gf48Mul (gf48Sq a) (gf48Sq b) := by
  rw [gf48Sq_eq_mul_self, gf48Sq_eq_mul_self, gf48Sq_eq_mul_self]
  rw [gf48Mul_assoc, ← gf48Mul_assoc b a b, gf48Mul_comm b a,
      gf48Mul_assoc a b b, ← gf48Mul_assoc]

/-- Theorem (`gf48_0x2d_two_pass_clmul_reduction_exact`):
    Certifies Wave 2's 2-pass `0x2D` carryless reduction (`gf48Fold96`) and spread-squaring (`gf48Sq`)
    against Euclidean polynomial division modulo `x^48 + x^5 + x^3 + x^2 + 1`. -/
theorem gf48_0x2d_two_pass_clmul_reduction_exact :
    (∀ p : BitVec 96, gf48Fold96 p = polyMod0x2D p) ∧
    (∀ a b : BitVec 48, gf48Mul a b = gf48Fold96 (clmul48 a b)) ∧
    (∀ a : BitVec 48, gf48Sq a = gf48Mul a a) ∧
    (∀ a b : BitVec 48,
      gf48Sq (a ^^^ b) = gf48Sq a ^^^ gf48Sq b ∧
      gf48Sq (gf48Mul a b) = gf48Mul (gf48Sq a) (gf48Sq b)) := by
  refine ⟨gf48Fold96_eq_polyMod0x2D, ?_, gf48Sq_eq_mul_self, fun a b => ⟨gf48Sq_xor a b, gf48Sq_mul a b⟩⟩
  intro a b
  rw [gf48Fold96_eq_polyMod0x2D, gf48Mul_eq_polyMod_clmul]

/-! ### Iterated Squaring, Artin-Schreier Kernel, Itoh-Tsujii Inverse & Irreducibility of `0x2D` -/

def iterSq48 : Nat → BitVec 48 → BitVec 48
  | 0, x => x
  | k + 1, x => gf48Sq (iterSq48 k x)

theorem iterSq48_zero (k : Nat) : iterSq48 k 0#48 = 0#48 := by
  induction k with
  | zero => rfl
  | succ m ih => simp [iterSq48, ih, gf48Sq_zero]

theorem iterSq48_xor (k : Nat) (a b : BitVec 48) :
    iterSq48 k (a ^^^ b) = iterSq48 k a ^^^ iterSq48 k b := by
  induction k with
  | zero => rfl
  | succ m ih => simp [iterSq48, ih, gf48Sq_xor]

theorem iterSq48_mul (k : Nat) (a b : BitVec 48) :
    iterSq48 k (gf48Mul a b) = gf48Mul (iterSq48 k a) (iterSq48 k b) := by
  induction k with
  | zero => rfl
  | succ m ih => simp [iterSq48, ih, gf48Sq_mul]

theorem iterSq48_add (i j : Nat) (x : BitVec 48) :
    iterSq48 i (iterSq48 j x) = iterSq48 (i + j) x := by
  induction i with
  | zero => simp [iterSq48]
  | succ m ih =>
    have hadd : m + 1 + j = (m + j) + 1 := by omega
    rw [hadd]
    simp [iterSq48, ih]

theorem gf48_fermat_2_pow_48 (x : BitVec 48) : iterSq48 48 x = x := by
  refine f2_linear_eq_of_basis (iterSq48 48) id
    (iterSq48_zero 48) rfl (iterSq48_xor 48) (fun _ _ => rfl) ?_ x
  have hall : (List.range 48).all (fun i => iterSq48 48 (bvBasis 48 i) == bvBasis 48 i) = true := by
    decide
  intro i hi
  exact beq_iff_eq.mp (of_range_all hall i hi)

def gf48AsLeftAux (h : BitVec 48) : Nat → BitVec 48
  | 0 => 0#48
  | k + 1 => gf48AsLeftAux h k ^^^ (if h.getLsbD k then kGf48AsLeftInv[k]! else 0#48)

def gf48AsLeft (h : BitVec 48) : BitVec 48 :=
  gf48AsLeftAux h 48

private theorem gf48AsLeftAux_zero (k : Nat) : gf48AsLeftAux 0#48 k = 0#48 := by
  induction k with
  | zero => rfl
  | succ m ih => simp [gf48AsLeftAux, ih]

private theorem gf48AsLeft_zero : gf48AsLeft 0#48 = 0#48 :=
  gf48AsLeftAux_zero 48

private theorem gf48AsLeftAux_xor (a b : BitVec 48) (k : Nat) :
    gf48AsLeftAux (a ^^^ b) k = gf48AsLeftAux a k ^^^ gf48AsLeftAux b k := by
  induction k with
  | zero => simp [gf48AsLeftAux]
  | succ m ih =>
    simp only [gf48AsLeftAux, ih, bv_ite_xor_bit]
    exact bv_xor_xor_comm _ _ _ _

private theorem gf48AsLeft_xor (a b : BitVec 48) :
    gf48AsLeft (a ^^^ b) = gf48AsLeft a ^^^ gf48AsLeft b :=
  gf48AsLeftAux_xor a b 48

private theorem gf48AsLeft_left_inv (u : BitVec 48) :
    gf48AsLeft (gf48Sq u ^^^ u) = u ^^^ (if u.getLsbD 0 then 1#48 else 0#48) := by
  let lhs : BitVec 48 → BitVec 48 := fun x => gf48AsLeft (gf48Sq x ^^^ x)
  let rhs : BitVec 48 → BitVec 48 := fun x => x ^^^ (if x.getLsbD 0 then 1#48 else 0#48)
  have hl0 : lhs 0#48 = 0#48 := by
    show gf48AsLeft (gf48Sq 0#48 ^^^ 0#48) = 0#48
    rw [gf48Sq_zero, BitVec.xor_self, gf48AsLeft_zero]
  have hlx : ∀ a b, lhs (a ^^^ b) = lhs a ^^^ lhs b := by
    intro a b
    show gf48AsLeft (gf48Sq (a ^^^ b) ^^^ (a ^^^ b)) = _
    rw [gf48Sq_xor, bv_xor_xor_comm (gf48Sq a) (gf48Sq b) a b, gf48AsLeft_xor]
  have hrx : ∀ a b, rhs (a ^^^ b) = rhs a ^^^ rhs b := by
    intro a b
    show (a ^^^ b) ^^^ (if (a ^^^ b).getLsbD 0 then 1#48 else 0#48) = _
    rw [bv_ite_xor_bit, bv_xor_xor_comm]
  refine f2_linear_eq_of_basis lhs rhs hl0 rfl hlx hrx ?_ u
  have hall : (List.range 48).all (fun i => lhs (bvBasis 48 i) == rhs (bvBasis 48 i)) = true := by
    decide
  intro i hi
  exact beq_iff_eq.mp (of_range_all hall i hi)

theorem gf48_artin_schreier_kernel (u : BitVec 48) :
    (gf48Sq u ^^^ u = 0#48) ↔ (u = 0#48 ∨ u = 1#48) := by
  constructor
  · intro hzero
    have hlin := gf48AsLeft_left_inv u
    rw [hzero, gf48AsLeft_zero] at hlin
    cases hb : u.getLsbD 0
    · rw [hb] at hlin
      have h0 : (if false = true then 1#48 else 0#48) = 0#48 := rfl
      rw [h0, BitVec.xor_zero] at hlin
      exact Or.inl hlin.symm
    · rw [hb] at hlin
      have h1 : (if true = true then 1#48 else 0#48) = 1#48 := rfl
      rw [h1] at hlin
      have hu1 : u = 1#48 := by
        calc
          u = u ^^^ (1#48 ^^^ 1#48) := by rw [BitVec.xor_self, BitVec.xor_zero]
          _ = (u ^^^ 1#48) ^^^ 1#48 := by rw [← BitVec.xor_assoc]
          _ = 0#48 ^^^ 1#48 := by rw [← hlin]
          _ = 1#48 := BitVec.zero_xor
      exact Or.inr hu1
  · rintro (rfl | rfl) <;> decide

/-- Exact production 9-multiply Itoh-Tsujii chain `1 -> 2 -> 3 -> 6 -> 12 -> 5 -> 11 -> 23 -> 24 -> 47`
    computing `a^(2^47 - 1)` (`sync_core_gf48_inv` in `src/core/ocelot_sync_bch.cpp:451-464`). -/
def gf48Pow2Minus1_47 (a : BitVec 48) : BitVec 48 :=
  let x1  := a
  let x2  := gf48Mul (gf48Sq x1) x1
  let x3  := gf48Mul (gf48Sq x2) x1
  let x6  := gf48Mul (iterSq48 3 x3) x3
  let x12 := gf48Mul (iterSq48 6 x6) x6
  let x5  := gf48Mul (iterSq48 2 x3) x2
  let x11 := gf48Mul (iterSq48 5 x6) x5
  let x23 := gf48Mul (iterSq48 11 x12) x11
  let x24 := gf48Mul (iterSq48 12 x12) x12
  gf48Mul (iterSq48 23 x24) x23

/-- Monomial power `a^e` in `GF(2^48)` (`0x2D`) and binary square-and-multiply model of `sync_core_gf48_pow`. -/
def gf48Pow (a : BitVec 48) : Nat → BitVec 48
  | 0 => 1#48
  | n + 1 => gf48Mul (gf48Pow a n) a

def gf48PowBinAux : Nat → BitVec 48 → BitVec 48 → Nat → BitVec 48
  | 0, res, _, _ => res
  | fuel + 1, res, base, e =>
      if e == 0 then res
      else
        let res' := if e % 2 == 1 then gf48Mul res base else res
        let e' := e / 2
        let base' := if e' > 0 then gf48Sq base else base
        gf48PowBinAux fuel res' base' e'

def gf48PowBin (a : BitVec 48) (e : Nat) : BitVec 48 :=
  gf48PowBinAux (e + 1) 1#48 a e

def gf48Inv (a : BitVec 48) : BitVec 48 :=
  if a == 0#48 then 0#48 else gf48Sq (gf48Pow2Minus1_47 a)

private theorem itoh48_plus1 {x ak : BitVec 48} {k : Nat}
    (hk : gf48Mul x ak = iterSq48 k x) :
    gf48Mul x (gf48Mul (gf48Sq ak) x) = iterSq48 (k + 1) x := by
  calc
    gf48Mul x (gf48Mul (gf48Sq ak) x)
        = gf48Mul x (gf48Mul x (gf48Sq ak)) := by rw [gf48Mul_comm (gf48Sq ak) x]
    _ = gf48Mul (gf48Mul x x) (gf48Sq ak) := by rw [← gf48Mul_assoc]
    _ = gf48Mul (gf48Sq x) (gf48Sq ak) := by rw [← gf48Sq_eq_mul_self]
    _ = gf48Sq (gf48Mul x ak) := (gf48Sq_mul x ak).symm
    _ = gf48Sq (iterSq48 k x) := by rw [hk]
    _ = iterSq48 (k + 1) x := rfl

private theorem itoh48_add {x ak am : BitVec 48} {k m : Nat}
    (hk : gf48Mul x ak = iterSq48 k x)
    (hm : gf48Mul x am = iterSq48 m x) :
    gf48Mul x (gf48Mul (iterSq48 m ak) am) = iterSq48 (m + k) x := by
  calc
    gf48Mul x (gf48Mul (iterSq48 m ak) am)
        = gf48Mul (iterSq48 m ak) (gf48Mul x am) := by
            rw [← gf48Mul_assoc, gf48Mul_comm x (iterSq48 m ak), gf48Mul_assoc]
    _ = gf48Mul (iterSq48 m ak) (iterSq48 m x) := by rw [hm]
    _ = iterSq48 m (gf48Mul ak x) := (iterSq48_mul m ak x).symm
    _ = iterSq48 m (gf48Mul x ak) := by rw [gf48Mul_comm ak x]
    _ = iterSq48 m (iterSq48 k x) := by rw [hk]
    _ = iterSq48 (m + k) x := iterSq48_add m k x

private theorem gf48Mul_pow2Minus1_47 (a : BitVec 48) :
    gf48Mul a (gf48Pow2Minus1_47 a) = iterSq48 47 a := by
  unfold gf48Pow2Minus1_47
  dsimp only
  have h1  : gf48Mul a a = iterSq48 1 a := (gf48Sq_eq_mul_self a).symm
  have h2  := itoh48_plus1 h1
  have h3  := itoh48_plus1 h2
  have h6  := itoh48_add h3 h3
  have h12 := itoh48_add h6 h6
  have h5  := itoh48_add h3 h2
  have h11 := itoh48_add h6 h5
  have h23 := itoh48_add h12 h11
  have h24 := itoh48_add h12 h12
  exact itoh48_add h24 h23

theorem gf48Pow_add (a : BitVec 48) (m n : Nat) :
    gf48Pow a (m + n) = gf48Mul (gf48Pow a m) (gf48Pow a n) := by
  induction n with
  | zero =>
      simp [gf48Pow, gf48Mul_one_right]
  | succ k ih =>
      have hsucc : m + (k + 1) = (m + k) + 1 := by omega
      rw [hsucc]
      change gf48Mul (gf48Pow a (m + k)) a = gf48Mul (gf48Pow a m) (gf48Mul (gf48Pow a k) a)
      rw [ih, gf48Mul_assoc]

theorem gf48Pow_two (a : BitVec 48) (k : Nat) :
    gf48Pow (gf48Sq a) k = gf48Pow a (2 * k) := by
  induction k with
  | zero => rfl
  | succ m ih =>
      have h2m : 2 * (m + 1) = (2 * m + 1) + 1 := by omega
      rw [h2m]
      simp only [gf48Pow, gf48Mul_assoc]
      rw [ih, gf48Sq_eq_mul_self]

private theorem gf48PowBinAux_correct :
    ∀ (fuel : Nat) (res base : BitVec 48) (e : Nat),
      e < fuel → gf48PowBinAux fuel res base e = gf48Mul res (gf48Pow base e)
  | 0, _, _, _, hlt => False.elim (Nat.not_lt_zero _ hlt)
  | fuel + 1, res, base, e, hlt => by
      unfold gf48PowBinAux
      cases he0 : (e == 0) with
      | true =>
          have h0 : e = 0 := beq_iff_eq.mp he0
          subst h0
          simp [gf48Pow, gf48Mul_one_right]
      | false =>
          have he_ne : e ≠ 0 := by
            intro h; subst h; cases he0
          have he_div_lt : e / 2 < fuel := by omega
          by_cases hgt : e / 2 > 0
          · simp only [hgt, ↓reduceIte]
            rw [gf48PowBinAux_correct fuel _ (gf48Sq base) (e / 2) he_div_lt, gf48Pow_two]
            cases hodd : (e % 2 == 1) with
            | true =>
                have hm1 : e % 2 = 1 := beq_iff_eq.mp hodd
                have he_eq : e = (2 * (e / 2)) + 1 := by omega
                conv => rhs; arg 2; rw [he_eq]
                simp only [gf48Pow]
                change gf48Mul (gf48Mul res base) (gf48Pow base (2 * (e / 2))) =
                       gf48Mul res (gf48Mul (gf48Pow base (2 * (e / 2))) base)
                rw [gf48Mul_assoc, gf48Mul_comm base (gf48Pow base (2 * (e / 2)))]
            | false =>
                have hm0 : e % 2 = 0 := by
                  have hlt2 : e % 2 < 2 := Nat.mod_lt e (by omega)
                  by_cases h1 : e % 2 = 1
                  · rw [beq_iff_eq.mpr h1] at hodd; cases hodd
                  · omega
                have he_eq : e = 2 * (e / 2) := by omega
                conv => rhs; arg 2; rw [he_eq]
                rfl
          · simp only [hgt, ↓reduceIte]
            have he1 : e = 1 := by omega
            subst he1
            rw [gf48PowBinAux_correct fuel _ base 0 (by omega)]
            simp [gf48Pow, gf48Mul_one_left, gf48Mul_one_right]

theorem gf48PowBin_eq_pow (a : BitVec 48) (e : Nat) :
    gf48PowBin a e = gf48Pow a e := by
  unfold gf48PowBin
  rw [gf48PowBinAux_correct (e + 1) 1#48 a e (Nat.lt_succ_self e), gf48Mul_one_left]

theorem gf48_0x2d_field_mul_inv (a : BitVec 48) (ha : a ≠ 0#48) :
    gf48Mul a (gf48Inv a) = 1#48 := by
  have hbeq : (a == 0#48) = false := beq_false_of_ne ha
  have hinv : gf48Inv a = gf48Sq (gf48Pow2Minus1_47 a) := by simp [gf48Inv, hbeq]
  rw [hinv]
  let w := gf48Sq (gf48Pow2Minus1_47 a)
  let e := gf48Mul a w
  have hae : gf48Mul a e = a := by
    calc
      gf48Mul a e = gf48Mul a (gf48Mul a (gf48Sq (gf48Pow2Minus1_47 a))) := rfl
      _ = gf48Mul (gf48Mul a a) (gf48Sq (gf48Pow2Minus1_47 a)) := (gf48Mul_assoc _ _ _).symm
      _ = gf48Mul (gf48Sq a) (gf48Sq (gf48Pow2Minus1_47 a)) := by rw [← gf48Sq_eq_mul_self]
      _ = gf48Sq (gf48Mul a (gf48Pow2Minus1_47 a)) := (gf48Sq_mul _ _).symm
      _ = gf48Sq (iterSq48 47 a) := by rw [gf48Mul_pow2Minus1_47]
      _ = iterSq48 48 a := rfl
      _ = a := gf48_fermat_2_pow_48 a
  have he_idem : gf48Sq e ^^^ e = 0#48 := by
    have hsq : gf48Sq e = e := by
      calc
        gf48Sq e = gf48Mul e e := gf48Sq_eq_mul_self e
        _ = gf48Mul (gf48Mul a w) e := rfl
        _ = gf48Mul (gf48Mul w a) e := by rw [gf48Mul_comm a w]
        _ = gf48Mul w (gf48Mul a e) := gf48Mul_assoc w a e
        _ = gf48Mul w a := by rw [hae]
        _ = e := gf48Mul_comm w a
    rw [hsq, BitVec.xor_self]
  rcases (gf48_artin_schreier_kernel e).mp he_idem with he0 | he1
  · rw [he0, gf48Mul_zero_right] at hae
    exact False.elim (ha hae.symm)
  · exact he1

theorem gf48Mul_eq_zero_iff (a b : BitVec 48) :
    gf48Mul a b = 0#48 ↔ (a = 0#48 ∨ b = 0#48) := by
  constructor
  · intro hab
    by_cases ha : a = 0#48
    · exact Or.inl ha
    · right
      calc
        b = gf48Mul 1#48 b := (gf48Mul_one_left b).symm
        _ = gf48Mul (gf48Mul (gf48Inv a) a) b := by
            rw [gf48Mul_comm (gf48Inv a) a, gf48_0x2d_field_mul_inv a ha]
        _ = gf48Mul (gf48Inv a) (gf48Mul a b) := gf48Mul_assoc _ _ _
        _ = gf48Mul (gf48Inv a) 0#48 := by rw [hab]
        _ = 0#48 := gf48Mul_zero_right _
  · rintro (rfl | rfl)
    · exact gf48Mul_zero_left b
    · exact gf48Mul_zero_right a

/-- Theorem (`irreducible_x48_x5_x3_x2_1`):
    Certifies multiplicative inversion `gf48Inv` across all `2^48 - 1` nonzero elements of
    `GF(2^48)` (`0x2D`) and proves that `P_48(x) = x^48 + x^5 + x^3 + x^2 + 1` admits no
    nontrivial factorization `A(x) * B(x) = P_48(x)` over `F_2[x]`. -/
theorem irreducible_x48_x5_x3_x2_1 :
    (∀ a : BitVec 48, a ≠ 0#48 → gf48Mul a (gf48Inv a) = 1#48) ∧
    (∀ a b : BitVec 48, a ≠ 0#48 → b ≠ 0#48 → clmul48 a b ≠ kPoly0x2D_96) := by
  refine ⟨gf48_0x2d_field_mul_inv, ?_⟩
  intro a b ha hb hfac
  have hmodP : polyMod0x2D kPoly0x2D_96 = 0#48 := by decide
  have hmul0 : gf48Mul a b = 0#48 := by
    rw [gf48Mul_eq_polyMod_clmul, hfac, hmodP]
  rcases (gf48Mul_eq_zero_iff a b).mp hmul0 with rfl | rfl
  · exact ha rfl
  · exact hb rfl


/-! ### 5. Verbatim Production `kSyncSqSpreadNib[16]`, `clmul4x4`, and `pack_nibble48_lut` Equivalence (`OCE-09`) -/

/-- Verbatim 16-entry nibble-interleave table `kSyncSqSpreadNib[16]` (`src/internal/ocelot_sync_tables.hpp:38-41`). -/
def kSyncSqSpreadNib : Array (BitVec 8) := #[
  0x00#8, 0x01#8, 0x04#8, 0x05#8, 0x10#8, 0x11#8, 0x14#8, 0x15#8,
  0x40#8, 0x41#8, 0x44#8, 0x45#8, 0x50#8, 0x51#8, 0x54#8, 0x55#8
]

def syncSqSpreadNib (n : BitVec 4) : BitVec 8 :=
  kSyncSqSpreadNib.getD n.toNat 0#8

/-- Verbatim `4x4 -> 8` carryless polynomial product `g_sync_tbl.clmul4x4[a][b]` (`src/internal/ocelot_sync_tables.hpp:246-254`). -/
def syncClmul4x4 (a b : BitVec 4) : BitVec 8 :=
  let a8 := a.zeroExtend 8
  (if b.getLsbD 0 then a8 else 0#8) ^^^
  (if b.getLsbD 1 then a8 <<< 1 else 0#8) ^^^
  (if b.getLsbD 2 then a8 <<< 2 else 0#8) ^^^
  (if b.getLsbD 3 then a8 <<< 3 else 0#8)

theorem syncSqSpreadNib_and_clmul4x4_diag_eq (n : BitVec 4) :
    syncSqSpreadNib n = (gf48Spread24 (n.zeroExtend 24)).truncate 8 ∧
    syncClmul4x4 n n = syncSqSpreadNib n := by
  have hall1 : (List.range 16).all (fun v =>
      syncSqSpreadNib (BitVec.ofNat 4 v) ==
      (gf48Spread24 ((BitVec.ofNat 4 v).zeroExtend 24)).truncate 8) = true := by decide
  have hall2 : (List.range 16).all (fun v =>
      syncClmul4x4 (BitVec.ofNat 4 v) (BitVec.ofNat 4 v) ==
      syncSqSpreadNib (BitVec.ofNat 4 v)) = true := by decide
  have h1 := of_range_all hall1 n.toNat n.isLt
  have h2 := of_range_all hall2 n.toNat n.isLt
  exact ⟨by simpa using beq_iff_eq.mp h1, by simpa using beq_iff_eq.mp h2⟩

theorem syncSqSpreadNib_xor (a b : BitVec 4) :
    syncSqSpreadNib (a ^^^ b) = syncSqSpreadNib a ^^^ syncSqSpreadNib b := by
  rw [(syncSqSpreadNib_and_clmul4x4_diag_eq (a ^^^ b)).1,
      (syncSqSpreadNib_and_clmul4x4_diag_eq a).1,
      (syncSqSpreadNib_and_clmul4x4_diag_eq b).1,
      bv_zeroExtend_xor, gf48Spread24_xor, bv_truncate_xor]

/-- Production nibble-table 24->48 bit-spread (`sync_gf48_sqr_ce` & SIMD `PSHUFB`/`TBL` kernels). -/
def gf48Spread24NibLut (x : BitVec 24) : BitVec 48 :=
  (syncSqSpreadNib (x.truncate 4)).zeroExtend 48 ^^^
  (((syncSqSpreadNib ((x >>> 4).truncate 4)).zeroExtend 48) <<< 8) ^^^
  (((syncSqSpreadNib ((x >>> 8).truncate 4)).zeroExtend 48) <<< 16) ^^^
  (((syncSqSpreadNib ((x >>> 12).truncate 4)).zeroExtend 48) <<< 24) ^^^
  (((syncSqSpreadNib ((x >>> 16).truncate 4)).zeroExtend 48) <<< 32) ^^^
  (((syncSqSpreadNib ((x >>> 20).truncate 4)).zeroExtend 48) <<< 40)

theorem gf48Spread24NibLut_eq_gf48Spread24 (x : BitVec 24) :
    gf48Spread24NibLut x = gf48Spread24 x := by
  have hl0 : gf48Spread24NibLut 0#24 = 0#48 := by decide
  have hlx : ∀ u v : BitVec 24, gf48Spread24NibLut (u ^^^ v) = gf48Spread24NibLut u ^^^ gf48Spread24NibLut v := by
    intro u v
    unfold gf48Spread24NibLut
    simp only [bv_ushiftRight_xor, bv_truncate_xor, syncSqSpreadNib_xor, bv_shiftLeft_xor]
    apply BitVec.eq_of_getLsbD_eq
    intro i _hi
    simp only [BitVec.getLsbD_xor]
    generalize ((syncSqSpreadNib (u.truncate 4)).zeroExtend 48).getLsbD i = a0
    generalize ((syncSqSpreadNib (v.truncate 4)).zeroExtend 48).getLsbD i = b0
    generalize (((syncSqSpreadNib ((u >>> 4).truncate 4)).zeroExtend 48) <<< 8).getLsbD i = a1
    generalize (((syncSqSpreadNib ((v >>> 4).truncate 4)).zeroExtend 48) <<< 8).getLsbD i = b1
    generalize (((syncSqSpreadNib ((u >>> 8).truncate 4)).zeroExtend 48) <<< 16).getLsbD i = a2
    generalize (((syncSqSpreadNib ((v >>> 8).truncate 4)).zeroExtend 48) <<< 16).getLsbD i = b2
    generalize (((syncSqSpreadNib ((u >>> 12).truncate 4)).zeroExtend 48) <<< 24).getLsbD i = a3
    generalize (((syncSqSpreadNib ((v >>> 12).truncate 4)).zeroExtend 48) <<< 24).getLsbD i = b3
    generalize (((syncSqSpreadNib ((u >>> 16).truncate 4)).zeroExtend 48) <<< 32).getLsbD i = a4
    generalize (((syncSqSpreadNib ((v >>> 16).truncate 4)).zeroExtend 48) <<< 32).getLsbD i = b4
    generalize (((syncSqSpreadNib ((u >>> 20).truncate 4)).zeroExtend 48) <<< 40).getLsbD i = a5
    generalize (((syncSqSpreadNib ((v >>> 20).truncate 4)).zeroExtend 48) <<< 40).getLsbD i = b5
    cases a0 <;> cases b0 <;> cases a1 <;> cases b1 <;> cases a2 <;> cases b2 <;>
      cases a3 <;> cases b3 <;> cases a4 <;> cases b4 <;> cases a5 <;> cases b5 <;> rfl
  refine f2_linear_eq_of_basis gf48Spread24NibLut gf48Spread24 hl0 (by decide) hlx gf48Spread24_xor ?_ x
  have hall : (List.range 24).all
      (fun i => gf48Spread24NibLut (bvBasis 24 i) == gf48Spread24 (bvBasis 24 i)) = true := by decide
  intro i hi
  exact beq_iff_eq.mp (of_range_all hall i hi)

def gf48SqNibLut (a : BitVec 48) : BitVec 48 :=
  let lo : BitVec 48 := gf48Spread24NibLut (a.truncate 24)
  let hi : BitVec 48 := gf48Spread24NibLut ((a >>> 24).truncate 24)
  gf48Fold96 (lo.zeroExtend 96 ^^^ (hi.zeroExtend 96 <<< 48))

theorem gf48SqNibLut_eq_gf48Sq (a : BitVec 48) : gf48SqNibLut a = gf48Sq a := by
  unfold gf48SqNibLut gf48Sq
  rw [gf48Spread24NibLut_eq_gf48Spread24, gf48Spread24NibLut_eq_gf48Spread24]

/-- Verbatim `12 x 16` nibble-packed `F_2`-linear operator generator `pack_nibble48_lut`
    (`src/internal/ocelot_sync_tables.hpp:198-207`, used for `frob_nibble`, `as_nibble`, `pi1_nibble`). -/
def packNibble48Entry (basisImg : Nat → BitVec 48) (nib : Nat) (m : BitVec 4) : BitVec 48 :=
  (if m.getLsbD 0 then basisImg (nib * 4 + 0) else 0#48) ^^^
  (if m.getLsbD 1 then basisImg (nib * 4 + 1) else 0#48) ^^^
  (if m.getLsbD 2 then basisImg (nib * 4 + 2) else 0#48) ^^^
  (if m.getLsbD 3 then basisImg (nib * 4 + 3) else 0#48)

def evalNibble48Aux (basisImg : Nat → BitVec 48) (a : BitVec 48) : Nat → BitVec 48
  | 0 => 0#48
  | nib + 1 =>
    evalNibble48Aux basisImg a nib ^^^
    packNibble48Entry basisImg nib ((a >>> (nib * 4)).truncate 4)

def evalNibble48Lut (basisImg : Nat → BitVec 48) (a : BitVec 48) : BitVec 48 :=
  evalNibble48Aux basisImg a 12

private theorem packNibble48Entry_zero (basisImg : Nat → BitVec 48) (nib : Nat) :
    packNibble48Entry basisImg nib 0#4 = 0#48 := by
  simp [packNibble48Entry]

private theorem packNibble48Entry_xor (basisImg : Nat → BitVec 48) (nib : Nat) (m1 m2 : BitVec 4) :
    packNibble48Entry basisImg nib (m1 ^^^ m2) =
    packNibble48Entry basisImg nib m1 ^^^ packNibble48Entry basisImg nib m2 := by
  unfold packNibble48Entry
  rw [bv_ite_xor_bit, bv_ite_xor_bit, bv_ite_xor_bit, bv_ite_xor_bit]
  apply BitVec.eq_of_getLsbD_eq
  intro i _hi
  simp only [BitVec.getLsbD_xor]
  generalize (if m1.getLsbD 0 then basisImg (nib * 4 + 0) else 0#48).getLsbD i = a0
  generalize (if m2.getLsbD 0 then basisImg (nib * 4 + 0) else 0#48).getLsbD i = b0
  generalize (if m1.getLsbD 1 then basisImg (nib * 4 + 1) else 0#48).getLsbD i = a1
  generalize (if m2.getLsbD 1 then basisImg (nib * 4 + 1) else 0#48).getLsbD i = b1
  generalize (if m1.getLsbD 2 then basisImg (nib * 4 + 2) else 0#48).getLsbD i = a2
  generalize (if m2.getLsbD 2 then basisImg (nib * 4 + 2) else 0#48).getLsbD i = b2
  generalize (if m1.getLsbD 3 then basisImg (nib * 4 + 3) else 0#48).getLsbD i = a3
  generalize (if m2.getLsbD 3 then basisImg (nib * 4 + 3) else 0#48).getLsbD i = b3
  cases a0 <;> cases b0 <;> cases a1 <;> cases b1 <;>
    cases a2 <;> cases b2 <;> cases a3 <;> cases b3 <;> rfl

private theorem evalNibble48Lut_zero (basisImg : Nat → BitVec 48) :
    evalNibble48Lut basisImg 0#48 = 0#48 := by
  unfold evalNibble48Lut
  have haux : ∀ k, evalNibble48Aux basisImg 0#48 k = 0#48 := by
    intro k
    induction k with
    | zero => rfl
    | succ m ih => simp [evalNibble48Aux, ih, packNibble48Entry_zero]
  exact haux 12

private theorem evalNibble48Lut_xor (basisImg : Nat → BitVec 48) (a b : BitVec 48) :
    evalNibble48Lut basisImg (a ^^^ b) = evalNibble48Lut basisImg a ^^^ evalNibble48Lut basisImg b := by
  unfold evalNibble48Lut
  have haux : ∀ k, evalNibble48Aux basisImg (a ^^^ b) k = evalNibble48Aux basisImg a k ^^^ evalNibble48Aux basisImg b k := by
    intro k
    induction k with
    | zero => simp [evalNibble48Aux]
    | succ m ih =>
      simp only [evalNibble48Aux, ih, bv_ushiftRight_xor, bv_truncate_xor, packNibble48Entry_xor, bv_xor_xor_comm]
  exact haux 12

/-- Exact equivalence of `frob_nibble` (`pack_nibble48_lut` applied to Frobenius basis images) with
    `iterSq48 s a` (`a^{2^s}`) across all Frobenius shifts `s` (including all 10 production
    `kFrobShifts = {1, 2, 3, 4, 5, 6, 11, 12, 18, 23}`) and all `2^48` elements `a`. -/
theorem frobNibble48Lut_eq_iterSq48 (s : Nat) (a : BitVec 48) :
    evalNibble48Lut (fun b => iterSq48 s (bvBasis 48 b)) a = iterSq48 s a := by
  let f := evalNibble48Lut (fun b => iterSq48 s (bvBasis 48 b))
  refine f2_linear_eq_of_basis f (iterSq48 s)
    (evalNibble48Lut_zero _) (iterSq48_zero s)
    (evalNibble48Lut_xor _) (iterSq48_xor s) ?_ a
  intro i hi
  -- Each standard basis bit `i < 48` activates strictly `nib = i / 4`, `k = i % 4` (`nib * 4 + k = i`).
  have hbasis_id :
      ∀ (g : Nat → BitVec 48), evalNibble48Lut g (bvBasis 48 i) = g i := by
    intro g
    -- Express via the 48-indicator selection on `bvBasis 48 i`
    have hind : ∀ k ≤ 12,
        evalNibble48Aux g (bvBasis 48 i) k =
        if i < k * 4 then g i else 0#48 := by
      intro k hk
      induction k with
      | zero => simp [evalNibble48Aux]
      | succ m ih =>
        simp only [evalNibble48Aux, ih (by omega)]
        by_cases him : i < m * 4
        · have him1 : i < (m + 1) * 4 := by omega
          have hnib0 : ((bvBasis 48 i >>> (m * 4)).truncate 4) = 0#4 := by
            have hall0 : (List.range 48).all (fun idx =>
                (List.range 12).all (fun nb =>
                  !(decide (idx < nb * 4)) || (((bvBasis 48 idx >>> (nb * 4)).truncate 4) == 0#4))) = true := by decide
            have h1 := of_range_all hall0 i hi
            have h2 := of_range_all h1 m (by omega)
            simp [him] at h2
            exact h2
          simp [him, him1, hnib0, packNibble48Entry_zero]
        · by_cases him1 : i < (m + 1) * 4
          · simp only [him, ite_false, BitVec.zero_xor, him1, ite_true]
            have hrem : i = m * 4 + (i % 4) ∧ i % 4 < 4 := ⟨by omega, by omega⟩
            have hbits :
                ∀ r < 4, (((bvBasis 48 i >>> (m * 4)).truncate 4).getLsbD r) = decide (r = i % 4) := by
              intro r hr
              have hallb : (List.range 48).all (fun idx =>
                  (List.range 12).all (fun nb =>
                    (List.range 4).all (fun rr =>
                      !(decide (nb * 4 ≤ idx ∧ idx < (nb + 1) * 4)) ||
                      ((((bvBasis 48 idx >>> (nb * 4)).truncate 4).getLsbD rr) == decide (rr = idx % 4))))) = true := by decide
              have h1 := of_range_all hallb i hi
              have h2 := of_range_all h1 m (by omega)
              have h3 := of_range_all h2 r hr
              have hrange : m * 4 ≤ i ∧ i < (m + 1) * 4 := ⟨by omega, him1⟩
              simp [hrange] at h3
              simpa using h3
            unfold packNibble48Entry
            rw [hbits 0 (by omega), hbits 1 (by omega), hbits 2 (by omega), hbits 3 (by omega)]
            rcases hrem with ⟨hi_eq, hmod4⟩
            match hcase : i % 4 with
            | 0 => rw [hcase] at hi_eq; simp [← hi_eq]
            | 1 => rw [hcase] at hi_eq; simp [← hi_eq]
            | 2 => rw [hcase] at hi_eq; simp [← hi_eq]
            | 3 => rw [hcase] at hi_eq; simp [← hi_eq]
            | n + 4 => omega
          · have hnib0 : ((bvBasis 48 i >>> (m * 4)).truncate 4) = 0#4 := by
              have hall0 : (List.range 48).all (fun idx =>
                  (List.range 12).all (fun nb =>
                    !(decide ((nb + 1) * 4 ≤ idx)) || (((bvBasis 48 idx >>> (nb * 4)).truncate 4) == 0#4))) = true := by decide
              have h1 := of_range_all hall0 i hi
              have h2 := of_range_all h1 m (by omega)
              have hge : (m + 1) * 4 ≤ i := by omega
              simp [hge] at h2
              exact h2
            simp [him, him1, hnib0, packNibble48Entry_zero]
    unfold evalNibble48Lut
    rw [hind 12 (Nat.le_refl 12)]
    simp [hi]
  exact hbasis_id (fun b => iterSq48 s (bvBasis 48 b))

end OcelotBounds
