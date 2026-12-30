/-
  OcelotBounds/Gf64Poly0x1B.lean
  Machine-checked GF(2^64) algebra over P(T) = T^64 + T^4 + T^3 + T + 1 (0x1B):
    1. `irreducible_x64_x4_x3_x_1`: No nontrivial factorization A(T) * B(T) = T^64 + T^4 + T^3 + T + 1
       exists over F_2[T].
    2. `gf64_0x1b_clmul_reduction_exact`: Exact equivalence of 2-VPCLMULQDQ + 4-bit top-nibble
       reduction (`gf64ClmulReduce`) and O(1) byte-spread squaring (`gf64Sq`) with Euclidean
       polynomial reduction mod (T^64 + T^4 + T^3 + T + 1).
    3. `gf64_0x1b_frobenius_linear`: Commutative characteristic-2 field structure, Frobenius
       linearity `(a ^^^ b)^2 = a^2 ^^^ b^2`, and multiplicative homomorphism `(a * b)^2 = a^2 * b^2`.
    4. `gf64_0x1b_trace_eq_bit63_xor_bit61`: Exact identity `\sum_{k=0}^{63} h^{2^k} = h[63] ^^^ h[61]`
       (mask `0xA000000000000000`).
    5. `gf64_0x1b_artin_schreier_right_inverse`: Certifies the verbatim production 512-byte
       `kArtinSchreierH[64]` right-inverse table: for every trace-zero `h`, `(H_AS h)^2 ^^^ (H_AS h) = h`
       with canonical bit-0 pinning `(H_AS h)[0] = 0`, and kernel `{u : u^2 ^^^ u = 0} = {0, 1}`.
    6. `gf64_0x1b_field_mul_inv`: Certifies the exact production 10-multiply (plus 63 squarings)
       Itoh-Tsujii inversion chain `gf64Inv`: `∀ a ≠ 0, gf64Mul a (gf64Inv a) = 1` (and zero zero-divisors).
-/

namespace OcelotBounds

set_option maxRecDepth 200000
set_option maxHeartbeats 800000

/-! ### 1. Production Constants & `.rodata` Tables (`ocelot_kernels.hpp`, `ocelot_gf64.hpp`) -/

def kGf64PolyLow : BitVec 64 := 0x1B#64
def kGf64TraceMask64 : BitVec 64 := 0xA000000000000000#64
def kPoly0x1B_128 : BitVec 128 := (1#128 <<< 64) ^^^ 0x1B#128

/-- Verbatim 64-entry Artin-Schreier right-inverse basis `kArtinSchreierH[64]` (`512 B` in `.rodata`). -/
def kArtinSchreierH : Array (BitVec 64) := #[
  0x19C9369F278ADC02#64, 0x84B2B22AB2383EE4#64, 0x84B2B22AB2383EE6#64, 0x9D7B84B495B3E3F6#64,
  0x84B2B22AB2383EE2#64, 0x37C470B49213F790#64, 0x9D7B84B495B3E3FE#64, 0x0001000A0105137C#64,
  0x84B2B22AB2383EF2#64, 0x368E964A8EDCE1FC#64, 0x37C470B49213F7B0#64, 0x19C9368E278FDF4C#64,
  0x9D7B84B495B3E3BE#64, 0x2E4DA23CBC7D4570#64, 0x0001000A010513FC#64, 0x84F35772BAC24232#64,
  0x84B2B22AB2383FF2#64, 0x37C570BA9314E4FC#64, 0x368E964A8EDCE3FC#64, 0xB377C390213CDB0E#64,
  0x37C470B49213F3B0#64, 0x85ED5A3AA99C24F2#64, 0x19C9368E278FD74C#64, 0xAABFF0000780000E#64,
  0x9D7B84B495B3F3BE#64, 0x84B6B3DAB03038F2#64, 0x2E4DA23CBC7D6570#64, 0x000511EA03494FFC#64,
  0x0001000A010553FC#64, 0xAE0C0220343C6C0E#64, 0x84F35772BAC2C232#64, 0x800000008000000E#64,
  0x84B2B22AB2393FF2#64, 0xB376C29C202BC97E#64, 0x37C570BA9316E4FC#64, 0x9C3062488879E6CE#64,
  0x368E964A8ED8E3FC#64, 0x0041E42C08E47E70#64, 0xB377C3902134DB0E#64, 0x85B9B108A60F56CE#64,
  0x37C470B49203F3B0#64, 0x19DD3B6E21F3CB4C#64, 0x85ED5A3AA9BC24F2#64, 0x198DDF682C428AC0#64,
  0x19C9368E27CFD74C#64, 0x04B7C68431CA84B0#64, 0xAABFF0000700000E#64, 0x8040655489FFEFBE#64,
  0x9D7B84B494B3F3BE#64, 0x18C1354E32BFA74C#64, 0x84B6B3DAB23038F2#64, 0xAAF613CC0F74627E#64,
  0x2E4DA23CB87D6570#64, 0x3248B3D6B3342A8C#64, 0x000511EA0B494FFC#64, 0xB60813C00E70700E#64,
  0x0001000A110553FC#64, 0x1E0D022A05393FFC#64, 0xAE0C0220143C6C0E#64, 0x0E0C0220143C6C00#64,
  0x84F35772FAC2C232#64, 0xC041E55948FBFDCE#64, 0x800000000000000E#64, 0x0000000000000000#64
]

/-- Verbatim 16-entry top-nibble reduction table `kGf64RedTopNib[16]` (`ocelot_gf64.hpp`). -/
def kGf64RedTopNib : Array (BitVec 64) := #[
  0x0000#64, 0x001B#64, 0x002D#64, 0x0036#64,
  0x005A#64, 0x0041#64, 0x0077#64, 0x006C#64,
  0x00AF#64, 0x00B4#64, 0x0082#64, 0x0099#64,
  0x00F5#64, 0x00EE#64, 0x00D8#64, 0x00C3#64
]

/-! ### 2. Reusable `BitVec` F_2-Linearity & Basis-Decomposition Machinery -/

theorem bv_xor_xor_comm {w : Nat} (a b c d : BitVec w) :
    (a ^^^ b) ^^^ (c ^^^ d) = (a ^^^ c) ^^^ (b ^^^ d) := by
  rw [BitVec.xor_assoc, ← BitVec.xor_assoc b c d, BitVec.xor_comm b c,
      BitVec.xor_assoc c b d, ← BitVec.xor_assoc]

theorem bv_ite_xor_bit {w1 w2 : Nat} (a b : BitVec w1) (k : Nat) (M : BitVec w2) :
    (if (a ^^^ b).getLsbD k then M else 0#w2) =
      (if a.getLsbD k then M else 0#w2) ^^^ (if b.getLsbD k then M else 0#w2) := by
  simp only [BitVec.getLsbD_xor]
  cases a.getLsbD k <;> cases b.getLsbD k <;> simp

theorem bv_shiftLeft_xor {w : Nat} (a b : BitVec w) (k : Nat) :
    (a ^^^ b) <<< k = (a <<< k) ^^^ (b <<< k) := by
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_shiftLeft, BitVec.getLsbD_xor, hi, decide_true, Bool.true_and]
  cases a.getLsbD (i - k) <;> cases b.getLsbD (i - k) <;> cases decide (i < k) <;> rfl

theorem bv_ushiftRight_xor {w : Nat} (a b : BitVec w) (k : Nat) :
    (a ^^^ b) >>> k = (a >>> k) ^^^ (b >>> k) := by
  apply BitVec.eq_of_getLsbD_eq
  intro i _hi
  simp

theorem bv_truncate_xor {w v : Nat} (a b : BitVec w) :
    (a ^^^ b).truncate v = a.truncate v ^^^ b.truncate v := by
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp [hi]

theorem bv_zeroExtend_xor {w v : Nat} (a b : BitVec w) :
    (a ^^^ b).zeroExtend v = a.zeroExtend v ^^^ b.zeroExtend v :=
  bv_truncate_xor a b

theorem bv_and_xor {w : Nat} (a b M : BitVec w) :
    (a ^^^ b) &&& M = (a &&& M) ^^^ (b &&& M) := by
  apply BitVec.eq_of_getLsbD_eq
  intro i _hi
  simp only [BitVec.getLsbD_and, BitVec.getLsbD_xor]
  cases a.getLsbD i <;> cases b.getLsbD i <;> cases M.getLsbD i <;> rfl

def bvBasis (w i : Nat) : BitVec w := (1#w) <<< i

def bvPrefix (w : Nat) (x : BitVec w) : Nat → BitVec w
  | 0 => 0#w
  | k + 1 => bvPrefix w x k ^^^ (if x.getLsbD k then bvBasis w k else 0#w)

private theorem nat_testBit_one (m : Nat) : (1 : Nat).testBit m = decide (m = 0) := by
  cases m with
  | zero => rfl
  | succ n =>
    rw [Nat.testBit_succ]
    simp

private theorem bvBasis_getLsbD {w : Nat} (k j : Nat) (hj : j < w) :
    (bvBasis w k).getLsbD j = decide (j = k) := by
  unfold bvBasis
  rw [BitVec.getLsbD_shiftLeft]
  simp only [hj, decide_true, Bool.true_and]
  by_cases hlt : j < k
  · have hne : j ≠ k := by omega
    simp [hlt, hne]
  · have hsub_lt : j - k < w := by omega
    change (!decide (j < k) && (BitVec.ofNat w 1).getLsbD (j - k)) = decide (j = k)
    rw [BitVec.getLsbD_ofNat, nat_testBit_one]
    simp only [hlt, decide_false, Bool.not_false, hsub_lt, decide_true, Bool.true_and]
    by_cases heq : j = k
    · subst heq; simp
    · have hnz : j - k ≠ 0 := by omega
      simp [heq, hnz]

private theorem bvPrefix_getLsbD {w : Nat} (x : BitVec w) (k j : Nat) (hj : j < w) :
    (bvPrefix w x k).getLsbD j = (decide (j < k) && x.getLsbD j) := by
  induction k with
  | zero => simp [bvPrefix]
  | succ m ih =>
    simp only [bvPrefix, BitVec.getLsbD_xor, ih]
    by_cases hjm : j < m
    · have hjm1 : j < m + 1 := by omega
      have hne : j ≠ m := by omega
      cases hxm : x.getLsbD m <;> simp [hjm, hjm1, hne, bvBasis_getLsbD m j hj]
    · by_cases heq : j = m
      · subst heq
        have hlt1 : j < j + 1 := by omega
        cases x.getLsbD j <;> simp [hlt1, bvBasis_getLsbD j j hj]
      · have hgt : ¬(j < m + 1) := by omega
        cases hxm : x.getLsbD m <;> simp [hjm, hgt, heq, bvBasis_getLsbD m j hj]

theorem bvPrefix_full {w : Nat} (x : BitVec w) : bvPrefix w x w = x := by
  apply BitVec.eq_of_getLsbD_eq
  intro j hj
  rw [bvPrefix_getLsbD x w j hj]
  simp [hj]

/-- Core F_2-linearity principle: two F_2-linear maps `BitVec w1 -> BitVec w2` agreeing on
    the `w1` standard basis vectors `1 <<< i` (`i < w1`) are equal on all `2^w1` bitvectors. -/
theorem f2_linear_eq_of_basis {w1 w2 : Nat}
    (f g : BitVec w1 → BitVec w2)
    (hf0 : f 0#w1 = 0#w2)
    (hg0 : g 0#w1 = 0#w2)
    (hfx : ∀ a b, f (a ^^^ b) = f a ^^^ f b)
    (hgx : ∀ a b, g (a ^^^ b) = g a ^^^ g b)
    (hbasis : ∀ i, i < w1 → f (bvBasis w1 i) = g (bvBasis w1 i)) :
    ∀ x : BitVec w1, f x = g x := by
  intro x
  have hpref : ∀ k, k ≤ w1 → f (bvPrefix w1 x k) = g (bvPrefix w1 x k) := by
    intro k hk
    induction k with
    | zero =>
      simp [bvPrefix, hf0, hg0]
    | succ m ih =>
      simp only [bvPrefix, hfx, hgx]
      rw [ih (by omega)]
      cases x.getLsbD m with
      | false => simp [hf0, hg0]
      | true =>
        simp only [ite_true]
        rw [hbasis m (by omega)]
  have hfull := hpref w1 (Nat.le_refl w1)
  rw [bvPrefix_full] at hfull
  exact hfull

theorem of_range_all {n : Nat} {p : Nat → Bool}
    (hall : (List.range n).all p = true) : ∀ i, i < n → p i = true := by
  intro i hi
  exact List.all_eq_true.mp hall i (List.mem_range.mpr hi)

/-! ### 3. GF(2^64) (`0x1B`) Multiplication, Commutative Ring Structure & CLMUL Reduction -/

/-- Multiplication by `T` in `F_2[T] / (T^64 + T^4 + T^3 + T + 1)`. -/
def gf64MulT (x : BitVec 64) : BitVec 64 :=
  (x <<< 1) ^^^ (if x.getLsbD 63 then kGf64PolyLow else 0#64)

theorem gf64MulT_zero : gf64MulT 0#64 = 0#64 := by rfl

theorem gf64MulT_xor (a b : BitVec 64) :
    gf64MulT (a ^^^ b) = gf64MulT a ^^^ gf64MulT b := by
  unfold gf64MulT
  rw [bv_shiftLeft_xor, bv_ite_xor_bit, bv_xor_xor_comm]

/-- Iterated `T^k * x` in `GF(2^64)` (`0x1B`). -/
def iterMulT : Nat → BitVec 64 → BitVec 64
  | 0, x => x
  | k + 1, x => gf64MulT (iterMulT k x)

theorem iterMulT_zero (k : Nat) : iterMulT k 0#64 = 0#64 := by
  induction k with
  | zero => rfl
  | succ m ih => simp [iterMulT, ih, gf64MulT_zero]

theorem iterMulT_xor (k : Nat) (a b : BitVec 64) :
    iterMulT k (a ^^^ b) = iterMulT k a ^^^ iterMulT k b := by
  induction k with
  | zero => rfl
  | succ m ih => simp [iterMulT, ih, gf64MulT_xor]

theorem iterMulT_add (i j : Nat) (x : BitVec 64) :
    iterMulT i (iterMulT j x) = iterMulT (i + j) x := by
  induction i with
  | zero => simp [iterMulT]
  | succ m ih =>
    have hadd : m + 1 + j = (m + j) + 1 := by omega
    rw [hadd]
    simp [iterMulT, ih]

theorem iterMulT_comm (i j : Nat) (x : BitVec 64) :
    iterMulT i (iterMulT j x) = iterMulT j (iterMulT i x) := by
  rw [iterMulT_add, iterMulT_add, Nat.add_comm]

/-- Partial polynomial sum `\sum_{i=0}^{k-1} b_i T^i a` in `GF(2^64)` (`0x1B`). -/
def gf64MulAux (a b : BitVec 64) : Nat → BitVec 64
  | 0 => 0#64
  | k + 1 => gf64MulAux a b k ^^^ (if b.getLsbD k then iterMulT k a else 0#64)

/-- Canonical `GF(2^64)` (`0x1B`) multiplication `a * b mod (T^64 + T^4 + T^3 + T + 1)`. -/
def gf64Mul (a b : BitVec 64) : BitVec 64 :=
  gf64MulAux a b 64

private theorem gf64MulAux_zero_left (b : BitVec 64) (k : Nat) :
    gf64MulAux 0#64 b k = 0#64 := by
  induction k with
  | zero => rfl
  | succ m ih =>
    simp [gf64MulAux, ih, iterMulT_zero]

theorem gf64Mul_zero_left (b : BitVec 64) : gf64Mul 0#64 b = 0#64 :=
  gf64MulAux_zero_left b 64

private theorem gf64MulAux_zero_right (a : BitVec 64) (k : Nat) :
    gf64MulAux a 0#64 k = 0#64 := by
  induction k with
  | zero => rfl
  | succ m ih => simp [gf64MulAux, ih]

theorem gf64Mul_zero_right (a : BitVec 64) : gf64Mul a 0#64 = 0#64 :=
  gf64MulAux_zero_right a 64

private theorem gf64MulAux_xor_left (a1 a2 b : BitVec 64) (k : Nat) :
    gf64MulAux (a1 ^^^ a2) b k = gf64MulAux a1 b k ^^^ gf64MulAux a2 b k := by
  induction k with
  | zero => simp [gf64MulAux]
  | succ m ih =>
    simp only [gf64MulAux, ih]
    cases b.getLsbD m with
    | false => simp
    | true =>
      simp only [ite_true, iterMulT_xor]
      exact bv_xor_xor_comm _ _ _ _

theorem gf64Mul_xor_left (a1 a2 b : BitVec 64) :
    gf64Mul (a1 ^^^ a2) b = gf64Mul a1 b ^^^ gf64Mul a2 b :=
  gf64MulAux_xor_left a1 a2 b 64

private theorem gf64MulAux_xor_right (a b1 b2 : BitVec 64) (k : Nat) :
    gf64MulAux a (b1 ^^^ b2) k = gf64MulAux a b1 k ^^^ gf64MulAux a b2 k := by
  induction k with
  | zero => simp [gf64MulAux]
  | succ m ih =>
    simp only [gf64MulAux, ih, bv_ite_xor_bit]
    exact bv_xor_xor_comm _ _ _ _

theorem gf64Mul_xor_right (a b1 b2 : BitVec 64) :
    gf64Mul a (b1 ^^^ b2) = gf64Mul a b1 ^^^ gf64Mul a b2 :=
  gf64MulAux_xor_right a b1 b2 64

private theorem iterMulT_gf64MulAux (j : Nat) (a b : BitVec 64) (k : Nat) :
    iterMulT j (gf64MulAux a b k) = gf64MulAux (iterMulT j a) b k := by
  induction k with
  | zero => simp [gf64MulAux, iterMulT_zero]
  | succ m ih =>
    simp only [gf64MulAux, iterMulT_xor, ih]
    cases b.getLsbD m with
    | false => simp [iterMulT_zero]
    | true => simp [iterMulT_comm]

theorem iterMulT_gf64Mul (j : Nat) (a b : BitVec 64) :
    iterMulT j (gf64Mul a b) = gf64Mul (iterMulT j a) b :=
  iterMulT_gf64MulAux j a b 64

/-- Operator commutativity: `c(L)(b(L)(x)) = b(L)(c(L)(x))`. -/
theorem gf64Mul_op_comm (x b c : BitVec 64) :
    gf64Mul (gf64Mul x b) c = gf64Mul (gf64Mul x c) b := by
  have haux : ∀ k, gf64MulAux (gf64Mul x b) c k = gf64Mul (gf64MulAux x c k) b := by
    intro k
    induction k with
    | zero => simp [gf64MulAux, gf64Mul_zero_left]
    | succ m ih =>
      simp only [gf64MulAux, gf64Mul_xor_left, ih]
      cases c.getLsbD m with
      | false => simp [gf64Mul_zero_left]
      | true => simp [iterMulT_gf64Mul]
  exact haux 64

private theorem iterMulT_one_eq_basis :
    ∀ i, i < 64 → iterMulT i 1#64 = bvBasis 64 i := by
  have hall : (List.range 64).all (fun i => iterMulT i 1#64 == bvBasis 64 i) = true := by
    decide
  intro i hi
  exact beq_iff_eq.mp (of_range_all hall i hi)

theorem gf64Mul_one_left (b : BitVec 64) : gf64Mul 1#64 b = b := by
  have haux : ∀ k, k ≤ 64 → gf64MulAux 1#64 b k = bvPrefix 64 b k := by
    intro k hk
    induction k with
    | zero => rfl
    | succ m ih =>
      simp only [gf64MulAux, bvPrefix]
      rw [ih (by omega), iterMulT_one_eq_basis m (by omega)]
  have h64 := haux 64 (Nat.le_refl 64)
  rw [bvPrefix_full] at h64
  exact h64

theorem gf64Mul_comm (a b : BitVec 64) : gf64Mul a b = gf64Mul b a := by
  calc
    gf64Mul a b = gf64Mul (gf64Mul 1#64 a) b := by rw [gf64Mul_one_left]
    _ = gf64Mul (gf64Mul 1#64 b) a := gf64Mul_op_comm 1#64 a b
    _ = gf64Mul b a := by rw [gf64Mul_one_left]

theorem gf64Mul_one_right (a : BitVec 64) : gf64Mul a 1#64 = a := by
  rw [gf64Mul_comm, gf64Mul_one_left]

theorem gf64Mul_assoc (a b c : BitVec 64) :
    gf64Mul (gf64Mul a b) c = gf64Mul a (gf64Mul b c) := by
  calc
    gf64Mul (gf64Mul a b) c
        = gf64Mul (gf64Mul (gf64Mul 1#64 a) b) c := by rw [gf64Mul_one_left]
    _ = gf64Mul (gf64Mul (gf64Mul 1#64 b) a) c := by rw [gf64Mul_op_comm 1#64 a b]
    _ = gf64Mul (gf64Mul (gf64Mul 1#64 b) c) a := gf64Mul_op_comm (gf64Mul 1#64 b) a c
    _ = gf64Mul (gf64Mul b c) a := by rw [gf64Mul_one_left]
    _ = gf64Mul a (gf64Mul b c) := gf64Mul_comm _ _

/-- Exact 128-bit carry-less product `a(T) * b(T)` in `F_2[T]` (`deg <= 126`). -/
def clmul64Aux (a128 : BitVec 128) (b : BitVec 64) : Nat → BitVec 128
  | 0 => 0#128
  | k + 1 => clmul64Aux a128 b k ^^^ (if b.getLsbD k then (a128 <<< k) else 0#128)

def clmul64 (a b : BitVec 64) : BitVec 128 :=
  clmul64Aux (a.zeroExtend 128) b 64

/-- Top-down 64-step Euclidean polynomial remainder `p(T) mod (T^64 + T^4 + T^3 + T + 1)`. -/
def polyMod0x1BAux : Nat → BitVec 128 → BitVec 128
  | 0, p => p
  | k + 1, p =>
      let bit := 64 + k
      let pNext := if p.getLsbD bit then p ^^^ (kPoly0x1B_128 <<< k) else p
      polyMod0x1BAux k pNext

def polyMod0x1B (p : BitVec 128) : BitVec 64 :=
  (polyMod0x1BAux 64 p).truncate 64

private theorem polyMod0x1BAux_zero (k : Nat) : polyMod0x1BAux k 0#128 = 0#128 := by
  induction k with
  | zero => rfl
  | succ m ih => simp [polyMod0x1BAux, ih]

theorem polyMod0x1B_zero : polyMod0x1B 0#128 = 0#64 := by
  unfold polyMod0x1B
  rw [polyMod0x1BAux_zero]
  rfl

private theorem polyMod0x1BAux_xor (k : Nat) (p q : BitVec 128) :
    polyMod0x1BAux k (p ^^^ q) = polyMod0x1BAux k p ^^^ polyMod0x1BAux k q := by
  induction k generalizing p q with
  | zero => rfl
  | succ m ih =>
    simp only [polyMod0x1BAux, BitVec.getLsbD_xor]
    cases hp : p.getLsbD (64 + m) <;> cases hq : q.getLsbD (64 + m)
    · simp [ih]
    · simp only [Bool.false_bne, ite_true]
      have hrhs : (if false = true then p ^^^ (kPoly0x1B_128 <<< m) else p) = p := rfl
      rw [hrhs, BitVec.xor_assoc, ih]
    · simp only [Bool.bne_false, ite_true]
      have hrhs : (if false = true then q ^^^ (kPoly0x1B_128 <<< m) else q) = q := rfl
      have hswap : (p ^^^ q) ^^^ (kPoly0x1B_128 <<< m) = (p ^^^ (kPoly0x1B_128 <<< m)) ^^^ q := by
        rw [BitVec.xor_assoc, BitVec.xor_comm q _, ← BitVec.xor_assoc]
      rw [hrhs, hswap, ih]
    · have hlhs : (if (true != true) = true then (p ^^^ q) ^^^ (kPoly0x1B_128 <<< m) else p ^^^ q) = p ^^^ q := rfl
      have hr1 : (if true = true then p ^^^ (kPoly0x1B_128 <<< m) else p) = p ^^^ (kPoly0x1B_128 <<< m) := rfl
      have hr2 : (if true = true then q ^^^ (kPoly0x1B_128 <<< m) else q) = q ^^^ (kPoly0x1B_128 <<< m) := rfl
      have hcancel : (p ^^^ (kPoly0x1B_128 <<< m)) ^^^ (q ^^^ (kPoly0x1B_128 <<< m)) = p ^^^ q := by
        rw [bv_xor_xor_comm, BitVec.xor_self, BitVec.xor_zero]
      rw [hlhs, hr1, hr2, ← ih, hcancel]

theorem polyMod0x1B_xor (p q : BitVec 128) :
    polyMod0x1B (p ^^^ q) = polyMod0x1B p ^^^ polyMod0x1B q := by
  unfold polyMod0x1B
  rw [polyMod0x1BAux_xor, bv_truncate_xor]

/-- F_2-linear 4-bit top-nibble lookup matching `kGf64RedTopNib[top4]`. -/
def gf64RedTopNib (top : BitVec 64) : BitVec 64 :=
  (if top.getLsbD 0 then 0x001B#64 else 0#64) ^^^
  (if top.getLsbD 1 then 0x002D#64 else 0#64) ^^^
  (if top.getLsbD 2 then 0x005A#64 else 0#64) ^^^
  (if top.getLsbD 3 then 0x00AF#64 else 0#64)

/-- Certifies that `gf64RedTopNib` matches all 16 entries of `kGf64RedTopNib` verbatim. -/
theorem gf64RedTopNib_matches_rodata :
    (List.range 16).all (fun i => gf64RedTopNib (BitVec.ofNat 64 i) == kGf64RedTopNib[i]!) = true := by
  decide

/-- Production 2-VPCLMULQDQ + 4-bit top-nibble reduction (`ocelot_gf64.hpp` & AVX-512/NEON TUs). -/
def gf64ClmulReduce (p : BitVec 128) : BitVec 64 :=
  let lo : BitVec 64 := p.truncate 64
  let hi : BitVec 64 := (p >>> 64).truncate 64
  let r0 : BitVec 64 := hi ^^^ (hi <<< 1) ^^^ (hi <<< 3) ^^^ (hi <<< 4)
  let r1 : BitVec 64 := gf64RedTopNib (hi >>> 60)
  lo ^^^ r0 ^^^ r1

theorem gf64ClmulReduce_zero : gf64ClmulReduce 0#128 = 0#64 := by rfl

theorem gf64RedTopNib_xor (a b : BitVec 64) :
    gf64RedTopNib (a ^^^ b) = gf64RedTopNib a ^^^ gf64RedTopNib b := by
  unfold gf64RedTopNib
  rw [bv_ite_xor_bit a b 0, bv_ite_xor_bit a b 1, bv_ite_xor_bit a b 2, bv_ite_xor_bit a b 3]
  apply BitVec.eq_of_getLsbD_eq
  intro i _hi
  simp only [BitVec.getLsbD_xor]
  cases (if a.getLsbD 0 then 0x1B#64 else 0#64).getLsbD i <;>
  cases (if b.getLsbD 0 then 0x1B#64 else 0#64).getLsbD i <;>
  cases (if a.getLsbD 1 then 0x2D#64 else 0#64).getLsbD i <;>
  cases (if b.getLsbD 1 then 0x2D#64 else 0#64).getLsbD i <;>
  cases (if a.getLsbD 2 then 0x5A#64 else 0#64).getLsbD i <;>
  cases (if b.getLsbD 2 then 0x5A#64 else 0#64).getLsbD i <;>
  cases (if a.getLsbD 3 then 0xAF#64 else 0#64).getLsbD i <;>
  cases (if b.getLsbD 3 then 0xAF#64 else 0#64).getLsbD i <;> rfl

theorem gf64ClmulReduce_xor (p q : BitVec 128) :
    gf64ClmulReduce (p ^^^ q) = gf64ClmulReduce p ^^^ gf64ClmulReduce q := by
  unfold gf64ClmulReduce
  dsimp only
  rw [bv_truncate_xor, bv_ushiftRight_xor, bv_truncate_xor,
      bv_shiftLeft_xor, bv_shiftLeft_xor, bv_shiftLeft_xor,
      bv_ushiftRight_xor, gf64RedTopNib_xor]
  apply BitVec.eq_of_getLsbD_eq
  intro i _hi
  simp only [BitVec.getLsbD_xor]
  generalize (p.truncate 64).getLsbD i = l1
  generalize (q.truncate 64).getLsbD i = l2
  generalize (((p >>> 64).truncate 64)).getLsbD i = h1
  generalize (((q >>> 64).truncate 64)).getLsbD i = h2
  generalize ((((p >>> 64).truncate 64) <<< 1)).getLsbD i = s1a
  generalize ((((q >>> 64).truncate 64) <<< 1)).getLsbD i = s1b
  generalize ((((p >>> 64).truncate 64) <<< 3)).getLsbD i = s3a
  generalize ((((q >>> 64).truncate 64) <<< 3)).getLsbD i = s3b
  generalize ((((p >>> 64).truncate 64) <<< 4)).getLsbD i = s4a
  generalize ((((q >>> 64).truncate 64) <<< 4)).getLsbD i = s4b
  generalize (gf64RedTopNib (((p >>> 64).truncate 64) >>> 60)).getLsbD i = r1a
  generalize (gf64RedTopNib (((q >>> 64).truncate 64) >>> 60)).getLsbD i = r1b
  cases l1 <;> cases l2 <;> cases h1 <;> cases h2 <;>
  cases s1a <;> cases s1b <;> cases s3a <;> cases s3b <;>
  cases s4a <;> cases s4b <;> cases r1a <;> cases r1b <;> rfl

theorem gf64ClmulReduce_eq_polyMod0x1B (p : BitVec 128) :
    gf64ClmulReduce p = polyMod0x1B p := by
  refine f2_linear_eq_of_basis gf64ClmulReduce polyMod0x1B
    gf64ClmulReduce_zero polyMod0x1B_zero gf64ClmulReduce_xor polyMod0x1B_xor ?_ p
  have hall : (List.range 128).all
      (fun i => gf64ClmulReduce (bvBasis 128 i) == polyMod0x1B (bvBasis 128 i)) = true := by
    decide
  intro i hi
  exact beq_iff_eq.mp (of_range_all hall i hi)

private theorem gf64ClmulReduce_basis_zero :
    ∀ i, i < 64 → gf64ClmulReduce (bvBasis 128 i) = bvBasis 64 i := by
  have hall : (List.range 64).all (fun i => gf64ClmulReduce (bvBasis 128 i) == bvBasis 64 i) = true := by
    decide
  intro i hi
  exact beq_iff_eq.mp (of_range_all hall i hi)

private theorem gf64ClmulReduce_basis_step :
    ∀ m, m < 127 → gf64ClmulReduce (bvBasis 128 (m + 1)) = gf64MulT (gf64ClmulReduce (bvBasis 128 m)) := by
  have hall : (List.range 127).all
      (fun m => gf64ClmulReduce (bvBasis 128 (m + 1)) == gf64MulT (gf64ClmulReduce (bvBasis 128 m))) = true := by
    decide
  intro m hm
  exact beq_iff_eq.mp (of_range_all hall m hm)

private theorem basis64_zeroExtend_shift (i k : Nat) (hi : i < 64) (hk : k < 64) :
    ((bvBasis 64 i).zeroExtend 128) <<< k = bvBasis 128 (i + k) := by
  have hall : (List.range 64).all (fun ii =>
      (List.range 64).all (fun kk =>
        (((bvBasis 64 ii).zeroExtend 128) <<< kk) == bvBasis 128 (ii + kk))) = true := by
    decide
  exact beq_iff_eq.mp (of_range_all (of_range_all hall i hi) k hk)

private theorem polyMod0x1B_shift (a : BitVec 64) (k : Nat) (hk : k < 64) :
    polyMod0x1B ((a.zeroExtend 128) <<< k) = iterMulT k a := by
  let f : BitVec 64 → BitVec 64 := fun x => polyMod0x1B ((x.zeroExtend 128) <<< k)
  let g : BitVec 64 → BitVec 64 := fun x => iterMulT k x
  have hf0 : f 0#64 = 0#64 := by
    show polyMod0x1B (((0#64).zeroExtend 128) <<< k) = 0#64
    have hz : ((0#64).zeroExtend 128) <<< k = 0#128 := by
      apply BitVec.eq_of_getLsbD_eq; intro i _; simp
    rw [hz, polyMod0x1B_zero]
  have hfx : ∀ x y, f (x ^^^ y) = f x ^^^ f y := by
    intro x y
    show polyMod0x1B (((x ^^^ y).zeroExtend 128) <<< k) = _
    rw [bv_zeroExtend_xor, bv_shiftLeft_xor, polyMod0x1B_xor]
  refine f2_linear_eq_of_basis f g hf0 (iterMulT_zero k) hfx (iterMulT_xor k) ?_ a
  intro i hi
  show polyMod0x1B (((bvBasis 64 i).zeroExtend 128) <<< k) = iterMulT k (bvBasis 64 i)
  rw [basis64_zeroExtend_shift i k hi hk, ← gf64ClmulReduce_eq_polyMod0x1B]
  have hind : ∀ kk, kk < 64 → gf64ClmulReduce (bvBasis 128 (i + kk)) = iterMulT kk (bvBasis 64 i) := by
    intro kk hkk
    induction kk with
    | zero =>
      simp [iterMulT, gf64ClmulReduce_basis_zero i hi]
    | succ m ih =>
      have hsum : i + (m + 1) = (i + m) + 1 := by omega
      rw [hsum, gf64ClmulReduce_basis_step (i + m) (by omega), ih (by omega)]
      rfl
  exact hind k hk

theorem gf64Mul_eq_polyMod_clmul (a b : BitVec 64) :
    gf64Mul a b = polyMod0x1B (clmul64 a b) := by
  have haux : ∀ k, k ≤ 64 →
      gf64MulAux a b k = polyMod0x1B (clmul64Aux (a.zeroExtend 128) b k) := by
    intro k hk
    induction k with
    | zero => simp [gf64MulAux, clmul64Aux, polyMod0x1B_zero]
    | succ m ih =>
      simp only [gf64MulAux, clmul64Aux, polyMod0x1B_xor]
      rw [ih (by omega)]
      cases b.getLsbD m with
      | false => simp [polyMod0x1B_zero]
      | true =>
        simp only [ite_true]
        rw [polyMod0x1B_shift a m (by omega)]
  exact haux 64 (Nat.le_refl 64)

/-- O(1) 5-step SWAR bit-interleaved 32->64 spread (`ocelot_gf64.hpp:gf64_spread32`). -/
def gf64SpreadStep (v : BitVec 64) (s : Nat) (M : BitVec 64) : BitVec 64 :=
  (v ^^^ (v <<< s)) &&& M

theorem gf64SpreadStep_xor (a b : BitVec 64) (s : Nat) (M : BitVec 64) :
    gf64SpreadStep (a ^^^ b) s M = gf64SpreadStep a s M ^^^ gf64SpreadStep b s M := by
  unfold gf64SpreadStep
  rw [bv_shiftLeft_xor, bv_xor_xor_comm, bv_and_xor]

def gf64Spread32 (x : BitVec 32) : BitVec 64 :=
  let v0 : BitVec 64 := x.zeroExtend 64
  let v1 := gf64SpreadStep v0 16 0x0000FFFF0000FFFF#64
  let v2 := gf64SpreadStep v1 8  0x00FF00FF00FF00FF#64
  let v3 := gf64SpreadStep v2 4  0x0F0F0F0F0F0F0F0F#64
  let v4 := gf64SpreadStep v3 2  0x3333333333333333#64
  gf64SpreadStep v4 1            0x5555555555555555#64

/-- Production O(1) squaring `gf64_sq` (`ocelot_gf64.hpp:116-122`). -/
def gf64Sq (a : BitVec 64) : BitVec 64 :=
  let lo := gf64Spread32 (a.truncate 32)
  let hi := gf64Spread32 ((a >>> 32).truncate 32)
  let r0 := hi ^^^ (hi <<< 1) ^^^ (hi <<< 3) ^^^ (hi <<< 4)
  let r1 := gf64RedTopNib (hi >>> 60)
  lo ^^^ r0 ^^^ r1

theorem gf64Spread32_xor (x y : BitVec 32) :
    gf64Spread32 (x ^^^ y) = gf64Spread32 x ^^^ gf64Spread32 y := by
  simp only [gf64Spread32, bv_zeroExtend_xor, gf64SpreadStep_xor]

theorem gf64Sq_zero : gf64Sq 0#64 = 0#64 := by rfl

theorem gf64Sq_xor (a b : BitVec 64) : gf64Sq (a ^^^ b) = gf64Sq a ^^^ gf64Sq b := by
  unfold gf64Sq
  dsimp only
  rw [bv_truncate_xor, gf64Spread32_xor,
      bv_ushiftRight_xor, bv_truncate_xor, gf64Spread32_xor,
      bv_shiftLeft_xor, bv_shiftLeft_xor, bv_shiftLeft_xor,
      bv_ushiftRight_xor, gf64RedTopNib_xor]
  apply BitVec.eq_of_getLsbD_eq
  intro i _hi
  simp only [BitVec.getLsbD_xor]
  generalize (gf64Spread32 (a.truncate 32)).getLsbD i = l1
  generalize (gf64Spread32 (b.truncate 32)).getLsbD i = l2
  generalize (gf64Spread32 ((a >>> 32).truncate 32)).getLsbD i = h1
  generalize (gf64Spread32 ((b >>> 32).truncate 32)).getLsbD i = h2
  generalize ((gf64Spread32 ((a >>> 32).truncate 32)) <<< 1).getLsbD i = s1a
  generalize ((gf64Spread32 ((b >>> 32).truncate 32)) <<< 1).getLsbD i = s1b
  generalize ((gf64Spread32 ((a >>> 32).truncate 32)) <<< 3).getLsbD i = s3a
  generalize ((gf64Spread32 ((b >>> 32).truncate 32)) <<< 3).getLsbD i = s3b
  generalize ((gf64Spread32 ((a >>> 32).truncate 32)) <<< 4).getLsbD i = s4a
  generalize ((gf64Spread32 ((b >>> 32).truncate 32)) <<< 4).getLsbD i = s4b
  generalize (gf64RedTopNib ((gf64Spread32 ((a >>> 32).truncate 32)) >>> 60)).getLsbD i = r1a
  generalize (gf64RedTopNib ((gf64Spread32 ((b >>> 32).truncate 32)) >>> 60)).getLsbD i = r1b
  cases l1 <;> cases l2 <;> cases h1 <;> cases h2 <;>
  cases s1a <;> cases s1b <;> cases s3a <;> cases s3b <;>
  cases s4a <;> cases s4b <;> cases r1a <;> cases r1b <;> rfl

theorem gf64Mul_self_xor (a b : BitVec 64) :
    gf64Mul (a ^^^ b) (a ^^^ b) = gf64Mul a a ^^^ gf64Mul b b := by
  rw [gf64Mul_xor_left, gf64Mul_xor_right, gf64Mul_xor_right, gf64Mul_comm b a]
  rw [BitVec.xor_assoc (gf64Mul a a) (gf64Mul a b) _,
      ← BitVec.xor_assoc (gf64Mul a b) (gf64Mul a b) (gf64Mul b b),
      BitVec.xor_self, BitVec.zero_xor]

theorem gf64Sq_eq_mul_self (a : BitVec 64) : gf64Sq a = gf64Mul a a := by
  refine f2_linear_eq_of_basis gf64Sq (fun x => gf64Mul x x)
    gf64Sq_zero (gf64Mul_zero_left 0#64) gf64Sq_xor gf64Mul_self_xor ?_ a
  have hall : (List.range 64).all
      (fun i => gf64Sq (bvBasis 64 i) == gf64Mul (bvBasis 64 i) (bvBasis 64 i)) = true := by
    decide
  intro i hi
  exact beq_iff_eq.mp (of_range_all hall i hi)

/-- Theorem (`gf64_0x1b_clmul_reduction_exact`):
    Exact polynomial equivalence of `2`-VPCLMULQDQ + 4-bit top-nibble reduction and O(1)
    spread-squaring with `(a * b) mod (T^64 + T^4 + T^3 + T + 1)`. -/
theorem gf64_0x1b_clmul_reduction_exact :
    (∀ p : BitVec 128, gf64ClmulReduce p = polyMod0x1B p) ∧
    (∀ a b : BitVec 64, gf64Mul a b = gf64ClmulReduce (clmul64 a b)) ∧
    (∀ a : BitVec 64, gf64Sq a = gf64Mul a a) := by
  refine ⟨gf64ClmulReduce_eq_polyMod0x1B, ?_, gf64Sq_eq_mul_self⟩
  intro a b
  rw [gf64ClmulReduce_eq_polyMod0x1B, gf64Mul_eq_polyMod_clmul]

theorem gf64Sq_mul (a b : BitVec 64) :
    gf64Sq (gf64Mul a b) = gf64Mul (gf64Sq a) (gf64Sq b) := by
  rw [gf64Sq_eq_mul_self, gf64Sq_eq_mul_self, gf64Sq_eq_mul_self]
  rw [gf64Mul_assoc, ← gf64Mul_assoc b a b, gf64Mul_comm b a,
      gf64Mul_assoc a b b, ← gf64Mul_assoc]

/-- Theorem (`gf64_0x1b_frobenius_linear`):
    Frobenius squaring in `GF(2^64)` (`0x1B`) is an `F_2`-linear ring endomorphism. -/
theorem gf64_0x1b_frobenius_linear (a b : BitVec 64) :
    gf64Sq (a ^^^ b) = gf64Sq a ^^^ gf64Sq b ∧
    gf64Sq (gf64Mul a b) = gf64Mul (gf64Sq a) (gf64Sq b) :=
  ⟨gf64Sq_xor a b, gf64Sq_mul a b⟩

/-! ### 4. Iterated Frobenius, Field Trace (`0xA000000000000000`), & Artin-Schreier `H_AS` -/

def iterSq : Nat → BitVec 64 → BitVec 64
  | 0, x => x
  | k + 1, x => gf64Sq (iterSq k x)

theorem iterSq_zero (k : Nat) : iterSq k 0#64 = 0#64 := by
  induction k with
  | zero => rfl
  | succ m ih => simp [iterSq, ih, gf64Sq_zero]

theorem iterSq_xor (k : Nat) (a b : BitVec 64) :
    iterSq k (a ^^^ b) = iterSq k a ^^^ iterSq k b := by
  induction k with
  | zero => rfl
  | succ m ih => simp [iterSq, ih, gf64Sq_xor]

theorem iterSq_mul (k : Nat) (a b : BitVec 64) :
    iterSq k (gf64Mul a b) = gf64Mul (iterSq k a) (iterSq k b) := by
  induction k with
  | zero => rfl
  | succ m ih => simp [iterSq, ih, gf64Sq_mul]

theorem iterSq_add (i j : Nat) (x : BitVec 64) :
    iterSq i (iterSq j x) = iterSq (i + j) x := by
  induction i with
  | zero => simp [iterSq]
  | succ m ih =>
    have hadd : m + 1 + j = (m + j) + 1 := by omega
    rw [hadd]
    simp [iterSq, ih]

/-- Fermat Frobenius identity `x^(2^64) = x` across all `2^64` elements of `GF(2^64)` (`0x1B`). -/
theorem gf64_fermat_2_pow_64 (x : BitVec 64) : iterSq 64 x = x := by
  refine f2_linear_eq_of_basis (iterSq 64) id
    (iterSq_zero 64) rfl (iterSq_xor 64) (fun _ _ => rfl) ?_ x
  have hall : (List.range 64).all (fun i => iterSq 64 (bvBasis 64 i) == bvBasis 64 i) = true := by
    decide
  intro i hi
  exact beq_iff_eq.mp (of_range_all hall i hi)

/-- True algebraic field trace `Tr_{GF(2^64)/GF(2)}(h) = \sum_{k=0}^{63} h^(2^k)`. -/
def gf64FieldTraceAux (h : BitVec 64) : Nat → BitVec 64
  | 0 => 0#64
  | k + 1 => gf64FieldTraceAux h k ^^^ iterSq k h

def gf64FieldTrace (h : BitVec 64) : BitVec 64 :=
  gf64FieldTraceAux h 64

/-- O(1) production 2-bit trace mask `((h >> 63) ^ (h >> 61)) & 1` (`0xA000000000000000`). -/
def gf64FastTraceBit (h : BitVec 64) : Bool :=
  h.getLsbD 63 != h.getLsbD 61

def gf64FastTraceElem (h : BitVec 64) : BitVec 64 :=
  if gf64FastTraceBit h then 1#64 else 0#64

private theorem gf64FieldTraceAux_zero (k : Nat) : gf64FieldTraceAux 0#64 k = 0#64 := by
  induction k with
  | zero => rfl
  | succ m ih => simp [gf64FieldTraceAux, ih, iterSq_zero]

private theorem gf64FieldTraceAux_xor (a b : BitVec 64) (k : Nat) :
    gf64FieldTraceAux (a ^^^ b) k = gf64FieldTraceAux a k ^^^ gf64FieldTraceAux b k := by
  induction k with
  | zero => simp [gf64FieldTraceAux]
  | succ m ih =>
    simp only [gf64FieldTraceAux, ih, iterSq_xor]
    exact bv_xor_xor_comm _ _ _ _

theorem gf64FastTraceElem_xor (a b : BitVec 64) :
    gf64FastTraceElem (a ^^^ b) = gf64FastTraceElem a ^^^ gf64FastTraceElem b := by
  unfold gf64FastTraceElem gf64FastTraceBit
  simp only [BitVec.getLsbD_xor]
  cases a.getLsbD 63 <;> cases b.getLsbD 63 <;>
  cases a.getLsbD 61 <;> cases b.getLsbD 61 <;> rfl

/-- Theorem (`gf64_0x1b_trace_eq_bit63_xor_bit61`):
    The algebraic field trace `\sum_{k=0}^{63} h^(2^k)` equals `h[63] ^^^ h[61]`
    (`kGf64TraceMask64 = 0xA000000000000000`) for all `2^64` elements of `GF(2^64)` (`0x1B`). -/
theorem gf64_0x1b_trace_eq_bit63_xor_bit61 (h : BitVec 64) :
    gf64FieldTrace h = gf64FastTraceElem h := by
  refine f2_linear_eq_of_basis gf64FieldTrace gf64FastTraceElem
    (gf64FieldTraceAux_zero 64) rfl
    (fun a b => gf64FieldTraceAux_xor a b 64) gf64FastTraceElem_xor ?_ h
  have hall : (List.range 64).all
      (fun i => gf64FieldTrace (bvBasis 64 i) == gf64FastTraceElem (bvBasis 64 i)) = true := by
    decide
  intro i hi
  exact beq_iff_eq.mp (of_range_all hall i hi)

theorem gf64FastTraceBit_xor (a b : BitVec 64) :
    gf64FastTraceBit (a ^^^ b) = (gf64FastTraceBit a != gf64FastTraceBit b) := by
  unfold gf64FastTraceBit
  simp only [BitVec.getLsbD_xor]
  cases a.getLsbD 63 <;> cases b.getLsbD 63 <;>
  cases a.getLsbD 61 <;> cases b.getLsbD 61 <;> rfl

/-- Trace vanishes identically on every Artin-Schreier image `u^2 ^^^ u`. -/
theorem gf64FastTraceBit_sq_xor_self (u : BitVec 64) :
    gf64FastTraceBit (gf64Sq u ^^^ u) = false := by
  have helem : gf64FastTraceElem (gf64Sq u ^^^ u) = 0#64 := by
    refine f2_linear_eq_of_basis
      (fun x => gf64FastTraceElem (gf64Sq x ^^^ x))
      (fun _ => 0#64)
      (by simp [gf64Sq_zero]; rfl) rfl
      (fun a b => by
        rw [gf64Sq_xor, bv_xor_xor_comm (gf64Sq a) (gf64Sq b) a b, gf64FastTraceElem_xor])
      (fun _ _ => by simp)
      ?_ u
    have hall : (List.range 64).all
        (fun i => gf64FastTraceElem (gf64Sq (bvBasis 64 i) ^^^ bvBasis 64 i) == 0#64) = true := by
      decide
    intro i hi
    exact beq_iff_eq.mp (of_range_all hall i hi)
  unfold gf64FastTraceElem at helem
  cases htb : gf64FastTraceBit (gf64Sq u ^^^ u)
  · rfl
  · rw [htb] at helem
    contradiction

/-- Production Artin-Schreier matrix operator `H_AS * h` (`ocelot_gf64.hpp` / `kArtinSchreierH`). -/
def gf64ArtinSchreierAux (h : BitVec 64) : Nat → BitVec 64
  | 0 => 0#64
  | k + 1 => gf64ArtinSchreierAux h k ^^^ (if h.getLsbD k then kArtinSchreierH[k]! else 0#64)

def gf64ArtinSchreierH (h : BitVec 64) : BitVec 64 :=
  gf64ArtinSchreierAux h 64

private theorem gf64ArtinSchreierAux_zero (k : Nat) : gf64ArtinSchreierAux 0#64 k = 0#64 := by
  induction k with
  | zero => rfl
  | succ m ih => simp [gf64ArtinSchreierAux, ih]

theorem gf64ArtinSchreierH_zero : gf64ArtinSchreierH 0#64 = 0#64 :=
  gf64ArtinSchreierAux_zero 64

private theorem gf64ArtinSchreierAux_xor (a b : BitVec 64) (k : Nat) :
    gf64ArtinSchreierAux (a ^^^ b) k = gf64ArtinSchreierAux a k ^^^ gf64ArtinSchreierAux b k := by
  induction k with
  | zero => simp [gf64ArtinSchreierAux]
  | succ m ih =>
    simp only [gf64ArtinSchreierAux, ih, bv_ite_xor_bit]
    exact bv_xor_xor_comm _ _ _ _

theorem gf64ArtinSchreierH_xor (a b : BitVec 64) :
    gf64ArtinSchreierH (a ^^^ b) = gf64ArtinSchreierH a ^^^ gf64ArtinSchreierH b :=
  gf64ArtinSchreierAux_xor a b 64

/-- Left-inverse identity: `H_AS(u^2 ^^^ u) = u ^^^ (u & 1)` for all `u : BitVec 64`. -/
theorem gf64ArtinSchreierH_left_inv (u : BitVec 64) :
    gf64ArtinSchreierH (gf64Sq u ^^^ u) =
      u ^^^ (if u.getLsbD 0 then 1#64 else 0#64) := by
  let lhs : BitVec 64 → BitVec 64 := fun x => gf64ArtinSchreierH (gf64Sq x ^^^ x)
  let rhs : BitVec 64 → BitVec 64 := fun x => x ^^^ (if x.getLsbD 0 then 1#64 else 0#64)
  have hl0 : lhs 0#64 = 0#64 := by
    show gf64ArtinSchreierH (gf64Sq 0#64 ^^^ 0#64) = 0#64
    rw [gf64Sq_zero, BitVec.xor_self, gf64ArtinSchreierH_zero]
  have hlx : ∀ a b, lhs (a ^^^ b) = lhs a ^^^ lhs b := by
    intro a b
    show gf64ArtinSchreierH (gf64Sq (a ^^^ b) ^^^ (a ^^^ b)) = _
    rw [gf64Sq_xor, bv_xor_xor_comm (gf64Sq a) (gf64Sq b) a b, gf64ArtinSchreierH_xor]
  have hrx : ∀ a b, rhs (a ^^^ b) = rhs a ^^^ rhs b := by
    intro a b
    show (a ^^^ b) ^^^ (if (a ^^^ b).getLsbD 0 then 1#64 else 0#64) = _
    rw [bv_ite_xor_bit, bv_xor_xor_comm]
  refine f2_linear_eq_of_basis lhs rhs hl0 (by rfl) hlx hrx ?_ u
  have hall : (List.range 64).all
      (fun i => lhs (bvBasis 64 i) == rhs (bvBasis 64 i)) = true := by
    decide
  intro i hi
  exact beq_iff_eq.mp (of_range_all hall i hi)

/-- Universal right-composition formula:
    `(H_AS h)^2 ^^^ (H_AS h) = h ^^^ (if Tr(h) then 2^63 else 0)`. -/
theorem gf64ArtinSchreierH_right_comp (h : BitVec 64) :
    gf64Sq (gf64ArtinSchreierH h) ^^^ gf64ArtinSchreierH h =
      h ^^^ (if gf64FastTraceBit h then bvBasis 64 63 else 0#64) := by
  let lhs : BitVec 64 → BitVec 64 := fun x => gf64Sq (gf64ArtinSchreierH x) ^^^ gf64ArtinSchreierH x
  let rhs : BitVec 64 → BitVec 64 := fun x => x ^^^ (if gf64FastTraceBit x then bvBasis 64 63 else 0#64)
  have hl0 : lhs 0#64 = 0#64 := by
    show gf64Sq (gf64ArtinSchreierH 0#64) ^^^ gf64ArtinSchreierH 0#64 = 0#64
    rw [gf64ArtinSchreierH_zero, gf64Sq_zero, BitVec.xor_self]
  have hlx : ∀ a b, lhs (a ^^^ b) = lhs a ^^^ lhs b := by
    intro a b
    show gf64Sq (gf64ArtinSchreierH (a ^^^ b)) ^^^ gf64ArtinSchreierH (a ^^^ b) = _
    rw [gf64ArtinSchreierH_xor, gf64Sq_xor, bv_xor_xor_comm]
  have hrx : ∀ a b, rhs (a ^^^ b) = rhs a ^^^ rhs b := by
    intro a b
    show (a ^^^ b) ^^^ (if gf64FastTraceBit (a ^^^ b) then bvBasis 64 63 else 0#64) = _
    have hite : (if gf64FastTraceBit (a ^^^ b) then bvBasis 64 63 else 0#64) =
        (if gf64FastTraceBit a then bvBasis 64 63 else 0#64) ^^^
        (if gf64FastTraceBit b then bvBasis 64 63 else 0#64) := by
      rw [gf64FastTraceBit_xor]
      cases gf64FastTraceBit a <;> cases gf64FastTraceBit b <;> simp
    rw [hite, bv_xor_xor_comm]
  refine f2_linear_eq_of_basis lhs rhs hl0 (by rfl) hlx hrx ?_ h
  have hall : (List.range 64).all
      (fun i => lhs (bvBasis 64 i) == rhs (bvBasis 64 i)) = true := by
    decide
  intro i hi
  exact beq_iff_eq.mp (of_range_all hall i hi)

/-- Bit 0 of `H_AS h` is canonically pinned to `0` across all `2^64` inputs. -/
theorem gf64ArtinSchreierH_bit0_false (h : BitVec 64) :
    (gf64ArtinSchreierH h).getLsbD 0 = false := by
  have heq : (if (gf64ArtinSchreierH h).getLsbD 0 then 1#64 else 0#64) = 0#64 := by
    refine f2_linear_eq_of_basis
      (fun x => if (gf64ArtinSchreierH x).getLsbD 0 then 1#64 else 0#64)
      (fun _ => 0#64)
      (by rw [gf64ArtinSchreierH_zero]; rfl) rfl
      (fun a b => by rw [gf64ArtinSchreierH_xor, bv_ite_xor_bit])
      (fun _ _ => by simp) ?_ h
    have hall : (List.range 64).all
        (fun i => (if (gf64ArtinSchreierH (bvBasis 64 i)).getLsbD 0 then 1#64 else 0#64) == 0#64) = true := by
      decide
    intro i hi
    exact beq_iff_eq.mp (of_range_all hall i hi)
  cases hb : (gf64ArtinSchreierH h).getLsbD 0
  · rfl
  · rw [hb] at heq
    contradiction

/-- Exact kernel of the Artin-Schreier map `u ↦ u^2 ^^^ u` is `{0, 1}`. -/
theorem gf64_artin_schreier_kernel (u : BitVec 64) :
    (gf64Sq u ^^^ u = 0#64) ↔ (u = 0#64 ∨ u = 1#64) := by
  constructor
  · intro hzero
    have hlin := gf64ArtinSchreierH_left_inv u
    rw [hzero, gf64ArtinSchreierH_zero] at hlin
    cases hb : u.getLsbD 0
    · rw [hb] at hlin
      have h0 : (if false = true then 1#64 else 0#64) = 0#64 := rfl
      rw [h0, BitVec.xor_zero] at hlin
      exact Or.inl hlin.symm
    · rw [hb] at hlin
      have h1 : (if true = true then 1#64 else 0#64) = 1#64 := rfl
      rw [h1] at hlin
      have hu1 : u = 1#64 := by
        calc
          u = u ^^^ (1#64 ^^^ 1#64) := by rw [BitVec.xor_self, BitVec.xor_zero]
          _ = (u ^^^ 1#64) ^^^ 1#64 := by rw [← BitVec.xor_assoc]
          _ = 0#64 ^^^ 1#64 := by rw [← hlin]
          _ = 1#64 := BitVec.zero_xor
      exact Or.inr hu1
  · rintro (rfl | rfl) <;> decide

/-- Theorem (`gf64_0x1b_artin_schreier_right_inverse`):
    Certifies `kArtinSchreierH[64]`:
      1. For all `h` with `Tr(h) = 0`, `(H_AS h)^2 ^^^ (H_AS h) = h` and `(H_AS h)[0] = 0`.
      2. A solution `u` to `u^2 ^^^ u = h` exists iff `Tr(h) = 0`.
      3. `u^2 ^^^ u = 0 ↔ (u = 0 ∨ u = 1)`. -/
theorem gf64_0x1b_artin_schreier_right_inverse :
    (∀ h : BitVec 64, gf64FastTraceBit h = false →
      gf64Sq (gf64ArtinSchreierH h) ^^^ gf64ArtinSchreierH h = h ∧
      (gf64ArtinSchreierH h).getLsbD 0 = false) ∧
    (∀ h : BitVec 64, (∃ u : BitVec 64, gf64Sq u ^^^ u = h) ↔ gf64FastTraceBit h = false) ∧
    (∀ u : BitVec 64, (gf64Sq u ^^^ u = 0#64) ↔ (u = 0#64 ∨ u = 1#64)) := by
  refine ⟨?_, ?_, gf64_artin_schreier_kernel⟩
  · intro h htr
    refine ⟨?_, gf64ArtinSchreierH_bit0_false h⟩
    rw [gf64ArtinSchreierH_right_comp]; simp [htr]
  · intro h
    constructor
    · rintro ⟨u, rfl⟩
      exact gf64FastTraceBit_sq_xor_self u
    · intro htr
      refine ⟨gf64ArtinSchreierH h, ?_⟩
      rw [gf64ArtinSchreierH_right_comp]; simp [htr]

/-! ### 5. Certified Itoh-Tsujii Inversion (`gf64Inv`), Field Axiom & Irreducibility of `0x1B` -/

def gf64Cube (a : BitVec 64) : BitVec 64 :=
  gf64Mul (gf64Sq a) a

/-- 10-multiply Itoh-Tsujii exponentiation computing `a^(2^63 - 1)` (`src/core/ocelot_gf64.hpp:123-162`). -/
def gf64Pow2Minus1_63 (a : BitVec 64) : BitVec 64 :=
  let a1  := a
  let a2  := gf64Mul (gf64Sq a1) a1
  let a3  := gf64Mul (gf64Sq a2) a1
  let a6  := gf64Mul (iterSq 3 a3) a3
  let a7  := gf64Mul (gf64Sq a6) a1
  let a14 := gf64Mul (iterSq 7 a7) a7
  let a15 := gf64Mul (gf64Sq a14) a1
  let a30 := gf64Mul (iterSq 15 a15) a15
  let a31 := gf64Mul (gf64Sq a30) a1
  let a62 := gf64Mul (iterSq 31 a31) a31
  gf64Mul (gf64Sq a62) a1

/-- Exact production 10-multiply + 63-squaring Itoh-Tsujii inversion (`src/core/ocelot_gf64.hpp:123-162`). -/
def gf64Inv (a : BitVec 64) : BitVec 64 :=
  if a == 0#64 then 0#64 else gf64Sq (gf64Pow2Minus1_63 a)

private theorem itoh_plus1 {x ak : BitVec 64} {k : Nat}
    (hk : gf64Mul x ak = iterSq k x) :
    gf64Mul x (gf64Mul (gf64Sq ak) x) = iterSq (k + 1) x := by
  calc
    gf64Mul x (gf64Mul (gf64Sq ak) x)
        = gf64Mul x (gf64Mul x (gf64Sq ak)) := by rw [gf64Mul_comm (gf64Sq ak) x]
    _ = gf64Mul (gf64Mul x x) (gf64Sq ak) := by rw [← gf64Mul_assoc]
    _ = gf64Mul (gf64Sq x) (gf64Sq ak) := by rw [← gf64Sq_eq_mul_self]
    _ = gf64Sq (gf64Mul x ak) := (gf64Sq_mul x ak).symm
    _ = gf64Sq (iterSq k x) := by rw [hk]
    _ = iterSq (k + 1) x := rfl

private theorem itoh_double {x ak : BitVec 64} {k : Nat}
    (hk : gf64Mul x ak = iterSq k x) :
    gf64Mul x (gf64Mul (iterSq k ak) ak) = iterSq (k + k) x := by
  calc
    gf64Mul x (gf64Mul (iterSq k ak) ak)
        = gf64Mul (iterSq k ak) (gf64Mul x ak) := by
            rw [← gf64Mul_assoc, gf64Mul_comm x (iterSq k ak), gf64Mul_assoc]
    _ = gf64Mul (iterSq k ak) (iterSq k x) := by rw [hk]
    _ = iterSq k (gf64Mul ak x) := (iterSq_mul k ak x).symm
    _ = iterSq k (gf64Mul x ak) := by rw [gf64Mul_comm ak x]
    _ = iterSq k (iterSq k x) := by rw [hk]
    _ = iterSq (k + k) x := iterSq_add k k x

private theorem gf64Mul_pow2Minus1_63 (a : BitVec 64) :
    gf64Mul a (gf64Pow2Minus1_63 a) = iterSq 63 a := by
  unfold gf64Pow2Minus1_63
  dsimp only
  have h1  : gf64Mul a a = iterSq 1 a := (gf64Sq_eq_mul_self a).symm
  have h2  := itoh_plus1 h1
  have h3  := itoh_plus1 h2
  have h6  := itoh_double h3
  have h7  := itoh_plus1 h6
  have h14 := itoh_double h7
  have h15 := itoh_plus1 h14
  have h30 := itoh_double h15
  have h31 := itoh_plus1 h30
  have h62 := itoh_double h31
  exact itoh_plus1 h62

/-- Theorem (`gf64_0x1b_field_mul_inv`):
    Every nonzero `a : BitVec 64` has exact multiplicative inverse `gf64Inv a` in `GF(2^64)` (`0x1B`). -/
theorem gf64_0x1b_field_mul_inv (a : BitVec 64) (ha : a ≠ 0#64) :
    gf64Mul a (gf64Inv a) = 1#64 := by
  have hbeq : (a == 0#64) = false := beq_false_of_ne ha
  have hinv : gf64Inv a = gf64Sq (gf64Pow2Minus1_63 a) := by simp [gf64Inv, hbeq]
  rw [hinv]
  let w := gf64Sq (gf64Pow2Minus1_63 a)
  let e := gf64Mul a w
  have hae : gf64Mul a e = a := by
    calc
      gf64Mul a e = gf64Mul a (gf64Mul a (gf64Sq (gf64Pow2Minus1_63 a))) := rfl
      _ = gf64Mul (gf64Mul a a) (gf64Sq (gf64Pow2Minus1_63 a)) := (gf64Mul_assoc _ _ _).symm
      _ = gf64Mul (gf64Sq a) (gf64Sq (gf64Pow2Minus1_63 a)) := by rw [← gf64Sq_eq_mul_self]
      _ = gf64Sq (gf64Mul a (gf64Pow2Minus1_63 a)) := (gf64Sq_mul _ _).symm
      _ = gf64Sq (iterSq 63 a) := by rw [gf64Mul_pow2Minus1_63]
      _ = iterSq 64 a := rfl
      _ = a := gf64_fermat_2_pow_64 a
  have he_idem : gf64Sq e ^^^ e = 0#64 := by
    have hsq : gf64Sq e = e := by
      calc
        gf64Sq e = gf64Mul e e := gf64Sq_eq_mul_self e
        _ = gf64Mul (gf64Mul a w) e := rfl
        _ = gf64Mul (gf64Mul w a) e := by rw [gf64Mul_comm a w]
        _ = gf64Mul w (gf64Mul a e) := gf64Mul_assoc w a e
        _ = gf64Mul w a := by rw [hae]
        _ = e := gf64Mul_comm w a
    rw [hsq, BitVec.xor_self]
  rcases (gf64_artin_schreier_kernel e).mp he_idem with he0 | he1
  · rw [he0, gf64Mul_zero_right] at hae
    exact False.elim (ha hae.symm)
  · exact he1

/-- Zero-divisor freedom of `GF(2^64)` (`0x1B`). -/
theorem gf64Mul_eq_zero_iff (a b : BitVec 64) :
    gf64Mul a b = 0#64 ↔ (a = 0#64 ∨ b = 0#64) := by
  constructor
  · intro hab
    by_cases ha : a = 0#64
    · exact Or.inl ha
    · right
      calc
        b = gf64Mul 1#64 b := (gf64Mul_one_left b).symm
        _ = gf64Mul (gf64Mul (gf64Inv a) a) b := by
            rw [gf64Mul_comm (gf64Inv a) a, gf64_0x1b_field_mul_inv a ha]
        _ = gf64Mul (gf64Inv a) (gf64Mul a b) := gf64Mul_assoc _ _ _
        _ = gf64Mul (gf64Inv a) 0#64 := by rw [hab]
        _ = 0#64 := gf64Mul_zero_right _
  · rintro (rfl | rfl)
    · exact gf64Mul_zero_left b
    · exact gf64Mul_zero_right a

/-- Theorem (`irreducible_x64_x4_x3_x_1`):
    `P(T) = T^64 + T^4 + T^3 + T + 1` (`kPoly0x1B_128`) admits no nontrivial factorization
    `A(T) * B(T) = P(T)` in `F_2[T]` (`deg A < 64`, `deg B < 64`, `A != 0`, `B != 0`). -/
theorem irreducible_x64_x4_x3_x_1 (a b : BitVec 64) (ha : a ≠ 0#64) (hb : b ≠ 0#64) :
    clmul64 a b ≠ kPoly0x1B_128 := by
  intro hfac
  have hmodP : polyMod0x1B kPoly0x1B_128 = 0#64 := by decide
  have hmul0 : gf64Mul a b = 0#64 := by
    rw [gf64Mul_eq_polyMod_clmul, hfac, hmodP]
  rcases (gf64Mul_eq_zero_iff a b).mp hmul0 with rfl | rfl
  · exact ha rfl
  · exact hb rfl


/-! ### 6. Verbatim Production `kGf64SqByte[256]` Lookup-Table Equivalence (`OCE-09`) -/

/-- Verbatim 256-entry byte-interleave table `kGf64SqByte[256]` (`src/core/ocelot_dispatch.cpp:338`). -/
def kGf64SqByte : Array (BitVec 16) := #[
  0x0000#16, 0x0001#16, 0x0004#16, 0x0005#16, 0x0010#16, 0x0011#16, 0x0014#16, 0x0015#16, 0x0040#16, 0x0041#16, 0x0044#16, 0x0045#16, 0x0050#16, 0x0051#16, 0x0054#16, 0x0055#16,
  0x0100#16, 0x0101#16, 0x0104#16, 0x0105#16, 0x0110#16, 0x0111#16, 0x0114#16, 0x0115#16, 0x0140#16, 0x0141#16, 0x0144#16, 0x0145#16, 0x0150#16, 0x0151#16, 0x0154#16, 0x0155#16,
  0x0400#16, 0x0401#16, 0x0404#16, 0x0405#16, 0x0410#16, 0x0411#16, 0x0414#16, 0x0415#16, 0x0440#16, 0x0441#16, 0x0444#16, 0x0445#16, 0x0450#16, 0x0451#16, 0x0454#16, 0x0455#16,
  0x0500#16, 0x0501#16, 0x0504#16, 0x0505#16, 0x0510#16, 0x0511#16, 0x0514#16, 0x0515#16, 0x0540#16, 0x0541#16, 0x0544#16, 0x0545#16, 0x0550#16, 0x0551#16, 0x0554#16, 0x0555#16,
  0x1000#16, 0x1001#16, 0x1004#16, 0x1005#16, 0x1010#16, 0x1011#16, 0x1014#16, 0x1015#16, 0x1040#16, 0x1041#16, 0x1044#16, 0x1045#16, 0x1050#16, 0x1051#16, 0x1054#16, 0x1055#16,
  0x1100#16, 0x1101#16, 0x1104#16, 0x1105#16, 0x1110#16, 0x1111#16, 0x1114#16, 0x1115#16, 0x1140#16, 0x1141#16, 0x1144#16, 0x1145#16, 0x1150#16, 0x1151#16, 0x1154#16, 0x1155#16,
  0x1400#16, 0x1401#16, 0x1404#16, 0x1405#16, 0x1410#16, 0x1411#16, 0x1414#16, 0x1415#16, 0x1440#16, 0x1441#16, 0x1444#16, 0x1445#16, 0x1450#16, 0x1451#16, 0x1454#16, 0x1455#16,
  0x1500#16, 0x1501#16, 0x1504#16, 0x1505#16, 0x1510#16, 0x1511#16, 0x1514#16, 0x1515#16, 0x1540#16, 0x1541#16, 0x1544#16, 0x1545#16, 0x1550#16, 0x1551#16, 0x1554#16, 0x1555#16,
  0x4000#16, 0x4001#16, 0x4004#16, 0x4005#16, 0x4010#16, 0x4011#16, 0x4014#16, 0x4015#16, 0x4040#16, 0x4041#16, 0x4044#16, 0x4045#16, 0x4050#16, 0x4051#16, 0x4054#16, 0x4055#16,
  0x4100#16, 0x4101#16, 0x4104#16, 0x4105#16, 0x4110#16, 0x4111#16, 0x4114#16, 0x4115#16, 0x4140#16, 0x4141#16, 0x4144#16, 0x4145#16, 0x4150#16, 0x4151#16, 0x4154#16, 0x4155#16,
  0x4400#16, 0x4401#16, 0x4404#16, 0x4405#16, 0x4410#16, 0x4411#16, 0x4414#16, 0x4415#16, 0x4440#16, 0x4441#16, 0x4444#16, 0x4445#16, 0x4450#16, 0x4451#16, 0x4454#16, 0x4455#16,
  0x4500#16, 0x4501#16, 0x4504#16, 0x4505#16, 0x4510#16, 0x4511#16, 0x4514#16, 0x4515#16, 0x4540#16, 0x4541#16, 0x4544#16, 0x4545#16, 0x4550#16, 0x4551#16, 0x4554#16, 0x4555#16,
  0x5000#16, 0x5001#16, 0x5004#16, 0x5005#16, 0x5010#16, 0x5011#16, 0x5014#16, 0x5015#16, 0x5040#16, 0x5041#16, 0x5044#16, 0x5045#16, 0x5050#16, 0x5051#16, 0x5054#16, 0x5055#16,
  0x5100#16, 0x5101#16, 0x5104#16, 0x5105#16, 0x5110#16, 0x5111#16, 0x5114#16, 0x5115#16, 0x5140#16, 0x5141#16, 0x5144#16, 0x5145#16, 0x5150#16, 0x5151#16, 0x5154#16, 0x5155#16,
  0x5400#16, 0x5401#16, 0x5404#16, 0x5405#16, 0x5410#16, 0x5411#16, 0x5414#16, 0x5415#16, 0x5440#16, 0x5441#16, 0x5444#16, 0x5445#16, 0x5450#16, 0x5451#16, 0x5454#16, 0x5455#16,
  0x5500#16, 0x5501#16, 0x5504#16, 0x5505#16, 0x5510#16, 0x5511#16, 0x5514#16, 0x5515#16, 0x5540#16, 0x5541#16, 0x5544#16, 0x5545#16, 0x5550#16, 0x5551#16, 0x5554#16, 0x5555#16
]

def gf64SqByteLookup (b : BitVec 8) : BitVec 16 :=
  kGf64SqByte.getD b.toNat 0#16

theorem gf64SqByteLookup_eq_spread (b : BitVec 8) :
    gf64SqByteLookup b = (gf64Spread32 (b.zeroExtend 32)).truncate 16 := by
  have hall : (List.range 256).all (fun v =>
      gf64SqByteLookup (BitVec.ofNat 8 v) ==
      (gf64Spread32 ((BitVec.ofNat 8 v).zeroExtend 32)).truncate 16) = true := by decide
  have h := of_range_all hall b.toNat b.isLt
  simpa using beq_iff_eq.mp h

theorem gf64SqByteLookup_xor (a b : BitVec 8) :
    gf64SqByteLookup (a ^^^ b) = gf64SqByteLookup a ^^^ gf64SqByteLookup b := by
  rw [gf64SqByteLookup_eq_spread, gf64SqByteLookup_eq_spread, gf64SqByteLookup_eq_spread,
      bv_zeroExtend_xor, gf64Spread32_xor, bv_truncate_xor]

/-- Exact production 4-lookup `gf64_spread32` (`src/core/ocelot_gf64.hpp:102-107`). -/
def gf64Spread32Lut (x : BitVec 32) : BitVec 64 :=
  (gf64SqByteLookup (x.truncate 8)).zeroExtend 64 |||
  (((gf64SqByteLookup ((x >>> 8).truncate 8)).zeroExtend 64) <<< 16) |||
  (((gf64SqByteLookup ((x >>> 16).truncate 8)).zeroExtend 64) <<< 32) |||
  (((gf64SqByteLookup ((x >>> 24).truncate 8)).zeroExtend 64) <<< 48)

private theorem bv16_lanes4_or_eq_xor (a b c d : BitVec 16) :
    ((a.zeroExtend 64 ||| ((b.zeroExtend 64) <<< 16)) ||| ((c.zeroExtend 64) <<< 32)) ||| ((d.zeroExtend 64) <<< 48) =
    ((a.zeroExtend 64 ^^^ ((b.zeroExtend 64) <<< 16)) ^^^ ((c.zeroExtend 64) <<< 32)) ^^^ ((d.zeroExtend 64) <<< 48) := by
  apply BitVec.eq_of_getLsbD_eq
  intro i hi
  simp only [BitVec.getLsbD_or, BitVec.getLsbD_xor, BitVec.getLsbD_shiftLeft,
             BitVec.getLsbD_setWidth, hi, decide_true, Bool.true_and]
  by_cases h16 : i < 16
  · have hd1 : decide (i < 16) = true := decide_eq_true h16
    have hd2 : decide (i < 32) = true := decide_eq_true (by omega)
    have hd3 : decide (i < 48) = true := decide_eq_true (by omega)
    simp [hd1, hd2, hd3]
  · have ha0 : a.getLsbD i = false := BitVec.getLsbD_of_ge a i (by omega)
    by_cases h32 : i < 32
    · have hd0 : decide (i < 16) = false := decide_eq_false h16
      have hd2 : decide (i < 32) = true := decide_eq_true h32
      have hd3 : decide (i < 48) = true := decide_eq_true (by omega)
      have hb_lt : decide (i - 16 < 64) = true := decide_eq_true (by omega)
      simp [ha0, hd0, hd2, hd3, hb_lt]
    · have hb0 : b.getLsbD (i - 16) = false := BitVec.getLsbD_of_ge b (i - 16) (by omega)
      by_cases h48 : i < 48
      · have hd0 : decide (i < 16) = false := decide_eq_false h16
        have hd2 : decide (i < 32) = false := decide_eq_false h32
        have hd3 : decide (i < 48) = true := decide_eq_true h48
        have hc_lt : decide (i - 32 < 64) = true := decide_eq_true (by omega)
        simp [ha0, hb0, hd0, hd2, hd3, hc_lt]
      · have hc0 : c.getLsbD (i - 32) = false := BitVec.getLsbD_of_ge c (i - 32) (by omega)
        have hd0 : decide (i < 16) = false := decide_eq_false h16
        have hd2 : decide (i < 32) = false := decide_eq_false h32
        have hd3 : decide (i < 48) = false := decide_eq_false h48
        have hd_lt : decide (i - 48 < 64) = true := decide_eq_true (by omega)
        simp [ha0, hb0, hc0, hd0, hd2, hd3, hd_lt]

theorem gf64Spread32Lut_eq_gf64Spread32 (x : BitVec 32) :
    gf64Spread32Lut x = gf64Spread32 x := by
  have hl0 : gf64Spread32Lut 0#32 = 0#64 := by decide
  have hlx : ∀ u v : BitVec 32, gf64Spread32Lut (u ^^^ v) = gf64Spread32Lut u ^^^ gf64Spread32Lut v := by
    intro u v
    unfold gf64Spread32Lut
    rw [bv16_lanes4_or_eq_xor, bv16_lanes4_or_eq_xor, bv16_lanes4_or_eq_xor]
    simp only [bv_ushiftRight_xor, bv_truncate_xor, gf64SqByteLookup_xor, bv_shiftLeft_xor]
    apply BitVec.eq_of_getLsbD_eq
    intro i _hi
    simp only [BitVec.getLsbD_xor]
    generalize ((gf64SqByteLookup (u.truncate 8)).zeroExtend 64).getLsbD i = a0
    generalize ((gf64SqByteLookup (v.truncate 8)).zeroExtend 64).getLsbD i = b0
    generalize (((gf64SqByteLookup ((u >>> 8).truncate 8)).zeroExtend 64) <<< 16).getLsbD i = a1
    generalize (((gf64SqByteLookup ((v >>> 8).truncate 8)).zeroExtend 64) <<< 16).getLsbD i = b1
    generalize (((gf64SqByteLookup ((u >>> 16).truncate 8)).zeroExtend 64) <<< 32).getLsbD i = a2
    generalize (((gf64SqByteLookup ((v >>> 16).truncate 8)).zeroExtend 64) <<< 32).getLsbD i = b2
    generalize (((gf64SqByteLookup ((u >>> 24).truncate 8)).zeroExtend 64) <<< 48).getLsbD i = a3
    generalize (((gf64SqByteLookup ((v >>> 24).truncate 8)).zeroExtend 64) <<< 48).getLsbD i = b3
    cases a0 <;> cases b0 <;> cases a1 <;> cases b1 <;>
      cases a2 <;> cases b2 <;> cases a3 <;> cases b3 <;> rfl
  refine f2_linear_eq_of_basis gf64Spread32Lut gf64Spread32 hl0 (by rfl) hlx gf64Spread32_xor ?_ x
  have hall : (List.range 32).all
      (fun i => gf64Spread32Lut (bvBasis 32 i) == gf64Spread32 (bvBasis 32 i)) = true := by decide
  intro i hi
  exact beq_iff_eq.mp (of_range_all hall i hi)

/-- Exact production `kGf64SqByte[256]`-backed `gf64_sq` (`src/core/ocelot_gf64.hpp:113-120`). -/
def gf64SqLut (a : BitVec 64) : BitVec 64 :=
  let lo := gf64Spread32Lut (a.truncate 32)
  let hi := gf64Spread32Lut ((a >>> 32).truncate 32)
  let r0 := hi ^^^ (hi <<< 1) ^^^ (hi <<< 3) ^^^ (hi <<< 4)
  let r1 := gf64RedTopNib (hi >>> 60)
  lo ^^^ r0 ^^^ r1

theorem gf64SqLut_eq_gf64Sq (a : BitVec 64) : gf64SqLut a = gf64Sq a := by
  unfold gf64SqLut gf64Sq
  rw [gf64Spread32Lut_eq_gf64Spread32, gf64Spread32Lut_eq_gf64Spread32]

end OcelotBounds
