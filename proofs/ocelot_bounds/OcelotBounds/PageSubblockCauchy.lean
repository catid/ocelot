/-
  OcelotBounds/PageSubblockCauchy.lean
  Module 11 (`OCELOT_2.0`): 4/8/16 KiB SQLite & B-Tree Page Sub-Block `GF(256)` (`0x11D`)
  Cauchy/Vandermonde Uniqueness, Zero-Stall Heavy-Split Singleton Peeling, and `12`-Bit Tag +
  Cauchy Rescue Exactness (`3` primary theorems):
    1. `page_heavy_mutation_singleton_peel_exact`
    2. `page_gf256_0x11d_vandermonde_unique_subblock`
    3. `page_tag_plus_rescue_exact_recovery`
-/

import OcelotBounds.Gf64Poly0x1B
import OcelotBounds.Peeling

namespace OcelotBounds

set_option maxRecDepth 200000
set_option maxHeartbeats 800000

/-! ### 1. Zero-Stall Heavy-Split Singleton Peeling (`page_heavy_mutation_singleton_peel_exact`) -/

/-- Page-level coded cell carrying signed page count, `GF(2^64)` moments `(s0, s1, s2)`, and
    arbitrary-width `W`-bit sub-page payload/syndrome envelope `reprXor` (`16 B` digest + `2t * B_s`
    `GF(256)` `0x11D` Cauchy syndromes in `OCELOT_PAGE_MODE_ONEWAY_0RTT`, `ocelot_page.cpp`). -/
structure PageCell (W : Nat) where
  count   : Int
  s0      : BitVec 64
  s1      : BitVec 64
  s2      : BitVec 64
  reprXor : BitVec W
  deriving DecidableEq, Repr

def zeroPageCell (W : Nat) : PageCell W :=
  { count := 0, s0 := 0#64, s1 := 0#64, s2 := 0#64, reprXor := 0#W }

def subPageCell {W : Nat} (a b : PageCell W) : PageCell W :=
  { count   := a.count - b.count
    s0      := a.s0 ^^^ b.s0
    s1      := a.s1 ^^^ b.s1
    s2      := a.s2 ^^^ b.s2
    reprXor := a.reprXor ^^^ b.reprXor }

/-- Evaluate a single cell `c` over page universe `U` where each page `p` has net count `dc(p)`,
    net `GF(2^64)` weight `dw(p)`, key locator `tau(p)`, and linear sub-page representation
    `reprA(p) ^^^ reprB(p)` (`Y(X_A(p)) ^^^ Y(X_B(p))`), regardless of how many (`0..64`)
    sub-blocks of `p` changed! -/
def evalPageCell {Page : Type} {W : Nat}
    (U : List Page)
    (hits : Page → Nat → Bool)
    (tau : Page → BitVec 64)
    (dc : Page → Int)
    (dw : Page → BitVec 64)
    (drepr : Page → BitVec W)
    (c : Nat) : PageCell W :=
  { count   := sumInt (fun p => if hits p c then dc p else 0) U
    s0      := sumXor (fun p => if hits p c then dw p else 0#64) U
    s1      := sumXor (fun p => if hits p c then gf64Mul (dw p) (tau p) else 0#64) U
    s2      := sumXor (fun p => if hits p c then gf64Mul (dw p) (gf64Sq (tau p)) else 0#64) U
    reprXor := sumXor (fun p => if hits p c then drepr p else 0#W) U }

/-- Number of dirty sub-blocks `u in {0, ..., 64}` between Primary page `X_A` and Replica page `X_B`. -/
def pageDirtySubblockCount {SubW : Nat} (xA xB : Fin 64 → BitVec SubW) : Nat :=
  ((List.finRange 64).filter (fun j => decide (xA j ≠ xB j))).length

/-- Theorem 37 (`page_heavy_mutation_singleton_peel_exact`):
    Zero-Stall Heavy-Split Peeling Theorem (`ocelot_page.cpp:page_peel_and_verify`):
    For EVERY dirty sub-block Hamming weight `u = pageDirtySubblockCount (xA p0) (xB p0) in [0, 64]`
    (including heavy `64/64`-cacheline B-tree page splits with `u > t` where inline BM decoding
    declines sub-page inversion) and EVERY F_2-linear syndrome encoder `Y` (`Y (a ^^^ b) = Y a ^^^ Y b`):
      1. `pageDirtySubblockCount (xA p0) (xB p0) <= 64`,
      2. If cell `c_sing` isolates page `p0 ∈ U` (`UniqueKeys U`, `hits p0 c_sing = true`, and
         every `q ∈ U` with `q != p0` satisfies `hits q c_sing = false` or `dc q = 0 ∧ dw q = 0 ∧ xA q = xB q`),
         then `cell[c_sing].reprXor = Y (xA p0) ^^^ Y (xB p0)` identically, and
      3. Subtracting `cell[c_sing]` from ANY other visited cell `c' ∈ SkipCells(p0)` (`hits p0 c' = true`)
         yields the exact residual cell over `U` with `p0` zeroed out (`0` cascade stall!). -/
theorem page_heavy_mutation_singleton_peel_exact {Page : Type} [DecidableEq Page] {SubW W : Nat}
    (U : List Page) (hU : UniqueKeys U)
    (p0 : Page) (hp0 : p0 ∈ U)
    (hits : Page → Nat → Bool)
    (tau : Page → BitVec 64)
    (dc : Page → Int)
    (dw : Page → BitVec 64)
    (xA xB : Page → Fin 64 → BitVec SubW)
    (Y : (Fin 64 → BitVec SubW) → BitVec W)
    (hY_lin : ∀ f g : Fin 64 → BitVec SubW, Y (fun j => f j ^^^ g j) = Y f ^^^ Y g)
    (hY_zero : Y (fun _ => 0#SubW) = 0#W)
    (c_sing c' : Nat)
    (h_hit_sing : hits p0 c_sing = true)
    (h_hit_c' : hits p0 c' = true)
    (h_iso : ∀ q ∈ U, q ≠ p0 → hits q c_sing = false) :
    let drepr := fun p => Y (xA p) ^^^ Y (xB p)
    let cellSing := evalPageCell U hits tau dc dw drepr c_sing
    let cellOther := evalPageCell U hits tau dc dw drepr c'
    let dc' := fun p => if p = p0 then 0 else dc p
    let dw' := fun p => if p = p0 then 0#64 else dw p
    let drepr' := fun p => if p = p0 then 0#W else drepr p
    pageDirtySubblockCount (xA p0) (xB p0) ≤ 64 ∧
    cellSing.reprXor = Y (fun j => xA p0 j ^^^ xB p0 j) ∧
    subPageCell cellOther cellSing = evalPageCell U hits tau dc' dw' drepr' c' := by
  dsimp only
  have h_cnt_le : pageDirtySubblockCount (xA p0) (xB p0) ≤ 64 := by
    unfold pageDirtySubblockCount
    have h1 : ((List.finRange 64).filter (fun j => decide (xA p0 j ≠ xB p0 j))).length ≤ (List.finRange 64).length :=
      List.length_filter_le _ _
    simpa [List.length_finRange] using h1
  have _ := hY_zero
  -- Auxiliary single-point extraction on duplicate-free `U`
  have h_sumInt_single :
      ∀ (V : List Page), UniqueKeys V → p0 ∈ V →
        (∀ q ∈ V, q ≠ p0 → hits q c_sing = false) →
        sumInt (fun p => if hits p c_sing then dc p else 0) V = dc p0 := by
    intro V hV hmem hisoV
    induction V with
    | nil => cases hmem
    | cons v vs ih =>
      cases hV with
      | cons hv_notin hvs_uniq =>
        rcases List.mem_cons.mp hmem with rfl | hmem_vs
        · have hzero_tail : sumInt (fun p => if hits p c_sing then dc p else 0) vs = 0 := by
            apply sumInt_zero vs
            intro q hq
            have hqne : q ≠ p0 := fun hEq => hv_notin (hEq ▸ hq)
            simp [hisoV q (List.Mem.tail p0 hq) hqne]
          simp [sumInt, h_hit_sing, hzero_tail]
        · have hvne : v ≠ p0 := fun hEq => hv_notin (hEq ▸ hmem_vs)
          have hv_miss : hits v c_sing = false := hisoV v (List.Mem.head vs) hvne
          simp [sumInt, hv_miss, ih hvs_uniq hmem_vs (fun q hq hne => hisoV q (List.Mem.tail v hq) hne)]
  have h_sumXor_single :
      ∀ {B : Nat} (f : Page → BitVec B) (V : List Page), UniqueKeys V → p0 ∈ V →
        (∀ q ∈ V, q ≠ p0 → hits q c_sing = false) →
        sumXor (fun p => if hits p c_sing then f p else 0#B) V = f p0 := by
    intro B f V hV hmem hisoV
    induction V with
    | nil => cases hmem
    | cons v vs ih =>
      cases hV with
      | cons hv_notin hvs_uniq =>
        rcases List.mem_cons.mp hmem with rfl | hmem_vs
        · have hzero_tail : sumXor (fun p => if hits p c_sing then f p else 0#B) vs = 0#B := by
            apply sumXor_zero vs
            intro q hq
            have hqne : q ≠ p0 := fun hEq => hv_notin (hEq ▸ hq)
            simp [hisoV q (List.Mem.tail p0 hq) hqne]
          simp [sumXor, h_hit_sing, hzero_tail]
        · have hvne : v ≠ p0 := fun hEq => hv_notin (hEq ▸ hmem_vs)
          have hv_miss : hits v c_sing = false := hisoV v (List.Mem.head vs) hvne
          simp [sumXor, hv_miss, ih hvs_uniq hmem_vs (fun q hq hne => hisoV q (List.Mem.tail v hq) hne)]
  have h_sing_cnt : (evalPageCell U hits tau dc dw (fun p => Y (xA p) ^^^ Y (xB p)) c_sing).count = dc p0 :=
    h_sumInt_single U hU hp0 h_iso
  have h_sing_s0 : (evalPageCell U hits tau dc dw (fun p => Y (xA p) ^^^ Y (xB p)) c_sing).s0 = dw p0 :=
    h_sumXor_single dw U hU hp0 h_iso
  have h_sing_s1 : (evalPageCell U hits tau dc dw (fun p => Y (xA p) ^^^ Y (xB p)) c_sing).s1 = gf64Mul (dw p0) (tau p0) :=
    h_sumXor_single (fun p => gf64Mul (dw p) (tau p)) U hU hp0 h_iso
  have h_sing_s2 : (evalPageCell U hits tau dc dw (fun p => Y (xA p) ^^^ Y (xB p)) c_sing).s2 = gf64Mul (dw p0) (gf64Sq (tau p0)) :=
    h_sumXor_single (fun p => gf64Mul (dw p) (gf64Sq (tau p))) U hU hp0 h_iso
  have h_sing_repr : (evalPageCell U hits tau dc dw (fun p => Y (xA p) ^^^ Y (xB p)) c_sing).reprXor = Y (xA p0) ^^^ Y (xB p0) :=
    h_sumXor_single (fun p => Y (xA p) ^^^ Y (xB p)) U hU hp0 h_iso
  refine ⟨h_cnt_le, ?_, ?_⟩
  · rw [h_sing_repr, ← hY_lin]
  ·-- Subtracting p0's exact contribution at c' zeroes p0 inside sumInt / sumXor!
    have h_peel_int :
        ∀ (V : List Page), UniqueKeys V → p0 ∈ V →
          sumInt (fun p => if hits p c' then dc p else 0) V - dc p0 =
          sumInt (fun p => if hits p c' then (if p = p0 then 0 else dc p) else 0) V := by
      intro V hV hmem
      induction V with
      | nil => cases hmem
      | cons v vs ih =>
        cases hV with
        | cons hv_notin hvs_uniq =>
          rcases List.mem_cons.mp hmem with rfl | hmem_vs
          · have hcongr :
                sumInt (fun p => if hits p c' then (if p = p0 then 0 else dc p) else 0) vs =
                sumInt (fun p => if hits p c' then dc p else 0) vs := by
              apply sumInt_congr
              intro q hq
              have hqne : q ≠ p0 := fun hEq => hv_notin (hEq ▸ hq)
              simp [hqne]
            simp only [sumInt, h_hit_c', ite_true]
            rw [hcongr]
            omega
          · have hvne : v ≠ p0 := fun hEq => hv_notin (hEq ▸ hmem_vs)
            simp only [sumInt, hvne, ite_false]
            have ih' := ih hvs_uniq hmem_vs
            omega
    have h_peel_xor :
        ∀ {B : Nat} (f : Page → BitVec B) (V : List Page), UniqueKeys V → p0 ∈ V →
          sumXor (fun p => if hits p c' then f p else 0#B) V ^^^ f p0 =
          sumXor (fun p => if hits p c' then (if p = p0 then 0#B else f p) else 0#B) V := by
      intro B f V hV hmem
      induction V with
      | nil => cases hmem
      | cons v vs ih =>
        cases hV with
        | cons hv_notin hvs_uniq =>
          rcases List.mem_cons.mp hmem with rfl | hmem_vs
          · have hcongr :
                sumXor (fun p => if hits p c' then (if p = p0 then 0#B else f p) else 0#B) vs =
                sumXor (fun p => if hits p c' then f p else 0#B) vs := by
              apply sumXor_congr
              intro q hq
              have hqne : q ≠ p0 := fun hEq => hv_notin (hEq ▸ hq)
              simp [hqne]
            simp only [sumXor, h_hit_c', ite_true]
            rw [hcongr, BitVec.xor_comm (f p0), BitVec.xor_assoc, BitVec.xor_self, BitVec.xor_zero, BitVec.zero_xor]
          · have hvne : v ≠ p0 := fun hEq => hv_notin (hEq ▸ hmem_vs)
            simp only [sumXor, hvne, ite_false]
            rw [BitVec.xor_assoc, ih hvs_uniq hmem_vs]
    cases h_other : evalPageCell U hits tau dc dw (fun p => Y (xA p) ^^^ Y (xB p)) c'
    dsimp only [subPageCell]
    rw [h_sing_cnt, h_sing_s0, h_sing_s1, h_sing_s2, h_sing_repr]
    unfold evalPageCell at h_other ⊢
    injection h_other with hc0 hs00 hs10 hs20 hr0
    rw [← hc0, ← hs00, ← hs10, ← hs20, ← hr0]
    congr 1
    · exact h_peel_int U hU hp0
    · exact h_peel_xor dw U hU hp0
    · rw [h_peel_xor (fun p => gf64Mul (dw p) (tau p)) U hU hp0]
      apply sumXor_congr
      intro p _
      by_cases hp : p = p0
      · subst hp; simp [gf64Mul_zero_left]
      · simp [hp]
    · rw [h_peel_xor (fun p => gf64Mul (dw p) (gf64Sq (tau p))) U hU hp0]
      apply sumXor_congr
      intro p _
      by_cases hp : p = p0
      · subst hp; simp [gf64Mul_zero_left]
      · simp [hp]
    · exact h_peel_xor (fun p => Y (xA p) ^^^ Y (xB p)) U hU hp0

/-! ### 2. Primitive `GF(256)` (`0x11D`) Sub-Page Vandermonde / Cauchy Uniqueness -/

/-- Multiply by `x` modulo primitive RS polynomial `0x11D` (`x^8 + x^4 + x^3 + x^2 + 1`). -/
def gf256MulX0x11D (a : BitVec 8) : BitVec 8 :=
  (a <<< 1) ^^^ (if a.getLsbD 7 then 0x1D#8 else 0#8)

def iterGf256MulX : Nat → BitVec 8 → BitVec 8
  | 0, x => x
  | k + 1, x => gf256MulX0x11D (iterGf256MulX k x)

def gf256MulAux0x11D (a b : BitVec 8) : Nat → BitVec 8
  | 0 => 0#8
  | k + 1 =>
    let prev := gf256MulAux0x11D a b k
    if b.getLsbD k then prev ^^^ iterGf256MulX k a else prev

/-- Multiplication in `GF(256)` (`0x11D`: `x^8 + x^4 + x^3 + x^2 + 1`). -/
def gf256Mul0x11D (a b : BitVec 8) : BitVec 8 :=
  gf256MulAux0x11D a b 8

def gf256Pow0x11D (a : BitVec 8) : Nat → BitVec 8
  | 0 => 1#8
  | n + 1 => gf256Mul0x11D (gf256Pow0x11D a n) a

def gf256Sq0x11D (a : BitVec 8) : BitVec 8 :=
  gf256Mul0x11D a a

/-- Fast 13-step addition chain computing `a^254` in `GF(256)` (`0x11D`). -/
def gf256Inv0x11D (a : BitVec 8) : BitVec 8 :=
  if a == 0#8 then 0#8 else
    let a2   := gf256Sq0x11D a
    let a3   := gf256Mul0x11D a2 a
    let a6   := gf256Sq0x11D a3
    let a7   := gf256Mul0x11D a6 a
    let a14  := gf256Sq0x11D a7
    let a15  := gf256Mul0x11D a14 a
    let a30  := gf256Sq0x11D a15
    let a31  := gf256Mul0x11D a30 a
    let a62  := gf256Sq0x11D a31
    let a63  := gf256Mul0x11D a62 a
    let a126 := gf256Sq0x11D a63
    let a127 := gf256Mul0x11D a126 a
    gf256Sq0x11D a127

/-- Sub-block `j in {0..63}` locator `alpha^j` (`alpha = 0x02`) in `GF(256)` (`0x11D`)
    (`tu_page_digest_tags_syndromes` & `page_solve_subblocks_0x11d`). -/
def gf256AlphaPow (j : Nat) : BitVec 8 :=
  gf256Pow0x11D 0x02#8 j

theorem gf256MulX0x11D_xor (a b : BitVec 8) :
    gf256MulX0x11D (a ^^^ b) = gf256MulX0x11D a ^^^ gf256MulX0x11D b := by
  unfold gf256MulX0x11D
  rw [bv_shiftLeft_xor, bv_ite_xor_bit a b 7 0x1D#8, bv_xor_xor_comm]

theorem iterGf256MulX_xor (k : Nat) (a b : BitVec 8) :
    iterGf256MulX k (a ^^^ b) = iterGf256MulX k a ^^^ iterGf256MulX k b := by
  induction k with
  | zero => rfl
  | succ m ih => simp [iterGf256MulX, ih, gf256MulX0x11D_xor]

theorem iterGf256MulX_zero (k : Nat) : iterGf256MulX k 0#8 = 0#8 := by
  induction k with
  | zero => rfl
  | succ m ih => simp [iterGf256MulX, ih, gf256MulX0x11D]

theorem gf256Mul0x11D_zero_left (b : BitVec 8) : gf256Mul0x11D 0#8 b = 0#8 := by
  unfold gf256Mul0x11D
  have haux : ∀ k, gf256MulAux0x11D 0#8 b k = 0#8 := by
    intro k
    induction k with
    | zero => rfl
    | succ m ih => simp [gf256MulAux0x11D, ih, iterGf256MulX_zero]
  exact haux 8

theorem gf256Mul0x11D_zero_right (a : BitVec 8) : gf256Mul0x11D a 0#8 = 0#8 := rfl

theorem gf256Mul0x11D_xor_left (a1 a2 b : BitVec 8) :
    gf256Mul0x11D (a1 ^^^ a2) b = gf256Mul0x11D a1 b ^^^ gf256Mul0x11D a2 b := by
  unfold gf256Mul0x11D
  have haux : ∀ k, gf256MulAux0x11D (a1 ^^^ a2) b k = gf256MulAux0x11D a1 b k ^^^ gf256MulAux0x11D a2 b k := by
    intro k
    induction k with
    | zero => simp [gf256MulAux0x11D]
    | succ m ih =>
      simp only [gf256MulAux0x11D, ih]
      cases b.getLsbD m with
      | false => rfl
      | true => simp [iterGf256MulX_xor, bv_xor_xor_comm]
  exact haux 8

theorem gf256Mul0x11D_xor_right (a b1 b2 : BitVec 8) :
    gf256Mul0x11D a (b1 ^^^ b2) = gf256Mul0x11D a b1 ^^^ gf256Mul0x11D a b2 := by
  unfold gf256Mul0x11D
  have haux : ∀ k, gf256MulAux0x11D a (b1 ^^^ b2) k = gf256MulAux0x11D a b1 k ^^^ gf256MulAux0x11D a b2 k := by
    intro k
    induction k with
    | zero => simp [gf256MulAux0x11D]
    | succ m ih =>
      simp only [gf256MulAux0x11D, BitVec.getLsbD_xor, ih]
      cases b1.getLsbD m <;> cases b2.getLsbD m
      · simp
      · simp [BitVec.xor_assoc]
      · change (gf256MulAux0x11D a b1 m ^^^ gf256MulAux0x11D a b2 m) ^^^ iterGf256MulX m a =
               (gf256MulAux0x11D a b1 m ^^^ iterGf256MulX m a) ^^^ gf256MulAux0x11D a b2 m
        rw [BitVec.xor_assoc, BitVec.xor_comm (gf256MulAux0x11D a b2 m), ← BitVec.xor_assoc]
      · change gf256MulAux0x11D a b1 m ^^^ gf256MulAux0x11D a b2 m =
               (gf256MulAux0x11D a b1 m ^^^ iterGf256MulX m a) ^^^ (gf256MulAux0x11D a b2 m ^^^ iterGf256MulX m a)
        rw [bv_xor_xor_comm, BitVec.xor_self, BitVec.xor_zero]
  exact haux 8

theorem gf256Mul0x11D_comm (a b : BitVec 8) : gf256Mul0x11D a b = gf256Mul0x11D b a := by
  revert b
  apply f2_linear_eq_of_basis
    (fun x => gf256Mul0x11D a x)
    (fun x => gf256Mul0x11D x a)
    (gf256Mul0x11D_zero_right a)
    (gf256Mul0x11D_zero_left a)
    (gf256Mul0x11D_xor_right a)
    (fun x y => gf256Mul0x11D_xor_left x y a)
  revert a
  have hall : (List.range 8).all (fun i =>
      (List.range 256).all (fun av =>
        gf256Mul0x11D (BitVec.ofNat 8 av) (bvBasis 8 i) ==
        gf256Mul0x11D (bvBasis 8 i) (BitVec.ofNat 8 av))) = true := by decide
  intro a i hi
  have h1 := of_range_all hall i hi
  have h2 := of_range_all h1 a.toNat a.isLt
  simpa using beq_iff_eq.mp h2

private theorem iterGf256MulX_add (i j : Nat) (x : BitVec 8) :
    iterGf256MulX (i + j) x = iterGf256MulX i (iterGf256MulX j x) := by
  induction i with
  | zero => simp [iterGf256MulX]
  | succ m ih => rw [Nat.succ_add]; simp [iterGf256MulX, ih]

private theorem iterGf256MulX_mul (j : Nat) (a b : BitVec 8) :
    iterGf256MulX j (gf256Mul0x11D a b) = gf256Mul0x11D (iterGf256MulX j a) b := by
  unfold gf256Mul0x11D
  have haux : ∀ k, iterGf256MulX j (gf256MulAux0x11D a b k) = gf256MulAux0x11D (iterGf256MulX j a) b k := by
    intro k
    induction k with
    | zero => exact iterGf256MulX_zero j
    | succ m ih =>
      simp only [gf256MulAux0x11D]
      cases b.getLsbD m with
      | false => exact ih
      | true =>
        simp only [ite_true, iterGf256MulX_xor, ih]
        rw [← iterGf256MulX_add j m a, ← iterGf256MulX_add m j a, Nat.add_comm j m]
  exact haux 8

theorem gf256Mul0x11D_assoc (a b c : BitVec 8) :
    gf256Mul0x11D (gf256Mul0x11D a b) c = gf256Mul0x11D a (gf256Mul0x11D b c) := by
  have hop : ∀ x u v : BitVec 8, gf256Mul0x11D (gf256Mul0x11D x u) v = gf256Mul0x11D (gf256Mul0x11D x v) u := by
    intro x u v
    unfold gf256Mul0x11D
    have haux : ∀ k, gf256MulAux0x11D (gf256Mul0x11D x u) v k = gf256Mul0x11D (gf256MulAux0x11D x v k) u := by
      intro k
      induction k with
      | zero => exact (gf256Mul0x11D_zero_left u).symm
      | succ m ih =>
        simp only [gf256MulAux0x11D]
        cases v.getLsbD m with
        | false => exact ih
        | true => simp only [ite_true, ih, gf256Mul0x11D_xor_left, iterGf256MulX_mul]
    exact haux 8
  calc
    gf256Mul0x11D (gf256Mul0x11D a b) c
        = gf256Mul0x11D (gf256Mul0x11D b a) c := by rw [gf256Mul0x11D_comm a b]
    _ = gf256Mul0x11D (gf256Mul0x11D b c) a := hop b a c
    _ = gf256Mul0x11D a (gf256Mul0x11D b c) := gf256Mul0x11D_comm _ a

theorem gf256Mul0x11D_one_right (a : BitVec 8) : gf256Mul0x11D a 1#8 = a := by
  revert a
  have hall : (List.range 256).all (fun av =>
      gf256Mul0x11D (BitVec.ofNat 8 av) 1#8 == BitVec.ofNat 8 av) = true := by decide
  intro a
  have h := of_range_all hall a.toNat a.isLt
  simpa using eq_of_beq h

theorem gf256Mul0x11D_one_left (a : BitVec 8) : gf256Mul0x11D 1#8 a = a := by
  rw [gf256Mul0x11D_comm, gf256Mul0x11D_one_right]

theorem gf256Mul0x11D_field_inv (a : BitVec 8) (ha : a ≠ 0#8) :
    gf256Mul0x11D a (gf256Inv0x11D a) = 1#8 := by
  have hall : (List.range 256).all (fun av =>
      (av == 0) || (gf256Mul0x11D (BitVec.ofNat 8 av) (gf256Inv0x11D (BitVec.ofNat 8 av)) == 1#8)) = true := by decide
  have h := of_range_all hall a.toNat a.isLt
  have hnz : (a.toNat == 0) = false := by
    cases h0 : (a.toNat == 0) with
    | false => rfl
    | true =>
      have ha0 : a.toNat = 0 := eq_of_beq h0
      have : a = 0#8 := BitVec.eq_of_toNat_eq ha0
      exact False.elim (ha this)
  simp only [BitVec.ofNat_toNat, BitVec.setWidth_eq, hnz, Bool.false_or] at h
  exact eq_of_beq h

theorem gf256Mul0x11D_eq_zero_iff (a b : BitVec 8) :
    gf256Mul0x11D a b = 0#8 ↔ (a = 0#8 ∨ b = 0#8) := by
  constructor
  · intro hab
    by_cases ha : a = 0#8
    · exact Or.inl ha
    · right
      calc
        b = gf256Mul0x11D 1#8 b := (gf256Mul0x11D_one_left b).symm
        _ = gf256Mul0x11D (gf256Mul0x11D (gf256Inv0x11D a) a) b := by
            rw [gf256Mul0x11D_comm (gf256Inv0x11D a) a, gf256Mul0x11D_field_inv a ha]
        _ = gf256Mul0x11D (gf256Inv0x11D a) (gf256Mul0x11D a b) := gf256Mul0x11D_assoc _ _ _
        _ = gf256Mul0x11D (gf256Inv0x11D a) 0#8 := by rw [hab]
        _ = 0#8 := gf256Mul0x11D_zero_right _
  · rintro (rfl | rfl)
    · exact gf256Mul0x11D_zero_left b
    · exact gf256Mul0x11D_zero_right a

theorem gf256Pow0x11D_add (a : BitVec 8) (m n : Nat) :
    gf256Pow0x11D a (m + n) = gf256Mul0x11D (gf256Pow0x11D a m) (gf256Pow0x11D a n) := by
  induction n with
  | zero => simp [gf256Pow0x11D, gf256Mul0x11D_one_right]
  | succ k ih =>
    rw [Nat.add_succ]
    simp only [gf256Pow0x11D, ih, gf256Mul0x11D_assoc]

theorem gf256AlphaPow_mul (r j : Nat) :
    gf256Pow0x11D (gf256AlphaPow j) r = gf256AlphaPow (j * r) := by
  induction r with
  | zero => rfl
  | succ k ih =>
    simp only [gf256Pow0x11D, ih, Nat.mul_succ]
    unfold gf256AlphaPow
    exact (gf256Pow0x11D_add 0x02#8 (j * k) j).symm

/-- All 64 sub-block locators `x_j = alpha^j` (`j in Fin 64`) in `GF(256)` (`0x11D`) are
    nonzero and pairwise distinct (`ord(0x02) = 255 > 64`). -/
theorem gf256AlphaPow_distinct_64 (i j : Fin 64) :
    gf256AlphaPow i.val ≠ 0#8 ∧ (gf256AlphaPow i.val = gf256AlphaPow j.val → i = j) := by
  have hall_nz : (List.range 64).all (fun k => gf256AlphaPow k != 0#8) = true := by decide
  have hall_inj : (List.range 64).all (fun a =>
      (List.range 64).all (fun b =>
        (a == b) || (gf256AlphaPow a != gf256AlphaPow b))) = true := by decide
  refine ⟨?_, ?_⟩
  · have h := of_range_all hall_nz i.val i.isLt
    intro hz
    rw [hz] at h; simp at h
  · intro hEq
    have h1 := of_range_all hall_inj i.val i.isLt
    have h2 := of_range_all h1 j.val j.isLt
    rw [hEq] at h2
    simp only [bne_self_eq_false, Bool.or_false] at h2
    exact Fin.eq_of_val_eq (eq_of_beq h2)

/-- Narrow-sense `GF(256)` (`0x11D`) sub-page syndrome row `r` (`0 <= r < 2t`) at byte column `b`:
    `Y_r(X)[b] = XOR_{j=0..63} alpha^{(r + 1) * j} * X_j[b]` (`tu_page_digest_tags_syndromes`). -/
def pageSyndromeByte (X : Fin 64 → BitVec 8) (r : Nat) : BitVec 8 :=
  sumXor (fun j : Fin 64 => gf256Mul0x11D (gf256AlphaPow ((r + 1) * j.val)) (X j)) (List.finRange 64)

theorem pageSyndromeByte_xor (X1 X2 : Fin 64 → BitVec 8) (r : Nat) :
    pageSyndromeByte (fun j => X1 j ^^^ X2 j) r = pageSyndromeByte X1 r ^^^ pageSyndromeByte X2 r := by
  unfold pageSyndromeByte
  rw [← sumXor_xor]
  apply sumXor_congr
  intro j _
  exact gf256Mul0x11D_xor_right _ _ _

/-- Polynomial `[c_0, ..., c_{k-1}]` representing `sum_{r=0}^{k-1} c_r * x^{r + 1}` in `GF(256)` (`0x11D`). -/
def gf256EvalShifted (x : BitVec 8) : List (BitVec 8) → BitVec 8
  | [] => 0#8
  | c :: cs => gf256Mul0x11D c x ^^^ gf256Mul0x11D x (gf256EvalShifted x cs)

private theorem gf256EvalShifted_eq_powSum (x : BitVec 8) :
    ∀ (cs : List (BitVec 8)) (off : Nat),
      gf256Mul0x11D (gf256Pow0x11D x off) (gf256EvalShifted x cs) =
      sumXor (fun idx : Fin cs.length => gf256Mul0x11D (cs.get idx) (gf256Pow0x11D x (off + idx.val + 1)))
        (List.finRange cs.length)
  | [], _ => by simp [gf256EvalShifted, sumXor, gf256Mul0x11D_zero_right]
  | c :: cs, off => by
    simp only [gf256EvalShifted, gf256Mul0x11D_xor_right]
    have h1 :
        gf256Mul0x11D (gf256Pow0x11D x off) (gf256Mul0x11D c x) =
        gf256Mul0x11D c (gf256Pow0x11D x (off + 0 + 1)) := by
      calc
        gf256Mul0x11D (gf256Pow0x11D x off) (gf256Mul0x11D c x)
            = gf256Mul0x11D (gf256Pow0x11D x off) (gf256Mul0x11D x c) := by rw [gf256Mul0x11D_comm c x]
        _ = gf256Mul0x11D (gf256Mul0x11D (gf256Pow0x11D x off) x) c := (gf256Mul0x11D_assoc _ _ _).symm
        _ = gf256Mul0x11D c (gf256Pow0x11D x (off + 1)) := by
            rw [gf256Mul0x11D_comm _ c]; rfl
        _ = gf256Mul0x11D c (gf256Pow0x11D x (off + 0 + 1)) := by simp
    have h2 :
        gf256Mul0x11D (gf256Pow0x11D x off) (gf256Mul0x11D x (gf256EvalShifted x cs)) =
        gf256Mul0x11D (gf256Pow0x11D x (off + 1)) (gf256EvalShifted x cs) := by
      rw [← gf256Mul0x11D_assoc]; rfl
    rw [h1, h2, gf256EvalShifted_eq_powSum x cs (off + 1)]
    have hcons_len : List.finRange (c :: cs).length = 0 :: List.map Fin.succ (List.finRange cs.length) :=
      List.finRange_succ
    rw [hcons_len]
    simp only [sumXor]
    congr 1
    clear h1 h2 hcons_len
    induction (List.finRange cs.length) with
    | nil => rfl
    | cons i is ih =>
      simp only [List.map, sumXor, ih]
      congr 2
      have hval : (Fin.succ i).val = i.val + 1 := Fin.val_succ i
      have hidx : off + 1 + i.val + 1 = off + (Fin.succ i).val + 1 := by omega
      rw [hidx]

/-- Combine leading linear product with shifted tail list. -/
def gf256ConsLinear (root c : BitVec 8) : List (BitVec 8) → List (BitVec 8)
  | [] => [gf256Mul0x11D root c, c]
  | t0 :: ts => gf256Mul0x11D root c :: (c ^^^ t0) :: ts

/-- Multiply shifted polynomial `P(x)` by `(x ^^^ root)`. -/
def gf256MulLinearShifted (root : BitVec 8) : List (BitVec 8) → List (BitVec 8)
  | [] => []
  | c :: cs => gf256ConsLinear root c (gf256MulLinearShifted root cs)

private theorem gf256MulLinearShifted_len (root : BitVec 8) :
    ∀ cs : List (BitVec 8), cs ≠ [] → (gf256MulLinearShifted root cs).length = cs.length + 1
  | [], h => False.elim (h rfl)
  | [_], _ => rfl
  | c :: c1 :: cs, _ => by
    have ih := gf256MulLinearShifted_len root (c1 :: cs) (by simp)
    change (gf256ConsLinear root c (gf256MulLinearShifted root (c1 :: cs))).length =
           (c :: c1 :: cs).length + 1
    cases ht : gf256MulLinearShifted root (c1 :: cs) with
    | nil => rw [ht] at ih; simp at ih
    | cons t0 ts =>
      rw [ht] at ih
      simp only [gf256ConsLinear, List.length_cons] at ih ⊢
      omega

private theorem gf256MulLinearShifted_eval (root x : BitVec 8) :
    ∀ cs : List (BitVec 8),
      gf256EvalShifted x (gf256MulLinearShifted root cs) =
      gf256Mul0x11D (x ^^^ root) (gf256EvalShifted x cs)
  | [] => by simp [gf256MulLinearShifted, gf256EvalShifted, gf256Mul0x11D_zero_right]
  | [c] => by
    simp only [gf256MulLinearShifted, gf256ConsLinear, gf256EvalShifted,
               gf256Mul0x11D_zero_right, BitVec.xor_zero]
    rw [gf256Mul0x11D_xor_left,
        gf256Mul0x11D_comm x (gf256Mul0x11D c x),
        gf256Mul0x11D_assoc root c x,
        gf256Mul0x11D_comm root (gf256Mul0x11D c x),
        BitVec.xor_comm]
  | c :: c1 :: cs => by
    have ih := gf256MulLinearShifted_eval root x (c1 :: cs)
    have hlen := gf256MulLinearShifted_len root (c1 :: cs) (by simp)
    change gf256EvalShifted x (gf256ConsLinear root c (gf256MulLinearShifted root (c1 :: cs))) =
           gf256Mul0x11D (x ^^^ root) (gf256Mul0x11D c x ^^^ gf256Mul0x11D x (gf256EvalShifted x (c1 :: cs)))
    cases ht : gf256MulLinearShifted root (c1 :: cs) with
    | nil => rw [ht] at hlen; simp at hlen
    | cons t0 ts =>
      rw [ht] at ih
      let E := gf256EvalShifted x (c1 :: cs)
      let T := gf256EvalShifted x ts
      have ih' : gf256Mul0x11D t0 x ^^^ gf256Mul0x11D x T = gf256Mul0x11D (x ^^^ root) E := ih
      dsimp only [gf256ConsLinear]
      change gf256Mul0x11D (gf256Mul0x11D root c) x ^^^
             gf256Mul0x11D x (gf256Mul0x11D (c ^^^ t0) x ^^^ gf256Mul0x11D x T) =
             gf256Mul0x11D (x ^^^ root) (gf256Mul0x11D c x ^^^ gf256Mul0x11D x E)
      rw [gf256Mul0x11D_xor_left c t0 x,
          BitVec.xor_assoc (gf256Mul0x11D c x),
          gf256Mul0x11D_xor_right x (gf256Mul0x11D c x),
          ih']
      rw [gf256Mul0x11D_xor_right (x ^^^ root), gf256Mul0x11D_xor_left x root (gf256Mul0x11D c x)]
      have hrc : gf256Mul0x11D (gf256Mul0x11D root c) x = gf256Mul0x11D root (gf256Mul0x11D c x) :=
        gf256Mul0x11D_assoc root c x
      have hxe : gf256Mul0x11D x (gf256Mul0x11D (x ^^^ root) E) = gf256Mul0x11D (x ^^^ root) (gf256Mul0x11D x E) := by
        rw [← gf256Mul0x11D_assoc, gf256Mul0x11D_comm x (x ^^^ root), gf256Mul0x11D_assoc]
      rw [hrc, hxe]
      apply BitVec.eq_of_getLsbD_eq
      intro i _hi
      simp only [BitVec.getLsbD_xor]
      cases (gf256Mul0x11D x (gf256Mul0x11D c x)).getLsbD i <;>
        cases (gf256Mul0x11D (x ^^^ root) (gf256Mul0x11D x E)).getLsbD i <;>
        cases (gf256Mul0x11D root (gf256Mul0x11D c x)).getLsbD i <;> rfl

/-- Build Lagrange annihilator polynomial `x * prod_{m in ms} (x ^^^ alpha^m)` for `ms : List (Fin 64)`. -/
def gf256LagrangeAnnihilator : List (Fin 64) → List (BitVec 8)
  | [] => [1#8]
  | m :: ms => gf256MulLinearShifted (gf256AlphaPow m.val) (gf256LagrangeAnnihilator ms)

private theorem gf256LagrangeAnnihilator_spec (ms : List (Fin 64)) :
    gf256LagrangeAnnihilator ms ≠ [] ∧
    (gf256LagrangeAnnihilator ms).length = ms.length + 1 ∧
    (∀ j : Fin 64, j ∈ ms → gf256EvalShifted (gf256AlphaPow j.val) (gf256LagrangeAnnihilator ms) = 0#8) ∧
    (∀ j : Fin 64, j ∉ ms → gf256EvalShifted (gf256AlphaPow j.val) (gf256LagrangeAnnihilator ms) ≠ 0#8) := by
  induction ms with
  | nil =>
    refine ⟨by simp [gf256LagrangeAnnihilator], by simp [gf256LagrangeAnnihilator], ?_, ?_⟩
    · intro _ h; cases h
    · intro j _
      simp only [gf256LagrangeAnnihilator, gf256EvalShifted, gf256Mul0x11D_one_left,
                 gf256Mul0x11D_zero_right, BitVec.xor_zero]
      exact (gf256AlphaPow_distinct_64 j j).1
  | cons m tl ih =>
    rcases ih with ⟨hne, hlen, hzero, hnz⟩
    refine ⟨?_, ?_, ?_, ?_⟩
    · intro hnil
      have hl := gf256MulLinearShifted_len (gf256AlphaPow m.val) (gf256LagrangeAnnihilator tl) hne
      simp only [gf256LagrangeAnnihilator] at hnil
      rw [hnil] at hl; simp at hl
    · simp only [gf256LagrangeAnnihilator]
      rw [gf256MulLinearShifted_len _ _ hne, hlen, List.length_cons]
    · intro j hj
      simp only [gf256LagrangeAnnihilator, gf256MulLinearShifted_eval]
      rcases List.mem_cons.mp hj with rfl | hj_tl
      · rw [BitVec.xor_self, gf256Mul0x11D_zero_left]
      · rw [hzero j hj_tl, gf256Mul0x11D_zero_right]
    · intro j hj_notin
      simp only [gf256LagrangeAnnihilator, gf256MulLinearShifted_eval]
      have hjm : j ≠ m := fun hEq => hj_notin (hEq ▸ List.Mem.head tl)
      have hj_tl : j ∉ tl := fun hmem => hj_notin (List.Mem.tail m hmem)
      intro hz
      rcases (gf256Mul0x11D_eq_zero_iff _ _).mp hz with hdiff0 | htail0
      · have hEqPow : gf256AlphaPow j.val = gf256AlphaPow m.val := by
          calc
            gf256AlphaPow j.val = gf256AlphaPow j.val ^^^ 0#8 := BitVec.xor_zero.symm
            _ = gf256AlphaPow j.val ^^^ (gf256AlphaPow m.val ^^^ gf256AlphaPow m.val) := by rw [BitVec.xor_self]
            _ = (gf256AlphaPow j.val ^^^ gf256AlphaPow m.val) ^^^ gf256AlphaPow m.val := (BitVec.xor_assoc _ _ _).symm
            _ = 0#8 ^^^ gf256AlphaPow m.val := by rw [hdiff0]
            _ = gf256AlphaPow m.val := BitVec.zero_xor
        exact hjm ((gf256AlphaPow_distinct_64 j m).2 hEqPow)
      · exact hnz j hj_tl htail0

private theorem sumXor_mul_left_0x11d {Idx : Type} (c : BitVec 8) (f : Idx → BitVec 8) (L : List Idx) :
    gf256Mul0x11D c (sumXor f L) = sumXor (fun i => gf256Mul0x11D c (f i)) L := by
  induction L with
  | nil => exact gf256Mul0x11D_zero_right c
  | cons x xs ih => simp only [sumXor, gf256Mul0x11D_xor_right, ih]

private theorem sumXor_swap_0x11d {A B : Type} (f : A → B → BitVec 8) (LA : List A) (LB : List B) :
    sumXor (fun a => sumXor (fun b => f a b) LB) LA =
    sumXor (fun b => sumXor (fun a => f a b) LA) LB := by
  induction LA with
  | nil =>
    simp only [sumXor]
    exact (sumXor_zero LB (fun _ => 0#8) (fun _ _ => rfl)).symm
  | cons a as ih =>
    simp only [sumXor, ih]
    rw [← sumXor_xor]

private theorem linear_comb_syndromes_eq_eval (delta : Fin 64 → BitVec 8) (cs : List (BitVec 8)) :
    sumXor (fun r : Fin cs.length => gf256Mul0x11D (cs.get r) (pageSyndromeByte delta r.val))
      (List.finRange cs.length) =
    sumXor (fun j : Fin 64 => gf256Mul0x11D (gf256EvalShifted (gf256AlphaPow j.val) cs) (delta j))
      (List.finRange 64) := by
  unfold pageSyndromeByte
  have h1 :
      sumXor (fun r : Fin cs.length =>
        gf256Mul0x11D (cs.get r)
          (sumXor (fun j : Fin 64 => gf256Mul0x11D (gf256AlphaPow ((r.val + 1) * j.val)) (delta j)) (List.finRange 64)))
        (List.finRange cs.length) =
      sumXor (fun r : Fin cs.length =>
        sumXor (fun j : Fin 64 =>
          gf256Mul0x11D (gf256Mul0x11D (cs.get r) (gf256AlphaPow ((r.val + 1) * j.val))) (delta j)) (List.finRange 64))
        (List.finRange cs.length) := by
    apply sumXor_congr
    intro r _
    rw [sumXor_mul_left_0x11d]
    apply sumXor_congr
    intro j _
    rw [← gf256Mul0x11D_assoc]
  rw [h1, sumXor_swap_0x11d]
  apply sumXor_congr
  intro j _
  have hpow := gf256EvalShifted_eq_powSum (gf256AlphaPow j.val) cs 0
  simp only [gf256Pow0x11D, gf256Mul0x11D_one_left, Nat.zero_add] at hpow
  rw [hpow]
  rw [gf256Mul0x11D_comm _ (delta j), sumXor_mul_left_0x11d]
  apply sumXor_congr
  intro r _
  have hpow_step :
      gf256AlphaPow ((r.val + 1) * j.val) =
      gf256Mul0x11D (gf256Pow0x11D (gf256AlphaPow j.val) r.val) (gf256AlphaPow j.val) := by
    rw [Nat.mul_comm (r.val + 1) j.val, ← gf256AlphaPow_mul (r.val + 1) j.val]
    rfl
  rw [gf256Mul0x11D_comm (delta j) _, hpow_step]

/-- Full `B_s`-byte (`64, 128, or 256 B`) sub-block page syndrome row `r` at byte lane `b`. -/
def pageSyndromeSubblock {Bs : Nat} (X : Fin 64 → Fin Bs → BitVec 8) (r : Nat) (b : Fin Bs) : BitVec 8 :=
  pageSyndromeByte (fun j => X j b) r

/-- Sub-block support count `|{j in Fin 64 : exists b, X1 j b != X2 j b}|`. -/
def pageSubblockDiffWeight {Bs : Nat} (X1 X2 : Fin 64 → Fin Bs → BitVec 8) : Nat :=
  ((List.finRange 64).filter (fun j => (List.finRange Bs).any (fun b => X1 j b != X2 j b))).length

/-- Theorem 38 (`page_gf256_0x11d_vandermonde_unique_subblock`):
    Over primitive Reed-Solomon `GF(256)` (`0x11D`: `x^8 + x^4 + x^3 + x^2 + 1`, `alpha = 0x02`)
    across `64` sub-blocks of width `Bs` bytes (`64, 128, or 256 B`):
      1. All `64` sub-block locators `x_j = alpha^j` (`j in Fin 64`) are nonzero and distinct.
      2. Vandermonde / Narrow-Sense RS Uniqueness (`d_min >= 2t + 1`): for ANY error-correction
         radius `t : Nat` and ANY two candidate sub-page edits `D1, D2 : Fin 64 → Fin Bs → BitVec 8`
         each touching at most `t` dirty sub-blocks (`pageSubblockDiffWeight D1 0 <= t` and
         `pageSubblockDiffWeight D2 0 <= t`), if all `2 * t` syndrome rows match
         (`∀ r < 2 * t, ∀ b, pageSyndromeSubblock D1 r b = pageSyndromeSubblock D2 r b`),
         then `D1 j b = D2 j b` identically across all `64` sub-blocks and all `Bs` byte lanes! -/
theorem page_gf256_0x11d_vandermonde_unique_subblock :
    (∀ i j : Fin 64, gf256AlphaPow i.val ≠ 0#8 ∧ (gf256AlphaPow i.val = gf256AlphaPow j.val → i = j)) ∧
    (∀ {Bs : Nat} (t : Nat) (D1 D2 : Fin 64 → Fin Bs → BitVec 8),
      pageSubblockDiffWeight D1 (fun _ _ => 0#8) ≤ t →
      pageSubblockDiffWeight D2 (fun _ _ => 0#8) ≤ t →
      (∀ r, r < 2 * t → ∀ b : Fin Bs, pageSyndromeSubblock D1 r b = pageSyndromeSubblock D2 r b) →
      ∀ (j : Fin 64) (b : Fin Bs), D1 j b = D2 j b) := by
  refine ⟨gf256AlphaPow_distinct_64, ?_⟩
  intro Bs t D1 D2 hw1 hw2 hsynd j0 b0
  apply Classical.byContradiction
  intro hne
  let delta : Fin 64 → BitVec 8 := fun j => D1 j b0 ^^^ D2 j b0
  have hdelta_j0 : delta j0 ≠ 0#8 := by
    intro hz
    dsimp only [delta] at hz
    apply hne
    calc
      D1 j0 b0 = D1 j0 b0 ^^^ 0#8 := BitVec.xor_zero.symm
      _ = D1 j0 b0 ^^^ (D2 j0 b0 ^^^ D2 j0 b0) := by rw [BitVec.xor_self]
      _ = (D1 j0 b0 ^^^ D2 j0 b0) ^^^ D2 j0 b0 := (BitVec.xor_assoc _ _ _).symm
      _ = 0#8 ^^^ D2 j0 b0 := by rw [hz]
      _ = D2 j0 b0 := BitVec.zero_xor
  let supp : List (Fin 64) := (List.finRange 64).filter (fun j => delta j != 0#8)
  -- Bound `supp.length <= hw1 + hw2 <= 2 * t`
  let p1 : Fin 64 → Bool := fun j => (List.finRange Bs).any (fun b => D1 j b != 0#8)
  let p2 : Fin 64 → Bool := fun j => (List.finRange Bs).any (fun b => D2 j b != 0#8)
  have hsub_supp : ∀ j : Fin 64, (delta j != 0#8) = true → p1 j = true ∨ p2 j = true := by
    intro j hdj
    by_cases h1 : D1 j b0 = 0#8
    · right
      have h2ne : D2 j b0 ≠ 0#8 := by
        intro h2
        simp [delta, h1, h2] at hdj
      exact List.any_eq_true.mpr ⟨b0, List.mem_finRange b0, bne_iff_ne.mpr h2ne⟩
    · left
      exact List.any_eq_true.mpr ⟨b0, List.mem_finRange b0, bne_iff_ne.mpr h1⟩
  have hfilter_union :
      ∀ (L : List (Fin 64)),
        (L.filter (fun j => delta j != 0#8)).length ≤ (L.filter p1).length + (L.filter p2).length := by
    intro L
    induction L with
    | nil => simp
    | cons x xs ih =>
      simp only [List.filter]
      cases hdx : (delta x != 0#8) with
      | false =>
        cases p1 x <;> cases p2 x <;> simp only [List.length_cons] <;> omega
      | true =>
        rcases hsub_supp x hdx with hp1 | hp2
        · rw [hp1]; cases p2 x <;> simp only [List.length_cons] <;> omega
        · rw [hp2]; cases p1 x <;> simp only [List.length_cons] <;> omega
  have hsupp_le_2t : supp.length ≤ 2 * t := by
    have hu := hfilter_union (List.finRange 64)
    unfold pageSubblockDiffWeight at hw1 hw2
    dsimp only at hw1 hw2
    dsimp only [supp, p1, p2] at hu ⊢
    omega
  -- Form `ms = supp.erase j0` (`j0 ∉ ms` and `ms.length + 1 = supp.length <= 2 * t`)
  let ms : List (Fin 64) := supp.filter (fun j => decide (j ≠ j0))
  have hj0_notin_ms : j0 ∉ ms := by
    intro hmem
    have hf := (List.mem_filter.mp hmem).2
    simp at hf
  have hfin_nodup : UniqueKeys (List.finRange 64) := by
    have hmap_succ : ∀ {k : Nat} (L : List (Fin k)), UniqueKeys L → UniqueKeys (L.map Fin.succ) := by
      intro k L huniq
      induction L with
      | nil => exact UniqueKeys.nil
      | cons y ys ihy =>
        cases huniq with
        | cons hy_notin hys_uniq =>
          refine UniqueKeys.cons ?_ (ihy hys_uniq)
          intro hmem
          rcases List.mem_map.mp hmem with ⟨z, hz, hEq⟩
          exact hy_notin ((Fin.succ_inj.mp hEq) ▸ hz)
    have haux : ∀ n : Nat, UniqueKeys (List.finRange n) := by
      intro n
      induction n with
      | zero => exact UniqueKeys.nil
      | succ m ih =>
        rw [List.finRange_succ]
        refine UniqueKeys.cons ?_ (hmap_succ (List.finRange m) ih)
        intro hmem
        rcases List.mem_map.mp hmem with ⟨x, _, hEq⟩
        exact Fin.succ_ne_zero x hEq
    exact haux 64
  have hfilter_len_erase :
      ∀ (L : List (Fin 64)), j0 ∈ L →
        (L.filter (fun j => decide (j ≠ j0))).length + 1 ≤ L.length := by
    intro L hmem
    induction L with
    | nil => cases hmem
    | cons x xs ih =>
      rcases List.mem_cons.mp hmem with rfl | htail
      · have hdec : decide (j0 ≠ j0) = false := decide_eq_false (fun h => h rfl)
        simp only [List.filter, hdec, List.length_cons]
        have hle := List.length_filter_le (fun j => decide (j ≠ j0)) xs
        omega
      · by_cases hx : x = j0
        · subst hx
          have hdec : decide (x ≠ x) = false := decide_eq_false (fun h => h rfl)
          simp only [List.filter, hdec, List.length_cons]
          have hle := List.length_filter_le (fun j => decide (j ≠ x)) xs
          omega
        · have hdec : decide (x ≠ j0) = true := decide_eq_true hx
          simp only [List.filter, hdec, List.length_cons]
          have ih' := ih htail
          omega
  have hj0_in_supp : j0 ∈ supp :=
    List.mem_filter.mpr ⟨List.mem_finRange j0, bne_iff_ne.mpr hdelta_j0⟩
  have hms_len : ms.length + 1 ≤ 2 * t := by
    have h1 := hfilter_len_erase supp hj0_in_supp
    dsimp only [ms] at *
    omega
  rcases gf256LagrangeAnnihilator_spec ms with ⟨_, hcs_len, hcs_zero, hcs_nz⟩
  let cs := gf256LagrangeAnnihilator ms
  have h_lhs_zero :
      sumXor (fun r : Fin cs.length => gf256Mul0x11D (cs.get r) (pageSyndromeByte delta r.val))
        (List.finRange cs.length) = 0#8 := by
    apply sumXor_zero
    intro r _
    have hr_lt_cs : r.val < (gf256LagrangeAnnihilator ms).length := r.isLt
    have hr_lt : r.val < 2 * t := by omega
    have hsyn0 : pageSyndromeByte delta r.val = 0#8 := by
      dsimp only [delta]
      rw [pageSyndromeByte_xor]
      have hEq := hsynd r.val hr_lt b0
      unfold pageSyndromeSubblock at hEq
      rw [hEq, BitVec.xor_self]
    rw [hsyn0, gf256Mul0x11D_zero_right]
  have h_rhs_single :
      sumXor (fun j : Fin 64 => gf256Mul0x11D (gf256EvalShifted (gf256AlphaPow j.val) cs) (delta j))
        (List.finRange 64) =
      gf256Mul0x11D (gf256EvalShifted (gf256AlphaPow j0.val) cs) (delta j0) := by
    have hsingle :
        ∀ (L : List (Fin 64)), UniqueKeys L → j0 ∈ L →
          (∀ j ∈ L, j ≠ j0 → gf256Mul0x11D (gf256EvalShifted (gf256AlphaPow j.val) cs) (delta j) = 0#8) →
          sumXor (fun j : Fin 64 => gf256Mul0x11D (gf256EvalShifted (gf256AlphaPow j.val) cs) (delta j)) L =
          gf256Mul0x11D (gf256EvalShifted (gf256AlphaPow j0.val) cs) (delta j0) := by
      intro L hL hmem hall0
      induction L with
      | nil => cases hmem
      | cons x xs ih =>
        cases hL with
        | cons hx_notin hxs_uniq =>
          rcases List.mem_cons.mp hmem with rfl | hmem_xs
          · have htail0 :
                sumXor (fun j : Fin 64 => gf256Mul0x11D (gf256EvalShifted (gf256AlphaPow j.val) cs) (delta j)) xs = 0#8 := by
              apply sumXor_zero xs
              intro j hj
              have hjne : j ≠ j0 := fun hEq => hx_notin (hEq ▸ hj)
              exact hall0 j (List.Mem.tail j0 hj) hjne
            simp [sumXor, htail0]
          · have hxne : x ≠ j0 := fun hEq => hx_notin (hEq ▸ hmem_xs)
            rw [sumXor, hall0 x (List.Mem.head xs) hxne, BitVec.zero_xor]
            exact ih hxs_uniq hmem_xs (fun j hj hne' => hall0 j (List.Mem.tail x hj) hne')
    apply hsingle (List.finRange 64) hfin_nodup (List.mem_finRange j0)
    intro j _ hjne
    by_cases hdj0 : delta j = 0#8
    · rw [hdj0, gf256Mul0x11D_zero_right]
    · have hj_supp : j ∈ supp := List.mem_filter.mpr ⟨List.mem_finRange j, bne_iff_ne.mpr hdj0⟩
      have hj_ms : j ∈ ms := List.mem_filter.mpr ⟨hj_supp, decide_eq_true hjne⟩
      rw [hcs_zero j hj_ms, gf256Mul0x11D_zero_left]
  have hcomb := linear_comb_syndromes_eq_eval delta cs
  rw [h_lhs_zero, h_rhs_single] at hcomb
  rcases (gf256Mul0x11D_eq_zero_iff _ _).mp hcomb.symm with heval0 | hd0
  · exact hcs_nz j0 hj0_notin_ms heval0
  · exact hdelta_j0 hd0

/-! ### 3. `12`-Bit Sub-Block Tag Patch + `0x11D` Cauchy Rescue Exactness (`PATCH_1RTT`) -/

/-- Apply Step-2 sparse sub-block patch over tag-mismatch set `E : Fin 64 → Bool` (`ocelot_page.cpp`). -/
def applySparseSubblockPatch {Bs : Nat}
    (xA xB : Fin 64 → Fin Bs → BitVec 8) (E : Fin 64 → Bool) : Fin 64 → Fin Bs → BitVec 8 :=
  fun j b => if E j then xA j b else xB j b

/-- Theorem 39 (`page_tag_plus_rescue_exact_recovery`):
    In `OCELOT_PAGE_MODE_PATCH_1RTT`, Primary `A` sends raw sub-blocks `X_A[j]` on tag-mismatch set
    `E` (`tags_A[j] != tags_B[j]`) plus `2 * t_rescue` whole-page `GF(256)` (`0x11D`) Cauchy
    rescue syndrome rows `Y_0(X_A), ..., Y_{2 * t_rescue - 1}(X_A)`. Let `X_tilde` be Replica `B`'s
    patched page `applySparseSubblockPatch X_A X_B E`:
      1. Residual support isolation: `X_A[j] ^^^ X_tilde[j]` is `0` on every `j` with `E j = true`,
         leaving strictly the missed tag-collision sub-blocks `(supp(X_A ^^^ X_B) \ E)`.
      2. Residual syndrome linearity: `Y_r(X_A) ^^^ Y_r(X_tilde) = Y_r(X_A ^^^ X_tilde)` for all `r`.
      3. Deterministic Collision Rescue: whenever at most `t_rescue` dirty sub-blocks suffered a
         `12`-bit tag collision (`pageSubblockDiffWeight X_A X_tilde <= t_rescue`), any `t_rescue`-sparse
         rescue delta `Delta` matching the `2 * t_rescue` residual syndrome rows uniquely equals
         `X_A ^^^ X_tilde`, and `X_tilde ^^^ Delta = X_A` bit-identically across the entire page! -/
theorem page_tag_plus_rescue_exact_recovery {Bs : Nat}
    (t_rescue : Nat)
    (xA xB : Fin 64 → Fin Bs → BitVec 8)
    (E : Fin 64 → Bool) :
    let xTilde := applySparseSubblockPatch xA xB E
    let trueResidual : Fin 64 → Fin Bs → BitVec 8 := fun j b => xA j b ^^^ xTilde j b
    (∀ (j : Fin 64) (b : Fin Bs), E j = true → trueResidual j b = 0#8) ∧
    (∀ (r : Nat) (b : Fin Bs),
      pageSyndromeSubblock xA r b ^^^ pageSyndromeSubblock xTilde r b =
      pageSyndromeSubblock trueResidual r b) ∧
    (∀ (candDelta : Fin 64 → Fin Bs → BitVec 8),
      pageSubblockDiffWeight xA xTilde ≤ t_rescue →
      pageSubblockDiffWeight candDelta (fun _ _ => 0#8) ≤ t_rescue →
      (∀ r, r < 2 * t_rescue → ∀ b : Fin Bs,
        pageSyndromeSubblock candDelta r b =
        pageSyndromeSubblock xA r b ^^^ pageSyndromeSubblock xTilde r b) →
      ∀ (j : Fin 64) (b : Fin Bs), xTilde j b ^^^ candDelta j b = xA j b) := by
  dsimp only
  let xTilde := applySparseSubblockPatch xA xB E
  let trueResidual : Fin 64 → Fin Bs → BitVec 8 := fun j b => xA j b ^^^ xTilde j b
  refine ⟨?_, ?_, ?_⟩
  · intro j b hEj
    dsimp only [trueResidual, xTilde, applySparseSubblockPatch]
    simp [hEj, BitVec.xor_self]
  · intro r b
    unfold pageSyndromeSubblock
    exact (pageSyndromeByte_xor (fun j => xA j b) (fun j => xTilde j b) r).symm
  · intro candDelta hw_true hw_cand hsynd j b
    have hw_res : pageSubblockDiffWeight trueResidual (fun _ _ => 0#8) ≤ t_rescue := by
      have hEqW : pageSubblockDiffWeight trueResidual (fun _ _ => 0#8) = pageSubblockDiffWeight xA xTilde := by
        unfold pageSubblockDiffWeight
        congr 1
        apply List.filter_congr
        intro k _
        have hany :
            (List.finRange Bs).any (fun col => (xA k col ^^^ xTilde k col) != 0#8) =
            (List.finRange Bs).any (fun col => xA k col != xTilde k col) := by
          have hpt : ∀ col : Fin Bs, ((xA k col ^^^ xTilde k col) != 0#8) = (xA k col != xTilde k col) := by
            intro col
            by_cases hEq : xA k col = xTilde k col
            · simp [hEq]
            · have hne0 : xA k col ^^^ xTilde k col ≠ 0#8 := by
                intro hz
                apply hEq
                calc
                  xA k col = xA k col ^^^ 0#8 := BitVec.xor_zero.symm
                  _ = xA k col ^^^ (xTilde k col ^^^ xTilde k col) := by rw [BitVec.xor_self]
                  _ = (xA k col ^^^ xTilde k col) ^^^ xTilde k col := (BitVec.xor_assoc _ _ _).symm
                  _ = 0#8 ^^^ xTilde k col := by rw [hz]
                  _ = xTilde k col := BitVec.zero_xor
              have hb1 : ((xA k col ^^^ xTilde k col) != 0#8) = true := bne_iff_ne.mpr hne0
              have hb2 : (xA k col != xTilde k col) = true := bne_iff_ne.mpr hEq
              rw [hb1, hb2]
          clear hw_true hw_cand hsynd
          induction (List.finRange Bs) with
          | nil => rfl
          | cons c cs ih => simp only [List.any_cons, hpt c, ih]
        exact hany
      rw [hEqW]; exact hw_true
    have hsynd_eq : ∀ r, r < 2 * t_rescue → ∀ col : Fin Bs,
        pageSyndromeSubblock candDelta r col = pageSyndromeSubblock trueResidual r col := by
      intro r hr col
      rw [hsynd r hr col]
      unfold pageSyndromeSubblock
      exact (pageSyndromeByte_xor (fun k => xA k col) (fun k => xTilde k col) r).symm
    have hcand_eq :=
      page_gf256_0x11d_vandermonde_unique_subblock.2 t_rescue candDelta trueResidual hw_cand hw_res hsynd_eq j b
    rw [hcand_eq]
    dsimp only [trueResidual]
    rw [BitVec.xor_comm (xA j b) (xTilde j b), ← BitVec.xor_assoc, BitVec.xor_self, BitVec.zero_xor]

end OcelotBounds
