/-
  OcelotBounds/Sampler.lean
  Formal verification of Ocelot pure-integer scale-free skip samplers:
    1. `sampler_nonhit_telescopes`: Denominator-cleared Harmonic survival product
       \prod_{k=i+1}^{j} (k / (k + 2)) = (i + 1)(i + 2) / ((j + 1)(j + 2))
       plus general monotone survival telescoping `sampler_monotone_telescopes`.
    2. `sampler_cell_zero_universal`: Universal `cell[0]` hit invariant establishing
       `cell[0].keyXor = S_1` and `cell[0].count = |A| - |B|`.
    3. `sampler_isqrt_step_monotone`: Bracket uniqueness and strict forward progress
       (i + 1 <= j) for strictly increasing cumulative denominators F(k).
    4. `sampler_step_no_overflow`: Exact 64-bit and 128-bit integer range bounds and
       exhaustion-sentinel separation (j <= 2^32 - 2 < 0xFFFFFFFF).
-/

namespace OcelotBounds

/-- Numerator of the general monotone survival product \prod_{s=0}^{steps-1} (F(i+s) / F(i+s+1)). -/
def survProdNum (F : Nat → Nat) (i : Nat) : Nat → Nat
  | 0 => 1
  | s + 1 => survProdNum F i s * F (i + s)

/-- Denominator of the general monotone survival product \prod_{s=0}^{steps-1} (F(i+s) / F(i+s+1)). -/
def survProdDen (F : Nat → Nat) (i : Nat) : Nat → Nat
  | 0 => 1
  | s + 1 => survProdDen F i s * F (i + s + 1)

/-- General monotone survival telescoping identity:
    (\prod_{s=0}^{steps-1} F(i+s)) * F(i+steps) = F(i) * (\prod_{s=0}^{steps-1} F(i+s+1)). -/
theorem sampler_monotone_telescopes (F : Nat → Nat) (i steps : Nat) :
    survProdNum F i steps * F (i + steps) = F i * survProdDen F i steps := by
  induction steps with
  | zero =>
    simp [survProdNum, survProdDen]
  | succ s ih =>
    simp only [survProdNum, survProdDen]
    calc
      (survProdNum F i s * F (i + s)) * F (i + (s + 1))
          = (F i * survProdDen F i s) * F (i + s + 1) := by
              rw [ih]
              ac_rfl
      _ = F i * (survProdDen F i s * F (i + s + 1)) := by
              ac_rfl

/-- Numerator of Yang Harmonic non-hit product \prod_{k=i+1}^{i+steps} (1 - 2/(k+2)) = \prod (k/(k+2)). -/
def harmonicNonHitNum (i : Nat) : Nat → Nat
  | 0 => 1
  | s + 1 => harmonicNonHitNum i s * (i + 1 + s)

/-- Denominator of Yang Harmonic non-hit product \prod_{k=i+1}^{i+steps} (k/(k+2)). -/
def harmonicNonHitDen (i : Nat) : Nat → Nat
  | 0 => 1
  | s + 1 => harmonicNonHitDen i s * (i + 3 + s)

/-- Cumulative Harmonic survival denominator F_harm(k) = (k + 1)(k + 2). -/
def harmonicF (k : Nat) : Nat := (k + 1) * (k + 2)

/-- Theorem 1 (`sampler_nonhit_telescopes`):
    Denominator-cleared induction proving
    \prod_{k=i+1}^{i+steps} (1 - 2/(k+2)) = (i+1)(i+2) / ((i+steps+1)(i+steps+2)). -/
theorem sampler_nonhit_telescopes (i steps : Nat) :
    harmonicNonHitNum i steps * harmonicF (i + steps) =
      harmonicF i * harmonicNonHitDen i steps := by
  induction steps with
  | zero =>
    simp [harmonicNonHitNum, harmonicNonHitDen, harmonicF]
  | succ s ih =>
    simp only [harmonicNonHitNum, harmonicNonHitDen, harmonicF] at ih ⊢
    have h_step : (i + 1 + s) * ((i + (s + 1) + 1) * (i + (s + 1) + 2)) =
        ((i + s + 1) * (i + s + 2)) * (i + 3 + s) := by
      have h1 : i + 1 + s = i + s + 1 := by omega
      have h2 : i + (s + 1) + 1 = i + s + 2 := by omega
      have h3 : i + (s + 1) + 2 = i + 3 + s := by omega
      rw [h1, h2, h3]
      ac_rfl
    calc
      (harmonicNonHitNum i s * (i + 1 + s)) * ((i + (s + 1) + 1) * (i + (s + 1) + 2))
          = harmonicNonHitNum i s * ((i + 1 + s) * ((i + (s + 1) + 1) * (i + (s + 1) + 2))) := by
              ac_rfl
      _ = harmonicNonHitNum i s * (((i + s + 1) * (i + s + 2)) * (i + 3 + s)) := by
              rw [h_step]
      _ = (harmonicNonHitNum i s * ((i + s + 1) * (i + s + 2))) * (i + 3 + s) := by
              ac_rfl
      _ = (((i + 1) * (i + 2)) * harmonicNonHitDen i s) * (i + 3 + s) := by
              rw [ih]
      _ = ((i + 1) * (i + 2)) * (harmonicNonHitDen i s * (i + 3 + s)) := by
              ac_rfl

/-- Deterministic item cursor initialized at cell index 0 (`ocelot_sampler.hpp`). -/
def samplerInitialCell : Nat := 0

/-- Accumulator for `cell[0]` over a stream of signed keys `(key64, sign)`. -/
structure Cell0Summary where
  keyXor : BitVec 64
  count  : Int
  deriving DecidableEq, Repr

/-- Fold a stream of items through `cell[0]` checking `initialCell == 0`. -/
def foldCell0 (items : List (BitVec 64 × Int)) : Cell0Summary :=
  items.foldl
    (fun acc (k, sgn) =>
      if samplerInitialCell == 0 then
        { keyXor := if sgn % 2 != 0 then acc.keyXor ^^^ k else acc.keyXor
          count  := acc.count + sgn }
      else acc)
    { keyXor := 0#64, count := 0 }

/-- Direct universal fold over all items without cell filtering. -/
def universalSummary (items : List (BitVec 64 × Int)) : Cell0Summary :=
  items.foldl
    (fun acc (k, sgn) =>
      { keyXor := if sgn % 2 != 0 then acc.keyXor ^^^ k else acc.keyXor
        count  := acc.count + sgn })
    { keyXor := 0#64, count := 0 }

/-- Theorem 2 (`sampler_cell_zero_universal`):
    Every cursor deterministically hits `cell[0]`, so `cell[0]` accumulates the
    universal key XOR `S_1` and exact signed cardinality difference `|A| - |B|`. -/
theorem sampler_cell_zero_universal (items : List (BitVec 64 × Int)) :
    samplerInitialCell = 0 ∧ foldCell0 items = universalSummary items := by
  refine ⟨rfl, ?_⟩
  unfold foldCell0 universalSummary samplerInitialCell
  rfl

/-- Strict monotonicity predicate for cumulative schedule denominators F : Nat -> Nat. -/
def StrictlyIncreasing (F : Nat → Nat) : Prop :=
  ∀ ⦃a b : Nat⦄, a < b → F a < F b

/-- Non-strict monotonicity derived from `StrictlyIncreasing`. -/
theorem monotone_of_strictlyIncreasing {F : Nat → Nat} (hF : StrictlyIncreasing F)
    {a b : Nat} (hab : a ≤ b) : F a ≤ F b := by
  rcases Nat.lt_or_eq_of_le hab with hlt | rfl
  · exact Nat.le_of_lt (hF hlt)
  · exact Nat.le_refl _

/-- `harmonicF k = (k + 1)(k + 2)` is strictly increasing on Nat. -/
theorem harmonicF_strictlyIncreasing : StrictlyIncreasing harmonicF := by
  intro a b hab
  unfold harmonicF
  have h1 : a + 1 < b + 1 := by omega
  have h2 : a + 2 < b + 2 := by omega
  calc
    (a + 1) * (a + 2) < (b + 1) * (a + 2) := Nat.mul_lt_mul_of_pos_right h1 (by omega)
    _ < (b + 1) * (b + 2) := Nat.mul_lt_mul_of_pos_left h2 (by omega)

/-- Theorem 3 (`sampler_isqrt_step_monotone`):
    For any strictly increasing cumulative denominator `F` (including `harmonicF`) and positive
    64-bit survival weight `W > 0`, the bracket `W * F j <= N < W * F (j + 1)` uniquely
    determines `j` and guarantees strict forward cursor progress `i + 1 <= j` whenever
    `W * F (i + 1) <= N`. -/
theorem sampler_isqrt_step_monotone
    (F : Nat → Nat) (hF : StrictlyIncreasing F)
    (W N i j1 j2 : Nat) (_hW : 0 < W)
    (h_lower_i : W * F (i + 1) ≤ N)
    (h_b1 : W * F j1 ≤ N ∧ N < W * F (j1 + 1))
    (h_b2 : W * F j2 ≤ N ∧ N < W * F (j2 + 1)) :
    j1 = j2 ∧ i + 1 ≤ j1 := by
  have h_uniq : j1 = j2 := by
    rcases Nat.lt_trichotomy j1 j2 with hlt | heq | hgt
    · have hle : F (j1 + 1) ≤ F j2 := monotone_of_strictlyIncreasing hF (by omega)
      have hmul : W * F (j1 + 1) ≤ W * F j2 := Nat.mul_le_mul_left W hle
      omega
    · exact heq
    · have hle : F (j2 + 1) ≤ F j1 := monotone_of_strictlyIncreasing hF (by omega)
      have hmul : W * F (j2 + 1) ≤ W * F j1 := Nat.mul_le_mul_left W hle
      omega
  have h_prog : i + 1 ≤ j1 := by
    by_cases h_ok : i + 1 ≤ j1
    · exact h_ok
    · have hlt : j1 + 1 ≤ i + 1 := by omega
      have hle : F (j1 + 1) ≤ F (i + 1) := monotone_of_strictlyIncreasing hF hlt
      have hmul : W * F (j1 + 1) ≤ W * F (i + 1) := Nat.mul_le_mul_left W hle
      omega
  exact ⟨h_uniq, h_prog⟩

/-- Production 64-bit Harmonic ceiling `M = (2^32 - 1) * 2^32` (`0xFFFFFFFF00000000`). -/
def kSamplerMaxM : Nat := (2 ^ 32 - 1) * (2 ^ 32)

/-- Exhaustion sentinel `kExhaustedCell = 0xFFFFFFFF` (`2^32 - 1`). -/
def kExhaustedSentinel : Nat := 2 ^ 32 - 1

/-- Theorem 4 (`sampler_step_no_overflow`):
    Exact 64/128-bit integer arithmetic safety bounds:
      1. `M = (2^32 - 1) * 2^32 < 2^64`,
      2. For any 64-bit weight `1 <= W <= 2^64`, `W * M < 2^128`,
      3. Whenever `N < W * M`, `Q = N / W < M < 2^64` (so `div128_by_64` never overflows `uint64_t`),
      4. Any bracket index `j` with `j * (j + 1) <= Q` satisfies `j <= 2^32 - 2 < kExhaustedSentinel`
         (`0xFFFFFFFFu` is strictly unreachable by non-exhausted steps). -/
theorem sampler_step_no_overflow
    (W N j : Nat)
    (hW_pos : 0 < W)
    (hW_64 : W ≤ 2 ^ 64)
    (hN : N < W * kSamplerMaxM)
    (hj : j * (j + 1) ≤ N / W) :
    kSamplerMaxM < 2 ^ 64 ∧
    W * kSamplerMaxM < 2 ^ 128 ∧
    N / W < kSamplerMaxM ∧
    N / W < 2 ^ 64 ∧
    j ≤ 2 ^ 32 - 2 ∧
    j < kExhaustedSentinel := by
  have hM_lt : kSamplerMaxM < 2 ^ 64 := by
    unfold kSamplerMaxM
    decide
  have hWM_lt : W * kSamplerMaxM < 2 ^ 128 := by
    have h1 : W * kSamplerMaxM ≤ (2 ^ 64) * kSamplerMaxM := Nat.mul_le_mul_right _ hW_64
    have h2 : (2 ^ 64) * kSamplerMaxM < 2 ^ 128 := by
      unfold kSamplerMaxM
      decide
    exact Nat.lt_of_le_of_lt h1 h2
  have hQ_lt_M : N / W < kSamplerMaxM := by
    rw [Nat.div_lt_iff_lt_mul hW_pos, Nat.mul_comm]
    exact hN
  have hQ_lt_64 : N / W < 2 ^ 64 := Nat.lt_trans hQ_lt_M hM_lt
  have hj_bound : j ≤ 2 ^ 32 - 2 := by
    by_cases h_ok : j ≤ 2 ^ 32 - 2
    · exact h_ok
    · have hj_ge : 2 ^ 32 - 1 ≤ j := by omega
      have hj1_ge : 2 ^ 32 ≤ j + 1 := by omega
      have h_prod : kSamplerMaxM ≤ j * (j + 1) := by
        unfold kSamplerMaxM
        exact Nat.mul_le_mul hj_ge hj1_ge
      omega
  have hj_lt_sent : j < kExhaustedSentinel := by
    unfold kExhaustedSentinel
    omega
  exact ⟨hM_lt, hWM_lt, hQ_lt_M, hQ_lt_64, hj_bound, hj_lt_sent⟩

/-- Production `Q24*Q15` transition law (`ocelot_q24_tables.hpp:next_cell_q24`):
    given current cell `idx`, schedule offset `two_c` (`2` for `c=1.0`, `3` for `c=1.5`),
    and quantized inverse deviate `inv_u_q24 = (E[clz64(u)] * M[mant8(u)]) >> 15`,
    computes the exact next cell index or `kExhaustedSentinel` (`0xFFFFFFFF`). -/
def q24RawStep (idx two_c inv_u_q24 : Nat) : Nat :=
  if inv_u_q24 > 2 ^ 24 then
    (((2 * idx + two_c) * (inv_u_q24 - 2 ^ 24)) / (2 ^ 25)) + 1
  else
    1

def q24NextCell (idx two_c inv_u_q24 : Nat) : Nat :=
  if idx ≥ 2 ^ 32 - 2 then
    kExhaustedSentinel
  else
    if idx + q24RawStep idx two_c inv_u_q24 > 2 ^ 32 - 2 then kExhaustedSentinel else idx + q24RawStep idx two_c inv_u_q24

/-- Production `Q24*Q15` transition law guarantees:
    1. Strict forward progress (`idx + 1 <= q24NextCell idx two_c inv_u_q24`) for all valid `idx <= 2^32 - 3`,
    2. Global monotonicity in `inv_u_q24` (`inv1 <= inv2 -> q24NextCell idx two_c inv1 <= q24NextCell idx two_c inv2`),
    3. Sentinel bound (`q24NextCell idx two_c inv_u_q24 <= kExhaustedSentinel`). -/
theorem q24_step_progress_and_monotone
    (idx two_c inv1 inv2 : Nat)
    (h_inv : inv1 ≤ inv2) :
    (idx < 2 ^ 32 - 2 → idx + 1 ≤ q24NextCell idx two_c inv1) ∧
    q24NextCell idx two_c inv1 ≤ q24NextCell idx two_c inv2 ∧
    q24NextCell idx two_c inv1 ≤ kExhaustedSentinel := by
  have h_step_pos : ∀ inv, 1 ≤ q24RawStep idx two_c inv := by
    intro inv
    unfold q24RawStep
    split <;> omega
  have h_step_mono : q24RawStep idx two_c inv1 ≤ q24RawStep idx two_c inv2 := by
    unfold q24RawStep
    by_cases h1 : inv1 > 2 ^ 24
    · have h2 : inv2 > 2 ^ 24 := by omega
      simp only [h1, h2, ↓reduceIte]
      have hsub : inv1 - 2 ^ 24 ≤ inv2 - 2 ^ 24 := by omega
      have hmul : (2 * idx + two_c) * (inv1 - 2 ^ 24) ≤ (2 * idx + two_c) * (inv2 - 2 ^ 24) :=
        Nat.mul_le_mul_left _ hsub
      have hdiv : ((2 * idx + two_c) * (inv1 - 2 ^ 24)) / (2 ^ 25) ≤
          ((2 * idx + two_c) * (inv2 - 2 ^ 24)) / (2 ^ 25) :=
        Nat.div_le_div_right hmul
      omega
    · simp only [h1, ↓reduceIte]
      by_cases h2 : inv2 > 2 ^ 24
      · simp only [h2, ↓reduceIte]; omega
      · simp only [h2, ↓reduceIte]; omega
  refine ⟨?_, ?_, ?_⟩
  · intro h_idx
    have h_not_ge : ¬(idx ≥ 2 ^ 32 - 2) := by omega
    unfold q24NextCell kExhaustedSentinel
    simp only [h_not_ge, ↓reduceIte]
    have hp := h_step_pos inv1
    split <;> omega
  · unfold q24NextCell kExhaustedSentinel
    by_cases hge : idx ≥ 2 ^ 32 - 2
    · simp only [hge, ↓reduceIte]; omega
    · simp only [hge, ↓reduceIte]
      by_cases ho1 : idx + q24RawStep idx two_c inv1 > 2 ^ 32 - 2
      · have ho2 : idx + q24RawStep idx two_c inv2 > 2 ^ 32 - 2 := by omega
        simp only [ho1, ho2, ↓reduceIte]; omega
      · simp only [ho1, ↓reduceIte]
        split <;> omega
  · unfold q24NextCell kExhaustedSentinel
    split
    · omega
    · split <;> omega

end OcelotBounds
