# Chapter 2 — $`\mathbb{F}_{2^{64}}`$ Algebra, 3-Core `PAIR3` Cells & Artin–Schreier Recovery

*[Back to `math_details.md`](../../math_details.md) | [Prev: Chapter 1](01-skip-samplers-and-radix-slab.md) | [Next: Chapter 3](03-pinsketch-peeling-and-vtc.md)*

---

## 2.1 Canonical Field $`\mathbb{F}_{2^{64}}`$ (`0x1B`)

All algebraic streaming structures (`PAIR3` coded cells and Packet-0 `PinSketch`) operate in the binary extension field:

```math
\mathbb{F}_{2^{64}} \cong \mathbb{F}_2[T] / \bigl(P(T)\bigr), \qquad P(T) = T^{64} + T^4 + T^3 + T + 1 \quad (\mathtt{kGf64PolyLow} = \mathtt{0x1B}).
```

Every `uint64_t` value $`a = \sum_{i=0}^{63} a_i 2^i`$ encodes the polynomial $`a(T) = \sum_{i=0}^{63} a_i T^i \in \mathbb{F}_2[T]`$. Addition is bitwise XOR (`a ^ b`), and $`P(T)`$ is irreducible over $`\mathbb{F}_2`$ (Lean `irreducible_x64_x4_x3_x_1`).

### 2-CLMUL + 4-Bit Top-Nibble Reduction

Given any 128-bit polynomial reducer input $`C_{\mathrm{lo}}(T) + T^{64} C_{\mathrm{hi}}(T)`$ (including every 64×64 carry-less product of degree $`\le 126`$), substituting $`T^{64} \equiv R(T) = T^4 + T^3 + T + 1`$ (`0x1B`) folds $`C_{\mathrm{hi}}`$ in two steps:

1. Compute $`C_{\mathrm{hi}}(T) \cdot R(T) = Q_{\mathrm{lo}}(T) + T^{64} Q_{\mathrm{hi}}(T)`$, where $`\deg(Q_{\mathrm{hi}}) \le 3`$ (only the top 4 bits of $`C_{\mathrm{hi}}`$, `top4 = hi >> 60`, can overflow bit 63 because $`\deg(R) = 4`$).
2. Reduce the 4-bit overflow $`Q_{\mathrm{hi}} \cdot R(T)`$ (degree $`\le 7`$) via a 16-entry constant table (`kGf64RedTopNib[16]` in `src/core/ocelot_gf64.hpp`) or a second `VPCLMULQDQ` by `0x1B`.

```math
C_{\mathrm{lo}} + T^{64} C_{\mathrm{hi}} \;\equiv\; C_{\mathrm{lo}} \oplus \bigl(C_{\mathrm{hi}} \oplus (C_{\mathrm{hi}} \ll 1) \oplus (C_{\mathrm{hi}} \ll 3) \oplus (C_{\mathrm{hi}} \ll 4)\bigr) \oplus \mathtt{kGf64RedTopNib}[C_{\mathrm{hi}} \gg 60] \pmod{P(T)}.
```

This reduction is machine-checked in Lean (`gf64_0x1b_clmul_reduction_exact`) across all 128-bit reducer inputs.

### $`O(1)`$ SWAR Squaring, Itoh–Tsujii Inversion & 24-Way SIMD Montgomery Batching

- **Squaring (`gf64_sq`):** In characteristic 2, Frobenius squaring is linear: $`\bigl(\sum a_i T^i\bigr)^2 = \sum a_i T^{2i}`$ (Lean `gf64_0x1b_frobenius_linear`). Spreading each byte via the `512 B` LUT `kGf64SqByte[256]` (inserting a `0` bit between adjacent bits) yields $`C_{\mathrm{lo}}, C_{\mathrm{hi}}`$ in 8 lookups with zero multiplications, followed by the 1-step `kGf64RedTopNib` fold.
- **Portable Itoh–Tsujii Inversion (`gf64_inv`):** Since $`a^{-1} = a^{2^{64}-2} = \bigl(a^{2^{63}-1}\bigr)^2`$ for all $`a \ne 0`$, the portable scalar routine (`src/core/ocelot_gf64.hpp:123–162`, used for `SCALAR` and `count == 1` bypasses) evaluates the `1 -> 2 -> 3 -> 6 -> 7 -> 14 -> 15 -> 30 -> 31 -> 62 -> 63` chain in **10 multiplications + 63 squarings** (certified in `Gf64Poly0x1B.lean` by the matching 10-multiply + final-square `gf64Inv` proof chain proving $`a \cdot a^{-1} = 1`$).
- **Fused 8-Lane SIMD Itoh–Tsujii Inversion (`tu_gf64_inv8_batch` via `gf64_mul_batch(a, nullptr, out, 8)`):** On SIMD tiers ($`\mathrm{count} \ge 2`$), each kernel TU evaluates the 8-multiply addition chain `1 -> 2 -> 3 -> 6 -> 7 -> 14 -> 28 -> 56 -> 63` in **8 multiplications + 63 squarings** (mapping `0 -> 0`, alias-safe for `out == a`). On `AVX512_GFNI_VAES`, the `7`-, `14`-, and `28`-step squaring runs are replaced by **4 single-pass `VGF2P8AFFINEQB` $`64 \times 64`$ $`\mathbb{F}_2`$-linear Frobenius jump panels** (`kGf64Frob7Gfni`, `kGf64Frob14Gfni`, `kGf64Frob28Gfni`), cutting `56` sequential squarings to `4` matrix jumps.
- **24-Way Montgomery Batch Inversion (`gf64_batch_inv_simd64`, `try_peel_pair3_batch`):** Rather than inverting $`s_1`$ separately for each degree-2 candidate cell, the decoder drains up to `24` `PAIR3` cells from `pair_queue`, packs lanes into 8-wide blocks (bypassing to portable `gf64_batch_inv` on `SCALAR` or `count == 1`), computes blockwise prefix products, executes **one** fused 8-lane `tu_gf64_inv8_batch` call on the final block (`0` vtable bloat via `b == nullptr && count == 8`), and sweeps backward to recover all nonzero inverses $`s_{1,k}^{-1}`$ with `0` heap allocations.

---

## 2.2 Trace Hyperplane & Rank-63 Artin–Schreier Solver (`H_AS`)

Over any characteristic-2 field $`\mathbb{F}_{2^m}`$, the Artin–Schreier map $`\wp(u) = u^2 \oplus u`$ is an $`\mathbb{F}_2`$-linear endomorphism with 1-dimensional kernel $`\ker(\wp) = \{0, 1\}`$ (since $`u^2 \oplus u = u(u \oplus 1) = 0`$). By Hilbert's Theorem 90 (additive form), $`\operatorname{im}(\wp) = \ker(\mathrm{Tr})`$, where the absolute trace is:

```math
\mathrm{Tr}_{\mathbb{F}_{2^{64}}/\mathbb{F}_2}(h) = \sum_{k=0}^{63} h^{2^k} \in \mathbb{F}_2.
```

**Theorem 2.1 (Two-Bit Trace Mask & Rank-63 Right Inverse; Lean `gf64_0x1b_trace_eq_bit63_xor_bit61`, `gf64_0x1b_artin_schreier_right_inverse`).**
*Over $`\mathbb{F}_2[T]/(T^{64} + T^4 + T^3 + T + 1)`$:*

1. *For every $`h \in \mathbb{F}_{2^{64}}`$, the absolute trace depends on exactly two bits (`kGf64TraceMask64 = 0xA000000000000000`):*

```math
\mathrm{Tr}(h) = h_{63} \oplus h_{61}.
```

2. *The production `512 B` matrix `kArtinSchreierH[64]` ($`H_{\mathrm{AS}} \in \mathbb{F}_2^{64 \times 64}`$) satisfies the binary-basis identity $`(H_{\mathrm{AS}} h)^2 \oplus (H_{\mathrm{AS}} h) = h \oplus \mathrm{Tr}(h)\,T^{63}`$ with $`(H_{\mathrm{AS}} h)_0 = 0`$. In particular, for every $`h`$ with $`\mathrm{Tr}(h) = 0`$:*

```math
(H_{\mathrm{AS}} h)^2 \oplus (H_{\mathrm{AS}} h) = h, \qquad (H_{\mathrm{AS}} h)_0 = 0,
```

*and the two exact solutions to $`u^2 \oplus u = h`$ are $`u = H_{\mathrm{AS}} h`$ and $`u \oplus 1`$.*

### Hardware Realizations of $`H_{\mathrm{AS}} h`$

- **`AVX-512 + GFNI` (`kArtinSchreierGfni[8][8]`, `512 B`):** Partitioning the $`64 \times 64`$ binary matrix $`H_{\mathrm{AS}}`$ into $`8 \times 8`$ bit-matrix tiles lets each row `kArtinSchreierGfni[ib]` load into one ZMM register (`8` qwords = `8` output bytes). Applying pure-binary `_mm512_gf2p8affine_epi64_epi8` evaluates **`8` independent 64-bit Artin–Schreier solves in `8` GFNI affine instructions** (`1` per input byte).
- **`AVX2 + GFNI`:** Executes `2` 256-bit `VGF2P8AFFINEQB` instructions per input byte (`16` affine instructions for up to `8` solves, strictly VEX-only with `0` EVEX / `0` `%zmm`).
- **Non-GFNI CPUs (`kArtinSchreierNib[16][16]`, `2 KiB`):** A compile-time `consteval` 4-bit nibble lookup table evaluates $`H_{\mathrm{AS}} h`$ in `16` table lookups and `15` XORs (`0` runtime constructors; data-dependent table indexing, not constant-time).

---

## 2.3 3-Core Degree-2 `PAIR3` Recovery Equations

Each `PAIR3` cell accumulates $`s_1 = \bigoplus \tilde{x}_0`$ and $`s_3 = \bigoplus \tilde{x}_0^3`$ over all keys mapped to that cell.

**Theorem 2.2 (Cubic Identity & Unique Degree-2 Pair Recovery; Lean `bch_cubic_identity_and_nonzero_sum`, `bch_artin_schreier_unique_pair`).**
*Suppose a cell contains exactly two keys whose whitened lane-0 elements are distinct, $`a \ne b \in \mathbb{F}_{2^{64}}`$ (either may be $`0`$). Then $`s_1 = a \oplus b \ne 0`$, and:*

```math
s_3 = a^3 \oplus b^3 = a^3 \oplus (a \oplus s_1)^3 = s_1 a^2 \oplus s_1^2 a \oplus s_1^3.
```

*Dividing both sides by $`s_1^3`$ and substituting $`u = a \cdot s_1^{-1}`$ gives:*

```math
u^2 \oplus u = h, \qquad h = 1 \oplus s_3 s_1^{-3}, \qquad \mathrm{Tr}(h) = 0.
```

*Evaluating $`u = H_{\mathrm{AS}} h`$ recovers the unique unordered pair:*

```math
\{a, b\} = \bigl\{\, s_1 u,\;\; s_1 (u \oplus 1) \,\bigr\} = \bigl\{\, s_1 u,\;\; (s_1 u) \oplus s_1 \,\bigr\}.
```

**Heuristic Filtering vs Deterministic Verification on Impure Cells.** Before invoking degree-2 recovery, the decoder pre-filters cells to `cnt` in `{-2, 0, +2}` (mod `256` on `cnt8` profiles) and `s1 != 0`. On an impure cell ($`\ge 3`$ unknown items), $`h = 1 \oplus s_3 s_1^{-3}`$ fails $`\mathrm{Tr}(h) = 0`$ roughly half the time; any candidate pair that passes trace check must then pass deterministic verification: (i) the modular tag sum `tagSum` matches the candidates' odd-forced tags (note: tag bits are derived from the same PRF output as PRNG increment `h_hi`), (ii) for cells $`c \ge 1`$, self-membership purity `ocelot_item_hits_cell` confirms both keys map to cell $`c`$ (cell `0` has universal membership), and (iii) in stateful mode (`max_keys > 0`), local-set membership confirms directional signs. Final acceptance always waits for the 5-step `VTC` barrier ([Chapter 3](03-pinsketch-peeling-and-vtc.md)).

### Concrete Bit-Exact Hex Worked Example (`0x1B`, Production `kArtinSchreierH`)

Suppose two 8-byte keys $`a = \mathtt{0x0000000000000005}`$ and $`b = \mathtt{0x0000000000000013}`$ collide in a `PAIR3` cell:

1. **Cell accumulators:**
   - $`a^3 = \mathtt{0x0000000000000055}`$, $`b^3 = \mathtt{0x000000000000135F}`$.
   - $`s_1 = a \oplus b = \mathtt{0x0000000000000016}`$.
   - $`s_3 = a^3 \oplus b^3 = \mathtt{0x000000000000130A}`$.
2. **Inversion & trace check:**
   - $`s_1^{-1} = \mathtt{0x65CB972E5CB972E0}`$, $`s_1^{-3} = \mathtt{0xA0E8E6680E8E668E}`$.
   - $`h = 1 \oplus s_3 s_1^{-3} = \mathtt{0xF1DAC76B1DAC76B8}`$.
   - Top nibble is `0xF = 1111_2`, so $`h_{63} = 1`$, $`h_{61} = 1`$, hence $`\mathrm{Tr}(h) = 1 \oplus 1 = 0`$ (passes filter!).
3. **Artin–Schreier solve & root recovery:**
   - $`u = H_{\mathrm{AS}} h = \mathtt{0xF2E5CB972E5CB97A}`$ (bit `0` is `0`; verified $`u^2 \oplus u = \mathtt{0xF1DAC76B1DAC76B8} = h`$).
   - $`r_0 = s_1 \cdot u = \mathtt{0x0000000000000013} = b`$.
   - $`r_1 = r_0 \oplus s_1 = \mathtt{0x0000000000000005} = a`$.

---

## 2.4 Native `16 B` & `32 B` Keys: 1-Round Feistel Whitening & Linear Upper Limbs

For 128-bit (`KEY128_PAIR3`, $`w = 2`$ limbs) and 256-bit (`KEY256_PAIR3`, $`w = 4`$ limbs) keys $`x = (x_0, x_1, \dots, x_{w-1}) \in (\mathbb{F}_{2^{64}})^w`$, two distinct keys (for example sequential UUIDs or structured prefixes) can share an identical raw low 64-bit word $`x_0 = y_0`$, which would make $`x_0 \oplus y_0 = 0`$ and prevent lane-0 pair recovery.

### Invertible 1-Round Feistel Lane-0 Whitening

Ocelot applies a session-keyed 1-round Feistel bijection to lane 0 before field encoding (`ocelot_kernels.hpp:139-155`):

```math
\tilde{x}_0 = x_0 \oplus F_{\mathrm{mix}}(x_1, \dots, x_{w-1}), \qquad x_0 = \tilde{x}_0 \oplus F_{\mathrm{mix}}(x_1, \dots, x_{w-1}),
```

where $`F_{\mathrm{mix}}`$ is `SipHash-2-4-64(sip_mix, x[8..K-1])` in SipHash mode, or 1-block (16 B) / 2-block chained (32 B) `AES-128-MMO(aes_rk_vtc, ...)` padded with `kFeistelPadConst = 0x9E3779B97F4A7C15` in AES mode. Under a uniform-PRF model for $`F_{\mathrm{mix}}`$, distinct keys with equal raw $`x_0`$ collide in $`\tilde{x}_0`$ with estimated probability $`2^{-64}`$, and recovering $`(\tilde{x}_0, x_1, \dots, x_{w-1})`$ deterministically unwhitens $`x_0`$.

### Closed-Form Linear Upper-Limb Recovery

For each upper limb $`\ell \in \{1, \dots, w - 1\}`$, a multi-limb `PAIR3` cell stores both the XOR sum $`\Delta_\ell = \bigoplus x_\ell`$ and the bilinear cross-product $`M_\ell = \bigoplus \tilde{x}_0 x_\ell`$ over $`\mathbb{F}_{2^{64}}`$.

**Theorem 2.3 (Linear Upper-Limb Separation; Lean `multi_limb_whitened_linear_recovery`).**
*Given two colliding keys $`(\tilde{a}_0, a_1, \dots, a_{w-1})`$ and $`(\tilde{b}_0, b_1, \dots, b_{w-1})`$ with **distinct whitened low limbs** $`\tilde{a}_0 \ne \tilde{b}_0`$ (so $`s_1 = \tilde{a}_0 \oplus \tilde{b}_0 \ne 0`$), once Theorem 2.2 recovers $`\{\tilde{a}_0, \tilde{b}_0\}`$ and $`s_1^{-1}`$, each upper limb separates in **two field multiplications and two XORs** (`src/core/ocelot_gf64.hpp:318–334`):*

```math
M_\ell \oplus \tilde{b}_0 \Delta_\ell = (\tilde{a}_0 a_\ell \oplus \tilde{b}_0 b_\ell) \oplus \tilde{b}_0 (a_\ell \oplus b_\ell) = (\tilde{a}_0 \oplus \tilde{b}_0) a_\ell = s_1 a_\ell,
```

```math
a_\ell = (M_\ell \oplus \tilde{b}_0 \Delta_\ell)\, s_1^{-1}, \qquad b_\ell = a_\ell \oplus \Delta_\ell, \qquad \ell = 1, \dots, w - 1.
```

Unwhitening $`a_0 = \tilde{a}_0 \oplus F_{\mathrm{mix}}(a_1, \dots, a_{w-1})`$ and $`b_0 = \tilde{b}_0 \oplus F_{\mathrm{mix}}(b_1, \dots, b_{w-1})`$ reconstructs both full `16 B` or `32 B` keys without additional quadratic solves — achieving **`44.84 B/diff`** (`640` cells, `1.94×` smaller than `RIBLT-Go` fixed sketch `87.17 B/diff`) with default `AES-128-MMO` and **`45.96 B/diff`** (`656` cells, `1.90×` smaller) with optional `SipHash-2-4-128` on `32 B` keys (`N = 1,000,000, d = 1,000`, `AMD Ryzen Threadripper 9980X` pinned baseline; `+4 B/continuation` = `45.00` / `46.12 B/diff` — `44,996 B` across `39` continuations / `46,120 B` across `40` continuations — with `20 B` session-tagged continuation headers; [`BENCHMARKS.md`](../../BENCHMARKS.md)).
