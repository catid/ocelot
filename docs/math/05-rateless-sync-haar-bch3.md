# Chapter 5: One-Way Rateless Sync — Domain-Separated Whitening, $`\mathbb{F}_{2^{48}}`$ (`0x2D`) & Two-Tree Haar `BCH(3)` Peeling

[← Chapter 4: Lean 4 Theorems, ISA Dispatch & Wire Framing](04-lean4-theorems-isa-and-references.md) | [Index (`math_details.md`)](../../math_details.md) | [Chapter 6: Grouped Payload Recovery & Orientation →](06-grouped-payload-and-orientation.md)

This chapter derives **Plane 1 (Locator Discovery)** of Ocelot's one-way rateless reconciliation engine (`ocelot_sync_*`, wire magic `OCSY` `1.0`): domain-separated Feistel/AES-MMO key whitening, the binary extension field $`\mathbb{F}_{2^{48}}`$ (`0x2D`), zero-bit right-child inference on binary Haar trees, two-tree `BCH(3)` transactional peeling with 8-bit nonlinear checksums (`chk3`), joint head-moment cubic recovery (`JTC`), zero-locator parity disambiguation, and locator collision handling.

---

## 5.1 Key Whitening, `DualVtc128` & Locator/Payload Decomposition

Let $`A, B \subset \{0, 1\}^{8K}`$ be finite sets of distinct $`K`$-byte keys ($`K \in \{8, 16, 32\}`$) with symmetric difference $`\Delta = A \bigtriangleup B`$ and true cardinality $`d = \lvert \Delta \rvert`$. Both peers derive an immutable per-session context `OcelotSyncPrpCtx` (`src/core/ocelot_sync_prp.cpp`) from `session_id[16]` and optional `channel_exporter[32]` (`0` `thread_local` caches):

1. **64-bit Keys ($`K = 8`$):** An 8-round balanced Feistel bijection $`\Pi_{64} : \{0, 1\}^{64} \to \{0, 1\}^{64}`$ maps each raw 64-bit key $`x`$ to a whitened 64-bit word $`w = \Pi_{64}(x)`$, splitting into a **48-bit Plane-1 locator** and a **16-bit residual value**:

```math
u(x) = w \mathbin{\&} \mathtt{0xFFFFFFFFFFFF} \in \mathbb{F}_{2^{48}}, \qquad v_{\mathrm{hi}}(x) = (w \gg 48) \in \{0, 1\}^{16}.
```

   Since $`\Pi_{64}`$ is a bijection on $`\{0, 1\}^{64}`$, reconstructing the 64-bit pair $`(u(x), v_{\mathrm{hi}}(x))`$ inverts $`\Pi_{64}^{-1}`$ deterministically to recover $`x`$.

2. **128-bit & 256-bit Keys ($`K \in \{16, 32\}`$):** AES-128 Davies–Meyer / Matyas–Meyer–Oseas (`MMO`) compression derives a 48-bit locator $`u(x) \in \mathbb{F}_{2^{48}}`$ while a session-seeded bijective whitening mask $`M(u(x)) \in \{0, 1\}^{8K}`$ forms the $`P = K`$-byte Plane-2 value $`v(x) = x \oplus M(u(x))`$. In stateful local-index modes ($`P = 2`$ for $`K = 8`$, or $`P = K`$ in stateless/wide modes; specifically `plan.P = 2` for stateful `8 B` and `plan.P = K` otherwise, wait — in stateful owned/borrowed receiver mode for $`K \in \{16, 32\}`$ when local keys are matched via `owned_index` or `sorted_local_keys`, the sender still emits the full $`P = K`$-byte Plane-2 payload so remote-only keys $`x \in A \setminus B`$ are reconstructed directly without a second flight!). Concretely, `SyncArenaPlan::P` equals `2` for $`K = 8`$ (`v_hi16`) and equals $`K`$ (`16` or `32`) for $`K \in \{16, 32\}`$.

3. **Odd-Forced `DualVtc128` Reconciliation Verification:** Every ingested key contributes two independent odd-forced 64-bit hashes $`h_0(x), h_1(x) \in 2\mathbb{Z} + 1`$ accumulated modulo $`2^{64}`$:

```math
V_0(S) = \sum_{x \in S} h_0(x) \pmod{2^{64}}, \qquad V_1(S) = \sum_{x \in S} h_1(x) \pmod{2^{64}}.
```

   Frame 0 carries $`(V_0(A), V_1(A))`$ (`16 B` immediately after the `16 B` `OCSY` header). Subtracting Peer B's local sum gives $`\Delta V_\ell \equiv \sum_{x \in A \setminus B} h_\ell(x) - \sum_{y \in B \setminus A} h_\ell(y) \pmod{2^{64}}`$. Because odd forcing pins bit `0` of both lanes, `DualVtc128` serves strictly as an algebraic reconciliation verifier (providing $`\approx 2^{-126}`$ random collision discrimination across non-cancelling candidate differences, not cryptographic message authentication; hostile networks MUST run over TLS 1.3, QUIC, Noise, or WireGuard).

---

## 5.2 $`\mathbb{F}_{2^{48}}`$ (`0x2D`) Arithmetic & Two-Pass Carryless Reduction

Plane 1 operates over the degree-48 binary extension field

```math
\mathbb{F}_{2^{48}} = \mathbb{F}_2[x] / \bigl(P_{48}(x)\bigr), \qquad P_{48}(x) = x^{48} + x^5 + x^3 + x^2 + 1 \quad (\mathtt{0x2D}).
```

In [`OcelotBounds/SyncGf48Poly0x2D.lean`](../../proofs/ocelot_bounds/OcelotBounds/SyncGf48Poly0x2D.lean), Theorem `irreducible_x48_x5_x3_x2_1` proves that $`P_{48}(x)`$ is irreducible over $`\mathbb{F}_2[x]`$ and certifies the 10-multiply Itoh–Tsujii multiplicative inverse chain (`1 -> 2 -> 3 -> 5 -> 10 -> 11 -> 22 -> 23 -> 46 -> 47` followed by squaring).

Given any 95-bit carryless product $`C(x) = A(x) \cdot B(x) = C_{\mathrm{lo}}(x) + x^{48} C_{\mathrm{hi}}(x)`$ with $`\deg C_{\mathrm{lo}}, \deg C_{\mathrm{hi}} \le 47`$, substituting $`x^{48} \equiv x^5 + x^3 + x^2 + 1 \pmod{P_{48}}`$ twice eliminates all bits at degree $`\ge 48`$ (`sync_gf48_fold96` in `src/internal/ocelot_sync_tables.hpp`):

```math
\begin{aligned}
M &= C_{\mathrm{lo}} \oplus C_{\mathrm{hi}} \oplus (C_{\mathrm{hi}} \ll 2) \oplus (C_{\mathrm{hi}} \ll 3) \oplus (C_{\mathrm{hi}} \ll 5), \\
T &= M \gg 48 \quad (\deg T \le 4), \\
R &= (M \mathbin{\&} \mathtt{0xFFFFFFFFFFFF}) \oplus T \oplus (T \ll 2) \oplus (T \ll 3) \oplus (T \ll 5).
\end{aligned}
```

Since $`\deg T \le 4`$, $`\deg(T \cdot \mathtt{0x2D}) \le 4 + 5 = 9 \lt 48`$, so the second fold never overflows bit `47`. Theorem `gf48_0x2d_two_pass_clmul_reduction_exact` proves $`R = C \bmod P_{48}`$ across all $`2^{96}`$ 96-bit polynomials. On `GFNI` targets (`AVX2+GFNI+VAES` and `AVX-512+GFNI+VAES`), linear maps over $`\mathbb{F}_{2^{48}}`$ (Frobenius powers $`u^{2^k}`$, Artin–Schreier solver $`H_{\mathrm{AS},48}`$, and bit-reversal $`\pi_1`$) evaluate as 6-byte `VGF2P8AFFINEQB` matrix-vector products; on non-GFNI SIMD tiers (`SSSE3`, `AVX2`, `AVX-512`, `NEON`, `WASM SIMD128`), byte-sliced `16`-entry nibble tables (`PSHUFB` / `VPSHUFB` / `TBL` / `i8x16.swizzle`) evaluate the exact same linear maps in register.

---

## 5.3 Two-Tree Binary Haar Splits, Zero-Bit Right-Child Conservation & `chk3`

Plane 1 partitions $`\mathbb{F}_{2^{48}}`$ along two independent binary Haar radix trees $`T_0`$ and $`T_1`$ up to active depth $`h_{\max} = \mathrm{p1\_depth} \le 15`$ (`32,768` leaves per tree at maximum depth, scaled to `max_diff` so small sessions touch only $`2^{h_{\max}}`$ leaves):
- **Tree 0 ($`T_0`$):** Routes locator $`u`$ by the top $`h_{\max}`$ bits of $`u`$.
- **Tree 1 ($`T_1`$):** Routes locator $`u`$ by the top $`h_{\max}`$ bits of the bit-reversed linear bijection $`\pi_1(u) = \mathrm{bitrev}_{48}(C_1 \cdot u)`$ over $`\mathbb{F}_{2^{48}}`$, decorrelating dyadic prefixes between $`T_0`$ and $`T_1`$.

Each Haar cell $`\mathcal{C}`$ accumulates five XOR-additive statistics over $`u \in \Delta \cap \mathcal{C}`$:

```math
s_1(\mathcal{C}) = \bigoplus_{u} u, \quad p(\mathcal{C}) = \lvert \Delta \cap \mathcal{C} \rvert \bmod 2, \quad s_3(\mathcal{C}) = \bigoplus_{u} u^3, \quad s_5(\mathcal{C}) = \bigoplus_{u} u^5, \quad \mathrm{chk}_3(\mathcal{C}) = \bigoplus_{u} \psi_8(u),
```

where $`\psi_8 : \mathbb{F}_{2^{48}} \to \{0, 1\}^8`$ is a nonlinear 8-bit cubic/quintic trace digest (`sync_chk3_u48`). In memory, $`s_1`$ and $`p`$ pack into a single 64-bit word `s1_t = (s1 << 1) | p`.

**Zero-Bit Right-Child Conservation (Theorem `sync_haar_split_right_child_conservation`):** Whenever an internal node $`P`$ splits into disjoint children $`L \sqcup R`$, the sender transmits **only** the left-child delta $`(s_{1,L}, p_L, s_{3,L}, s_{5,L}, \mathrm{chk}_{3,L})`$ (omitting prefix bits of $`s_{1,L}`$ already fixed by $`L`$'s dyadic path when $`p_L = 1`$), and the receiver recovers the right child algebraically with **zero** extra wire bits:

```math
(s_{1,R}, p_R, s_{3,R}, s_{5,R}, \mathrm{chk}_{3,R}) = (s_{1,P} \oplus s_{1,L},\; p_P \oplus p_L,\; s_{3,P} \oplus s_{3,L},\; s_{5,P} \oplus s_{5,L},\; \mathrm{chk}_{3,P} \oplus \mathrm{chk}_{3,L}).
```

---

## 5.4 Transactional `BCH(3)` Cell Solver, Zero-Locator Parity & `JTC` Endgame

For any active Haar cell $`\mathcal{C}`$ whose true residual multiplicity is $`m = \lvert \Delta_{\mathrm{res}} \cap \mathcal{C} \rvert \le 3`$, Newton's identities over characteristic `2` determine the elementary symmetric polynomials $`\sigma_1, \sigma_2, \sigma_3 \in \mathbb{F}_{2^{48}}`$ of the unknown cell roots (`src/core/ocelot_sync_bch.cpp`):

1. **Empty ($`m = 0`$):** $`p = 0, s_1 = s_3 = s_5 = 0, \mathrm{chk}_3 = 0`$.
2. **Singleton ($`m = 1`$):** $`p = 1`$, candidate root $`u_1 = s_1`$. Accepted iff $`u_1 \in \mathcal{C}`$, $`u_1^3 = s_3`$, $`u_1^5 = s_5`$, and $`\psi_8(u_1) = \mathrm{chk}_3`$ (note that $`u_1 = 0`$ has $`s_1 = s_3 = s_5 = 0`$ and $`p = 1`$, cleanly distinguished from $`m = 0`$ by Theorem `sync_zero_locator_parity_disambiguation`).
3. **Pair ($`m = 2`$):** $`p = 0`$. If $`s_1 = 0`$, no two distinct elements of $`\mathbb{F}_{2^{48}}`$ sum to `0`. For $`s_1 \ne 0`$:

```math
\sigma_1 = s_1, \qquad \sigma_2 = \frac{s_3 \oplus s_1^3}{s_1}.
```

   Note that if one root is `0` ($`\{0, u_2\}`$), then $`\sigma_2 = 0`$ ($`s_3 = s_1^3`$), yielding $`\{0, s_1\}`$ directly! Otherwise $`u^2 \oplus \sigma_1 u \oplus \sigma_2 = 0`$ transforms via $`u = \sigma_1 z`$ into $`z^2 \oplus z = \sigma_2 / \sigma_1^2`$, solved in $`O(1)`$ via `Tr48` + $`H_{\mathrm{AS},48}`$, and verified against $`s_5 = u_1^5 \oplus u_2^5`$, dyadic prefix membership $`u_1, u_2 \in \mathcal{C}`$, and $`\psi_8(u_1) \oplus \psi_8(u_2) = \mathrm{chk}_3`$.
4. **Triple ($`m = 3`$):** $`p = 1`$. Setting $`D_3 = s_3 \oplus s_1^3`$ and $`D_5 = s_5 \oplus s_1^5`$, Newton's identities require $`D_3 \ne 0`$ (since distinct $`u_1, u_2, u_3`$ over $`\mathbb{F}_{2^{48}}`$ satisfy $`(u_1 \oplus u_2)(u_1 \oplus u_3)(u_2 \oplus u_3) = D_3 \ne 0`$) and give

```math
\sigma_1 = s_1, \qquad \sigma_2 = \frac{D_5}{D_3} \oplus s_1^2, \qquad \sigma_3 = D_3 \oplus s_1 \sigma_2.
```

   Shifting $`u = w \oplus s_1`$ yields the depressed cubic $`w^3 \oplus (s_1^2 \oplus \sigma_2) w \oplus D_3 = 0`$, solved in $`O(1)`$ via projective quadratic resolvent + 16-entry / Frobenius cube-root tables (`sync_solve_cubic_gf48`), and gated by prefix confinement in $`\mathcal{C}`$, distinctness, $`s_5`$, and the 8-bit nonlinear `chk3` guard ($`2^{-8}`$ extra rejection on top of prefix + $`s_5`$ constraints).

**Transactional Rollback & Joint Head-Moment Endgame (`JTC`):** Because an overloaded cell ($`m \ge 5`$) can occasionally masquerade as a valid degree-$`\le 3`$ tuple before deeper splits arrive, `ocelot_sync_plane1.cpp` maintains a bounded event log (`SyncP1Event`) and rolls back invalidated deductions cleanly whenever a newly split child exposes a contradiction (`G1`/`G2`/`G3` consistency invariants). In parallel, Frame 0 and early continuation bits stream $`g_{\mathrm{head}}`$ global odd power sums $`S_1, S_3, \dots, S_{2g_{\mathrm{head}}-1}`$ (`Gold` default $`g_{\mathrm{head}} = 12`$, or $`g_{\mathrm{head}} = 24`$ with `OCELOT_SYNC_FLAG_G24`). Whenever two-tree peeling reduces the unpeeled residual core to $`r \le g_{\mathrm{head}}`$ locators, Berlekamp–Massey + Chien/cubic factorization over the residual global odd moments (restoring a zero root via root parity $`p_{\mathrm{root}}`$ when $`\deg \Lambda = r - 1`$) closes the stopping set immediately without waiting for deep single-item Haar splits.

---

## 5.5 48-Bit Locator Collision Bound & Fail-Closed Recovery

Two distinct raw keys $`x \ne y \in \Delta`$ share the same 48-bit locator $`u(x) = u(y)`$ with probability $`2^{-48}`$ (`0` collisions are possible for $`K = 8`$ only if $`v_{\mathrm{hi}}`$ also matched, which bijectivity of $`\Pi_{64}`$ forbids, whereas distinct $`x \ne y`$ sharing $`u(x) = u(y)`$ cancel $`u`$ in $`\mathbb{F}_{2^{48}}`$ parity sums!). At the maximum benchmarked difference count $`d = 100{,}000`$, the expected number of colliding locator pairs is

```math
\mathbb{E}[\text{colliding pairs}] = \binom{d}{2} 2^{-48} \approx \frac{10^{10}}{2 \cdot 2.815 \times 10^{14}} \approx 1.776 \times 10^{-5}.
```

Crucially, a 48-bit locator collision **never** causes a silent false reconciliation: if two difference keys collide in $`u`$, their missing/XORed contribution violates `DualVtc128` at commit time (`src/core/ocelot_sync_commit.cpp`), causing the decoder to reject the candidate solution and request additional rateless frames (or signal session restart under a fresh `session_id` if exhausted), preserving **`0` silent false reconciliations**.
