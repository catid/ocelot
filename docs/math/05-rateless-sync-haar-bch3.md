# Chapter 5: One-Way Rateless Sync — 4-Round `AESENC` Feistel Whitening, $`\mathbb{F}_{2^{48}}`$ (`0x2D`) & Two-Tree Haar `BCH(3)` Peeling

[← Chapter 4: Lean 4 Theorems, ISA Dispatch & Wire Framing](04-lean4-theorems-isa-and-references.md) | [Index (`math_details.md`)](../../math_details.md) | [Chapter 6: Grouped Payload Recovery & Orientation →](06-grouped-payload-and-orientation.md)

This chapter derives **Plane 1 (Locator Discovery)** of Ocelot's one-way rateless reconciliation engine (`ocelot_sync_*`, wire magic `OCSY` `1.0`): the common 4-round `AESENC` Feistel key bijection across `8 B`, `16 B`, and `32 B` keys, the binary extension field $`\mathbb{F}_{2^{48}}`$ (`0x2D`), zero-bit child parity and right-child inference on binary Haar trees, two-tree `BCH(3)` transactional peeling with 3-bit `SplitMix64` nonlinear checks (`chk3`), joint head-moment trace-factorized recovery (`JTC`), zero-locator parity disambiguation, and 48-bit locator collision analysis.

---

## 5.1 Common 4-Round `AESENC` Feistel Whitening, `DualVtc128` & $`P = K - 6`$ Payload Split

Let $`A, B \subset \{0, 1\}^{8K}`$ be finite sets of distinct $`K`$-byte keys ($`K \in \{8, 16, 32\}`$) with symmetric difference $`\Delta = A \bigtriangleup B`$ and cardinality $`d = \lvert \Delta \rvert`$. Both peers derive an immutable `320 B` per-session context `OcelotSyncPrpCtx` (`304 B` HKDF-SHA-256 key material plus `16 B` metadata; `src/core/ocelot_sync_prp.cpp:176–228`, `src/internal/ocelot_sync_kernels.hpp:73–84`, `0` `thread_local` state) from a mandatory non-zero `session_id[16]` and `exporter_32` (`PRK = HKDF-Extract(salt = session_id[16], IKM = exporter_32 ? exporter_32 : 0^32)`, with `9 B` `max_diff`-free `info = "OCSY" || U8(1) || U8(0) || U8(mode_flags) || U8(key_bytes) || U8(has_exporter ? 32 : 0)`). Passing `exporter_32 == NULL` requires explicit opt-in via `OCELOT_SYNC_FLAG_PUBLIC_SESSION` (public session keys provide accidental-error resilience only and no adversarial offline precomputation or collision resistance):

1. **Common 4-Round Balanced Feistel Permutation ($`K \in \{8, 16, 32\}`$):** Across all three supported widths, `sync_ingest_tile` (`src/kernels/ocelot_sync_aes_impl.hpp:517–800` and portable `ocelot_sync_generic_impl.hpp`) partitions each raw $`K`$-byte key $`x = (L_0, R_0)`$ into two equal $`(4K)`$-bit halves (`32+32` bits for `8 B`, `64+64` bits for `16 B`, `128+128` bits for `32 B`) and executes **4 Feistel rounds**, where round $`r \in \{0, 1, 2, 3\}`$ applies **two sequential AES round transformations** (`AESENC` with `prp->feistel[2r]` and `prp->feistel[2r + 1]`):

```math
L_{r+1} = R_r, \qquad R_{r+1} = L_r \oplus \mathrm{trunc}_{4K}\!\Bigl(\mathrm{AESRound}\bigl(\mathrm{AESRound}(\mathrm{pad}_{128}(R_r),\; k_{2r}),\; k_{2r+1}\bigr)\Bigr).
```

2. **48-Bit Locator & $`P = K - 6`$-Byte Residual Value (`src/core/ocelot_sync_arena.cpp:60`):** Concatenating the whitened output $`w = (L_4, R_4) \in \{0, 1\}^{8K}`$ in little-endian byte order splits every key uniformly into its **low 48-bit Plane-1 locator** and its **remaining $`P = K - 6`$ Plane-2 residual bytes**:

```math
u(x) = \mathrm{le48}(w[0..5]) \in \mathbb{F}_{2^{48}}, \qquad v(x) = w[6..K-1] \in \{0, 1\}^{8(K - 6)} \quad \bigl(P \in \{2,\; 10,\; 26\}\text{ bytes}\bigr).
```

   Once Plane 1 recovers $`u(x)`$ and Plane 2 recovers the $`P = K - 6`$ bytes $`v(x)`$, `sync_recover_tile` (`sync_unwhiten_key8_one` / `sync_unwhiten_wide_one`) runs the 4 Feistel rounds in reverse ($`r = 3, 2, 1, 0`$) to reconstruct the full $`K`$-byte key $`x`$ without transmitting the 6 locator bytes twice.

3. **Odd-Forced `DualVtc128` Reconciliation Verifier:** Every ingested key contributes two independent odd-forced 64-bit hashes $`h_0(x), h_1(x) \in 2\mathbb{Z} + 1`$ (derived via `prp->vtc[0..3]`) accumulated modulo $`2^{64}`$:

```math
V_0(S) = \sum_{x \in S} h_0(x) \pmod{2^{64}}, \qquad V_1(S) = \sum_{x \in S} h_1(x) \pmod{2^{64}}.
```

   Frame 0 carries $`(V_0(A), V_1(A))`$ (`16 B` immediately after the `16 B` `OCSY` header). Subtracting Peer B's local sum gives $`\Delta V_\ell \equiv \sum_{x \in A \setminus B} h_\ell(x) - \sum_{y \in B \setminus A} h_\ell(y) \pmod{2^{64}}`$. Because odd forcing pins bit `0` of both 64-bit lanes to `1`, each lane spans $`2^{63}`$ residues of fixed cardinality parity ($`2^{63} \times 2^{63} = 2^{126}`$ combined space): opposite-parity candidate mismatches fail deterministically in bit `0`, while any fixed, hash-independent, equal-parity discrepancy containing at least one odd-multiplicity key coefficient has an idealized uniform-hash modeling scale of $`2^{-126}`$ (all-even discrepancies, such as weight-$`\pm 2`$ sign-swap pairs, reduce effective lane entropy by one extra bit per power of `2`) — not cryptographic message authentication; untrusted networks MUST run over TLS 1.3, QUIC, Noise, or WireGuard with `exporter_32`.

---

## 5.2 $`\mathbb{F}_{2^{48}}`$ (`0x2D`) Arithmetic, Two-Pass Carryless Fold & 9-Multiply Inversion

Plane 1 operates over the degree-48 binary extension field

```math
\mathbb{F}_{2^{48}} = \mathbb{F}_2[x] / \bigl(P_{48}(x)\bigr), \qquad P_{48}(x) = x^{48} + x^5 + x^3 + x^2 + 1 \quad (\mathtt{0x2D}).
```

In [`OcelotBounds/SyncGf48Poly0x2D.lean`](../../proofs/ocelot_bounds/OcelotBounds/SyncGf48Poly0x2D.lean), Theorem `irreducible_x48_x5_x3_x2_1` proves that $`P_{48}(x)`$ is irreducible over $`\mathbb{F}_2[x]`$ and certifies the exact production **9-multiply + final square** Itoh–Tsujii multiplicative inverse chain (`sync_core_gf48_inv` in `src/core/ocelot_sync_bch.cpp:451–468`: exponents `1 -> 2 -> 3 -> 6 -> 12 -> 5 -> 11 -> 23 -> 24 -> 47`, followed by one squaring to $`2^{48} - 2`$).

Given any 95-bit carryless product $`C(x) = A(x) \cdot B(x) = C_{\mathrm{lo}}(x) + x^{48} C_{\mathrm{hi}}(x)`$ with $`\deg C_{\mathrm{lo}}, \deg C_{\mathrm{hi}} \le 47`$, substituting $`x^{48} \equiv x^5 + x^3 + x^2 + 1 \pmod{P_{48}}`$ twice eliminates all bits at degree $`\ge 48`$ (`sync_gf48_fold96` in `src/internal/ocelot_sync_tables.hpp`):

```math
\begin{aligned}
M &= C_{\mathrm{lo}} \oplus C_{\mathrm{hi}} \oplus (C_{\mathrm{hi}} \ll 2) \oplus (C_{\mathrm{hi}} \ll 3) \oplus (C_{\mathrm{hi}} \ll 5), \\
T &= M \gg 48 \quad (\deg T \le 4), \\
R &= (M \mathbin{\&} \mathtt{0xFFFFFFFFFFFF}) \oplus T \oplus (T \ll 2) \oplus (T \ll 3) \oplus (T \ll 5).
\end{aligned}
```

Since $`\deg T \le 4`$, $`\deg(T \cdot \mathtt{0x2D}) \le 9 \lt 48`$, so the second fold never overflows bit `47`. Theorem `gf48_0x2d_two_pass_clmul_reduction_exact` proves $`R = C \bmod P_{48}`$ across all $`2^{96}`$ 96-bit inputs. Field multiplication over $`\mathbb{F}_{2^{48}}`$ uses hardware carryless multiply (`PCLMULQDQ` / `VPCLMULQDQ` / `vmull_p64`) on `SSSE3+PCLMUL`, `AVX2*`, `AVX512*`, and `NEON_PMULL`, 8-lane Karatsuba `clmul8` on pure `SSSE3`, and 18-`vmull_p8` byte-sliced Karatsuba on baseline `NEON_V80`. On `GFNI` tiers (`OCELOT_ISA_AVX2_GFNI` and `OCELOT_ISA_AVX512_GFNI_VAES`), `VGF2P8AFFINEQB` accelerates `bitrev48` (and 4-lane `AVX-512` `Frobenius`/Artin–Schreier linear maps), while `VGF2P8MULB` accelerates the `11`-row `GF(256)` dense payload MAC; on non-GFNI SIMD tiers (and scalar/narrow paths), byte-sliced `16`-entry nibble tables in `g_sync_tbl` (`PSHUFB` / `VPSHUFB` / `TBL` / `i8x16.swizzle`) evaluate the same maps in register.

---

## 5.3 Two-Tree Binary Haar Splits, 3-Bit `SplitMix64` `chk3` & Zero-Bit Child Parity

Plane 1 partitions $`\mathbb{F}_{2^{48}}`$ along two binary Haar radix trees $`T_0`$ and $`T_1`$ up to active depth $`h_{\max} = \mathrm{p1\_depth} \le 15`$ (`32,768` leaves per tree at maximum depth, scaled to `max_diff`):
- **Tree 0 ($`T_0`$):** Routes locator $`u`$ by the top $`h_{\max}`$ bits of $`u`$.
- **Tree 1 ($`T_1`$):** Routes locator $`u`$ by the top $`h_{\max}`$ bits of $`\pi_1(u) = \mathrm{bitrev}_{48}(\mathtt{0x9E3779B97F4B} \cdot u)`$ over $`\mathbb{F}_{2^{48}}`$ (`kSyncC1`), decorrelating dyadic prefixes between $`T_0`$ and $`T_1`$.

Each Haar cell $`\mathcal{C}`$ in tree $`t \in \{0, 1\}`$ (`SyncPlane1Cell` in `src/internal/ocelot_sync_plane1.hpp:24–33`) stores a **tree-indexed unshifted 48-bit first moment** $`s_1^{(t)}`$, raw locator cubic and quintic moments $`(s_3, s_5)`$, a **separate 1-bit occupancy parity** $`p \in \{0, 1\}`$, and a **3-bit nonlinear check** (`sync_core_nonlinear_chk3` in `src/internal/ocelot_sync_prp.hpp:72–74`):

```math
s_1^{(0)}(\mathcal{C}) = \bigoplus_{\substack{x \in \Delta \\ u(x) \in \mathcal{C}}} u(x), \qquad s_1^{(1)}(\mathcal{C}) = \bigoplus_{\substack{x \in \Delta \\ \pi_1(u(x)) \in \mathcal{C}}} \pi_1(u(x)), \qquad s_k(\mathcal{C}) = \bigoplus_{\substack{x \in \Delta \\ r_t(x) \in \mathcal{C}}} u(x)^k \; (k \in \{3, 5\}),
```

```math
p(\mathcal{C}) = \lvert \{x \in \Delta : r_t(x) \in \mathcal{C}\} \rvert \bmod 2, \qquad \mathrm{chk}_3(\mathcal{C}) = \bigoplus_{\substack{x \in \Delta \\ r_t(x) \in \mathcal{C}}} \bigl(\mathrm{SplitMix64}(u(x) \oplus \mathtt{0x00C4EC4B175A17E5}) \mathbin{\&} 7\bigr),
```

where $`r_0(x) = u(x)`$ on $`T_0`$ and $`r_1(x) = \pi_1(u(x))`$ on $`T_1`$; whenever $`u`$ is injective on $`\Delta`$ (distinct 48-bit locators, see §5.5), these sums index the distinct locator set $`\{u(x) : x \in \Delta\}`$ directly.

**Zero-Bit Child Parity & Right-Child Conservation (`sync_describe_split` in `src/internal/ocelot_sync_wire.hpp:25–54`, Lean `sync_haar_split_right_child_conservation`):**
- Root cells transmit `3` check bits (`0x7`). When parent node $`P`$ at depth $`h - 1`$ splits into left child $`L`$ (`bit (48 - h) == 0`) and right child $`R`$ (`bit (48 - h) == 1`) at child depth $`h \in \{1, \dots, 15\}`$, the wire carries **only** the truncated left-child `(48 - h)`-bit suffix $`w_{1,L} = s_{1,L} \mathbin{\&} (2^{48-h} - 1)`$, `96` bits for $`(s_{3,L}, s_{5,L})`$, and $`\mathrm{cb}`$ check bits (`cb = 3` for $`h \in \{1, 2, 3\}`$, `cb = 1` for $`h \in \{4, \dots, 15\}`$), totaling **$`(48 - h) + 96 + \mathrm{cb}`$ bits** (`0` explicit parity bits on wire!).
- Because every element routed to $`L`$ has bit $`(48 - h)`$ of its routed coordinate ($`u`$ on $`T_0`$, or $`\pi_1(u)`$ on $`T_1`$) equal to `0` and every element routed to $`R`$ has bit $`(48 - h)`$ equal to `1`, bit $`(48 - h)`$ of the parent's stored $`s_{1,P}^{(t)}`$ equals the right child's occupancy parity:

```math
p_R = \bigl(s_{1,P}^{(t)} \gg (48 - h)\bigr) \mathbin{\&} 1, \qquad p_L = p_P \oplus p_R.
```

- Setting the high $`h`$ bits of $`s_{1,L}^{(t)}`$ to `L`'s dyadic prefix when $`p_L = 1`$ and `0` when $`p_L = 0`$ restores the full 48-bit $`s_{1,L}^{(t)}`$ (noting a zero prefix also yields `0` under even parity), and XOR conservation recovers the right child in **zero** extra wire bits: $`s_{1,R}^{(t)} = s_{1,P}^{(t)} \oplus s_{1,L}^{(t)}`$, $`s_{k,R} = s_{k,P} \oplus s_{k,L}`$ ($`k \in \{3, 5\}`$), and $`\mathrm{chk}_R = (\mathrm{chk}_P \oplus \mathrm{chk}_L) \mathbin{\&} \mathrm{mask}(h)`$ (`0x7` for $`h \le 3`$, `0x1` for $`h \ge 4`$).

---

## 5.4 Transactional `BCH(3)` Cell Solver, Zero-Locator Parity & Trace-Factorized `JTC`

Before solving a cell $`\mathcal{C}`$ in Tree $`t`$, the decoder converts the stored tree coordinate $`s_1^{(t)}`$ to the raw BCH first syndrome $`s_1 = \bigoplus_{x \in \Delta_{\mathrm{res}},\, r_t(x) \in \mathcal{C}} u(x)`$ (`s_1 = s_1^{(0)}` on $`T_0`$; $`s_1 = \pi_1^{-1}(s_1^{(1)})`$ via `sync_core_pi1_inv` on $`T_1`$, `src/core/ocelot_sync_plane1.cpp:444–449, 609–615`). For any cell at depth $`h`$ with active check mask $`M_h \in \{7, 1\}`$ and residual multiplicity $`m \le 3`$, Newton's identities over characteristic `2` determine $`\sigma_1, \sigma_2, \sigma_3 \in \mathbb{F}_{2^{48}}`$ (`sync_bch3_batch` Slot 12 receives syndromes $`(s_1, s_3, s_5)`$ and parity $`p`$ only and checks distinctness and $`s_5`$, while the caller checks dyadic-prefix confinement and masked `chk3` in `src/core/ocelot_sync_plane1.cpp:200–213`):

1. **Empty ($`m = 0`$):** $`p = 0`$, $`s_1 = s_3 = s_5 = 0`$, $`(\mathrm{chk}_3 \mathbin{\&} M_h) = 0`$.
2. **Singleton ($`m = 1`$):** $`p = 1`$, candidate root $`u_1 = s_1`$. Accepted iff $`u_1 \in \mathcal{C}`$, $`u_1^3 = s_3`$, $`u_1^5 = s_5`$, and $`(\mathrm{chk}_3(u_1) \mathbin{\&} M_h) = (\mathrm{chk}_3 \mathbin{\&} M_h)`$ ($`u_1 = 0`$ has $`s_1 = s_3 = s_5 = 0`$ and $`p = 1`$, distinguished from $`m = 0`$ by Theorem `sync_zero_locator_parity_disambiguation`).
3. **Pair ($`m = 2`$):** $`p = 0, s_1 \ne 0`$. Setting $`\sigma_1 = s_1`$ and $`\sigma_2 = (s_3 \oplus s_1^3) / s_1`$, $`\sigma_2 = 0`$ yields $`\{0, s_1\}`$ directly; otherwise $`z^2 \oplus z = \sigma_2 / \sigma_1^2`$ solves in $`O(1)`$ via `Tr48` + $`H_{\mathrm{AS},48}`$, gated by $`u_1, u_2 \in \mathcal{C}`$, $`s_5`$, and masked `chk3`.
4. **Triple ($`m = 3`$):** $`p = 1`$. Setting $`D_3 = s_3 \oplus s_1^3 \ne 0`$ and $`D_5 = s_5 \oplus s_1^5`$, Newton's identities give $`\sigma_1 = s_1`$, $`\sigma_2 = (D_5 / D_3) \oplus s_1^2`$, and depressed cubic $`w^3 \oplus (s_1^2 \oplus \sigma_2) w \oplus D_3 = 0`$ ($`u = w \oplus s_1`$), solved via quadratic resolvent and cube-root extraction (`g_sync_tbl.omega`, `zeta9`) and verified against prefix confinement in $`\mathcal{C}`$, distinctness, $`s_5`$, and masked `chk3`.

**Transactional Rollback & Trace-Factorized Global-Moment Endgame (`JTC`):** Because an overloaded cell ($`m \ge 5`$) can occasionally pass local checks before deeper splits arrive, `ocelot_sync_plane1.cpp` logs deductions in `SyncPeelEvent` (`src/internal/ocelot_sync_plane1.hpp:35–49`) and rolls back invalidated chains whenever a child split exposes a contradiction. In parallel, Frame 0 and early continuation bits stream $`g_{\mathrm{head}}`$ global odd power sums $`S_1, S_3, \dots, S_{2g_{\mathrm{head}}-1}`$ (`head_moments = 12` default Gold `G12`, or `24` `G24`). Whenever peeling reduces the residual core to $`1 \le r \le t_{\max}(h_{\mathrm{rx}})`$ locators across $`h_{\mathrm{rx}}`$ received global moments — using conservative partial-head radius $`t_{\max}(h_{\mathrm{rx}}) = h_{\mathrm{rx}} - 2`$ for $`3 \le h_{\mathrm{rx}} \lt g_{\mathrm{head}}`$ and expanding to full radius $`t_{\max}(g_{\mathrm{head}}) = g_{\mathrm{head}}`$ (`r <= 12` on `G12` or `r <= 24` on `G24`) once all $`g_{\mathrm{head}}`$ moments arrive (`src/core/ocelot_sync_plane1.cpp:754–865`, with an archived unpeeled-head fallback `p1_try_full_unpeeled_head_solve` if false local BCH-3 peels occurred prior to full-head arrival, protected by forward syndrome verification, `chk3`, and `DualVtc128`) — binary Berlekamp–Massey plus a **closed-form general monic quartic solver** for $`L = 4`$ (Ferrari/cubic resolvent + Artin–Schreier quadratics, covering $`a = 0`$ and $`\gamma_1 = 0`$ degenerate cases) and **deterministic 48-basis precomputed Frobenius table splitting** (`factor_frobenius_table48` + `factor_all_linear_roots` in `src/core/ocelot_sync_bch.cpp:279–416`: pre-checks $`X^{2^{48}} \equiv X \pmod{P(X)}`$ and evaluates deterministic trace projections $`\mathrm{Tr}_{48}(\alpha_b X)`$ across the `48` basis elements with `0` PRNG retries, restoring a zero root via global parity when needed) closes the stopping set without exhaustive Chien search.

---

## 5.5 48-Bit Locator Collision Model & Conditional Commit Rejection

Under a uniform 48-bit locator model for distinct keys $`x \ne y \in \Delta`$, two difference keys share $`u(x) = u(y)`$ with probability $`2^{-48}`$. At $`d = 100{,}000`$, the expected number of colliding difference-locator pairs is

```math
\mathbb{E}[\text{colliding pairs}] = \binom{d}{2} 2^{-48} \approx \frac{10^{10}}{2 \cdot 2.815 \times 10^{14}} \approx 1.776 \times 10^{-5}.
```

If two difference keys collide in $`u`$, their even-multiplicity contributions cancel in Plane-1 XOR accumulators while leaving a nonzero residual discrepancy in Frame 0's two-lane wrapping `DualVtc128` verifier (`src/core/ocelot_sync_commit.cpp:334–342`), barring a simultaneous `DualVtc128` verifier collision. Under an idealized uniform-hash model across the `126` unpinned bits of `DualVtc128` ($`\approx 2^{-126}`$ collision scale for any fixed, hash-independent, equal-parity discrepancy containing at least one odd-multiplicity key coefficient), `sync_verify_commit` rejects the incomplete candidate with internal `OCELOT_CORRUPT`: public `ocelot_sync_decoder_poll` reports `OCELOT_PROGRESS_NEED_INPUT` while additional stream bits remain and returns `OCELOT_CORRUPT` on terminal commit rejection (or `OCELOT_EXHAUSTED` if Plane 1/Plane 2 remains unsolved at `max_stream_bits`), allowing the application to retry under a fresh `session_id`. Empirically, full-scale adversarial testing observed `0` silent false reconciliations across `2,000,000` `ocelot_sync_*` sessions (`3,000,000` combined sessions across both engines).
