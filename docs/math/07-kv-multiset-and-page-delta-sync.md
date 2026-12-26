# Chapter 7: Key-Value Map, Mersenne Multiset & Sub-Page Cauchy Delta-Sync

[← Chapter 6: Grouped Payload Recovery, 512-Column M4RI & Stateless Mod-4 Orientation](06-grouped-payload-and-orientation.md) | [Index (`math_details.md`)](../../math_details.md)

This chapter derives the two structured-state engines introduced in `OCELOT_2.0`:
1. **`ocelot_kv_*` (`OCKV` / `OCKC` `2.0`):** Rateless primary-key map reconciliation (`INSERT`, `DELETE`, `MUTATE`, plus zero-stall `OVERSIZE` digest peeling) over $`\mathbb{F}_{2^{64}}`$ (`0x1B`) and arbitrary signed-multiplicity multiset reconciliation over the Mersenne prime field $`\mathbb{F}_p`$ ($`p = 2^{61} - 1`$), certified by **`5` Lean 4 theorems** in `OcelotBounds/KvCauchySchwarz.lean`.
2. **`ocelot_page_*` (`OCPG` / `OCPD` `2.0`):** `4,096 B`, `8,192 B`, and `16,384 B` SQLite & B-Tree page delta-sync partitioned into `64` sub-blocks per page (`64 B`, `128 B`, or `256 B`), supporting both `1.0 RTT` tag-sketch + sparse sub-block patching (`OCELOT_PAGE_MODE_PATCH_1RTT`) and `0.5 RTT` inline sub-page syndrome healing (`OCELOT_PAGE_MODE_ONEWAY_0RTT`) over primitive Reed–Solomon $`\mathrm{GF}(256)`$ (`0x11D`), certified by **`3` Lean 4 theorems** in `OcelotBounds/PageSubblockCauchy.lean`.

---

## 7.1 `ocelot_kv_*` (`OCELOT_KV_MODE_MAP`): Rank-1 Cauchy–Schwarz Value-Moment Cells over $`\mathbb{F}_{2^{64}}`$ (`0x1B`)

In a mutable key-value store where Primary $`A`$ and Replica $`B`$ map unique $`K`$-byte primary keys ($`K \in \{4, 8, 16, 32\}`$, $`L = \lceil K / 8 \rceil \in \{1, 2, 4\}`$) to variable-length payloads, a key $`k`$ mutated in place ($`v_A(k) \ne v_B(k)`$) contributes $`+1`$ on $`A`$ and $`-1`$ on $`B`$, yielding net count delta $`\Delta c = (+1) - (+1) = 0`$ and key-only XOR $`k \oplus k = 0`$. Key-only set sketches therefore erase in-place mutations!

`ocelot_kv_*` solves in-place mutations in `0.5 RTT` without round-trip key probing — and eliminates `8 B` per wire cell (`-8.7%` at `64 B` values down to `-22.2%` at `8 B` values) — by weighting each record's algebraic moments with an **invertible Horner polynomial value weight** $`w_k(\mathrm{meta}_{32}, v) \in \mathbb{F}_{2^{64}}`$ (`0x1B`: $`T^{64} + T^4 + T^3 + T + 1`$). Let $`k = (k_0, k_1, \dots, k_{L-1}) \in (\mathbb{F}_{2^{64}})^L`$ and define the session Horner scalar locator with $`\alpha \in \mathbb{F}_{2^{64}}^\times`$:

```math
\tau(k) = \bigoplus_{\ell = 0}^{L - 1} k_\ell \cdot \alpha^\ell \in \mathbb{F}_{2^{64}}.
```

Partition the canonical $`B_{\mathrm{slot}}`$-byte representation $`\mathrm{Repr}(v)`$ ($`B_{\mathrm{slot}} \in [0, 512]`$, default `64 B` in `VARLEN`, storing inline bytes $`0 \le \lvert v \rvert \le B_{\mathrm{slot}}`$ zero-padded to $`B_{\mathrm{slot}}`$ or a `128`-bit `OVERSIZE` digest when $`\lvert v \rvert \gt B_{\mathrm{slot}}`$) into $`M = \lceil B_{\mathrm{slot}} / 8 \rceil`$ little-endian limbs $`(v_0, v_1, \dots, v_{M-1}) \in (\mathbb{F}_{2^{64}})^M`$, and let $`\mu = \mathrm{meta}_{32}`$ in `VARLEN` ($`0`$ in `FIXED`). From a domain-separated key PRF pair $`(c_k, a_k) = \mathrm{PRF}_{\mathrm{poly}}(k)`$ with $`a_k \mathbin{\&} 1 = 1`$ ($`a_k \ne 0`$), define for $`B_{\mathrm{slot}} \gt 0`$ (with $`w_k = c_k \ne 0`$ when $`B_{\mathrm{slot}} = 0`$):

```math
P_{\mathrm{tail}}(\mu, v_1, \dots, v_{M-1};\, a_k) = \left(\bigoplus_{j = 1}^{M - 1} v_j \cdot a_k^j\right) \oplus \mu \cdot a_k^M, \qquad
w_k(\mathrm{meta}_{32}, v) = c_k \oplus \bigl(v_0 \oplus P_{\mathrm{tail}}\bigr) \cdot a_k \in \mathbb{F}_{2^{64}}.
```

Because $`v_0`$ enters $`w_k`$ via the invertible affine map $`v_0 \mapsto c_k \oplus (v_0 \oplus P_{\mathrm{tail}}) a_k`$, **wire cells omit the leading `8 B` value limb $`v_0`$ completely**, transmitting only the $`B_{\mathrm{wire}} = \max(0,\, B_{\mathrm{slot}} - 8)`$-byte tail $`\mathrm{Tail}(v) = \mathrm{Repr}(v)[8 \mathrel{..} B_{\mathrm{slot}})`$ (`0 B` of value payload when $`B_{\mathrm{slot}} \le 8`$!). Each coded cell visited by key $`k`$ (using a key-only skip-sampler stream $`\mathrm{PRF}_{\mathrm{loc}}(k)`$, so $`(k, v_A)`$ and $`(k, v_B)`$ hit the **exact same cell trajectory**) accumulates:

```math
\begin{aligned}
C &= \sum_i s_i \in \mathbb{Z}, &
S_0 &= \bigoplus_i w_i, &
S_1 &= \bigoplus_i w_i \tau(k_i), &
S_2 &= \bigoplus_i w_i \tau(k_i)^2, \\
K_\ell &= \bigoplus_i w_i k_{i,\ell} \quad (1 \le \ell \lt L), &
V_{\mathrm{tail}} &= \bigoplus_i \mathrm{Tail}(v_i),
\end{aligned}
```

where $`s_i = +1`$ on $`A`$ and $`s_i = -1`$ on $`B`$ (plus $`M_{32} = \bigoplus_i \mathrm{meta}_{32,i}`$ in `VARLEN`).

### Exact Cancellation, $`O(1)`$ First-Limb Inversion & 2-Key Collision Rejection

1. **Zero Churn on Unchanged Records:** Whenever $`(\mathrm{meta}_A, v_A(k)) = (\mathrm{meta}_B, v_B(k))`$, $`w_k(\mathrm{meta}_A, v_A) = w_k(\mathrm{meta}_B, v_B)`$ and $`\mathrm{Tail}(v_A) = \mathrm{Tail}(v_B)`$, so every contribution of $`k`$ cancels to $`0`$ across $`(C, M_{32}, S_0, S_1, S_2, K_\ell, V_{\mathrm{tail}})`$ (`kv_vtc_commit_exact_or_collision`).
2. **In-Place `MUTATE` Survival ($`C = 0`$) & $`O(1)`$ Recovery of $`v_{A,0}`$:** Whenever $`(\mathrm{meta}_A, v_A) \ne (\mathrm{meta}_B, v_B)`$, $`\Delta w = w_A \oplus w_B`$ is a nonzero polynomial in $`a_k`$ of degree $`\le M + 1 \le 65`$ (vanishing with probability $`\le (M + 1) / (2^{63}) \approx 7 \times 10^{-18}`$, and deterministically nonzero on single-limb or length-only mutations). Once a pure singleton cell recovers $`k`$ and $`w_A`$ ($`w_A = S_0`$ on `INSERT`, $`w_A = S_0 \oplus w_B`$ on `MUTATE`) alongside $`\mathrm{meta}_A`$ and $`\mathrm{Tail}(v_A)`$, evaluating $`P_{\mathrm{tail}}(\mu_A, v_{A,1..M-1};\, a_k)`$ recovers the omitted `8 B` limb in one field inversion:

```math
v_{A,0} = \bigl((w_A \oplus c_k) \cdot a_k^{-1}\bigr) \oplus P_{\mathrm{tail}}(\mu_A, v_{A,1..M-1};\, a_k).
```
3. **Rank-1 Cauchy–Schwarz Purity Identity (`KvCauchySchwarz.lean`):**
   - For any single active key (`INSERT` with $`C = +1`$, `DELETE` with $`C = -1`$, or `MUTATE` with $`C = 0`$) with $`S_0 \ne 0`$:

```math
S_1^2 \oplus S_0 \cdot S_2 = (w \tau)^2 \oplus w \cdot (w \tau^2) = 0, \qquad \tau = S_1 \cdot S_0^{-1}
```

   (`kv_rank1_cauchy_schwarz_singleton`), recovering upper limbs via $`k_\ell = K_\ell \cdot S_0^{-1}`$ for $`1 \le \ell \lt L`$ and the low limb via $`k_0 = \tau \oplus \bigoplus_{\ell=1}^{L-1} k_\ell \alpha^\ell`$ with **zero extra wire bytes for $`k_0`$** (`kv_multilimb_horner_key_recovery`).
   - Conversely, for **any two distinct locators** $`\tau_1 \ne \tau_2`$ with nonzero weights $`w_1, w_2 \ne 0`$ — including an `INSERT` + `DELETE` pair ($`C = (+1) + (-1) = 0`$) or two colliding mutations ($`C = 0 + 0 = 0`$) — the cross-term satisfies:

```math
S_1^2 \oplus S_0 \cdot S_2 = w_1 w_2 (\tau_1 \oplus \tau_2)^2 \ne 0
```

   deterministically in $`\mathbb{F}_{2^{64}}`$ (`kv_rank1_two_key_collision_rejected`)! Combined with target-cell self-membership verification, local hash-index weight/payload consistency (`w_A ^ w_B == S_0` on `MUTATE`), and the terminal `128`-bit `DualVtc128` barrier, 2-key $`C = 0`$ collisions produce **`0` false singletons**.

---

## 7.2 `ocelot_kv_*` (`OCELOT_KV_MODE_MULTISET`): Arbitrary Signed Multiplicities over $`\mathbb{F}_{2^{61}-1}`$

In characteristic $`2`$, an item whose multiplicity differs by an even integer ($`\Delta \mu(k) = \mu_A(k) - \mu_B(k) = \pm 2`$) vanishes under XOR ($`w \oplus w = 0`$). To support arbitrary signed `int32` multiplicities $`\mu(k) \in [-2^{31}+1, 2^{31}-1]`$ with $`\Delta \mu(k) \ne 0`$, `OCELOT_KV_MODE_MULTISET` evaluates the rank-1 Cauchy–Schwarz moments over the **Mersenne prime field $`\mathbb{F}_p`$ with $`p = 2^{61} - 1`$**:

```math
C = \sum_i \Delta \mu_i \in \mathbb{Z}, \qquad
S_r = \left(\sum_i (\Delta \mu_i \bmod p) \cdot w_i \cdot \tau_i^r\right) \bmod p \quad (r \in \{0, 1, 2\}),
```

with `128`-bit carry-folding modular multiplication `kv_fp61_mul` (`0` hardware divisions in hot loops). For any single key with $`0 \lt \lvert \Delta \mu \rvert \lt p`$ and $`w \not\equiv 0 \pmod p`$, $`S_0 \not\equiv 0 \pmod p`$, $`S_1^2 \equiv S_0 S_2 \pmod p`$, $`\tau \equiv S_1 S_0^{-1} \pmod p`$, and $`\Delta \mu = C`$; for any two keys with distinct locators $`\tau_1 \not\equiv \tau_2 \pmod p`$ and nonzero weighted deltas $`u_1, u_2 \not\equiv 0 \pmod p`$, the cross-term satisfies:

```math
(S_1^2 - S_0 S_2) \bmod p = \bigl(-u_1 u_2 (\tau_1 - \tau_2)^2\bigr) \bmod p \ne 0
```

(`kv_mersenne61_multiset_cauchy_schwarz`); at peel time, the centered residue $`\Delta \mu \in [-(p-1)/2,\, (p-1)/2]`$ is cross-checked against $`C \pmod{2^{32}}`$ and range-guarded to $`[-2^{31}+1,\, 2^{31}-1]`$ (returning `OCELOT_CAPACITY` if $`\Delta \mu`$ exceeds signed `int32` range).

---

## 7.3 `ocelot_page_*`: `4/8/16 KiB` Sub-Page `GF(256)` (`0x11D`) Cauchy Delta-Sync

Each database page $`X(p) \in \{0, 1\}^{8 B_p}`$ ($`B_p \in \{4096, 8192, 16384\}`$) is partitioned into `64` cacheline-aligned sub-blocks $`X(p) = (X_0, X_1, \dots, X_{63})`$ of width $`B_s = B_p / 64 \in \{64, 128, 256\}`$ bytes. Over primitive Reed–Solomon $`\mathrm{GF}(256)`$ (`0x11D`: $`x^8 + x^4 + x^3 + x^2 + 1`$, generator $`\alpha = \text{0x02}`$), all `64` sub-block evaluation points $`x_j = \alpha^j`$ ($`0 \le j \lt 64`$) are nonzero and pairwise distinct (`page_gf256_0x11d_vandermonde_unique_subblock`). Define the $`2t`$-row linear sub-page syndrome map $`Y : (\mathrm{GF}(256)^{B_s})^{64} \to (\mathrm{GF}(256)^{B_s})^{2t}`$:

```math
Y_r(X) = \bigoplus_{j = 0}^{63} (\alpha^{(r + 1) j}) \cdot X_j \in \mathrm{GF}(256)^{B_s} \qquad (0 \le r \lt 2t).
```

1. **Zero-Stall Heavy-Split Peeling Theorem (`page_heavy_mutation_singleton_peel_exact`):**
   - Outer page cells (`OCPG` `2.0`) use the `GF(2^64)` (`0x1B`) rank-1 Cauchy–Schwarz locator moments on 32-bit `page_no` paired with an $`\mathbb{F}_2`$-linear page representation (`16 B` `128`-bit page digest $`\oplus`$ either `96 B` packed `64 × 12`-bit sub-block tags in `PATCH_1RTT` or $`2t \cdot B_s`$ syndrome bytes in `ONEWAY_0RTT`).
   - Whenever a coded cell isolates a single changed page $`p_0`$ — **regardless** of how many of its `64` sub-blocks changed ($`u \in [1, 64]`$, including a `64/64`-sub-block B-tree page split with $`u \gt t`$) — the outer cell peels $`p_0`$ out of every other visited cell identically with **zero peeling stall**!
2. **`1.0 RTT` Tag-Sketch + Cauchy Collision Rescue (`OCELOT_PAGE_MODE_PATCH_1RTT`, `page_tag_plus_rescue_exact_recovery`):**
   - Replica $`B`$ emits `OCPG` cells carrying `96 B` of packed `12`-bit sub-block tags (`140 B` wire cell, or `44 B` page-digest-only cells under `OCELOT_PAGE_FLAG_DIGEST_ONLY`). Primary $`A`$ peels the changed page set, compares its local `12`-bit sub-block tags against Replica $`B`$'s recovered tags to transmit raw sub-blocks on the tag-mismatch set $`E`$, and appends $`2 t_{\mathrm{rescue}}`$ ($`t_{\mathrm{rescue}} \in \{1, 2\}`$) `0x11D` syndrome rows $`Y(X_A)`$.
   - Replacing sub-blocks on $`E`$ leaves strictly the `12`-bit tag-collision support $`\mathrm{supp}(X_A \oplus \tilde{X}) = \mathrm{supp}(X_A \oplus X_B) \setminus E`$ (expected cardinality $`\le 64 / 4096 = 0.0156`$ sub-blocks even on a completely rewritten page). Evaluating $`Y(X_A) \oplus Y(\tilde{X}) = Y(X_A \oplus \tilde{X})`$, Berlekamp–Massey + Chien + Forney over `0x11D` heals up to $`t_{\mathrm{rescue}}`$ tag collisions deterministically, certified by the `128`-bit target page digest and `128`-bit `OCPD` patch MAC.
3. **`0.5 RTT` One-Way Inline Sub-Page Healing (`OCELOT_PAGE_MODE_ONEWAY_0RTT`):**
   - Primary $`A`$ streams `OCPG` cells carrying $`Y(X_A)`$ ($`t \in \{1, 2, 4, 8\}`$, default `4`). Replica $`B`$ subtracts its local syndromes $`Y(X_B)`$, peels every changed page, heals all sparse mutations ($`1 \le u \le t`$ dirty sub-blocks, plus sparse new pages with $`\le t`$ nonzero sub-blocks) in `0.5 RTT` via `page_cauchy0x11d_apply_64b`, verifies the `128`-bit primary page digest, and reports heavy splits ($`u \gt t`$) in `result.needs_full_fetch` with zero cascade failure.
