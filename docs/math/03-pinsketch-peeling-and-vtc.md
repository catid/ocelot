# Chapter 3 — Packet-0 `PinSketch`, Peeling, `S_3` Escape & $`\mathbb{Z}/2^{128}\mathbb{Z}`$ VTC

*[Back to `math_details.md`](../../math_details.md) | [Prev: Chapter 2](02-gf64-pair3-and-artin-schreier.md) | [Next: Chapter 4](04-lean4-theorems-isa-and-references.md)*

---

## 3.1 Packet-0 Capacity-32 `PinSketch` (`OCELOT_STREAM_FLAG_PINSKETCH_D32`)

On `4 B` and `8 B` keys, enabling `OCELOT_STREAM_FLAG_PINSKETCH_D32` embeds a **`256 B` BCH odd-syndrome block** ([Dodis–Reyzin–Smith 2004](04-lean4-theorems-isa-and-references.md#ref-drs04); [Dodis–Ostrovsky–Reyzin–Smith 2008](04-lean4-theorems-isa-and-references.md#ref-dors08); [Naumenko–Maxwell–Wuille et al. 2019](04-lean4-theorems-isa-and-references.md#ref-erlay19)) at byte offset `48` of Frame 0, followed by the optional `global_s3` extension and up to `min(16, max_cells)` rateless coded cells (`640 B` total for `PAIR3_21B` with `16` cells).

When the symmetric difference contains at most `32` nonzero keys (up to **`33`** total differences if `key == 0` is present) and fits within configured `cfg.max_diff`, `ocelot_stream_decoder_poll()` (called after `ocelot_stream_decoder_ingest_frame()`) resolves Packet-0 reconciliation in one frame unconditionally for **stateful decoders (`cfg.max_keys > 0`)**, and for **stateless decoders (`cfg.max_keys == 0`)** whenever positive-cell parity RREF leaves at most `n_free <= 8` unfixed multi-cell degrees of freedom and at most `k_0 <= 16` unfixed cell-0-only keys (`<= 8` bits per Meet-in-the-Middle half). If `poll()` reports `OCELOT_PROGRESS_NEED_INPUT` (internal `OCELOT_NEED_MORE`), the caller resumes streaming continuation frames starting at `cell_start = min(16, max_cells)` without restarting; if `rx_cell_count >= max_cells`, `poll()` propagates terminal `OCELOT_STALLED` or `OCELOT_EXHAUSTED`, and if recovered count exceeds `max_diff`, it returns `OCELOT_CAPACITY`.

### Odd Power Sums & Frobenius Expansion

Over $`\mathbb{F}_{2^{64}}`$ (`0x1B`), Ocelot accumulates `32` odd power-sum syndromes:

```math
S_{2j+1}(A) = \bigoplus_{x \in A} x^{2j+1}, \qquad j = 0, 1, \dots, 31 \quad (32 \times 8 = 256\text{ bytes}).
```

**Theorem 3.1 (Syndrome Cancellation, Even Squaring & BCH Key Equation; Lean `pinsketch_odd_sum_cancel_and_even_square`, `pinsketch_distinct_roots_unique`, `pinsketch_bch_key_equation`).**
*For finite sets $`A, B \subset \mathbb{F}_{2^{64}}`$ with nonzero difference support $`R = (A \bigtriangleup B) \setminus \{0\}`$ and $`d' = \lvert R \rvert \le 32`$:*

1. *Odd syndromes cancel $`A \cap B`$ identically: $`S_{2j+1}(A) \oplus S_{2j+1}(B) = S_{2j+1}(R)`$.*
2. *Because Frobenius squaring is additive in characteristic 2, all `32` even syndromes reconstruct in zero extra wire bytes: $`S_{2k}(R) = S_k(R)^2`$ for $`k = 1, \dots, 32`$.*
3. *The reciprocal connection polynomial $`C(z) = \prod_{r \in R} (1 \oplus r z) = 1 \oplus \sum_{i=1}^{d'} C_i z^i`$ has roots $`r^{-1}`$ for $`r \in R`$, and its reversal is the monic locator polynomial $`\Lambda_R(x) = x^{d'} C(x^{-1}) = x^{d'} \oplus \sum_{k=0}^{d'-1} \lambda_k x^k`$ (with $`\lambda_{d'-i} = C_i`$, stored in `lam.c[L - i] = C[i]`). Setting $`C_0 = 1`$, $`C`$ satisfies the Newton/BCH linear recurrence for all $`s \ge 0`$:*

```math
\bigoplus_{j=0}^{d'} C_j\, S_{s + 1 + d' - j}(R) = 0.
```

### Deterministic Zero-RNG Decoding (`src/core/ocelot_pinsketch.cpp`)

1. **Pre-BM64 Newton Identity Shortcut ($`d \in \{1, 2\}`$, `commit_newton_d12`):** Before running Berlekamp–Massey, when $`u = S_1 \ne 0`$, the solver checks the exact characteristic-2 Newton identities over $`(S_1, S_3, S_5)`$ with $`w = u^3`$ and $`v = S_3`$: for $`d = 1`$, $`v = w`$ and $`S_5 = u^5`$; for $`d = 2`$, $`v \ne w`$ and $`u S_5 = (v \oplus w)^2 \oplus w v`$, recovering the root pair via $`h = 1 \oplus v u^{-3}`$ and `H_AS` ($`a = u \cdot \mathrm{root}_u`$, $`b = a \oplus u`$). Both branches run inside `OCELOT_NOINLINE commit_newton_d12` (keeping the 256 B check buffer off the main solver frame; $`d \ge 3`$ inputs only enter the separate helper frame on a rare early $`(S_1, S_3, S_5)`$ collision) and re-accumulate all `32` odd syndromes before committing outputs; any trace failure or late-syndrome mismatch falls through cleanly to BM64.
2. **64-Step Inversion-Free Berlekamp–Massey:** Recovers the minimal-degree reciprocal connection polynomial $`C(z)`$ of degree $`L \le 32`$ over $`S_1, \dots, S_{64}`$ using discrepancy-scaled updates (`gf64_mul_scalar_xor_batch`, `0` per-step inversions) and normalizes once via a single terminal `gf64_inv(C[0])` into monic $`\Lambda(x)`$ (`lam.c[L] = 1`, `lam.c[L - i] = C[i] * C[0]^{-1}`).
3. **Closed-Form Fastpaths ($`L = 1, 2`$):** $`L = 1`$ verifies $`\lambda_0 = S_1`$; $`L = 2`$ solves $`x^2 \oplus \lambda_1 x \oplus \lambda_0 = 0`$ directly via `gf64_solve_quadratic` (`H_AS`). Both re-accumulate all `32` odd syndromes to reject overloaded sketches masquerading as low degree.
4. **Fused 64-Step Frobenius Split-Field Gate & Trace Precomputation ($`L \ge 3`$):** Advances $`x^{2^k} \bmod \Lambda(x)`$ (`k = 0..64`) via vectorized squaring (`poly_sq_mod_monic`), simultaneously verifying $`x^{2^{64}} \equiv x \pmod{\Lambda(x)}`$ (so $`\Lambda(x)`$ splits into $`L`$ distinct roots in $`\mathbb{F}_{2^{64}}`$) and accumulating the first `8` descending global Frobenius trace polynomials $`G_j(x) = \sum_{k=0}^{63} (T^{63-j} x)^{2^k} \bmod \Lambda(x)`$ (`j = 0..7`, exponents `63..56`). Note that $`x^{2^{64}} \equiv x \pmod{\Lambda(x)}`$ verifies a property of the candidate locator $`\Lambda(x)`$; full 32-syndrome re-accumulation and the `VTC` barrier perform the final overloaded-sketch rejection.
5. **Deterministic Batch Berlekamp Trace Splitting (`0` RNG):** Each DFS factor $`f(x) \mid \Lambda(x)`$ reduces precomputed $`G_j(x) \bmod f(x)`$ (`j = 0..7` for $`T^{63}, \dots, T^{56}`$, with deterministic `j = 8..63` fallback covering $`T^{55}, \dots, T^0`$ descending if needed) and splits via $`\gcd(f, G_b \bmod f)`$ on a bounded DFS stack (all `.su` frames `<= 12,288 B`), terminating at `H_AS` base cases (`deg <= 2`).

### Resolving `key == 0` Invisibility (Stateful vs Stateless)

Because $`0^k = 0`$ for every $`k \ge 1`$, the zero key `0x0000000000000000` contributes zero to all positive power sums $`S_1, \dots, S_{64}`$.

**Theorem 3.2 (Abstract `key == 0` Signed-Count Identity & `cnt8` Unit Injectivity; Lean `pinsketch_zero_key_and_cell0_crosscheck`, `cnt8_signed_unit_injective`).**
*In the exact signed-count model, once all nonzero roots $`R = (A \bigtriangleup B) \setminus \{0\}`$ are oriented, the signed multiplicity of `0` in $`A \bigtriangleup B`$ satisfies $`D(0) = \mathrm{cell}[0].\mathrm{count} - \sum_{z \in R} \epsilon(z) \in \{-1, 0, +1\}`$, and `BitVec.ofInt 8` is injective on $`\{-1, 0, +1\}`$ so `D(0)` remains uniquely identified even on packed `cnt8` wire profiles.*

In production (`ocelot_peel_decoder.cpp`), **stateful decoders (`max_keys > 0`)** orient every nonzero root directly against the local hash set $`B`$ and resolve `key == 0` via local-set membership and the residual 128-bit `VTC` check (including residual `PinSketch` solves after partial peeling), whereas **stateless decoders (`max_keys == 0`)** first run direct Packet-0 peeling, then apply iterative forced `{0, 1}` cell-sum propagation across all received Packet-0 cells `0..min(15, max_cells - 1)` (including cell `0`), run 64-bit bitmask RREF strictly over positive-index cells `1..min(15, max_cells - 1)` (`<= 30` $`\mathbb{F}_2`$ parity rows from `((hit_cnt - signed_count) / 2) mod 2` and 2-adic `(tag >> 1) & 1` on multi-cell items, capped at `n_free <= 8`), and resolve up to `k_0 <= 16` unfixed cell-0-only items (`<= 8` bits per half) via a 512-slot stack Meet-in-the-Middle search against 128-bit `VTC` + cell-0 tag/count (reporting `OCELOT_PROGRESS_NEED_INPUT` from `ocelot_stream_decoder_poll()` when more cells remain, or propagating `OCELOT_STALLED` / `OCELOT_EXHAUSTED` at `rx_cell_count >= max_cells`, if `n_free > 8` or `k_0 > 16`).

---

## 3.2 Priority Peeling, Odd-Forced Modular Tags & Global `S_3` Escape

Subtracting local cells $`B`$ from received remote cells $`A`$ cancels $`A \cap B`$ across every cell field, `globalS3`, `PinSketch`, and `globalVtc` (Lean `sketch_difference_cancel`, modeled on the abstract projected sketch).

### Modular Counts & Odd-Forced Tag Orientation

Compact wire profiles (`PAIR3_21B`, `PAIR3_20B`, `SINGLETON_13B`, `KEY128_PAIR3`, `KEY256_PAIR3`) serialize signed cell counts as `int8_t` (**modulo `256`**, so a net count of `256` wraps to `0` on wire; use `PAIR3_24B` / `SINGLETON_16B` for full `32`-bit counts).

When a `PAIR3` cell holds two opposite-sign keys $`+a \in A \setminus B`$ and $`-b \in B \setminus A`$, their count cancels to `0` and XOR is symmetric ($`a \oplus b = b \oplus a`$). Ocelot forces bit `0` of each item tag to `1`: $`t(x) = \mathrm{hi32}(H_{\mathrm{item}}(x)) \mathbin{\mid} 1 \in \mathbb{Z}/2^{32}\mathbb{Z}`$ (masked to `24` bits in `PAIR3_20B`).

**Theorem 3.3 (Modular Swap Symmetry Breaking; Lean `additive_checksum_breaks_swap_symmetry`).**
*For any two item tags $`t_a, t_b \in \mathbb{Z}/2^{32}\mathbb{Z}`$:*

```math
t_a - t_b \not\equiv t_b - t_a \pmod{2^{32}} \quad \Longleftrightarrow \quad 2(t_a - t_b) \not\equiv 0 \pmod{2^{32}} \quad \Longleftrightarrow \quad t_a - t_b \notin \{0,\; 2^{31}\}.
```

*Analogously, for 24-bit tags in `PAIR3_20B`, orientation is ambiguous precisely when $`t_a - t_b \in \{0, 2^{23}\} \pmod{2^{24}}`$.*

Under an independent uniform odd-tag model, $`t_a - t_b`$ is even and falls outside the two ambiguous values with probability $`1 - 2^{-30}`$ (`1 - 2^{-22}` in `PAIR3_20B`). In **stateful mode (`max_keys > 0`)**, local-set membership in $`B`$ deterministically resolves signs even if a tag ambiguity occurs; in **stateless mode (`max_keys == 0`)**, local-membership lookup is unavailable and ambiguous cells are skipped until sibling cells peel one of the two keys.

### Priority Queue & Peeling Invariants

The stream peeler driven by `ocelot_stream_decoder_poll()` maintains two lock-free arena ring queues:
1. **Priority 0 (`peel_queue`):** Candidate singleton cells with `cnt` $`\equiv \pm 1`$ (modulo `256` on `cnt8` profiles). Verifies candidate key $`x`$ against `tagSum` and self-membership (`ocelot_item_hits_cell`), then subtracts $`(x, \epsilon)`$ from all cells on $`x`$'s cursor path (Lean `peel_singleton_preserves_residual`, assuming a valid signed residual item).
2. **Priority 1 (`pair_queue`, `PAIR3` profiles):** Batches up to `24` cells (`48` candidate keys) with `cnt` $`\equiv \{-2, 0, +2\}`$ and `s1 != 0` through `try_peel_pair3_batch` (one Montgomery batch inversion + vectorized `gf64_artin_schreier_batch`), verifies tags + self-membership + direction, and peels both items together (Lean `peel_pair_preserves_residual`).
3. **Global `S_3` Escape (`OCELOT_STREAM_WIRE_FLAG_S3_ESCAPE`, enabled by default on `OCELOT_CELL_SINGLETON` unless `OCELOT_STREAM_FLAG_NO_S3_ESCAPE` is set):** If singleton peeling stalls on a 2-key 2-core cycle, `cell[0]` holds $`s_1 = \tilde{a}_0 \oplus \tilde{b}_0`$ (and $`\Delta_\ell`$) while the Frame-0 global `S_3` extension block (preceding `cells[]`) holds $`S_3 = \tilde{a}_0^3 \oplus \tilde{b}_0^3`$ (`8 B` for `4 B`/`8 B` keys, `16 B` with `M_1` for `KEY128_24B`, `32 B` with `M_1..M_3` for `KEY256_40B`), solving the residual pair directly via Theorems 2.2–2.3.

---

## 3.3 Integrity Verification: $`\mathbb{Z}/2^{128}\mathbb{Z}`$ `G_vtc`, Lean Scope & 6-Step Barrier

In pure-XOR RIBLT checksums (`yangl1996/riblt#3`), four distinct digests can satisfy $`v_1 \oplus v_2 \oplus v_3 \oplus v_4 = 0`$ over $`\mathbb{F}_2`$ and cancel an XOR checksum simultaneously. Ocelot replaces XOR aggregation with a **128-bit wrapping modular sum over $`\mathbb{Z}/2^{128}\mathbb{Z}`$** in the `48 B` Frame-0 anchor (`vtc_sum128[16]`), carrying Peer A's aggregate $`G_{\mathrm{vtc}}(A)`$ while Peer B subtracts $`G_{\mathrm{vtc}}(B)`$ locally:

```math
G_{\mathrm{vtc}}(A) = \sum_{x \in A} H_{\mathrm{vtc}}(x) \pmod{2^{128}}, \qquad G_{\mathrm{vtc}}(\text{diff}) = G_{\mathrm{vtc}}(A) - G_{\mathrm{vtc}}(B) \pmod{2^{128}}.
```

**Theorem 3.4 (Existential Modular Rejection of XOR-Kernel Witness & Abstract Commit Soundness; Lean `vtc128_breaks_f2_kernel`, `zero_residual_complete`, `candDiffWeight_eq_iff_exact_sets`, `decoder_commit_exact_or_collision`).**
*`vtc128_breaks_f2_kernel` proves the existential witness that there exist four distinct values whose $`\mathbb{F}_2`$ XOR vanishes — concretely $`(4, 7, 9, 10)`$ with $`4 \oplus 7 \oplus 9 \oplus 10 = 0`$ — yet whose wrapping sum over $`\mathbb{Z}/2^{128}\mathbb{Z}`$ is strictly nonzero across all `16` independent $`\pm 1`$ sign assignments $`(\pm 4 \pm 7 \pm 9 \pm 10 \not\equiv 0 \pmod{2^{128}})`$ (this existential theorem demonstrates algebraic separation from $`\mathbb{F}_2`$-XOR kernels rather than deterministic non-vanishing for arbitrary distinct tuples; collision rates for arbitrary tuples are governed by the conditional digest model below). In the abstract Lean residual-sketch model, any accepted candidate satisfying `WellFormedDiffLists` (duplicate-free, disjoint, contained in $`U`$) and zero residual sketch either matches exact directional set membership ($`\mathrm{candAOnly} = A \setminus B`$, $`\mathrm{candBOnly} = B \setminus A`$, certified under separation hypothesis $`\operatorname{Sep}_H`$) or exhibits an explicit nonzero signed collision in 128-bit $`G_{\mathrm{vtc}}`$ (`decoder_commit_exact_or_collision`).*

**Probability & Security Scope:**
- Under independent uniform 128-bit digests, a fixed nonzero discrepancy containing at least one odd multiplicity collides in $`\mathbb{Z}/2^{128}\mathbb{Z}`$ with probability $`2^{-128}`$, whereas a discrepancy consisting solely of coefficients $`\pm 2`$ collides with probability $`2^{-127}`$.
- Public `session_id` and unkeyed `remote_commitment_32` (`remote_commitment_32 != NULL`) inputs provide **accidental integrity and whole-set consistency checks**, not cryptographic authentication against an active adversary who knows the public session parameters and candidate set keys. For authenticated sessions against adaptive adversaries, supply a secret 32-byte `exporter_32` (never placed on wire) derived from an authenticated channel (e.g., TLS/QUIC/Noise).
- The Lean formalization proves the abstract mathematical residual-sketch theorems; concrete C++ memory behavior, wire parsing, optional commitment checks, and status-code transitions (`OCELOT_INCOMPLETE`, `OCELOT_CORRUPT`, `OCELOT_NEED_MORE`, `OCELOT_CAPACITY`, etc.) are verified by `test_adversarial_fuzz` (`300,000` sessions in default `ctest` via `test_adversarial_fuzz --scale-div 10`: `100,000` `ocelot_stream_*` + `200,000` `ocelot_sync_*`; `0` observed silent false reconciliations and `0` hot-path allocations across `3,000,000` sessions at full `--scale-div 1`: `1,000,000` `ocelot_stream_*` + `2,000,000` `ocelot_sync_*`).

### The 6-Step Zero-Mutation VTC Barrier (`try_vtc_and_commit`)

Caller output buffers are **never mutated** until all six checks pass atomically (`src/core/ocelot_peel_decoder.cpp:467-501`):

1. **Anchor Present:** Frame 0 (`"OCL1"`, `cell_start == 0`) has arrived (else `OCELOT_NEED_MORE`).
2. **All Received Cells Zero:** Every cell `c` in `rx_bitmap` has all XOR words `== 0`, `tagSum == 0`, and `count == 0` (else `OCELOT_NEED_MORE`).
3. **Frame-0 Global `S_3` Extension Block Zero:** When `OCELOT_STREAM_WIRE_FLAG_S3_ESCAPE` is active on a singleton profile (default unless `OCELOT_STREAM_FLAG_NO_S3_ESCAPE` is set), residual `diff_s3` words equal `0` (else `OCELOT_NEED_MORE`).
4. **Packet-0 `PinSketch` Syndromes Zero:** When `OCELOT_STREAM_FLAG_PINSKETCH_D32` is active, all `32` residual odd syndromes equal `0` (else `OCELOT_CORRUPT`).
5. **128-Bit Modular VTC Check:** `diff_vtc_lo == 0 && diff_vtc_hi == 0` over $`\mathbb{Z}/2^{128}\mathbb{Z}`$ (vanishing cells with non-zero `diff_vtc` return **`OCELOT_CORRUPT`**).
6. **Optional 256-Bit Set Commitment:** If `config->remote_commitment_32 != NULL`, reconstructed `Commit(A)` (two independent 128-bit wrapping SipHash-2-4-128 sums) matches `config->remote_commitment_32[0..31]` byte-for-byte (else `OCELOT_CORRUPT`).

---

## 3.4 Session KDF & PRFs (`AES-128-MMO` Default & Portable `SipHash-2-4-128`)

`ocelot_prf_ctx_init()` (`src/kernels/ocelot_kernels_scalar.cpp:614–675`) derives four independent 128-bit subkeys once per session (`0` per-item key expansion) using `SipHash-2-4-128` keyed by `master = (le64(session_id[0..7]) ^ 0x4F43454C4F543031, le64(session_id[8..15]) ^ 0x56315F4B44465F30)` over the domain-separated buffer `session_id[16] || exporter_32[0 or 32] || le32(key_bytes) || le32(domain_tag)` with the four ASCII tags **`"ITM1"`** (`0x314D5449`), **`"ITM2"`** (`0x324D5449`), **`"VTC1"`** (`0x31435456`), and **`"MIX1"`** (`0x3158494D`):

- **Portable `SipHash-2-4-128` (`OCELOT_PRF_SIPHASH24`, wire `prf_mode = 0`):** Standard Aumasson–Bernstein ([2012](04-lean4-theorems-isa-and-references.md#ref-siphash12)) 128-bit `SipHash-2-4` (`v1 ^= 0xEE`) using `"ITM1"`, `"VTC1"`, and 64-bit `"MIX1"` keys.
- **Default `AES-128-MMO` (`OCELOT_PRF_AES128_MMO`, wire `OCELOT_STREAM_WIRE_FLAG_PRF_AES128_MMO`, `prf_mode = 1`):** 10-round FIPS-197 `AES-128` ([FIPS 197](04-lean4-theorems-isa-and-references.md#ref-fips197)) in Matyas–Meyer–Oseas feed-forward compression mode ([Matyas–Meyer–Oseas 1985](04-lean4-theorems-isa-and-references.md#ref-mmo85)) $`\mathrm{MMO}_K(m) = E_K(m) \oplus m`$ with pre-expanded round keys `aes_rk1` (`ITM1`), `aes_rk2` (`ITM2`), and `aes_rk_vtc` (`VTC1`). On `32 B` keys (`m0 || m1`), `H_item` and `H_vtc` use a feed-forward 2-block chain: $`t_0 = \mathrm{MMO}_{K_1}(m_0)`$, $`H_{\mathrm{item}} = \mathrm{MMO}_{K_2}(t_0 \oplus m_1) \oplus t_0 = E_{K_2}(t_0 \oplus m_1) \oplus m_1`$ (binding $`(t_0, m_1)`$ against $`t_0 \oplus m_1`$ second-block cancellations), and `H_vtc` chains via XOR mask `[0x6A09E667F3BCC908, 0xBB67AE8584CAA73B]`.
