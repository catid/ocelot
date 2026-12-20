# Ocelot Mathematics Overview

This 5-minute overview explains how `catid/ocelot` reconciles two large sets $`A, B \subset \{0, 1\}^{8K}`$ of fixed-width keys without exchanging full inventories or guessing the symmetric difference size $`d = \lvert A \bigtriangleup B \rvert`$ in advance. Full proofs and bit-level equations live in [`math_details.md`](math_details.md), [`docs/math/`](docs/math/01-skip-samplers-and-radix-slab.md), [`code_math.md`](code_math.md), and [`proofs/ocelot_bounds/`](proofs/ocelot_bounds/README.md) (**`34` machine-checked Lean 4 theorems**).

---

## 1. Two One-Way Rateless Engines, One Algebraic Principle

Every Ocelot sketch is an **homomorphic linear/modular map** $`\mathcal{S}`$: both peers fold their local keys independently into fixed-layout accumulators, and subtracting Peer B's local summary from Peer A's streamed summary cancels every shared key $`x \in A \cap B`$ identically, leaving a sketch of the symmetric difference $`\Delta = (A \setminus B) \sqcup (B \setminus A)`$ alone.

Ocelot provides two complementary one-way rateless engines sharing one zero-allocation C99 ABI (`61` exports) and `15`-slot per-TU SIMD dispatch table:

1. **Ultra-Fast Streaming Coded-Cell Peeling (`ocelot_stream_*`, `4 B`–`32 B` keys):**
   - Optimized for **lowest sender/receiver CPU cost** (`~2.3–4.1 ms` `8T` ingestion on `1,000,000` keys, sub-millisecond peeling) and dynamic live `add_key` / `remove_key` delta maintenance at `~13.8 B/diff` (`8 B` keys) and `~44.8 B/diff` (`32 B` keys), with an optional `256 B` Frame-0 `PinSketch` fastpath resolving $`d \le 32`$ in `640 B`.
2. **Near-Information-Theoretic One-Way Rateless Sync (`ocelot_sync_*`, `OCSY` `1.0`, `8 B` / `16 B` / `32 B` keys):**
   - Optimized for **near-minimum wire bandwidth in a single unidirectional stream** (`~8.99 B/diff` on `8 B` keys vs the `8.00 B` raw key width; `~33.1 B/diff` on `32 B` keys vs `32.00 B` raw key width) with zero feedback packets, configurable datagram `mtu_bytes` (`96..8192 B`, default `1408 B`), `< 16 MiB` peak `8T` decoder RAM up to `d = 100,000`, and three receiver membership modes (owned index, borrowed sorted slice, or stateless 1-bit mod-4 orientation).

---

## 2. Engine 1 (`ocelot_stream_*`): Integer Skip Samplers & Degree-2 `PAIR3` Peeling

Classic Rateless IBLT streams visit $`O(\log M)`$ cells per key via floating-point samplers and peel only degree-1 singletons ($`\sim 33\text{–}87\text{ B/diff}`$). `ocelot_stream_*` eliminates both bottlenecks ([Chapters 1–3](docs/math/01-skip-samplers-and-radix-slab.md)):

- **Zero-FP `Q24 * Q15` Skip Samplers & Cache-Hot Slabs:** Pure-integer `1 KiB` exponent/mantissa tables jump directly between hit cells (`0` floating-point instructions across the entire library, preventing 1-ULP cross-platform drift), ingested either in a single L2-resident AVX-512 `VPEXPANDQ` pass (`<= 512 KiB`) or `512`-cell L1D radix slabs.
- **Degree-2 `PAIR3` Algebraic Cells over $`\mathbb{F}_{2^{64}}`$ (`0x1B`):** Each `PAIR3` cell stores linear XOR sum $`s_1 = \bigoplus \tilde{x}_0`$, cubic power sum $`s_3 = \bigoplus \tilde{x}_0^3`$ over $`\mathbb{F}_{2^{64}} = \mathbb{F}_2[T]/(T^{64} + T^4 + T^3 + T + 1)`$, upper-limb cross-products $`M_\ell = \bigoplus \tilde{x}_0 x_\ell`$ (for `16 B`/`32 B` keys), an odd-forced modular item tag $`t(x) \in 2\mathbb{Z}+1`$, and signed count. Whenever two opposite- or same-sign difference keys $`\{a, b\}`$ remain in a cell, $`\sigma_1 = s_1`$ and $`\sigma_2 = (s_3 \oplus s_1^3) / s_1`$ reduce $`u^2 \oplus \sigma_1 u \oplus \sigma_2 = 0`$ to the Artin–Schreier equation $`z^2 \oplus z = \sigma_2 / \sigma_1^2`$, solved in $`O(1)`$ via the 2-bit trace mask $`h_{63} \oplus h_{61}`$ and `512 B` right-inverse matrix $`H_{\mathrm{AS}}`$.

---

## 3. Engine 2 (`ocelot_sync_*`): Two-Plane Haar `BCH(3)` + Grouped `M4RI`

Sending full `256`-bit power sums in every coded cell wastes bandwidth on cubic overhead across all `32` bytes of a key. `ocelot_sync_*` separates **where** the differences live (48-bit locators) from **what** their full key bytes and directions are ([Chapters 5–6](docs/math/05-rateless-sync-haar-bch3.md)):

1. **Domain-Separated Whitening:** Each $`K`$-byte key ($`K \in \{8, 16, 32\}`$) maps via an 8-round Feistel bijection ($`K = 8`$) or AES-128 MMO whitening ($`K \in \{16, 32\}`$) to a **48-bit locator** $`u(x) \in \mathbb{F}_{2^{48}} = \mathbb{F}_2[x]/(x^{48} + x^5 + x^3 + x^2 + 1)`$ (`0x2D`) and a **$P$-byte residual value** $`v(x)`$ ($`P = 2`$ for `8 B`, $`P = K`$ for `16 B`/`32 B`).
2. **Plane 1 — Two-Tree Binary Haar `BCH(3)` Peeling + `JTC` Endgame:**
   - Locators accumulate into two decorrelated binary Haar trees: $`T_0`$ (natural prefix of $`u`$) and $`T_1`$ (prefix of bit-reversed product $`\pi_1(u) = \mathrm{bitrev}_{48}(C_1 \cdot u)`$).
   - Splitting any parent node $`P = L \sqcup R`$ transmits **only** the left child $`L`$; the receiver recovers $`R = P \oplus L`$ with **zero** right-child wire bits (`sync_haar_split_right_child_conservation`).
   - Any cell with $`m \le 3`$ residual locators solves directly over $`\mathbb{F}_{2^{48}}`$ from $`(s_1, p, s_3, s_5, \mathrm{chk}_3)`$, gated by dyadic prefix confinement, $`s_5`$, and the 8-bit nonlinear digest `chk3`, with transactional rollback on overloaded-cell false positives. Once $`\le g_{\mathrm{head}}`$ (`12`, or `24` with `G24`) locators remain unpeeled, global odd moments $`S_1, S_3, \dots, S_{2g_{\mathrm{head}}-1}`$ close the stopping set algebraically (`JTC`).
3. **Plane 2 — `128`-Group Local Peeling + Slab-Major `M4RI` + `88`-Row `GF(256)` Guard:**
   - Recovered locators $`u_0 \lt \dots \lt u_{d-1}`$ partition into `128` parallel groups (`Stage 2A`), reducing almost all variables locally in L1 cache and leaving only a tiny corank $`C = \sum_g c_g`$ coupled by $`\lceil 32 \sqrt{b} \rceil`$ pure-integer global Haar rows (`Stage 2B`, eliminated 8 rows at a time via `256`-entry Russian-peasant `M4RI`) plus `88` dense `GF(256)` (`0x11B`) rows that close up to `88` residual degrees of freedom immediately.
4. **Stateless 1-Bit $`\mathbb{Z}/4\mathbb{Z} \to \mathbb{F}_2`$ Orientation (`max_keys == 0`):**
   - In stateless mode (`s = 1`), the sender emits just **1 bit** `rx_a_hi = ((a / 2) mod 2)` of each raw Haar count $`a = c + r`$. Combining `rx_a_hi` with local $`b_4 = (c + \ell) \bmod 4`$ and Plane-1 resolved difference incidence $`n_{\mathrm{inc}} = r + \ell`$ reconstructs $`a_4 \equiv a \pmod 4`$ and evaluates $`((n_{\mathrm{inc}} - a_4 + b_4) \bmod 4) \gg 1 = \ell \bmod 2 \in \mathbb{F}_2`$ (`sync_stateless_1bit_mod4_rhs_exact`), cancelling arbitrary shared keys $`c = \lvert A \cap B \rvert`$ and solving directional membership as one extra payload byte inside M4RI!

---

## 4. Verify-Before-Commit Soundness & Security Boundary

Both engines verify a 128-bit wrapping modular checksum (`VTC-128` in `ocelot_stream_*`; two-lane odd-forced `DualVtc128` in `ocelot_sync_*`) over the reconstructed full keys before writing a single byte to caller output buffers (`decoder_commit_exact_or_collision`). Wrapping addition over $`\mathbb{Z}/2^{64}\mathbb{Z}`$ breaks characteristic-2 XOR cancellation kernels (such as $`4 \oplus 7 \oplus 9 \oplus 10 = 0`$, Theorem `vtc128_breaks_f2_kernel`), catching residual peeling collisions and 48-bit locator collisions (`~1.78e-5` expected pairs at `d = 100,000`) fail-closed (`0` silent false reconciliations across multi-million-trial adversarial fuzzing). Neither `VTC-128` nor `DualVtc128` is a cryptographic MAC: untrusted network links MUST run over an authenticated transport (TLS 1.3, QUIC, Noise, or WireGuard) and mix the 32-byte RFC 8446 / 5705 `channel_exporter` into session configuration.
