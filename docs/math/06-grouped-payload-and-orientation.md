# Chapter 6: Grouped Payload Recovery (`G_grp = 128`), Slab-Major M4RI & Stateless Mod-4 Orientation

[← Chapter 5: One-Way Rateless Sync — Whitening, GF(2^48) & Two-Tree BCH(3)](05-rateless-sync-haar-bch3.md) | [Index (`math_details.md`)](../../math_details.md)

Once Plane 1 recovers the sorted set of distinct difference locators $`\mathcal{U} = \{u_0 \lt u_1 \lt \dots \lt u_{d-1}\} \subset \mathbb{F}_{2^{48}}`$, **Plane 2 (Payload & Orientation Recovery)** reconstructs each item's $`P`$-byte value payload $`v_i \in \{0, 1\}^{8P}`$ and classifies every recovered full key $`x_i`$ into $`A \setminus B`$ (`only_remote`) or $`B \setminus A`$ (`only_local`), committing caller outputs only after full `DualVtc128` verification.

---

## 6.1 Coupled Two-Stage Architecture (`G_grp = 128`, `Q = 1,024`)

Solving a monolithic $`d \times d`$ binary linear system at $`d = 100{,}000`$ would require $`O(d^3 / 64)`$ operations and gigabytes of matrix RAM. Instead, Ocelot partitions locators deterministically into **`128` groups** (`kSyncP2Groups = 128`, indexed by `g = u % 128` / whitened group bits) across three sparse slot tables (`Q = 1,024` slots per table) plus an **88-row dense `GF(256)` (`0x11B`) Cauchy/Vandermonde guard** (`kSyncP2DenseRows = 88`):

1. **Stage 2A — Per-Group Local Sparse Peeling & Elimination (`sync_build_local`):**
   - Each locator $`u_i`$ in group $`g \in \{0, \dots, 127\}`$ hashes via `sync_locator_batch` into local Haar sub-trees (`3` tables) plus `2` cross-group global coupling incidences (`item_ng2`).
   - Within each group $`g`$, local binary rows are converted from prefix Haar sums to **disjoint leaf equations** and reduced in-L1 via 64-bit / SIMD word-packed Gaussian elimination (`src/core/ocelot_sync_plane2.cpp`), partitioning group $`g`$'s $`n_g`$ items into $`r_g`$ locally pivoted variables and $`c_g = n_g - r_g`$ **corank (free) variables** ($`c_g \ll n_g`$).
   - Because groups $`g \in \{0, \dots, 127\}`$ are completely independent during Stage 2A, `ocelot_sync_decoder_decode_mt` distributes groups `[gb, ge)` across up to `8` worker threads with zero lock contention.

2. **Integer Square-Root Global Coupling Schedule (`0` Floating-Point Instructions):**
   - With `128` groups, purely local sizing suffers Poisson occupancy tail variance ($`\sigma_g = \sqrt{d / 128}`$). Ocelot interleaves local group ordinals with global cross-group Haar tree rows using a deterministic pure-integer quadratic schedule (`sync_p2_glob_ord_to_b` in `src/internal/ocelot_sync_plane2.hpp`):

```math
b_{\mathrm{glob}}(k) = \left\lfloor \frac{(k - 1)^2}{1024} \right\rfloor + 1 \qquad (k \ge 1),
```

   giving $`G(b) \approx \lceil 32 \sqrt{b} \rceil`$ global coupling rows after $`b`$ total Plane-2 binary rows (`0` `sqrt()` / FP instructions, verified by `verify_perf_gates.py` S9 `0`-FP disassembly check). These global rows link the $`C = \sum_{g=0}^{127} c_g`$ residual corank variables across all `128` groups.

---

## 6.2 Disjoint-Leaf Haar Conversion & Slab-Major `k = 8` Russian-Peasant M4RI

In both Stage 2A (per-group trees) and Stage 2B (global coupling trees, `src/core/ocelot_sync_m4ri.cpp`), wire frames stream left-child Haar rows top-down as the sender traverses levels of the binary tree:

- **Disjoint-Leaf Conversion (`owner[]` push-down):** If a parent node $`p`$ owns row `rp` and its left child $`2p`$ arrives in row `rl`, XORing `rhs[rp] ^= rhs[rl]` transfers `rp` cleanly onto the right child $`2p + 1`$ (`owner[2p] = rl`, `owner[2p + 1] = rp`, `owner[p] = -1`). Every active row at the bottom of the received prefix therefore covers a **pairwise disjoint** dyadic interval of leaves, so each item XORs into at most **one** active row per sub-tree!
- **Stage 2B Global Corank Solve (`sync_solve_global`):** Substituting each group's local affine expression $`v_i = v_{i,0} \oplus \sum_{k=0}^{c_g - 1} A_{i,k} z_{g,k}`$ into the active global rows yields a compact $`M_{\mathrm{glob}} \times C`$ binary system over the global corank vector $`Z \in (\{0, 1\}^{8(P+s)})^C`$. Ocelot stores `core_mat` in **64-column slab-major layout** and eliminates `8` pivot rows at a time via a **`256`-entry Russian-peasant Gray-code table** (`ws.gray_mat`, `sync_m4ri_xor_batch` Slot 15), turning `8` row XORs into a single table lookup + streaming SIMD XOR pass over `(P + s)`-byte RHS rows.

---

## 6.3 `88`-Row `GF(256)` (`0x11B`) Dense Completion Guard

Even if up to `88` global corank variables remain unpivoted after binary M4RI ($`u_{\mathrm{rem}} = C - \mathrm{rank}(M_{\mathrm{glob}}) \le 88`$), Frame 0 + early Plane-2 bits carry `88` dense algebraic rows over the Rijndael field

```math
\mathbb{F}_{2^8} = \mathbb{F}_2[z] / \bigl(z^8 + z^4 + z^3 + z + 1\bigr) \quad (\mathtt{0x11B}),
```

matching hardware `VGF2P8MULB` verbatim (`sync_gf256_mul_0x11b`). Substituting all already-determined variables into the `88` dense accumulators leaves an $`88 \times u_{\mathrm{rem}}`$ dense system over $`\mathbb{F}_{2^8}`$ (`sync_dense_complete` in `src/core/ocelot_sync_m4ri.cpp`), eliminated via `sync_gf256_fma_batch` (Slot 14) to close the remaining $`u_{\mathrm{rem}} \le 88`$ variables in sub-millisecond time without waiting for extra sparse rows. Back-substitution into each group's local affine map then reconstructs every $`v_i`$ and full key $`x_i`$.

---

## 6.4 Three Local Membership & Orientation Modes (1-Bit Stateless $`\mathbb{Z}/4\mathbb{Z} \to \mathbb{F}_2`$)

Once every full candidate key $`x_i \in \Delta`$ ($`0 \le i \lt d`$) is reconstructed, the receiver must determine whether $`x_i \in A \setminus B`$ or $`x_i \in B \setminus A`$ **without** trusting 48-bit locator membership alone (`src/core/ocelot_sync_commit.cpp`):

1. **Stateful Owned Local Index (`max_keys > 0`, default flags):** During `ingest_local_batch[_mt]`, Peer B inserts full local keys into a 64-byte-aligned open-addressed arena hash table (`owned_index`, sized for `max_keys` with zero heap allocations). At commit time, `owned_index.contains(x_i)` classifies $`x_i \in B \setminus A`$ if present and $`x_i \in A \setminus B`$ otherwise (`s = 0` orientation bytes).
2. **Stateful Borrowed Sorted Slice (`max_keys > 0` with `OCELOT_SYNC_FLAG_BORROW_SORTED`):** Peer B omits `owned_index` from its workspace (shrinking `1M`-key `8 B` decoder RAM significantly) and passes a read-only strictly sorted unique slice `sorted_local_keys` during `decode` / `decode_mt`. Binary search over `sorted_local_keys` classifies each $`x_i`$ in $`O(\log \lvert B \rvert)`$ time (`s = 0`).
3. **Stateless 1-Bit Mod-4 Orientation (`max_keys == 0`, `s = 1`):** Neither peer retains a key table! For every raw Haar support $`\mathcal{H}`$ containing $`c = \lvert (A \cap B) \cap \mathcal{H} \rvert`$ common keys, $`r = \lvert (A \setminus B) \cap \mathcal{H} \rvert`$ remote-only keys, and $`\ell = \lvert (B \setminus A) \cap \mathcal{H} \rvert`$ local-only keys:
   - Peer A has raw count $`a = c + r`$ and transmits **only the single bit** $`\mathrm{rx\_a\_hi} = \lfloor a / 2 \rfloor \bmod 2`$ (`1` bit on the wire!).
   - Peer B tracks its local mod-4 count $`b_4 = (c + \ell) \bmod 4`$ (`p2_cnt4` / `dense_cnt`) and, once Plane 1 resolves $`\mathcal{U}`$, counts the exact difference incidence $`n_{\mathrm{inc}} = r + \ell`$ on $`\mathcal{H}`$.
   - Since $`a + b = 2c + r + \ell \equiv n_{\mathrm{inc}} \pmod 2`$, Peer B reconstructs $`a_4 \equiv a \pmod 4`$ and projects directly onto an **$`\mathbb{F}_2`$ parity equation** over orientation bits $`s_i \in \{0, 1\}`$ ($`s_i = 1 \iff x_i \in B \setminus A`$) via `sync_stateless_rhs_bit` (`src/internal/ocelot_sync_plane2.hpp:58–62`):

```math
a_4 = (2 \cdot \mathrm{rx\_a\_hi}) \mathbin{\mid} \bigl((b_4 + n_{\mathrm{inc}}) \mathbin{\&} 1\bigr), \qquad \mathrm{rhs\_bit} = \left\lfloor \frac{(n_{\mathrm{inc}} - a_4 + b_4) \bmod 4}{2} \right\rfloor = \ell \bmod 2 = \bigoplus_{x_i \in \Delta \cap \mathcal{H}} s_i.
```

   In [`OcelotBounds/SyncMod4Orient.lean`](../../proofs/ocelot_bounds/OcelotBounds/SyncMod4Orient.lean), Theorem `sync_stateless_1bit_mod4_rhs_exact` proves this identity for all $`(c, r, \ell) \in \mathbb{N}^3`$, and Theorem `sync_haar_disjoint_leaf_and_m4ri_orientation_sound` proves that performing `sync_stateless_rhs_bit` **before** disjoint-leaf XOR subtraction makes `s_i` a standard `(P + 1)`-st payload byte solved alongside $`v_i`$ in the exact same Stage-2A/2B M4RI pass (with all `88` dense sign equations verified for consistency)!

---

## 6.5 Arena Overlays (`Q1` / `Q2`) & Verify-Before-Commit Guarantee

To hold decoder memory strictly below `16 MiB` even at `d = 100,000` (`8T`), `SyncArenaPlan` (`src/core/ocelot_sync_arena.cpp`) overlays Plane-1 and Plane-2 transient working storage inside a single 64-byte-aligned caller workspace (`Q1` = two-tree peeling nodes/queues/events during Plane 1; `Q2` = `compact_v0`, `item_ng2`, slab-major `core_mat`, and `core_rhs` during Plane 2) while tracking lazy dirty bitmaps (`p2_dirty`, `49 KiB`) so `reset()` clears `49 KiB` instead of `memset`ting megabytes of `F_slots`.

Finally, `sync_verify_commit` (`src/core/ocelot_sync_commit.cpp`) sorts and deduplicates the candidate remote-only and local-only key sets, recomputes $`\sum_{x \in \hat{R}} h_\ell(x) - \sum_{y \in \hat{L}} h_\ell(y) \pmod{2^{64}}`$ for both lanes $`\ell \in \{0, 1\}`$, and transitions to `kVerified` **if and only if** both 64-bit modular sums match Frame 0's `DualVtc128` residual (`OCELOT_OK`). Unverified decoders leave caller counts and output buffers completely untouched.
