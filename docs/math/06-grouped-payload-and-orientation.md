# Chapter 6: Grouped Payload Recovery (`G_grp = 128`), `512`-Column M4RI & Stateless Mod-4 Orientation

[← Chapter 5: One-Way Rateless Sync — Whitening, GF(2^48) & Two-Tree BCH(3)](05-rateless-sync-haar-bch3.md) | [Index (`math_details.md`)](../../math_details.md) | [Chapter 7: KV, Multiset & Page Delta-Sync →](07-kv-multiset-and-page-delta-sync.md)

Assuming distinct 48-bit locators on $`\Delta`$ (any rare $`2^{-48}`$ collision is rejected at `DualVtc128` verification, barring a simultaneous `DualVtc128` collision, see [§5.5](05-rateless-sync-haar-bch3.md)), once Plane 1 recovers the sorted set of distinct difference locators $`\mathcal{U} = \{u_0 \lt u_1 \lt \dots \lt u_{d-1}\} \subset \mathbb{F}_{2^{48}}`$, **Plane 2 (Payload & Orientation Recovery)** reconstructs each item's $`P = K - 6`$-byte residual value $`v_i \in \{0, 1\}^{8P}`$ (`2 B`, `10 B`, or `26 B`), applies the inverse 4-round Feistel permutation to recover full $`K`$-byte keys $`x_i`$, classifies each key into $`A \setminus B`$ (`remote_only`) or $`B \setminus A`$ (`local_only`), and verifies `DualVtc128` plus canonical duplicate-free ordering before publishing outputs.

---

## 6.1 `128`-Group Local Elimination & Piecewise Integer Global Coupling

Solving a monolithic $`d \times d`$ binary linear system at $`d = 100{,}000`$ would require $`O(d^3 / 64)`$ operations and gigabytes of matrix RAM. Instead, Ocelot partitions locators across **`128` parallel groups** (`kSyncP2Groups = 128`, `src/internal/ocelot_sync_kernels.hpp:49–66`) backed by `3` sparse slot tables of `1,024` slots per group (`393,216` total slots), `18` depth-`8` local binary Haar trees (`256` leaves), `9` depth-`10` global binary Haar trees (`1,024` leaves), and **`11` dense `GF(256)` (`0x11B`) completion rows** (`kSyncP2DenseRows = 11`):

1. **Per-Group Local Sparse Elimination (`sync_p2_prepare_groups`, `sync_build_local` in `src/core/ocelot_sync_plane2.cpp`):**
   - `sync_locator_batch` (Slot 11) evaluates a `3`-round `AESENC` coordinate digest per locator $`u_i`$, assigning group $`g = \mathrm{coord}(u_i) \mathbin{\&} 127 \in \{0, \dots, 127\}`$ via the low `7` bits together with three `10`-bit slot indices (`0..1023`), cached once as a packed `30`-bit coordinate per item inside `Q2` so Stage-2A and Stage-2B avoid repeated multi-round AES coordinate evaluations.
   - Within each group $`g`$, received local Haar prefix rows convert to **disjoint leaf equations** and factor in L1/L2 cache via `sync_binary_factor` / `sync_binary_backsub`, partitioning group $`g`$'s $`n_g`$ items into $`r_g`$ locally pivoted variables and $`c_g = n_g - r_g`$ **corank (free) variables** ($`c_g \le 256`$; if $`c_g \gt 256`$ while coded rows remain, `ocelot_sync_decoder_poll` reports `OCELOT_PROGRESS_NEED_INPUT` (internal `OCELOT_NEED_MORE`), failing closed with `OCELOT_CAPACITY` only at terminal stream exhaustion or per-group item cap overflow).
   - Because groups $`0 \dots 127`$ are independent, a bound `ocelot_exec_t` executor (`1..64` workers) distributes local group elimination across workers without locks when `d >= 512` (and parallelizes global solution substitution at `d >= 2,048`, trailing M4RI slab sweeps across `2–4` workers, and commit key recovery at `d >= 1,024`).

2. **Piecewise Pure-Integer Global Coupling Schedule (`0` Floating-Point Instructions):**
   - To absorb Poisson occupancy tail variance across the `128` groups, Ocelot budgets global cross-group Haar rows via an exact $`O(1)`$ closed-form integer cursor equivalent to (`sync_p2_global_budget`):

```math
G(b) = \min\!\Bigl(b,\; 6133,\; \max\bigl(2048,\; \lceil 32\sqrt{b} \rceil\bigr)\Bigr),
```

   - Mapping global ordinal $`k \in \{1, \dots, 6133\}`$ to its 1-based Plane-2 binary row index $`b_{\mathrm{glob}}(k)`$ uses the exact piecewise integer rule (`sync_p2_glob_ord_to_b` in `src/internal/ocelot_sync_plane2.hpp:40–45`):

```math
b_{\mathrm{glob}}(k) = \begin{cases}
k, & 1 \le k \le 2048, \\
\left\lfloor \dfrac{(k - 1)^2}{1024} \right\rfloor + 1, & 2049 \le k \le 6133,
\end{cases}
```

   dedicating the first `2,048` binary rows directly to global coupling and interleaving subsequent global rows quadratically up to the `6,133`-row cap (`0` `sqrt()` or floating-point instructions), coupling the $`C = \sum_{g=0}^{127} c_g`$ residual corank variables across all `128` groups.

---

## 6.2 Disjoint-Leaf Haar Push-Down & `512`-Column Adaptive Four-Russians (`M4RI`)

In both per-group local trees (`18` depth-`8` trees) and global coupling trees (`9` depth-`10` trees, `src/core/ocelot_sync_m4ri.cpp`), frames stream left-child Haar rows top-down:

- **Disjoint-Leaf Conversion (`owner[]` push-down):** Whenever a parent node $`p`$ owns row `rp` and its left child $`2p`$ arrives in row `rl`, XORing `rhs[rp] ^= rhs[rl]` transfers `rp` onto the right child $`2p + 1`$ (`owner[2p] = rl`, `owner[2p + 1] = rp`, `owner[p] = -1`). Every active row at the frontier of the received prefix covers a **pairwise disjoint** dyadic interval of leaves: in each **local** tree (`1` leaf per locator) a locator XORs into at most `1` active row, whereas in each **global** tree each locator evaluates `3` domain projections (`dom in {0, 1, 2}` via `sync_p2_glob_triple` in `src/core/ocelot_sync_m4ri.cpp:155–176`), hitting any global subtree with multiplicity $`w_i \in \{0, 1, 2, 3\}`$ (XORing into up to `3` active rows per global tree, cancelling whenever $`w_i`$ is even).
- **`512`-Column Slab-Major Adaptive M4RI (`src/core/ocelot_sync_m4ri.cpp:31–32`, `src/kernels/ocelot_sync_m4ri_impl.hpp`):** Substituting each group's local affine solution $`v_i = v_{i,0} \oplus \sum_{k=0}^{c_g - 1} A_{i,k} z_{g,k}`$ into the active global rows produces an $`M_{\mathrm{glob}} \times C`$ binary linear system over the global corank vector. `core_mat` is stored in **`512`-column (`8 × 64`-bit word) slab-major layout** (up to `kSyncMaxCoreCols = 6,144` columns = `12` slabs):
  - **Factorization (`sync_binary_factor`, Slot 13):** Eliminates up to `64` pivots per word step using **`4`-bit (`16`-entry) subset-XOR lookup tables** (`prev = m & (m - 1)`) across portable/SIMD tiers and **adaptive `6`-bit (`64`-entry, activated when `nz_cnt >= 640`) subset-XOR lookup tables on both `AVX-512` and `AVX2`** (`src/kernels/ocelot_sync_m4ri_impl.hpp`, stored in arena buffer `scratch->gray_mat_bytes`), with parallel trailing-slab sweeps across `2–4` workers in Stage-2B and observable `rank_deficit` early gating (`src/core/ocelot_sync_api.cpp:108–156, 316–318`) so underdetermined frames return `OCELOT_PROGRESS_NEED_INPUT` without redundant M4RI work.
  - **Back-Substitution (`sync_binary_backsub`, Slot 14):** Sweeps right-to-left across `64`-column words using **`8`-bit (`256`-entry) byte lookup tables** (`bv0[4][256]` and `bzm[4][256]`; Stage-2A local back-substitution uses `4`-bit `16`-entry subset-XOR lookup tables) to express every determined variable and propagate up to `11` unpivoted free-variable bitmasks (`uint16_t out_zmask`).

---

## 6.3 `11`-Row `GF(256)` (`0x11B`) Dense Completion & Packed Orientation Closure

When up to `11` global corank variables remain unpivoted after binary M4RI ($`u_{\mathrm{rem}} = \mathrm{core\_nullity} \le h_{\mathrm{rx}} \le 11`$, where $`h_{\mathrm{rx}} \le 11`$ is the number of received dense rows), early Plane-2 bits supply **`11` dense field equations** (`kSyncP2DenseRows = 11`, `sync_dense_complete` in `src/core/ocelot_sync_plane2.cpp:469–615`) over the Rijndael field

```math
\mathbb{F}_{2^8} = \mathbb{F}_2[z] / \bigl(z^8 + z^4 + z^3 + z + 1\bigr) \quad (\mathtt{0x11B}),
```

with per-item nonzero coefficients derived by `sync_locator_batch` (`3`-round `AESENC` with `prp->dense[0..2]`):

- **Value Completion (`11` `GF(256)` equations):** Substituting all determined variables into the $`h_{\mathrm{rx}}`$ received dense accumulators yields an $`h_{\mathrm{rx}} \times u_{\mathrm{rem}}`$ linear system over $`\mathbb{F}_{2^8}`$ across all $`P = K - 6`$ value bytes. Gaussian elimination over $`\mathbb{F}_{2^8}`$ (`g_sync_tbl.gf256_inv` and `gf256_mul_{lo,hi}`) closes the remaining $`u_{\mathrm{rem}}`$ value variables **if and only if** the $`h_{\mathrm{rx}} \times u_{\mathrm{rem}}`$ dense submatrix has full column rank $`u_{\mathrm{rem}}`$ and every surplus dense row ($`r \ge u_{\mathrm{rem}}`$) reduces to zero (otherwise reporting `OCELOT_PROGRESS_NEED_INPUT` from `ocelot_sync_decoder_poll` while additional sparse rows remain, returning `OCELOT_EXHAUSTED` on terminal rank deficiency, or returning `OCELOT_CORRUPT` on inconsistent surplus dense rows at terminal exhaustion).
- **Packed `GF(256)` Stateless Orientation Column (`s = 1`):** In stateless mode, each of the $`h_{\mathrm{rx}} \le 11`$ dense rows partitions items across `8` coefficient-bit buckets (`dense_cnt[0..87]` and 1-bit wire `rx_dense_a_hi[0..87]`). Because every unknown orientation bit satisfies $`z_k \in \{0, 1\} \subset \mathbb{F}_{2^8}`$, the `8` binary orientation RHS bits of dense row $`r`$ pack directly into one extra `GF(256)` RHS byte `B[r].b[pv]` (`src/core/ocelot_sync_plane2.cpp:552–566`), so the single $`h_{\mathrm{rx}} \times u_{\mathrm{rem}}`$ `GF(256)` elimination solves both the $`P`$ payload bytes and the orientation bits simultaneously (rejecting any solved column with nonbinary $`z_k \notin \{0, 1\}`$, reporting `OCELOT_PROGRESS_NEED_INPUT` while stream bits remain or `OCELOT_CORRUPT` at terminal exhaustion) without a separate `88`-row binary solve.

---

## 6.4 Three Local Membership & Orientation Modes (1-Bit Stateless $`\mathbb{Z}/4\mathbb{Z} \to \mathbb{F}_2`$)

Once every candidate $`K`$-byte key $`x_i \in \Delta`$ ($`0 \le i \lt d`$) is reconstructed via `sync_recover_tile`, the receiver classifies $`x_i \in A \setminus B`$ or $`x_i \in B \setminus A`$ (`src/core/ocelot_sync_commit.cpp`):

1. **Stateful Owned Local Index (`OCELOT_ORIENT_MEMBER_INDEX` + `OCELOT_STORAGE_OWNED_INDEX`, `max_keys > 0`):** During `ocelot_sync_decoder_ingest_local_batch`, Peer B inserts full local keys into a 64-byte-aligned **SipHash-1-3** open-addressed arena hash table (`owned_index`; uses 32-shard layout at `>= 16,384` slots and parallel MT 32-shard insertion without atomics when `num_threads > 1` and batch `count >= 2,048` keys, with bounded probe limits). At commit time, `owned_index` classifies $`x_i \in B \setminus A`$ if present and $`x_i \in A \setminus B`$ otherwise (`s = 0` orientation bytes).
2. **Stateful Sorted Local View (`OCELOT_ORIENT_MEMBER_INDEX` + `OCELOT_STORAGE_SORTED_VIEW`):** Peer B omits `owned_index` from its workspace (`0 B` internal index RAM) and binds an immutable, strictly ascending unsigned bytewise (`memcmp`) sorted unique slice once via `ocelot_sync_decoder_set_sorted_local` (validating strict order once and ingesting local sketch counts). Binary search classifies each $`x_i`$ in $`O(\log \lvert B \rvert)`$ time (`s = 0`).
3. **Stateless 1-Bit Mod-4 Orientation (`OCELOT_ORIENT_MOD4` + `OCELOT_STORAGE_NONE`, `s = 1`):** Neither peer retains a key table. For any raw Haar or dense-bit support $`\mathcal{H}`$ where each key $`x_i`$ contributes integer incidence multiplicity $`w_i \in \mathbb{N}`$ ($`w_i \in \{0, 1\}`$ in local trees and dense bitplanes; $`w_i \in \{0, 1, 2, 3\}`$ across the `3` domain hits of global trees), write $`c = \sum_{x_i \in A \cap B} w_i`$, $`r = \sum_{x_i \in A \setminus B} w_i`$, and $`\ell = \sum_{x_i \in B \setminus A} w_i`$:
   - Peer A accumulates raw weighted count $`a = c + r = \sum_{x_i \in A} w_i`$ and transmits **only the single bit** $`\mathrm{rx\_a\_hi} = \lfloor a / 2 \rfloor \bmod 2`$.
   - Peer B tracks its local mod-4 count $`b_4 = (c + \ell) \bmod 4`$ (`p2_cnt4` / `dense_cnt`) and, once Plane 1 resolves $`\mathcal{U}`$, sums the exact difference multiplicity $`n = r + \ell = \sum_{x_i \in \Delta} w_i`$ on $`\mathcal{H}`$.
   - Since $`a + b = 2c + r + \ell \equiv n \pmod 2`$ and $`n - a + b = 2\ell`$, Peer B reconstructs $`a_4 \equiv a \pmod 4`$ and projects directly onto an **$`\mathbb{F}_2`$ parity equation** over orientation bits $`s_i \in \{0, 1\}`$ ($`s_i = 1 \iff x_i \in B \setminus A`$) via `sync_stateless_rhs_bit` (`src/internal/ocelot_sync_plane2.hpp:58–62`):

```math
a_4 = (2 \cdot \mathrm{rx\_a\_hi}) \mathbin{\mid} \bigl((b_4 + n) \mathbin{\&} 1\bigr), \qquad \left(\frac{n - a_4 + b_4}{2}\right) \bmod 2 = \left\lfloor \frac{(n - a_4 + b_4) \bmod 4}{2} \right\rfloor = \bigoplus_{i \in B \setminus A} (w_i \bmod 2) = \bigoplus_{x_i \in \Delta} (w_i \bmod 2)\, s_i.
```

   In [`OcelotBounds/SyncMod4Orient.lean`](../../proofs/ocelot_bounds/OcelotBounds/SyncMod4Orient.lean), Theorem `sync_stateless_1bit_mod4_rhs_exact` proves this identity for all $`(c, r, \ell) \in \mathbb{N}^3`$, and Theorem `sync_haar_disjoint_leaf_and_m4ri_orientation_sound` proves the underlying algebraic invariants: disjoint-leaf XOR parity preservation (`rhs_P ^^^ rhs_L`), equal-dimension $`\mathbb{F}_2`$ row-elimination invariance, exact unit-pivot projection (`p < s.length`), and algebraic inconsistency (`0 != 1`) of an all-zero row with RHS `1` (while production skips empty local groups in `src/core/ocelot_sync_plane2.cpp:257–260`, rejects nonzero residual rows, and verifies overall candidates via `DualVtc128`).

---

## 6.5 Arena Overlays (`Q1` / `Q2`), `48 KiB` Dirty Bitmap & Verify-Before-Commit Sequence

To hold combined decoder engine + `8T` worker scratch strictly below `16 MiB` up to `max_diff = 100,000` (`15.75 MiB` maximum on `32 B` stateless, excluding optional `owned_index`), `SyncArenaPlan` (`src/core/ocelot_sync_arena.cpp:54–162`) overlays Plane-1 and Plane-2 transient working storage inside a single 64-byte-aligned caller workspace (`J` = Plane-1 two-tree peeling nodes/queues/events vs `Q2` = `compact_v0`, `item_ng2`, `256 KiB` overflow pool, `512`-column `core_mat`, and `core_rhs`). Lazy dirty tracking (`p2_dirty`: `6,144` 64-bit words = **`49,152 B` = `48 KiB`**, covering all `393,216` Plane-2 slots) lets `ocelot_sync_encoder_reset()` and `ocelot_sync_decoder_reset()` (`src/core/ocelot_sync_arena.cpp:144–164`) clear accumulators, active Plane-1 leaves (`2^p1_depth` per tree), and the `48 KiB` `p2_dirty` bitmap while initializing touched Plane-2 slots lazily on first subsequent touch (`src/core/ocelot_sync_ingest.cpp:30–45`) rather than `memset`ting megabytes of `F_slots`.

Finally, `sync_verify_commit` (`src/core/ocelot_sync_commit.cpp:292–385`) executes a strict fail-closed commit sequence:
1. Reconstructs all $`d`$ candidate $`K`$-byte keys via `sync_recover_tile`, classifies each key's direction (`dir_flags[i] in {0, 1}`), and accumulates the candidate signed modular sums $`\sum_{x \in \hat{R}} h_\ell(x) - \sum_{y \in \hat{L}} h_\ell(y) \pmod{2^{64}}`$ across both lanes $`\ell \in \{0, 1\}`$.
2. Checks `cand_vtc0 == target_vtc0 && cand_vtc1 == target_vtc1` against Frame 0's `DualVtc128` residual, returning `OCELOT_CORRUPT` immediately on any mismatch.
3. Partitions the verified keys into remote-only (`rem_dst`) and local-only (`loc_dst`) output regions, sorts each side canonically in ascending unsigned bytewise (`memcmp`) order via an arena-backed MSB radix sort (`radix_sort_keys_lex` in `src/core/ocelot_sync_commit.cpp:170–290`), and rejects any duplicate key on either side with `OCELOT_CORRUPT`.
4. Publishes `verified_{remote,local}_{keys,count}` and transitions to `SyncDecState::kVerified` (`OCELOT_PROGRESS_VERIFIED` via `ocelot_sync_decoder_poll`). On error or while unverified, `ocelot_sync_decoder_diff_view()` and `ocelot_sync_decoder_extract_diff()` leave caller views, output buffers, and count variables untouched (whereas `ocelot_sync_decoder_poll()` zeroes `ocelot_progress_t` counts when reporting `OCELOT_PROGRESS_NEED_INPUT`).
