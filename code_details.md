# Ocelot Matrix & Buffer Walkthrough (`code_details.md`)

**Ocelot** reconciles million-item ID sets, mutable key-value maps, signed multisets, and `4`–`16 KiB` database pages without knowing how many items differ (`d = |A △ B|`). Both peers multiply their local dataset by the **same implicit session-seeded linear matrix `H`** (`S(A) = H · 1_A`, `S(B) = H · 1_B`). When the receiver subtracts `S(A) - S(B) = H · (1_A - 1_B)`, **every shared item cancels identically to zero**, collapsing `N = 1,000,000` columns down to a compact linear system over only the `d` differing items.

---

## 1. The Matrix & Data Structures (Sizes & Density)

Every Ocelot engine pairs a sparse peeling front-end (`·` / `:`) that strips away `90–99%` of differences in `O(d)` time with a small dense binary (`▓`) or finite-field (`█`) algebraic core that closes any stopping set, gated by a `128`-bit modular sum (`< 2⁻¹²⁶`).

```text
  Density Legend:  · ultra-sparse (~3–7 hits/col)   ▓ dense binary (~50% 1s over GF(2))
                   : sparse local (~8–18 hits/col)  █ dense field-core (100% nonzeros)

  A. Stream & KV Coded-Cell Matrix:  H_stream · Δx = S(A) - S(B)
               ◄─────── d differing items (unknown) ───────►
     Cell 0   [█ █ █ █ █ █ █ █ █ █ █ █ █ █ █ █ █ █ █ █ █ █]   1 × d  all-ones count
     Cells    [: · · : · · · : · · : · · · : · · : · · · :]   M × d  skip-sampled cells
     1..M-1   [· : · · · : · · · : · · : · · · : · · · : ·]          (M ≈ 1.05..1.35 d)
              [· · : · : · · · : · · · · : · : · · · : · ·]
     Pin32    [█ █ █ █ █ █ █ █ █ █ █ █ █ █ █ █ █ █ █ █ █ █]  32 × d  odd sums s₁..s₆₃
     VTC-128  [█ █ █ █ █ █ █ █ █ █ █ █ █ █ █ █ █ █ █ █ █ █]   1 × d  128b modular check

  B. Sync (OCSY 1.0) Two-Plane Split:  Π_K(key) ──► (48b locator u, (K-6)B payload v)

     Plane 1 (find WHICH d locators u):      Plane 2 (solve d payloads v from known u):
       Tree T₀  [: : · · · · · · · ·]          128 Local [: : · · · · · ·] ┐ ~90% peeled
                [· · : : · · · · · ·]          Groups    [· · : : · · · ·] ┘ in L1 cache
       Tree T₁  [· : · · : · · · · ·]                    [· · · · : : · ·]
                [: · · : · · · · · ·]          Global    [· ▓ · ▓ · ▓ ▓ ·] ≤ 6,133 GF(2)
       G12/G24  [█ █ █ █ █ █ █ █ █ █] 12/24    11×0x11B  [█ █ █ █ █ █ █ █] 11 GF(256)
       DualVtc  [█ █ █ █ █ █ █ █ █ █] 128b     (corank shrinks to C ≤ 6,144-col M4RI!)
```

| Engine & Workload (`N = 10⁶`) | Diff `d` | Sparse Front-End (`·` / `:`) | Dense Core (`▓` / `█`) | Wire Bytes |
| :--- | ---: | :--- | :--- | ---: |
| **`Stream + PinSketch`** (`8 B`) | `24` | `16` `PAIR3` cells (`21 B` wire) | `32` `GF(2⁶⁴)` rows (`256 B` `█`) | **`640 B`** |
| **`Stream PAIR3`** (`8 B`) | `10,000` | `~12,800` `PAIR3` cells (`~4.8` hits `·`) | `O(1)` `2×2` `GF(2⁶⁴)` splits (`█`) | **`~270 KiB`** |
| **`Sync OCSY`** (`8 B` / `32 B`) | `1,000` | `2` Haar trees + `128` local blocks (`:`) | `12` `GF(2⁴⁸)` + `2,048`-col `M4RI` (`▓`) | **`9.6` / `34 KiB`** |
| **`Sync OCSY`** (`32 B` SHA-256) | `100,000` | `2` Haar trees + `128` local blocks (`:`) | `24` `GF(2⁴⁸)` + `6,144`-col `M4RI` (`▓`) | **`~3.35 MiB`** |
| **`KV MAP`** (`16 B` k, `64 B` v) | `1,000` | `~1,350` weighted cells (`100 B` wire) | Optional `32`-row `PinSketch` (`█`) | **`~135 KiB`** |
| **`Page Sync`** (`4 KiB`, `N=10⁶`) | `500` pages | `~740` page cells + `64×12b` tags (`:`) | `2t × 64` `GF(256)` `0x11D` Cauchy (`█`) | **`~260 KiB`** |

---

## 2. How Encoding Walks Through the Matrix (By Regime)

Ocelot never allocates an `M × N` matrix. Each ingested item streams its nonzeros directly into `64 B`-aligned accumulators using pure integer math (`0` floats).

### 2.1 `Stream` & `KV`: Integer Skip Jumps & `512`-Cell L1D Radix Slabs

A batch PRF (`AES-128-MMO` or `SipHash-2-4`) maps key `x` to whitened `x̃₀ ∈ GF(2⁶⁴)` (`0x1B`), odd `tag32`, `VTC-128`, and a PRNG state. Instead of testing every row `0..M-1`, the `Q24` / `HARMONIC` skip sampler leaps straight from hit row `c` to `c + Δ` (`~4–7` hits/key):

```text
  Step 1 (Column Nonzeros for Key x)        Step 2 (512-Cell L1D Slabs When M > 512 KiB)

  Key x ──► PRF ──► (x̃₀, x̃₀³, tag, VTC)     Slab 0 (rows   0..511, 16 KiB hot in L1D)
             ├──► Row 0 (always hit)        ┌─────────────────────────────────────────┐
             ├──► +Δ₁ ──► Row 7             │ Drain all keys with next_row < 512      │
             ├──► +Δ₂ ──► Row 29            │ Advance each cursor to next_row ≥ 512   │
             ├──► +Δ₃ ──► Row 142           └────────────────────┬────────────────────┘
             ├──► Pin32[j] ⊕= x̃₀^(2j+1)                          ▼
             └──► VTC_128  += H_vtc(x)      Slab 1 (rows 512..1023) ──► Slab 2 ...
```

- **`PAIR3` cell moments:** `s₁ ⊕= x̃₀`, `s₃ ⊕= x̃₀³`, upper-limb moments `M_ℓ ⊕= x̃₀·x_ℓ` (for `16`/`32 B` keys), `tag_sum += tag`, `count += 1`.
- **`KV` value-weighted cells:** Weighting `(k, v)` by nonzero `w(k, v)` (`S₀ ⊕= w`, `S₁ ⊕= w·τ`, `S₂ ⊕= w·τ²`, `K_ℓ ⊕= w·k_ℓ`, `val_buf ⊕= pad(v)`) makes identical `(k, v)` cancel to `0` while mutated `(k, v_A)` vs `(k, v_B)` survives with `Δv = v_A ⊕ v_B` (or a `128`-bit digest if `len(v) > 512 B`). `MULTISET` replaces `GF(2⁶⁴)` with `mod (2⁶¹ - 1)` so `Δμ = ±2` never vanishes mod `2`.

### 2.2 `Sync` (`OCSY 1.0`): Feistel Split, Dual Haar Rollup & `0`-Bit Right Child

A 4-round `AESENC` Feistel bijection `Π_K(x) = (u, v)` splits each `8`, `16`, or `32 B` key into a `48`-bit locator `u ∈ GF(2⁴⁸)` (`0x2D`) and `(K - 6)` payload bytes `v`:

```text
  Key x (32 B) ──► 4R AESENC Feistel ──┬──► u (6 B)  ──► Plane-1 Dual Binary Haar Trees
                                       └──► v (26 B) ──► Plane-2 Payload Row Accumulators

  Plane-1 Haar Split Conservation (T₀ on u, T₁ on bitrev₄₈(C₁·u)):
               [ Parent P = L ⊕ R ]          Parent P is already known at the receiver!
                /                \           Encoder sends ONLY Left Child L on the wire
     Send ──► [Left L]      [Right R = P⊕L]  ((48-h)b s₁ + 48b s₃ + 48b s₅ + ctrl bits)
                               (0 bits!)     and spends ZERO wire bits on Right Child R.

  Plane-2 Scatter: v XORs into 18 local group leaves (u >> 41) + 9 global leaves,
                   and scales into 11 dense GF(256) (0x11B) rows: Dense[r] ⊕= c(u,r)·v.
```

An integer Bresenham scheduler interleaves Plane-1 splits and Plane-2 rows into `16 B`-header `OCSY` frames sliceable at any bit boundary.

### 2.3 `Page` (`4–16 KiB`): `64`-Sub-Block Cauchy Matrix Folding

Each page splits into `64` sub-blocks `X₀..X₆₃` (`64 B` each on `4 KiB` pages) at `GF(256)` (`0x11D`) points `α⁰..α⁶³`:

```text
  4 KiB Page p ──► [ X₀ (64 B) | X₁ (64 B) | ... | X₆₃ (64 B) ]
                     ├──► 128-bit whole-page digest (16 B)
                     ├──► 1-RTT : 64 × 12-bit sub-block tags (96 B)
                     └──► 0-RTT : [2t × 64 Cauchy 0x11D] · [X₀..X₆₃]ᵀ = 2t syndrome rows
```

---

## 3. How Decoding Walks Through the Matrix (By Regime)

### 3.1 Step 0 (All Engines): Sketch Subtraction Annihilates Shared Items

Bob ingests his local items with sign `-1` and adds Alice's frames (`+1`). All `N - d` shared columns cancel before solving begins:

```text
  Alice S(A) :  [ +k₁  +k₂  +k₃   +k₄  +k₅      ]   (N = 1,000,000 items)
  - Bob S(B) :  [ -k₁  -k₂  -k₃             -k₆ ]   (N = 1,000,000 items)
  ───────────────────────────────────────────────
  S(A △ B)   :  [  0    0    0    +k₄  +k₅  -k₆ ]   (only d = 3 active cols remain!)
```

### 3.2 `Stream` & `KV` Walk: Singleton Peel → `PAIR3` Split → `PinSketch` Core

```text
  STAGE 1: Degree-1 Singleton Peel           STAGE 2: PAIR3 Degree-2 Split (even count=0!)
  (|count| == 1, or KV S₁² == S₀·S₂)         (2 colliding keys: +k₅ and -k₆ give count=0)

       Δk₄ Δk₅ Δk₆ Δk₇ Δk₈                        Δk₅ Δk₆ Δk₇ Δk₈
  r₁ [  1   ·   ·   ·   · ] ◄── peel +k₄     r₂ [  1   1   ·   · ] ◄── s₁=k₅⊕k₆, s₃=k₅³⊕k₆³
  r₂ [  1   1   1   ·   · ] ──► sub +k₄ ───► r₃ [  1   1   1   1 ]     z² ⊕ z = h splits
  r₃ [  ·   1   1   1   1 ]                  r₄ [  ·   ·   1   1 ]     {+k₅, -k₆} in O(1)!
  r₄ [  ·   ·   ·   1   1 ]                       └──► sub +k₅, -k₆ ──► r₄ drops to deg 2!

  STAGE 3: PinSketch-32 Core (if r ≤ 32)     STAGE 4: 128-Bit VTC Commit Barrier
       Δu₁ ... Δu_r
  S₁  [ █  ...  █ ]  64-step inversion-free  1. Every received coded cell == 0
  ..  [ .. ... .. ]  Berlekamp-Massey +      2. Wrapping 128-bit VTC_128 == 0 (< 2⁻¹²⁶)
  S₆₃ [ █  ...  █ ]  Frobenius roots in O(r²) ──► Emit sorted (A \ B) and (B \ A)
```

- **By-hand `count == 0` `PAIR3` split (`GF(2⁶⁴)` `0x1B`):** If `+0x02` (`cube 0x08, tag +13`) and `-0x03` (`cube 0x0F, tag -7`) collide, `count = 0`, `s₁ = 0x01`, `s₃ = 0x07`, `tag_sum = +6`. Then `h = ((s₃ ⊕ s₁³) / s₁) / s₁² = 0x06`, and Artin–Schreier `z² ⊕ z = 0x06` yields `{0x02, 0x03}` in one `512 B` LUT / `GFNI` lookup; `+13 - 7 = +6` orients `+0x02 ∈ A \ B`, `-0x03 ∈ B \ A`! (`24` cells share **one** `GF(2⁶⁴)` inverse via Montgomery batching.)

### 3.3 `Sync` (`OCSY 1.0`) Walk: Haar `BCH(3)` Tree → `128`-Group `512`-Col `M4RI`

**Plane 1** derives `R = P ⊕ L`, peels any Haar leaf with `m ≤ 3` items via `GF(2⁴⁸)` `BCH(3)` (with a rollback log in case an `m ≥ 4` leaf mimicked a cubic), and closes the last `≤ 12` (`G12`) or `≤ 24` (`G24`) items in the dense `GF(2⁴⁸)` core (`█`) via BM + closed-form quartic + `48`-basis Frobenius splitting.

**Plane 2** then knows sorted `u₀ < ... < u_(d-1)` and regenerates every matrix column on the fly, bucketing by `u >> 41` into `128` L1-cache blocks so it never builds a `100K × 100K` matrix:

```text
  STEP 1: 128 L1-Resident Diagonal Blocks    STEP 2: Local Eliminate (~90% Pivots Solved)
       G₀   G₁      G₁₂₇                          Local Pivots (96 KiB)   Corank C ≤ 6,144
      ┌────┬────┬──┬────┐                        ┌──────────────────────┬───────────────┐
  Loc │: : │ ·  │· │ ·  │ 18 local trees     Loc │ 1 · · · · · · · · ·  │ : · : · · : · │
      │ ·  │: : │· │ ·  │ (disjoint!)            │ · 1 · · · · · · · ·  │ · : · : · · : │
      │ ·  │ ·  │· │: : │ ─── factor ───►        │ · · 1 · · · · · · ·  │ : · · : : · · │
      ├────┼────┼──┼────┤ each group in L1D      ├──────────────────────┼───────────────┤
  Glob│▓ ▓ │▓ ▓ │▓ │▓ ▓ │ ≤ 6,133 GF(2)      Glob│ 0 0 0 0 0 0 0 0 0 0  │ ▓ ▓ ▓ ▓ ▓ ▓ ▓ │
  256 │█ █ │█ █ │█ │█ █ │ 11 GF(256) 0x11B   256 │ 0 0 0 0 0 0 0 0 0 0  │ █ █ █ █ █ █ █ │
      └────┴────┴──┴────┘                        └──────────────────────┴───────┬───────┘
                                                                                ▼
  STEP 3: 512-Col M4RI + 11-Row GF(256)      STEP 4: Back-Sub + Feistel Inv + DualVtc128
      ┌─────────────────────┐
      │ 1 · · ▓ ▓ │ ▓ ▓ ▓ ▓ │ ≤ 12 slabs of  Back-substitute C core cols into the 128
      │ · 1 · ▓ ▓ │ ▓ ▓ ▓ ▓ │ 512 cols via   local groups ──► orient via index (or 1-bit
      ├───────────┼─────────┤ 4/6/8-bit Gray stateless MOD4 col) ──► invert 4R Feistel
      │ 0 0 0 0 0 │ █ █ █ █ │ + 11 0x11B     Π_K⁻¹(u,v) = x ──► DualVtc128 + radix sort.
      └─────────────────────┘
```

Time-multiplexing Ingest, Plane-1 `JTC`, and Plane-2 `M4RI` inside one `64 B`-aligned arena keeps `d = 100,000` decoding under **`16 MiB`** RAM.

### 3.4 `Page` (`4–16 KiB`) Walk: Clean Cancel → `64`-Sub-Block Heal

```text
  Outer Page Sketch S(Primary) - S(Replica):  clean pages ──► 0 B; dirty page_nos peel!

  PATCH_1RTT (1.0 RTT):
    Replica tags : [t₀][t₁][t₂][t₃]...[t₆₃]   (64 × 12-bit tags = 96 B)
    Primary tags : [t₀][XX][t₂][XX]...[t₆₃]   ──► ≤ 28 dirty blocks: send ONLY changed
    64 B blocks + 2t GF(256) 0x11D rows + 16 B SipHash MAC (> 28 dirty sends full page).
    0x11D BM + Chien + Forney heals any 1/4096 tag collision, checked by 128b page digest.

  ONEWAY_0RTT (0.5 RTT):
    Subtract local 2t×64 0x11D syndromes: ΔS = C_2t×64 · (Page_A ⊕ Page_B).
    • 1 ≤ u ≤ t dirty blocks ──► 0x11D BM + Chien + Forney heals in 0.5 RTT!
    • u > t (heavy split)    ──► Outer GF(2⁶⁴) cell STILL peels cleanly (0 stall!)
                                 and marks only that page_no as NEEDS_FULL_FETCH.
```

---

## 4. Regime Cheatsheet & Where to Read the Code

| Workload Shape | Engine & Mode | Wire Cost |
| :--- | :--- | :--- |
| **Tiny diff (`d ≤ 36`), live `add`/`remove`, or `d > 100K`** | `ocelot_stream_*` (`+ PINSKETCH_D32` at `d ≤ 36`) | `640 B` (`d ≤ 32`) or **`~13.3–14.6 B/diff`** (`8 B` keys; `20–21 B`/cell), **`~45.0–46.1 B/diff`** (`32 B` keys; `53 B`/cell) |
| **Minimum-wire snapshot (`36 < d ≤ 100K`, `8/16/32 B`)** | `ocelot_sync_*` (`OCSY 1.0`, optional `ORIENT_MOD4`) | **`~9.2–9.9 B/diff`** (`8 B`), **`~33–35 B/diff`** (`32 B`) |
| **Mutable `(k, v)` records or signed `int32` multisets** | `ocelot_kv_*` (`MAP` `0..512 B` XOR + digest; `MULTISET` `2⁶¹-1`) | `~1.35 · d × (28 + key + val)` B (`0.5 RTT`) |
| **`4 / 8 / 16 KiB` SQLite or B-Tree page files** | `ocelot_page_*` (`PATCH_1RTT` or `ONEWAY_0RTT`) | `238×` smaller than `rsync` on sparse `4 GiB` DB |

| Matrix Stage | Source Files (`include/` & `src/`) |
| :--- | :--- |
| **Public C99 API, plans & wire frames** | `include/ocelot.h`, `include/ocelot/ocelot.hpp` |
| **Skip samplers & `512`-cell L1D radix slabs** | `src/core/ocelot_sampler.hpp`, `src/core/ocelot_slab_builder.cpp`, `src/core/ocelot_wire.cpp` |
| **`Stream` peel, `24`-way `PAIR3` & `PinSketch-32`** | `src/core/ocelot_peel_decoder.cpp`, `src/core/ocelot_gf64.hpp`, `src/core/ocelot_pinsketch.cpp` |
| **`Sync` Feistel, Haar `BCH(3)` & `< 16 MiB` arena** | `src/core/ocelot_sync_prp.cpp`, `src/core/ocelot_sync_wire.cpp`, `src/core/ocelot_sync_plane1.cpp`, `src/core/ocelot_sync_bch.cpp` |
| **`Sync` `128`-group peel, `512`-col `M4RI` & commit** | `src/core/ocelot_sync_plane2.cpp`, `src/core/ocelot_sync_m4ri.cpp`, `src/core/ocelot_sync_commit.cpp` |
| **`KV` Cauchy–Schwarz, `Page` `0x11D` & SIMD leaves** | `src/core/ocelot_kv.cpp`, `src/core/ocelot_page.cpp`, `src/internal/ocelot_kernels.hpp`, `src/kernels/ocelot_v2_kernels_impl.hpp` |

See `math.md`, `math_details.md` (`42` Lean 4 theorems in `proofs/ocelot_bounds/README.md`), and `code_math.md` for full derivations.
