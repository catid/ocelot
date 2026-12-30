# How Ocelot finds the differences

[Architecture](#architecture-and-core-innovations) · [Cells](#what-does-one-cell-tell-us) · [Skips](#which-cells-does-a-key-visit) · [Pairs](#how-can-one-cell-reveal-two-keys) · [PinSketch](#what-if-the-whole-difference-is-small) · [Snapshots](#how-does-one-way-sync-work) · [Values](#what-if-a-key-stays-and-its-value-changes) · [Pages](#what-if-only-one-byte-of-a-page-changes)

## Architecture and core innovations

Ocelot reconciles sets, key-value maps, multisets, and fixed-size B-tree/database pages in one way (`A → B`, or optional `1-RTT` page patch) with wire traffic proportional to the **symmetric difference `d = |A △ B|`** rather than total dataset cardinality `|A ∪ B|`, using caller-supplied arenas (`0` hot-path heap allocations) and homomorphic linear sketches where every shared item cancels identically (`∑_A f(x) − ∑_B f(x) = ∑ D(x)·f(x)` for `D(x) ∈ {+1, −1}`). Four domain-specialized engines share algebraic verification primitives ([ocelot.h](include/ocelot/ocelot.h), [code_math.md](code_math.md)):

| Engine (`ocelot_*`) | Homomorphic Sketch & Field Structure | Algebraic Solver & Crossover | Wire Overhead & Commit Gate | Primary Source |
| --- | --- | --- | --- | --- |
| **Rateless Set Stream (`ocelot_stream_*`)** | Monotone geometric/harmonic **skip-sampled IBLT** (`Q24` Beta `β ∈ {1.20, 1.50, 1.62}` or integer `2/(k+2)` via per-key SplitMix64) + degree-2 **`PAIR3` cells** (`key XOR`, `GF(2⁶⁴)` `0x1B` `cube XOR`, odd `32b` signed tag sum, signed count) + optional `256 B` **`PinSketch`** (`32` odd power sums `S_1, S_3, …, S_63`) | Peels singletons AND **count-`0` / count-`±2` pairs** directly via `z² ⊕ z = 1 ⊕ s₃/s₁³` (`Tr(h) = h₆₃ ⊕ h₆₁ = 0` Artin–Schreier linear map; multi-limb `D = X⊕Y, M = aX⊕bY` extension for `16/32 B` keys); Once residual `d_rem ≤ 32`, `PinSketch` closes in one shot via Berlekamp–Massey + root splitting | `48 B` `OCL1` anchor (+ `256 B` PinSketch) + `20/21/24 B` (`4/8 B` keys) or `36/68 B` (`16/32 B` keys) per cell; commits iff `0` cell residual + `Z / 2¹²⁸Z` VTC sum matches | [ocelot_sampler.hpp](src/core/ocelot_sampler.hpp), [ocelot_peel_decoder.cpp](src/core/ocelot_peel_decoder.cpp), [ocelot_pinsketch.cpp](src/core/ocelot_pinsketch.cpp) |
| **One-Way Snapshot Sync (`ocelot_sync_*`)** | Reversible AES-round Feistel PRP splits `8/16/32 B` keys into a **`6 B` `GF(2⁴⁸)` (`0x2D`) locator** + **`(K − 6) B` payload** (`Plane 1` locator discovery decoupled from `Plane 2` payload/direction linear solve) | **Plane 1:** `G12`/`G24` global `GF(2⁴⁸)` odd moments + dual depth-`15` **implicit-right-child Haar trees** (`R = P ⊕ L` halves wire tree nodes) with `t ≤ 3` `{S₁, S₃, S₅}` BCH leaf peeling & tentative-deduction rollback. **Plane 2:** `11` `GF(2⁵⁶)` (`0x11B`) weighted sums + `128` local XOR groups + M4RI global binary solver + `1b/row` `MOD4` (`n − a + b = 2ℓ`) index-free orientation | Compact `96 B`-framed progressive broadcast; decoupled locator/payload architecture avoids repeating `32 B` keys across multi-cell visits; dual `mod 2⁶⁴` commit sums | [ocelot_sync_prp.cpp](src/core/ocelot_sync_prp.cpp), [ocelot_sync_plane1.cpp](src/core/ocelot_sync_plane1.cpp), [ocelot_sync_plane2.cpp](src/core/ocelot_sync_plane2.cpp), [ocelot_sync_m4ri.cpp](src/core/ocelot_sync_m4ri.cpp) |
| **KV Map & Multiset (`ocelot_kv_*`)** | Skip-sampled cells routed solely by **key** and weighted by invertible **Horner value weights** `w = c ⊕ a·v` (`a ≠ 0`), storing `(S₀, S₁, S₂) = (w, w·k, w·k²)` over `GF(2⁶⁴)` for maps or modulo Mersenne prime **`2⁶¹ − 1`** for signed `±(2³¹−1)` multisets (plus inline tail XOR / `16 B` overflow digest) | Same-key value mutations (`A: k→v_A`, `B: k→v_B`) yield count `0` in ordinary IBLTs, stalling peeling; value-weighted moments preserve `S₀ = a·(v_A ⊕ v_B) ≠ 0`, isolating `k = S₁ / S₀` with rank-1 Cauchy–Schwarz guard `S₁² = S₀·S₂` (`INSERT` / `MUTATE` / `DELETE`, or exact multiplicity `Δm mod (2⁶¹−1)`) | Zero extra locator fields for `≤ 8 B` inline values; oversized values peel `(length, 16 B digest)` without blocking sibling keys; `mod 2¹²⁸` VTC commit | [ocelot_kv.cpp](src/core/ocelot_kv.cpp) |
| **Sub-Block Page Sync (`ocelot_page_*`)** | Outer KV sketch keyed by page ID whose value summarizes **`64` equal sub-blocks** (`64/128/256 B` for `4/8/16 KiB` pages): either `2t` `GF(2⁸)` (`0x11D`) Vandermonde syndrome rows (`ONEWAY_0RTT`, default `t = 4`) or `64 × 12b` sub-block tags (`PATCH_1RTT`) | **Peel-before-repair decoupling:** outer sketch peels the page summary *before* byte reconstruction, so heavily rewritten pages (`> t` sub-blocks in `0-RTT` or `> 28` tag mismatches in `1-RTT`) return `NEEDS_FULL_FETCH` without stalling light `≤ t`-sub-block algebraic Berlekamp–Massey/Forney page patches | Fixes `1–4` mutated sub-blocks of a `4–16 KiB` page in a few hundred bytes (`0-RTT` or `1-RTT`) with per-page digest + `mod 2¹²⁸` sketch verification | [ocelot_page.cpp](src/core/ocelot_page.cpp) |

- **Why `PAIR3` + geometric skip-sampling eliminate classical IBLT cliffs.** Standard fixed-degree IBLTs require knowing `d` in advance (under-sizing causes a peeling core collapse; over-sizing wastes bandwidth) and fail whenever an addition and a deletion collide in one cell (`count = 0`). Ocelot's monotone `Q24` skip-sampler sweeps expected cell density `d · p_c` across orders of magnitude in `O(hits)` time without testing skipped cells, while `PAIR3` turns every degree-2 cell—including `count = 0` (`+x − y`) and `count = ±2`—into a closed-form quadratic over `GF(2⁶⁴)` solved in `O(1)` via a precomputed `64 × 64` binary Artin–Schreier matrix, using odd `32`-bit additive tag sums to orient `(+x, −y)` vs `(−x, +y)` even without a local membership index.

*The sections below walk through the same mechanics step by step on small numerical examples; skip them if the summary above is already clear.*

---

## What does one cell tell us?

Suppose A has the keys **1, 2, 5** and B has **1, 3** (the [Quick Start](README.md#quick-start) inputs). Write each eight-byte key in little-endian order and do the arithmetic in hexadecimal—for example, `05` means `05 00 00 00 00 00 00 00`.

A **cell** is a bucket that keeps running totals. Every key visits cell 0. With this session's settings, only `01` and `05` among our keys visit cell 1.

Start by counting the keys in a cell and XORing them together. B subtracts its count from A's and combines the two byte strings with XOR. Each shared key appears twice and cancels.

| Cell | A | B | A − B | XOR |
| --- | --- | --- | ---: | --- |
| 0 | `01 02 05` | `01 03` | +1 | `06 ⊕ 02 = 04` |
| 1 | `01 05` | `01` | +1 | `04 ⊕ 01 = 05` |

Both counts say +1. Does that mean the answer is `04` and `05`?

**A signed count measures the difference in populations.** Two additions and one removal also give +1.

Ocelot keeps a third total, the XOR of the **cubes** of the keys. A single remaining key must reproduce both totals. Here are all the cubes we'll need.

| Key | `01` | `02` | `03` | `04` | `05` |
| --- | --- | --- | --- | --- | --- |
| Cube | `01` | `08` | `0f` | `40` | `55` |

In cell 0 the cubes leave `08 ⊕ 0f ⊕ 55 = 52`. The cube of `04` is `40`, so that guess fails.

In cell 1 the cubes leave `55`, exactly the cube of `05`. Its tag, direction and cell address check out too.

**Peel `05`.** Once B knows a key, it can replay every visit that key made and undo its contribution. Cell 1 empties. In cell 0 we now have

```text
count     +1 − 1  =  0
key XOR   04 ⊕ 05 = 01
cube XOR  52 ⊕ 55 = 07
```

A zero count with a nonzero XOR is useful. Try `02` and `03`, which give `02 ⊕ 03 = 01` and `08 ⊕ 0f = 07`. The [pair calculation](#how-can-one-cell-reveal-two-keys) below explains how to find them without guessing.

B already has `03`. It should add `02` and `05` and remove `03`. Ocelot checks that the proposed changes explain the received cells and the sender's checksum before returning those two lists.

<details>
<summary>How can a cube end in 0f?</summary>

Use the bits as coefficients of a polynomial. `03` stands for `T + 1`. Addition is XOR, so two copies of `T` cancel.

Squaring gives `T² + 1` or `05`. Multiply by `T + 1` again and you get `T³ + T² + T + 1` or `0f`.

This arithmetic is called `GF(2⁶⁴)`. When a term reaches degree 64, replace `T⁶⁴` with `T⁴ + T³ + T + 1`, the bits of `0x1b`. The tiny keys here never need that reduction.

</details>

<details>
<summary>See the actual 90 bytes sent by A</summary>

Use `ocelot_stream_*`, eight-byte keys, `max_keys = max_diff = 8`, `max_cells = 16` and a session ID of `01` followed by 15 zero bytes. Leave other options zero and emit two cells starting at 0. These are test settings.

```text
48-byte anchor
4f 43 4c 31 01 00 01 04 00 00 00 00 02 00 00 00
01 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
c8 ac 13 8d b7 fa f0 ad 86 9c f8 83 77 11 2e 12

key XOR                  cube XOR                 tag sum      count
06 00 00 00 00 00 00 00  5c 00 00 00 00 00 00 00  1f 58 7f 3c  03
04 00 00 00 00 00 00 00  54 00 00 00 00 00 00 00  b2 c9 5b 3e  02
```

These are A's totals, before B removes its own contributions. Sending just cell 0 costs 69 bytes and leaves B waiting here. Sending cell 1 separately then costs another 41 bytes because a continuation has its own 20-byte header.

For three tiny keys, simply sending A's list costs only 24 bytes. Sketches make sense when the two lists are large and mostly agree.

</details>

## Which cells does a key visit?

This is an **invertible Bloom lookup table** (IBLT). One key contributes to several cells, so solving an easy cell can unlock a harder one. You can picture a column for each key, with a 1 wherever it contributes.

| Cell | `01` | `02` | `03` | `05` | A − B |
| ---: | :---: | :---: | :---: | :---: | --- |
| 0 | 1 | 1 | 1 | 1 | `+02 −03 +05` |
| 1 | 1 | · | · | 1 | `+05` |
| 2 | · | · | 1 | 1 | `−03 +05` |
| 3 | 1 | · | 1 | · | `−03` |
| 4 | 1 | 1 | · | 1 | `+02 +05` |

The sender built all five rows but only sent the first two. Both sides can generate any column from the key and session settings. There's no need to transmit the matrix.

### Why skip cells?

If every row included every key, we'd keep sending cell 0. If a row sampled one key in a million, it would usually miss all three differences. Ocelot starts dense and makes later cells progressively sparser.

A **skip sampler** jumps to the next 1 in a column. A session-keyed hash gives each key a starting state and an odd increment for SplitMix64, which supplies one integer per jump. For `02` above, the first visits are `0 → 4 → 9`.

| Schedule | How the peers reproduce the jumps |
| --- | --- |
| `OCELOT_SCHED_AUTO` | Fixed-point tables for β = 1.50, the default |
| `OCELOT_SCHED_BETA_120` | Longer skips on average, an option for large gaps |
| `OCELOT_SCHED_BETA_162` | A steeper profile with a different starting offset |
| `OCELOT_SCHED_HARMONIC` | Integer division and a square root for the rule `2/(k + 2)` |

A later cell with just one or two differences can restart peeling. The sender can send more of the prepared table until the receiver succeeds or the table runs out.

That's the sense in which the stream is **rateless**. Applications still provision a finite cell count and a limit on output keys.

Adding or removing one key replays only its column, so the cost depends on how many cells it visits. The other keys can stay in place. Keep the snapshot fixed while emitting frames for a reconciliation.

[Derive the jumps](docs/math/01-skip-samplers-and-radix-slab.md) · [Sampler source](src/core/ocelot_sampler.hpp)

## How can one cell reveal two keys?

The `3` in `PAIR3` refers to the cube. A square wouldn't help, since `(a ⊕ b)² = a² ⊕ b²`. With cubes, the cross terms tell us something new about the pair.

Call the key XOR `s` and the cube XOR `t`. When `s` is nonzero, scale both keys by dividing by `s`. Their XOR becomes 1, so the scaled pair has the form `z` and `z ⊕ 1`.

```text
t / s³ = z³ ⊕ (z ⊕ 1)³ = z² ⊕ z ⊕ 1
z² ⊕ z = 1 ⊕ t / s³
```

In our cell `s = 01` and `t = 07`. The right side is `06`. Both `02² ⊕ 02 = 04 ⊕ 02` and `03² ⊕ 03 = 05 ⊕ 03` give `06`.

Squaring and XOR are linear in the bits, so a fixed binary matrix can solve this **Artin–Schreier equation**. When a solution exists, flipping its low bit gives the only other one. Multiply both results by `s` to get the unordered keys.

### Which key belongs on which side?

The example receiver kept a local membership index. Without one, it can often tell from the cell's **tag sum**.

Every key has an odd tag. Add tags for A and subtract them for B, wrapping at the chosen width.

| In the example | 32-bit value |
| --- | --- |
| Tag of `02` | `fe238e6d` |
| Tag of `03` | `51460791` |
| `+02 −03` | `acdd86dc` |
| `+03 −02` | `53227924` |

If both directions give the same sum, a receiver without an index leaves the pair for another cell. A crowded cell can also imitate a pair. The decoder checks each reconstructed key's full path back to the cell and keeps proposed answers private until verification.

<details>
<summary>How do 16- and 32-byte keys fit a 64-bit calculation?</summary>

Split a key into eight-byte words and XOR a hash of the upper words into the first word. This reversible mixing helps when many keys share a prefix. Split the two mixed first words `a` and `b` as above.

For each pair of upper words `X` and `Y`, the cell holds `D = X ⊕ Y` and `M = a·X ⊕ b·Y`. XOR `b·D` into `M` to cancel `Y`.

Divide by `a ⊕ b` to recover `X`, then `Y = D ⊕ X`. Undo the mixing to get the raw keys.

Distinct wide keys can still have equal mixed first words. Then `a ⊕ b = 0` and this cell can't separate them. Another cell may isolate one of them.

</details>

[Pair equations and trace test](docs/math/02-gf64-pair3-and-artin-schreier.md) · [Field arithmetic](src/core/ocelot_gf64.hpp)

## What if the whole difference is small?

For four- or eight-byte keys the sender can put a **PinSketch** in the anchor. It spends 256 bytes on the XORs of powers 1, 3, 5, …, 63 of *all* keys. With 16 default cells the frame costs `48 + 256 + 16 × 21 = 640` bytes.

After cancellation the receiver can get every even power sum through 64 by squaring a smaller one. That's enough information to identify up to **32 distinct nonzero differences**. Peeling also updates the sums, so the same sketch can finish a larger problem once enough keys have come out.

<details>
<summary>How do 64 sums turn into keys?</summary>

With roots `02` and `03`, the polynomial `(X ⊕ 02)·(X ⊕ 03)` expands to `X² ⊕ X ⊕ 06`. Both roots obey `x² = x ⊕ 06`.

Multiply by `x` and XOR over the two roots. Now `S₃ = S₂ ⊕ 06·S₁ = 01 ⊕ 06 = 07`.

Berlekamp–Massey finds a short recurrence that works at every higher power. Reversing its coefficients gives a polynomial whose roots are the keys. Ocelot splits it into factors, then checks the proposed roots against the transmitted sums.

</details>

Zero contributes nothing to any positive power, so the decoder checks for it separately. A tracked receiver can look up each key to determine its sign. Without an index the decoder has a bounded search for signs and can need more cells even when the roots fit.

[PinSketch, peeling and verification](docs/math/03-pinsketch-peeling-and-vtc.md) · [Root solver](src/core/ocelot_pinsketch.cpp)

## How does one-way sync work?

Imagine A is broadcasting a snapshot. B can listen until it has enough information, but A can't ask which cells would help. The `ocelot_sync_*` encoder sends an ordered stream that alternates between two questions.

1. **Which short names differ?** Find a six-byte *locator* for each difference.
2. **What were the full keys?** Solve for the remaining bytes and decide which side each key came from.

Both peers apply the same reversible shuffle to each key. A shared key cancels in both parts. For the same sets as before, here are the bytes after shuffling in a [small public test session](code_math.md#one-way-set-sync).

| Key | Locator bytes | Rest | At B |
| --- | --- | --- | --- |
| `01` | `32 01 0b d1 b3 03` | `f0 cc` | Cancels |
| `02` | `0d 57 7b b6 d6 ab` | `81 a2` | Add |
| `03` | `85 53 4a 17 be 32` | `01 a5` | Remove |
| `05` | `e5 17 58 c4 16 8c` | `08 ab` | Add |

The sender never needs to know which three keys survive. It summarizes **all** its keys. B subtracts its own summaries, recovers the three shuffled strings and reverses the shuffle.

### How can B find just three names?

The stream starts with a short list of odd power sums, like PinSketch, this time over GF(2⁴⁸). The default **Gold G12** sends 12 sums and G24 sends 24. A parity bit tells B whether to include a zero locator.

This example finishes in the first 96-byte frame, even before all 12 sums arrive. For a larger difference, A keeps sending finer partitions of the same keys.

### Why does a tree need only one child on the wire?

Read the locator as a little-endian number. Its **highest** bit is the high bit of the last locator byte above. Of our three surviving locators, one ends in `32` and two end in `ab` or `8c`.

```text
                  parent {02, 03, 05}
                   /               \
       high bit 0 /                 \ high bit 1
             left {03}             right {02, 05}
```

For any XOR total, **right = parent ⊕ left**. If A sends the left total, B gets the right one for free. Ocelot repeats this **Haar split** in two trees with different ways of ordering the same names.

Each small region has a parity, a check and three sums of powers 1, 3 and 5. A BCH decoder can recover up to three distinct locators from them. Once it finds a name in one tree it peels that name from both trees and the remaining power sums.

A crowded region can imitate a small one. Ocelot records these deductions so it can undo them when a later split disagrees. The final check still uses the **original full keys**.

### Where did the other bytes go?

The three surviving payloads give `81 a2 ⊕ 01 a5 ⊕ 08 ab = 88 ac`. That's one equation for three unknowns. If two more equations reveal the first and last payloads, one XOR recovers the middle one.

A generates the coefficients from the locators alone. Once B knows the locators it knows the coefficients too. The same equations work for two payload bytes on an eight-byte key and for 26 bytes on a 32-byte key.

| Kind of equation | What it buys |
| --- | --- |
| Within one of 128 groups | Solve many small systems independently |
| Across groups | Share spare equations when one group is busier than another |
| Eleven weighted sums over GF(256) | Help separate unknowns that always appeared together in the XOR rows |

The weighted sums come **first** on the wire. For a small difference B can often finish using just those. If there aren't enough independent equations, B needs more of the stream.

<details>
<summary>How can B tell which side a key belongs to without keeping an index?</summary>

If B kept a local index or a sorted list, it just looks up the recovered key. The `MOD4` option sends extra information so B can discard its input keys after ingesting them.

Take a row containing all four original keys. A counted 3, B counted 2, and B now knows there are 3 differences in the row.

A sends the high bit of its count modulo four, here 1. B gets the low bit from the parity of `2 + 3`, also 1.

Subtract A's count from the number of differences, then add B's count. Here `3 − 3 + 2 = 2`. Each B-only key contributes twice, while each A-only or shared key contributes zero.

Divide by two to get the parity of the number of B-only keys. That gives another equation with exactly the same coefficients as the payload XOR.

The cost is one extra bit per binary row and one extra byte per weighted row. B still has to ingest its input once.

</details>

Two different keys can share a six-byte locator. More rows in that session can't separate their names. A new session changes the shuffle.

The API also has finite limits on rows, tree depth and group size, so plan a fallback if the receiver can't verify a result.

[Locator derivation](docs/math/05-rateless-sync-haar-bch3.md) · [Payload and direction equations](docs/math/06-grouped-payload-and-orientation.md) · [Frame layout](code_math.md#one-way-set-sync)

## What if a key stays and its value changes?

A stores `02 → 05` and B stores `02 → 04`. Both have exactly one copy of the same key. Yet B needs to change a byte.

The key determines the path, so both records visit the same cells. The value helps determine each record's **weight**.

Write `w` for the XOR of the two weights. For a four- or eight-byte key `k` the three totals left after cancellation are

```text
S₀ = w       S₁ = w·k       S₂ = w·k²
```

When `S₀` is nonzero, B can recover `k = S₁ / S₀`. The identity `S₁² = S₀·S₂` gives a quick test for a single key.

Two distinct short keys with nonzero weights fail that test. More complicated mixtures still need checking.

### How can a cell carry a value without a separate value field?

For a fixed one-byte value `v`, Ocelot makes the weight `c ⊕ a·v`, using two numbers derived from the key and session, with `a` nonzero. XOR A's weight with B's and `c` disappears.

```text
w      = a·05 ⊕ a·04 = a·01
w / a  = 01
04 ⊕ 01 = 05
```

One cell plus the anchor costs **76 bytes** for this example. B learns the key and new byte. The [actual three sums](docs/math/07-kv-multiset-and-page-delta-sync.md) show the same calculation with full-width numbers.

For longer values the cell carries the XOR of the bytes **after the first eight**. The weight includes those bytes too. Once B knows the tail it can undo its contribution and recover the missing first word by division.

| Residual count | What B can recover from a single-key cell |
| ---: | --- |
| +1 | `INSERT` with A's value |
| 0 | `MUTATE` using B's copy to recover A's value |
| −1 | `DELETE` after checking B's record |

Fixed values can occupy 0–512 bytes. Variable values default to 64 inline bytes.

If A's value is too long for the chosen width, Ocelot peels its length and a 16-byte digest. The application fetches the value separately. Other records can still finish.

### What if the same key occurs five times on A and three times on B?

B should add **two** copies. XOR would cancel both. In multiset mode the same idea works with ordinary addition and multiplication modulo the prime `2⁶¹ − 1`.

The weight sum is now `2·w`, so dividing it by the known weight gives 2. Reverse the two peers and the result is `−2`. Each nonzero input and returned change must be between −2,147,483,647 and +2,147,483,647.

[Map and multiset equations](docs/math/07-kv-multiset-and-page-delta-sync.md) · [Cell sizes](code_math.md#maps-and-counts) · [Implementation](src/core/ocelot_kv.cpp)

## What if only one byte of a page changes?

Page 7 contains 4,096 zero bytes except at offset 65. B has `04` there and A has `05`. A full replacement would send 4,096 bytes to fix one bit.

Ocelot divides each page into **64 equal sub-blocks**. Here each has 64 bytes, so the change is in sub-block 1 at offset 1. For 8 and 16 KiB pages, each sub-block holds 128 and 256 bytes respectively.

### Can B find the changed position without sending a request?

Give each sub-block a distinct nonzero byte label, starting with `01, 02, 04, 08`. Form two weighted XOR rows, one using the labels and one using their squares. Each row is as long as a sub-block.

Subtract B's rows from A's. Only offset 1 has a nonzero difference. Call the unknown label `x` and the unknown byte change `e`.

```text
first row    x · e = 0a ⊕ 08 = 02
second row  x² · e = 14 ⊕ 10 = 04
```

Dividing the second result by the first in GF(256) gives `x = 02`, the label of sub-block 1. Divide the first by `x` and get `e = 01`. B patches `04 ⊕ 01 = 05` and checks the page digest.

This is `ONEWAY_0RTT` with correction limit `t = 1`. In general `2t` rows identify and repair up to `t` changed sub-blocks. The default is four.

Page repair uses polynomial `0x11d` for byte arithmetic. The weighted rows for snapshot keys use `0x11b`.

### When is it worth sending a request?

In `PATCH_1RTT`, B sends a sketch containing 12-bit tags for the sub-blocks. A identifies mismatches, sends their new bytes and adds repair rows for changes hidden by equal tags. More than 28 mismatching tags trigger a full page in the reply.

Here is the cost for page 7 with one changed byte, one sketch cell, and all headers and integrity tags included.

| Choice | B → A | A → B | What pays for the repair? |
| --- | ---: | ---: | --- |
| Tagged patch, `t = 1` | 188 B | 272 B | One raw sub-block and two repair rows |
| Digest-only patch, `t = 1` | 92 B | 200 B | Two repair rows, no sub-block tags |
| One-way, `t = 1` | — | 220 B | Two rows in the sketch itself |
| One-way, `t = 4` | — | 604 B | Eight rows in the sketch itself |

These are example frames. Many changed pages may require many more cells. The digest-only request is shorter, but its repair rows must handle **all** changed sub-blocks of a mutation.

### Does one heavily rewritten page hold up the others?

The outer sketch treats the page number as a key and its digest plus tags or repair rows as a value. Once it isolates a changed page it can peel the **summary** before anyone reconstructs the bytes.

A one-way receiver can therefore report `NEEDS_FULL_FETCH` for a heavily rewritten page while returning verified repairs for other pages. The application still needs to fetch the missing pages and apply all changes to the right snapshot.

[See the page equations](docs/math/07-kv-multiset-and-page-delta-sync.md#how-can-a-page-be-peeled-before-it-is-repaired) · [Count patch bytes](code_math.md#pages) · [Implementation](src/core/ocelot_page.cpp)

## What should I read next?

- [Usage](docs/USAGE.md) shows how to plan memory, send frames and handle retries.
- [The math overview](math.md) connects these examples to the [full derivations](math_details.md).
- [The SIMD guide](simd_details.md) follows the same operations through the optimized kernels.
- [The wire reference](code_math.md) gives offsets, cell widths and source links.
