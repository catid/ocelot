# 6. How do we recover the bytes behind a locator?

[Locators and trees](05-rateless-sync-haar-bch3.md) · [Chapter index](../../math_details.md) · [Next · Maps, counts and pages](07-kv-multiset-and-page-delta-sync.md)

The [worked example](../../codec_details.md#how-does-one-way-sync-work) leaves three locators. Each has a two-byte payload and an unknown direction. Can the receiver solve all three questions with the same equations?

The first three weighted rows give two payload bytes and a direction byte each, shown in hex after cancellation. The middle three columns give the coefficients for each key. At solve time B knows only the locators.

| # | `02` | `03` | `05` | Data | Sign |
| ---: | --- | --- | --- | --- | --- |
| 1 | `7e` | `dc` | `0a` | `8d b2` | `dc` |
| 2 | `a1` | `c1` | `3f` | `32 52` | `c1` |
| 3 | `6e` | `39` | `22` | `fb c6` | `39` |

This matrix has rank three over GF(256) with modulus `0x11b`. Row reduction gives `81 a2`, `01 a5` and `08 ab`.

You can check the first byte of row 1 by multiplying the three coefficients by `81`, `01` and `08` respectively. The products are `01`, `dc` and `50`, whose XOR is `8d`.

The direction column is exactly the coefficient column for `03`. Its solution is `0, 1, 0`. Only `03` belongs to B alone.

The direction bytes in the table are computed **at B** from the [count bits](#how-can-one-bit-replace-a-membership-lookup) and both sketches. For instance, the [first frame](../../code_math.md#how-can-i-recognize-the-first-frame) carries `2a` for row 1. The direction equation uses `dc`.

## Where do the coefficients come from?

The locator determines all its coefficients. Both sides zero-pad its six little-endian bytes to 16 and apply three AES round transformations with the session's coordinate keys. A second three-round computation with separate keys supplies the dense coefficients.

| Field of the coordinate word | Meaning for locator `0xabd6b67b570d` |
| --- | --- |
| Bits 0–6 | Group 35 of 128, numbered from 0 |
| Bits 7–16 | Bucket 853 of table 0 |
| Bits 17–26 | Bucket 389 of table 1 |
| Bits 27–36 | Bucket 96 of table 2 |

The coordinate word here is `0x1f4e1c83030baaa3`. Each table has 1,024 buckets. The grouping depends on the coordinate hash, so a partition used to discover locators need not also concentrate their payloads.

For dense row $`j`$, numbered 1 through 11, take output byte $`j-1`$ of the second computation. Replace zero with $`j`$. Multiply each payload byte by that coefficient in the field

```math
\mathbb F_{256}=\mathbb F_2[T]/(T^8+T^4+T^3+T+1).
```

XOR the products to form a row. The same coefficient multiplies every byte of one payload. This lets the solver process all $`P=K-6`$ byte positions together.

[`sync_locator_hashes_one`](../../src/kernels/ocelot_sync_aes_impl.hpp) · [Table expansion](../../src/core/ocelot_sync_ingest.cpp)

## Why mix local and global rows?

Eleven dense equations can separate only a small number of unknowns. A dense binary matrix for 100,000 unknowns and as many equations would take 1.25 GB even at one bit per entry. Instead, the sender follows its 11 weighted rows with **binary** rows of two kinds.

| Rows | Support | Purpose |
| --- | --- | --- |
| Local | One group, 18 trees up to depth 8 | Eliminate most unknowns within each group |
| Global | All groups, nine trees up to depth 10 | Use spare rank across groups of unequal sizes |

A local tree assigns a locator to a single leaf. A global tree gives it three leaf visits.

If two hits land in the same region their payloads cancel there. Keep the **integer multiplicity** for the modulo-four counts.

As in [locator recovery](05-rateless-sync-haar-bch3.md), the sender can give the left child after its parent. B XORs the left row into the parent row, turning the latter into the right child. Within each tree this leaves a frontier of disjoint regions and preserves exactly the same equations.

<details>
<summary>How do buckets map to the 27 trees?</summary>

Each of the three tables contributes six local and three global trees. Encode a bucket address as `(group << 18) | (table << 15) | bucket`. The disjoint fields keep the inputs distinct before mixing.

[`sync_p2_loc_word`](../../src/internal/ocelot_sync_prp.hpp) mixes this number with the local domain constant. For subtree $`j=0,\ldots,5`$, bits $`7j`$ through $`7j+6`$ give the high seven leaf bits and bit $`42+j`$ gives the low bit.

`sync_p2_glob_triple` mixes the address separately for each of three domains. Ten-bit fields starting at positions 0, 10 and 20 select leaves in the table's three global trees.

Thus each tree gets one hit from **each domain**. A shallower partition uses the high bits of the leaf.

</details>

### Which rows arrive first?

Number binary rows $`b=1,2,\ldots`$ so that the wire payload row is $`11+b`$. After $`b`$ binary rows the number of global rows is

```math
G(b)=\min\bigl(b,6133,\max(2048,\lceil32\sqrt b\rceil)\bigr).
```

The implementation takes an integer square root of $`1024b`$ and rounds up if needed. A new row is global precisely when $`G`$ increases.

| Binary row | Information added |
| --- | --- |
| 1 | XOR of every payload once |
| 2–2,048 | Global left children in rotation across nine trees |
| 2,049–2,175 | Group roots 0 through 126 |
| 2,176 onward | Local left children interleaved with further global rows |

At 2,175, XOR the 127 group roots out of row 1 to obtain group 127. The global solver then drops row 1. Synthesizing the last root rearranges an equation and adds no rank.

<details>
<summary>How can I reproduce a row address without enumerating the prefix?</summary>

Global ordinal $`k`$ first appears at $`b=k`$ through 2,048. Thereafter its first row is $`1+\lfloor(k-1)^2/1024\rfloor`$.

For $`k\ge2`$, let $`i=k-2`$. Use global tree $`i\bmod9`$ and the left child of parent $`1+\lfloor i/9\rfloor`$.

For a local row let $`l=b-G(b)`$. Ordinals 1 through 127 are roots.

For $`l\ge128`$ let $`u=l-128`$ and $`j=\lfloor u/128\rfloor`$. Use group $`u\bmod128`$, local tree $`j\bmod18`$ and the left child of parent $`1+\lfloor j/18\rfloor`$.

[Row descriptors](../../src/internal/ocelot_sync_plane2.hpp) · [Integer budget](../../src/internal/ocelot_sync_arena.hpp)

</details>

## How much work remains after each group solves?

Suppose a group has three payloads and knows $`v_1\oplus v_2=a`$ and $`v_2\oplus v_3=b`$. Set $`v_2=z`$, giving $`v_1=a\oplus z`$ and $`v_3=b\oplus z`$. From now on the global solver needs only one unknown from that group.

In general, group $`g`$ with $`n_g`$ items and local rank $`r_g`$ leaves $`c_g=n_g-r_g`$ free variables. Binary elimination expresses every payload as

```math
v_i=v_{i,0}\oplus
\bigoplus_{j=1}^{c_g} A_{ij}z_{g,j},
\qquad A_{ij}\in\{0,1\}.
```

Substitute these expressions into the global rows. The resulting matrix has $`\sum_g c_g`$ columns. [Four Russians elimination](../../simd_details.md) reuses XORs of pivot rows to reduce the matrix.

If $`u`$ variables remain, at least $`u`$ dense rows are needed. Substitute the binary solution into the received dense rows and solve the resulting field system.

It needs full column rank, and every surplus equation must agree. If two columns in the binary matrix were identical, distinct weights can still separate them here.

**Limits matter.** A group can hold at most 1,024 locators. Local elimination can carry at most 256 free variables per group, with shared extra storage above 128.

The global matrix is provisioned in blocks of 512 columns up to 6,144. At most 11 variables can pass to dense completion.

More rows can reduce a rank deficit. [The poll logic](../../src/core/ocelot_sync_api.cpp) uses that deficit to skip attempts that cannot yet succeed.

A hard size limit can return `OCELOT_CAPACITY`. A terminal shortfall can return `OCELOT_EXHAUSTED` even with valid frames.

[Local and dense elimination](../../src/core/ocelot_sync_plane2.cpp) · [Global substitution](../../src/core/ocelot_sync_m4ri.cpp)

## How can one bit replace a membership lookup?

With `OCELOT_ORIENT_MEMBER_INDEX`, B looks up the recovered full key in an owned index or a borrowed sorted array. A hit means local-only. With `OCELOT_ORIENT_MOD4`, B can use `OCELOT_STORAGE_NONE` and solve a direction bit alongside the payload.

In a particular row, count shared contributions $`c`$, A-only contributions $`r`$ and B-only contributions $`l`$. Count repeats with multiplicity. A knows $`a=c+r`$, B knows $`b=c+l`$, and the recovered locators give $`n=r+l`$.

```math
\begin{aligned}
a\bmod 2&=(b+n)\bmod 2,\\
n-a+b&=2l.
\end{aligned}
```

A sends only $`h=\lfloor a/2\rfloor\bmod2`$. With $`b_4=b\bmod4`$, B reconstructs

```math
\begin{aligned}
a_4 &= 2h+((b_4+n)\bmod 2),\\
l\bmod2 &= \frac{(n-a_4+b_4)\bmod4}{2}.
\end{aligned}
```

The numerator is either 0 or 2. For a row with three shared visits, two A-only and one B-only, $`a=5,b=4,n=3`$. The transmitted bit is 0, so B gets $`a_4=1`$ and $`(3-1+0)/2=1`$.

This is a binary equation for the unknown directions. The coefficient of each direction is the parity of its multiplicity, exactly the payload's XOR coefficient. Compute the bit for each raw support **before** combining equations.

<details>
<summary>Why does a weighted row cost one extra byte?</summary>

For each bit of the field coefficient, consider only items whose coefficient has that bit set. A sends eight high count bits and B derives eight parities. Pack the answers into one byte.

Take bit 2 of row 1, numbering bits from zero. The shared key `01` has coefficient `a1`. Of `a1`, `7e`, `dc` and `0a`, only `7e` and `dc` have bit 2 set.

This gives one hit on each side and two differences. A sends zero for this bit in `2a`. B computes `(2 − 1 + 1) / 2 = 1`, which sets bit 2 in `dc`.

Multiplying by a direction bit either keeps every bit of a coefficient or clears them all. The packed byte is therefore the field sum of coefficient times direction. The dense solver can treat it as one more byte of payload, checking that the solved directions are binary.

[Integer calculation](../../src/internal/ocelot_sync_plane2.hpp) · [Lean identities](../../proofs/ocelot_bounds/OcelotBounds/SyncMod4Orient.lean)

</details>

## When can the application trust the result?

[`sync_verify_commit`](../../src/core/ocelot_sync_commit.cpp) inverts the shuffle and classifies the full keys. Let $`\widehat R`$ be the proposed A-only keys and $`\widehat L`$ the proposed B-only keys.

For each of two lanes, B compares the proposed signed sum to A's original sum minus B's. Each lane wraps independently modulo $`2^{64}`$.

```math
\begin{aligned}
H_i(S)&=\sum_{x\in S} h_i(x),\quad i=0,1,\\
H_i(\widehat R)-H_i(\widehat L)&\equiv H_i(A)-H_i(B).
\end{aligned}
```

Each hash word is forced odd. An odd total coefficient discrepancy fails by parity.

For a **fixed**, even-parity discrepancy containing an odd coefficient, independent uniform odd hashes give at most $`2^{-63}`$ per lane and $`2^{-126}`$ jointly. Conditioning on the other hashes leaves at most one valid odd word in each lane.

This model excludes discrepancies chosen using those hashes. Reversing a sign can give a coefficient of two, so the same bound cannot be applied blindly to all direction errors. Use `DualVtc128` for consistency and authenticate the transport separately.

The decoder partitions the result, sorts each side by unsigned bytes and rejects duplicates on that side. Only `OCELOT_PROGRESS_VERIFIED` makes the two lists available. A rejected candidate can trigger more decoding while input remains, or a terminal error such as `OCELOT_CORRUPT`.

## What fits in 16 MiB?

At `max_diff = 100000` and eight workers, [`ocelot_sync_plan`](../../src/core/ocelot_sync_api.cpp) gives these **decoder** sizes, including 1,835,008 bytes of extra worker scratch.

| Key | Borrowed sorted array | `MOD4` without an index |
| --- | ---: | ---: |
| 8 B | 13,019,200 B | 13,119,872 B |
| 16 B | 13,824,384 B | 13,925,056 B |
| 32 B | 16,312,256 B | 16,515,776 B |

The scope excludes caller data, frame and copy-out buffers, thread stacks and the optional owned index. The planner includes the index in its workspace result when requested. More than eight workers can exceed 16 MiB.

<details>
<summary>How does the decoder reuse memory?</summary>

The workspace holds a 64 KiB header, a 64-byte-rounded log of 19 bytes per split, a shared region, 256 KiB for worker zero and any owned index. Each extra decoder worker needs another 256 KiB. The encoder uses 128 KiB per worker.

The shared region is the larger of two sizes.

- During ingestion, reserve the larger of 2 MiB and the aligned row table, then add $`393216(P+s)`$ bytes for buckets and 49,152 bytes for the dirty bitmap. Here $`s=1`$ for `MOD4` and 0 otherwise.
- During decoding, reserve the aligned row table, locator array and the larger of the peeling journal and the payload solver. The decoder can replay the split log to rebuild the locator state after using that space for payloads.

For 32-byte keys with `MOD4`, the row table rounds up to 2,717,632 bytes. The ingestion region is `2,717,632 + 393,216 × 27 + 49,152 = 13,383,616` bytes.

The split log rounds up to 969,472 bytes. Including the header and all eight workers yields 16,515,776 bytes.

</details>
