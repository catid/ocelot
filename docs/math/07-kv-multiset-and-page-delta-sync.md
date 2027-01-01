# 7. What if keys have values, counts or pages?

[Payload recovery](06-grouped-payload-and-orientation.md) · [Chapter index](../../math_details.md) · [Wire layouts](../../code_math.md) · [C examples](../USAGE.md)

In the [map example](../../codec_details.md#what-if-a-key-stays-and-its-value-changes), key `02` changes from `04` at B to `05` at A. The key and the record count both cancel. Here is what remains in cell 0 of the actual sketch.

| Field | Value in hexadecimal |
| --- | --- |
| Count A − B | `00000000` |
| Weight XOR $`S_0`$ | `3fd39991aaff92cf` |
| Weighted key $`S_1`$ | `7fa7332355ff259e` |
| Weighted square $`S_2`$ | `ff4e6646abfe4b3c` |

Multiplication by `02` shifts a polynomial left one place. Neither shift overflows here. You can read the key off the table by checking that $`S_1=\mathtt{02}\cdot S_0`$ and $`S_2=\mathtt{02}\cdot S_1`$ in GF(2⁶⁴).

To reproduce it, start with a zero-initialized `ocelot_kv_config_t`. Use `key_bytes = 8`, `value_slot_bytes = 1` for a fixed one-byte value, `max_records = max_diff = 8` and `max_cells = 16`. Set `flags = OCELOT_KV_FLAG_PUBLIC_SESSION` and `session_id[0] = 1` for this local example.

Send just cell 0. The 48-byte header and 28-byte cell give one `MUTATE` entry after verification.

## Why do both values land in the same cell?

[The map engine](../../src/core/ocelot_kv.cpp) runs the [skip sampler](01-skip-samplers-and-radix-slab.md) on the primary key alone. Every unchanged record cancels on its entire path. A mutation leaves the difference between two **weights** on the same path.

Split the key into little-endian words of up to eight bytes and zero-extend the last one. Use a nonzero session coefficient $`\alpha`$ to form the locator

```math
\tau(k)=k_0\oplus k_1\alpha\oplus\cdots\oplus k_{L-1}\alpha^{L-1}.
```

For each key in a residual cell let $`w`$ be its single weight if present on one side, or the XOR of its two weights for a mutation. The cell stores a wrapping 32-bit count difference and the following field sums.

```math
\begin{aligned}
S_r &= \bigoplus_k w_k\tau(k)^r &&(r=0,1,2),\\
U_j &= \bigoplus_k w_k k_j &&(1\le j\lt L).
\end{aligned}
```

Here the zeroth power means 1, even for locator zero. With a single key and $`S_0\ne0`$, divide $`S_1`$ and the upper sums by $`S_0`$ to get the locator and all upper words. XOR their weighted contributions out of the locator to recover $`k_0`$.

### How does a cell reject two different keys?

For one active key, $`S_1^2=S_0 S_2`$. This is a rank-one test on the two-by-two moment matrix. For two active keys, expanding the determinant leaves a cross term.

```math
S_1^2\oplus S_0 S_2
=w_1 w_2(\tau_1\oplus\tau_2)^2.
```

The result is nonzero if both weights are nonzero and the locators differ. This also distinguishes two such mutations from a single mutation even though both cases have count zero. Wide keys can share a locator, and a larger mixture need not fail this test.

The decoder also checks the candidate's width, its path back to the cell, whether it was already peeled, and the local record when needed. A pure cell with count +1 gives an insertion, −1 a deletion and 0 a mutation.

## How do eight bytes fit inside the weight?

Let $`V`$ be `resolved_value_slot_bytes`. Build a canonical representation of exactly $`V`$ bytes before computing the weight.

| Mode | Representation | Metadata in the cell |
| --- | --- | --- |
| Fixed, 0–512 B | Exact bytes | None |
| Variable, length at most $`V`$ | Data, then zero padding | Length |
| Variable, length greater than $`V`$ | 16-byte digest, then zero padding | Length with bit 31 set |

The variable width defaults to 64 and must resolve to 16–512. The length fits in 31 bits.

The oversize digest depends on the session, key, length and full value. Retaining that digest lets Ocelot peel the record, but the application must fetch the original bytes.

For $`V\gt0`$, read the representation as $`M=\lceil V/8\rceil`$ little-endian words $`v_j`$, zero-extending a partial last word. Take $`\mu`$ as the variable metadata or zero in fixed mode. A separate keyed function of the primary key supplies $`c`$ and an odd, hence nonzero, field element $`a`$.

```math
\begin{aligned}
T&=\left(\bigoplus_{j=1}^{M-1}v_j a^j\right)\oplus\mu a^M,\\
w&=c\oplus a(v_0\oplus T).
\end{aligned}
```

Only the tail starting at byte 8 and any metadata need their own XOR fields. For an insertion use $`w_A=S_0`$. For a mutation use $`w_A=S_0\oplus w_B`$, and XOR out B's tail and metadata to get A's. Then

```math
v_{A,0}=(w_A\oplus c)a^{-1}\oplus T_A.
```

For the first example $`T_A=T_B=0`$ and the two values differ by `01`. Thus $`S_0=a`$ and the recovered byte is `04 ⊕ (S₀ / a) = 05`. If $`V=0`$, the weight is simply $`c`$ with zero replaced by 1.

<details>
<summary>Can a change ever leave zero weight?</summary>

With just one changed representation word or just a change in metadata, the difference polynomial is a nonzero monomial at $`a\ne0`$. With several changes it can have roots.

For two fixed distinct representations, its degree is at most $`M+1\le65`$. If $`a`$ is uniform among odd 64-bit words, a root bound is $`(M+1)/2^{63}`$.

This argument assumes distinct encoded representations and a choice independent of $`a`$. It does not bound a digest collision.

An individual record weight can also be zero for a nonempty width. The decoder requires a nonzero denominator to peel.

</details>

## Why switch fields for a multiset?

Five copies on A and three on B give a change of +2. In the binary field $`w\oplus w=0`$. In the prime field modulo $`p=2^{61}-1`$, $`2w\ne0`$ for a nonzero weight.

Read keys in **seven-byte** little-endian chunks so every chunk is strictly below $`p`$. Evaluate the same key polynomial with addition modulo $`p`$. Each key has a nonzero hash-derived weight and signed count change $`\delta_k`$.

```math
\begin{aligned}
S_r &= \sum_k\delta_k w_k\tau_k^r\bmod p,\\
C &= \sum_k\delta_k\bmod 2^{32}.
\end{aligned}
```

A singleton gives $`\tau=S_1/S_0`$. Recover the upper chunks by division and the low chunk by subtraction. Check that each chunk fits its byte width.

Recompute the key weight and take the centered residue of $`S_0/w`$. The low 32 bits must match $`C`$.

Two terms $`u_i=\delta_i w_i`$ give $`S_1^2-S_0 S_2=-u_1u_2(\tau_1-\tau_2)^2`$ in this field. Again the test rejects two distinct locators with nonzero contributions.

A nonzero input may range from −2,147,483,647 to +2,147,483,647. The **difference** must fit that range too.

For example, A's maximum positive count minus B's −1 exceeds it. The decoder returns `OCELOT_CAPACITY` for such an isolated change.

<details>
<summary>What does the final map or multiset check cover?</summary>

[`kv_try_verify_and_commit`](../../src/core/ocelot_kv.cpp) needs the anchor, zero received residual cells, zero optional PinSketch moments and a zero 128-bit verification residual. The record sum wraps modulo $`2^{128}`$ with carries.

For a map the hash includes key, metadata and digest. For a multiset the key hash is scaled by multiplicity.

An optional 32-byte commitment checks the reconstructed store against a separately supplied value. On success the decoder sorts entries in unsigned byte order. One mutation counts on both sides in progress but occupies one entry.

[The Lean results](../../proofs/ocelot_bounds/OcelotBounds/KvCauchySchwarz.lean) include the rank identities, key recovery, prime reduction and an exact-or-collision statement. The latter characterizes a wrong result that passes the modular sum. It does not assign that event a probability.

</details>

## How can a page be peeled before it is repaired?

Use the 32-bit page number as the locator for a map-like cell. [The page engine](../../src/core/ocelot_page.cpp) hashes the page number and its **representation** to get a weight, replacing a zero hash word with 1. The representation travels in full as an XOR field alongside the count and three moments.

| Representation | Bytes per cell including the 28-byte moment header |
| --- | ---: |
| 16-byte digest and 64 packed 12-bit tags | 140 |
| Digest only, for a short patch request | 44 |
| Digest and $`2t`$ syndrome rows of $`s`$ bytes | $`44+2ts`$ |

Each page has 64 sub-blocks, so $`s`$ is 64, 128 or 256 for 4, 8 or 16 KiB pages. The outer sketch follows the page number's path regardless of the number of changed sub-blocks.

Once a singleton with nonzero residual weight exposes a page number, XOR the local representation out of the residual to get the remote representation. Check the weight and remove the residual contributions from every visited cell.

This step also works when every sub-block differs. It still requires the outer sketch to isolate and verify the change.

The outer check is a signed modular sum of 128-bit hashes of page numbers and representations. A separate digest check covers each reconstructed page. Only the **syndrome part** below needs to be linear in the page bytes.

## Why do two rows fix one sub-block?

Use GF(256) with modulus $`T^8+T^4+T^3+T^2+1`$ (`0x11d`) and generator $`\alpha=\mathtt{02}`$. Give sub-block $`j`$ the label $`x_j=\alpha^j`$, for $`0\le j\lt64`$. For each byte position independently, compute

```math
Y_r(X)=\bigoplus_{j=0}^{63}x_j^{r+1}X_j,\qquad
0\le r\lt 2t.
```

The first row uses exponent **one**. XORing A's and B's rows gives the rows of $`D=X_A\oplus X_B`$.

If only one sub-block has a nonzero byte difference $`e`$ in a column, then $`Y_0(D)=x_j e`$ and $`Y_1(D)=x_j^2 e`$. Their ratio gives the label.

For [page 7](../../codec_details.md#what-if-only-one-byte-of-a-page-changes), byte 65 changes from `04` to `05`. Column 1 has syndromes `02` and `04`.

Hence $`x_j=\mathtt{02}`$, $`j=1`$ and $`e=\mathtt{01}`$. The recovered address is $`64\cdot1+1=65`$.

### What if changes occur in different byte columns?

`ocelot_page_sync_apply` calls [`page_solve_subblocks_0x11d`](../../src/core/ocelot_page.cpp) for one-way repair, digest-only patches and residual differences after explicit replacements. The solver combines evidence from the entire page.

The rows form a **scaled Vandermonde system** over the byte field with polynomial `0x11D`. The solver builds one list of bad sub-blocks for the whole page. A byte column can hide a changed sub-block when that particular byte stayed the same.

For the solve below, number the labels $`x_0,x_1,\ldots`$ in discovery order. Keep their physical sub-block indices separately.

1. With $`d`$ locations already known, scan the active rows starting at row $`d`$. If they are all zero, proceed to back substitution. Otherwise run Berlekamp–Massey on a byte column with a nonzero residual.
2. For degree one, look up the label's logarithm. For higher degrees, test the 64 inverse labels $`\alpha^{-j}`$ by Chien search. Reject repeated locations, a root count different from the degree or a total beyond $`t`$.
3. For each discovered label $`x_d`$, keep row $`d`$ for the solve. In descending order for $`r\gt d`$, apply $`Y_r\gets Y_r\oplus x_d Y_{r-1}`$ across the **entire row**. Increment $`d`$ and continue. The label's contribution cancels from every remaining row, even in columns that played no part in finding it.

Each retained row has zeros for the preceding labels. Since the wire powers start at one, the coefficient for column $`j\ge i`$ of retained row $`i`$ is

```math
x_j\prod_{h\lt i}(x_j\oplus x_h).
```

The diagonal is nonzero for distinct, nonzero labels. Work from the last retained row to the first, divide by the diagonal and cancel that sub-block's contribution in rows above it. The kernel `page_cauchy0x11d_apply_64b` applies the row operations. The receiver checks the reconstructed page digest even when the proposed correction is empty.

### Why is the correction unique up to the stated limit?

If two differences of weight at most $`t`$ have the same syndromes, their XOR has at most $`2t`$ nonzero sub-blocks. Restrict to the $`u`$ positions in its support. The first $`u`$ rows have determinant

```math
\det M=\left(\prod_{k=1}^{u} x_{j_k}\right)
\left(\prod_{1\le i\lt k\le u}(x_{j_k}\oplus x_{j_i})\right).
```

All labels are distinct and nonzero, so the determinant is nonzero. In every column the only difference in the kernel is zero, so the two proposed differences agree. Beyond the limit the argument no longer applies.

[`PageSubblockCauchy.lean`](../../proofs/ocelot_bounds/OcelotBounds/PageSubblockCauchy.lean) formalizes uniqueness, the effect of replacing selected sub-blocks and the algebra of peeling a known page contribution.

## Which changes count against the limit?

**Tagged patch.** B sends the sketch to A. Let $`E`$ be the sub-blocks with mismatching 12-bit tags.

For a mutation, A sends the target bytes on $`E`$ when $`\lvert E\rvert\le28`$ and appends $`2t`$ target syndrome rows. For more mismatches it sends the full page.

Once B has overwritten $`E`$, the residual support is precisely the changed sub-blocks outside $`E`$. Only these hidden differences count against $`t`$ (1 by default, or 2). If the digest already matches after the overwrite, no rescue is needed.

**Digest-only patch.** With `OCELOT_PAGE_FLAG_DIGEST_ONLY`, B omits the 96 tag bytes per sketch cell. A sends the digest and syndrome rows for a mutation, so every changed sub-block uses the repair budget.

In either patch profile, A sends new pages in full or as a special zero page, and emits deletions for pages present only on B.

**One-way.** A includes $`2t`$ rows per cell in the sketch, with $`t\in\{1,2,4,8\}`$ and default 4. B uses its own copy as the base for mutations and a zero page for new pages, so a new page with few nonzero sub-blocks can fit.

In both directions a failed sparse repair can return a **full-fetch action**. The page number and target digest are available, and no repaired bytes are published for that action. Count these separately from the cost of the [sketch and patch](../../code_math.md#pages).

[Map tests](../../tests/test_kv_sync.cpp) · [Page tests](../../tests/test_page_sync.cpp) · [Proof scope](04-lean4-theorems-isa-and-references.md)
