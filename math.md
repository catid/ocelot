# The math behind Ocelot in five minutes

Suppose A holds {1, 2, 5} and B holds {1, 3}. The counts differ by **one**, yet B needs **three** edits. How can a short message tell B which three?

[Work it out in bytes](codec_details.md) · [Jump to a derivation](math_details.md) · [Read a frame](code_math.md) · [See the SIMD implementation](simd_details.md)

## What disappears when the sketches meet?

Give each possible key a weight of +1 if only A has it, −1 if only B has it and 0 otherwise. Those three edits are $`D(2)=D(5)=1`$ and $`D(3)=-1`$. The support size is $`d=\lvert A\mathbin{\triangle}B\rvert=3`$.

Pick a repeatable contribution $`f(x)`$ for each key. Subtracting two summaries leaves

```math
\sum_{x\in A} f(x)-\sum_{x\in B} f(x)
=\sum_{x\in A\cup B}D(x)\,f(x).
```

This works with ordinary counts, wrapping sums and XOR. With XOR, subtraction is XOR too, so you lose the sign but retain the bits of an isolated key. That's why a cell can use different operations for different fields.

Adding a million **shared** keys changes neither side of this equation after cancellation. Both peers still have to read those keys. It's the information needed to describe the difference that can stay small.

## How do we isolate a key?

For the set stream, give each key a reproducible sequence of cell numbers. All keys contribute to cell 0. In the [example session](codec_details.md#what-does-one-cell-tell-us), just 1 and 5 also contribute to cell 1 among these four keys.

| Cell | Signed contributions after cancellation | Count | XOR |
| --- | --- | ---: | ---: |
| 0 | +2, −3, +5 | +1 | 4 |
| 1 | +5 | +1 | 5 |

Cell 1 suggests 5. Once its checks pass, **peel** it by subtracting its contribution everywhere. Cell 0 becomes a pair with count 0 and XOR 1.

When the gap is larger, later cells help. If each differing key hits a cell with probability $`p`$, the expected residual population is $`dp`$. A falling sequence of hit probabilities gives many different gap sizes a chance to reach cells with just one or two differences.

The peers [jump directly between hits](docs/math/01-skip-samplers-and-radix-slab.md). Three fixed-point Beta schedules and an integer harmonic schedule let them reproduce the same choices. They can send a longer prefix if needed, up to the configured limit.

## How can count zero hide a solvable pair?

For two distinct field elements $`a,b`$, keep the XOR of their cubes as well as their XOR. In GF(2⁶⁴), expanding the cube gives

```math
\begin{aligned}
s_1 &= a\oplus b,\\
s_3 &= a^3\oplus b^3,\\
s_3\oplus s_1^3 &= ab\,s_1.
\end{aligned}
```

Since $`s_1\ne0`$, division reveals $`ab`$. Now both the sum and the product are known. The two roots of $`X^2\oplus s_1 X\oplus ab`$ are the two keys.

For the pair left in cell 0, the field sums in hex are `01` and `07`. The product is `07 ⊕ 01 = 06` and the roots are `02` and `03`. B knows it already has `03`, so the final answer is **add 2 and 5, remove 3**.

### How does the implementation find the roots?

Put $`X=s_1z`$. Dividing through by $`s_1^2`$ gives the Artin–Schreier equation

```math
z^2\oplus z=h,\qquad h=(s_3\oplus s_1^3)/s_1^3.
```

The trace of $`h`$ must vanish. With Ocelot's field polynomial the trace is just the XOR of bits 63 and 61. A fixed linear map supplies one root and adding one supplies the other.

For wider keys the two roots identify mixed low words. Each extra word has an XOR and a weighted XOR, giving two linear equations in two unknowns. [PAIR3](docs/math/02-gf64-pair3-and-artin-schreier.md) needs distinct mixed low words to divide by their sum.

### What if B can solve everything at once?

With four- or eight-byte keys an optional **PinSketch** adds 32 odd power sums to the stream anchor. Squaring supplies the even powers. A recurrence turns those sums into a polynomial whose roots identify up to 32 distinct nonzero differences.

A zero key contributes nothing to positive powers. The universal count recovers its signed contribution after the others are known. [Chapter 3](docs/math/03-pinsketch-peeling-and-vtc.md) shows how the decoder finds signs, peels keys and verifies the proposed answer.

## Why does one-way sync send six-byte locators?

A 32-byte key is expensive to repeat. A reversible shuffle spreads the key across a six-byte **locator** and a 26-byte **payload**. For 8- and 16-byte keys the payloads are 2 and 10 bytes.

Ocelot interleaves two kinds of equations. The receiver first recovers the unknown locators. Once it knows them, it knows exactly which columns to use in the payload equations.

| Question | What goes on the wire | How B uses it |
| --- | --- | --- |
| Which locators differ? | Global odd powers and splits of two depth-15 trees | Recover small groups with BCH syndromes and peel them from both trees |
| Which bytes belong to each? | Shared and group-specific XORs, plus up to 11 byte-field rows | Solve locally in 128 groups, then solve the remaining coupled equations |
| Which keys should B remove? | With `MOD4`, extra count bits | Solve for direction alongside the bytes. With a local index, look up each reconstructed key instead. |

A **Haar split** gives more detail about a known sum. If a parent holds $`P=L\oplus R`$, knowing the left child gives $`R=P\oplus L`$ for free.

The locator prefix lets the sender omit still more bits. A node with up to three distinct locators can be solved from its first, third and fifth sums and parity.

The shuffle is reversible only with **both** pieces. Distinct keys can share a locator, and a short prefix can leave the payload equations underdetermined.

[Chapter 5](docs/math/05-rateless-sync-haar-bch3.md) covers tentative decoding and rollback. [Chapter 6](docs/math/06-grouped-payload-and-orientation.md) covers rank and memory use.

### How can B infer direction without keeping its keys?

In one equation, count shared contributions as $`c`$, A-only as $`r`$ and B-only as $`\ell`$, including repeated hits. A counts $`a=c+r`$ and B counts $`b=c+\ell`$. The recovered locators give $`n=r+\ell`$.

```math
n-a+b=2\ell.
```

B knows the parity of $`a`$ from $`n+b`$. Just one transmitted bit supplies the other bit of $`a\bmod4`$.

Now B can get the parity of $`\ell`$ by reducing the expression modulo four and dividing by two. That parity is a binary equation in the unknown directions.

## What if the key stays but the data changes?

If a key appears once on each side, its counts cancel even if the values differ. Choose the path from the **key** and weight the contribution by the **value**. At one isolated locator $`\tau`$, the residual moments are

```math
(S_0,S_1,S_2)=(w,w\tau,w\tau^2).
```

If $`w\ne0`$, recover $`\tau=S_1/S_0`$ and check $`S_1^2=S_0S_2`$. Two distinct locators with nonzero weights fail this check. Larger mixtures still need further checks.

The first eight value bytes can be recovered from the weight and the remaining representation.

For a **multiset**, five copies minus three must leave two. Two copies XOR to zero, so Ocelot computes these moments modulo the prime $`2^{61}-1`$ instead.

For a **page**, isolate the page number and treat the contents as 64 sub-blocks. A change in at most $`t`$ sub-blocks is uniquely determined by $`2t`$ syndrome rows over GF(256). The receiver can also request explicit replacements for mismatching short tags and use the rows just for the residual changes.

In `ocelot_page_sync_apply` the [page solver](docs/math/07-kv-multiset-and-page-delta-sync.md#what-if-changes-occur-in-different-byte-columns) finds locations in one nonzero byte column and removes their contributions across all columns. It repeats on the residual, then solves the retained rows in reverse order and checks the page digest.

[Chapter 7](docs/math/07-kv-multiset-and-page-delta-sync.md) explains why a page can be peeled even when it needs a full fetch. An oversized variable value likewise leaves a digest and a length so the caller can fetch it separately.

## How does B know when to stop?

A proposed answer has to explain the sketch sender's verification sum. The set stream, maps, multisets and pages use a sum modulo 2¹²⁸. One-way sync compares two sums, each wrapping independently modulo 2⁶⁴.

For a page patch, B sends the sketch and A verifies the request before returning a patch. B checks the patch's integrity tag and the digests of the reconstructed pages.

The [42 audited Lean statements](proofs/ocelot_bounds/README.md) include a precise stream result. For well-formed lists, acceptance in the model means the answer is exact or a nonzero signed discrepancy has zero verification sum. [Chapter 4](docs/math/04-lean4-theorems-isa-and-references.md) explains the hypotheses.

A consistency check cannot authenticate the sender. Use an authenticated channel and act only on the [published results](docs/USAGE.md). More input, a new session or a full fetch can be legitimate outcomes.

For the full algebraic derivations and defensive disclosures, see the [technical paper](docs/papers/03_algebraic_rateless_set_reconciliation.pdf) ([TDCommons #14270](https://www.tdcommons.org/dpubs_series/14270) · [Zenodo](https://doi.org/10.5281/zenodo.25497765)) and the portfolio addendum ([TDCommons #14576](https://www.tdcommons.org/dpubs_series/14576) · [Zenodo](https://doi.org/10.5281/zenodo.25765389)).
