# 3. When can the stream decoder stop?

[Chapter index](../../math_details.md) · [PAIR3](02-gf64-pair3-and-artin-schreier.md) · [Next · Proofs and sources](04-lean4-theorems-isa-and-references.md)

A sends 16 default cells for eight-byte keys. That's `48 + 16 × 21 = 384` bytes. B may peel the whole difference, or several keys may still be tangled in every available row.

For another **256 bytes**, the sender can give the receiver 32 equations covering *every* key. These are the odd power sums of PinSketch. They work particularly well when the remaining difference is small.

## What happens to a cell as keys come out?

Let $`D(x)=1_A(x)-1_B(x)`$ and let $`\widehat D`$ describe the keys and signs recovered so far. The receiver wants to maintain a sketch of $`D-\widehat D`$. A shared key has coefficient zero at every address.

| Field | Combining two sketches | Undoing a recovered key with sign $`\epsilon`$ |
| --- | --- | --- |
| Key, cube and mixed moments | XOR | XOR the same words again |
| Count | Modular addition | Subtract $`\epsilon`$ |
| Tag | Modular addition | Subtract $`\epsilon\,t(x)`$ |
| Global verifier | Addition modulo $`2^{128}`$ | Subtract $`\epsilon H(x)`$ |

A correct peel updates every sampled address. The two queues in [the decoder](../../src/core/ocelot_peel_decoder.cpp) give singletons priority. Pairs can unlock more singletons.

[`walk_and_check_hit`](../../src/core/ocelot_peel_decoder.cpp) replays the path to make sure the key visits the cell that suggested it. It saves up to 28 indices in `VisitedWalk` and a cursor for the rest, so peeling can reuse the same work.

A packed count is a residue modulo 256. For example, 257 remote keys and no local keys can produce the same count byte as one remote key. Counts select **candidates** but cannot certify the number of remaining keys.

### How does a signed tag distinguish a swap?

A count of zero with two remaining keys implies opposite signs. The corresponding sums are $`t_a-t_b`$ and $`t_b-t_a`$. With $`w`$ tag bits these agree precisely when

```math
\begin{gathered}
2(t_a-t_b)\equiv 0\pmod{2^w}\\
\Longleftrightarrow\quad
(t_a-t_b)\bmod 2^w\in\{0,2^{w-1}\}.
\end{gathered}
```

The item hash supplies the top 32 bits with the low bit forced to one. The compact 24-bit tag retains the low 24 of those bits.

For independent uniform odd tags the two ambiguous residues have combined probability $`2^{2-w}`$. This is a model for the tag test alone. The same hash also seeds the walk.

A tracked receiver uses local membership to choose the signs and checks their tag equation. Without an index, the decoder skips a pair when both assignments work. The [pair example](../../codec_details.md#which-key-belongs-on-which-side) shows different sums for the two assignments.

## Why do 32 odd sums suffice?

With `OCELOT_STREAM_FLAG_PINSKETCH_D32`, the anchor carries 32 little-endian field words beginning at byte 48, before the cells. This option is available for four- and eight-byte keys. Let $`R`$ be the remaining **nonzero** keys after cancellation and peeling.

```math
\begin{aligned}
S_j &= \bigoplus_{x\in R}x^j,\quad j=1,3,\ldots,63,\\
S_{2k} &= S_k^2.
\end{aligned}
```

Frobenius squaring fills in every even sum through 64, recursively. If $`r=\lvert R\rvert\le32`$, these consecutive sums contain at least $`2r`$ terms of a recurrence of order $`r`$.

For example, with roots `02` and `03`, the locator polynomial in hexadecimal is `X² ⊕ X ⊕ 06`. Since each root satisfies this equation, the sums obey `Sₖ₊₂ = Sₖ₊₁ ⊕ 06·Sₖ`. With `S₁ = S₂ = 01` we recover `S₃ = 07`.

### Which polynomial does Berlekamp–Massey actually return?

The connection polynomial has reciprocal roots. After normalization its constant term is one. Reversing it gives a monic polynomial whose roots are the keys themselves.

```math
\begin{aligned}
C(z)&=\prod_{x\in R}(1\oplus xz)=\sum_{j=0}^r C_j z^j,\\
\Lambda(X)&=X^r C(1/X).
\end{aligned}
```

Multiply the identity $`\Lambda(x)=0`$ by $`x^{s+1}`$ and sum over the roots. For $`s\ge0`$,

```math
\bigoplus_{j=0}^{r} C_j S_{s+1+r-j}=0.
```

Why can't a shorter recurrence suffice? The matrix with entries $`S_{i+j+1}`$ for $`0\le i,j\lt r`$ factors as $`V\,\mathrm{diag}(x)\,V^\mathsf{T}`$, where $`V_{i,x}=x^i`$.

Distinct roots make the Vandermonde matrix invertible. Nonzero roots make the diagonal invertible. Thus this matrix has rank $`r`$.

[PinSketch.lean](../../proofs/ocelot_bounds/OcelotBounds/PinSketch.lean) formalizes cancellation, even sums, reciprocal root membership and the key equation. The rank argument here explains the capacity.

### How does the implementation get from a recurrence to keys?

[`ocelot_pinsketch_solve_d32`](../../src/core/ocelot_pinsketch.cpp) calls `ocelot_pinsketch_solve_cap` with a capacity of 32 and no parity constraint. It first tests inversion-free Newton identities on $`S_1,S_3,S_5,S_7`$ for up to three roots. Solving for a pair or triple can still require inversion. Otherwise, `synth_monic_locator_bm_cap` steps only the odd Berlekamp–Massey discrepancies (up to 32 steps, since $`S_{2k}=S_k^2`$ makes every even discrepancy vanish identically) with scaled updates and normalizes once at the end.

Degrees one through four use closed-form solvers: degree one directly, degree two via the [quadratic solver](02-gf64-pair3-and-artin-schreier.md), degree three via a checked addition-chain cube root ($`e_3=\mathtt{0x1c71c71c71c71c72}`$) in Cardano's formula, and degree four via a batch-inverted Ferrari cubic resolvent and two quadratics. For degrees 5–32, it checks

```math
X^{2^{64}}\equiv X\pmod{\Lambda(X)}.
```

This confirms that the proposed polynomial splits into distinct field roots. The solver splits factors with trace polynomials down to closed-form leaves, then recomputes all $`\mathrm{cap}`$ odd sums before writing caller outputs. The stream still has to verify the signed answer.

<details>
<summary>How do the shortcuts and trace splits work?</summary>

Put $`u=S_1`$, $`v=S_3`$, $`w=u^3`$, $`D_3=v\oplus w`$ and $`n_5=S_5\oplus u^2 v`$. With $`u\ne0`$, the singleton shortcut tests $`D_3=0`$ and $`S_5=u^5`$, the pair shortcut tests $`u n_5=D_3^2`$, and the triple shortcut tests $`D_3(S_7\oplus u v^2)=n_5 S_5\oplus(D_3^2\oplus u n_5)u^4`$. When $`u=0`$ and $`v\ne0`$, a zero-sum triple obeys $`v S_7=S_5^2`$.

`commit_newton_d123` derives the roots and passes them to `commit_roots_small`. The latter recomputes every odd sum before touching `out_roots`. Its separate stack frame keeps the 256-byte check buffer off the degree-$`\ge 5`$ frame.

For a larger factor $`f`$, evaluate the trace of $`bX`$ modulo $`f`$. Each root evaluates to a bit, and the GCD with $`f`$ isolates the roots that give zero.

Try basis multipliers $`b=T^{63},\ldots,1`$ until both pieces are nonempty. The code builds four or eight traces per Frobenius pass and stops splitting at degree four on software-field targets or degree two when hardware carry-less multiply is present.

</details>

## How do we get signs and the zero key?

A zero key contributes nothing to any positive power sum. After assigning signs to all nonzero keys, the remaining signed count in cell 0 must be −1, 0 or +1 if only zero is undecided. Those three values survive packing as `ff`, `00` and `01`.

The **tracked** path looks up roots in the local set, then tests whether including zero with its membership-derived sign explains the residual verifier. This can handle 32 nonzero roots plus zero if output capacity permits. An arbitrary set of 33 differences needn't contain zero.

The **stateless** path tries the possible presence of zero. For each received cell among indices 0–15, it calls [`ocelot_item_hits_cell`](../../src/core/ocelot_sampler.hpp) to find which roots contribute to that cell's sign equation. It can need additional cells even when all roots are known.

### Why cap the search at eight free bits and 16 other keys?

Write $`b_j=1`$ for a local-only key, so its sign is $`1-2b_j`$. For a row containing $`n`$ candidate keys and signed count $`c`$, exactly $`k=(n-c)/2`$ keys must be local. Rows with no choice fix signs immediately.

Each tag is odd, $`t_j=1+2u_j`$. If the observed signed tag is $`T`$ then

```math
\sum_j t_j-2k-T \equiv 4\sum_j u_j b_j \pmod{2^w}.
```

Dividing the residue by four and taking parity gives a binary equation. The count gives another. After propagation, up to 15 positive-index cells supply up to 30 such equations.

`try_pinsketch_stateless_orient` row-reduces those equations and allows up to eight free bits, or 256 choices. For keys confined to cell 0 among these rows, it tries a meet-in-the-middle sum with at most eight keys per half. Exceeding a limit can leave the decoder waiting for more input.

## What does verification establish?

The stream computes one sum modulo $`2^{128}`$ with carries between its two words. The sender puts $`G(A)`$ in the anchor. B sums the proposed signed changes $`\widehat D(x)`$ to get $`\widehat G`$ and checks the residual $`E`$.

```math
\begin{aligned}
G(A)&=\sum_{x\in A}H(x),\\
\widehat G&=\sum_x\widehat D(x)H(x),\\
E&=G(A)-G(B)-\widehat G.
\end{aligned}
```

For instance, the decimal values 4, 7, 9 and 10 XOR to zero, but none of their 16 signed sums vanishes. [`vtc128_breaks_f2_kernel`](../../proofs/ocelot_bounds/OcelotBounds/BchPairCell.lean) proves this example. Modular sums can still collide.

`check_vtc_barrier_no_commit` checks five conditions before `try_vtc_and_commit` publishes the two sorted lists.

1. The anchor has arrived.
2. Every **received** cell has zero residual words, tag and count at its wire precision.
3. All 32 residual PinSketch sums vanish if enabled.
4. The modular verifier residual is zero.
5. If configured, B's reconstructed 32-byte commitment to A matches `remote_commitment_32`.

The decoder can undo speculative pairs and replay peeling in a different order. A nonzero residual may require more input. Only `OCELOT_PROGRESS_VERIFIED` authorizes a difference view.

<details>
<summary>What probability can be attached to the fourth check?</summary>

Fix a nonzero discrepancy independently of uniform, independent 128-bit hashes. If one coefficient is odd, conditioning on the other hashes leaves exactly one acceptable hash value, with probability $`2^{-128}`$. If all nonzero coefficients are ±2, dividing by two gives one constraint modulo $`2^{127}`$ and probability $`2^{-127}`$.

This is a per-candidate calculation. It doesn't cover adaptive choices or authenticate a peer.

[Summary.lean](../../proofs/ocelot_bounds/OcelotBounds/Summary.lean) gives an exact-answer-or-collision implication for well-formed candidate lists. It doesn't assume a hash distribution.

</details>

<details>
<summary>Which hash serves each purpose?</summary>

[`ocelot_prf_ctx_init`](../../src/kernels/ocelot_kernels_scalar.cpp) derives subkeys with SipHash-2-4-128 over the session ID, optional 32-byte exporter, little-endian key width and domain tag. The domains are `ITM1`, `ITM2`, `VTC1` and `MIX1`.

The default AES-128-MMO mode uses $`E_K(m)\oplus m`$ on a zero-padded block for keys through 16 bytes. For 32-byte keys it chains two blocks for the item hash with separate round keys, and uses a separately masked chain for verification. SipHash mode uses the item and verifier domains directly, with the mix domain for wide keys.

The optional [stream commitment](../../src/core/ocelot_slab_builder.cpp) adds two fixed-key 128-bit SipHash sums over the raw keys. It travels outside the frames. See [session setup](../USAGE.md) for when to supply it and how to protect the transport.

</details>
