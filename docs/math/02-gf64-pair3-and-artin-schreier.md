# 2. How does PAIR3 recover two keys?

[Chapter index](../../math_details.md) · [Previous · Skips](01-skip-samplers-and-radix-slab.md) · [Next · Peeling and verification](03-pinsketch-peeling-and-vtc.md)

A cell has a count of zero, key XOR `01` and cube XOR `07`. In the [worked example](../../codec_details.md) the two keys were `02` and `03`. Why couldn't they have been `04` and `05`?

Both pairs XOR to `01`. Their cubes tell them apart. The first gives `08 ⊕ 0f = 07`, the second `40 ⊕ 55 = 15`.

**Two distinct field elements are determined, up to order, by these two sums.** We still need to establish that the cell really contains two elements and assign their signs.

## What arithmetic does a key use?

A 64-bit word represents a polynomial in $`T`$ with binary coefficients. Bit 0 is the constant coefficient.

Four-byte keys are zero-extended. Wide keys use a reversible first-word transform described below.

```math
K=\mathbb F_2[T]/(T^{64}+T^4+T^3+T+1).
```

Addition and subtraction are XOR. Multiplication combines polynomial terms without carries and reduces the result using $`T^{64}=T^4+T^3+T+1`$, whose low part is `0x1b`. Every nonzero element has a multiplicative inverse.

<details>
<summary>How do reduction, squaring and inversion fit in 64 bits?</summary>

Write a product as $`L+T^{64}H`$ and set $`R=T^4+T^3+T+1`$. If $`HR=Q_0+T^{64}Q_1`$, the answer is $`L\oplus Q_0\oplus Q_1R`$.

Only the top four bits of $`H`$ can contribute to $`Q_1`$. The table `kGf64RedTopNib` holds the final correction for each high nibble.

Squaring has no cross terms. The scalar `gf64_sq` spreads the eight bytes into even-numbered bit positions using `kGf64SqByte`, then reduces. For example, `0b` represents $`T^3+T+1`$ and squares to `45`.

For inversion let $`A_n=a^{2^n-1}`$. Then $`A_{r+s}=A_r^{2^s}A_s`$. The scalar `gf64_inv` builds $`A_{63}`$ along the chain

```text
1 → 2 → 3 → 6 → 7 → 14 → 15 → 30 → 31 → 62 → 63
```

One final square gives $`a^{2^{64}-2}`$. That costs 10 multiplications and 63 squarings for nonzero input.

The helper returns zero for zero input. A caller that needs division must check the denominator.

[Field code](../../src/core/ocelot_gf64.hpp) · [Reduction and field proofs](../../proofs/ocelot_bounds/OcelotBounds/Gf64Poly0x1B.lean) · [Batch arithmetic](../../simd_details.md)

</details>

## Why is the third power enough?

Write $`s=a\oplus b`$ and $`t=a^3\oplus b^3`$. A second-power sum would just give $`s^2`$. The cube retains a mixed term.

```math
\begin{aligned}
t &= a^3 \oplus (a\oplus s)^3\\
  &= sa^2\oplus s^2a\oplus s^3.
\end{aligned}
```

For distinct $`a,b`$, $`s\ne0`$. Divide by $`s^3`$ and put $`z=a/s`$. This turns every such pair into the same kind of quadratic, the **Artin–Schreier equation**.

```math
z^2\oplus z=h,\qquad h=1\oplus t/s^3.
```

The map $`L(z)=z^2\oplus z`$ is linear over $`\mathbb F_2`$. Its kernel is exactly $`\{0,1\}`$, since $`z(z\oplus1)=0`$ in a field.

If one solution exists, the full set of solutions is $`z,z\oplus1`$. The keys are $`sz`$ and $`sz\oplus s`$.

This also works when one key is zero. Then $`h=0`$ and the solutions are 0 and 1.

## How do we know whether a solution exists?

The absolute trace maps 64 bits to one bit.

```math
\mathrm{Tr}(h)=\bigoplus_{i=0}^{63} h^{2^i}.
```

Squaring permutes the terms of the trace, so $`\mathrm{Tr}(z^2\oplus z)=0`$. In this particular basis the trace is simply $`h_{63}\oplus h_{61}`$.

This nonzero linear functional vanishes on a 63-dimensional subspace. The image of $`L`$ also has dimension 63, so the two spaces coincide.

The decoder checks the trace and applies a fixed right inverse on that subspace. XOR the columns of [`kArtinSchreierH`](../../src/core/ocelot_dispatch.cpp) selected by the set bits of $`h`$ to obtain the solution whose low bit is zero. The scalar kernel groups the 64 columns by nibbles for lookup.

<details>
<summary>Can we check a pair whose XOR is larger than one?</summary>

Take `a = 05` and `b = 13`. The cubes are `55` and `135f`. Here's a trace through `gf64_solve_pair3_lane0` in hexadecimal.

| Quantity | Value |
| --- | --- |
| `s`, `t` | `16`, `130a` |
| `1/s` | `65cb972e5cb972e0` |
| `1/s³` | `a0e8e6680e8e668e` |
| `h` | `f1dac76b1dac76b8` |
| Trace | `1 ⊕ 1 = 0` |
| Low-bit-zero solution `z` | `f2e5cb972e5cb97a` |
| `s·z`, `s·z ⊕ s` | `13`, `05` |

The two-bit trace mask is `0xa000000000000000`. The Lean statements `gf64_0x1b_trace_eq_bit63_xor_bit61` and `gf64_0x1b_artin_schreier_right_inverse` check the trace and inverse for this basis.

</details>

## What about keys longer than eight bytes?

For a 16- or 32-byte key, split its bytes into two or four little-endian words. Use the upper words to mix the low one.

```math
a=x_0\oplus F_{\rm mix}(x_1,\ldots,x_{w-1}).
```

The upper words remain available. Applying the same XOR reverses the transform.

In SipHash mode the mixer hashes the tail with the mix key. In AES mode it uses the VTC round keys and a padded one- or two-block MMO computation. See the [scalar reference](../../src/kernels/ocelot_kernels_scalar.cpp).

The mixing matters for IDs that share the same first eight bytes. The complete transform is invertible, but its first word alone can collide. If the two mixed words are equal, this pair solve cannot divide by $`s`$.

For each upper position the cell includes the XOR of its words and their weighted XOR. Once the mixed low words $`a,b`$ are known, solve for the corresponding upper words $`X,Y`$.

```math
\begin{aligned}
D &= X\oplus Y,\\
M &= aX\oplus bY,\\
M\oplus bD &= (a\oplus b)X,\\
X &= (M\oplus bD)s^{-1},\\
Y &= D\oplus X.
\end{aligned}
```

The same inverse works for every upper position. Reversing the choice of $`a,b`$ swaps the **entire keys** while keeping the words of each key together. See `multi_limb_whitened_linear_recovery` in [BchPairCell.lean](../../proofs/ocelot_bounds/OcelotBounds/BchPairCell.lean).

## When is a candidate safe to peel?

The decoder considers counts −2, 0 and +2 with nonzero $`s`$. The count may wrap, and a crowded cell may pass the trace test. The two-sum uniqueness argument assumes a genuine pair.

[`try_peel_pair3_batch`](../../src/core/ocelot_peel_decoder.cpp) reconstructs complete keys, checks the signs and tag equation, and replays their sampled addresses. The receiver can revisit speculative choices if verification fails. [Chapter 3](03-pinsketch-peeling-and-vtc.md) describes the remaining checks before a caller can read the difference.
