# 5. How does one-way sync find the differing keys?

[Chapter index](../../math_details.md) · [Worked example](../../codec_details.md#how-does-one-way-sync-work) · [Next · Payloads and direction](06-grouped-payload-and-orientation.md)

Take key `02 00 00 00 00 00 00 00`. In the [public example session](../../code_math.md#how-can-i-recognize-the-first-frame) its shuffled bytes are

```text
0d 57 7b b6 d6 ab  81 a2
└── locator ────┘  └───┘
                   payload
```

If the receiver can discover the locator `0xabd6b67b570d`, it can regenerate the equations that contain `81 a2`. It can then recover those two bytes and undo the shuffle. A 32-byte key needs just as much locator work and 26 payload bytes.

The two kinds of information travel together in [ordered frames](../../code_math.md#one-way-set-sync). The receiver can stop after any prefix that lets it verify an answer. The sender has no way to observe that event through the codec.

## How can a shuffle be reversible?

Split a key of $`K \in \{8,16,32\}`$ bytes into equal halves. In each of four Feistel rounds, copy the right half to the left and use it to mask the input left half.

```math
\begin{aligned}
(L',R')&=(R,L\oplus F_i(R)),\\
(L,R)&=(R'\oplus F_i(L'),L').
\end{aligned}
```

The inverse needs only the forward function. Run the rounds backwards, starting from the two halves of the shuffled key. Each $`F_i`$ zero-pads its input to 16 bytes, applies two successive AES round transformations with separate round keys, and retains the first $`K/2`$ bytes.

Concatenate the final halves. Read the first six bytes as the little-endian locator $`u`$ and retain the remaining $`P=K-6`$ bytes as $`v`$.

This spreads keys with common prefixes over the locator space. The shuffle alone offers no confidentiality guarantee.

<details>
<summary>Which settings change the shuffle?</summary>

[`sync_prp_init`](../../src/core/ocelot_sync_prp.cpp) uses HKDF-SHA-256 with the nonzero 16-byte session ID as salt. Input key material is the supplied 32-byte exporter, or 32 zero bytes if the caller explicitly permits a public session and supplies no exporter.

The nine info bytes are ASCII `OCSY`, `01 00`, the two mode bits in one byte, the key width and the exporter length (32 or 0). Bit 0 selects `MOD4` and bit 1 selects G24. The sender's capacity tier is excluded, so peers can plan different ceilings.

| Byte range of 320 expanded bytes | Use |
| --- | --- |
| 0–127 | Eight Feistel round keys |
| 128–191 | Full-key verification |
| 192–239 | Payload coordinates |
| 240–287 | Dense row coefficients |
| 288–303 | Session tag, first four bytes on the wire |
| 304–319 | Unused |

The tag can catch a session mix-up. Authenticate the channel and agree on session settings separately.

[Round functions](../../src/kernels/ocelot_sync_aes_impl.hpp) · [Context layout](../../src/internal/ocelot_sync_kernels.hpp)

</details>

## What can the first few bytes tell B?

For each transmitted odd power $`j`$, A sends an XOR sum and B cancels its own sum. From now on let $`S_j`$ denote the residual over $`\Delta=A\mathbin{\triangle}B`$.

```math
S_j=\bigoplus_{x\in\Delta}u(x)^j,\qquad
S_{2j}=S_j^2.
```

**Gold G12** supplies 12 odd moments through $`S_{23}`$, while **G24** supplies 24 through $`S_{47}`$. Each moment costs 48 bits and is followed by a payload row. A four-bit prefix carries the root parity and a three-bit check once for both trees.

As in [PinSketch](03-pinsketch-peeling-and-vtc.md), Berlekamp–Massey finds the recurrence for nonzero locators. An odd discrepancy between the number of roots and the transmitted parity adds locator zero. The solver checks distinctness, the total count and every received odd moment.

| Information available | What the decoder tries |
| --- | --- |
| Zero residuals | Check parity, check bits, active leaves and received moments |
| First three moments | Try a BCH solve of the root cells |
| $`3\le m\lt g`$ odd moments | General residual solve up to $`m-2`$ locators |
| All $`g`$ moments | General solve up to $`g`$, including any zero locator |

The partial limit belongs to the general solver. A root cell can already identify a triple from the first three moments. As peeling progresses the receiver can retry on the smaller residual, and with the complete head it can also test the original moments before peeling.

### Which field and polynomial routines reproduce these calculations?

Use the polynomial basis with bit 0 as the constant term.

```math
\mathbb F_{2^{48}}=
\mathbb F_2[T]/(T^{48}+T^5+T^3+T^2+1).
```

To reduce a product $`L+T^{48}H`$, replace $`T^{48}`$ by $`T^5+T^3+T^2+1`$ (`0x2d`). Fold the overflow once more. Its degree is now small enough that the second fold fits, and `sync_core_gf48_mul` forms the product through a 16-entry slice-by-4 table of 4-bit multiples before folding.

For $`a\ne0`$ define $`x_j=a^{2^j-1}`$. The identity $`x_{i+j}=x_i^{2^j}x_j`$ lets the implementation build indices 2, 3, 6, 12, 5, 11, 23, 24 and 47 with nine multiplications. One final square gives $`a^{2^{48}-2}=a^{-1}`$.

`sync_core_solve_bch_head` steps only the odd Berlekamp–Massey discrepancies ($`n=1,3,\ldots,2m-1`$) and handles degrees through four in closed form. For degrees 5–24 it checks $`X^{2^{48}}\equiv X\pmod{f(X)}`$ and splits factors using traces. The `SyncDecWorkerScratch` union holds 48 Frobenius residues $`X^{2^j}\bmod f(X)`$ with 24 six-byte coefficient slots each, for 6,912 bytes. The solver forms traces from those residues as needed and verifies all received odd moments by stepping through powers of $`r^2`$.

[`ocelot_sync_bch.cpp`](../../src/core/ocelot_sync_bch.cpp) · [Field tables](../../src/internal/ocelot_sync_tables.hpp)

## What if too many locators remain?

Partition them by successive high bits of a routing value. One tree uses the locator itself. The other multiplies by a fixed nonzero field element and reverses the resulting 48 bits.

```math
\begin{aligned}
\alpha &= \mathtt{0x9E3779B97F4B},\\
r_0(u)&=u,\\
r_1(u)&=\mathrm{rev}_{48}(\alpha\cdot u).
\end{aligned}
```

Both maps are invertible and linear over bits, so the routed XOR in tree 1 is $`r_1(S_1)`$. Apply the inverse before solving a cell. For example, `0x123456789abc` routes to `0xae730b694352` in tree 1.

Each node holds the parity of its population, the routed XOR, the original $`S_3,S_5`$ for that region and an XOR of [nonlinear checks](../../src/internal/ocelot_sync_prp.hpp). For each item the check is the low three bits of `sync_core_splitmix64(u ^ 0x00c4ec4b175a17e5)`, truncated further in deep nodes.

### Why send only part of one child?

At child depth $`h`$, bit $`48-h`$ of the parent routed XOR counts the right child modulo two. Thus $`p_R`$ is already known and $`p_L=p_{\rm parent}\oplus p_R`$.

Every left-child routing value shares its high $`h`$ bits. Their XOR equals that prefix for an odd population and zero for an even one.

The receiver fills in the prefix, then computes the right child by XORing the left child out of the parent. It uses the child's check width in both operations.

| Left-child field | Bits |
| --- | ---: |
| Low part of routed XOR | $`48-h`$ |
| $`S_3`$ and $`S_5`$ | 96 |
| Check | 3 at depths 1–3, then 1 |
| Explicit parity and right child | 0 |

A split costs 146 bits at depth 1 and 130 bits at depth 15. Splits alternate between trees.

With root number 1 and children $`2p,2p+1`$, split $`s`$ visits tree $`(s-1)\bmod 2`$ and parent $`\lfloor(s+1)/2\rfloor`$. The [sender tier](../../code_math.md#one-way-set-sync) bounds how far it goes.

## How do three moments separate three locators?

Write $`s=S_1`$, $`D_3=S_3\oplus s^3`$ and $`D_5=S_5\oplus s^5`$. First suppose the cell contains at most three distinct locators.

| Parity | Test | Interpretation |
| --- | --- | --- |
| Even | $`s=S_3=S_5=0`$ | Empty |
| Even | $`s\ne0`$ | Try a pair, including the possible pair $`\{0,s\}`$ |
| Odd | $`D_3=0`$ | Singleton $`s`$ if $`S_5=s^5`$ |
| Odd | $`D_3\ne0`$ | Try a triple |

For a pair $`a,b`$, $`D_3=a\cdot b\cdot s`$ and $`sD_5=D_3 S_3`$. Check the second identity, then solve $`z^2\oplus z=D_3/s^3`$ as in [PAIR3](02-gf64-pair3-and-artin-schreier.md). The roots give $`sz`$ and $`sz\oplus s`$.

For three distinct locators $`a,b,c`$ the product below cannot vanish.

```math
D_3=(a\oplus b)(a\oplus c)(b\oplus c).
```

Translate each locator $`x`$ to $`w=x\oplus s`$. Now the three translated roots XOR to zero. Their monic cubic has no quadratic term.

```math
\begin{gathered}
w^3\oplus p w\oplus q=0,\\
p=D_5/D_3,\quad q=D_3.
\end{gathered}
```

### Where do the coefficients and roots come from?

The translated roots are the three pairwise XORs, so their product is $`D_3`$. Their fifth powers XOR to $`D_5`$ by expanding $`(x\oplus s)^5`$.

Multiply the cubic by $`w^2`$ and sum over the roots. The squared terms cancel, leaving $`D_5=pD_3`$.

When $`p=0`$, take the three cube roots of $`q`$ if they exist. Otherwise set $`w=t\oplus p/t`$. Then $`y=t^3/q`$ obeys

```math
y^2\oplus y=p^3/q^2.
```

The solver tries this quadratic, takes a checked cube root of $`qy`$ and uses the three cube roots of unity to generate candidates. Translate back by $`s`$, check distinctness and reproduce all three moments.

## Why record each peel?

A larger population may mimic any small one. [The peeling code](../../src/core/ocelot_sync_plane1.cpp) tests the routing prefix and available check bits, tries singles and pairs before triples, and links each tentative recovery to its cells in both trees. Peeling updates both trees and the residual head.

A later split can contradict a stored deduction. The decoder can undo affected deductions, freeze a suspect cell and retry. It can also replay the stored splits after using the same memory for the payload solver.

These are bounded recovery attempts. No cell solve by itself authorizes output.

## How often can two names coincide?

The full shuffle is one-to-one. Its first six bytes need not be. Under a **uniform random permutation model**, a particular pair of distinct keys shares a locator with probability

```math
p_K=\frac{2^{8K-48}-1}{2^{8K}-1}\lt 2^{-48}.
```

For $`d`$ differing keys, a union bound gives at most $`\binom d2 2^{-48}`$, about $`1.78\times10^{-5}`$ at 100,000 differences. This estimates a possible **decoding failure** under the model. It says nothing about the probability of publishing a wrong answer.

Equal locators can cancel in every locator sum. The [next chapter](06-grouped-payload-and-orientation.md) explains how the receiver checks the reassembled full keys. A fresh session changes the mapping when a retry is needed.
