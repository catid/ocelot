# 1. Which cells does a key visit?

[Chapter index](../../math_details.md) · [Worked example](../../codec_details.md) · [Next · Pair recovery](02-gf64-pair3-and-artin-schreier.md)

In the two-cell example, key `02` visits cells `0 → 4 → 9`. How can a sender build cell 9 without first testing every key against cells 1 through 8?

**Generate the next hit directly.** Both peers derive the same cursor from the key. The sender follows it on insertion and the decoder replays it to check that a proposed key visits the cell that produced it.

## Why make later cells sparser?

Suppose $`d`$ keys differ and every key independently hits row $`k`$ with probability $`\rho(k)`$. The expected number of residual keys there is $`d\rho(k)`$. A row with mean occupancy near one or two is useful to [PAIR3](02-gf64-pair3-and-artin-schreier.md).

A schedule with $`\rho(k)`$ roughly proportional to $`1/k`$ reaches this range at different positions for different gaps. In that model a prefix of $`m`$ cells costs about $`O(\log m)`$ visits per key. It gives no fixed upper bound on the number of cells needed to finish a particular set.

Let $`F`$ be positive and strictly increasing. Set the probability of a miss at cell $`k \ge 1`$, conditional on the preceding history, to $`F(k-1)/F(k)`$.

Every key starts at cell 0. From a hit at $`i`$ the probability of passing $`j`$ is

```math
\Pr[J \gt j \mid i]
= \prod_{k=i+1}^{j}\frac{F(k-1)}{F(k)}
= \frac{F(i)}{F(j)}.
```

All the middle factors cancel. One uniform draw $`U \in (0,1)`$ therefore selects the next cell by the bracket

```math
F(j-1) \lt F(i)/U \le F(j).
```

The harmonic schedule implements the discrete bracket. The three Beta schedules approximate an inverse power using fixed-point tables. The table entries and shifts determine interoperability.

## Where does the draw come from?

For the set stream, the item hash supplies two 64-bit words. The low word initializes `state` and the high word with bit 0 set gives `inc`. Each jump uses [`splitmix64_step_one`](../../src/internal/ocelot_q24_tables.hpp), with unsigned arithmetic wrapping at 64 bits.

```text
state = state + inc
z = (state XOR (state >> 30)) × 0xbf58476d1ce4e5b9
z = (z XOR (z >> 27)) × 0x94d049bb133111eb
u = z XOR (z >> 31)
```

The odd increment visits every possible state before repeating. The cursor stops much sooner, at the end of the requested prefix or when the sampler returns `OCELOT_CELL_END` (`0xffffffff`). A zero draw returns this sentinel immediately.

Bits 5 and 4 of the [stream flags](../../code_math.md#set-stream) select the schedule. Prefix each name below with `OCELOT_SCHED_` in C. The offset $`c`$ shifts the starting point of the Beta curve.

| Schedule | Bits 5–4 | Rule | $`c`$ |
| --- | --- | --- | ---: |
| `AUTO` | `00` | Beta 1.50 | 1 |
| `BETA_120` | `01` | Beta 1.20 | 1 |
| `BETA_162` | `10` | Beta 1.62 | 1.5 |
| `HARMONIC` | `11` | Exact quadratic bracket | — |

[`ocelot_resolve_schedule`](../../src/core/ocelot_sampler.hpp) reads the schedule bits independently of the cell profile. `AUTO` selects a fixed table. It doesn't estimate $`d`$ from the keys.

The [public header](../../include/ocelot.h) recommends considering Beta 1.20 when a large gap is expected. Longer skips reduce writes but also change how often small residual sets get useful cells.

## Can we reproduce the jump from 0 to 4?

For key `02` in the [opening example](../../codec_details.md), `state = 0x23be99c3816849fb` and `inc = 0xfe238e6d62f544d3`. The first draw is `0x19fde67ce2c36fd6`.

Normalize the draw by shifting its first 1 to the high bit. The number of leading zeros gives index $`e`$. The next eight bits give $`m`$.

```math
\begin{aligned}
e &= \mathrm{clz}_{64}(u),\\
m &= ((u \ll e) \gg 55) \mathbin{\&} \mathtt{0xff}.
\end{aligned}
```

| Computation in `next_cell_q24` | Result |
| --- | ---: |
| Index pair | `e = 3`, `m = 159` |
| `kSchedE_Beta150Est[3]` | 67,108,864 |
| `kSchedM_Beta150Est[159]` | 37,663 |
| `q = (E[e] × M[m]) >> 15` | 77,133,824 |
| `q − 2²⁴` | 60,356,608 |
| `1 + ((2 × 60,356,608) >> 25)` | **4** |

The next draw, `0x5c50dcf8ff965d80`, takes cell 4 to cell 9. The first jump alone tells the decoder that `02` cannot be a singleton in cell 1.

### Why are there two shifts and a mandatory increment?

Use $`F(k) \approx (k+c)^\beta`$. Write $`U=u/2^{64}=2^{-e-1}(1+f)`$. The desired scale factor separates into an exponent and a mantissa.

```math
U^{-1/\beta}=2^{e/\beta}
\left(\frac{2}{1+f}\right)^{1/\beta}
\approx\frac{E[e]M[m]}{2^{39}}.
```

The [constants](../../src/core/ocelot_dispatch.cpp) use a 64-entry Q24 exponent table and a 256-entry Q15 mantissa table, 512 bytes each. The first shift discards 15 fractional bits. The next computes the extra distance with $`2c`$ represented as an integer.

```math
\begin{aligned}
q &= \left\lfloor E[e]M[m]/2^{15}\right\rfloor,\\
j &= i+1+\left\lfloor
\frac{(2i+2c)\max(q-2^{24},0)}{2^{25}}
\right\rfloor.
\end{aligned}
```

Even at the smallest scale the cursor advances by one. `next_cell_q24` uses a wide product for $`e \ge 28`$ and checks both shifted products for overflow.

Indices past `OCELOT_MAX_CELL` (`0xfffffffe`) saturate to the sentinel. Regenerating the tables from real powers or moving a rounding step can change the result.

## What makes the harmonic jump exact?

Choose $`F(k)=(k+1)(k+2)`$. Then the chance of a hit in the ideal model is $`1-k/(k+2)=2/(k+2)`$. Starting at zero, the chance of missing the next two cells is $`(1/3)(2/4)=1/6`$.

For a nonzero 64-bit draw the desired $`j`$ is the first index with $`uF(j)\ge 2^{64}F(i)`$. Subtracting one before division handles equality at the upper endpoint.

```math
\begin{gathered}
q=\left\lfloor\frac{2^{64}F(i)-1}{u}\right\rfloor,\\
j(j+1)\le q\lt(j+1)(j+2).
\end{gathered}
```

For example, $`i=0`$ and $`u=2^{62}`$ give $`q=7`$. The bracket is $`6\le 7\lt12`$, so the next hit is 2. [`ocelot_next_cell`](../../src/core/ocelot_sampler.hpp) computes the integer square root $`s`$ of $`q`$ and chooses $`s`$ if $`s(s+1)\le q`$, otherwise $`s-1`$.

<details>
<summary>How are finite draws and the last cell handled?</summary>

With a uniformly sampled 64-bit word including zero, survival past a representable $`j\ge i`$ is $`\lceil 2^{64}F(i)/F(j)\rceil/2^{64}`$. This differs from the real ratio by less than $`2^{-64}`$. This rounding statement applies to the harmonic bracket only.

The numerator is a 128-bit pair with high word `F(i) − 1` and all low bits set. The walk ends if $`u \lt F(i)`$ because the quotient would overflow 64 bits. It also ends if $`q \ge (2^{32}-1)2^{32}`$ because the next index would reach or pass the sentinel.

For a finite prefix of $`m`$ cells, `ocelot_next_cell_bounded` can test $`u\,m(m+1) \lt 2^{64} F(i)`$ before dividing. That tells it the jump would leave the prefix. Follow the API contract and give harmonic peers the same resolved `max_cells`.

</details>

## Why can the builder reorder these visits?

Each key contributes an XOR vector and signed modular totals. Both operations are associative and commutative. The stream builder can therefore process all visits in a 512-cell range together, save the first visit beyond it and resume later.

[`ocelot_accum_keys_into_sketch`](../../src/core/ocelot_slab_builder.cpp) takes a direct path for eligible Beta tables up to 512 KiB. The [SIMD guide](../../simd_details.md) explains how to combine private worker tables and when to switch to the slab walk.

[Sampler.lean](../../proofs/ocelot_bounds/OcelotBounds/Sampler.lean) proves the telescoping identities, cell-0 fold, bracket properties and bounds, plus progress and monotonicity given ordered Q24 inputs. [The scalar tests](../../tests/test_scalar_core.cpp) exercise the concrete tables and arithmetic. Those are different checks from a proof of the distribution of a keyed cursor.
