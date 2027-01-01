# Ocelot math by question

The [five-minute overview](math.md) follows a difference from cancellation to verification. The [scalar guide](codec_details.md) works through real bytes. Use the chapters here to derive one step or check its assumptions.

## Which calculation do you want to reproduce?

| Chapter | Start with this question | Follow it to… |
| --- | --- | --- |
| [1 · Skip samplers](docs/math/01-skip-samplers-and-radix-slab.md) | Why does key `02` jump from cell 0 to cell 4? | SplitMix64, Q24 × Q15 rounding, the harmonic integer bracket and 512-cell slabs |
| [2 · PAIR3](docs/math/02-gf64-pair3-and-artin-schreier.md) | How can `01` and `07` give the keys `02` and `03`? | Binary field arithmetic, the Artin–Schreier equation, the trace test and wide keys |
| [3 · PinSketch and peeling](docs/math/03-pinsketch-peeling-and-vtc.md) | What if a key is zero or two signs fit? | Power sums, reciprocal roots, the universal count, tag checks and verification |
| [4 · Lean and references](docs/math/04-lean4-theorems-isa-and-references.md) | What does a successful check prove? | The hypotheses of 42 audited statements, implementation tests and source papers |
| [5 · One-way locators](docs/math/05-rateless-sync-haar-bch3.md) | Why send only part of one child in a split? | Reversible shuffling, global odd powers, two Haar trees, BCH triples and rollback |
| [6 · Payload and direction](docs/math/06-grouped-payload-and-orientation.md) | Which bytes complete each key, and who has it? | Grouped row elimination, byte-field completion, mod-4 counts and workspace sizing |
| [7 · Maps, multisets and pages](docs/math/07-kv-multiset-and-page-delta-sync.md) | What survives when the key stays the same? | Value weights, prime-field counts and shared locators for dense page repair |

## How do the symbols map to the API?

For the set APIs, A sends and B decodes. The result describes how to turn B into A. In page patch mode B sends the **request** and A sends the **patch**.

| Symbol | Meaning |
| --- | --- |
| $`A\setminus B`$ | `remote_only`, the keys B needs to add |
| $`B\setminus A`$ | `local_only`, the keys B needs to remove |
| $`d=\lvert A\mathbin{\triangle}B\rvert`$ | Total number of differing keys, the two counts added together |
| $`K`$ | `key_bytes`. Stream and KV take 4, 8, 16 or 32. Sync takes 8, 16 or 32. |
| $`u,v`$ | Six-byte sync locator and remaining payload, both taken from the shuffled key |
| $`P=K-6`$ | Payload width of 2, 10 or 26 bytes |
| $`S_j`$ | Power sum of degree $`j`$. In a map the contribution is weighted by the record. |
| $`t`$ | Page repair budget in sub-blocks. In patch mode it applies after explicit replacements. |

A map mutation is one changed key even though it affects both sides. A signed multiset delta of +5 is also one changed key. Page capacity counts dirty pages separately from the sub-block budget inside each page.

## Which arithmetic belongs to which operation?

In a binary field, ⊕ adds coefficient bits without carries. A hex value gives the reduction polynomial. For the two large fields the table omits the leading bit.

| Where | Arithmetic | Reduction or modulus |
| --- | --- | --- |
| PAIR3, PinSketch, map weights and page locators | GF(2⁶⁴) | Low part `0x1B` |
| Sync locator moments | GF(2⁴⁸) | Low part `0x2D` |
| Sync sparse rows | GF(2) | XOR |
| Sync dense completion | GF(256) | `0x11B` |
| Page syndromes | GF(256) | `0x11D` |
| Multiset moments | Prime field | $`2^{61}-1`$ |
| Stream, KV and page verification | Wrapping addition | One sum modulo 2¹²⁸ |
| Sync verification | Wrapping addition | Two sums, each modulo 2⁶⁴ |

For example, multiplication by `02` shifts `80` up to degree eight. Reduction gives `1B` for sync completion and `1D` for page repair. A test using only low-degree products would miss the distinction.

<details>
<summary>How do I turn the hex values into polynomials?</summary>

Read bit $`j`$ as the coefficient of $`T^j`$. The low part `0x1B` has bits 4, 3, 1 and 0 set. Add the leading term for the field width to get the full polynomial.

| Field | Polynomial |
| --- | --- |
| Stream | $`T^{64}+T^4+T^3+T+1`$ |
| Sync locators | $`T^{48}+T^5+T^3+T^2+1`$ |
| Sync bytes | $`T^8+T^4+T^3+T+1`$ |
| Page bytes | $`T^8+T^4+T^3+T^2+1`$ |

</details>

## Where are the implementation details?

- [Wire and kernel reference](code_math.md) lists byte offsets, profile widths, flags and the 19 kernel functions.
- [SIMD guide](simd_details.md) shows how the same calculations are batched and dispatched.
- [Usage guide](docs/USAGE.md) explains parameter choices, progress, memory ownership and retries.
- [Lean project](proofs/ocelot_bounds/README.md) gives the exact theorem names and build commands.
- [Benchmarks](BENCHMARKS.md) report measured stopping points and timings.
