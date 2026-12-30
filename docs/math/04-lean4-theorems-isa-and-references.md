# 4. What can we prove about a decoded answer?

[Peeling and verification](03-pinsketch-peeling-and-vtc.md) · [Chapter index](../../math_details.md) · [Next · One-way sync](05-rateless-sync-haar-bch3.md)

Consider the four numbers 4, 7, 9 and 10. Their XOR is zero because both pairs XOR to 3. Can you put a plus or minus sign in front of each number and get a sum of zero?

The total is 30, so one side would need to sum to 15. No subset does. All 16 signed sums are also nonzero modulo 2¹²⁸.

That's the entire witness in [`vtc128_breaks_f2_kernel`](../../proofs/ocelot_bounds/OcelotBounds/BchPairCell.lean). It shows why a modular sum can catch a discrepancy that XOR misses. It says nothing about the probability of a collision for arbitrary inputs.

## What does a successful check imply?

Let $`D(x)`$ be the true signed weight of key $`x`$ in A minus B, $`C(x)`$ the proposed weight and $`H(x)`$ the stream verification word. The residual test includes

```math
\sum_{x\in U}\bigl(D(x)-C(x)\bigr)H(x)
\equiv 0 \pmod {2^{128}}.
```

The universe $`U`$ contains the input and candidate keys. In [Summary.lean](../../proofs/ocelot_bounds/OcelotBounds/Summary.lean), `vtcCommitAccepts` requires well-formed lists and a zero residual observation. Each list must be free of duplicates, the two must be disjoint and both must stay inside the universe.

[`decoder_commit_exact_or_collision`](../../proofs/ocelot_bounds/OcelotBounds/Summary.lean) then gives two possibilities.

| If… | Then… |
| --- | --- |
| Every signed weight matches | The lists are precisely A-only and B-only. |
| At least one weight differs | The nonzero discrepancy has zero modular sum. |

The stronger conclusion uses `Sep_H`. This hypothesis says the observations distinguish the true weights from the proposed weights whenever they differ. It's what converts zero residual into equality.

<details>
<summary>Why require well-formed lists?</summary>

Put key 5 in both result lists. Its net weight is zero. If the key is common, that weight is right and both list entries are wrong.

Disjointness rules this out. Uniqueness also prevents repeated output entries from being treated as a single membership fact.

The [production refinement](../../proofs/ocelot_bounds/OcelotBounds/Summary.lean) for packed counts and an optional commitment is separate from the audited list. See [the wire reference](../../code_math.md) for the actual count and tag widths.

</details>

## Which other results are checked?

The [Lean inventory](../../proofs/ocelot_bounds/README.md) links **42 named statements** in 11 modules. [AxiomAudit.lean](../../proofs/ocelot_bounds/AxiomAudit.lean) checks the 39 primary and 3 supplemental names, their union and the transitive axioms they use.

| Question | Audited | Scope |
| --- | ---: | --- |
| [Can a skip go backwards?](01-skip-samplers-and-radix-slab.md) | 6 | Integer identities, bracket hypotheses, width bounds and ordered inverse factors |
| [Are these the two roots?](02-gf64-pair3-and-artin-schreier.md) | 11 | GF(2⁶⁴), cubic identity, distinct locators, limb recovery and a 32-bit tag test |
| [What survives a peel?](03-pinsketch-peeling-and-vtc.md) | 11 | Residual invariants, PinSketch, count bytes and conditional acceptance |
| [Can B reconstruct both children?](05-rateless-sync-haar-bch3.md) | 4 | Valid prefixes, zero parity and GF(2⁴⁸) arithmetic |
| [Can B infer a direction?](06-grouped-payload-and-orientation.md) | 2 | The mod-4 equation and individual binary row operations |
| [Can a mutation look like two keys?](07-kv-multiset-and-page-delta-sync.md) | 5 | Singleton moments, two distinct locators with nonzero weights, multiset arithmetic and record sums |
| [Can we repair a page uniquely?](07-kv-multiset-and-page-delta-sync.md#why-do-two-rows-fix-one-sub-block) | 3 | Isolated linear contribution, distinct byte-field locators and bounded change weight |

For example, the page theorem compares **two** proposed changes of weight at most $`t`$ each. Matching $`2t`$ syndrome rows forces equality. It gives no promise of sparse recovery for a change with $`t+1`$ affected sub-blocks.

## Where do implementation checks take over?

Lean checks the definitions in the proof project. Translating them to packed bytes, vector instructions and a stateful API is a separate engineering task.

| What you want to check | Where to look |
| --- | --- |
| Polynomial reduction and packed observations | [Scalar tests](../../tests/test_scalar_core.cpp) · [GF(2⁴⁸) tests](../../tests/test_sync_gf48.cpp) |
| Identical answers across processors | [Kernel dispatch](../../simd_details.md#which-kernel-will-run) · [Known-answer tests](../../tests/test_simd_kats.cpp) · [ISA audit](../../scripts/audit_isa.py) |
| Frame fields, ordering and workspaces | [Wire and kernel reference](../../code_math.md) · [Sync frames](../../tests/test_sync_wire.cpp) · [Arena sizes](../../tests/test_sync_arena.cpp) |
| Conditional results in a complete session | [Stream and sync tests](../../tests/test_adversarial_fuzz.cpp) · [KV tests](../../tests/test_kv_sync.cpp) · [Page tests](../../tests/test_page_sync.cpp) |
| How many frames and how much time | [Measurements](../../BENCHMARKS.md) · [Reproduction commands](../../bench/README.md) |

The audit establishes no distribution for hashes or keys, no guarantee that a given prefix has enough rank and no upper bound on wall-clock time. The stream theorem above models one 128-bit sum. [One-way sync](06-grouped-payload-and-orientation.md#when-can-the-application-trust-the-result) checks two separate 64-bit sums.

## Where did the ideas come from?

The papers below explain the building blocks. Ocelot's [specific frame layouts](../../code_math.md) and [decode rules](../../codec_details.md) belong to this implementation.

### Reconciliation

- <a id="ref-eguv11"></a>Eppstein, Goodrich, Uyeda and Varghese, [What's the Difference? Efficient Set Reconciliation Without Prior Context](https://doi.org/10.1145/2043164.2018462), and Goodrich and Mitzenmacher, [Invertible Bloom Lookup Tables](https://arxiv.org/abs/1101.2245). Start here for cancellation and peeling.
- <a id="ref-yang24"></a>Yang, Gilad and Alizadeh, [Practical Rateless Set Reconciliation](https://arxiv.org/abs/2402.02668). Explains why progressively sparser symbols are useful when the gap is unknown.
- <a id="ref-rbsr22"></a>Meyer, [Range-Based Set Reconciliation](https://arxiv.org/abs/2212.13567). Describes exchanging fingerprints of ordered ranges.
- <a id="ref-drs04"></a>Dodis, Reyzin and Smith, [Fuzzy Extractors](https://doi.org/10.1007/978-3-540-24676-3_31), and <a id="ref-dors08"></a>Dodis, Ostrovsky, Reyzin and Smith, [the journal treatment](https://doi.org/10.1137/060651380). See the set-difference construction for PinSketch.
- <a id="ref-erlay19"></a>Naumenko and colleagues, [Bandwidth-Efficient Transaction Relay for Bitcoin](https://arxiv.org/abs/1905.10518). An example of reconciliation in a peer-to-peer protocol.

<details>
<summary>Which references cover the arithmetic and hash functions?</summary>

- Itoh and Tsujii, [A Fast Algorithm for Computing Multiplicative Inverses in GF(2ᵐ) Using Normal Bases](https://www.sciencedirect.com/science/article/pii/0890540188900247). See [Chapter 2](02-gf64-pair3-and-artin-schreier.md) for the polynomial basis used here.
- [Efficient Dense Gaussian Elimination over the Finite Field with Two Elements](https://arxiv.org/abs/1111.6549) explains the use of precomputed row combinations in binary elimination.
- <a id="ref-siphash12"></a>Aumasson and Bernstein, [SipHash](https://eprint.iacr.org/2012/351).
- <a id="ref-fips197"></a>NIST, [Advanced Encryption Standard (FIPS 197)](https://csrc.nist.gov/pubs/fips/197/final).
- <a id="ref-mmo85"></a>Matyas, Meyer and Oseas, *Generating Strong One-Way Functions with Cryptographic Algorithm*, IBM Technical Disclosure Bulletin, 1985. See the [stream implementation](../../src/kernels/ocelot_kernels_scalar.cpp) for AES-128-MMO.

</details>
