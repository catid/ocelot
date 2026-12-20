# Chapter 4 — 33 Audited Lean 4 Theorems, ISA Primitives & Wire Layout

*[Back to `math_details.md`](../../math_details.md) | [Prev: Chapter 3](03-pinsketch-peeling-and-vtc.md) | [Next: Chapter 5](05-algebraic-sync-slpb8-sr-irs-and-gf4.md) | [Overview](../../math.md)*

---

## 4.1 Complete 33-Theorem Lean 4 Ledger (`proofs/ocelot_bounds/`)

All `33` audited theorems (`30` primary advertised theorems in `proofs/ocelot_bounds/README.md` + `3` supplemental theorems in `AxiomAudit.lean`) are checked directly inside the pure Lean 4 kernel (`leanprover/lean4:v4.35.0-rc2`, **zero Mathlib / zero external dependencies**, **`0` `sorry`s**, built with `lake build -KleanArgs=-DwarningAsError=true`, and verified by a compile-time `Lean.collectAxioms` metaprogram in `AxiomAudit.lean` rejecting any axiom outside `[propext, Quot.sound, Classical.choice]`). The Scope column preserves each theorem's exact mathematical hypotheses and abstraction boundary:

| # | Lean Module | Theorem Identifier | Mathematical Statement & Exact Scope |
| :---: | :--- | :--- | :--- |
| 1 | `Sampler.lean` | `sampler_monotone_telescopes` | General survival product telescopes to $`F(i)/F(i+s)`$ |
| 2 | `Sampler.lean` | `sampler_nonhit_telescopes` | Yang Harmonic exact identity $`\prod (1 - 2/(k+2)) = (i+1)(i+2)/((i+s+1)(i+s+2))`$ |
| 3 | `Sampler.lean` | `sampler_cell_zero_universal` | Abstract initial-cell model: every key hits `cell[0]` ($`S_1`$ & signed count) |
| 4 | `Sampler.lean` | `sampler_isqrt_step_monotone` | Uniqueness & strict forward progress ($`i + 1 \le j`$) under valid bracket hypotheses |
| 5 | `Sampler.lean` | `sampler_step_no_overflow` | Exact 64/128-bit range & sentinel bounds ($`j \le 2^{32}-2 \lt \mathtt{0xFFFFFFFF}`$) under numerator bound |
| 6 | `Gf64Poly0x1B.lean` | `irreducible_x64_x4_x3_x_1` | $`P(T) = T^{64} + T^4 + T^3 + T + 1`$ (`0x1B`) is irreducible over $`\mathbb{F}_2[T]`$ |
| 7 | `Gf64Poly0x1B.lean` | `gf64_0x1b_clmul_reduction_exact` | Exact equivalence of 2-CLMUL + `kGf64RedTopNib[16]` & SWAR squaring across all 128-bit reducer inputs |
| 8 | `Gf64Poly0x1B.lean` | `gf64_0x1b_frobenius_linear` | Characteristic-2 Frobenius endomorphism $`(a \oplus b)^2 = a^2 \oplus b^2`$, $`(ab)^2 = a^2 b^2`$ |
| 9 | `Gf64Poly0x1B.lean` | `gf64_0x1b_trace_eq_bit63_xor_bit61` | $`\mathrm{Tr}_{\mathbb{F}_{2^{64}}/\mathbb{F}_2}(h) = h_{63} \oplus h_{61}`$ (`0xA000000000000000`) across all $`2^{64}`$ elements |
| 10 | `Gf64Poly0x1B.lean` | `gf64_0x1b_artin_schreier_right_inverse` | Verbatim production `kArtinSchreierH[64]` solves $`u^2 \oplus u = h`$ iff $`\mathrm{Tr}(h)=0`$, with $`u_0 = 0`$ & $`\ker = \{0,1\}`$ |
| 11 | `Gf64Poly0x1B.lean` | `gf64_0x1b_field_mul_inv` | Production 10-mul + 63-sq Itoh–Tsujii chain `gf64_inv` satisfies $`\forall a \ne 0,\, a \cdot a^{-1} = 1`$ |
| 12 | `Peeling.lean` | `sketch_difference_cancel` | Abstract projected-sketch cancellation of $`A \cap B`$ across `keyXor`, `s3Xor`, `tagSum`, `count`, `globalS3`, `globalVtc` |
| 13 | `Peeling.lean` | `peel_singleton_preserves_residual` | Subtracting a valid signed singleton $`(x_0, \epsilon)`$ preserves residual invariant & drops support by `1` |
| 14 | `Peeling.lean` | `peel_pair_preserves_residual` | Subtracting a valid signed pair $`\{(x_0,\epsilon_x),(y_0,\epsilon_y)\}`$ preserves residual invariant & drops support by `2` |
| 15 | `Peeling.lean` | `zero_residual_complete` | Completeness of zero-residual termination & conditional soundness under separation boundary $`\operatorname{Sep}_H(D, C)`$ |
| 16 | `BchPairCell.lean` | `bch_cubic_identity_and_nonzero_sum` | $`a \ne b \iff s_1 = a \oplus b \ne 0`$ and $`s_3 \oplus s_1^3 = s_1 a b = s_1 a^2 \oplus s_1^2 a`$ |
| 17 | `BchPairCell.lean` | `bch_artin_schreier_unique_pair` | Exact `PAIR3` recovery $`\{a, b\} = \{s_1 u, s_1(u \oplus 1)\}`$ via $`H_{\mathrm{AS}}`$ with $`\mathrm{Tr}(h) = 0`$ |
| 18 | `BchPairCell.lean` | `additive_checksum_breaks_swap_symmetry` | Over $`\mathbb{Z}/2^{32}\mathbb{Z}`$, $`t_a - t_b \not\equiv t_b - t_a \iff 2(t_a - t_b) \not\equiv 0 \pmod{2^{32}}`$ (exceptions $`0, 2^{31}`$) |
| 19 | `BchPairCell.lean` | `vtc128_breaks_f2_kernel` | Explicit 4-element $`\mathbb{F}_2`$-XOR kernel witness (`(4, 7, 9, 10)`) rejected across all 16 sign assignments by $`\mathbb{Z}/2^{128}\mathbb{Z}`$ `G_vtc` |
| 20 | `BchPairCell.lean` | `multi_limb_whitened_linear_recovery` | 1-round Feistel bijection & closed-form upper-limb recovery $`a_\ell = (M_\ell \oplus \tilde{b}_0 \Delta_\ell) s_1^{-1}`$ for $`\tilde{a}_0 \ne \tilde{b}_0`$ |
| 21 | `PinSketch.lean` | `pinsketch_odd_sum_cancel_and_even_square` | $`S_k(A) \oplus S_k(B) = S_k(A \bigtriangleup B)`$ and $`S_{2k}(\Delta) = S_k(\Delta)^2`$ |
| 22 | `PinSketch.lean` | `pinsketch_distinct_roots_unique` | Exact reciprocal locator characterization $`C_R(z^{-1}) = 0 \iff z \in R`$ over $`\mathbb{F}_{2^{64}}^\times`$ |
| 23 | `PinSketch.lean` | `pinsketch_bch_key_equation` | Newton/BCH syndrome annihilation $`\bigoplus_{j=0}^{d'} C_j S_{s+1+d'-j}(R) = 0`$ |
| 24 | `PinSketch.lean` | `pinsketch_zero_key_and_cell0_crosscheck` | Abstract signed-count model: invisibility of `key == 0` to positive $`S_{k+1}`$ & recovery of $`D(0)`$ via `cell[0].count` |
| 25 | `Summary.lean` | `decoder_commit_exact_or_collision` | Abstract exact-or-collision commit theorem: zero residual sketch yields exact $`A \setminus B`$ / $`B \setminus A`$ (under `WellFormedDiffLists`) or witnesses a 128-bit $`G_{\mathrm{vtc}}`$ collision |
| 26 | `V2SlpbSrIrs.lean` | `v2_sr_irs_palindrome_halves_muls` | Constructs centered RS $`g_r(Z)`$ over $`\mathbb{F}_{2^8}`$ (`0x11B`, root `0x03`) and proves $`g_{r,0}=g_{r,r}=1`$, $`g_{r,k}=g_{r,r-k}`$ directly ($`1 \le r \le 31`$, `0` `h_pal` assumption) plus ideal `240 B`, cached small `110 B`, populated `790 B`, and physical `1,984 B` ($`\lt 2,048`$ B) cache sizes |
| 27 | `V2SlpbSrIrs.lean` | `v2_factored_frobenius_bridge_invertible` | Certifies literal 8-step Cantor basis `{0x01, 0xBC, 0x5C, 0x0C, 0xAE, 0x5A, 0x0E, 0x84}`, concrete `72 B` `kV2FrobLch` (`sizeof == 72`) inversion (`0` `h_inv` assumption), full 8-stage ascending triangular roundtrip & prefix commutation across $`m \le 256`$, and $`\le 4,608 \lt 256^2`$ muls |
| 28 | `V2SlpbSrIrs.lean` | `v2_gf4_nullspace_orthogonality_soundness` | $`\mathbb{F}_4`$ field laws, Subspace-MUSIC residual cancellation, isolated & full-row-rank multi-column identification ($`\mathbb{F}_4`$ crumb right-selector), and explicit dependent-payload counterexample |
| 29 | `V2SlpbSrIrs.lean` | `v2_mod4_sign_delta_recovers_orientation` | $`\mathbb{Z}/4\mathbb{Z}`$ intersection cancellation, singleton orientation ($`1 \ne 3`$), and same-sign pair detection ($`1+1 = 3+3 = 2 \ne 0`$) |
| 30 | `V2SlpbSrIrs.lean` | `v2_oc20_slpb8_1rtt_wire_bytes_exact` | Exact `OCSY` `SLPB-8` Stage-1 `1K` (`1,220 B`), `Flight-1` (`1,660 B`), default `1-RTT` `1K` (`R=996, n_cube=20` -> `7,858 B` $`\lt 8 \cdot 996`$ B), parameterized `(R, n_cube)` (`n_cube=24` -> `7,882 B`), and default `10K` (`41,231 B`) wire sizes |
| 31 | `Sampler.lean` | `q24_step_progress_and_monotone` | Production `Q24*Q15` transition law guarantees strict forward progress ($`i + 1 \le \mathrm{next}`$), global monotonicity in $`q_{24}`$, and sentinel ceiling $`\le \mathtt{0xFFFFFFFF}`$ |
| 32 | `PinSketch.lean` | `cnt8_signed_unit_injective` | Modular `cnt8` (`BitVec.ofInt 8`) injectivity on $`\{-1, 0, +1\}`$ preserving unique `D(0)` recovery on packed 8-bit count profiles |
| 33 | `Summary.lean` | `candDiffWeight_eq_iff_exact_sets` | Disjointness (`WellFormedDiffLists`) lifts signed weight equality to exact directional set membership ($`x \in \mathrm{candAOnly} \iff x \in A \setminus B`$, $`x \in \mathrm{candBOnly} \iff x \in B \setminus A`$) |

---

## 4.2 9 Isolated Per-ISA Kernel Translation Units

Every backend compiles as an isolated translation unit (`-fno-exceptions -fno-rtti -fno-lto`, `0` `.init_array` runtime constructors, `0` hot-path allocations, per-function `.su <= 12,288 B`, exact `59/59` `@@OCELOT_1.0` C99 ABI exports: `4` common `ocelot_*` + `35` `ocelot_stream_*` + `20` `ocelot_sync_*`) implementing all `13` functions of `OcelotKernelTable` (`9` streaming slots + `4` algebraic-sync slots `v2_feistel_vtc_batch`, `v2_sr_irs_encode_planes128`, `v2_gf256_mul_xor_batch`, and `v2_gf4_nullspace_scan`). Bit-exact wire equivalence is verified across all `6` live x86-64 backends in `test_simd_kats`; baseline `ARMv8.0-A` NEON, `ARM64` `PMULL+AES` (fail-closed Linux `HWCAP` / Apple `sysctlbyname` gating), and decoupled `WASM SIMD128` (`OCELOT_HAS_KERNEL_WASM_SIMD128` keeping baseline `ocelot_dispatch.o` non-SIMD, live-executed on Node.js V8 resolving `OCELOT_ISA_WASM_SIMD128` bit-identical to scalar) are cross-compiled and disassembly-audited:

| Kernel TU (`src/kernels/`) | Target Flags & Isolation Guarantee | Core Field, PRF & Ingestion Primitives |
| :--- | :--- | :--- |
| `ocelot_kernels_scalar.cpp` | Baseline GPR-only (`-mno-sse` / `+nosimd+nocrypto`) | Slice-by-4 `GF(2^64)`, `kGf64SqByte` SWAR sq, `kArtinSchreierNib`, scalar AES-128-MMO & SipHash-2-4-128 |
| `ocelot_kernels_ssse3.cpp` | `-mssse3 -mpclmul` (`0` SSE4, `0` AES-NI, `0` VEX/EVEX) | 128-bit `PCLMULQDQ` `GF(2^64)` mul/cube, `PSHUFB` nibble LUTs, 128-bit homomorphic cell combine |
| `ocelot_kernels_avx2.cpp` | `-mavx2 -mpclmul -maes -mbmi -mbmi2 -mlzcnt -mpopcnt` (`0` EVEX/GFNI/VAES) | 128-bit `AES-NI` 4-way interleaved MMO, `PCLMULQDQ`, AVX2 4-lane SplitMix64 & cell combine, `LZCNT` Q24 |
| `ocelot_kernels_avx2_gfni.cpp` | `+gfni +vpclmulqdq +vaes -mno-avx512f` (VEX-only, `0` `%zmm`) | 256-bit `VAES` MMO, 256-bit `VPCLMULQDQ`, pure-binary `VGF2P8AFFINEQB` `H_AS` (`16` affine insns per `8` solves) |
| `ocelot_kernels_avx512.cpp` | `-mavx512{f,bw,vl,dq} -mvpclmulqdq -maes` (`0` GFNI/VAES, `0` `%zmm` spills) | 512-bit `VPCLMULQDQ` (4×64-bit mul/cube), `AES-NI`, 8/16-lane AVX-512 SplitMix64 + `VPGATHERQQ` + `VPEXPANDQ/D` |
| `ocelot_kernels_avx512_gfni_vaes.cpp` | `+avx512{f,bw,vl,dq} +vpclmulqdq +vaes +gfni` (`0` `%zmm` spills) | 512-bit `VAES` (16-way AES-128-MMO), 512-bit `VPCLMULQDQ`, pure-binary `VGF2P8AFFINEQB` (`8` affine insns per `8` solves), 16-lane `ingest_q24_stream` |
| `ocelot_kernels_neon_v80.cpp` | `-march=armv8-a+simd+nocrypto` (`0` PMULL64, `0` AES, `0` SHA3, `0` SVE, `0` Q spills) | 57-`vmull_p8` byte-sliced 4+4 Karatsuba `GF(2^64)` mul, 17-`vmull_p8` square, NEON `vqtbl1q_u8` LUTs |
| `ocelot_kernels_neon_pmull.cpp` | `-march=armv8-a+simd+crypto` (runtime-gated `HWCAP_PMULL & HWCAP_AES`, `0` Q spills) | Hardware `vmull_p64` (64×64→128) `GF(2^64)`, 4-way `vaeseq_u8`/`vaesmcq_u8` FIPS-197 AES-128-MMO |
| `ocelot_kernels_wasm_simd128.cpp` | `-msimd128` (`wasm32-unknown-unknown`) | 24-swizzle 4-bit nibble-sliced Karatsuba `GF(2^64)`, 2-lane `v128_t` SipHash, `wasm_i64x2_mul` SplitMix64 |

---

## 4.3 Exact Wire Framing Layouts (`OCELOT_1.0`)

All multibyte wire integers are **little-endian**. `OCELOT_1.0` uses two compact frame headers (`include/ocelot.h:186-206`, `src/core/ocelot_slab_builder.cpp:1263-1297`, `src/core/ocelot_peel_decoder.cpp:2940-3012`). Truncated frames return **`OCELOT_INCOMPLETE`**, and frames with excess trailing bytes beyond `48 + P + S + cell_count * wb` (or `16 + cell_count * wb` for continuations) return **`OCELOT_CORRUPT`**.

### Anchor Frame 0 (`cell_start == 0`, `48 B` Fixed Header)

| Offset | Size | Field | Description |
| ---: | ---: | :--- | :--- |
| `0` | `4 B` | `magic` | `"OCL1"` LE (`0x314C434F`) |
| `4` | `2 B` | `version_major`, `version_minor` | `1`, `0` |
| `6` | `1 B` | `profile` | Low byte of `ocelot_stream_profile_t` (`0x01..0x05`, `0x11..0x12`, `0x21..0x22`) |
| `7` | `1 B` | `flags` | Bitmask `OCELOT_STREAM_FLAG_*` (`valid mask = 0x37`) |
| `8` | `4 B` | `cell_start` | Must be `0` |
| `12` | `4 B` | `cell_count` | Number of coded cells carried in Frame 0 (`>= 1`) |
| `16` | `16 B` | `session_id[16]` | 128-bit session nonce / salt |
| `32` | `16 B` | `vtc_sum128[16]` | Sender's $`\mathbb{Z}/2^{128}\mathbb{Z}`$ wrapping VTC aggregate (`lo64` then `hi64` LE) |
| `48` | `P` (`0` or `256 B`) | `pinsketch_odd[32]` | Anchor extension present iff `OCELOT_STREAM_FLAG_PINSKETCH_D32` set (`4 B`/`8 B` keys; `32` LE `uint64_t` odd power sums) |
| `48 + P` | `S` (`0, 8, 16`, or `32 B`) | `global_s3` | Anchor extension present iff `OCELOT_STREAM_FLAG_S3_ESCAPE` set on `SINGLETON_13B/16B`, `KEY128_24B`, or `KEY256_40B` |
| `48 + P + S` | `cell_count * wb` | `cells[]` | Packed coded cells (`wb` in `{13, 16, 20, 21, 24, 37, 40, 69}` B); **0 trailing bytes after `cells[]`** |

### Continuation Frames (`cell_start >= 1`, `16 B` Fixed Header)

| Offset | Size | Field | Description |
| ---: | ---: | :--- | :--- |
| `0` | `4 B` | `magic` | `"OCLC"` LE (`0x434C434F`) |
| `4` | `1 B` | `profile` | Must match anchor frame `profile` |
| `5` | `1 B` | `flags` | Must match anchor frame `flags` |
| `6` | `2 B` | `cell_count` | `1..65535` coded cells in this continuation frame |
| `8` | `4 B` | `session_tag32` | Low 32 bits of `session_id` (checked against anchor) |
| `12` | `4 B` | `cell_start` | Starting cell index in `[1, 0xFFFFFFFE]` |
| `16` | `cell_count * wb` | `cells[]` | Packed coded cells (**0 trailing bytes after `cells[]`**) |

---

## 4.4 Primary References

- <a id="ref-yang24"></a>**[Yang–Gilad–Alizadeh 2024]** L. Yang, Y. Gilad, and M. Alizadeh, *"Practical Rateless Set Reconciliation"*, ACM SIGCOMM 2024 ([`yangl1996/riblt`](https://github.com/yangl1996/riblt)). Cited in [Chapter 1](01-skip-samplers-and-radix-slab.md).
- <a id="ref-eguv11"></a>**[Eppstein–Goodrich–Uyeda–Varghese 2011]** D. Eppstein, M. T. Goodrich, F. Uyeda, and G. Varghese, *"What's the Difference? Efficient Set Reconciliation without Prior Context"*, ACM SIGCOMM 2011 (`IBLT`), building on M. T. Goodrich and M. Mitzenmacher, *"Invertible Bloom Lookup Tables"*, Allerton 2011, and Y. Minsky, A. Trachtenberg, and R. Zippel, *"Set Reconciliation with Nearly Optimal Communication Complexity"*, IEEE Trans. Inform. Theory 49(9), 2003. Cited in [Chapter 1](01-skip-samplers-and-radix-slab.md).
- <a id="ref-rbsr22"></a>**[Meyer 2022]** A. Meyer, *"Range-Based Set Reconciliation"*, `arXiv:2212.13567`, implemented in Doug Hoyte's [`hoytech/negentropy`](https://github.com/hoytech/negentropy) (Nostr NIP-77). Cited in [Chapter 1](01-skip-samplers-and-radix-slab.md).
- <a id="ref-drs04"></a>**[Dodis–Reyzin–Smith 2004]** Y. Dodis, L. Reyzin, and A. Smith, *"Fuzzy Extractors: How to Generate Strong Keys from Biometrics and Other Noisy Data"*, EUROCRYPT 2004, LNCS 3027, pp. 523–540. Cited in [Chapter 3](03-pinsketch-peeling-and-vtc.md).
- <a id="ref-dors08"></a>**[Dodis–Ostrovsky–Reyzin–Smith 2008]** Y. Dodis, R. Ostrovsky, L. Reyzin, and A. Smith, *"Fuzzy Extractors: How to Generate Strong Keys from Biometrics and Other Noisy Data"*, SIAM J. Comput. 38(1), pp. 97–139, 2008 (`PinSketch`). Cited in [Chapter 3](03-pinsketch-peeling-and-vtc.md).
- <a id="ref-erlay19"></a>**[Naumenko–Maxwell–Wuille et al. 2019]** G. Naumenko, G. Maxwell, P. Wuille, A. Fedorova, and I. Beschastnikh, *"Bandwidth-Efficient Transaction Relay for Bitcoin"*, ACM CCS 2019 (BIP-330 Erlay / [`bitcoin-core/minisketch`](https://github.com/bitcoin-core/minisketch)). Cited in [Chapter 3](03-pinsketch-peeling-and-vtc.md).
- <a id="ref-siphash12"></a>**[Aumasson–Bernstein 2012]** J.-P. Aumasson and D. J. Bernstein, *"SipHash: a fast short-input PRF"*, INDOCRYPT 2012, LNCS 7668, pp. 489–508. Cited in [Chapter 3](03-pinsketch-peeling-and-vtc.md).
- <a id="ref-fips197"></a>**[NIST FIPS 197]** National Institute of Standards and Technology, *"Advanced Encryption Standard (AES)"*, Federal Information Processing Standards Publication 197, 2001 (updated 2023). Cited in [Chapter 3](03-pinsketch-peeling-and-vtc.md).
- <a id="ref-mmo85"></a>**[Matyas–Meyer–Oseas 1985]** S. M. Matyas, C. H. Meyer, and J. Oseas, *"Generating Strong One-Way Functions with Cryptographic Algorithm"*, IBM Technical Disclosure Bulletin 27(10A), pp. 5658–5659, 1985. Cited in [Chapter 3](03-pinsketch-peeling-and-vtc.md).
- <a id="ref-lch14"></a>**[Lin–Chung–Han 2014]** S.-J. Lin, W.-H. Chung, and Y. S. Han, *"Novel Polynomial Basis and Its Application to Reed-Solomon Erasure Codes"*, IEEE FOCS 2014, pp. 316–325 (Cantor-basis Additive FFT; paired in [Chapter 5](05-algebraic-sync-slpb8-sr-irs-and-gf4.md) with `OCELOT_1.0`'s `72 B` (`sizeof == 72`) Factored Frobenius `T -> Syn` basis-change bridge).
- <a id="ref-reid26"></a>**[Reid 2026]** `Correspondence with Jeff Reid <jeffareid@jeffareid.net>`: `< 2 KiB` self-reciprocal Reed–Solomon remainder sketch (`SR-IRS`) and retimed `128 B` wide-plane division (`1 <= m <= 32`) in [Chapter 5](05-algebraic-sync-slpb8-sr-irs-and-gf4.md).
