# Chapter 4: Lean 4 Theorems, Per-TU ISA Dispatch & Wire Framing

[← Chapter 3: PinSketch, Joint Peeling & VTC-128](03-pinsketch-peeling-and-vtc.md) | [Index (`math_details.md`)](../../math_details.md) | [Chapter 5: One-Way Rateless Sync →](05-rateless-sync-haar-bch3.md)

This chapter catalogs all **`42` machine-checked Lean 4 theorems** (`39` primary + `3` supplemental across `11` modules in [`proofs/ocelot_bounds/`](../../proofs/ocelot_bounds/README.md)), the **`19`-slot per-TU runtime ISA dispatch table** (`OcelotKernelTable`, `80` `OCELOT_2.0` / `OCELOT_2.1` C99 exports), exact wire framing for both `ocelot_stream_*` (`OCL1`/`OCLC`) and `ocelot_sync_*` (`OCSY` `1.0`), and the primary bibliography.

---

## 4.1 Machine-Checked Lean 4 Proof Inventory (`42` Audited Theorems)

`AxiomAudit.lean` verifies at compile time (`Lean.collectAxioms`, `-DwarningAsError=true`) that all `42` theorems depend **only** on Lean's standard logical foundation (`propext`, `Classical.choice`, `Quot.sound`) — `0` `sorry`, `0` custom axioms, and `0` `native_decide` compiler-trust axioms:

| # | Module | Theorem | Formal Statement Summary |
| ---: | :--- | :--- | :--- |
| 1 | `Sampler.lean` | `sampler_monotone_telescopes` | Monotone integer bracket telescoping across skip cells |
| 2 | `Sampler.lean` | `sampler_nonhit_telescopes` | Harmonic survival ratio $`F(i)/F(i+s) = (i+1)(i+2)/((i+s+1)(i+s+2))`$ telescopes across skipped intermediate cells |
| 3 | `Sampler.lean` | `sampler_cell_zero_universal` | Universal Cell-0 hit invariant across all keys |
| 4 | `Sampler.lean` | `sampler_isqrt_step_monotone` | Monotonicity of exact integer `isqrt` `HARMONIC` bracket |
| 5 | `Sampler.lean` | `sampler_step_no_overflow` | Bounded `128`-bit / `64`-bit jump arithmetic stays within the inclusive $`\le`$ `OCELOT_MAX_CELL` (`0xFFFFFFFE`) bracket |
| 6 | `Gf64Poly0x1B.lean` | `irreducible_x64_x4_x3_x_1` | Irreducibility of $`T^{64} + T^4 + T^3 + T + 1`$ over $`\mathbb{F}_2[T]`$ |
| 7 | `Gf64Poly0x1B.lean` | `gf64_0x1b_clmul_reduction_exact` | Exact 2-`CLMUL` + 4-bit top-nibble reduction & spread-squaring over `0x1B` |
| 8 | `Gf64Poly0x1B.lean` | `gf64_0x1b_frobenius_linear` | Frobenius ring endomorphism $`(a \oplus b)^2 = a^2 \oplus b^2`$, $`(ab)^2 = a^2 b^2`$ |
| 9 | `Gf64Poly0x1B.lean` | `gf64_0x1b_trace_eq_bit63_xor_bit61` | $`\mathrm{Tr}_{\mathbb{F}_{2^{64}}/\mathbb{F}_2}(h) = h_{63} \oplus h_{61}`$ (`0xA000000000000000`) |
| 10 | `Gf64Poly0x1B.lean` | `gf64_0x1b_artin_schreier_right_inverse` | Verbatim `512 B` `kArtinSchreierH[64]` right-inverse & kernel $`\{0, 1\}`$ |
| 11 | `Gf64Poly0x1B.lean` | `gf64_0x1b_field_mul_inv` | `10`-multiply `+` final square Itoh–Tsujii inverse $`a \cdot a^{-1} = 1`$ for all $`a \ne 0`$ (matching `src/core/ocelot_gf64.hpp:123–162`) |
| 12 | `Peeling.lean` | `sketch_difference_cancel` | Common keys $`A \cap B`$ cancel identically in linear/modular sketches |
| 13 | `Peeling.lean` | `peel_singleton_preserves_residual` | Degree-1 singleton peel preserves residual difference sketch |
| 14 | `Peeling.lean` | `peel_pair_preserves_residual` | Degree-2 `PAIR3` peel preserves residual difference sketch |
| 15 | `Peeling.lean` | `zero_residual_complete` | Zero residual sketch after valid peels implies complete recovery under $`\operatorname{Sep}_H`$ |
| 16 | `BchPairCell.lean` | `bch_cubic_identity_and_nonzero_sum` | Distinct pair $`a \ne b`$ satisfies $`a \oplus b \ne 0`$ and $`s_3 \oplus s_1^3 = s_1 a b`$ |
| 17 | `BchPairCell.lean` | `bch_artin_schreier_unique_pair` | Unique unordered pair recovery for distinct roots $`a \ne b`$ from $`(s_1, s_3)`$ when $`\mathrm{Tr}(\sigma_2 / \sigma_1^2) = 0`$ |
| 18 | `BchPairCell.lean` | `additive_checksum_breaks_swap_symmetry` | Odd-forced modular tag $`t(x) \in 2\mathbb{Z}+1`$ breaks swap symmetry when $`2(t_a - t_b) \not\equiv 0 \pmod{2^{32}}`$ |
| 19 | `BchPairCell.lean` | `vtc128_breaks_f2_kernel` | Wrapping $`\mathbb{Z}/2^{128}\mathbb{Z}`$ `VTC-128` rejects 4-way $`\mathbb{F}_2`$ witness $`(4, 7, 9, 10)`$ across all $`16`$ sign patterns |
| 20 | `BchPairCell.lean` | `multi_limb_whitened_linear_recovery` | Closed-form upper-limb recovery $`x_\ell = (M_\ell \oplus \tilde{y}_0 \Delta_\ell) s_1^{-1}`$ |
| 21 | `PinSketch.lean` | `pinsketch_odd_sum_cancel_and_even_square` | $`S_k(A) \oplus S_k(B) = S_k(\Delta)`$ and $`S_{2k}(\Delta) = S_k(\Delta)^2`$ |
| 22 | `PinSketch.lean` | `pinsketch_distinct_roots_unique` | Reciprocal locator roots $`\Lambda_R(z^{-1}) = 0 \iff z \in R`$ |
| 23 | `PinSketch.lean` | `pinsketch_bch_key_equation` | Newton/BCH key equation annihilation $`\bigoplus_{j=0}^d \Lambda_j S_{s+1+d-j} = 0`$ |
| 24 | `PinSketch.lean` | `pinsketch_zero_key_and_cell0_crosscheck` | Zero-key signed multiplicity from `cell[0].count` after nonzero root extraction |
| 25 | `Summary.lean` | `decoder_commit_exact_or_collision` | Any VTC-accepted `WellFormedDiffLists` candidate equals $`(A \setminus B, B \setminus A)`$ or witnesses a nonzero signed 128-bit wrapping collision |
| 26 | `SyncSplitParity.lean` | `sync_haar_split_right_child_conservation` | Unshifted 48-bit `s1`, separate `par`, 3-bit `chk3`: `(48 - h)`-bit wire split recovers $`p_R = (s_{1,P} \gg (48 - h)) \mathbin{\&} 1`$, $`p_L = p_P \oplus p_R`$, prefix-restored $`s_{1,L}`$, $`R = P \oplus L`$, and `0x7`/`0x1` check mask (`h in 1..15`) |
| 27 | `SyncSplitParity.lean` | `sync_zero_locator_parity_disambiguation` | 1-bit occupancy parity separates $`\varnothing`$ vs $`\{0\}`$, $`\{u\}`$ vs $`\{0, u\}`$, and recovers $`0 \in \Delta`$ |
| 28 | `SyncGf48Poly0x2D.lean` | `gf48_0x2d_two_pass_clmul_reduction_exact` | Two-pass `0x2D` carryless fold & nibble-spread squaring equal $`C \bmod (x^{48}+x^5+x^3+x^2+1)`$ across all $`2^{96}`$ polynomials |
| 29 | `SyncGf48Poly0x2D.lean` | `irreducible_x48_x5_x3_x2_1` | Production `9`-multiply `+` final square Itoh–Tsujii inverse (`1,2,3,6,12,5,11,23,24,47`) on $`\mathbb{F}_{2^{48}}^\times`$ and irreducibility of $`x^{48}+x^5+x^3+x^2+1`$ (`gf48PowBin_eq_pow` helper certifies binary exponentiation) |
| 30 | `SyncMod4Orient.lean` | `sync_stateless_1bit_mod4_rhs_exact` | 1-bit `rx_a_hi` reconstructs $`(c+r) \bmod 4`$ and projects $`((n_{\mathrm{inc}} - a_4 + b_4) \bmod 4) \gg 1 = \ell \bmod 2`$ for all $`(c, r, \ell) \in \mathbb{N}^3`$ |
| 31 | `SyncMod4Orient.lean` | `sync_haar_disjoint_leaf_and_m4ri_orientation_sound` | Disjoint-leaf XOR preserves $`\ell_R \bmod 2`$, equal-dimension $`\mathbb{F}_2`$ row XOR preserves `dotF2 row s = rhs`, zero-row `rhs = 1` is algebraically inconsistent (`0 != 1`), and in-range unit-pivot rows project `s[p]` |
| 32 | `Sampler.lean` *(supp.)* | `q24_step_progress_and_monotone` | Positive progress & transition monotonicity of `next_cell_q24` for ordered supplied inverse deviates `inv1 <= inv2` |
| 33 | `PinSketch.lean` *(supp.)* | `cnt8_signed_unit_injective` | Modulo-`256` `cnt8` injectivity on signed unit deltas $`\{-1, 0, +1\}`$ |
| 34 | `Summary.lean` *(supp.)* | `candDiffWeight_eq_iff_exact_sets` | `WellFormedDiffLists` lifts signed weight equality to exact directional set equality |
| 35 | `KvCauchySchwarz.lean` | `kv_rank1_cauchy_schwarz_singleton` | Nonzero $`w \in \mathbb{F}_{2^{64}}^\times`$ (`0x1B`) singleton moments $`(w, w\tau, w\tau^2)`$ satisfy $`S_1^2 \oplus S_0 S_2 = 0`$ and $`S_1 S_0^{-1} = \tau`$ |
| 36 | `KvCauchySchwarz.lean` | `kv_rank1_two_key_collision_rejected` | Exact 2-key cross-term $`S_1^2 \oplus S_0 S_2 = w_1 w_2 (\tau_1 \oplus \tau_2)^2 \ne 0`$ rejects all $`\tau_1 \ne \tau_2`$ collisions (incl. $`\Delta c = 0`$) |
| 37 | `KvCauchySchwarz.lean` | `kv_multilimb_horner_key_recovery` | Zero-$`K_0`$-wire-storage exact linear limb recovery for `16 B` / `32 B` keys and $`\le L - 1`$ Horner root collision bound |
| 38 | `KvCauchySchwarz.lean` | `kv_mersenne61_multiset_cauchy_schwarz` | Two-step Mersenne $`p = 2^{61} - 1`$ reduction, even-$`\Delta \mu`$ survival, singleton purity, and 2-key collision rejection |
| 39 | `KvCauchySchwarz.lean` | `kv_vtc_commit_exact_or_collision` | Unchanged `(k, v)` zero-wire cancellation and `DualVtc128` commit soundness across KV maps and signed multisets |
| 40 | `PageSubblockCauchy.lean` | `page_heavy_mutation_singleton_peel_exact` | $`\mathbb{F}_2`$-linear sub-page syndromes peel heavy $`u \in [0, 64]`$-sub-block page splits cleanly with `0` cascade stall |
| 41 | `PageSubblockCauchy.lean` | `page_gf256_0x11d_vandermonde_unique_subblock` | Distinctness of `64` locators $`\alpha^j \in \mathrm{GF}(256)^\times`$ (`0x11D`) and unique $`\le t`$-sub-block recovery from $`2t`$ syndrome rows |
| 42 | `PageSubblockCauchy.lean` | `page_tag_plus_rescue_exact_recovery` | `PATCH_1RTT` tag-mismatch patching isolates `12`-bit tag collisions and heals up to $`t_{\mathrm{rescue}}`$ collided sub-blocks |

---

## 4.2 Per-TU ISA Isolation & `19`-Slot `OcelotKernelTable`

Every backend compiles as an isolated translation unit (`-fno-exceptions -fno-rtti -fno-lto`, `0` `.init_array` constructors, `0` hot-path heap allocations, `0` floating-point instructions, exact `80` `OCELOT_2.0` / `OCELOT_2.1` C99 exports: `4` common + `28` `ocelot_stream_*` + `19` `ocelot_sync_*` + `20` `ocelot_kv_*` + `9` `ocelot_page_*`) populating `OcelotKernelTable` (`sizeof == 168` on LP64: `isa_id` at offset `0`, `isa_name` pointer at offset `8`, and `19` function pointers at offsets `16..160`):
- **Slots `1..9` (`16..80`, `ocelot_stream_*`):** `prf_eval_batch`, `splitmix64_step_batch`, `gf64_mul_batch`, `gf64_cube_batch`, `gf64_artin_schreier_batch`, `gf64_pinsketch_accum_d32`, `gf64_mul_scalar_xor_batch`, `cells_combine_homomorphic`, `ingest_q24_stream`.
- **Slots `10..15` (`88..128`, `ocelot_sync_*`):** `sync_ingest_tile`, `sync_locator_batch`, `sync_bch3_batch`, `sync_binary_factor`, `sync_binary_backsub`, `sync_recover_tile`.
- **Slots `16..19` (`136..160`, `ocelot_kv_*` & `ocelot_page_*`):** `kv_moments_batch`, `kv_cells_xor_purity_scan`, `page_digest_tags_syndromes`, `page_cauchy0x11d_apply_64b`.
- **Pure-SSSE3 Split (`ocelot_sync_ssse3.cpp`):** Because `ocelot_kernels_ssse3.cpp` requires `-mssse3 -mpclmul` for stream `GF(2^64)` kernels while `ocelot_sync_*` supports pure `SSSE3` CPUs lacking `PCLMULQDQ` / `AES-NI`, `ocelot_get_sync_kernels_ssse3_pure()` compiles in a separate `-mssse3 -mno-pclmul -mno-aes` TU that delegates stream slots `1..9` to scalar fallbacks and populates sync slots `10..15` with 8-lane Karatsuba `clmul8` / `PSHUFB` nibble-table kernels (selected only when `PCLMULQDQ` is absent; when `PCLMULQDQ` is present, `OCELOT_ISA_SSSE3` uses `kSsse3Kernels`).

| `ocelot_isa_t` Enum | Architecture & Required CPU Features | Key SIMD Primitives (`stream` + `sync`) |
| :--- | :--- | :--- |
| `OCELOT_ISA_SCALAR` | Portable baseline C++20 (`0` SIMD opcodes) | `Q24*Q15`, `.rodata` byte/nibble LUTs, 64-bit word M4RI |
| `OCELOT_ISA_SSSE3` | x86-64 `SSSE3 + PCLMUL` for `ocelot_stream_*` (`kSsse3Kernels`); `ocelot_sync_*` falls back to pure `SSSE3` (`ocelot_sync_ssse3.cpp`) when `PCLMUL` is absent | `PCLMULQDQ` or 8-lane Karatsuba `clmul8`, `PSHUFB` split-nibble `GF(256)` / `GF(2^48)`, `16 B` M4RI |
| `OCELOT_ISA_AVX2` | x86-64 `AVX2 + PCLMUL + AES-NI + BMI1/2 + LZCNT + POPCNT` (`XCR0` `0x06`) | 4-way interleaved `AES-NI` Feistel/MMO, `PCLMULQDQ` `0x1B`/`0x2D`, `32 B` `VPSHUFB` + `6`-bit subset-XOR M4RI |
| `OCELOT_ISA_AVX2_GFNI` | x86-64 `AVX2` gate `+ GFNI + VAES + VPCLMULQDQ` | 256-bit `VAESENC`, `VGF2P8AFFINEQB` (`bitrev48`/AS), `VGF2P8MULB` `11`-row `GF(256)` dense MAC, `6`-bit subset-XOR M4RI |
| `OCELOT_ISA_AVX512` | x86-64 `AVX2` gate `+ AVX-512F/BW/VL/DQ + VPCLMULQDQ` (`XCR0` `0xE6`) | `VPEXPANDQ`, 512-bit `VPCLMULQDQ`, `VPTERNLOGQ` 3-way XOR + `6`-bit subset-XOR M4RI |
| `OCELOT_ISA_AVX512_GFNI_VAES` | x86-64 `AVX-512` gate `+ GFNI + VAES` | 512-bit `VAESENC` (`8/16/32 B` keys), `VGF2P8AFFINEQB` (`bitrev48`/Frobenius/AS) & `VGF2P8MULB` dense11 MAC, `64 B` `6`-bit subset-XOR M4RI |
| `OCELOT_ISA_NEON_V80` | Baseline `ARMv8.0-A` `ASIMD` (`+simd+nocrypto`, `-mno-outline-atomics`) | `vmull_p8` 8-bit poly mul + `vqtbl1q_u8` nibble tables (`0` Crypto/EOR3/SVE) |
| `OCELOT_ISA_NEON_PMULL` | `ARMv8-A` `NEON + PMULL64 + AES` (runtime `HWCAP_PMULL` & `HWCAP_AES`) | 4-way interleaved `vaeseq_u8`/`vaesmcq_u8` Feistel/MMO, `vmull_p64` `0x1B`/`0x2D` carryless mul |
| `OCELOT_ISA_WASM_SIMD128` | WebAssembly `simd128` (`-msimd128`, decoupled from baseline `dispatch.o`) | `i8x16.swizzle` split-nibble `GF(256)`, `clmul4x4`, `16 B` M4RI |

---

## 4.3 Wire Framing (`OCL1` / `OCLC` & `OCSY` `1.0`)

All multibyte wire integers are **little-endian**:

1. **Streaming Anchor (`OCL1`, `0x314C434F`, `48 B` header) & Continuation (`OCLC`, `0x434C434F`, `20 B` header):**
   - **Anchor (`ocelot_stream_wire_header_t`, `48 B`):** `0..3` `magic` (`"OCL1"`), `4` `version_major=1`, `5` `version_minor=0`, `6` `profile`, `7` `flags`, `8..11` `cell_start` (`0`), `12..15` `cell_count`, `16..31` `session_id[16]`, `32..47` `vtc_sum128[16]`, followed by optional `256 B` `PinSketch` (`OCELOT_STREAM_WIRE_FLAG_PINSKETCH_D32`) and `cell_count * wb` packed `PAIR3` cells (`0` trailing bytes).
   - **Continuation (`ocelot_stream_wire_cont_header_t`, `20 B`, `include/ocelot.h:293–300`):**

| Offset | Bytes | Field | Wire Meaning |
| ---: | ---: | :--- | :--- |
| `0` | `4` | `magic` | `0x434C434F` (`"OCLC"` LE) |
| `4` | `1` | `profile` | Serialized stream wire profile byte (`0x01..0x22`) |
| `5` | `1` | `flags` | Serialized `OCELOT_STREAM_WIRE_FLAG_*` byte |
| `6` | `2` | `cell_count` | `1..65535` coded cells in this continuation frame (`uint16_t` LE) |
| `8` | `4` | `cell_start` | First coded-cell index in `[1, OCELOT_MAX_CELL]` (`uint32_t` LE) |
| `12` | `8` | `session_tag[8]` | Low `64` bits of `session_id` (raw byte prefix `session_id[0..7]`) |

2. **One-Way Rateless Sync (`OCSY`, `0x5953434F`, `16 B` header, `mtu_bytes` in `[96, 8192]`, default `1408 B`):**

| Offset | Bytes | Field | Wire Meaning |
| ---: | ---: | :--- | :--- |
| `0` | `4` | `magic` | `0x5953434F` (`"OCSY"` LE) |
| `4` | `1` | `version_major` | `1` |
| `5` | `1` | `version_minor` | `0` |
| `6` | `1` | `key_bytes` | Key width $`K \in \{8, 16, 32\}`$ |
| `7` | `1` | `flags` | Bit `0`: `OCELOT_SYNC_WIRE_STATELESS` (`0x01`); Bit `1`: `OCELOT_SYNC_WIRE_G24` (`0x02`); Bits `2..7`: sender canonical `D` tier `0..59` (`60..63` reserved) |
| `8` | `4` | `session_tag32` | `max_diff`-free HKDF-SHA-256 session discriminator (`PRK = HKDF-Extract(session_id, exporter_32 \| 0^32)`, `info = "OCSY" \|\| 1 \|\| 0 \|\| mode_flags \|\| key_bytes \|\| exporter_bytes`) |
| `12` | `2` | `frame_seq` | Ordered contiguous-prefix frame index `0, 1, ..., 65535` |
| `14` | `2` | `bit_len` | Exact bit count of packed bitstream payload in this frame |
| `16` | `16` *(Frame 0 only)* | `dual_vtc128` | `vtc0` (`8 B` LE) + `vtc1` (`8 B` LE) odd-forced `DualVtc128` sender checksum |
| `32` *(Frame 0)* / `16` *(Frame > 0)* | `ceil(bit_len / 8)` | `bitstream[]` | Interleaved Plane-1 head/Haar-split bits and Plane-2 dense/Haar-row bits (zero-padded final byte) |

---

## 4.4 Primary Bibliography

- <a id="ref-eguv11"></a>**[Eppstein–Goodrich–Uyeda–Varghese 2011]** D. Eppstein, M. T. Goodrich, F. Uyeda, and G. Varghese, *"What's the Difference? Efficient Set Reconciliation without Prior Context"*, ACM SIGCOMM 2011; M. T. Goodrich and M. Mitzenmacher, *"Invertible Bloom Lookup Tables"*, Allerton 2011, `arXiv:1101.2245` ([Chapters 1](01-skip-samplers-and-radix-slab.md), [3](03-pinsketch-peeling-and-vtc.md)).
- <a id="ref-drs04"></a>**[Dodis–Reyzin–Smith 2004]** Y. Dodis, L. Reyzin, and A. Smith, *"Fuzzy Extractors: How to Generate Strong Keys from Biometrics and Other Noisy Data"*, EUROCRYPT 2004 (`PinSketch`; [Chapter 3](03-pinsketch-peeling-and-vtc.md)).
- <a id="ref-dors08"></a>**[Dodis–Ostrovsky–Reyzin–Smith 2008]** Y. Dodis, R. Ostrovsky, L. Reyzin, and A. Smith, *"Fuzzy Extractors: How to Generate Strong Keys from Biometrics and Other Noisy Data"*, SIAM J. Comput. 38(1), pp. 97–139, 2008 ([Chapters 3](03-pinsketch-peeling-and-vtc.md), [5](05-rateless-sync-haar-bch3.md)).
- <a id="ref-erlay19"></a>**[Naumenko–Maxwell–Wuille et al. 2019]** G. Naumenko, G. Maxwell, P. Wuille, A. Fedorova, and I. Beschastnikh, *"Bandwidth-Efficient Transaction Relay for Bitcoin"*, ACM CCS 2019 (BIP-330 Erlay / `minisketch`; [Chapter 3](03-pinsketch-peeling-and-vtc.md)).
- <a id="ref-yang24"></a>**[Yang–Gilad–Alizadeh 2024]** L. Yang, Y. Gilad, and M. Alizadeh, *"Practical Rateless Set Reconciliation"*, ACM SIGCOMM 2024, `arXiv:2402.02668` ([Chapters 1](01-skip-samplers-and-radix-slab.md), [3](03-pinsketch-peeling-and-vtc.md)).
- <a id="ref-rbsr22"></a>**[Meyer 2022]** A. Meyer, *"Range-Based Set Reconciliation"*, `arXiv:2212.13567` (`negentropy`; [Chapter 1](01-skip-samplers-and-radix-slab.md)).
- **[Itoh–Tsujii 1988]** T. Itoh and S. Tsujii, *"A Fast Algorithm for Computing Multiplicative Inverses in $`\mathrm{GF}(2^m)`$ Using Normal Bases"*, Inform. and Comput. 78(3), pp. 171–177, 1988 ([Chapters 2](02-gf64-pair3-and-artin-schreier.md), [5](05-rateless-sync-haar-bch3.md)).
- **[Bard 2009 / Albrecht–Bard 2012]** G. V. Bard, *Algebraic Cryptanalysis*, Springer 2009 (`M4RI` Method of Four Russians binary Gaussian elimination; [Chapter 6](06-grouped-payload-and-orientation.md)).
- <a id="ref-siphash12"></a>**[Aumasson–Bernstein 2012]** J.-P. Aumasson and D. J. Bernstein, *"SipHash: a fast short-input PRF"*, INDOCRYPT 2012 ([Chapter 3](03-pinsketch-peeling-and-vtc.md)).
- <a id="ref-fips197"></a>**[NIST FIPS 197]** National Institute of Standards and Technology, *Advanced Encryption Standard (AES)*, FIPS PUB 197, 2001 ([Chapters 3](03-pinsketch-peeling-and-vtc.md), [5](05-rateless-sync-haar-bch3.md)).
- <a id="ref-mmo85"></a>**[Matyas–Meyer–Oseas 1985]** S. M. Matyas, C. H. Meyer, and J. Oseas, *"Generating Strong One-Way Functions with Cryptographic Algorithm"*, IBM Tech. Disclosure Bull. 27(10A), 1985 ([Chapter 3](03-pinsketch-peeling-and-vtc.md)).
