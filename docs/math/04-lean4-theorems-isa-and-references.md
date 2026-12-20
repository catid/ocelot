# Chapter 4: Lean 4 Theorems, Per-TU ISA Dispatch & Wire Framing

[← Chapter 3: PinSketch, Joint Peeling & VTC-128](03-pinsketch-peeling-and-vtc.md) | [Index (`math_details.md`)](../../math_details.md) | [Chapter 5: One-Way Rateless Sync →](05-rateless-sync-haar-bch3.md)

This chapter catalogs all **`34` machine-checked Lean 4 theorems** (`31` primary + `3` supplemental across `9` modules in [`proofs/ocelot_bounds/`](../../proofs/ocelot_bounds/README.md)), the **`15`-slot per-TU runtime ISA dispatch table** (`OcelotKernelTable`, `61` C99 exports), exact wire framing for both `ocelot_stream_*` (`OCL1`/`OCLC`) and `ocelot_sync_*` (`OCSY` `1.0`), and the primary bibliography.

---

## 4.1 Machine-Checked Lean 4 Proof Inventory (`34` Audited Theorems)

`AxiomAudit.lean` verifies at compile time (`Lean.collectAxioms`, `-DwarningAsError=true`) that all `34` theorems depend **only** on Lean's standard logical foundation (`propext`, `Classical.choice`, `Quot.sound`) — `0` `sorry`, `0` custom axioms, and `0` `native_decide` compiler-trust axioms:

| # | Module | Theorem | Formal Statement Summary |
| ---: | :--- | :--- | :--- |
| 1 | `Sampler.lean` | `sampler_monotone_telescopes` | Monotone integer bracket telescoping across skip cells |
| 2 | `Sampler.lean` | `sampler_nonhit_telescopes` | Skipped intermediate cells receive zero incidence weight |
| 3 | `Sampler.lean` | `sampler_cell_zero_universal` | Universal Cell-0 hit invariant across all keys |
| 4 | `Sampler.lean` | `sampler_isqrt_step_monotone` | Monotonicity of exact integer `isqrt` `HARMONIC` bracket |
| 5 | `Sampler.lean` | `sampler_step_no_overflow` | `128`-bit / `64`-bit jump arithmetic never overflows `OCELOT_MAX_CELL` |
| 6 | `Gf64Poly0x1B.lean` | `irreducible_x64_x4_x3_x_1` | Irreducibility of $`T^{64} + T^4 + T^3 + T + 1`$ over $`\mathbb{F}_2[T]`$ |
| 7 | `Gf64Poly0x1B.lean` | `gf64_0x1b_clmul_reduction_exact` | Exact 2-`CLMUL` + 4-bit top-nibble reduction & spread-squaring over `0x1B` |
| 8 | `Gf64Poly0x1B.lean` | `gf64_0x1b_frobenius_linear` | Frobenius ring endomorphism $`(a \oplus b)^2 = a^2 \oplus b^2`$, $`(ab)^2 = a^2 b^2`$ |
| 9 | `Gf64Poly0x1B.lean` | `gf64_0x1b_trace_eq_bit63_xor_bit61` | $`\mathrm{Tr}_{\mathbb{F}_{2^{64}}/\mathbb{F}_2}(h) = h_{63} \oplus h_{61}`$ (`0xA000000000000000`) |
| 10 | `Gf64Poly0x1B.lean` | `gf64_0x1b_artin_schreier_right_inverse` | Verbatim `512 B` `kArtinSchreierH[64]` right-inverse & kernel $`\{0, 1\}`$ |
| 11 | `Gf64Poly0x1B.lean` | `gf64_0x1b_field_mul_inv` | 11-multiply Itoh–Tsujii inverse $`a \cdot a^{-1} = 1`$ for all $`a \ne 0`$ |
| 12 | `Peeling.lean` | `sketch_difference_cancel` | Common keys $`A \cap B`$ cancel identically in linear/modular sketches |
| 13 | `Peeling.lean` | `peel_singleton_preserves_residual` | Degree-1 singleton peel preserves residual difference sketch |
| 14 | `Peeling.lean` | `peel_pair_preserves_residual` | Degree-2 `PAIR3` peel preserves residual difference sketch |
| 15 | `Peeling.lean` | `zero_residual_complete` | Zero residual sketch after valid peels implies complete recovery |
| 16 | `BchPairCell.lean` | `bch_cubic_identity_and_nonzero_sum` | Distinct pair $`a \ne b`$ satisfies $`a \oplus b \ne 0`$ and $`s_3 \oplus s_1^3 = s_1 a b`$ |
| 17 | `BchPairCell.lean` | `bch_artin_schreier_unique_pair` | Unique unordered pair recovery from $`(s_1, s_3)`$ when $`\mathrm{Tr}(\sigma_2 / \sigma_1^2) = 0`$ |
| 18 | `BchPairCell.lean` | `additive_checksum_breaks_swap_symmetry` | Odd-forced modular tag $`t(x) \in 2\mathbb{Z}+1`$ breaks opposite-sign swap symmetry |
| 19 | `BchPairCell.lean` | `vtc128_breaks_f2_kernel` | Wrapping $`\mathbb{Z}/2^{128}\mathbb{Z}`$ `VTC-128` rejects 4-way $`\mathbb{F}_2`$ kernel $`(4, 7, 9, 10)`$ across all $`16`$ sign patterns |
| 20 | `BchPairCell.lean` | `multi_limb_whitened_linear_recovery` | Closed-form upper-limb recovery $`x_\ell = (M_\ell \oplus \tilde{y}_0 \Delta_\ell) s_1^{-1}`$ |
| 21 | `PinSketch.lean` | `pinsketch_odd_sum_cancel_and_even_square` | $`S_k(A) \oplus S_k(B) = S_k(\Delta)`$ and $`S_{2k}(\Delta) = S_k(\Delta)^2`$ |
| 22 | `PinSketch.lean` | `pinsketch_distinct_roots_unique` | Reciprocal locator roots $`\Lambda_R(z^{-1}) = 0 \iff z \in R`$ |
| 23 | `PinSketch.lean` | `pinsketch_bch_key_equation` | Newton/BCH key equation annihilation $`\bigoplus_{j=0}^d \Lambda_j S_{s+1+d-j} = 0`$ |
| 24 | `PinSketch.lean` | `pinsketch_zero_key_and_cell0_crosscheck` | Zero-key recovery from `cell[0].count` after nonzero root extraction |
| 25 | `Summary.lean` | `decoder_commit_exact_or_collision` | Accepted duplicate-free disjoint transcript equals $`(A \setminus B, B \setminus A)`$ or witnesses a signed `VTC-128` collision |
| 26 | `SyncSplitParity.lean` | `sync_haar_split_right_child_conservation` | Zero-bit Plane-1 right-child recovery $`R = P \oplus L`$ & injective $`\mathbb{F}_2`$-linear `s1_t = (s1 << 1) \| p` packing |
| 27 | `SyncSplitParity.lean` | `sync_zero_locator_parity_disambiguation` | 1-bit occupancy parity separates $`\varnothing`$ vs $`\{0\}`$, $`\{u\}`$ vs $`\{0, u\}`$, and recovers $`0 \in \Delta`$ |
| 28 | `SyncGf48Poly0x2D.lean` | `gf48_0x2d_two_pass_clmul_reduction_exact` | Two-pass `0x2D` carryless fold & nibble-spread squaring equal $`C \bmod (x^{48}+x^5+x^3+x^2+1)`$ across all $`2^{96}`$ polynomials |
| 29 | `SyncGf48Poly0x2D.lean` | `irreducible_x48_x5_x3_x2_1` | 10-multiply Itoh–Tsujii inverse on $`\mathbb{F}_{2^{48}}^\times`$ and irreducibility of $`x^{48}+x^5+x^3+x^2+1`$ over $`\mathbb{F}_2[x]`$ |
| 30 | `SyncMod4Orient.lean` | `sync_stateless_1bit_mod4_rhs_exact` | 1-bit `rx_a_hi` reconstructs $`(c+r) \bmod 4`$ and projects $`((n_{\mathrm{inc}} - a_4 + b_4) \bmod 4) \gg 1 = \ell \bmod 2`$ for all $`(c, r, \ell) \in \mathbb{N}^3`$ |
| 31 | `SyncMod4Orient.lean` | `sync_haar_disjoint_leaf_and_m4ri_orientation_sound` | Disjoint-leaf XOR preserves $`\ell_R \bmod 2`$, $`\mathbb{F}_2`$ M4RI row XOR preserves `dotF2 row s = rhs`, and zero-row `rhs = 1` rejects fail-closed |
| 32 | `Sampler.lean` *(supp.)* | `q24_step_progress_and_monotone` | Positive progress & monotonicity across all `16,384` `(e, m)` `Q24 * Q15` buckets |
| 33 | `PinSketch.lean` *(supp.)* | `cnt8_signed_unit_injective` | Modulo-`256` `cnt8` injectivity on signed unit deltas $`\{-1, 0, +1\}`$ |
| 34 | `Summary.lean` *(supp.)* | `candDiffWeight_eq_iff_exact_sets` | `WellFormedDiffLists` lifts signed weight equality to exact directional set equality |

---

## 4.2 Per-TU ISA Isolation & `15`-Slot `OcelotKernelTable`

Every backend compiles as an isolated translation unit (`-fno-exceptions -fno-rtti -fno-lto`, `0` `.init_array` constructors, `0` hot-path heap allocations, `0` floating-point instructions, per-function `.su <= 12,288 B`, exact `61` C99 exports: `4` common + `35` `ocelot_stream_*` + `22` `ocelot_sync_*`) populating all `15` slots of `OcelotKernelTable` (`sizeof == 136` on LP64):
- **Slots `1..9` (`ocelot_stream_*`):** `prf_derive_batch`, `gf64_mul_s3_batch`, `cell_xor_add_batch`, `cell_peel_sub_batch`, `artin_schreier_solve_batch`, `pinsketch_syndrome_batch`, `splitmix64_step_batch`, `ingest_q24_stream`, `pinsketch_chien_search`.
- **Slots `10..15` (`ocelot_sync_*`):** `sync_whiten_vtc_batch`, `sync_locator_batch`, `sync_plane1_moments_batch`, `sync_plane1_Solve_cubic_batch` (`sync_cubic_roots_batch`), `sync_gf256_fma_batch`, `sync_m4ri_xor_batch`.
- **Pure-SSSE3 Split (`ocelot_sync_ssse3.cpp`):** Because `ocelot_kernels_ssse3.cpp` enables `-mssse3 -mpclmul` for stream `GF(2^64)` kernels while `ocelot_sync_*` supports pure `SSSE3` CPUs lacking `PCLMULQDQ` / `AES-NI`, the `6` sync slots on the `SSSE3` tier compile in a separate pure `-mssse3 -mno-pclmul -mno-aes` translation unit using `16`-entry `PSHUFB` nibble tables.

| Runtime Tier | Architecture & Required CPU Features | Key SIMD Primitives (`stream` + `sync`) |
| :--- | :--- | :--- |
| `SCALAR` | Portable baseline C++20 (`0` SIMD opcodes) | `Q24*Q15`, byte/nibble `.rodata` tables, 64-bit word M4RI |
| `SSSE3` | x86-64 `SSSE3` (`+PCLMUL` gated for stream; pure `SSSE3` for sync) | `PSHUFB` split-nibble `GF(256)` / `GF(2^48)` / `clmul4x4` |
| `AVX2` | x86-64 `AVX2 + PCLMUL + AES-NI + BMI1/2 + LZCNT + POPCNT` (`XCR0` `0x06`) | `VAESENC` MMO, `VPCLMULQDQ` `0x1B`/`0x2D`, 256-bit `VPSHUFB` + M4RI |
| `AVX2_GFNI_VAES` | x86-64 `AVX2 + GFNI + VAES + VPCLMULQDQ` | Multi-lane `VAESENC`, `VGF2P8AFFINEQB` Frobenius/AS/`bitrev48`, `VGF2P8MULB` |
| `AVX512` | x86-64 `AVX-512F/BW/VL/DQ + VPCLMULQDQ + AES-NI` (`XCR0` `0xE6`) | `VPEXPANDQ`, 512-bit `VPCLMULQDQ`, `VPTERNLOGQ` 3-way XOR |
| `AVX512_GFNI_VAES` | x86-64 `AVX-512 + GFNI + VAES + VPCLMULQDQ` | 512-bit `VAESENC`, 64-byte `VGF2P8AFFINEQB` & `VGF2P8MULB`, 64-B M4RI |
| `NEON` | Baseline `ARMv8.0-A` `ASIMD` (`+simd+nocrypto`, `-mno-outline-atomics`) | `vmull_p8` 8-bit poly mul + `vtbl1q_u8` nibble tables (`0` Crypto/EOR3/SVE) |
| `NEON_PMULL` | `ARMv8-A` `NEON + PMULL64 + AES` (runtime `HWCAP_PMULL` & `HWCAP_AES`) | `vaeseq_u8`/`vaesmcq_u8` MMO, `vmull_p64` `0x1B`/`0x2D` carryless multiply |
| `WASM_SIMD128` | WebAssembly `simd128` (`-msimd128`, decoupled from baseline `dispatch.o`) | `i8x16.swizzle` split-nibble `GF(256)`, `clmul4x4`, 128-bit M4RI |

---

## 4.3 Wire Framing (`OCL1` / `OCLC` & `OCSY` `1.0`)

All multibyte wire integers are **little-endian**:

1. **Streaming Anchor (`OCL1`, `0x314C434F`, `48 B` header) & Continuation (`OCLC`, `0x434C434F`, `16 B` header):**
   - Anchor: `magic[4]`, `version_major=1`, `version_minor=0`, `profile`, `flags`, `cell_start[4]`, `cell_count[4]`, `session_id[16]`, `vtc_sum128[16]`, optional `256 B` `PinSketch` (`OCELOT_STREAM_FLAG_PINSKETCH_D32`), optional `global_s3` (`0/8/16/32 B`), and `cell_count * wb` packed cells (`0` trailing bytes).
   - Continuation: `magic[4]`, `version_major=1`, `version_minor=0`, `profile`, `flags`, `cell_start[4]`, `cell_count[4]`, `session_tag32[4]` (wait: `cell_start` at `8`, `cell_count` at `12` -> `16 B` total!), followed by `cell_count * wb` packed cells.
2. **One-Way Rateless Sync (`OCSY`, `0x5953434F`, `16 B` header, `mtu_bytes` in `[96, 8192]`, default `1408 B`):**

| Offset | Bytes | Field | Wire Meaning |
| ---: | ---: | :--- | :--- |
| `0` | `4` | `magic` | `0x5953434F` (`"OCSY"` LE) |
| `4` | `1` | `version_major` | `1` |
| `5` | `1` | `version_minor` | `0` |
| `6` | `1` | `key_bytes` | Key width $`K \in \{8, 16, 32\}`$ |
| `7` | `1` | `flags` | Bit `0`: `STATELESS` (`0x01`); Bit `1`: `G24` (`0x02`); Bits `2..7` must be `0` |
| `8` | `4` | `session_tag32` | Session discriminator derived from `session_id` + `channel_exporter` |
| `12` | `2` | `frame_seq` | Monotone frame index `0, 1, ..., 65535` |
| `14` | `2` | `bit_len` | Exact bit count of packed bitstream payload in this frame |
| `16` | `16` *(Frame 0 only)* | `dual_vtc128` | `vtc0` (`8 B` LE) + `vtc1` (`8 B` LE) odd-forced `DualVtc128` sender checksum |
| `32` *(Frame 0)* / `16` *(Frame > 0)* | `ceil(bit_len / 8)` | `bitstream[]` | Interleaved Plane-1 head/Haar-split bits and Plane-2 dense/Haar-row bits (zero-padded final byte) |

---

## 4.4 Primary Bibliography

- **[Goodrich–Mitzenmacher 2011]** M. T. Goodrich and M. Mitzenmacher, *"Invertible Bloom Lookup Tables"*, Allerton 2011, `arXiv:1101.2245` ([Chapter 3](03-pinsketch-peeling-and-vtc.md)).
- **[Dodis–Ostrovsky–Reyzin–Smith 2008]** Y. Dodis, R. Ostrovsky, L. Reyzin, and A. Smith, *"Fuzzy Extractors: How to Generate Strong Keys from Biometrics and Other Noisy Data"*, SIAM J. Comput. 38(1), pp. 97–139, 2008 (`PinSketch`; [Chapters 3](03-pinsketch-peeling-and-vtc.md), [5](05-rateless-sync-haar-bch3.md)).
- **[Naumenko–Maxwell–Wuille et al. 2019]** G. Naumenko, G. Maxwell, P. Wuille, A. Fedorova, and I. Beschastnikh, *"Bandwidth-Efficient Transaction Relay for Bitcoin"*, ACM CCS 2019 (BIP-330 Erlay / `minisketch`; [Chapter 3](03-pinsketch-peeling-and-vtc.md)).
- **[Yang–Gilad–Alizadeh 2024]** L. Yang, Y. Gilad, and M. Alizadeh, *"Practical Rateless Set Reconciliation"*, ACM SIGCOMM 2024, `arXiv:2402.02668` ([Chapters 1](01-skip-samplers-and-radix-slab.md), [3](03-pinsketch-peeling-and-vtc.md)).
- **[Meyer 2022]** A. Meyer, *"Range-Based Set Reconciliation"*, `arXiv:2212.13567` (`negentropy`; [Chapter 1](01-skip-samplers-and-radix-slab.md)).
- **[Itoh–Tsujii 1988]** T. Itoh and S. Tsujii, *"A Fast Algorithm for Computing Multiplicative Inverses in $`\mathrm{GF}(2^m)`$ Using Normal Bases"*, Inform. and Comput. 78(3), pp. 171–177, 1988 ([Chapters 2](02-gf64-pair3-and-artin-schreier.md), [5](05-rateless-sync-haar-bch3.md)).
- **[Bard 2009 / Albrecht–Bard 2012]** G. V. Bard, *Algebraic Cryptanalysis*, Springer 2009 (`M4RI` Method of Four Russians binary Gaussian elimination; [Chapter 6](06-grouped-payload-and-orientation.md)).
- **[Matyas–Meyer–Oseas 1985]** S. M. Matyas, C. H. Meyer, and J. Oseas, *"Generating Strong One-Way Functions with Cryptographic Algorithm"*, IBM Tech. Disclosure Bull. 27(10A), 1985 ([Chapters 3](03-pinsketch-peeling-and-vtc.md), [5](05-rateless-sync-haar-bch3.md)).
