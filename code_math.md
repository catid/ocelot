# Ocelot Code-to-Mathematics Map (`OCELOT_1.0`)

This reference links every mathematical object, `.rodata` lookup table, wire byte offset, KDF domain separator, and kernel function in [`math_details.md`](math_details.md) directly to its exact source file and symbol in `catid/ocelot`.

---

## 1. Public ABI, Constants & Arena Alignment (`include/ocelot.h`)

| Mathematical / Wire Concept | Source Symbol (`include/ocelot.h`) | Value / Layout |
| :--- | :--- | :--- |
| Public ABI surface | `cmake/ocelot.map` (`OCELOT_1.0`) | Exact `59` C99 exports (`31 @@OCELOT_1.0` frozen + `28 @@OCELOT_1.0`: `20` `OCSY`/`OCSR` + `8` streaming/MT-receiver/gated-peel helpers; `sizeof(ocelot_stream_config_t) == sizeof(ocelot_sync_config_t) == 128`) |
| `OCELOT_1.0` wire & feedback headers | `OCELOT_SYNC_WIRE_MAGIC`, `OCELOT_SYNC_WIRE_REQ_MAGIC` | `0x5953434F` (`"OCSY"` LE, `48 B` header) and `0x5253434F` (`"OCSR"` LE, exact `16 B` on wire; decoded into `32 B` `ocelot_sync_wire_req_t` with reserved zeroed `r_e[8]`, `sizeof(ocelot_sync_wire_req_t) == 32`) |
| Arena alignment | `OCELOT_WORKSPACE_ALIGNMENT` | `64` bytes (`ArenaSlicer` in `src/core/ocelot_core_internal.hpp`) |
| Anchor frame magic & size | `OCELOT_STREAM_WIRE_MAGIC_ANCHOR`, `OCELOT_STREAM_WIRE_HEADER_BYTES` | `0x314C434F` (`"OCL1"` LE), `48 B` fixed header |
| Continuation frame magic & size | `OCELOT_STREAM_WIRE_MAGIC_CONT`, `OCELOT_STREAM_WIRE_CONT_HEADER_BYTES` | `0x434C434F` (`"OCLC"` LE), `16 B` fixed header |
| Cell index ceiling & exhaustion sentinel | `OCELOT_MAX_CELL`, `OCELOT_CELL_END` | `0xFFFFFFFE`, `0xFFFFFFFF` |
| Packet-0 cell prefix & PinSketch size | `OCELOT_STREAM_PACKET0_CELLS`, `OCELOT_STREAM_PINSKETCH_BYTES` | `16` cells, `256 B` (`32 × 8 B` odd syndromes) |
| Configuration defaults | `ocelot_stream_config_init()` (`src/core/ocelot_api.cpp:69-82`) | `PAIR3_21B`, `key_bytes=8`, `flags=OCELOT_STREAM_FLAG_S3_ESCAPE` (`SipHash-2-4-128`), `max_keys=1024`, `max_cells=2048`, `max_diff=1024` |

---

## 2. Skip Samplers & Cache-Hot Ingestion

| Mathematical Object | Source File & Symbol | Implementation Notes |
| :--- | :--- | :--- |
| `Q24*Q15` exponent & mantissa tables (`1.0 KiB` each) | `src/internal/ocelot_q24_tables.hpp`: `kSchedE_Beta150Est[64]`, `kSchedM_Beta150Est[256]`, `kSchedE_Beta120`, `kSchedM_Beta120`, `kSchedE_Beta162`, `kSchedM_Beta162` | Pure POD `.rodata`; `E[e]` capped at `2^63` (`0x8000000000000000`); `kSchedM64_*` widens `M[256]` to `uint64_t` for AVX-512 `VPGATHERQQ` |
| `Q24*Q15` integer jump (`next_cell_q24`) | `src/internal/ocelot_q24_tables.hpp:214-245` | `clz64_gpr`, fast 64-bit `(E*M) >> 15` for `e < 28` + cold 128-bit `mul64x64_128` for `e >= 28` (`0` monotonicity inversions across all `16,384` `(e,m)` buckets); guards `(p_hi >> 25) != 0` and `OCELOT_MAX_CELL - idx` |
| `HARMONIC` exact `F(k)=(k+1)(k+2)` bracket | `src/core/ocelot_sampler.hpp:60-108` | `div128_by_64(fi - 1, UINT64_MAX, u)` + `isqrt64(q)`; exact ceiling `f_max = (2^32 - 1) * 2^32 = 0xFFFFFFFF00000000` (`F(OCELOT_MAX_CELL)`) |
| Role B `SplitMix64` stepper | `src/internal/ocelot_q24_tables.hpp:247-253` | `splitmix64_step_one` + vectorized `OcelotKernelTable::splitmix64_step_batch` |
| Path A: L2-resident fused streaming (`<= 512 KiB`) | `src/core/ocelot_slab_builder.cpp:334-391`, `src/kernels/ocelot_avx512_ingest_impl.hpp` | `kt->ingest_q24_stream`: 128-key narrow / 64-key wide chunks, Cell-0 register hoist, 16-lane persistent `VPEXPANDQ/D` + full 64-bit `_mm512_mullo_epi64` loop + final drain |
| Path B: `512`-cell L1D radix slab (`> 512 KiB` or `HARMONIC`) | `src/core/ocelot_slab_builder.cpp:125-330, 393-472`, `src/core/ocelot_core_internal.hpp:24, 333-339` | `kL1SlabCells = 512` (`8–40 KiB`), 8-slot `splitmix64_step_batch`, `64 × 128 B = 8 KiB` arena `SlabCursor` |

---

## 3. $`\mathbb{F}_{2^{64}}`$ (`0x1B`), `PAIR3` & Artin–Schreier Tables

| Mathematical Object | Source File & Symbol | Size / Exact Constant |
| :--- | :--- | :--- |
| Reduction pentanomial $`T^{64}+T^4+T^3+T+1`$ | `src/internal/ocelot_kernels.hpp:33` (`kGf64PolyLow`) | `0x1BULL` |
| Top-nibble modular reduction table | `src/core/ocelot_gf64.hpp:104-106` (`kGf64RedTopNib[16]`) | `32 B` (`16 × uint16_t`) |
| Byte-spread Frobenius squaring LUT | `src/core/ocelot_gf64.hpp:86-103` (`kGf64SqByte[256]`) | `512 B` (`256 × uint16_t`), `gf64_sq()` |
| Itoh–Tsujii inversion & 24-way SIMD batch | `src/core/ocelot_gf64.hpp:129-193`, `src/core/ocelot_peel_decoder.cpp:1240-1290`, `src/internal/ocelot_kernels.hpp:104-166` (`kGf64Frob{7,14,28}Gfni`) | Portable `gf64_inv` (`10` muls + `63` sq, `SCALAR`/`count == 1`); fused 8-lane `tu_gf64_inv8_batch` (`8` muls + `63` sq; `4` GFNI Frobenius panels on `AVX512_GFNI_VAES`) in `24`-way `try_peel_pair3_batch` |
| Trace mask $`\mathrm{Tr}(h) = h_{63} \oplus h_{61}`$ | `src/internal/ocelot_kernels.hpp:34` (`kGf64TraceMask64`) | `0xA000000000000000ULL` |
| Rank-63 Artin–Schreier right inverse $`H_{\mathrm{AS}}`$ | `src/internal/ocelot_kernels.hpp:45-62` (`kArtinSchreierH[64]`) | `512 B` (`64 × uint64_t`), canonical bit `(u & 1) == 0` |
| GFNI `8×8` affine bit-matrix tiles | `src/internal/ocelot_kernels.hpp:70-79` (`kArtinSchreierGfni[8][8]`) | `512 B` (`8` insns/8 solves on AVX-512+GFNI; `16` on AVX2+GFNI) |
| Non-GFNI 4-bit nibble solver LUT | `src/internal/ocelot_kernels.hpp:82-102` (`kArtinSchreierNib`) | `2 KiB` (`consteval`, `0` `.init_array`) |
| Multi-limb upper-limb separation | `src/core/ocelot_gf64.hpp:265-295` | `2` muls + `2` XORs per upper limb (`a_l = (M_l ^ (b * d_l)) * s1_inv`) |

---

## 4. Wire Serialization, `PinSketch`, Peeling, KDF & `VTC`

| Mathematical / Protocol Layer | Source File & Symbol | Exact Structure / Constants |
| :--- | :--- | :--- |
| Frame-0 wire order | `src/core/ocelot_slab_builder.cpp:1004-1029`, `src/core/ocelot_peel_decoder.cpp:1145-1197` | `0..47`: `OCL1` header; `48..48+P-1`: `pinsketch_odd[32]` (`P in {0,256}`); `48+P..48+P+S-1`: `global_s3` (`S in {0,8,16,32}`); `48+P+S..end`: `cells[]` (short -> `OCELOT_INCOMPLETE`, excess -> `OCELOT_CORRUPT`) |
| Cell pack / unpack (9 profiles) | `src/core/ocelot_wire.cpp:34-120` | XOR words LE first, trailing `tag24`/`tag32` + `cnt8`/`cnt32` (`cnt8` wraps mod `256`) |
| Packet-0 `PinSketch` solver | `src/core/ocelot_pinsketch.cpp:283-460` (`commit_newton_d12`, `ocelot_pinsketch_solve_d32`) | Capacity-aware pre-BM64 Newton $`d \in \{1,2\}`$ fastpath (`commit_newton_d12`, `cap >= 3` enabling `PS24` + `expected_parity` `{0,1}` check, full syndrome verify), `S_{2k}=S_k^2`, `64`-step inversion-free BM (`1` terminal `gf64_inv`), fused `64`-step Frobenius chain (`x^(2^64)==x mod Lambda` + `8` batch trace polys `b=0..7`, `8..63` fallback), bounded `.su <= 12,288 B` frames |
| Priority peel queues & `S_3` escape | `src/core/ocelot_peel_decoder.cpp:664-1511` | `peel_queue` (Priority 0 singletons) -> `pair_queue` (Priority 1, 24-way `try_peel_pair3_batch`) -> `ocelot_stream_decoder_try_s3_escape` |
| 6-step zero-mutation VTC barrier | `src/core/ocelot_peel_decoder.cpp:255-320` (`try_vtc_and_commit`) | Anchor -> rx cells zero -> `diff_s3 == 0` -> `diff_pinsketch_odd == 0` -> `diff_vtc == (0,0)` -> optional `remote_commitment[32]` |
| Wrapping 128-bit $`\mathbb{Z}/2^{128}\mathbb{Z}`$ VTC accum | `src/core/ocelot_gf64.hpp:48-64` (`core_vtc128_accum`) | Unsigned carry/borrow wrapping add/sub |
| Session KDF & domain tags | `src/kernels/ocelot_kernels_scalar.cpp:558-605` (`ocelot_prf_ctx_init`) | Master key `session_id ^ ("OCELOT01" \|\| "V1_KDF_0")`; input `session_id[16] \|\| exporter[0 or 32] \|\| le32(key_bytes) \|\| le32(tag)`; tags `"ITM1"`, `"ITM2"`, `"VTC1"`, `"MIX1"`; `kVtcChainXorLo/Hi = 0x6A09E667F3BCC908 / 0xBB67AE8584CAA73B`; `kFeistelPadConst = 0x9E3779B97F4A7C15` |
| 256-bit set commitment | `src/core/ocelot_slab_builder.cpp:63-81` (`ocelot_commitment_accum_batch`) | Two independent wrapping 128-bit `SipHash-2-4-128` sums (`OCELOTC0`/`256BGUAR`, `OCELOTC1`/`WHOLESET`) |

---

## 5. Kernel Vtable (`OcelotKernelTable`, `src/internal/ocelot_kernels.hpp`)

All `9` isolated kernel TUs populate the exact `13` function pointers of `OcelotKernelTable`:
`prf_eval_batch`, `splitmix64_step_batch`, `gf64_mul_batch`, `gf64_cube_batch`, `gf64_artin_schreier_batch`, `gf64_pinsketch_accum_d32`, `gf64_mul_scalar_xor_batch`, `cells_combine_homomorphic`, `ingest_q24_stream`, `v2_feistel_vtc_batch`, `v2_sr_irs_encode_planes128`, `v2_gf256_mul_xor_batch`, and `v2_gf4_nullspace_scan`, selected at runtime by `src/core/ocelot_dispatch.cpp`.

---

## 6. Algebraic Sync (`OCSY`/`OCSR`) Hybrid Stage-1, `SLPB-8` & `T3`/`T5` Tables

| Mathematical Object | Source File & Symbol | Size / Implementation Notes |
| :--- | :--- | :--- |
| `< 2 KiB` self-reciprocal RS cache (`1 <= m <= 32`) | `src/internal/ocelot_v2_tables.hpp`: `kJrIrsRoCache`, `src/core/ocelot_v2_sr_irs.cpp` | `110 B` cached small (`20` widths) / `240 B` ideal `r=1..31` / `790 B` populated (`34` widths in `896 B`) inside `1,984 B` physical `alignas(64) JrSelfRecipRoCache` + `Slot 11` `128 B` wide-plane division (`Correspondence with Jeff Reid <jeffareid@jeffareid.net>`) |
| Literal Cantor-basis LCH Pruned Transposed Additive FFT (`33 <= m <= 255`) | `src/internal/ocelot_v2_tables.hpp`: `kV2Gf256.{cantor_basis, afft_skew}`, `src/core/ocelot_v2_sr_irs.cpp`: `v2_lch_encode_1b_wide` | Literal 8-step Cantor basis `{0x01, 0xBC, 0x5C, 0x0C, 0xAE, 0x5A, 0x0E, 0x84}` over $`\mathbb{F}_{2^8}`$ (`0x11B`, $`W_k(\beta_k)=1`$) with top-level pruning at $`m \le 64, 128`$ (`m == 256` raw identity) |
| Exact `72 B` Factored Frobenius `T -> Syn` bridge | `src/internal/ocelot_v2_tables.hpp`: `kV2FrobLch`, `kV2Gf256`, `src/core/ocelot_v2_sr_irs.cpp`: `v2_lch_decode_1b_wide` | `alignas(8) V2FrobLchRoBridge` (`sizeof == 72`: `frob_c[8][8]` `64 B` + `inv_ckk[8]` `8 B`), ascending in-place $`O(m \log^2 m)`$ unit lower-triangular conversion to monomial syndromes + `kV2Gf256` (`exp[512]`, `log[256]`, `inv[256]`) descending-Horner Chien/Forney |
| `GF(4)` Subspace-MUSIC & `GF(2^48)` (`0x2D`) tables | `src/internal/ocelot_v2_tables.hpp`: `kV2Slpb8Stencils`, `kV2Gf48As`; `src/core/ocelot_v2_slpb8.cpp` | `11`-tap ribbon stencils (offsets `0..95` with final tap `82..95`, **`1,344 B`** physical `kV2Slpb8Stencils`) + `H = 18` $`\mathbb{F}_4`$ heavy rows (`Slot 13` `v2_gf4_nullspace_scan`), `v2_gf48_mul_short18_batch_hw` `48b x 18b` batch cubic accumulator, reciprocal-free forward-Horner + Montgomery batch denominator inversion in `v2_slpb8_recover_cubes` (`2e + n_hid <= n_cube`), `{0, U}`-complete quadratic split in `v2_gf48_split_cubic_pair`, and `PinSketch-24` |
| `OCELOT_1.0` `DualVtc` guard & `g32` prefilter | `src/core/ocelot_v2_internal.hpp:386-410` (`V2DualVtc`), `src/kernels/ocelot_v2_generic_impl.hpp:174-210` | Signed count $`\lvert A \rvert - \lvert B \rvert`$, wrapping `128`-bit $`\mathbb{Z}/2^{128}\mathbb{Z}`$ primary sum (`hlo \|= 1`), and dependent `32`-bit odd-forced `g32` prefilter: `uint32_t((hlo ^ (hhi >> 32)) \| 1u)` (`8 B` keys) and `uint32_t((((hlo * 0x9E3779B97F4A7C15ULL) >> 32) ^ hhi) \| 1u)` (`32 B` keys) |
| `INDEXED46`, `CYCLIC32` & `LOOKUP32` | `src/core/ocelot_v2_t3_t5.cpp`, `src/core/ocelot_v2_internal.hpp`: `V2LocalKeyHt`, `V2T5CAnchor` | `24` direct $`\mathbb{F}_{2^{64}}`$ (`0x1B`) powers-`1..24` Vandermonde heavy rows (`R_send >= 36`, `1..126` distinct taps at $`136 \le R \lt 4,000`$; ribbon nullity $`\nu \le 24`$ with $`\mathrm{rank}(V N) = \nu`$, or `T3` `18`-bit $`\mathbb{F}_2`$ `v2_t3_solve_band_pay18` fallback rank $`18\nu`$ following scalar failure for $`n_r \le 1,024`$ post-local-peel remote locators with $`\nu = n_r - \mathrm{rank}_{\mathbb{F}_2}(B)`$, $`0 \lt R_{\mathrm{send}} \le 10,800`$, $`0 \lt \nu \le 80`$; fails closed outside), `T3` 4-round `v2_mix64` Feistel $`y = \psi_K(k)`$ (`v2_t3_key_to_loc46`) + `16+30`/`20+26` Stage-A packing + odd `((y >> 18) << 1) \| 1` Stage-B locator + `16 B` $`(S_1, S_3)`$ `25`-moment Vandermonde annihilator ($`m_{\mathrm{vis}} \le 23`$) & wide-$`n_r \gt 23`$ span-dependent ($`b(l_{\mathrm{hid}}) = B_{\mathrm{vis}} u`$) Frobenius-consistent `PinSketch-12` cancelled-pair solver ($`H_{\mathrm{send}} = 24`$, $`0 \lt R_{\mathrm{send}} \le 10,800`$, $`n_r \le 1,024`$, $`k \le 11`$, full $`12 \times (k + 1)`$ Frobenius rank, exhaustive $`2^k`$ cosets at $`k \le 8`$ or base + $`k`$ toggles at $`k \in [9, 11]`$ for direct/complement weight $`\le 11`$, first-$`\min(64, n_r)`$ `1`-flip weight-`12` / $`(n_r - 12)`$ on cosets $`\lt 16`$; fails closed outside), `T5C` **`96 B`** $`\mathbb{F}_{2^{64}}[u]/(u^3 + u + 1)`$ $`(S_1, S_3, H_1 = \bigoplus h_0 v, H_3 = \bigoplus h_0 v^3)`$ zero-kernel anchor (even-multiplicity $`(S_1, S_3) \ne (0, 0)`$) + `16`-point MDS `w[3]` lane & zero-heavy `191`-plane quotient ($`\mathrm{rank}(B_{\mathrm{vis}}) = m_{\mathrm{vis}}`$ and $`\mathrm{rank}(B_{\mathrm{act}}) \lt \mathrm{rank}([B_{\mathrm{act}} \mid b_{\mathrm{act}}(h_0)])`$ for wide extraction when not resolved by a nonzero cubic anchor), uniform `OCELOT_BAD_STATE` on `OCELOT_SYNC_LOOKUP_ERROR` (`0xFFFFFFFFu`) or malformed candidates, and $`O(1)`$ `V2LocalKeyHt` bucket chains |
| Streaming schedule, stateless MT receiver & contiguous peel gate (`@@OCELOT_1.0`) | `src/core/ocelot_api.cpp`, `src/core/ocelot_peel_decoder.cpp` | `ocelot_stream_burst_interleave32_frame`, `ocelot_stream_schedule_tx_frame`, `ocelot_stream_decoder_has_anchor`, `ocelot_stream_decoder_contiguous_prefix_cells`, `ocelot_stream_decoder_mt_scratch_bytes`, `ocelot_stream_decoder_ingest_local_batch_mt` (`N >= 131,072` worker-dispatch threshold), `ocelot_stream_decoder_set_peel_gate`, `ocelot_stream_decoder_step_peel_gated` (`128`-bit adjacent-count energy gate using widened `int64_t` `cnt32` differences; per `include/ocelot.h:369-373, 752-756`, `pop_budget == 0` is strictly non-committing, `pop_budget > 0` authorizes `Packet-0` `PinSketch` insertion and propagates residual `pop_budget` into nested cell-queue peeling, returning `OCELOT_MORE_WORK` when paused) |
