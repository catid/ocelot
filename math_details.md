# Ocelot Mathematical Specification — Chapter Index

This document is the technical hub for **Ocelot** (`OCELOT_1.0`). To keep every mathematical page fast to render, the specification is split into five self-contained chapters synchronized with [`code_math.md`](code_math.md), [`BENCHMARKS.md`](BENCHMARKS.md), the production source (`src/core/`, `src/internal/`, `src/kernels/`), and the **`33` audited zero-`sorry` Lean 4 theorems** (`30` primary + `3` supplemental) in [`proofs/ocelot_bounds/`](proofs/ocelot_bounds/README.md).

---

## Chapter Map

| Chapter | File | Contents & Certified Modules |
| :---: | :--- | :--- |
| **1** | [`01-skip-samplers-and-radix-slab.md`](docs/math/01-skip-samplers-and-radix-slab.md) | Scale-free telescoping skip schedules (`BETA_150`, `BETA_120`, `BETA_162`, `HARMONIC`), exact `Q24*Q15` tables, `isqrt64`, universal Cell-0 invariant, `SplitMix64` Role B stepper, dual `ingest_q24_stream` + 512-cell L1D radix slab (`Sampler.lean`, `6` theorems). |
| **2** | [`02-gf64-pair3-and-artin-schreier.md`](docs/math/02-gf64-pair3-and-artin-schreier.md) | $`\mathbb{F}_{2^{64}}`$ (`0x1B`) arithmetic, 2-CLMUL + `kGf64RedTopNib[16]` reduction, SWAR byte-spread squaring, portable 10-mul + 63-sq `gf64_inv` & fused 8-lane 8-mul SIMD Itoh–Tsujii (`4` GFNI Frobenius jump panels) in 24-way Montgomery batch inversion, trace mask `0xA000000000000000`, `512 B` `kArtinSchreierH[64]` & GFNI affine solver, `PAIR3` cubic pair recovery, 1-round Feistel whitening & linear upper-limb recovery (`Gf64Poly0x1B.lean` `6`, `BchPairCell.lean` `5`). |
| **3** | [`03-pinsketch-peeling-and-vtc.md`](docs/math/03-pinsketch-peeling-and-vtc.md) | Packet-0 capacity-32 `PinSketch` (odd power sums, pre-BM64 Newton $`d \in \{1, 2\}`$ shortcut, 64-step inversion-free Berlekamp–Massey, fused Frobenius split-field check + batch Berlekamp trace splitting, `key == 0` recovery), priority `peel_queue`/`pair_queue` peeling, Frame-0 global `S_3` escape, odd-forced modular tags, $`\mathbb{Z}/2^{128}\mathbb{Z}`$ `G_vtc`, 6-step zero-mutation VTC barrier, KDF domain tags (`ITM1`/`ITM2`/`VTC1`/`MIX1`), `AES-128-MMO` & `SipHash-2-4-128` (`PinSketch.lean` `5`, `Peeling.lean` `4`, `Summary.lean` `2`). |
| **4** | [`04-lean4-theorems-isa-and-references.md`](docs/math/04-lean4-theorems-isa-and-references.md) | Complete 33-theorem Lean 4 ledger with explicit hypotheses & scope (`proofs/ocelot_bounds/`), 9 isolated per-ISA kernel TUs (`13` kernel slots), exact `OCELOT_1.0` wire framing (`OCL1` `48 B` / `OCLC` `16 B`) & primary bibliography. |
| **5** | [`05-algebraic-sync-slpb8-sr-irs-and-gf4.md`](docs/math/05-algebraic-sync-slpb8-sr-irs-and-gf4.md) | Algebraic Sync (`OCSY`/`OCSR`): `SLPB-8`, zero-header-bit hybrid Stage-1 sketch (`1 <= m <= 32` `< 2 KiB` self-reciprocal RS `SR-IRS` + `33 <= m <= 255` Cantor-basis LCH Pruned Transposed Additive FFT with literal Cantor `72 B` Factored Frobenius `T -> Syn` bridge), `GF(4)` Subspace-MUSIC heavy-nullspace scan, `GF(2^48)` `0x2D` cubic split + `PinSketch-24`, `Mod-4` sign, and `T3` / `T5A` / `T5C` (`V2SlpbSrIrs.lean`, `5` theorems). |

---

## Core Conventions & Notation

| Symbol | Meaning | Code Definition |
| :--- | :--- | :--- |
| $`A, B`$ | Remote & local finite key sets; $`\Delta = A \bigtriangleup B`$, $`d = \lvert \Delta \rvert`$ | `only_remote` $`= A \setminus B`$, `only_local` $`= B \setminus A`$ |
| $`K`$ | Fixed key width in bytes: $`K \in \{4, 8, 16, 32\}`$ | `ocelot_stream_config_t::key_bytes` |
| $`\mathbb{F}_{2^{64}}`$ | Binary extension field $`\mathbb{F}_2[T]/(T^{64} + T^4 + T^3 + T + 1)`$ | `kGf64PolyLow = 0x1BULL` |
| $`\tilde{x}_0`$ | Whitened 64-bit lane-0 field element (zero-extended for `4 B`/`8 B`, Feistel-whitened for `16 B`/`32 B`) | `out_whitened_x0` (`ocelot_kernels.hpp`) |
| $`s_1, s_3`$ | Linear & cubic power sums $`\bigoplus \tilde{x}_0`$, $`\bigoplus \tilde{x}_0^3`$ over $`\mathbb{F}_{2^{64}}`$ | RAM cell words `w[0]`, `s3` |
| $`\Delta_\ell, M_\ell`$ | Upper-limb XOR sum $`\bigoplus x_\ell`$ and cross-product $`\bigoplus \tilde{x}_0 x_\ell`$ ($`\ell \in \{1..w-1\}`$) | `KEY128_PAIR3` (`w=2`), `KEY256_PAIR3` (`w=4`) |
| $`H_{\mathrm{AS}}`$ | Rank-63 right-inverse matrix solving $`u^2 \oplus u = h`$ with $`(H_{\mathrm{AS}} h)_0 = 0`$ | `kArtinSchreierH[64]` (`512 B`), `kArtinSchreierGfni[8][8]` |
| $`t(x)`$ | Odd-forced 32-bit modular item tag $`(\mathrm{hi32}(H_{\mathrm{item}}(x)) \mathbin{\mid} 1)`$ | `out_tag32_odd` (`24`-bit masked in `PAIR3_20B`) |
| $`G_{\mathrm{vtc}}(A)`$ | Sender's 128-bit wrapping modular aggregate $`\sum_{x \in A} H_{\mathrm{vtc}}(x) \pmod{2^{128}}`$ (subtracted locally by Peer B) | `ocelot_stream_wire_header_t::vtc_sum128[16]` |

---

## Summary of the 9 Coded-Cell Profiles

Every profile stores XOR words first, followed by a trailing `(tag32, cnt32)` pair in RAM (packed to `tag24` / `cnt8` modulo `256` on wire where configured):

| Profile Enum | Key Width | Wire / Cell | RAM Stride | Algebraic Payload | Tag / Count on Wire |
| :--- | :---: | ---: | ---: | :--- | :--- |
| `OCELOT_STREAM_PROFILE_PAIR3_21B` *(init default)* | `4 B / 8 B` | `21 B` | `32 B` | `wx0`, `s3` (`16 B`) | `tag32` + `cnt8` |
| `OCELOT_STREAM_PROFILE_PAIR3_20B` | `4 B / 8 B` | `20 B` | `32 B` | `wx0`, `s3` (`16 B`) | `tag24` + `cnt8` |
| `OCELOT_STREAM_PROFILE_PAIR3_24B` | `4 B / 8 B` | `24 B` | `32 B` | `wx0`, `s3` (`16 B`) | `tag32` + `cnt32` |
| `OCELOT_STREAM_PROFILE_SINGLETON_13B` | `4 B / 8 B` | `13 B` | `16 B` | `wx0` (`8 B`) | `tag32` + `cnt8` |
| `OCELOT_STREAM_PROFILE_SINGLETON_16B` | `4 B / 8 B` | `16 B` | `16 B` | `wx0` (`8 B`) | `tag32` + `cnt32` |
| `OCELOT_STREAM_PROFILE_KEY128_24B` | `16 B` | `24 B` | `32 B` | `wx0`, `x1` (`16 B`) | `tag32` + `cnt32` |
| `OCELOT_STREAM_PROFILE_KEY128_PAIR3` | `16 B` | `37 B` | `48 B` | `wx0`, `x1`, `s3`, `m1` (`32 B`) | `tag32` + `cnt8` |
| `OCELOT_STREAM_PROFILE_KEY256_40B` | `32 B` | `40 B` | `48 B` | `wx0`, `x1`, `x2`, `x3` (`32 B`) | `tag32` + `cnt32` |
| `OCELOT_STREAM_PROFILE_KEY256_PAIR3` | `32 B` | `69 B` | `80 B` | `wx0..x3`, `s3`, `m1..m3` (`64 B`) | `tag32` + `cnt8` |

---

## Verification Scope

- **Formal Proofs (`proofs/ocelot_bounds/`):** `lake build -KleanArgs=-DwarningAsError=true` verifies all **`33` audited theorems** (`30` primary + `3` supplemental) across `7` modules with compile-time `AxiomAudit.lean` (`Lean.collectAxioms`, `0` `sorry`, `0` custom axioms, `0` native-compiler evaluation axioms), certifying the algebraic field, sampler brackets & `Q24` step monotonicity, peeling invariants, `cnt8` unit injectivity, and abstract residual-sketch VTC commit theorem (`Sep_H`).
- **Runtime & Cross-ISA Testing (`ctest`):** Validates C99 ABI widths (`sizeof(ocelot_stream_config_t) == 128`, `sizeof(ocelot_stream_wire_header_t) == 48`, `sizeof(ocelot_stream_wire_cont_header_t) == 16`, `sizeof(ocelot_sync_config_t) == 128`, `sizeof(ocelot_sync_wire_header_t) == 48`, `sizeof(ocelot_sync_wire_req_t) == 32`), bit-exact wire equivalence across all `6` live x86-64 backends in `test_simd_kats` (plus cross-compiled `ARM64` `QEMU` and `WASM SIMD128` targets), adversarial fuzzing (`100,000` trials per engine in default `ctest`, which invokes `test_adversarial_fuzz --scale-div 10`; `0` silent false reconciliations across `2,000,000` total streaming + algebraic-sync trials at `--scale-div 1`), and `0` hot-path heap allocations.
