# Ocelot Mathematical Specification & Chapter Index

Start with [`math.md`](math.md) for a 5-minute conceptual overview, or [`code_math.md`](code_math.md) for exact `.rodata` symbol, wire offset, arena overlay, and kernel-slot mappings. Each chapter under `docs/math/` is kept strictly under `22 KiB` so GitHub MathJax renders every page instantaneously.

---

## Chapter Index

| Ch. | File | Scope |
| :---: | :--- | :--- |
| **1** | [`01-skip-samplers-and-radix-slab.md`](docs/math/01-skip-samplers-and-radix-slab.md) | Streaming PRFs (`SipHash-2-4-128` vs `AES-128-MMO`), zero-FP `Q24 * Q15` & `HARMONIC` skip samplers, L2-resident fused AVX-512 `VPEXPANDQ` ingestion, and `512`-cell L1D radix slabs (`Sampler.lean`, `6` theorems). |
| **2** | [`02-gf64-pair3-and-artin-schreier.md`](docs/math/02-gf64-pair3-and-artin-schreier.md) | $`\mathbb{F}_{2^{64}}`$ (`0x1B`) carryless reduction, 11-multiply Itoh–Tsujii & 24-way batched SIMD inversion, degree-2 `PAIR3` Newton/BCH equations, `0xA000000000000000` trace mask & `512 B` Artin–Schreier solver $`H_{\mathrm{AS}}`$, and multi-limb `16 B`/`32 B` linear recovery (`Gf64Poly0x1B.lean` & `BchPairCell.lean`, `11` theorems). |
| **3** | [`03-pinsketch-peeling-and-vtc.md`](docs/math/03-pinsketch-peeling-and-vtc.md) | Packet-0 `PinSketch` (`d <= 32` in `640 B`), joint singleton + `PAIR3` peeling, `global_s3` degree-2 escape, burst-loss 32-frame interleaver, and wrapping $`\mathbb{Z}/2^{128}\mathbb{Z}`$ `VTC-128` commit soundness (`Peeling.lean`, `PinSketch.lean`, `Summary.lean`, `11` theorems). |
| **4** | [`04-lean4-theorems-isa-and-references.md`](docs/math/04-lean4-theorems-isa-and-references.md) | Complete **`34`-theorem Lean 4 inventory** (`31` primary + `3` supplemental across `9` modules), **`15`-slot per-TU SIMD dispatch table** (`9` hardware/software tiers + pure-`SSSE3` sync split), `OCL1`/`OCLC` & `OCSY` `1.0` wire headers, and primary bibliography. |
| **5** | [`05-rateless-sync-haar-bch3.md`](docs/math/05-rateless-sync-haar-bch3.md) | One-way rateless sync (`ocelot_sync_*`, `OCSY` `1.0`) Plane 1: Feistel/AES-MMO key whitening, `DualVtc128`, $`\mathbb{F}_{2^{48}}`$ (`0x2D`) two-pass carryless reduction, zero-bit right-child Haar tree splits, transactional `BCH(3)` + `chk3` peeling, `JTC` global-moment endgame (`G12`/`G24`), zero-locator parity, and $`2^{-48}`$ collision handling (`SyncSplitParity.lean` & `SyncGf48Poly0x2D.lean`, `4` theorems). |
| **6** | [`06-grouped-payload-and-orientation.md`](docs/math/06-grouped-payload-and-orientation.md) | One-way rateless sync Plane 2: `128`-group parallel local elimination (`Stage 2A`), pure-integer $`\lceil 32\sqrt{b} \rceil`$ global Haar coupling (`Stage 2B`), disjoint-leaf push-down, slab-major `k = 8` Russian-peasant `M4RI`, `88`-row `GF(256)` (`0x11B`) dense guard, owned/borrowed/stateless 1-bit $`\mathbb{Z}/4\mathbb{Z} \to \mathbb{F}_2`$ orientation, and `Q1`/`Q2` arena overlays (`SyncMod4Orient.lean`, `2` theorems). |

---

## Unified Notation Across Both Engines

| Symbol | Meaning | Source Definition |
| :--- | :--- | :--- |
| $`A, B`$, $`\Delta`$, $`d`$ | Remote & local key sets; $`\Delta = A \bigtriangleup B`$, $`d = \lvert \Delta \rvert`$ | `only_remote` $`= A \setminus B`$, `only_local` $`= B \setminus A`$ |
| $`K`$ | Key width in bytes (`4, 8, 16, 32` for `stream`; `8, 16, 32` for `sync`) | `key_bytes` in `ocelot_stream_config_t` / `ocelot_sync_config_t` |
| $`\mathbb{F}_{2^{64}}`$ (`0x1B`) | Stream cell & `PinSketch` field $`\mathbb{F}_2[T]/(T^{64}+T^4+T^3+T+1)`$ | `kGf64PolyLow = 0x1BULL` (`ocelot_kernels.hpp`) |
| $`\mathbb{F}_{2^{48}}`$ (`0x2D`) | Sync Plane-1 locator field $`\mathbb{F}_2[x]/(x^{48}+x^5+x^3+x^2+1)`$ | `kSyncGf48Mask = 0xFFFFFFFFFFFFULL`, `sync_gf48_fold96` (`ocelot_sync_tables.hpp`) |
| $`\mathbb{F}_{2^8}`$ (`0x11B`) | Sync Plane-2 `88`-row dense guard field $`\mathbb{F}_2[z]/(z^8+z^4+z^3+z+1)`$ | `sync_gf256_mul_0x11b` / hardware `VGF2P8MULB` (`ocelot_sync_tables.hpp`) |
| $`u(x), v(x)`$ | Sync 48-bit whitened locator & $`P`$-byte Plane-2 value ($`P \in \{2, 16, 32\}`$) | `sync_whiten_vtc_batch` (Slot 10), `sync_locator_batch` (Slot 11) |
| $`(s_1, p, s_3, s_5, \mathrm{chk}_3)`$ | Sync Plane-1 Haar cell tuple (`48 + 1 + 48 + 48 + 8` bits) | `SyncP1Leaf` (`s1_t = (s1 << 1) \| p`), `sync_plane1_moments_batch` (Slot 12) |
| $`g_{\mathrm{head}}`$ | Sync global Plane-1 odd-moment count (`12` default `Gold`; `24` with `G24`) | `OcelotSyncPrpCtx::g_head`, `OCELOT_SYNC_FLAG_G24` |
| $`G_{\mathrm{grp}}, Q`$ | Sync Plane-2 group count (`128`) & sparse slots per table (`1,024`) | `kSyncP2Groups = 128`, `kSyncP2Slots = 1024` (`ocelot_sync_internal.hpp`) |
| `VTC-128` / `DualVtc128` | Wrapping 128-bit / dual odd-forced 64-bit modular commit verifiers | `vtc_sum128[16]` (`OCL1`), `vtc0`/`vtc1` (`OCSY` Frame 0) |

---

## Summary of `ocelot_stream_*` Coded-Cell Profiles (`9` Profiles)

| Profile Enum | Key Width | Wire / Cell | RAM Stride | Algebraic Payload | Tag / Count on Wire |
| :--- | :---: | ---: | ---: | :--- | :--- |
| `OCELOT_STREAM_PROFILE_PAIR3_21B` *(default)* | `4 B / 8 B` | `21 B` | `32 B` | `wx0`, `s3` (`16 B`) | `tag32` + `cnt8` |
| `OCELOT_STREAM_PROFILE_PAIR3_20B` | `4 B / 8 B` | `20 B` | `32 B` | `wx0`, `s3` (`16 B`) | `tag24` + `cnt8` |
| `OCELOT_STREAM_PROFILE_PAIR3_24B` | `4 B / 8 B` | `24 B` | `32 B` | `wx0`, `s3` (`16 B`) | `tag32` + `cnt32` |
| `OCELOT_STREAM_PROFILE_SINGLETON_13B` | `4 B / 8 B` | `13 B` | `16 B` | `wx0` (`8 B`) | `tag32` + `cnt8` |
| `OCELOT_STREAM_PROFILE_SINGLETON_16B` | `4 B / 8 B` | `16 B` | `16 B` | `wx0` (`8 B`) | `tag32` + `cnt32` |
| `OCELOT_STREAM_PROFILE_KEY128_24B` | `16 B` | `24 B` | `32 B` | `wx0`, `x1` (`16 B`) | `tag32` + `cnt32` |
| `OCELOT_STREAM_PROFILE_KEY128_PAIR3` | `16 B` | `37 B` | `48 B` | `wx0`, `x1`, `s3`, `m1` (`32 B`) | `tag32` + `cnt8` |
| `OCELOT_STREAM_PROFILE_KEY256_40B` | `32 B` | `40 B` | `48 B` | `wx0`, `x1`, `x2`, `x3` (`32 B`) | `tag32` + `cnt32` |
| `OCELOT_STREAM_PROFILE_KEY256_PAIR3` | `32 B` | `69 B` | `80 B` | `wx0..x3`, `s3`, `m1..m3` (`64 B`) | `tag32` + `cnt8` |

---

## Summary of `ocelot_sync_*` (`OCSY` `1.0`) Operating Modes

| `ocelot_sync_config_t` Configuration | Key Widths | Value Bytes $`P`$ | Sign Byte $`s`$ | Receiver Local Key Storage |
| :--- | :---: | :---: | :---: | :--- |
| `max_keys > 0`, `flags = 0` *(owned index)* | `8 B, 16 B, 32 B` | `2` (`8 B`) or $`K`$ | `0` | Open-addressed `owned_index` inside caller workspace |
| `max_keys > 0`, `OCELOT_SYNC_FLAG_BORROW_SORTED` | `8 B, 16 B, 32 B` | `2` (`8 B`) or $`K`$ | `0` | Zero internal key table; borrows caller's sorted slice at `decode` |
| `max_keys == 0` *(stateless mod-4 orientation)* | `8 B, 16 B, 32 B` | `2` (`8 B`) or $`K`$ | `1` | Zero retained keys; 1-bit `rx_a_hi` + mod-4 `p2_cnt4` / `dense_cnt` |
| `+ OCELOT_SYNC_FLAG_G24` *(optional)* | `8 B, 16 B, 32 B` | Same as above | Same | Expands Plane-1 global odd moments $`g_{\mathrm{head}}`$ from `12` to `24` |

---

## Verification Summary

- **Formal Proofs (`proofs/ocelot_bounds/`):** `lake build -KleanArgs=-DwarningAsError=true` + `AxiomAudit.lean` verify all **`34` audited theorems** (`31` primary + `3` supplemental) across `9` Lean 4 modules with `0` `sorry`, `0` custom axioms, and `0` `native_decide`.
- **Runtime, Disassembly & Fuzz Qualification:** `ctest` (`13/13` suites), `scripts/audit_isa.py --hooks-off --require-shared --check-linked-elfs --check-consumer-imports`, and `scripts/verify_perf_gates.py --check-source --build-dir` enforce `61/61` versioned C99 exports, `15/15` reachable `OcelotKernelTable` slots, `0` SIMD/ABI/COMDAT/`.init_array`/FP leaks, `.su <= 12,288 B`, bit-exact wire equivalence across all `9` ISA targets and `4` language bindings (C99, Rust, Go, Python), and `0` silent false reconciliations across `3,000,000` adversarial fuzzing sessions (`1,000,000` stream + `2,000,000` rateless sync).
