# Ocelot Mathematical Specification & Chapter Index

Start with [`math.md`](math.md) for a 5-minute conceptual overview, or [`code_math.md`](code_math.md) for exact `.rodata` symbol, wire offset, arena overlay, and kernel-slot mappings. Each chapter under `docs/math/` is kept strictly under `22 KiB` so GitHub MathJax renders every page instantaneously.

---

## Chapter Index

| Ch. | File | Scope |
| :---: | :--- | :--- |
| **1** | [`01-skip-samplers-and-radix-slab.md`](docs/math/01-skip-samplers-and-radix-slab.md) | Streaming PRFs (`SipHash-2-4-128` vs `AES-128-MMO`), zero-FP `Q24 * Q15` & `HARMONIC` skip samplers, L2-resident fused AVX-512 `VPEXPANDQ` ingestion, and `512`-cell L1D radix slabs (`Sampler.lean`, `6` theorems). |
| **2** | [`02-gf64-pair3-and-artin-schreier.md`](docs/math/02-gf64-pair3-and-artin-schreier.md) | $`\mathbb{F}_{2^{64}}`$ (`0x1B`) carryless reduction, `10`-multiply (`+ 63` squarings) portable scalar & `8`-multiply (`24`-way Montgomery-batched) SIMD Itoh–Tsujii inversion (matching `10`-multiply Lean `gf64Inv`), degree-2 `PAIR3` Newton/BCH equations, `0xA000000000000000` trace mask & `512 B` Artin–Schreier solver $`H_{\mathrm{AS}}`$, and multi-limb `16 B`/`32 B` linear recovery (`Gf64Poly0x1B.lean` & `BchPairCell.lean`, `11` theorems). |
| **3** | [`03-pinsketch-peeling-and-vtc.md`](docs/math/03-pinsketch-peeling-and-vtc.md) | Packet-0 `PinSketch` (`d <= 32` nonzero in `640 B`), joint degree-1 + `PAIR3` peeling, burst-loss 32-frame interleaver, and wrapping $`\mathbb{Z}/2^{128}\mathbb{Z}`$ `VTC-128` conditional commit soundness (`Peeling.lean`, `PinSketch.lean`, `Summary.lean`, `11` theorems). |
| **4** | [`04-lean4-theorems-isa-and-references.md`](docs/math/04-lean4-theorems-isa-and-references.md) | Complete **`42`-theorem Lean 4 inventory** (`39` primary + `3` supplemental across `11` modules), **`19`-slot per-TU SIMD dispatch table** (`9` hardware/software tiers + pure-`SSSE3` sync split), `OCL1`/`OCLC` & `OCSY` `1.0` wire headers, and primary bibliography. |
| **5** | [`05-rateless-sync-haar-bch3.md`](docs/math/05-rateless-sync-haar-bch3.md) | One-way rateless sync (`ocelot_sync_*`, `OCSY` `1.0`) Plane 1: `4`-round (`2`-`AESENC`/round) Feistel key whitening across `8/16/32 B`, `DualVtc128`, $`\mathbb{F}_{2^{48}}`$ (`0x2D`) two-pass carryless reduction & `9`-multiply `+` square inversion, zero-bit child parity & right-child Haar tree splits (`3`-bit `SplitMix64` `chk3`), transactional `BCH(3)` peeling, `JTC` full-radius (`12`/`24`) global-moment endgame with closed-form `L = 4` quartic & deterministic 48-basis Frobenius table splitting, zero-locator parity, and $`2^{-48}`$ collision analysis (`SyncSplitParity.lean` & `SyncGf48Poly0x2D.lean`, `4` theorems). |
| **6** | [`06-grouped-payload-and-orientation.md`](docs/math/06-grouped-payload-and-orientation.md) | One-way rateless sync Plane 2: `128`-group parallel local elimination, piecewise pure-integer global Haar coupling (`min(b, 6133, max(2048, ceil(32*sqrt(b))))`), disjoint-leaf push-down, `512`-column slab-major `4`-bit (`6`-bit on `AVX-512` & `AVX2` + parallel trailing slabs) / `8`-bit Four-Russians `M4RI`, `rank_deficit` early gating, `11`-row `GF(256)` (`0x11B`) dense completion with packed stateless orientation column, decoupled owned (SipHash-1-3, 32-sharded at `>= 16,384` slots / parallel MT at `>= 2,048` keys) / sorted-view / stateless 1-bit multiplicity-$`w_i`$ $`\mathbb{Z}/4\mathbb{Z} \to \mathbb{F}_2`$ orientation, MSB radix commit sort, and `Q1`/`Q2` arena overlays (`SyncMod4Orient.lean`, `2` theorems). |
| **7** | [`07-kv-multiset-and-page-delta-sync.md`](docs/math/07-kv-multiset-and-page-delta-sync.md) | `OCELOT_2.0` Key-Value Map ($`\mathbb{F}_{2^{64}}`$ `0x1B` rank-1 Cauchy–Schwarz value-moment cells + inline $`v_A \oplus v_B`$ + `OVERSIZE` digest peeling), Mersenne $`\mathbb{F}_{2^{61}-1}`$ signed-multiplicity Multisets, and `4/8/16 KiB` `64`-sub-block `GF(256)` (`0x11D`) Cauchy Page Delta-Sync in `1.0 RTT` `PATCH_1RTT` & `0.5 RTT` `ONEWAY_0RTT` (`KvCauchySchwarz.lean` & `PageSubblockCauchy.lean`, `8` theorems). |

---

## Unified Notation Across Both Engines

| Symbol | Meaning | Source Definition |
| :--- | :--- | :--- |
| $`A, B`$, $`\Delta`$, $`d`$ | Remote & local key sets; $`\Delta = A \bigtriangleup B`$, $`d = \lvert \Delta \rvert`$ | `remote_only` $`= A \setminus B`$, `local_only` $`= B \setminus A`$ (`ocelot_diff_view_t`) |
| $`K`$ | Key width in bytes (`4, 8, 16, 32` for `stream`; `8, 16, 32` for `sync`) | `key_bytes` in `ocelot_stream_config_t` / `ocelot_sync_config_t` |
| $`\mathbb{F}_{2^{64}}`$ (`0x1B`) | Stream cell & `PinSketch` field $`\mathbb{F}_2[T]/(T^{64}+T^4+T^3+T+1)`$ | `kGf64PolyLow = 0x1BULL` (`ocelot_kernels.hpp`) |
| $`\mathbb{F}_{2^{48}}`$ (`0x2D`) | Sync Plane-1 locator field $`\mathbb{F}_2[x]/(x^{48}+x^5+x^3+x^2+1)`$ | `kSyncGf48Mask = 0xFFFFFFFFFFFFULL`, `sync_gf48_fold96` (`ocelot_sync_tables.hpp`) |
| $`\mathbb{F}_{2^8}`$ (`0x11B`) | Sync Plane-2 `11`-row dense completion field $`\mathbb{F}_2[z]/(z^8+z^4+z^3+z+1)`$ | `kSyncP2DenseRows = 11`, `g_sync_tbl.gf256_mul_{lo,hi}` / hardware `VGF2P8MULB` (`ocelot_sync_kernels.hpp`) |
| $`u(x), v(x)`$ | Sync 48-bit whitened locator & $`P = K - 6`$-byte Plane-2 value ($`P \in \{2, 10, 26\}`$) | `sync_ingest_tile` (Slot 10), `sync_recover_tile` (Slot 15) |
| $`(s_1^{(t)}, p, s_3, s_5, \mathrm{chk}_3)`$ | Sync Plane-1 Haar cell statistics (`48 + 1 + 48 + 48 + 3` bits) | `SyncPlane1Cell` ($`s_1^{(0)}=\bigoplus u`$, $`s_1^{(1)}=\bigoplus \pi_1(u)`$, separate `par`, 3-bit `chk3`), `sync_bch3_batch` (Slot 12) |
| $`g_{\mathrm{head}}`$ | Sync global Plane-1 odd-moment count (`12` default Gold G12; `24` G24) | `OcelotSyncPrpCtx::g_head`, `ocelot_sync_config_t::head_moments` |
| $`G_{\mathrm{grp}}, Q`$ | Sync Plane-2 group count (`128`) & sparse slots per table (`1,024`) | `kSyncP2Groups = 128`, `kSyncP2Slots = 1024` (`ocelot_sync_kernels.hpp`) |
| `VTC-128` / `DualVtc128` | Wrapping 128-bit / dual odd-forced 64-bit modular commit verifiers | `vtc_sum128[16]` (`OCL1`), `vtc0`/`vtc1` (`OCSY` Frame 0) |

---

## Summary of `ocelot_stream_*` `PAIR3` Wire Cell Layouts (`5` `(key_bytes, count_width)` Profiles)

| Config `(key_bytes, count_width)` | Wire Profile ID | Wire / Cell | RAM Stride | Algebraic Payload | Tag / Count on Wire |
| :--- | :---: | ---: | ---: | :--- | :--- |
| `(4/8 B, PACKED8)` *(default)* | `0x01` | `21 B` | `32 B` | `wx0`, `s3` (`16 B`) | `tag32` + `cnt8` |
| `(4/8 B, PACKED8_TAG24)` | `0x02` | `20 B` | `32 B` | `wx0`, `s3` (`16 B`) | `tag24` + `cnt8` |
| `(4/8 B, ALIGNED32)` | `0x03` | `24 B` | `32 B` | `wx0`, `s3` (`16 B`) | `tag32` + `cnt32` |
| `(16 B, PACKED8)` | `0x12` | `37 B` | `48 B` | `wx0`, `x1`, `s3`, `m1` (`32 B`) | `tag32` + `cnt8` |
| `(32 B, PACKED8)` | `0x22` | `69 B` | `80 B` | `wx0..x3`, `s3`, `m1..m3` (`64 B`) | `tag32` + `cnt8` |

---

## Summary of `ocelot_sync_*` (`OCSY` `1.0`) Operating Modes

| `ocelot_sync_config_t` `(orientation, storage)` | Key Widths $`K`$ | Value Bytes $`P = K - 6`$ | Sign Byte $`s`$ | Receiver Local Key Storage |
| :--- | :---: | :---: | :---: | :--- |
| `MEMBER_INDEX`, `OWNED_INDEX` (`max_keys > 0`) | `8 B, 16 B, 32 B` | `2, 10, 26` | `0` | SipHash-1-3 `owned_index` inside caller workspace (`32`-sharded at `>= 16,384` slots; parallel MT at `>= 2,048` keys) |
| `MEMBER_INDEX`, `SORTED_VIEW` | `8 B, 16 B, 32 B` | `2, 10, 26` | `0` | Zero internal key table; immutable unsigned bytewise sorted slice bound once via `set_sorted_local` |
| `MOD4`, `NONE` *(stateless)* | `8 B, 16 B, 32 B` | `2, 10, 26` | `1` | Zero retained keys; 1-bit `rx_a_hi` + mod-4 `p2_cnt4` / `dense_cnt` |
| `head_moments = 24` *(optional G24)* | `8 B, 16 B, 32 B` | `2, 10, 26` | Same | Expands Plane-1 global odd moments $`g_{\mathrm{head}}`$ from `12` to `24` |

---

## Verification Summary

- **Formal Proofs (`proofs/ocelot_bounds/`):** `lake build -KleanArgs=-DwarningAsError=true` + `AxiomAudit.lean` verify all **`42` audited theorems** (`39` primary + `3` supplemental) across `11` Lean 4 modules with `0` `sorry`, `0` custom axioms, and `0` `native_decide`.
- **Test & Cross-Target Qualification:** Default `ctest` executes `16` native test targets (including `test_kv_sync` and `test_page_sync`) including `test_simd_kats` (all `6` live x86-64 tiers plus both `+PCLMUL` and pure-`SSSE3` tables) and `test_adversarial_fuzz --scale-div 10` (`300,000` sessions: `100,000` `ocelot_stream_*` + `200,000` `ocelot_sync_*`). Full-scale release qualification executes `test_adversarial_fuzz --scale-div 1` (**`3,000,000` sessions**: `1,000,000` `ocelot_stream_*` + `2,000,000` `ocelot_sync_*`, `0` observed silent false reconciliations, `0` hot-path allocations), cross-target CTest suites on `ARM64` (`OCELOT_ISA_NEON_V80` & `OCELOT_ISA_NEON_PMULL` under `qemu-aarch64`) and `OCELOT_ISA_WASM_SIMD128` (Node.js V8), and shared known-answer vectors across all four language bindings (C99, Rust, Go, Python).
