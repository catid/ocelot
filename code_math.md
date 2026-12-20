# Ocelot Code-to-Mathematics Map

This reference maps every mathematical object, `.rodata` table, wire header field, arena overlay, and SIMD dispatch slot in [`math_details.md`](math_details.md) directly to its source file and symbol in `catid/ocelot`.

---

## 1. Public C99 ABI, Wire Headers & Alignment (`include/ocelot.h`, `cmake/ocelot.map`)

| Mathematical / Protocol Object | Source Symbol (`include/ocelot.h`) | Exact Layout / Value |
| :--- | :--- | :--- |
| Public C99 ABI inventory | `cmake/ocelot.map` | Exact `61` exports (`4` common `ocelot_*` + `35` `ocelot_stream_*` + `22` `ocelot_sync_*`) |
| Workspace alignment | `OCELOT_WORKSPACE_ALIGNMENT` | `64` bytes (`ArenaSlicer` & `sync_align64`) |
| Stream session config | `ocelot_stream_config_t` | `128 B` (`sizeof == 128`, `session_id[16]`, `channel_exporter[32]`, `remote_commitment[32]`) |
| Stream wire headers | `OCELOT_STREAM_WIRE_MAGIC_ANCHOR` / `_CONT` | `0x314C434F` (`"OCL1"` LE, `48 B`) and `0x434C434F` (`"OCLC"` LE, `16 B`) |
| Sync session config | `ocelot_sync_config_t` | `128 B` (`sizeof == 128`: `mtu_bytes` at `36`, `session_id[16]` at `40`, `channel_exporter[32]` at `56`, `reserved[40]` at `88`) |
| Sync wire header | `ocelot_sync_wire_header_t`, `OCELOT_SYNC_WIRE_MAGIC` | `16 B` (`sizeof == 16`, `0x5953434F` `"OCSY"` LE: `key_bytes` at `6`, `flags` at `7`, `session_tag32` at `8`, `frame_seq` at `12`, `bit_len` at `14`); Frame 0 followed by `16 B` `DualVtc128` (`vtc0`, `vtc1` LE64) |
| Sync MTU & worker bounds | `OCELOT_SYNC_{MIN,DEFAULT,MAX}_MTU_BYTES`, `OCELOT_SYNC_MAX_THREADS` | `[96, 8192]` B (default `1408 B`), `1..8` threads |

---

## 2. `15`-Slot Per-TU Dispatch Table (`src/internal/ocelot_kernels.hpp`)

`sizeof(OcelotKernelTable) == 136` on LP64 (`int isa` + padding + `15` function pointers at offsets `8..120`, verified reachable by `scripts/verify_perf_gates.py` dynamic-offset SSA analysis):

| Slot | Offset (LP64) | `OcelotKernelTable` Field | Mathematical Operation |
| ---: | ---: | :--- | :--- |
| `1` | `8` | `prf_derive_batch` | Stream key PRF (`SipHash-2-4-128` or `AES-128-MMO`), whitened $`\tilde{x}_0`$, odd `tag32`, `VTC-128` |
| `2` | `16` | `gf64_mul_s3_batch` | $`\tilde{x}_0^3 \in \mathbb{F}_{2^{64}}`$ (`0x1B`) & upper-limb cross-products $`\tilde{x}_0 x_\ell`$ |
| `3` | `24` | `cell_xor_add_batch` | Coded-cell XOR payload + wrapping `(tag32, cnt32)` accumulation |
| `4` | `32` | `cell_peel_sub_batch` | Signed degree-1 / degree-2 cell residual subtraction during peeling |
| `5` | `40` | `artin_schreier_solve_batch` | $`z^2 \oplus z = h`$ over $`\mathbb{F}_{2^{64}}`$ via `0xA000000000000000` trace + $`H_{\mathrm{AS}}`$ (`GFNI` or LUT) |
| `6` | `48` | `pinsketch_syndrome_batch` | Batched odd power sums $`S_1, S_3, \dots, S_{63} \in \mathbb{F}_{2^{64}}`$ (`256 B` Frame-0 `PinSketch`) |
| `7` | `56` | `splitmix64_step_batch` | Role-B `SplitMix64` state stepping for `512`-cell L1D radix slabs |
| `8` | `64` | `ingest_q24_stream` | Fused L2-resident `Q24 * Q15` skip-jump + cell accumulation (`<= 512 KiB`) |
| `9` | `72` | `pinsketch_chien_search` | Multi-point reciprocal Chien evaluation of degree-$`\le 32`$ locator $`\Lambda(z^{-1})`$ |
| `10` | `80` | `sync_whiten_vtc_batch` | Sync key whitening (`8R` Feistel for `8 B`; `AES-128-MMO` for `16/32 B` in FIPS-197 byte order; `vaeseq_u8(s,0)` + `vaesmcq_u8` + `veorq_u8` on ARMv8 Crypto) + odd-forced `DualVtc128` (`vtc0`, `vtc1`) |
| `11` | `88` | `sync_locator_batch` | 48-bit locator $`u \to (T_1\text{ bit-reversed }\pi_1(u),\text{ Plane-2 group }g\text{ & }3\times 10\text{-bit slot coords},\text{ dense seed})`$ |
| `12` | `96` | `sync_plane1_moments_batch` | Batched $`(u^3, u^5, \mathrm{chk}_3(u))`$ over $`\mathbb{F}_{2^{48}}`$ (`0x2D`) + global odd head moments $`S_1 \dots S_{2g_{\mathrm{head}}-1}`$ |
| `13` | `104` | `sync_cubic_roots_batch` | Vectorized depressed-cubic / Artin–Schreier root solver over $`\mathbb{F}_{2^{48}}`$ (`0x2D`) |
| `14` | `112` | `sync_gf256_fma_batch` | `GF(256)` (`0x11B`) fused multiply-XOR $`\mathrm{dst}[i] \oplus= c \cdot \mathrm{src}[i]`$ (`VGF2P8MULB` or split-nibble `PSHUFB`/`TBL`/`swizzle`) |
| `15` | `120` | `sync_m4ri_xor_batch` | Slab-major `k = 8` Russian-peasant `M4RI` row-XOR accumulation over `(P + s)`-byte Plane-2 payloads |

---

## 3. Streaming Engine Mapping (`src/core/ocelot_{sampler,gf64,slab_builder,peel_decoder,pinsketch}.*`)

| Mathematical Object (Chapters 1–3) | Source File & Symbol | Notes |
| :--- | :--- | :--- |
| `Q24 * Q15` tables & `next_cell_q24` | `src/internal/ocelot_q24_tables.hpp` | `kSchedE_*[64]`, `kSchedM_*[256]` (`1 KiB` each, `0` FP) |
| `HARMONIC` exact integer bracket | `src/core/ocelot_sampler.hpp` | `div128_by_64` + `isqrt64` (`F(k) = (k+1)(k+2)`) |
| $`\mathbb{F}_{2^{64}}`$ (`0x1B`) tables & `H_AS` | `src/core/ocelot_gf64.hpp`, `src/internal/ocelot_kernels.hpp` | `kGf64RedTopNib[16]` (`32 B`), `kGf64SqByte[256]` (`512 B`), `kArtinSchreierH[64]` (`512 B`), `kArtinSchreierGfni[8][8]` |
| `512`-cell L1D radix slab & fused Path A | `src/core/ocelot_slab_builder.cpp` | `kL1SlabCells = 512`, `SlabCursor` (`8 KiB`) |
| Joint singleton + `PAIR3` peeler & `VTC-128` | `src/core/ocelot_peel_decoder.cpp` | `try_peel_pair3_batch` (`24`-way batched Itoh–Tsujii inversion), atomic `VTC-128` commit |
| Frame-0 `PinSketch` (`d <= 32`) | `src/core/ocelot_pinsketch.cpp` | Berlekamp–Massey + Chien search + `cell[0].count` zero-key check |

---

## 4. One-Way Rateless Sync Mapping (`src/core/ocelot_sync_*.cpp`, `src/internal/ocelot_sync_*.hpp`)

| Mathematical Object (Chapters 5–6) | Source File & Symbol | Implementation Details |
| :--- | :--- | :--- |
| Immutable session PRP/AES KDF | `src/core/ocelot_sync_prp.cpp`, `src/internal/ocelot_sync_prp.hpp` | `OcelotSyncPrpCtx`, `sync_prp_init` (`0` `thread_local` state; domain-separated Feistel subkeys, AES-128 round keys, `session_tag32`, $`C_1 \in \mathbb{F}_{2^{48}}^\times`$) |
| Strong `.rodata` algebraic bundle (`0` COMDAT) | `src/internal/ocelot_sync_tables.hpp`, `src/core/ocelot_sync_prp.cpp` | `g_ocelot_sync_tables`: `gf256_mul_{lo,hi}` (`0x11B`), `clmul4x4`, `aes_te0..3`, `as_nibble`, `frob_nibble`, `pi1_nibble`, `pi1_inv_nibble`, byte-sliced SIMD nibble LUTs, `GFNI` 64-bit affine matrices |
| Two-pass `0x2D` fold & nibble squaring | `src/internal/ocelot_sync_tables.hpp:69–106` | `sync_gf48_fold96`, `sync_gf48_mul_ce`, `sync_gf48_sqr_ce`, `sync_bitrev48_ce` |
| Checked `Q1`/`Q2` arena overlays & dirty bitmap | `src/core/ocelot_sync_arena.cpp`, `src/internal/ocelot_sync_arena.hpp` | `SyncArenaPlan` (`p1_depth`, `P`, `s`, `ps = P + s`, `p2_dirty` `49 KiB` bitmap avoiding multi-MiB `F_slots` `memset`, overlaid `Q1` Plane-1 / `Q2` Plane-2 decoder buffers `< 16 MiB` @ `100k 8T`) |
| Single-pass & `8T` key ingestion + `merge_partial` | `src/core/ocelot_sync_ingest.cpp`, `src/core/ocelot_sync_api.cpp` | `sync_ingest_keys`, `sync_ingest_keys_mt` (`SyncEncWorkerScratch`), active-depth Plane-1 rollup & fused 3-sub-tree Global-Tree rollup |
| Interleaved `OCSY` `1.0` bitstream framing | `src/core/ocelot_sync_wire.cpp`, `src/internal/ocelot_sync_wire.hpp` | Integer Bresenham Plane-1 / Plane-2 bit scheduler (`0` FP), `ocelot_sync_wire_header_decode` |
| `BCH(3)` solver, transactional rollback & `JTC` | `src/core/ocelot_sync_bch.cpp`, `src/core/ocelot_sync_plane1.cpp` | `sync_solve_cell_bch3`, `SyncP1Event` rollback log (`G1`/`G2`/`G3`), Berlekamp–Massey + Chien/cubic `JTC` over $`g_{\mathrm{head}} \in \{12, 24\}`$ |
| `128`-group Stage 2A & integer $`\lceil 32\sqrt{b} \rceil`$ schedule | `src/core/ocelot_sync_plane2.cpp`, `src/internal/ocelot_sync_plane2.hpp` | `sync_p2_glob_ord_to_b` (`((k-1)^2 >> 10) + 1`), `sync_p2_prepare_groups`, `sync_build_local` (parallel across workers) |
| Stateless 1-bit $`\mathbb{Z}/4\mathbb{Z} \to \mathbb{F}_2`$ projection | `src/internal/ocelot_sync_plane2.hpp:58–62` | `sync_stateless_rhs_bit(n_inc, rx_a_hi, local_b4)` (`((n_inc - a4 + b4) & 3) >> 1`) applied prior to `owner[]` disjoint-leaf push-down |
| Stage 2B slab-major `M4RI` & `88`-row `GF(256)` guard | `src/core/ocelot_sync_m4ri.cpp` | `sync_build_gt_worker`, `sync_solve_global` (`k = 8` Gray-code `ws.gray_mat`), `sync_dense_complete` (`88` `0x11B` rows + stateless sign verification) |
| Owned/borrowed/stateless commit & `DualVtc128` barrier | `src/core/ocelot_sync_commit.cpp` | `sync_verify_commit`: full-key reconstruction, orientation, canonical sort + duplicate check, two-lane `DualVtc128` equality check before publishing `verified_{remote,local}_count` |
