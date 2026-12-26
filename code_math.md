# Ocelot Code-to-Mathematics Map

This reference maps every mathematical object, `.rodata` table, wire header field, arena overlay, and SIMD dispatch slot in [`math_details.md`](math_details.md) directly to its source file and symbol in `catid/ocelot`.

---

## 1. Public C99 ABI, Wire Headers & Alignment (`include/ocelot.h`, `cmake/ocelot.map`)

| Mathematical / Protocol Object | Source Symbol (`include/ocelot.h`) | Exact Layout / Value |
| :--- | :--- | :--- |
| Public C99 ABI inventory | `cmake/ocelot.map` | Exact `80` `OCELOT_2.0` / `OCELOT_2.1` exports (`78` `@@OCELOT_2.0` + `2` `@@OCELOT_2.1`: `4` common `ocelot_*` + `28` `ocelot_stream_*` + `19` `ocelot_sync_*` + `20` `ocelot_kv_*` + `9` `ocelot_page_*`) |
| Workspace alignment | `OCELOT_WORKSPACE_ALIGNMENT` | `64` bytes (`ArenaSlicer` & `sync_align64_checked`) |
| Runtime ISA selector enum | `ocelot_isa_t` (`include/ocelot.h:115–127`) | `OCELOT_ISA_{AUTO,SCALAR,SSSE3,AVX2,AVX2_GFNI,AVX512,AVX512_GFNI_VAES,NEON_V80,NEON_PMULL,WASM_SIMD128}` (`0..9`) |
| Stream session config & plan | `ocelot_stream_config_t`, `ocelot_stream_plan_t`, `ocelot_stream_encoder_commitment` | `56 B` LP64 / `48 B` ILP32 config (`key_bytes`, `count_width`, `schedule`, `prf`, `isa`, `flags` incl. `OCELOT_STREAM_FLAG_COMMITMENT`, `max_cells == 0` auto-sized via `OCELOT_STREAM_AUTO_MAX_CELLS`, `session_id[16]`, nullable `exporter_32`, `remote_commitment_32`); `64 B` LP64 / `36 B` ILP32 plan |
| Stream anchor header | `ocelot_stream_wire_header_t`, `OCELOT_STREAM_WIRE_MAGIC_ANCHOR` | `48 B` (`0x314C434F` `"OCL1"` LE: `magic[4]`, `ver_maj=1`, `ver_min=0`, `profile`, `flags`, `cell_start[4]=0`, `cell_count[4]`, `session_id[16]`, `vtc_sum128[16]`) |
| Stream continuation header | `ocelot_stream_wire_cont_header_t`, `OCELOT_STREAM_WIRE_MAGIC_CONT` | `20 B` (`0x434C434F` `"OCLC"` LE: `magic[4]` at `0`, `profile` at `4`, `flags` at `5`, `cell_count[2]` at `6`, `cell_start[4]` at `8`, `session_tag[8]` low 64 bits of `session_id` at `12`) |
| Sync session config & plan | `ocelot_sync_config_t`, `ocelot_sync_plan_t` | `40 B` LP64 / `36 B` ILP32 config (`key_bytes`, `orientation`, `storage`, `head_moments`, `isa`, `flags`, `mtu_bytes`, `max_keys`, `max_diff`, non-zero `session_id[16]`, `exporter_32` or `OCELOT_SYNC_FLAG_PUBLIC_SESSION`); `56 B` LP64 / `32 B` ILP32 plan |
| Sync wire header | `ocelot_sync_wire_header_t`, `OCELOT_SYNC_WIRE_MAGIC` | `16 B` (`sizeof == 16`, `0x5953434F` `"OCSY"` LE: `key_bytes` at `6`, `flags` at `7` = `mode_flags \| (d_tier << 2)`, `session_tag32` at `8`, `frame_seq` at `12`, `bit_len` at `14`); Frame 0 followed by `16 B` `DualVtc128` (`vtc0`, `vtc1` LE64); ordered contiguous-prefix frames `frame_seq = 0, 1, 2, ...` |
| Sync MTU, capacity & worker bounds | `OCELOT_SYNC_{MIN,DEFAULT,MAX}_MTU`, `OCELOT_SYNC_MAX_DIFF`, `OCELOT_SYNC_MAX_THREADS` | `[96, 8192]` B (default `1408`), `max_diff <= 100000`, `1..64` threads (`ocelot_exec_t`) |

---

## 2. `19`-Slot Per-TU Dispatch Table (`src/internal/ocelot_kernels.hpp:241–351`)

`sizeof(OcelotKernelTable) == 168` on LP64: byte offset `0` holds `ocelot_isa_t isa_id` (`4 B` + `4 B` alignment padding), byte offset `8` holds `const char* isa_name` (`8 B`), and byte offsets `16..160` hold the **`19` non-null kernel function pointers**. Each of the `9` canonical per-TU getters (`ocelot_get_kernels_*`) populates all `19` slots for its target ISA; the isolated pure-`SSSE3` sync TU (`ocelot_get_sync_kernels_ssse3_pure` in `src/kernels/ocelot_sync_ssse3.cpp`, compiled with `-mssse3 -mno-pclmul -mno-aes`) delegates stream slots `1..9` (`16..80`) to scalar fallbacks while populating sync slots `10..15` (`88..128`) with pure-`SSSE3` 8-lane Karatsuba `clmul8` / `PSHUFB` kernels (while `OCELOT_ISA_SSSE3` resolves to `+PCLMUL` `kSsse3Kernels` whenever `PCLMULQDQ` is present).

| Slot | Offset (LP64) | `OcelotKernelTable` Field | Mathematical Operation |
| ---: | ---: | :--- | :--- |
| — | `0` | `isa_id` | `ocelot_isa_t` (`4 B` enum + `4 B` LP64 padding) |
| — | `8` | `isa_name` | Canonical tier name string pointer (`8 B`) |
| `1` | `16` | `prf_eval_batch` | Stream key PRF (`SipHash-2-4-128` or `AES-128-MMO`), whitened $`\tilde{x}_0`$, odd `tag32`, `VTC-128` |
| `2` | `24` | `splitmix64_step_batch` | Role-B `SplitMix64` cursor stepping for `512`-cell L1D radix slabs |
| `3` | `32` | `gf64_mul_batch` | Batched $`a_i \cdot b_i \in \mathbb{F}_{2^{64}}`$ (`0x1B`), plus `8`-lane SIMD Itoh–Tsujii inverse when `b == nullptr && count == 8` |
| `4` | `40` | `gf64_cube_batch` | Batched $`\tilde{x}_0^3 \in \mathbb{F}_{2^{64}}`$ (`0x1B`) for `PAIR3` cubic moments |
| `5` | `48` | `gf64_artin_schreier_batch` | $`u^2 \oplus u = h`$ over $`\mathbb{F}_{2^{64}}`$ via `0xA000000000000000` trace + $`H_{\mathrm{AS}}`$ (`GFNI` or nibble LUT) |
| `6` | `56` | `gf64_pinsketch_accum_d32` | Batched odd power sums $`S_1, S_3, \dots, S_{63} \in \mathbb{F}_{2^{64}}`$ (`256 B` Frame-0 `PinSketch`) |
| `7` | `64` | `gf64_mul_scalar_xor_batch` | $`\mathrm{dst}[i] \oplus= c \cdot \mathrm{src}[i]`$ in $`\mathbb{F}_{2^{64}}`$ (`0x1B`) for BM64 & polynomial reduction |
| `8` | `72` | `cells_combine_homomorphic` | Coded-cell XOR payload + wrapping `(tag32, cnt32)` addition/subtraction across cells |
| `9` | `80` | `ingest_q24_stream` | Fused L2-resident `Q24 * Q15` skip-jump + linear Cell-0 hoist + cell scatter (`<= 512 KiB`) |
| `10` | `88` | `sync_ingest_tile` | `4`-round (`2`-`AESENC`/round) Feistel key whitening across `8/16/32 B`, 48-bit $`u(x)`$ + $`P = K - 6`$-byte $`v(x)`$, odd-forced `DualVtc128`, and Plane-1/Plane-2 tile accumulation |
| `11` | `96` | `sync_locator_batch` | 48-bit locator $`u \to (\text{7-bit group }g \text{ & } 3\times 10\text{-bit slot coords},\; 11\text{-byte GF(256) dense coefficients})`$, `3`-round `AESENC` |
| `12` | `104` | `sync_bch3_batch` | Vectorized Plane-1 `BCH(3)` cell solver over $`\mathbb{F}_{2^{48}}`$ (`0x2D`) from syndromes $`(s_1, s_3, s_5)`$ and parity $`p`$ (distinctness + $`s_5`$ in kernel; caller verifies dyadic-prefix confinement and masked `SplitMix64` `chk3` in `src/core/ocelot_sync_plane1.cpp:200–213`) |
| `13` | `112` | `sync_binary_factor` | `512`-column (`8 × 64`-bit) slab-major M4RI factorization with `4`-bit subset-XOR lookup tables (`prev = m & (m - 1)`; `6`-bit `64`-entry tables when `nz_cnt >= 640` on both `AVX-512` and `AVX2`) |
| `14` | `120` | `sync_binary_backsub` | `512`-column slab-major M4RI back-substitution (`4`-bit `16`-entry subset-XOR lookup tables for Stage-2A local groups; `8`-bit `256`-entry subset-XOR tables for Stage-2B global core in `src/kernels/ocelot_sync_m4ri_impl.hpp:949–1075`) |
| `15` | `128` | `sync_recover_tile` | Inverse `4`-round Feistel full-key reconstruction from $`(u_i, v_i)`$ + two-lane `DualVtc128` hashing |
| `16` | `136` | `kv_moments_batch` | Batched Horner key evaluation $`\tau(k) = \bigoplus k_\ell \alpha^\ell`$ and $`\mathbb{F}_{2^{64}}`$ (`0x1B`) weighted moments $`(w \tau, w \tau^2, w k_\ell)`$ |
| `17` | `144` | `kv_cells_xor_purity_scan` | `64`-cell block SIMD XOR/Mersenne-$`p`$ merge + rank-1 Cauchy–Schwarz $`S_1^2 = S_0 S_2`$ purity bitmask scan |
| `18` | `152` | `page_digest_tags_syndromes` | Single-pass `128`-bit page digest + `64 × 12`-bit sub-block tags (`96 B`) + $`2t`$-row `GF(256)` (`0x11D`) Cauchy syndromes |
| `19` | `160` | `page_cauchy0x11d_apply_64b` | Vectorized `64 B`-aligned `GF(256)` (`0x11D`) Cauchy sub-block linear combination (`VGF2P8MULB` / `PSHUFB` / `TBL` / `swizzle`) |

---

## 3. Streaming Engine Mapping (`src/core/ocelot_{dispatch,sampler,gf64,slab_builder,peel_decoder,pinsketch}.*`)

| Mathematical Object (Chapters 1–3) | Source File & Symbol | Notes |
| :--- | :--- | :--- |
| `Q24 * Q15` tables & `next_cell_q24` | `src/internal/ocelot_q24_tables.hpp`, `src/core/ocelot_dispatch.cpp` | `kSchedE_*[64]`, `kSchedM_*[256]`, single non-COMDAT `constinit` `kSchedM64_*` (`0` FP) |
| `HARMONIC` exact integer bracket | `src/core/ocelot_sampler.hpp`, `src/core/ocelot_dispatch.cpp` | `div128_by_64` + `isqrt64` (`kIsqrtSeedTable`, `F(k) = (k+1)(k+2)`) |
| $`\mathbb{F}_{2^{64}}`$ (`0x1B`) tables & `H_AS` | `src/core/ocelot_gf64.hpp`, `src/core/ocelot_dispatch.cpp` | `kGf64RedTopNib[16]` (`32 B`), non-COMDAT `constinit` `kGf64SqByte[256]`, `kArtinSchreierH[64]`, `kArtinSchreierGfni[8][8]`, `kArtinSchreierNib`, `kGf64Frob{7,14,28}Gfni` |
| `512`-cell L1D radix slab & fused Path A | `src/core/ocelot_slab_builder.cpp` | `kL1SlabCells = 512`, `SlabCursor` (`8 KiB`), MT worker completion & callback-count atomics |
| Joint degree-1 + `PAIR3` peeler & `VTC-128` | `src/core/ocelot_peel_decoder.cpp` | `try_peel_pair3_batch` (`24`-way Montgomery-batched `8`-mul SIMD / `10`-mul scalar Itoh–Tsujii inversion), 6-step `VTC-128` commit |
| Frame-0 `PinSketch` (`d <= 32` nonzero) | `src/core/ocelot_pinsketch.cpp` | `ocelot_pinsketch_solve_cap`: pre-BM64 `d in {1,2}` Newton shortcut + 64-step inversion-free BM + deterministic Frobenius trace splitting (`0` RNG) |

---

## 4. One-Way Rateless Sync Mapping (`src/core/ocelot_sync_*.cpp`, `src/internal/ocelot_sync_*.hpp`)

| Mathematical Object (Chapters 5–6) | Source File & Symbol | Implementation Details |
| :--- | :--- | :--- |
| Immutable `320 B` session PRP/AES KDF | `src/core/ocelot_sync_prp.cpp:176–228`, `src/internal/ocelot_sync_kernels.hpp:73–84` | `OcelotSyncPrpCtx` (`304 B` HKDF-SHA-256 key material + `16 B` metadata; `9 B` `max_diff`-free HKDF `info = "OCSY" \|\| 1 \|\| 0 \|\| mode_flags \|\| key_bytes \|\| exporter_bytes`; `pv_bytes = key_bytes - 6`, `g_head in {12, 24}`) |
| Single non-COMDAT `.rodata` algebraic bundle | `src/internal/ocelot_sync_tables.hpp`, `src/core/ocelot_sync_prp.cpp:14` | `g_sync_tbl` (`OcelotSyncRodataTables`): `gf256_mul_{lo,hi}` & `gf256_inv` (`0x11B`), `clmul4x4`, `as_nibble`, `frob_nibble`, `pi1_nibble`, `pi1_inv_nibble`, `omega`/`zeta9`, `GFNI` 64-bit affine matrices |
| Two-pass `0x2D` fold & `9`-mul `+` square inverse | `src/internal/ocelot_sync_tables.hpp:74`, `src/core/ocelot_sync_bch.cpp:451–468` | `sync_gf48_fold96`, `sync_core_gf48_inv` (`1 -> 2 -> 3 -> 6 -> 12 -> 5 -> 11 -> 23 -> 24 -> 47`, then square) |
| Checked `Q1`/`Q2` arena overlays & `48 KiB` dirty bitmap | `src/core/ocelot_sync_arena.cpp:144–164`, `src/core/ocelot_sync_ingest.cpp:30–45` | `SyncArenaPlan` (`P = K - 6`, `s in {0,1}`, `ps = P + s`, `p2_dirty` `49,152 B` = `48 KiB` bitmap; `ocelot_sync_{encoder,decoder}_reset` clears accumulators, active Plane-1 leaves, and `p2_dirty`, while Plane-2 slots initialize on first subsequent touch; `< 16 MiB` `Dec + 8T` @ `max_diff = 100k`) |
| Single-pass & MT key ingestion + `merge_partial` | `src/core/ocelot_sync_ingest.cpp`, `src/core/ocelot_sync_api.cpp` | `sync_ingest_keys`, pre-bucketed MT scatter (`1..64` workers via `ocelot_exec_t`), SipHash-1-3 `SyncLocalKeyIndex` (`32`-sharded at `>= 16,384` slots; parallel MT insertion at `>= 2,048` keys), active-depth parallel Plane-1 & Global-Tree rollups |
| Interleaved `OCSY` `1.0` bitstream framing | `src/core/ocelot_sync_wire.cpp`, `src/internal/ocelot_sync_wire.hpp` | `sync_describe_split` (`(48 - h) + 96 + cb` bits, `cb = 3` for `h <= 3`, `1` for `h >= 4`), integer Bresenham bit scheduler (`0` FP) |
| `BCH(3)` solver, transactional rollback & `JTC` | `src/core/ocelot_sync_bch.cpp:279–416`, `src/core/ocelot_sync_plane1.cpp`, `src/internal/ocelot_sync_plane1.hpp:24–49` | `SyncPlane1Cell`, `sync_bch3_batch` + caller dyadic-prefix & `chk3` check, `SyncPeelEvent` rollback log, piecewise-radius Berlekamp–Massey ($`r \le h_{\mathrm{rx}} - 2`$ for $`3 \le h_{\mathrm{rx}} \lt g_{\mathrm{head}}`$, full $`r \le g_{\mathrm{head}}`$ at $`h_{\mathrm{rx}} = g_{\mathrm{head}}`$ with `p1_try_full_unpeeled_head_solve` fallback) + closed-form `L = 4` general monic quartic + deterministic 48-basis precomputed Frobenius table splitting (`factor_frobenius_table48`, `factor_all_linear_roots`) |
| `128`-group local elimination & piecewise global schedule | `src/core/ocelot_sync_plane2.cpp`, `src/internal/ocelot_sync_plane2.hpp` | Cached `30`-bit `(slot0, slot1, slot2)` coordinates, low-`7`-bit group index, $`O(1)`$ closed-form `sync_p2_global_budget` cursor, `sync_p2_glob_ord_to_b` (`g_ord <= 2048 ? g_ord : (((g_ord - 1)^2 >> 10) + 1)`), `rank_deficit` early gating |
| Stateless 1-bit $`\mathbb{Z}/4\mathbb{Z} \to \mathbb{F}_2`$ projection | `src/internal/ocelot_sync_plane2.hpp:58–62` | `sync_stateless_rhs_bit(n_inc, rx_a_hi, local_b4)` (`((n_inc - a4 + b4) & 3) >> 1`) applied prior to `owner[]` disjoint-leaf push-down |
| `512`-col slab-major `M4RI` & `11`-row `GF(256)` completion | `src/core/ocelot_sync_m4ri.cpp`, `src/core/ocelot_sync_plane2.cpp:469–615` | `sync_binary_factor` (`4`-bit subset-XOR lookup; `6`-bit on `AVX-512` & `AVX2` + parallel trailing slabs; `nz_r` sized to `C <= 6,144`), `sync_binary_backsub` (`4`-bit local / `8`-bit global core tables), `sync_dense_complete` (`11` `0x11B` field rows with packed stateless orientation byte in `B[r].b[pv]`) |
| `DualVtc128` barrier, partition, sort & duplicate check | `src/core/ocelot_sync_commit.cpp:170–385` | `sync_verify_commit`: reconstruct keys & `DualVtc128` sums, check `cand_vtc{0,1} == target_vtc{0,1}`, partition directions, MSB `radix_sort_keys_lex` + duplicate rejection before `SyncDecState::kVerified` |

---

## 5. Key-Value, Multiset & Page Delta-Sync Mapping (`src/core/ocelot_kv.cpp`, `src/core/ocelot_page.cpp`, `src/kernels/ocelot_v2_kernels_impl.hpp`)

| Mathematical Object (Chapter 7) | Source File & Symbol | Implementation Details |
| :--- | :--- | :--- |
| KV wire headers & commitment (`OCKV` / `OCKC` `2.0`, `OCELOT_2.1`) | `include/ocelot.h`, `src/core/ocelot_kv.cpp` | `48 B` serialized anchor (`0x564B434F` `"OCKV"`, `sizeof(ocelot_kv_wire_header_t) == 52` in memory with `reserved_u16`, `session_id[16]`, `DualVtc128` `vtc_sum128[16]`) + `20 B` continuation (`0x434B434F` `"OCKC"`), `OCELOT_KV_FLAG_PUBLIC_SESSION` check, and `32 B` `ocelot_kv_encoder_commitment` (`OCELOT_KV_FLAG_COMMITMENT`) |
| Rank-1 Cauchy–Schwarz `MAP` & `F_(2^61-1)` `MULTISET` | `src/core/ocelot_kv.cpp`, `src/kernels/ocelot_v2_kernels_impl.hpp` | `kv_eval_poly_weights_batch` (`8 B` invertible Horner polynomial weight $`w_k(\mathrm{meta}_{32}, v) = c_k \oplus (v_0 \oplus P_{\mathrm{tail}}) a_k`$ over `0x1B`, omitting the leading `8 B` of $`\mathrm{Repr}(v)`$ from wire cells so `wire_val_bytes = max(0, value_slot_bytes - 8)`), `tu_kv_moments_batch` (Slot `16`), `tu_kv_cells_xor_purity_scan` (Slot `17`), `v2_fp61_mul` (`2^61 - 1` shift-add reduction), inline `0..512 B` recovery + `128`-bit `OVERSIZE` digest peeling |
| Sub-page digest, `12`-bit tags & `0x11D` syndromes | `src/core/ocelot_page.cpp`, `src/kernels/ocelot_v2_kernels_impl.hpp` | `tu_page_digest_tags_syndromes` (Slot `18`: `64` sub-blocks of `64/128/256 B`, `96 B` packed `tag12` for `140 B` `PATCH_1RTT` cells or `44 B` cells under `OCELOT_PAGE_FLAG_DIGEST_ONLY`, $`2t \cdot B_s`$ `0x11D` syndromes in `ONEWAY_0RTT`, `OCELOT_PAGE_FLAG_PUBLIC_SESSION` check) |
| `0x11D` BM + Chien + Forney sub-block solver | `src/core/ocelot_page.cpp` | `page_solve_subblocks_0x11d` + `tu_page_cauchy0x11d_apply_64b` (Slot `19`), `OCPD` (`0x4450434F`) `SipHash-2-4-128` authenticated patch framing, `128`-bit per-page target digest gate |
