# How Ocelot uses SIMD

[SIMD architecture](#simd-architecture-and-kernel-design) · [Worked trace](#worked-trace-four-lanes-colliding-on-shared-cells) · [Cell layout](#why-does-a-21-byte-cell-take-32-bytes-in-memory) · [Sampler](#how-do-the-lanes-stay-busy) · [Field arithmetic](#how-can-one-instruction-multiply-several-polynomials) · [Sync](#where-does-one-way-sync-use-vectors) · [Dispatch](#which-kernel-will-run) · [Kernel reference](code_math.md#kernel-table)

## SIMD architecture and kernel design

Ocelot accelerates key hashing, fixed-point skip-sampling, binary-field polynomial arithmetic (`GF(2⁶⁴)` mod `0x1B`, `GF(2⁴⁸)` mod `0x2D`, `GF(2⁸)` mod `0x11B` and `0x11D`), scatter-safe homomorphic cell updates, and M4RI binary linear solvers across a runtime-dispatched 19-function kernel table (`avx512_gfni_vaes`, `avx512`, `avx2_gfni`, `avx2`, `ssse3`, `neon_pmull` + optional `SHA3` `EOR3`, `neon_v80`, `wasm_simd128`, `scalar`) with strict per-TU ISA isolation (`-fno-exceptions -fno-rtti -fno-lto`) and bit-exact cross-ISA wire output ([ocelot_dispatch.cpp](src/core/ocelot_dispatch.cpp), [ocelot_kernels.hpp](src/internal/ocelot_kernels.hpp)):

| Kernel Subsystem | Vector Data Layout & Instruction Idiom | Cache / Scatter-Hazard Solution | Source Anchor |
| --- | --- | --- | --- |
| **Padded homomorphic cell layout & masked merge** | Expands `20/21/24 B` wire cells to **`32 B` RAM stride** (`48 B` for `16 B` keys, `80 B` for `32 B` keys) placing `key XOR` + `cube XOR` (+ pad) in the lower `32b` lanes and independent `int32` `(tag_sum, count)` in the top `8 B`. `cells_combine_homomorphic` merges **two `32 B` cells per `512b` register** using `__mmask16` `0x3f3f` (XOR) and `0xc0c0` (`vpaddd`/`vpsubd`) with zero carry bleed | Multi-threaded `ocelot_slab_builder.cpp` gives each worker a private `max_cells × stride` table (worker `0` in-place) and merges contiguously at barrier completion, eliminating atomics and lost-update races | [ocelot_kernels_avx512_gfni_vaes.cpp](src/kernels/ocelot_kernels_avx512_gfni_vaes.cpp), [ocelot_slab_builder.cpp](src/core/ocelot_slab_builder.cpp) |
| **SoA cursor queue, `16`-lane `Q24` skip-sampler & `512`-cell radix slabs** | Structure-of-Arrays (SoA) active cursor pools (`2 × 8` interleaved `64b` SplitMix64 lanes on AVX-512, `8` on AVX2, `4` on NEON/WASM) refill exhausted lanes via masked `vpexpandq` (`vcompressq` compaction) and fold universal cell `0` once via horizontal reduction. `step16_q24_interleaved` computes leading-zero exponents on the `255/256` fast path via two `4b` shuffles (no `AVX-512CD` required), escalating only `high_byte == 0` lanes (`1/256`) to scalar `next_cell_q24` | Below `512 KiB` (`≤ 16,384` `32 B` cells), `ingest_q24_stream` runs fused hash + `GF(2⁶⁴)` cube + serialized lane scatter in L2; above `512 KiB` (or harmonic), buckets visits into **`512`-cell (`16–40 KiB` L1) radix slabs** to prevent random TLB/DRAM thrashing | [ocelot_avx512_ingest_impl.hpp](src/kernels/ocelot_avx512_ingest_impl.hpp), [ocelot_avx2_ingest_impl.hpp](src/kernels/ocelot_avx2_ingest_impl.hpp), [ocelot_slab_builder.cpp](src/core/ocelot_slab_builder.cpp) |
| **8-wide `GF(2⁶⁴)` (`0x1B`) & `GF(2⁴⁸)` (`0x2D`) carry-less multiply + GFNI Artin–Schreier** | Two `512b` `VPCLMULQDQ` (`0x00`, `0x11`) compute `8` `64×64→128b` products, unpacked into `L` and `H` vectors and reduced modulo `T⁶⁴ = 1⊕T⊕T³⊕T⁴` via `q = H ⊕ (H≪1)`, an `8`-entry `VPSHUFB` top-3-bit overflow table (`H ≫ 60`), and `VPTERNLOGQ` (`PMULL` on ARMv8 Crypto; byte-transposed `vmull_p8` Karatsuba on baseline ARMv8.0-A; `32b` nibble-swizzle Karatsuba on WASM128). `8 × 8` byte-transposed `VGF2P8AFFINEQB` evaluates `64 × 64` linear Frobenius/inversion and Artin–Schreier `z²⊕z = h` maps | Vectorizes degree-2 `PAIR3` root-finding, `PinSketch` syndrome generation, and `KV`/`Page` candidate bitmask scans (`64` cells/call) without scalar lookup stalls | [ocelot_kernels_avx512_gfni_vaes.cpp](src/kernels/ocelot_kernels_avx512_gfni_vaes.cpp), [ocelot_kernels_neon_v80.cpp](src/kernels/ocelot_kernels_neon_v80.cpp), [ocelot_sync_gf48_impl.hpp](src/kernels/ocelot_sync_gf48_impl.hpp) |
| **`VAES` / bitsliced PRF & adaptive M4RI `512`-column strip solver** | `VAES` processes `4` `128b` `AES-128-MMO` / Feistel PRP blocks per `512b` vector (bitsliced AES fallback on non-Crypto ARMv8.0-A; transposed vector ARX for `SipHash`). Sync ingestion stages `64`-key SoA tiles, uses `VGF2P8MULB` (`0x11B`) for `11` dense payload rows (vs `VGF2P8AFFINEQB` `0x11D` matrices for `ocelot_page_*`), and solves global `512`-column (`1 × ZMM` / `2 × YMM`) binary strips via adaptive M4RI (`direct` for `< 48` rows, `4b` `16`-entry tables for `48–639`, `6b` `64`-entry tables for `≥ 640`) | Reuses shuffled keys in L1 across locator, Haar-tree, and payload passes and adapts M4RI table-build amortization to active row density `nz_cnt` | [ocelot_sync_aes_impl.hpp](src/kernels/ocelot_sync_aes_impl.hpp), [ocelot_sync_m4ri_impl.hpp](src/kernels/ocelot_sync_m4ri_impl.hpp), [ocelot_v2_kernels_impl.hpp](src/kernels/ocelot_v2_kernels_impl.hpp) |

*The sections below trace how four vector lanes handle diverging skip paths and shared-cell write hazards on the Quick Start keys; skip them if the summary above is already clear.*

---

## Worked trace: four lanes colliding on shared cells

Put four keys from the [scalar example](codec_details.md) into four lanes, the independent positions in a vector. They all visit cell 0. Then their paths start to diverge.

| | Lane A | Lane B | Lane C | Lane D |
| --- | ---: | ---: | ---: | ---: |
| Key | `01` | `02` | `03` | `05` |
| Cube | `01` | `08` | `0f` | `55` |
| First cell after 0 | 1 | 4 | 2 | 1 |
| Next cell | 3 | 9 | 3 | 2 |

Four cubes can be computed side by side. **Two writes to cell 1 need more care.**

If lanes A and D each read an empty cell, XOR in their own keys and store the results, the last store wins. We needed `01 ⊕ 05 = 04` and a count of 2.

That's the main distinction in the fast paths. Ocelot batches independent arithmetic, groups nearby memory accesses and preserves every update to shared destinations. The keys, checks and wire bytes stay the same.

## Why does a 21-byte cell take 32 bytes in memory?

The default stream profile packs a key XOR, a cube XOR, a four-byte tag and a one-byte count. In memory the count grows to four bytes and padding keeps the next cell at a regular stride.

| Field | Bytes in RAM | Bytes on wire |
| --- | ---: | ---: |
| Key XOR | 0–7 | 0–7 |
| Cube XOR | 8–15 | 8–15 |
| Padding | 16–23 | — |
| Tag sum | 24–27 | 16–19 |
| Count | 28–31 | 20 |

The builder uses the same in-memory layout for 20-, 21- and 24-byte narrow profiles. For 16- and 32-byte keys the extra XOR words increase the stride to 48 and 80 bytes. In every case the last eight bytes are **two independent 32-bit integers**.

### Can a worker merge two cells at once?

Two 32-byte cells fit in a 512-bit register. In [`cells_combine_homomorphic`](src/kernels/ocelot_kernels_avx512_gfni_vaes.cpp), consider the register as 16 lanes of four bytes. Each cell has six lanes for XOR, including the padding, and two for arithmetic.

| Lane mask | Operation |
| --- | --- |
| `0x3f3f` | XOR the first six lanes of each cell |
| `0xc0c0` | Add or subtract the two tags and the two counts independently |

The masks select fields without a branch for each one. There is no carry from a tag into its count.

The 48-byte case masks off the unused end of a register. The 80-byte case uses a 64-byte XOR and a 16-byte tail.

This merge works on contiguous arrays. In the example with **two keys updating cell 1**, the AVX-512 stream loop saves the destination indices and applies each lane's update in turn.

<details>
<summary>What if two threads both touch cell 1?</summary>

The [parallel stream encoder](src/core/ocelot_slab_builder.cpp) gives each worker its own table. Worker zero updates the encoder directly and the others write into scratch. Only after all workers finish does the encoder merge their tables.

For the 2,048 narrow cells in the [stream benchmark](BENCHMARKS.md#where-do-the-stream-bytes-go), each table takes `2,048 × 32 = 65,536` bytes. With eight workers the seven extra tables alone cost 448 KiB, plus cursors and worker state. Large batches spread the cost of clearing and merging these tables over more keys.

</details>

[Wire packing](src/core/ocelot_wire.cpp) · [All profiles](code_math.md#how-big-is-a-cell)

## How do the lanes stay busy?

At a limit of 16 cells, `02` visits `0 → 4 → 9` and its next jump lands at 27. Key `01` still has useful visits at `4 → 5 → 7 → 12`. Waiting for the longest path would leave some lanes idle.

Ocelot queues a cursor for each active key, carrying its state, odd increment, current index, tag and XOR words. Putting states together in one array, increments in another and so on is called a **structure of arrays**. One load brings in the same field for several keys.

[The builder](src/core/ocelot_slab_builder.cpp) chooses between two paths using the **RAM** size of the stream table.

| Condition | Path |
| --- | --- |
| Beta schedule and `max_cells × stride ≤ 524,288` | Fused hash, field arithmetic and Q24 sampling via `ingest_q24_stream` |
| Larger table or harmonic schedule | Prepare up to 64 keys at a time, then walk cell ranges |

For 32-byte cells the cutoff is 16,384 cells. A table with 16,385 cells takes the second path even when the CPU has AVX-512. The builder uses a fixed threshold independent of the CPU's cache size.

### What does the AVX-512 loop do?

1. Accumulate cell 0 separately. All keys visit it, so reduce their XOR words and signed tags and apply the combined count.
2. Compute the first skips. Compress surviving cursors into a queue and load two groups of eight 64-bit states.
3. Save their destinations, advance the two groups of SplitMix64 states, and calculate new indices. Apply the saved destinations' updates, including repeats.
4. Find the lanes past the end. A masked expand-load fills just those lanes from the queue. Finish the last few cursors individually.

The mask is shared across the arrays so a cursor carries its key, cube and tag with it. Interleaving two groups of eight gives the processor independent operations to execute while a multiply or lookup is pending.

<details>
<summary>How can a vector reproduce the exact fixed-point skip?</summary>

[`step16_q24_interleaved`](src/kernels/ocelot_avx512_ingest_impl.hpp) starts by checking the high byte of each draw. If it is nonzero, the number of leading zeros must be 0–7. Two four-bit lookups give that count without requiring AVX-512CD.

A permutation selects one of eight exponent values. A gather loads the mantissa factor. The kernel multiplies the integer factors, shifts by 15, subtracts the fixed-point unit with a floor of zero, scales by the current index term and shifts by 25.

In a lane whose high byte is zero, it calls `next_cell_q24` to handle the wider range. Under uniform draws that happens once per 256 draws on average. Keeping this case separate preserves the scalar rounding and overflow rules.

[Trace the jump from cell 0 to cell 4](docs/math/01-skip-samplers-and-radix-slab.md).

</details>

### What is a radix slab?

Divide the current cell index by 512. The high bits select a range called a **slab** and the low nine bits select a cell within it. A slab spans 16, 24 or 40 KiB depending on the key width.

Suppose the next pending indices are `514`, `1600` and `900`. The smallest is 514, so work on cells 512 through 1,023. Advance the first and third cursors as long as they stay in that range, leaving the second for later.

The builder folds cell 0 once per chunk, runs the first range with up to eight active cursors and saves later visits in the workspace. It scans the pending cursors for the next occupied range and compacts those that still have work. A caller path without cursor scratch drains later hits directly.

This schedule changes the order of the **keys**, while each key still consumes its draws in order. XOR and modular addition make those independent updates commute.

## How can one instruction multiply several polynomials?

Take `03 × 03`. Ordinary integer multiplication gives `09`. Carry-less multiplication gives `03 ⊕ 06 = 05`.

Each bit represents a polynomial coefficient and the middle terms cancel. Multiply once more by `03` to get the cube `0f` from the first table.

On AVX-512 a register holds eight 64-bit inputs. `VPCLMULQDQ` works on four independent 128-bit pieces of that register. An immediate selects which half of each piece supplies a multiplicand.

```text
input A       [a0 a1] [a2 a3] [a4 a5] [a6 a7]
input B       [b0 b1] [b2 b3] [b4 b5] [b6 b7]

select 0x00   a0·b0   a2·b2   a4·b4   a6·b6
select 0x11   a1·b1   a3·b3   a5·b5   a7·b7
```

Those **two** instructions give eight unreduced products. Unpack the low halves into one register and the high halves into another. Now all eight reductions can run side by side.

### Where do the high bits go?

Write a product as `L ⊕ T⁶⁴·H`. The stream field uses `T⁶⁴ = 1 ⊕ T ⊕ T³ ⊕ T⁴`.

The first fold is four shifted copies of `H`, factored into two XORs. An eight-entry byte table corrects the few bits that overflow again.

```text
q          = H ⊕ (H << 1)
correction = [00, 1b, 2d, 36, 5a, 41, 77, 6c][H >> 60]
result     = L ⊕ correction ⊕ q ⊕ (q << 3)
```

Shifts discard bits beyond the 64-bit word. The highest possible product degree is 126, so `H` has at most 63 significant bits and `H >> 60` is at most 7. Both [AVX-512](src/kernels/ocelot_kernels_avx512.cpp) and [AVX-512 with GFNI](src/kernels/ocelot_kernels_avx512_gfni_vaes.cpp) use a byte shuffle for the lookup and ternary logic for the last XOR.

<details>
<summary>Can I check a product that needs the correction?</summary>

Square `8000000000000000`, the polynomial `T⁶³`. The product `T¹²⁶` has `L = 0` and `H = 4000000000000000`. The index is 4, so the correction is `5a`.

The first fold gives `T⁶² ⊕ T⁶³ ⊕ T⁶⁵ ⊕ T⁶⁶`. The last two terms contribute `(T ⊕ T²)·1b = 36 ⊕ 6c = 5a` after reduction. The result is `c00000000000005a`.

</details>

### What changes on other machines?

| Implementation | How it forms the same field product |
| --- | --- |
| [SSSE3](src/kernels/ocelot_kernels_ssse3.cpp) and [AVX2](src/kernels/ocelot_kernels_avx2.cpp) | 128-bit PCLMULQDQ for products, four-bit shuffle tables for squares |
| [AVX2 with GFNI](src/kernels/ocelot_kernels_avx2_gfni.cpp) | Two 256-bit VPCLMULQDQ operations give four products |
| [Arm NEON with PMULL](src/kernels/ocelot_kernels_neon_pmull.cpp) | 64-bit polynomial multiplies on the low and high halves, with NEON table lookups for squaring |
| [Arm NEON without crypto extensions](src/kernels/ocelot_kernels_neon_v80.cpp) | Group corresponding bytes of eight words, use `vmull_p8` and combine smaller products with Karatsuba |
| [WebAssembly SIMD128](src/kernels/ocelot_kernels_wasm_simd128.cpp) | Build a 32-bit polynomial product with nibble swizzles, combine three such products for a 64-bit multiply |
| [Scalar](src/kernels/ocelot_kernels_scalar.cpp) | Portable integer arithmetic, also used as a reference in differential tests |

The WebAssembly multiply loop visits one product at a time. The parallelism is **inside** that product. Its cube loop can square two words together before multiplying each by its original word.

## Where do GFNI and VAES help?

**GFNI** can apply an 8 × 8 binary matrix to each byte. A 64-bit linear map splits into eight input bytes and eight output bytes. Each output byte is the XOR of eight smaller matrix products.

The [GFNI kernel](src/kernels/ocelot_kernels_avx512_gfni_vaes.cpp) transposes eight inputs so corresponding bytes are together. It applies the matrix blocks, XORs their contributions and restores word order. The same idea accelerates powers of the squaring map in inversion and the [Artin–Schreier solve](docs/math/02-gf64-pair3-and-artin-schreier.md).

For the latter, the validity mask tests whether bits 63 and 61 of each right-hand side agree. The AVX-512 implementation without GFNI uses precomputed contributions from 16 nibbles. Both paths return a candidate and a validity bit.

**VAES** applies AES rounds to independent 128-bit blocks, two per 256-bit register or four per 512-bit register.

For the stream's AES-128-MMO hash, the kernel broadcasts a round key across blocks, runs the rounds and XORs each input back into its encrypted result. The two blocks of a 32-byte key are chained, so the implementation overlaps work across keys.

The SipHash path also has independent messages. It groups corresponding state words from different keys and uses vector adds, XORs and rotations. The SSSE3 implementation, for example, uses a byte shuffle for the 16-bit rotation.

Choosing a hash changes the stream profile. Choosing a processor implementation of that hash preserves the bytes.

## Where does one-way sync use vectors?

[Sync ingestion](src/core/ocelot_sync_ingest.cpp) stages up to 64 keys in a [tile](src/internal/ocelot_sync_kernels.hpp). Separate arrays hold the locators, second routing values, cubes, fifth powers, checks and coordinates. The shuffled keys are kept nearby so the same pass can update payload sums.

The [AVX-512 GFNI and VAES path](src/kernels/ocelot_sync_generic_impl.hpp) processes groups of eight narrow keys. For 32-byte keys it computes two groups of four before generating eight coordinates. Short batches and the last few keys have smaller paths.

Three kinds of arithmetic appear in that loop.

| Operation | Implementation idea |
| --- | --- |
| Shuffle keys and derive coordinates | Apply the [Feistel round function](src/kernels/ocelot_sync_aes_impl.hpp) to independent blocks |
| Build locator moments | Form carry-less products and [fold at bit 48](src/kernels/ocelot_sync_gf48_impl.hpp) with `0x2d` |
| Build dense payload rows | Multiply each payload byte by 11 coefficients in GF(256) with modulus `0x11b` |

For an eight-byte key the payload is two bytes. Duplicate each of the 11 coefficients, repeat the payload across a 256-bit register and use `GF2P8MULB`. One instruction produces 22 useful byte products to XOR into the running totals.

### How can a binary solver reuse work?

Suppose three rows need the same three pivot rows XORed into them. Compute the combination once, then use it on all three. The **Method of Four Russians** extends this idea to every subset of a small group of pivots.

For four pivots there are only 16 subsets. If a row has bits `1101`, look up the XOR of pivots 0, 2 and 3. One lookup and a long XOR update that row.

Constructing the table costs time, so the best group size depends on how many rows can use it.

[The global matrix](src/core/ocelot_sync_m4ri.cpp) stores 512 **columns** of a row together in a strip of eight 64-bit words. Consecutive rows of that strip are neighbors in memory. A stream slab groups 512 **cells**, a different unit.

<details>
<summary>When does the table pay off?</summary>

The [AVX-512 and AVX2 trailing matrix updates](src/kernels/ocelot_sync_m4ri_impl.hpp) use the number of affected rows in the current step, `nz_cnt`, to choose the method.

| Affected rows | Work per 64-bit pivot mask |
| ---: | --- |
| Fewer than 48 | Visit the selected pivots directly |
| 48–639 | Four bits per lookup, 16 combinations per group |
| At least 640 | Ten groups of six bits and a final group of four |

A 512-column strip fits in one AVX-512 register or two AVX2 registers. The [payload solver](docs/math/06-grouped-payload-and-orientation.md) first reduces 128 small groups, then substitutes their free variables into this matrix. Groups can run independently when enough work is available.

</details>

### Can the same code accelerate maps and pages?

[Map and page kernels](src/kernels/ocelot_v2_kernels_impl.hpp) share the field multiplier for weighted moments and a scan returning up to 64 candidate bits. Each set bit identifies a cell worth checking. The decoder still verifies the key, path and value.

For page repair the inner loop XORs a constant times a source sub-block into a destination. It works in 64-byte pieces. Coefficient zero can skip the piece, and coefficient one needs only XOR.

The page field uses **`0x11d`**. The GFNI implementation builds the 8 × 8 binary matrix for multiplication by each constant in that field and applies `GF2P8AFFINEQB` with zero offset. The native byte multiply used by sync would give the wrong field here.

Other SIMD paths split a byte into two nibbles and shuffle two tables of 16 products each. XOR the products for the low and high halves. This works because multiplying by a fixed field element is linear over the bits.

## Which kernel will run?

Leave `isa` at `OCELOT_ISA_AUTO` for normal use. The [dispatcher](src/core/ocelot_dispatch.cpp) selects a compiled [table of 19 functions](code_math.md#kernel-table). It caches the ordinary automatic choice, then calls the selected function pointers.

| Platform | Automatic preference, highest first |
| --- | --- |
| x86-64 | `avx512_gfni_vaes` → `avx512` → `avx2_gfni` → `avx2` → `ssse3` → `scalar` |
| Arm64 | `neon_pmull` with SHA3 when available → `neon_pmull` → `neon_v80` → `scalar` |
| WebAssembly | `wasm_simd128` when built into the module, otherwise `scalar` |

The name identifies the available instructions, while loop width depends on the operation. For example, [AVX2](src/kernels/ocelot_avx2_ingest_impl.hpp) keeps eight skip cursors active and uses scalar integer steps for the draws. [Arm64](src/kernels/ocelot_arm64_ingest_impl.hpp) and [WebAssembly](src/kernels/ocelot_kernels_wasm_simd128.cpp) have four-cursor stream loops.

<details>
<summary>What does the x86 feature check actually require?</summary>

The dispatcher checks CPUID and the register state enabled by the OS. AVX paths need AVX, OSXSAVE and XCR0 bits `0x06`. AVX-512 paths require XCR0 bits `0xe6` as well.

| C selector | CPU requirements |
| --- | --- |
| `OCELOT_ISA_SSSE3` | SSSE3 and PCLMULQDQ for the general table |
| `OCELOT_ISA_AVX2` | AVX2, PCLMULQDQ, AES-NI, BMI1, BMI2, LZCNT and POPCNT |
| `OCELOT_ISA_AVX2_GFNI` | All `avx2` requirements plus GFNI, VPCLMULQDQ and VAES |
| `OCELOT_ISA_AVX512` | All `avx2` requirements plus AVX-512F, BW, VL, DQ and VPCLMULQDQ |
| `OCELOT_ISA_AVX512_GFNI_VAES` | All `avx512` requirements plus GFNI and VAES |

One-way sync also has [`ocelot_get_sync_kernels_ssse3_pure`](src/kernels/ocelot_sync_ssse3.cpp) for CPUs with SSSE3 but no PCLMULQDQ. This table delegates the nine stream functions to scalar code.

Both automatic and explicit SSSE3 sync dispatch can select it. That's why `ocelot_active_isa` and a sync plan can report different results.

</details>

<details>
<summary>How do Arm and WebAssembly differ?</summary>

The Arm64 dispatcher checks hardware capabilities using `getauxval` on Linux and Android, `sysctlbyname` on Apple systems and processor feature queries on Windows. `OCELOT_ISA_NEON_V80` uses baseline NEON. The crypto path needs both AES and PMULL.

With FEAT_SHA3, a [specialized implementation](src/kernels/ocelot_kernels_neon_sha3_impl.hpp) can use `EOR3` for three-way XOR. It shares the `OCELOT_ISA_NEON_PMULL` public enum. On Linux AArch64, `-DOCELOT_SVE2=ON` (off by default) adds an isolated scalable SVE2 leaf for CPUs that advertise SVE2, SVE-AES, SVE-PMULL and SVE-BITPERM.

On WebAssembly the runtime must accept the entire module before you can select `OCELOT_ISA_WASM_SIMD128` or `OCELOT_ISA_SCALAR`. Use `-DOCELOT_ENABLE_WASM_SIMD128=OFF` for a CMake build targeting a runtime without SIMD128.

Selecting scalar at run time cannot help a module that fails validation. Relaxed SIMD is opt-in (`WASM_RELAXED_SIMD=ON` in `scripts/build_wasm.sh`, probed via `loadOcelotWasmAuto`).

</details>

### How can I check a particular build?

Read `resolved_isa` on stream and sync plans, or `active_isa` on map and page plans. For a controlled comparison, request an explicit `OCELOT_ISA_*` enum in the configuration. A recognized unavailable implementation returns `OCELOT_UNSUPPORTED_ISA`.

Where environment variables are supported, set `OCELOT_FORCE_ISA` before the first automatic selection and use a new process for each run. Unrecognized names parse as `auto`. On Arm64, `OCELOT_FORCE_ARM64_SUBTIER` can select `v80`, `pmull` or `sha3` for finer control.

For example, after building [the Quick Start](README.md#quick-start), run

```bash
OCELOT_FORCE_ISA=scalar ./diff
OCELOT_FORCE_ISA=auto ./diff
```

Both should print `Add 2 and 5, remove 3 (90 bytes)`. That small example checks the result. [The known-answer tests](tests/test_simd_kats.cpp) compare the kernels on larger batches and tails.

### How do optional instructions stay out of the baseline?

[The CMake build](CMakeLists.txt) compiles the core, dispatcher and scalar implementation separately from the optional kernels. GCC and Clang get target-specific flags on each kernel object, with optional instructions disabled in the baseline. Link-time optimization, C++ exceptions and RTTI are disabled in the library, and PGO defaults to off.

The Linux checks below exercise the tests, inspect native objects and linked binaries, and check the shared exports. Run them on a build with the shared library enabled.

```bash
ctest --test-dir build --output-on-failure
python3 -B scripts/audit_isa.py --build-dir build --hooks-off --require-shared --check-linked-elfs
```

The [audit](scripts/audit_isa.py) checks emitted machine code for the build under test. Different compilers and targets need their own checks. For timings, see the [measured configurations](BENCHMARKS.md).

[Scalar codec guide](codec_details.md) · [Math overview](math.md) · [Wire and kernel reference](code_math.md)
