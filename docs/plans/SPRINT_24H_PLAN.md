# `catid/ocelot` — Unified Architecture & 24-Hour Parallel Swarm Sprint Plan (`OCELOT_1.0`)

- **Repository:** `git@github.com:catid/ocelot.git` (*BSD-3-Clause*) — Zero-Allocation SIMD C99-ABI Hybrid Rateless Set Reconciliation (`OCELOT_1.0`)
- **Synthesis Authority:** Carbon (`@carbon-roadmap`, `gemini-4-carbon-high`), synthesizing and tie-breaking all six independent research and architecture dossiers:
  1. [PLAN_CARBON.md](PLAN_CARBON.md) & [PLAN_ASTRA.md](PLAN_ASTRA.md)
  2. [FRONTIER_MATH_CARBON.md](FRONTIER_MATH_CARBON.md) & [FRONTIER_MATH_ASTRA.md](FRONTIER_MATH_ASTRA.md)
  3. [COMPETITORS_AND_BENCHMARKS_CARBON.md](COMPETITORS_AND_BENCHMARKS_CARBON.md) & [COMPETITORS_AND_BENCHMARKS_ASTRA.md](COMPETITORS_AND_BENCHMARKS_ASTRA.md)
- **Strict Multi-Host Execution Policy:**
  - **`ripper`** (`64C/128T` AMD Threadripper PRO `9985WX`, `1 TiB` RAM): Runs **100%** of C/C++20 builds (`-j16` cap), CTest, Clang-20 `ASan+UBSan+LSan`, `10^6`-trial differential & adversarial fuzzing, competitor compilation, Lean 4 (`proofs/ocelot_bounds/`), `bindings/{rust,go,python}/` smoke matrices, and `verify_github_math.py`.
  - **`work`** (`64C/128T` AMD Threadripper `9980X`, `503 GiB` RAM): **100% idle gold-standard quiet benchmark host**, accessed exclusively under `/tmp/wave3_plan/WORK_BENCH.lock` (`>= 60 s` pre-run idle `< 1%` external CPU, `taskset` physical-core pinned, zero background compilations).
- **Evidence Classification Discipline (Enforced Throughout):**
  - **`[Measured]`** — Directly benchmarked timings on identified hardware (including our Zen 5 `9985WX` PRF/skip microbenchmark shootout and verified upstream paper/repo measurements).
  - **`[Closed-Form Model]`** — Exact algebraic operation counts, density-evolution thresholds, serialized byte formulas, and discrete-event WAN equations.
  - **`[Simulation]`** — Monte Carlo graph/field empirical counts from `ripper` (`500–10,000` trials per point) awaiting full C++20/SIMD payload timing.
  - **`[Phase-0 Target]`** — Falsifiable Go / Narrow / Kill acceptance gates evaluated on quiet `9980X` CSVs (never claimed as achieved prior to measurement).

---

## 1. Executive Synthesis & Explicit Astra vs. Carbon Tie-Break Ledger

Two peers holding unordered sets $`A`$ and $`B`$ of cardinalities $`N_A, N_B \le 10^7`$ with **unknown** symmetric difference $`d = \lvert A \bigtriangleup B \rvert`$ currently face a three-way cliff across open-source libraries:
1. **Algebraic BCH sketches** (`bitcoin-core/minisketch`, `Bulk-trade/bulksketch`) achieve optimal `4–8 B/diff` wire size when capacity $`c = d`$ is guessed right, but suffer an $`O(N c + c^2)`$ CPU cliff (`[Measured]` `~5.0 s` build at $`N = 10^6, c = 10^3`$; `> 60 s` decode at $`d = 10^4`$), cap elements at `<= 64` bits, and return `0` items whenever $`d \gt c`$.
2. **Ordered range/tree protocols** (`hoytech/negentropy`, `iroh-docs` RBSR, Merkle/Prolly/MST) excel on pre-indexed B-trees with timestamp-clustered tail appends, but pay $`O(\log_{16}(N/d))`$ sequential WAN round trips (`3–6+` RTTs) and `3x–40x` internal-node overhead when differences are uniformly scattered across cryptographic hashes.
3. **Reference Rateless IBLTs** (`yangl1996/riblt`, `hoytech/riblet`, `samWighton/rateless_iblt`, `ngerakines/riblt-rs`) remove capacity guessing in 1 RTT, but burn `[Measured]` **`294 ms`** single-core at $`(N = 10^6, d = 10^3)`$ due to $`O(N)`$ binary-heap pointer-chasing across `13.57M` updates + scalar `fdiv/fsqrt`, pay `21.6–32.5 B/diff` (`1.353x` cells/diff + cell metadata, spiking to `1.72x–3.1x` at tiny $`d \le 16`$), and expose `yangl1996/riblt#3` $`\mathbb{F}_2`$ XOR-checksum forgery and 2-adic `Hash == 0` LCG freeze bugs.

Synthesizing all six dossiers produced **two major convergent discoveries** where Astra and Carbon unlocked complementary halves of the same breakthrough, alongside **five explicit architectural tie-breaks** governed by Phase-0 falsification gates:

### 1.1 Master Astra vs. Carbon Tie-Break Table

| Decision Axis | Astra Dossier Position | Carbon Dossier Position | Unified `OCELOT_1.0` Tie-Break & Phase-0 Gate |
| :--- | :--- | :--- | :--- |
| **1. Coded Cell Algebra & Peeling Core (`2-Core` vs `3-Core`)** | **Distributed degree-2 algebraic cells** ($`s_3 = \bigoplus x_j^3 \in \mathbb{F}_{2^{64}}`$ inside fraction $`f \in (0, 1]`$ of cells) move peeling from the **2-core (`1.3530` cells/diff)** to the **3-core (`0.6034` cells/diff** `[Closed-Form Model]` at $`\beta^* = 1.2004`$; `[Simulation]` `0.6433` mean / `0.675` p95 cells/diff at $`d = 1{,}000`$ under integer $`\beta = 1.5`$). Global $`+8\text{ B}`$ $`S_3`$ kept as control. | Proved global $`t \ge 4`$ BCH saves `0.000` cells at large $`d`$ due to the `37%–47%` 2-core avalanche, while global $`+8\text{ B}`$ $`S_3`$ cuts $`d = 2`$ `p99` cells `9 -> 1` (`6.0x`). Introduced **Implicit Self-Membership Purity (`NextIndex` `0`-bit guard) + `int8` modular count** (`12–13 B` singleton wire cells, `16 B` aligned L1D slots). | **Combine Both & Gate in `H2–H6` Phase-0 (`E4`) Before Wire Freeze:** Pairing Astra's **3-core degree-2 cells (`0.6034` cells/diff)** with Carbon's **compact self-membership packing (`12->20 B` or `13->21 B` with `+8 B` $`s_3`$)** reaches **`12.07–12.67 B/diff` `[Closed-Form Model]`** (`-44%` to `-61%` vs `21.6–32.5 B/diff` RIBLT!). Note $`x^3`$ is computed **once per item in Role A** (`+0` `VPCLMULQDQ` in Role B inner skip loop; only `+1` `vpxorq` per hit!). Benchmark `f = 1` (`PAIR3`), `f = 1/2`, and `f = 0` (`SINGLETON + global S_3`) on real payloads at `H6`; freeze `PAIR3` as default iff it clears `0 / 10^6` soundness and wins `>= 10%` net wire bytes or `>= 20%` p95 WAN latency. |
| **2. Integer Skip Sampler Law** | Integer telescoping power schedule $`F(i) = \lfloor\sqrt{4096(i+1)^3}\rfloor`$ ($`\beta \approx 1.5`$, `-19.5%` updates/item, binary-search / `isqrt` bracket) + exact widened-integer $`\beta = 2.0`$ control $`W j(j+1) \le A \cdot 2^{64} \lt W(j+1)(j+2)`$. | Exact 128-bit integer $`\beta = 2.0`$ bracket (`0` `DIV` overflow, `vdivpd/vsqrtpd` SIMD guess + 128b integer verify) **plus** `1.5 KiB` L1D `clz64 + 8b mantissa` Q24 table (`E_beta[64] * M_beta[256]`) tuned to $`\beta = 1.62`$ (`1.3086` singleton threshold, `-16.3%` updates, 8-lane `VPLZCNTQ`). | **Unify Both Behind Exact Integer Telescoping $`F(i)`$:** Every profile is defined by an exact monotone integer cumulative survival sequence $`F(i)`$ (`0` FPU on wire!). `H2–H6` tests $`\beta = 2.0`$ exact `isqrt` control, $`\beta = 1.62`$ Q24 `clz64` for `SINGLETON`, and $`\beta \in \{1.20, 1.35, 1.50\}`$ Q24/`isqrt` for `PAIR3`, freezing the single best `(F_singleton, F_pair3)` pair with golden cross-ISA SHA-256 vectors at `H6`. |
| **3. Role B Inner Skip PRNG (`11M–13.5M` hits)** | Statistical `SplitMix64` Weyl expansion (`3.016 ms` saved per cycle removed at `4.5 GHz`; eliminate per-skip SipHash). | `[Measured]` Zen 5 benchmark (`#3353`): **8-lane `SplitMix64`** (`state += inc_odd`, Stafford Mix13) runs `11.3M` hits in **`0.980 ms`** (`13.4x` faster than per-skip SipHash, period $`2^{64}`$, fixes `riblt` `s *= M` 0-freeze). | **100% Unanimous (`SplitMix64`):** Role A derives `(state0 = prf_lo64, inc_odd = prf_hi64 | 1ULL)` once per item; Role B steps `state += inc_odd` + Stafford Mix13 in 8-lane `AVX-512` / 4-lane `AVX2` / 2-lane `NEON` registers. |
| **4. Role A Per-Item Keyed PRF & Portability** | Unmeasured cycle model suggested `Chaskey-12` portable challenger + universal `SipHash-2-4-128` (`ID 0`) + negotiated `AES-128` (`ID 1`) + disabled `XXH3` (`ID 2`), noting baseline `ARMv8.0-A (+nocrypto)` and `WASM` lack hardware AES. | `[Measured]` Zen 5 shootout (`N = 10^6`): **10-round FIPS-197 `VAES AES-128-MMO`** (sequential 2-block chained MMO on `32 B`) hits **`0.333 ms` (`8 B`) / `1.001 ms` (`32 B`)** — faster than non-crypto `Rapidhash` (`1.015 / 1.485 ms`)! Also caught `Chaskey-12` regressing to **`4.413 ms` on `AVX2`** (`3.3x` slower than `AES-NI` `1.32 ms` & scalar `SipHash-1-3` `1.28 ms` due to missing `rotl32`). | **Two Frozen Cryptographic Wire Profiles (`0` Weak Non-Crypto Profiles!):**<br>• **`OCELOT_PRF_SIPHASH24_128 = 0`** (*Universal Portable Default* when hardware AES is absent or unnegotiated: `0` `+crypto` dependency, fast across `Scalar`, `AVX2`, baseline `ARMv8.0-A`, and `WASM SIMD128`; `Chaskey-12-MMO` / `SipHash-1-3-128` tested on `ARMv8.0-A` + `WASM` in `H2–H4` `E3` before freeze).<br>• **`OCELOT_PRF_AES128_MMO = 1`** (*Hardware-AES Profile* on `VAES`/`AES-NI`/`ARM64 FEAT_AES`: 10R FIPS-197 sequential chained MMO, pre-expanded round keys, with constant-time byte-shuffle fallback in baseline TUs so every build interoperates with `0` ISA leaks!). |
| **5. `yangl1996/riblt#3` Security & VTC Integrity** | Public wire `session_id` is visible to the responder: require pre-committed inputs or authenticated channel exporter (`channel_exporter[32]`), optional `remote_commitment[32]`, and `128-bit` snapshot guard (`0` silent mismatches in `>= 10^6` trials). | Proved *any* $`\mathbb{F}_2`$-XOR checksum (`SHA-256` or `AES`) under public salt falls in `65 + w` (`193`) items via $`\mathbb{F}_2`$ Gaussian elimination; accumulate `G_vtc` via **wrapping integer addition in $`\mathbb{Z}/2^{128}\mathbb{Z}`$** (`__uint128_t` / two-limb carry add/sub) + odd-forced modular per-cell `tag_sum`. | **Adopt Full Defense-in-Depth:** (1) Per-cell odd-forced wrapping modular `tag_sum` + `NextIndex` self-membership purity; (2) Global `128-bit` $`G_{\mathrm{vtc}} \in \mathbb{Z}/2^{128}\mathbb{Z}`$ wrapping integer accumulator (abelian homomorphism for lock-free `63T` merge & sketch diff, immune to $`\mathbb{F}_2`$ Gaussian elimination); (3) Optional `channel_exporter[32]` KDF binding and `remote_commitment[32]` (`MuHash`/Merkle/SHA-256) verification before commit (`0` mutated caller output bytes on failure). |
| **6. Wire Header Framing & Native Key Widths** | Self-describing `96 B` frame header (`cell_start`, `cell_count`, `frame_bytes` supporting out-of-order/lossy QUIC datagrams); `PLAN_ASTRA` scoped core C ABI to `uint64_t` while `COMPETITORS_ASTRA §4.3` mandated native `32 B` hashes alongside `4 B`/`8 B` short IDs. | Compact `32 B` session header (`+8..32 B` $`S_3`$ trailer, avoiding `96 B` overhead on `80 B` Erlay frames) and native `8 B` (`64b`, covers `4 B` `32b`), `16 B` (`128b`), and `32 B` (`256b`) key profiles via Feistel lane-0 whitening + linear cross-moments $`M_\ell`$. | **Split Frame-0 Anchor Header (`48 B`) from Continuation Header (`16 B`) + Native `8 B / 16 B / 32 B` Keys:** Frame 0 (`cell_start == 0`, `48 B`) carries `"OCL1"`, version, `profile`, `flags`, `cell_count`, `session_id[16]`, and `vtc_sum128[16]` (`cell[0]` itself carries `S_1`, cardinality delta, and anchor checksum — zero duplication!). Continuation frames (`cell_start > 0`, `16 B`) carry `"OCLC"`, `profile`, `flags`, `session_tag32`, `cell_start`, `cell_count` — supporting lossy `1,150 B` QUIC datagrams (`Profile C`) without bloating small sketches! Support native `8 B` (incl. `4 B` Erlay short-ID helper), `16 B`, and `32 B` keys in `ocelot.h`. |
| **7. ISA Tiers & Public C99 ABI (`cmake/ocelot.map`)** | `7` mandatory ISA families (`scalar`, `ssse3`, `avx2`, `avx512`, `neon_v80`, `neon_pmull`, `wasm_simd128`) + optional GFNI specializations; `28` explicit versioned C99 exports in `cmake/ocelot.map` (`--no-undefined-version -z,defs`, `0` wildcards). | `8` native x86/ARM TUs (splitting `avx2_gfni` and `avx512_gfni` for `VGF2P8AFFINEQB` $`H_{\mathrm{AS}}`$ & `VAES`, plus `57`-`vmull_p8` baseline `neon` vs `neon_pmull`) + caller `ocelot_thread_fn_t` `63T` parallel builder hook. | **`9` Isolated Kernel TUs Covering All `7` Architecture Families (`scalar`, `ssse3_pclmul`, `avx2_pclmul`, `avx2_gfni_vpclmul`, `avx512_vpclmul`, `avx512_gfni_vaes`, `neon_v80`, `neon_pmull_aes`, `wasm_simd128`) + Exact `30`-Export Frozen `OCELOT_1.0` C99 ABI** in `cmake/ocelot.map` (Astra's `28` lifecycle/wire exports + `ocelot_encoder_ingest_batch_mt` caller-thread-pool parallel build + `ocelot_recommended_max_diff` raw-transfer crossover helper; `0` wildcards). |

---

## 2. Unified Mathematical & Wire Protocol Specification

### 2.1 Canonical Binary Field $`\mathbb{F}_{2^{64}}`$ (`0x1B`) & Constant-Time Artin–Schreier Pair Solver

All algebraic syndromes (`PAIR3` cell $`s_3`$, global $`S_3`$, and optional Packet-0 `PinSketch` $`S_1, S_3, \dots, S_{63}`$) operate over the canonical primitive binary field:

```math
\mathbb{F}_{2^{64}} = \mathbb{F}_2[T] / (T^{64} + T^4 + T^3 + T + 1) \qquad (\text{low reduction byte } \mathtt{0x1B},\;\; \text{bit } 0 = \text{constant term}).
```

1. **Two-Key Quadratic Reduction (`0` Berlekamp–Massey Loops):** For any two distinct residual elements $`x \ne y \in \mathbb{F}_{2^{64}}`$ (including $`x = 0`$ or $`y = 0`$) with $`s_1 = x \oplus y \ne 0`$ and $`s_3 = x^3 \oplus y^3`$, expanding $`(x \oplus y)^3 = x^3 \oplus y^3 \oplus x y (x \oplus y)`$ in characteristic 2 gives $`x y = (s_3 \oplus s_1^3) \cdot s_1^{-1}`$. Substituting $`z = s_1 u`$ yields the parameter-free Artin–Schreier equation:

```math
u^2 \oplus u = h, \qquad h := 1 \oplus s_3 \cdot s_1^{-3} \in \mathbb{F}_{2^{64}}.
```

2. **2-Bit Absolute Trace Solvability Gate:** Because $`T^{64} = T^4 + T^3 + T + 1`$ satisfies Newton power-sum trace vanishing $`\mathrm{Tr}(T^k) = 0`$ for all $`1 \le k \le 59`$ (and $`\mathrm{Tr}(1) = 0`$ since $`64`$ is even, ruling out odd-degree half-trace formulas!), only bits `61` and `63` have trace `1` (`kTraceMask64 = 0xA000000000000000ULL`):

```math
\mathrm{Tr}_{\mathbb{F}_{2^{64}} / \mathbb{F}_2}(h) = \bigl((h \gg 63) \oplus (h \gg 61)\bigr) \mathbin{\&} 1 = 0.
```

   Whenever $`\mathrm{Tr}(h) \ne 0`$, the cell or residual holds $`\ge 3`$ distinct keys and is immediately skipped in `2` clock cycles.
3. **Rank-63 `.rodata` Right-Inverse Matrix $`H_{\mathrm{AS}}`$ (`512 B` / `64 B` GFNI):** On $`\ker(\mathrm{Tr})`$, $`\mathcal{L}(u) = u^2 \oplus u`$ has kernel $`\{0, 1\}`$ and rank `63`. Fixing bit $`u_0 = 0`$ defines a unique `64 x 64` binary right-inverse matrix $`H_{\mathrm{AS}}`$ (`512 B` in `.rodata`; packed as `8 x 8` bit blocks in `64 B` for `8`-instruction `VGF2P8AFFINEQB` evaluation on `GFNI`, or `2 KiB` byte-sliced LUT on `AVX2`/`NEON`/`WASM`/`Scalar`), recovering $`u = H_{\mathrm{AS}} h`$, $`x = s_1 u`$, and $`y = x \oplus s_1`$ in $`O(1)`$ constant time (`0` branches, `0` RNG). When multiple degree-2 candidate cells sit in the decoder queue, Montgomery batch inversion amortizes $`s_1^{-1}`$ across $`B`$ cells using **$`3(B - 1)`$ field multiplies + `1` scalar inverse**!
4. **Multi-Limb (`16 B` / `32 B`) Key Extension:** For `w`-word keys $`X = (x_0, x_1, \dots, x_{w-1})`$ ($`w \in \{2, 4\}`$), lane 0 is bijectively whitened via 1-round keyed Feistel $`\tilde{x}_0 = x_0 \oplus F_{k_{\mathrm{mix}}}(x_1, \dots, x_{w-1})`$ (so distinct full keys collide on $`\tilde{x}_0`$ w.p. $`2^{-64}`$), and `w - 1` auxiliary cross-moments $`M_\ell = \bigoplus \tilde{x}_0 \cdot x_\ell`$ ($`\ell = 1 \dots w - 1`$) recover upper limbs linearly once $`(\tilde{x}_0, \tilde{y}_0)`$ are solved:

```math
x_\ell = \bigl(M_\ell \oplus \tilde{y}_0 \cdot \Delta_\ell\bigr) \cdot s_1^{-1}, \qquad y_\ell = x_\ell \oplus \Delta_\ell \qquad (\Delta_\ell := x_\ell \oplus y_\ell).
```

### 2.2 `2-Core` Singleton vs. `3-Core` Degree-2 Density Evolution & Self-Membership Purity

For harmonic tail decay $`\rho(i) \sim \beta / i`$ and fraction $`f \in [0, 1]`$ of cells carrying $`s_3`$, a key hitting a cell with residual Poisson load $`\lambda = \beta q / \eta`$ is released either as a singleton ($`e^{-\lambda}`$) or as an algebraic pair inside an enhanced cell ($`f \lambda e^{-\lambda}`$). Integrating along $`u = i / d \in (0, \eta]`$ yields the unified density-evolution fixed point:

```math
q_{\mathrm{next}} = \exp\!\bigl[-\beta \bigl(E_1(z) + f e^{-z}\bigr)\bigr], \qquad z = \frac{\beta q}{\eta}, \qquad E_1(z) = \int_z^\infty \frac{e^{-t}}{t}\, dt.
```

Jointly optimizing $`(\beta, f)`$ and pairing with **Implicit Self-Membership Purity** (verifying that candidate root(s) actually visit cell $`i`$ under `NextIndex`, contributing $`\log_2((i + \beta)/\beta)`$ free checksum bits at `+0` wire bytes!) defines the four candidate `8 B`-key wire profiles evaluated in Phase-0 `E4`:

| Profile Candidate | $`f`$ (`s_3` Cells) | Optimal / Integer $`\beta`$ | Asymptotic Cells/Diff `[Closed-Form Model]` | In-RAM L1D Slot (`512` Cells) | Packed Wire Cell Bytes | Asymptotic Wire `B/diff` `[Closed-Form Model]` |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `CONTROL_RIBLT_16B` | `0` *(+`8 B` global $`S_3`$)* | `2.00` (exact `isqrt`) | `1.3530` | `16 B` (`8 KiB`) | `16 B` (`key64+cnt32+tag32`) | `21.65 B` *(vs Go `24 B` = `32.47 B`)* |
| `SINGLETON_13B` | `0` *(+`8 B` global $`S_3`$)* | `1.62` (`clz64` Q24) | `1.3086` (`1.330` @ `2K`) | `16 B` (`8 KiB`) | **`13 B`** (`key64+tag32+cnt8`) | **`17.01 B`** (`17.29 B` @ `2K`) |
| `PAIR3_24B_ALIGNED` | `1` *(all cells degree-2)* | `1.50` / `1.20` | `0.6034` (`0.643` @ `1K`) | `32 B` (`16 KiB`) | **`24 B`** (`key64+s3_64+tag32+cnt32`) | **`14.48 B`** (`15.44 B` @ `1K`) |
| **`PAIR3_21B_PACKED`** | `1` *(all cells degree-2)* | `1.50` / `1.20` | **`0.6034`** (`0.643` @ `1K`) | `32 B` (`16 KiB`) | **`21 B`** (`key64+s3_64+tag32+cnt8`) | **`12.67 B`** (`13.51 B` @ `1K`; `12.07 B` @ `20 B`) |

**Signed Pair Orientation & Zero-False-Peel Invariant:**
- An enhanced cell `i` is tested as a pair candidate whenever `count_mod` $`\in \{-2, 0, +2\}`$ and $`s_1 \ne 0`$ (**critical rule:** `count == 0` with $`s_1 \ne 0`$ is a non-empty `(+x, -y)` swap cell, never an empty cell!).
- Candidate roots $`\{x, y\}`$ from $`H_{\mathrm{AS}}`$ are accepted **if and only if**: (a) $`x \ne y`$, (b) **both** $`x`$ and $`y`$ deterministically hit cell $`i`$ under `NextIndex` (probability $`\approx (\beta / (i + \beta))^2`$ for impostors!), and (c) their directional signs $`(\sigma_x, \sigma_y)`$ match `count` and `tag_sum`:
  - If `count == +2`, $`\sigma_x = \sigma_y = +1`$; check $`\mathrm{tag\_sum} \equiv \mathrm{tag}(x) + \mathrm{tag}(y) \pmod{2^{32}}`$.
  - If `count == -2`, $`\sigma_x = \sigma_y = -1`$; check $`\mathrm{tag\_sum} \equiv -(\mathrm{tag}(x) + \mathrm{tag}(y)) \pmod{2^{32}}`$.
  - If `count == 0` (`(+x, -y)` vs `(-x, +y)`), check **both** trusted local-set membership (`x in B`, `y not in B` or vice versa) **and** odd-forced modular checksum asymmetry $`\mathrm{tag\_sum} \equiv \mathrm{tag}(x) - \mathrm{tag}(y) \pmod{2^{32}}`$ (which distinguishes `(+x, -y)` from `(-x, +y)` w.p. $`1 - 2^{-31}`$ even without local lookup; on any $`2^{-31}`$ tie or failed check, leave cell `i` unpeeled!).

### 2.3 Split `48 B` Anchor / `16 B` Continuation Wire Framing (`OCELOT_1.0`)

All integers on the wire are little-endian two's-complement:

1. **Frame-0 Session Anchor Header (`48 B`, `cell_start == 0`):**
   - `0..3` (`4 B`): `magic = "OCL1"` (`0x314C434F` LE)
   - `4` (`1 B`): `version_major = 1`; `5` (`1 B`): `version_minor = 0`
   - `6` (`1 B`): `profile` (`0x01 = SINGLETON_16B`, `0x02 = SINGLETON_13B`, `0x03 = PAIR3_24B`, `0x04 = PAIR3_21B`, `0x11 = KEY128_24B`, `0x21 = KEY256_40B`)
   - `7` (`1 B`): `flags` (bit `0`: `OCELOT_FLAG_S3_TRAILER`, bit `1`: `OCELOT_FLAG_PINSKETCH_D32`, bits `2..3`: `prf_id` [`0 = SIPHASH24_128`, `1 = AES128_MMO`], bits `4..7`: reserved `0` — non-zero rejected with `OCELOT_UNSUPPORTED_FLAGS`)
   - `8..11` (`4 B`): `cell_count` ($`n \ge 1`$, includes universal `cell[0]` carrying $`S_1`$, signed cardinality $`\lvert A \rvert`$, and anchor checksum)
   - `12..15` (`4 B`): `frame_bytes` (`uint32_t` exact serialized frame byte length)
   - `16..31` (`16 B`): `session_id[16]` (`128-bit` session nonce / key ID)
   - `32..47` (`16 B`): `vtc_sum128[16]` ($`G_{\mathrm{vtc}} = \sum_{X \in A} h_{\mathrm{vtc}}(X) \bmod 2^{128}`$ as LE `lo64, hi64`)
   - Followed by: optional `256 B` Packet-0 `PinSketch` ($`S_3, S_5, \dots, S_{65}`$ or $`S_1 \dots S_{63}`$ cross-checked against `cell[0].key_xor`), optional `+8..32 B` global $`S_3`$ escape trailer (omitted when `PAIR3` `cell[0]` already carries $`S_3`$!), and `cell_count` packed coded cells.
2. **Continuation Frame Header (`16 B`, `cell_start > 0`, MTU- & QUIC-Loss-Safe):**
   - `0..3` (`4 B`): `magic = "OCLC"` (`0x434C434F` LE)
   - `4` (`1 B`): `profile`; `5` (`1 B`): `flags`
   - `6..7` (`2 B`): `cell_count` (`uint16_t` $`\in [1, 65{,}535]`$ coded cells in this frame)
   - `8..11` (`4 B`): `session_tag32` (low `32` bits of `session_id`, catching cross-session packet misrouting)
   - `12..15` (`4 B`): `cell_start` (`uint32_t` $`\in [1, 2^{32} - 2]`$) — exact `16 B` header followed immediately by `cell_count` packed coded cells.

---

## 3. Repository Layout, Verbatim `AGENTS.md` §3 Spec Anchor & Frozen `30`-Export C99 ABI

### 3.1 Pure C/C++20 Repository Tree (`0` Root Language-Binding Manifests)

```text
ocelot/
├── AGENTS.md                        # GFM+MathJax rules, build hygiene & Section 3 Spec Anchor
├── CMakeLists.txt                   # CMake 3.22+, C99/C++20 (-fno-exceptions -fno-rtti -fno-lto, PGO OFF)
├── LICENSE                          # BSD-3-Clause
├── README.md                        # Plain-English guide, regime picker, competitor table & 4 PNG charts
├── BENCHMARKS.md                    # Full 9980X methodology, provenance manifest & 4-profile tables
├── math.md                          # < 18 KiB 5-minute mathematical overview
├── math_details.md                  # Chapter index for docs/math/01..04.md (< 22 KiB each)
├── code_math.md                     # Wire byte offsets, sampler brackets, H_AS & kernel register budgets
├── cmake/
│   └── ocelot.map                   # Explicit 30-symbol OCELOT_1.0 version script (0 wildcards!)
├── include/
│   ├── ocelot.h                     # Canonical C99 public ABI header (static sizeof/offsetof checks)
│   └── ocelot/
│       └── ocelot.h                 # Forwarding header (#include "../ocelot.h")
├── src/
│   ├── ocelot_internal.hpp          # POD arenas, CheckedLayout, OcelotKernelTable (0 STL in hot headers)
│   ├── ocelot_dispatch.cpp          # CPUID/XGETBV/AT_HWCAP/sysctlbyname runtime resolver (0 .init_array)
│   ├── ocelot_api.cpp               # Input validation, arena placement & 30 C99 entrypoints
│   ├── ocelot_wire.cpp              # 48B/16B framing, 13B/21B SIMD pack/unpack & bounds checks
│   ├── ocelot_sampler.hpp           # Exact integer skip samplers (isqrt + 1.5 KiB clz64 Q24) & KDF
│   ├── ocelot_gf64.hpp              # GF(2^64) 0x1B scalar oracle, Itoh-Tsujii/ExtGCD, H_AS (512 B)
│   ├── ocelot_slab_builder.cpp      # L1D 512-cell radix-slab builder, live add/remove & 63T map-reduce
│   ├── ocelot_peel_decoder.cpp      # Resumable singleton + degree-2 pair peeler + Z/2^128Z VTC commit
│   ├── ocelot_pinsketch.cpp         # Optional Packet-0 d<=32 odd-BM + d<=4 closed-form + trace split
│   └── kernels/                     # Per-TU flag-isolated SIMD translation units (9 TUs / 7 ISA families)
│       ├── ocelot_kernels_scalar.cpp
│       ├── ocelot_kernels_ssse3.cpp         # -mssse3 -mpclmul
│       ├── ocelot_kernels_avx2.cpp          # -mavx2 -mpclmul -mbmi -mbmi2 -mlzcnt -mpopcnt
│       ├── ocelot_kernels_avx2_gfni.cpp     # + -mgfni -mvpclmulqdq -mvaes
│       ├── ocelot_kernels_avx512.cpp        # -mavx512f -mavx512bw -mavx512vl -mavx512dq -mvpclmulqdq
│       ├── ocelot_kernels_avx512_gfni.cpp   # + -mgfni -mvaes (16-way VAES MMO + 8-lane VPCLMUL + GFNI H_AS)
│       ├── ocelot_kernels_neon_v80.cpp      # -march=armv8-a+simd (0 +crypto; 57-vmull_p8 Karatsuba!)
│       ├── ocelot_kernels_neon_pmull.cpp    # -march=armv8-a+crypto (runtime FEAT_PMULL & FEAT_AES gated!)
│       └── ocelot_kernels_wasm_simd128.cpp  # -msimd128 (wasm32-unknown-unknown / WASI SIMD128)
├── examples/
│   └── reconcile_demo.c             # Standalone strict-C99 demo
├── tests/
│   ├── audit_isa.py                 # Per-TU ISA leak, %zmm/Q-spill, .su <= 12 KiB & 30-export ABI gate
│   ├── test_c99_abi.c               # Strict -std=c99 -Wpedantic sizeof/offsetof & 30-symbol link test
│   ├── test_sampler_determinism.cpp # Golden SHA-256 skip vectors across all 9 TUs & boundary draws
│   ├── test_gf64_and_pair_kat.cpp   # Exhaustive (+2, -2, +1/-1, key=0) pair & d<=32 PinSketch KATs
│   └── test_adversarial_fuzz.cpp    # >= 1,000,000 randomized + riblt#3 F_2-kernel & collision trials
├── bench/
│   ├── competitors.lock             # Immutable 40-hex commits for all 9 external OSS competitors
│   ├── datasets/gen_workload.cpp    # Domain-separated ("ocelot-audit-v1") BLAKE3/SplitMix64 fixtures
│   ├── adapters/                    # Native C++, Go, and Rust benchmark runners (zero FFI handicap)
│   ├── ocelot_bench.cpp             # Quiet 9980X runner (Axes 1..6 + discrete-event WAN simulator)
│   └── scripts/
│       ├── plot_benchmarks.py       # Fail-closed 200-DPI PNG generator (-W error::UserWarning)
│       └── verify_github_math.py    # 3-stage live GitHub GFM + real MathJax v3 verifier
├── scripts/
│   └── verify_perf_gates.py         # VirtualFS self-tested Spec-Anchor & CSV non-regression ratchet
├── proofs/
│   └── ocelot_bounds/               # Lean 4 (v4.35.0-rc2 + Mathlib) 20 zero-sorry theorems
└── bindings/                        # ALL non-C/C++ manifests strictly isolated here (0 root manifests!)
    ├── rust/                        # ocelot-sys (zero-CMake cc) + safe Send+Sync ocelot + demo
    ├── go/                          # go.mod + race/cgocheck2-clean cgo ocelot + cmd/sync_demo
    └── python/                      # pyproject.toml + setup.py/build_native.py + ctypes ocelot + demo
```

### 3.2 Verbatim `AGENTS.md` §3 Repo Spec Anchor

```markdown
## 3. Spec Fidelity, Performance Non-Regression & Release Gates

### Repo Spec Anchor (Compaction-Proof — Edit Only on Explicit User Instruction)
- **Core Invariants:** BSD-3-Clause C++20 hybrid rateless set reconciliation behind a frozen `30`-symbol `OCELOT_1.0` C99 ABI (`include/ocelot.h`), reconciling unordered `8 B` (incl. `4 B` short-ID), `16 B`, and `32 B` key sets with unknown difference `d`: exact integer telescoping skip sampler + `SplitMix64` inner stepping, `SipHash-2-4-128` (`PRF 0`) & 10-round FIPS-197 sequential-chained `AES-128-MMO` (`PRF 1`), heap-free `512`-cell L1D radix-slab builder (`1T` & lock-free `MT`), `GF(2^64)` (`0x1B`) degree-2 / `+8 B` `S_3` Artin-Schreier recovery (`H_AS`), odd-forced modular per-cell checksums + `NextIndex` self-membership purity, `Z/2^128Z` wrapping-addition Verify-Then-Commit (`G_vtc`), and Phase-0-gated Packet-0 `PinSketch` (`d <= 32`), across 7 ISA families (9 TUs incl. baseline `ARMv8.0-A` NEON, runtime-gated `ARM64_PMULL`, and `WASM_SIMD128`).
- **Banned Regressions:** Zero floating-point wire decisions, zero binary-heap bulk construction, zero `F_2`-XOR-only global checksums, zero weak non-cryptographic default wire PRFs, zero hot-path heap/VM allocations after arena init, zero speculative caller-output mutation on unverified decode, zero `%zmm` or ARM64 Q-register spills in hot loops, zero SVE/Crypto-PMULL64/AESE/SHA3 leaks in baseline `ARMv8.0-A` NEON TUs, zero root Rust/Go/Python package manifests outside `bindings/{rust,go,python}/`, zero exceptions/RTTI/LTO.
- **Primary Floors:** `0` silent false reconciliations across `>= 1,000,000` randomized & crafted adversarial trials; `0` cross-ISA golden-vector mismatches; `9980X` `1T` cold build `<= 60 ms` (`<= 100 ms` hard feasibility cap, `<= 25 ms` stretch) at `N = 1,000,000, d = 1,000` (`>= 5x` matched Go/Rust `RIBLT` cell throughput); serialized wire cost `<= 22.5 B/diff` (`SINGLETON`) / `<= 16.0 B/diff` (`PAIR3`) at `d >= 1,000` (`8 B` keys); exact `30`-symbol `@@OCELOT_1.0` C99 ABI (`tests/audit_isa.py --hooks-off --require-shared --check-linked-elfs` `exit == 0`).
```
*(Followed verbatim by the 5 Mandatory Anti-Regression Rules from portfolio `AGENTS.md` §3.)*

### 3.3 Exact `30`-Export `OCELOT_1.0` C99 ABI (`cmake/ocelot.map`)

All handles (`ocelot_encoder_t`, `ocelot_decoder_t`) are placement-constructed inside caller-owned `64 B`-aligned arenas sized by overflow-checked query functions (`hot_path_alloc_max == 0`):

1. **Version, Diagnostics & Config (`5`):** `ocelot_api_version`, `ocelot_status_string`, `ocelot_active_isa`, `ocelot_config_init`, `ocelot_recommended_max_diff` (analytic raw-set crossover $`d_{\max}(N, \ell, \text{profile})`$).
2. **Checked Workspace Sizing (`4`):** `ocelot_workspace_alignment`, `ocelot_encoder_workspace_bytes`, `ocelot_decoder_workspace_bytes`, `ocelot_pinsketch_workspace_bytes`.
3. **Encoder Lifecycle, Live Maintenance & `MT` Slab Build (`9`):** `ocelot_encoder_init`, `ocelot_encoder_reset` (`keep_keys` snapshot reuse), `ocelot_encoder_ingest_batch` (`1T` `8/16/32 B` stride), `ocelot_encoder_ingest_batch_mt` (caller `ocelot_thread_fn_t` lock-free `T`-thread slab build + SIMD homomorphic tree reduce), `ocelot_encoder_add_key`, `ocelot_encoder_remove_key`, `ocelot_encoder_merge_partial`, `ocelot_encoder_emit_cells` (`48 B` Frame-0 or `16 B` continuation frame), `ocelot_encoder_emit_packet0`.
4. **Streaming Resumable Decoder & VTC Extraction (`9`):** `ocelot_decoder_init`, `ocelot_decoder_reset`, `ocelot_decoder_ingest_local_batch`, `ocelot_decoder_ingest_remote_frame` (handles ordered streams and out-of-order `16 B` QUIC continuation frames), `ocelot_decoder_try_packet0`, `ocelot_decoder_step_peel` (`pop_budget`-bounded singleton + degree-2 `PAIR3` peeler), `ocelot_decoder_try_s3_escape`, `ocelot_decoder_diff_counts`, `ocelot_decoder_extract_diff` (sorted ascending `only_remote` $`A \setminus B`$ and `only_local` $`B \setminus A`$, zero-mutation prior to full cell + $`S_3`$ + `128-bit` $`G_{\mathrm{vtc}}`$ + optional `remote_commitment` VTC pass).
5. **Wire Framing & Bounds (`3`):** `ocelot_wire_header_encode`, `ocelot_wire_header_decode`, `ocelot_frame_bytes_bound`.

```c
/* Canonical C99 Parallel Callback & Core Config (include/ocelot.h) */
typedef void (*ocelot_task_fn_t)(void *task_ctx, uint32_t thread_idx, uint32_t thread_count);
typedef void (*ocelot_thread_fn_t)(void *pool_ctx, uint32_t num_threads,
                                   ocelot_task_fn_t task_fn, void *task_ctx);

typedef struct ocelot_config_t {
    uint32_t struct_bytes;            /* sizeof(ocelot_config_t) == 128 */
    uint32_t api_version;             /* OCELOT_API_VERSION == 1 */
    uint32_t profile;                 /* ocelot_profile_t (SINGLETON_13B/16B, PAIR3_21B/24B, KEY128, KEY256) */
    uint32_t flags;                   /* S3_TRAILER, PINSKETCH_D32, PRF_ID (SIPHASH24_128 / AES128_MMO) */
    uint32_t isa_override;            /* ocelot_isa_t (0 = AUTO, 1..9 = forced backend) */
    uint32_t key_bytes;               /* 4, 8, 16, or 32 */
    uint32_t max_keys;                /* Local set capacity bound (<= INT32_MAX) */
    uint32_t max_cells;               /* Provisioned cell prefix / arena bound */
    uint32_t max_diff;                /* Max recovered directional items across both sides */
    uint32_t exporter_bytes;          /* 0 or 32 (authenticated TLS/QUIC exporter binding) */
    uint32_t commitment_bytes;        /* 0 or 32 (optional whole-set MuHash/Merkle/SHA-256 guard) */
    uint32_t reserved;                /* Must be 0 */
    uint8_t  session_id[16];          /* 128-bit session nonce / salt ID */
    uint8_t  channel_exporter[32];    /* Optional 256-bit authenticated channel secret (never on wire) */
    uint8_t  remote_commitment[32];   /* Optional 256-bit authenticated remote set commitment */
} ocelot_config_t;
```

```text
/* cmake/ocelot.map — Explicit 30-Symbol Frozen Linker Version Script (0 Wildcards) */
OCELOT_1.0 {
    global:
        ocelot_api_version;
        ocelot_status_string;
        ocelot_active_isa;
        ocelot_config_init;
        ocelot_recommended_max_diff;
        ocelot_workspace_alignment;
        ocelot_encoder_workspace_bytes;
        ocelot_decoder_workspace_bytes;
        ocelot_pinsketch_workspace_bytes;
        ocelot_encoder_init;
        ocelot_encoder_reset;
        ocelot_encoder_ingest_batch;
        ocelot_encoder_ingest_batch_mt;
        ocelot_encoder_add_key;
        ocelot_encoder_remove_key;
        ocelot_encoder_merge_partial;
        ocelot_encoder_emit_cells;
        ocelot_encoder_emit_packet0;
        ocelot_decoder_init;
        ocelot_decoder_reset;
        ocelot_decoder_ingest_local_batch;
        ocelot_decoder_ingest_remote_frame;
        ocelot_decoder_try_packet0;
        ocelot_decoder_step_peel;
        ocelot_decoder_try_s3_escape;
        ocelot_decoder_diff_counts;
        ocelot_decoder_extract_diff;
        ocelot_wire_header_encode;
        ocelot_wire_header_decode;
        ocelot_frame_bytes_bound;
    local:
        *;
};
```

---

## 4. Microarchitecture, PRF Hardware Grounding & 7-ISA Kernel Isolation

### 4.1 Crushing the `294 ms` Wall: Two-Level `512`-Cell L1D Radix-Slab Builder

At $`N = 10^6, m = 1{,}350`$, `yangl1996/riblt` executes `13.57M` binary-heap sifts over a `32 MiB` heap (`21.6 ns/hit = 294 ms`). `Ocelot` eliminates the heap completely:
1. **Slab-0 In-Register Direct Pass (`85.8%–88.2%` of All Hits Stay Inside L1D!):** Because $`\sum_{k=0}^{511} \rho(k)`$ accounts for `~86%–88%` of all hits across $`m = 1{,}350`$, input keys are processed in `8`-key (`AVX-512`) / `4`-key (`AVX2`/`NEON`/`WASM`) batches:
   - **Role A (Once per Item):** Evaluate `AES-128-MMO` (`16`-way `VAES` `[Measured]` **`0.333 ms`** @ `8 B` / **`1.001 ms`** @ `32 B` on Zen 5!) or `SipHash-2-4-128` (`1.279 ms` @ `8 B`), accumulate `128-bit` $`G_{\mathrm{vtc}}`$ (`vpaddq` + carry), and compute $`x^3 \in \mathbb{F}_{2^{64}}`$ (`1` square + `1` `2`-`VPCLMULQDQ` multiply per `8` keys = `~0.38 ms` for `10^6` keys!).
   - **Role B (`SplitMix64` + Integer Skip in L1D):** Step all `8` cursors via `state += inc_odd` (`[Measured]` **`0.980 ms`** for `11.3M` hits on Zen 5!) + vectorized integer skip while `next_cell < 512`, accumulating directly into the **`8 KiB` (`SINGLETON`) or `16 KiB` (`PAIR3`) L1D-resident `cells[0..511]` array** (`0` L2/L3 misses, `0` heap sifts!).
2. **Logarithmic Far-Radix Buckets (`idx >= 512`):** Once a cursor steps past `511`, append a compact `24 B` (`SINGLETON`) or `32 B` (`PAIR3`, caching `key_cube64`!) cursor sequentially into caller-arena radix bucket $`b = \lfloor\log_2(\mathtt{next\_cell} / 512)\rfloor`$. Pull-based `ocelot_encoder_emit_cells` materializes slabs `s = 1, 2, ...` on demand via sequential hardware-prefetched scans (`<= 2` DRAM touches/item vs `13.57` random heap misses), projecting **`~13–18 ms` `1T` (`16x–22x` speedup)** and **`~2.2–3.5 ms` `8T`** on `9980X`.
3. **Maintained Live Prefix (`Profile C` `20,000 ops/s` Churn):** `ocelot_encoder_add_key` / `remove_key` regenerates an item's deterministic `~11–14` hits across a `2,048`-cell maintained prefix in `< 150 ns/mutation`, enabling **`0 ms` full-set rebuild** at sync time for compatible session epochs!

### 4.2 Per-TU 7-ISA Family Isolation (`9` Kernel Object Targets, `0` Leaks, `0` Spills)

| Kernel TU (`src/kernels/`) | Scoped Compiler Flags | Role A PRF & Role B Stepper | `GF(2^64)` (`0x1B`) Multiply & Deferred Dot-Product | `H_AS` Quadratic (`u^2 ^ u = h`) |
| :--- | :--- | :--- | :--- | :--- |
| `ocelot_kernels_avx512_gfni.cpp` | `-mavx512f -mavx512bw -mavx512vl -mavx512dq -mvpclmulqdq -mgfni -mvaes` | `16`-way ZMM `VAES` MMO / `16`-stream Sip24 + `8`-lane `SplitMix64` & `VPLZCNTQ` | `8`-lane `2`-`VPCLMULQDQ` + deferred reduction (`192 -> 68` CLMULs @ len 32) | `8`-insn `VGF2P8AFFINEQB` (`64 B` panel) |
| `ocelot_kernels_avx512.cpp` | `-mavx512f -mavx512bw -mavx512vl -mavx512dq -mvpclmulqdq` | `16`-stream ZMM Sip24 + `8`-lane `SplitMix64` & `VPLZCNTQ` | `8`-lane `2`-`VPCLMULQDQ` + `vpshufb` `vlut` | `2 KiB` byte-sliced `.rodata` LUT |
| `ocelot_kernels_avx2_gfni.cpp` | `-mavx2 -mpclmul -mvpclmulqdq -mgfni -mvaes -mbmi2 -mpopcnt` | `8`-way YMM `VAES` MMO / `8`-stream Sip24 + `4`-lane `SplitMix64` | `4`-lane `256b` `VPCLMULQDQ` | `VGF2P8AFFINEQB` (`128b`/`256b`) |
| `ocelot_kernels_avx2.cpp` | `-mavx2 -mpclmul -mbmi -mbmi2 -mlzcnt -mpopcnt` | `4`-way `AES-NI` / `8`-stream YMM Sip24 + `4`-lane `SplitMix64` | `2`-way `128b` `PCLMULQDQ` | `2 KiB` `.rodata` LUT |
| `ocelot_kernels_ssse3.cpp` | `-mssse3 -mpclmul` | `2`-stream XMM Sip24 + constant-time `pshufb` AES fallback | `1`-way `128b` `PCLMULQDQ` + `pshufb` `vlut` | `2 KiB` `.rodata` LUT |
| `ocelot_kernels_neon_pmull.cpp` | `-march=armv8-a+crypto` *(runtime `FEAT_PMULL` & `FEAT_AES` gated!)* | Hardware `vaeseq_u8` MMO + `2x2` NEON Sip24 + `2`-lane `SplitMix64` | Hardware `64x64->128` `vmull_p64` + `vqtbl1q_u8` `vlut` (`0` Q-spills) | `2 KiB` `.rodata` LUT |
| `ocelot_kernels_neon_v80.cpp` | `-march=armv8-a+simd` *(100% baseline `ARMv8.0-A`, **`0` `+crypto`!**)* | `2x2` NEON Sip24 + `vqtbl1q_u8` AES fallback + `vclzq_u32` skip | **Byte-sliced 4+4 Karatsuba (`57` `vmull_p8` / `8` lanes, `22/32` V-regs, `0` Q-spills)** | `2 KiB` `.rodata` LUT |
| `ocelot_kernels_wasm_simd128.cpp` | `-msimd128` *(portable WebAssembly SIMD128)* | `2`-lane `v128_t` Sip24 + `wasm_i8x16_swizzle` LUT + `2`-lane `SplitMix64` | `4`-bit nibble-sliced `wasm_i8x16_swizzle` Karatsuba (`0` scalar fallback cliff) | `2 KiB` `.rodata` LUT |
| `ocelot_kernels_scalar.cpp` | Baseline C++20 (`0` SIMD, `wasm32`/`i686` 64-bit safe) | Unrolled 2-way scalar Sip24 + bitsliced AES + exact integer stepper | Slice-by-4 carry-less `GF(2^64)` table (`0` UB) | `2 KiB` `.rodata` LUT |

---

## 5. Concrete 4-Repository Cross-Pollination Checklist (Adopt vs. Adapt vs. Reject)

Pinned sibling-repository provenances audited directly at source level (`wirehair` `98d6c23` + `wirehair-v3-pencil` Pass #2c, `serval` `6838207`, `cheetah` `2fd6eab`, `lynx` `626190b`):

| Sibling Repo & Exact Source Path | Transfer Action | Exact Engineering Adaptation Required for `catid/ocelot` |
| :--- | :---: | :--- |
| **`Wirehair V3`** `codec/v3/kernels/wh3_kernels_avx512_gfni.cpp:687` & `wh3_kernels_neon.cpp:381-515, 662` | **ADOPT (Direct)** | Copy 8-lane `2`-`VPCLMULQDQ` `0x1B` multiply, deferred-reduction dot-product (`192 -> 68` CLMULs), and baseline `ARMv8.0-A` **`57`-`vmull_p8` byte-sliced Karatsuba** (`22/32` V-regs, `0` Q-spills, `0` `PMULL64` leaks — huge ARM64 moat over `minisketch` and `bulksketch`!). Verify polynomial/bit-order parity with `minisketch` KATs. |
| **`Wirehair V3`** `codec/v3/wh3_prf.cpp:759, 1388` & `wh3_internal.hpp:188` (`Wh3LayoutPlanner`, `SplitMix64`, Itoh–Tsujii/Montgomery inv) | **ADOPT + EXTEND** | Copy zero-alloc `LayoutPlanner`, `SplitMix64`, and 9-mul Itoh–Tsujii + Montgomery batch `GF(2^64)` inversion. **Crucial Astra catch:** `WH-P`'s SIMD SipHash is specialized for `8 B -> 64b`; extend finalization (`v1 ^= 0xee`, 4 extra SipRounds) for standard `128-bit` output and multi-block `16 B` / `32 B` keys! |
| **`Serval`** `proofs/serval_v2_bounds/` (`Challenge.lean`, `Solution.lean`, `comparator.json`) & `bench/scripts/verify_github_math.py` | **ADOPT (Direct)** | Reuse Palomar-grade Lean 4 dual-file comparator layout and 3-stage live GitHub GFM + real MathJax v3 documentation gate verbatim. |
| **`Serval`** `src/internal/v2_stream/m2_dec.cpp:3715` (Online Horizon State) | **ADAPT** | Adapt incremental online ingestion discipline (`ocelot_decoder_ingest_remote_frame` subtracts already-peeled keys on chunk arrival without restarting peeling from `cell[0]`, eliminating `b5/iroh-riblt`'s $`O(m^2)`$ collapse bug). |
| **`Cheetah`** `src/internal/shard_ec/shard_ec.cpp:329, 2368, 2498, 3422` & `shard_ec.hpp:77` | **ADAPT** | Port `CheckedWorkspaceLayout`, odd-step binary BCH Berlekamp–Massey, closed-form degree $`d \le 4`$ root solvers, and Frobenius trace-splitting remainders from `FastField<16/32>` to `uint64_t` `GF(2^64)` (`0x1B`) for Packet-0 `PinSketch` ($`d \le 32`$; Half-GCD deferred unless `d > 128` standalone mode is requested). |
| **`Lynx`** `tests/audit_isa.py`, `scripts/verify_perf_gates.py`, `src/integrity/lynx_sha256.cpp:1685` (VTC), & `bindings/{rust,go,python}/` | **ADOPT (Direct)** | Copy per-TU ELF/ARM64 ISA + `%zmm`/Q-spill + `.su` stack + dynamic symbol version auditor (`30/30 @@OCELOT_1.0`), 0-disk `VirtualFS` perf-gate self-test harness, zero-mutation 6-step Verify-Then-Commit barrier, and zero-root-manifest Rust/Go/Python binding templates. |
| **`Wirehair V3`** `m4ri_rref` / `(A + \theta B)` Pencil, **`Serval`** `M2-DEC` RREF / `0x11D` `R4`/`T32`, **`Lynx`** Blind `DM + Tarjan SCC`, **`Cheetah`** Full-Domain Chien AFFT, & **`Ribbon` / `Alman`** | **REJECT (Non-Fit)** | **Unknown-Support Non-Linearity Lemma:** In blind set reconciliation, equation incidence $`A_{i,j} = h_i(x_j)`$ depends on the *unknown keys $`x_j`$ themselves*, so an unpeeled 2-core/3-core exposes **no** known matrix to `M4RI`, `M2-DEC`, `Ribbon`, or blind `DM+SCC` (post-BCH sign orientation on *known* roots needs only tiny linear replay). Full-domain `GF(2^64)` Chien AFFT requires **`128 EiB`**; Alman Kronecker LUTs require $`2^{512}`$ thresholds (**Galactic**). |

---

## 6. Pinned 2026 Competitor Shootout (`9` External OSS Repos), 4 Production Profiles & Phase-0 Kill Gates

### 6.1 `bench/competitors.lock` — All `9` Live 2026 Open-Source Competitors + `2` Suite Controls

Every external competitor is pinned by verified **40-hex Git commit SHA** (zero floating branches, zero disk-stdio or JSON-hex handicaps, built with `-O3 -DNDEBUG -march=native` / `RUSTFLAGS="-C target-cpu=native"` / `GOAMD64=v4` into `.gitignored` `bench/build/`):

| Competitor ID | Repository & License | Verified 40-Hex Commit SHA | Algorithm & Modes Benchmarked Fairly |
| :--- | :--- | :--- | :--- |
| `minisketch` | `bitcoin-core/minisketch` (`MIT`, C++11/C99) | `d44dca4e3f64a8db6335e444fdbb6da2d15a028b` | `PCLMUL` `GF(2^32/64)` BCH: **`oracle`** ($`c = d`$ lower-bound ceiling), **`bip330_ext`** ($`c_0 \to 4 c_0`$ 1x extension + fallback), **`doubling`** (audit PRs `#100`/`#101`). |
| **`bulksketch`** | `Bulk-trade/bulksketch` (`MIT`, Rust) | `e17aa97fcedd657e9244c1dd8bbebe53348a03d6` | **`AVX-512 VPCLMULQDQ`** vectorized bucketed `PinSketch` (`16` buckets, direct SIMD BCH rival!). |
| **`xyz_sketch`** | `djwj233/XYZ-Sketch` (`MIT`, C++17) | `0a963d6af435d996aab7d824eb51fb1def7e19e1` | `PCLMUL` spatially coupled characteristic-polynomial peelable cells (`23 B/cell`, known-$`d`$ algebraic-peeling rival!). |
| **`self_sizing`** | `whitewum/self-sizing` (`MIT`, Go/C++) | `8224a813e3253f82c38954f6d3afb51184e9d47f` | NineData production Self-Sizing IBLT (`512`-cell initial count-array $`\hat{d}`$ estimator -> sized 2nd-round IBLT). |
| `riblt_go` | `yangl1996/riblt` (`MIT`, Go `1.26`) | `4afa6bc06cb2237d9ea273a51d97a7e05b3f573b` | Official SIGCOMM '24 Go reference: **both** `streaming` (`Encoder[T]` heap) **and** heap-free fixed-prefix `sketch` (`Sketch[T]`)! |
| `riblet_cpp` | `hoytech/riblet` (`MIT`, C++20) | `bfdb52a4727a8fdfcb59ce2e03d2118e73a329a2` | In-RAM `src/RIBLT.h` (`0` `FILE*` handicap): **both** `fixed-prefix` and `streaming` modes. |
| `negentropy_cpp` | `hoytech/negentropy` (`MIT`, C++17) | `fe0bb8ad4d636776e2e16c4f2369c4eae47f1b34` | Raw binary Protocol V1 (`0x61`, `0` 2x hex inflation): **both** `btree_mem` (pre-indexed, `0` sort charge) and `vector_unsorted` (includes `std::sort`). |
| `riblt_rust` | `samWighton/rateless_iblt` (`MIT`, Rust) | `e71c26b48bbc8eac917e24b63d0c11f5cd076681` | `crates.io` `riblt` `0.1.3` (`progressive-prefix` batched every `32` cells to avoid `iroh-riblt` $`O(m^2)`$ per-cell collapse). |
| `riblt_rust_stream` | `ngerakines/riblt-rs` (`MIT`, Rust) | `d0737aeeac0f705ea0f26ebf7421a8b9f307b7d0` | March 2026 streaming Rust `riblt` `0.1.0` (`streaming` + `checked-sketch`; gate uses `max(riblt_rust, riblt_rust_stream)`!). |
| `fixed_iblt` & `sorted_exchange` | Suite-owned C++20 controls (`BSD-3`) | `in-tree` | 3-partition `SplitMix64` Fixed IBLT (`1.35x..2.0x`) + Full Sorted Set Exchange (`B = K * N_A` large-$`d/N`$ crossover ceiling). |

### 6.2 Four Anchored Production Workload Profiles & Honest Regime Map

All workloads are generated deterministically from ASCII domain `"ocelot-audit-v1"` via `BLAKE3` + `SplitMix64` (`>= 100` fixture seeds for latency/byte percentiles, `>= 21` CPU timing repetitions per cell) and evaluated across `6` axes (`cold_build_ms` `1T`/`8T`/`63T`, `inc_update_ns`, `decode_ms`, exact `wire_bytes` & `bytes_per_diff` charging short-ID collision-confirmation bytes honestly, discrete-event `wan_complete_ms` at `RTT in {1, 20, 100} ms`, and `false_recon_count == 0 / 1,000,000` + `peak_ram_bytes`):

| Profile ID | Production System Anchor | Inventory $`N`$ & Diff $`d`$ Sweep | Key Width & Distribution | Network / Frame / Budget | Honest Competitor Home-Turf Expectation |
| :--- | :--- | :--- | :--- | :--- | :--- |
| **`Profile A` — Bitcoin Erlay (`BIP-330`)** | `bitcoin/bitcoin` `txreconciliation.cpp` | $`N = 210`$ (& `4,096`), $`d \in \{0, 2, 4, 8, 16, 32, 64, 128, 256\}`$ (`16` primary) | `4 B` (`32b`) salted short `wtxid` + `8 B` hybrid, uniform | `100 ms` RTT, `10 Mbps`, `4,096 B` TCP frame, `256 KiB` scratch | Credit `minisketch` / `bulksketch` when $`d \le 20`$ is guaranteed; test if `Ocelot` wins unknown-$`d`$ tail & ARM64 speed. |
| **`Profile B` — Nostr `NIP-77` Relay Sync** | `hoytech/strfry` & `rust-nostr` | $`N = 10^6`$ (`10^4..10^7`), $`d \in \{0, 2, 10, 100, 1000, 10^4, 10^5\}`$ (`1,000` primary) | Native `32 B` event ID (& `8 B` salted + confirm); **4 dists:** `recent_tail`, `10_hist_holes`, `uniform`, `one_sided` | `100 ms` RTT, `10 Mbps`, `60,000 B` binary WS frame, `128 MiB` scratch | Credit `negentropy (btree_mem)` on `recent_tail`; `Ocelot` targets `10_hist_holes`, `uniform`, `vector_unsorted`, and 1-RTT completion. |
| **`Profile C` — P2P Mempool & Gossip** | Ethereum `Geth` / `libp2p` / Solana `Agave` | $`N = 250{,}000`$, $`d \in \{10, 100, 1000, 2000, 10^4, 5\cdot 10^4\}`$ (`2,000` primary) | `32 B` logical -> `8 B` salted (& native `32 B`), `20,000 ops/s` sliding-window churn | `20 ms` RTT, `100 Mbps`, **`1,150 B` QUIC datagram**, **`0% / 1% / 5% / 10%` loss** | Live maintained `1,024`-cell prefix (`0 ms` sync rebuild) + `16 B` `OCLC` loss-tolerant continuation frames vs `riblt`/`minisketch`. |
| **`Profile D` — Local-First CRDT & Edge** | `iroh` / `Automerge` / `Loro` / `DXOS` | $`N = 100{,}000`$, **bimodal unknown-$`d`$** (`20%` `0`, `60%` `2..10`, `10%` `1K`, `8%` `10K`, `2%` `100K`) | Native `32 B` `ChangeHash` / BLAKE3 (& `8 B` salted), 10-writer offline bursts | `100 ms` RTT, `5 Mbps`, `16,384 B` QUIC stream, **`8 MiB` max scratch**, native + `WASM SIMD128` | Tests small-$`d`$ efficiency (`PAIR3` / Packet-0) + zero-cliff `10K–100K` reconnect inside `8 MiB` RAM vs `Automerge` Bloom & `iroh` RBSR. |

### 6.3 Falsifiable Phase-0 Go / Narrow / Kill Decision Rubric (`Evaluated at H6–H8`)

| Gate ID | Falsifiable Threshold on Quiet `Threadripper 9980X` | Automatic Pruning / Kill Action If Missed |
| :--- | :--- | :--- |
| **`G0-SOUND` (Hard Blocker)** | **`0` silent false reconciliations** in `>= 1,000,000` trials (`500K` random + `500K` crafted `riblt#3` $`\mathbb{F}_2`$-kernel, `key=0`, `(+x,-y)` swap, duplicate/overloaded); `0` ASan/UBSan/LSan errors; `100%` 9-TU vector bit-identity; `hot_path_alloc_max == 0`. | **HARD `P0 HOLD`** — block all performance scoring and release work until `0 / 10^6` passes. |
| **`G1-BUILD` (L1D Slab Core)** | `1T` cold build at $`(N = 10^6, d = 1{,}000)`$ **`<= 60 ms`** (`<= 100 ms` hard feasibility cap, `<= 25 ms` stretch) AND **`>= 5.0x`** coded-cell throughput vs faster of `riblt_go` and `max(riblt_rust, riblt_rust_stream)` (`>= 2.5x` vs `riblet_cpp` `fixed-prefix`). | **KILL `Ocelot` release** (publish negative research report) if heap-free L1D slab cannot beat existing C++/Rust fixed-prefix `RIBLT` + extensible `minisketch`. |
| **`G2-PAIR3` (3-Core Degree-2 Cells)** | `PAIR3` reproduces `<= 0.66` mean / `<= 700` p95 cells at $`d = 1{,}000`$ (`0 / 10^6` false commits) AND delivers **`>= 10%` fewer net serialized wire bytes** at matched latency (`<= 16.0 B/diff` @ `8 B` keys) OR **`>= 20%` lower p95 WAN completion** vs `SINGLETON_13B + global S_3`. | **NARROW to `SINGLETON_13B/16B + global S_3`** as primary default if `PAIR3` field/orientation overhead erases its byte win (keeping `PAIR3` experimental or dropping before ABI freeze). |
| **`G3-PKT0` (Packet-0 `256 B` `PinSketch`)** | `d = 32` `AVX-512` decode **`<= 8 us`** (`>= 2.0x` faster than `minisketch`) AND cuts bimodal `Profile D` / `Profile A` p95 WAN latency by **`>= 20%`** or p95 bytes by **`>= 10%`** vs winning `Ocelot` rateless profile (`PAIR3` or `SINGLETON + S_3`) and `minisketch_bip330_ext`. | **NARROW (Drop Packet-0 `PinSketch` from default release path)** — notice `PAIR3` solves $`d = 4`$ in `~3.2` cells (`~67 B` vs `256 B` Packet-0!), so Packet-0 survives **only** if it beats `PAIR3` on bimodal p95! |
| **`G4-PRF` (`AES-128-MMO` vs `SipHash-2-4`)** | `OCELOT_PRF_AES128_MMO` delivers **`>= 10%` end-to-end whole-build speedup** (including VTC!) over portable `SipHash-2-4-128` on `AVX-512`/`ARM64-Crypto`, especially on `32 B` keys (`Profile B/C/D`). | If whole-build gain `< 10%`, ship **single** universal `SipHash-2-4-128` wire profile (`0` dual-PRF complexity!). |

---

## 7. Lean 4 Formal Verification Plan (`proofs/ocelot_bounds/` — `20` Zero-`sorry` Theorems)

Built on `leanprover/lean4:v4.35.0-rc2` + Mathlib with Serval's strict `Challenge.lean` / `Solution.lean` (`comparator.json`, `enable_nanoda: true`, permitted axioms strictly `propext`, `Quot.sound`, `Classical.choice`), `proofs/ocelot_bounds/` separates **deterministic finite-field/integer algebra** from **explicit checksum-separation hypothesis** $`\operatorname{Sep}_H(D, C) := (D - C \ne 0 \implies H(D - C) \ne 0)`$ across **20 advertised public theorems in 6 modules**:

1. **`OcelotBounds/Sampler.lean` (`4` theorems):**
   - `sampler_nonhit_telescopes`: Denominator-cleared induction proving $`\prod_{k=i+1}^{j} (1 - 2/(k+2)) = (i+1)(i+2)/((j+1)(j+2))`$ (and general monotone $`F(i)/F(j)`$ telescoping).
   - `sampler_cell_zero_universal`: Every cursor deterministically hits `cell[0]`, establishing `cell[0].key_xor` $`= S_1`$ and `cell[0].count` $`= \lvert A \rvert - \lvert B \rvert`$.
   - `sampler_isqrt_step_monotone`: Uniqueness and monotonicity of the floor-`sqrt` integer bracket $`W j(j+1) \le N \lt W(j+1)(j+2)`$ with $`i + 1 \le j`$.
   - `sampler_step_no_overflow`: Exact 64/128-bit range bounds $`M = (2^{32}-1)2^{32} \lt 2^{64}`$, $`N \lt W M \implies Q = \lfloor N/W \rfloor \lt M \lt 2^{64}`$, and $`j \le 2^{32} - 2`$ (`0xFFFFFFFFu` reserved strictly for exhaustion).
2. **`OcelotBounds/Gf64Poly0x1B.lean` (`4` theorems):**
   - `irreducible_x64_x4_x3_x_1`: Machine-checked irreducibility of $`T^{64} + T^4 + T^3 + T + 1 \in \mathbb{F}_2[T]`$.
   - `gf64_0x1b_clmul_reduction_exact`: Exact polynomial equivalence of the `2`-`VPCLMULQDQ` `(1+T)(1+T^3)` + 4-bit top-nibble reduction with $`(a \cdot b) \bmod (T^{64} + T^4 + T^3 + T + 1)`$.
   - `gf64_0x1b_trace_eq_bit63_xor_bit61`: Proves $`\mathrm{Tr}_{\mathbb{F}_{2^{64}}/\mathbb{F}_2}(h) = h_{63} \oplus h_{61}`$ (`0xA000000000000000`).
   - `gf64_0x1b_artin_schreier_right_inverse`: Certifies $`(H_{\mathrm{AS}} h)^2 \oplus (H_{\mathrm{AS}} h) = h`$ for every $`h \in \ker(\mathrm{Tr})`$ and kernel $`\{0, 1\}`$.
3. **`OcelotBounds/Peeling.lean` (`4` theorems):**
   - `sketch_difference_cancel`: Exact cancellation of $`A \cap B`$ across XOR, signed integer count, modular `tag_sum`, $`s_3`$, and $`\mathbb{Z}/2^{128}\mathbb{Z}`$ $`G_{\mathrm{vtc}}`$.
   - `peel_singleton_preserves_residual`: Removing a verified singleton $`(x, \epsilon(x))`$ preserves the exact signed sketch invariant on $`\Delta \setminus \{x\}`$.
   - `peel_pair_preserves_residual`: Removing a verified degree-2 pair $`\{(x, \epsilon_x), (y, \epsilon_y)\}`$ ($`x \ne y`$) preserves the exact signed sketch invariant on $`\Delta \setminus \{x, y\}`$ and strictly decreases $`\lvert \Delta \rvert`$ by `2`.
   - `zero_residual_complete`: Empty true residual yields all-zero cells/syndromes/VTC; conversely all-zero observed state implies $`C = D`$ under $`\operatorname{Sep}_H(D, C)`$.
4. **`OcelotBounds/BchPairCell.lean` (`4` theorems):**
   - `bch_cubic_identity_and_nonzero_sum`: For $`a \ne b \in \mathbb{F}_{2^{64}}`$ (including $`a = 0`$ or $`b = 0`$), $`s_1 = a \oplus b \ne 0`$ and $`s_3 \oplus s_1^3 = s_1 a b`$.
   - `bch_artin_schreier_unique_pair`: $`\{a, b\} = \{s_1 u, s_1(u \oplus 1)\}`$ are the unique roots of $`z^2 \oplus s_1 z \oplus (s_3 \oplus s_1^3)s_1^{-1} = 0`$ iff $`\mathrm{Tr}(1 \oplus s_3 s_1^{-3}) = 0`$.
   - `additive_checksum_breaks_swap_symmetry`: Over $`\mathbb{Z}/2^{32}\mathbb{Z}`$, whenever $`2(t_a - t_b) \not\equiv 0 \pmod{2^{32}}`$, $`t_a - t_b \not\equiv t_b - t_a`$, uniquely orienting `(+a, -b)` vs `(-a, +b)` when `count == 0`.
   - `multi_limb_whitened_linear_recovery`: Bijectivity of 1-round Feistel lane-0 whitening and exact linear recovery $`x_\ell = (M_\ell \oplus \tilde{y}_0 \Delta_\ell) s_1^{-1}`$ for `128/256`-bit keys.
5. **`OcelotBounds/PinSketch.lean` (`3` theorems):**
   - `pinsketch_odd_sum_cancel_and_even_square`: $`S_{2k-1}(A) \oplus S_{2k-1}(B) = S_{2k-1}(A \bigtriangleup B)`$ and $`S_{2k}(\Delta) = S_k(\Delta)^2`$.
   - `pinsketch_bch_key_equation`: Truncated Newton/BCH formal derivative identity $`\Lambda'(X) \equiv \Lambda(X)\sum_{j=1}^{2t} S_j X^{j-1} \pmod{X^{2t}}`$.
   - `pinsketch_zero_key_and_cell0_crosscheck`: Explicit resolution of `key == 0` (whose positive power sums vanish!) via `cell[0]` signed count & `key_xor` cross-check.
6. **`OcelotBounds/Summary.lean` (`1` end-to-end composition theorem):**
   - `decoder_commit_exact_or_collision`: Any transcript accepted by `Ocelot`'s VTC commit barrier satisfies $`C = D \;\lor\; (D - C \ne 0 \land H(D - C) = 0)`$.

---

## 8. Executable Hour-by-Hour 24-Hour Parallel Swarm Plan (`H0–H24`)

### 8.1 Non-Overlapping 9-Role Swarm Roster (Approved Models Only, Isolated Git Worktrees on `ripper`)

Every tracked path has **one exclusive writer** (Role `I` is strictly read-only; Role `E` alone owns `bench/`, `results/`, and `scripts/verify_perf_gates.py` per `AGENTS.md` §3 Rule 4):

| Role ID & Swarm Handle | Assigned Model | Exclusive Writable Paths (`0` Shared-File Collisions!) | Primary Deliverable |
| :--- | :--- | :--- | :--- |
| **`A` (`@ocelot-core`)** | `gemini-4-carbon-high` | `AGENTS.md`, `CMakeLists.txt`, `cmake/ocelot.map`, `include/ocelot.h`, `include/ocelot/ocelot.h`, `src/ocelot_internal.hpp`, `src/ocelot_dispatch.cpp`, `src/ocelot_api.cpp`, `src/ocelot_wire.cpp`, `examples/reconcile_demo.c` | Spec Anchor, `30`-export C99 ABI, `48B`/`16B` framing, `13B`/`21B` pack/unpack, runtime ISA dispatch, worktree integration |
| **`B` (`@ocelot-fuzz-isa`)** | `gemini-4-neon-xhigh` | `src/ocelot_sampler.hpp`, `src/kernels/ocelot_kernels_scalar.cpp`, `tests/*` (`audit_isa.py`, `test_c99_abi.c`, `test_sampler_determinism.cpp`, `test_gf64_and_pair_kat.cpp`, `test_adversarial_fuzz.cpp`, `tests/golden/`) | Scalar oracle, exact integer samplers, `10^6`-trial random + `riblt#3` fuzz suite, ASan/UBSan/LSan, `audit_isa.py` |
| **`C` (`@ocelot-algebra`)** | `gemini-4-carbon-high` | `src/ocelot_gf64.hpp`, `src/ocelot_peel_decoder.cpp`, `src/ocelot_pinsketch.cpp` | `GF(2^64)` `0x1B` + `H_AS` (`512 B`) + Montgomery batch inv, resumable singleton & `PAIR3` peeler, `Z/2^128Z` VTC, Packet-0 `PinSketch` |
| **`D` (`@ocelot-simd`)** | `gemini-4-neon-xhigh` | `src/ocelot_slab_builder.cpp`, `src/kernels/ocelot_kernels_{ssse3,avx2,avx2_gfni,avx512,avx512_gfni,neon_v80,neon_pmull,wasm_simd128}.cpp` | L1D `512`-cell radix-slab builder, live `add`/`remove`, `63T` lock-free reducer, all 8 accelerated SIMD TUs (`0` spills/leaks) |
| **`E` (`@ocelot-qa-bench`)** | `gemini-4-neon-xhigh` | `bench/*` (`competitors.lock`, `datasets/`, `adapters/`, `ocelot_bench.cpp`, `scripts/plot_benchmarks.py`, `scripts/verify_github_math.py`), `scripts/verify_perf_gates.py`, `results/*`, `docs/charts/*` | 9-competitor native adapters, `VirtualFS` perf-gate ratchet, exclusive quiet `9980X` sweeps on `work`, 4 200-DPI PNG charts |
| **`F` (`@ocelot-lean`)** | `gemini-4-carbon-high` | `proofs/ocelot_bounds/*` (`Sampler.lean`, `Gf64Poly0x1B.lean`, `Peeling.lean`, `BchPairCell.lean`, `PinSketch.lean`, `Summary.lean`, `comparator.json`) | All `20` zero-`sorry` Lean 4 theorems, `lake build`, `lake comparator`, `#print axioms` audit |
| **`G` (`@ocelot-bindings`)** | `gemini-4-carbon-high` | `bindings/rust/*`, `bindings/go/*`, `bindings/python/*` (`0` root manifests!) | `ocelot-sys` + `Send+Sync` Rust, race/cgocheck2 Go `cgo`, zero-copy Python `memoryview` + cross-binding smoke matrix |
| **`H` (`@ocelot-docs`)** | `gemini-4-carbon-high` | `README.md`, `BENCHMARKS.md`, `math.md`, `math_details.md`, `code_math.md`, `docs/math/01..04.md` | Crisp newcomer `README.md`, honest regime guide, `< 18 KiB` `math.md`, `< 22 KiB` split chapters, full bibliography |
| **`I` (`Astra-6.3` + `Carbon`)** | `gpt-6.3-astra` + `gemini-4-carbon-high` | **Strictly read-only (`0` writable repo paths)** | Dual independent Pillar-0 `#613` code, math, security & README/chart sign-offs (`H6–H8`, `H18–H20`, `H22–H24`) |

### 8.2 Critical-Path Dependency Flow (`H0 -> H24`)

```mermaid
flowchart LR
    H0["H0-H2: Freeze ocelot.h (30 exports), Spec Anchor & 9 Competitor Pins"] --> H2["H2-H6: Scalar Oracle, PAIR3 + L1D Slab + AVX-512/NEON Prototypes on ripper"]
    H2 --> H6{"H6-H8: Quiet 9980X Phase-0 Ablation (E1-E6) & Go / Narrow / Kill Freeze"}
    H6 -->|Freeze Winning Wire Profiles| H8["H8-H12: All 9 Kernel TUs + 1M Adversarial Fuzz + audit_isa.py Lock on ripper"]
    H8 --> H12["H12-H16: Full Quiet 9980X 9-Competitor Shootout + 20 Lean 4 Proofs + Rust/Go/Py Bindings"]
    H12 --> H16["H16-H20: Release Candidate + Dual Astra-6.3 & Carbon Pillar-0 #613 Audits (0 P0/P1)"]
    H16 --> H20["H20-H24: Final 9980X CSVs, 4 PNG Charts, Docs 0/0/0 Gate, Push & Live SHA HTML Check"]
```

### 8.3 Hour-by-Hour Execution Schedule & Hard Exit Gates

| Hours | `ripper` Parallel Engineering Lane (`-j16` cap, `0` `work` CPU) | `work` Quiet `9980X` Lane (`WORK_BENCH.lock`) | Hard Milestone Exit Gate |
| :---: | :--- | :--- | :--- |
| **`H0–H2`** | **A** lands `AGENTS.md` §3, `CMakeLists.txt` (`3.22+`), `include/ocelot.h` (`30` exports, C99 `sizeof`/`offsetof` static check), `cmake/ocelot.map`. **B** lands `test_c99_abi.c` & `SplitMix64` + integer sampler skeleton. **E** pins & fetches all `9` OSS competitors (`competitors.lock`) and builds deterministic `gen_workload.cpp` (`"ocelot-audit-v1"`). **F** scaffolds `proofs/ocelot_bounds/` (`v4.35.0-rc2`). | `100%` idle (`0` CPU). | **`G-H2` (Contract Freeze):** `test_c99_abi.c` compiles `-std=c99 -Wall -Wextra -Wpedantic -Werror` on GCC-13 & Clang-20 (`x86-64`, `i686`, `aarch64`, `wasm32`); all `9` competitor repos checked out at exact 40-hex SHAs. |
| **`H2–H6`** | **B** completes scalar oracle (`SipHash-2-4-128`, `AES-128-MMO`, `isqrt` & `1.5 KiB` `clz64` Q24 samplers) + golden vectors. **C** lands `ocelot_gf64.hpp` (`0x1B`, `H_AS` `512 B`, Montgomery batch inv), resumable `SINGLETON` + `PAIR3` peeler (`Z/2^128Z` `G_vtc`), and Packet-0 `PinSketch` (`d <= 32`). **D** lands L1D `512`-cell radix-slab builder + `avx512_gfni` & `avx2` TUs. **E** builds all `9` native competitor binaries & `verify_perf_gates.py` (`VirtualFS` `--selftest-only`). **F** proves `Sampler.lean` (`4`) & `Gf64Poly0x1B.lean` (`4`). | `100%` idle (`0` CPU). | **`G-H6` (Ablation Ready):** Scalar, `AVX2`, and `AVX-512+GFNI+VAES` pass `100,000` differential trials (`0` mismatches, `hot_path_alloc_max == 0`); all `9` competitor runners pass ground-truth directional round-trip checks on `ripper`. |
| **`H6–H8`** | **D** & **F** continue `neon_v80` (`57`-`vmull_p8`), `neon_pmull`, `ssse3`, `wasm_simd128` TUs and `Peeling.lean` + `BchPairCell.lean` on `ripper`. **G** scaffolds `bindings/{rust,go,python}/` (`0` root manifests). | **Acquire `WORK_BENCH.lock`:** Run quiet pinned `9980X` Phase-0 Ablation (`E1–E6`: `SINGLETON_13B/16B` vs `PAIR3_21B/24B`, $`\beta`$ sweep, `AES-128-MMO` vs `SipHash-2-4-128`, Packet-0 `PinSketch`, vs `minisketch`, `bulksketch`, `xyz_sketch`, `riblt_go`, `riblet_cpp`); release lock. | **`G-H8` (Phase-0 Go / Narrow / Kill & Wire Freeze):** Apply §6.3 gates `G1–G4` strictly to `9980X` CSVs. Prune any component (`PAIR3`, `Packet-0`, or dual-PRF) that misses its threshold; **freeze `OCELOT_1.0` wire bytes & golden SHA-256 corpus**. |
| **`H8–H12`** | **D** finishes all `9` kernel TUs (`0` `%zmm`/Q-spills, `.su <= 12,288 B`, `63T` lock-free reducer, live `add`/`remove`). **B** runs **`>= 1,000,000`-trial** (`500K` random + `500K` crafted `riblt#3` $`\mathbb{F}_2`$-kernel, `key=0`, `(+x,-y)` swap, malformed/truncated frames) fuzz under Clang-20 `ASan+UBSan+LSan` & cross-compiled `aarch64` / `wasm32` checks + `tests/audit_isa.py`. **F** proves `PinSketch.lean` (`3`) & `Summary.lean` (`1`). **G** implements Rust/Go/Python bindings against frozen wire/ABI. | `100%` idle (`0` CPU). | **`G-H12` (Hard Correctness & 7-ISA Lock):** **`0 / 1,000,000` silent mismatches**; `0` sanitizer errors; `100%` 9-TU golden-vector parity; `audit_isa.py --hooks-off --require-shared --check-linked-elfs --arm64-obj` `EXIT 0` (`30/30 @@OCELOT_1.0`, `0` baseline `+crypto` leaks). |
| **`H12–H16`** | **F** runs clean `lake build` + `lake comparator` + `#print axioms` (`20/20` zero-`sorry` theorems). **G** runs `cargo clippy -D warnings` + `cargo test`, `go generate && go test -race` + `GOEXPERIMENT=cgocheck2`, and `pytest -W error` + cross-language golden-frame interop matrix (`C99 <-> Rust <-> Go <-> Python`). **H** drafts `README.md`, `BENCHMARKS.md`, `math.md` (`< 18 KiB`), `math_details.md`, `code_math.md`, `docs/math/01..04.md` (`< 22 KiB`). | **Acquire `WORK_BENCH.lock` (`H12.5–H14.5`):** Execute full quiet pinned `9980X` 6-axis benchmark matrix (`Profiles A..D`, `1T`/`8T`/`63T`, all `6` x86 forced ISAs + all `9` OSS competitors + `2` controls, provenance-manifested `results/*.csv`); release lock. | **`G-H16` (Evidence Complete):** `verify_perf_gates.py --selftest-only` & `--strict-coverage --release-mode --check-source .` `EXIT 0`; `20/20` Lean 4 theorems `EXIT 0`; `3/3` bindings `EXIT 0` (`0` root manifests). |
| **`H16–H20`** | **E** generates all 4 200-DPI PNG charts via `python3 -B -W error::UserWarning bench/scripts/plot_benchmarks.py` (`--require-manifest`). **H** plugs verified `9980X` CSV metrics into `README.md` & `BENCHMARKS.md` and runs 3-stage `verify_github_math.py` on `ripper`. **I (`Astra-6.3` + `Carbon`)** conducts independent Pillar-0 `#613` audits across **Code + Security**, **Math + Lean 4**, and **README + Charts**; owners `A..H` close 100% of `P0`/`P1`/`P2` findings. | `100%` idle (`0` CPU; brief `WORK_BENCH.lock` re-sweep *only* if a `P0`/`P1` fix touches compiled native code). | **`G-H20` (Dual `Astra-6.3` + `Carbon` `SHIP`):** Six affirmative `SHIP` verdicts (`Astra` & `Carbon` $`\times`$ Code, Math, Docs) with **`0` open `P0`/`P1` findings** on the exact candidate SHA. |
| **`H20–H24`** | **E** & **H** visually inspect all 4 final PNG charts (`docs/charts/ocelot_{wire_efficiency,cpu_speed,wan_completion,regime_map}.png`) via multimodal `read_file` (`0` overlap/clipping) and run final 3-stage `verify_github_math.py` across all `.md` files (`local_errs=0, gfm_errs=0, mathjax_tex_errs=0`). **A** runs final clean checkout CTest + `audit_isa.py`, pushes `origin/main` + annotated tag `OCELOT_1.0`, and **I** fetches `https://github.com/catid/ocelot/blob/<sha>/README.md` (and math pages) to verify live rendered HTML. | **Acquire `WORK_BENCH.lock` (`H20–H21` if needed):** Final quiet `9980X` certification against `results/main-pinned.csv` (`verify_perf_gates.py` `EXIT 0`); release lock. | **`G-H24` (`OCELOT_1.0` Released):** All pre-push gates `EXIT 0`, `verify_github_math.py` `0/0/0`, live GitHub SHA HTML shows **`0` `<pre lang="math">` blocks and `0` unrendered math tokens**. |

---

## 9. README Newcomer Blueprint, Four Uncluttered Charts & Mandatory Credits

- **Newcomer-First `README.md` Flow (`0` internal sprint/wave jargon):**
  1. *3-Sentence Plain-English Opener* (explaining set reconciliation without assuming BCH/IBLT jargon) + *4-Row Honest Workload Picker* (explicitly crediting `bitcoin-core/minisketch` & `BulkSketch` for fixed tiny-$`d`$ `32/64b` sketches, `hoytech/negentropy` for pre-indexed sorted B-trees with recent-tail appends, and `zstd`/raw transfer when $`d / N \gt d_{\max}/N`$, while positioning `Ocelot` for unknown/heavy-tailed/scattered $`d`$ over unordered sets and 1-RTT WAN budgets).
  2. *Head-to-Head Competitor Summary Table (`9980X`, strictly from verified `results/*.csv`)* + **4 Clean 200-DPI PNG Charts** (`docs/charts/`):
     - `ocelot_wan_completion.png`: End-to-End WAN Sync Time (`20 ms` & `100 ms` RTT) across `Profiles A..D` vs `minisketch_ext`, `bulksketch`, `negentropy`, `riblt_go`, `riblet_cpp`, `riblt_rust_stream`.
     - `ocelot_cpu_speed.png`: Cold `1,000,000`-Item Build (`1T` & `8T`) and Incremental Live Update / Decode Speed.
     - `ocelot_wire_efficiency.png`: Serialized Bytes per Difference vs Unknown $`d \in [1, 10^5]`$ against the `1.00x` Information-Theoretical Bound (`8 B` & `32 B` keys).
     - `ocelot_regime_map.png`: Honest Operating-Zone Dominance Map & Multi-ISA Scaling (`Scalar` $`\to`$ `AVX-512+GFNI+VAES` / `ARM64 PMULL` / `WASM SIMD128`).
  3. *Copy-Paste C99 / C++20 Quick Start* (extracted and compiled `-Wall -Wextra -Wpedantic -Werror` in CI!) + *Language Bindings Table* (`bindings/{rust,go,python}/`).
  4. *Primary Credits & Prior Art:* Yang, Gilad & Alizadeh (*ACM SIGCOMM '24*, `yangl1996/riblt`), Minsky, Trachtenberg & Zippel (*IEEE TIT '03*, `CPISync`), Dodis, Ostrovsky, Reyzin & Smith (*SIAM J. Comput. '08*, `PinSketch`), Eppstein, Goodrich, Uyeda & Varghese (*ACM SIGCOMM '11*, `IBLT`), Naumenko, Maxwell, Wuille, Fedorova & Beschastnikh (*ACM CCS '19*, `BIP-330 Erlay` / `bitcoin-core/minisketch`), Meyer (*`arXiv:2212.13567`*, `RBSR`) & Hoyte (`hoytech/negentropy`, `hoytech/riblet`, `strfry`), Xu et al. (*`arXiv:2609.14442`*, `XYZ-Sketch`), Wu et al. (*`arXiv:2608.26537`*, `Self-Sizing IBLT`), Klausen, Pagh & Walzer (*`arXiv:2609.17487`*, *Implicit Purity*), `Bulk-trade/bulksketch`, `samWighton/rateless_iblt`, `ngerakines/riblt-rs`, and Aumasson & Bernstein (`SipHash-2-4`).
