# Agent Instructions (`catid/ocelot`)

## 1. Documentation, Benchmarks & Math Update Policy

### When to Update Docs
Update `README.md`, `BENCHMARKS.md`, `docs/charts/*.png`, `math.md`, `math_details.md`, `code_math.md`, and `docs/math/*.md` **together** before landing any milestone or performance/algorithm wave on `main`:
- **Benchmark refreshes:** Re-run idle pinned-core `9980X` benchmarks (`results/*.jsonl`, `results/*.csv`), regenerate charts via `python3 -B -W error::UserWarning bench/scripts/plot_benchmarks.py`, **visually inspect** updated PNGs for label overlap or clipping, and update `README.md` + `BENCHMARKS.md` strictly from verified JSONL/CSVs.
- **Algorithm / proof changes:** Update `math.md` (short ~5-minute overview, keep `< 18 KiB`), `math_details.md` (chapter index), `code_math.md` (wire format & kernel table), and the relevant split chapter under `docs/math/` (keep each chapter `< 22 KiB`). Keep Lean theorem counts synchronized with `proofs/ocelot_bounds/README.md`.
- **README tone:** Keep `README.md` crisp and product-facing. Never leak internal workflow jargon (`"Wave 2"`, `"Cycle 1"`, `"Phase 3"`, internal ticket IDs) into `README.md`.

### Mandatory GitHub GFM + MathJax v3 Formatting Rules
GitHub runs `cmark-gfm` **before** MathJax. Follow these rules on **every** `.md` file in this repo:
1. **Inline math MUST use GitHub's backtick-protected syntax `` $`...`$ ``** (never plain `$...$`).
2. **Never place a single italic `*` directly touching `` $` `` or `` `$ ``.**
3. **Display math MUST use flush-left (column-0) fenced ` ```math ` blocks** (never raw `$$ ... $$`, and never indent ` ```math ` inside a list item).
4. **Never put raw `<` or `>` inside `` $`...`$ `` inline math — ALWAYS use `\lt` and `\gt`!**
5. **Strict MathJax v3 TeX hygiene:** Never use `\[...\]` or `\(...\)`, never put `\textbackslash` inside `\text{...}`, always escape bitwise AND as `\mathbin{\&}`, stick strictly to GitHub's supported MathJax v3 packages (never `physics`), and avoid raw `|` inside GFM table math (use `\mid`, `\lvert`/`\rvert`).

### Mandatory Verification Gate Before Every Push (No Exceptions)
Before committing or pushing **any** `.md` edit, run:
```bash
python3 -B bench/scripts/verify_github_math.py README.md BENCHMARKS.md math.md math_details.md code_math.md docs/math
```
Require `exit == 0` with `local_errs=0, gfm_errs=0, mathjax_tex_errs=0`.

## 2. Build, ISA Isolation & Push Hygiene
- **Non-interactive shell commands:** Always pass `-f` / `-rf` for `cp`/`mv`/`rm` and `-o BatchMode=yes` for `ssh`/`scp`.
- **Strict ISA & ABI audit:** After code edits, run `ctest --test-dir build --output-on-failure` and `python3 -B scripts/audit_isa.py --hooks-off --require-shared --check-linked-elfs` (`0` baseline SIMD leaks, `-fno-exceptions -fno-rtti -fno-lto`, `59` C99 ABI exports (`31` `@@OCELOT_1.0` + `28` `@@OCELOT_2.0`), `0` hot-path allocations, `0` root Rust/Go/Python manifests). Keep PGO OFF by default (`OCELOT_ENABLE_PGO=OFF`).

## 3. Spec Fidelity, Performance Non-Regression & Release Gates

### Repo Spec Anchor (Compaction-Proof — Edit Only on Explicit User Instruction)
- **Core Invariants:** BSD-3-Clause C++20 hybrid rateless set reconciliation behind a frozen `31`-symbol `OCELOT_1.0` C99 ABI plus an additive `28`-symbol `OCELOT_2.0` (`OC20`/`OR20`) C99 ABI (`59` total exports in `include/ocelot.h`), reconciling unordered `4 B`, `8 B`, `16 B`, and `32 B` key sets with unknown difference `d`: pure-integer monotonic Q24*Q15 clz64 skip sampler (Beta150/120/162) + exact integer telescoping skip sampler (HARMONIC) + `SplitMix64` inner stepping, `SipHash-2-4-128` (`PRF 0`) & 10-round FIPS-197 sequential-chained `AES-128-MMO` (`PRF 1`), heap-free `512`-cell L1D radix-slab builder (`1T` & lock-free `MT`), `GF(2^64)` (`0x1B`) degree-2 3-core / `+8 B` `S_3` Artin-Schreier recovery (`H_AS`), odd-forced modular per-cell checksums + `NextIndex` self-membership purity, `Z/2^128Z` wrapping-addition Verify-Then-Commit (`G_vtc`), and Packet-0 `PinSketch` (`d <= 32`), plus `OCELOT_2.0` 1-RTT & zero-oracle 2-flight `SLPB-8` (`8 B` keys, `1 <= m <= 32` `< 2 KiB` SR-IRS + `33 <= m <= 255` Cantor-LCH Pruned Transposed Additive FFT with `+72 B` Factored Frobenius bridge, `GF(4)` Subspace-MUSIC heavy-nullspace scan, `GF(2^48)` `0x2D` cubic BM/Forney + `PinSketch-24`), `T3_INDEXED46`, `T5A_CYCLIC32`, and `T5C_LOOKUP32`, across 7 ISA families (9 TUs incl. baseline `ARMv8.0-A` NEON, runtime-gated `ARM64_PMULL`, and `WASM_SIMD128`).
- **Banned Regressions:** Zero floating-point wire decisions, zero binary-heap bulk construction, zero `F_2`-XOR-only global checksums, zero weak non-cryptographic default wire PRFs, zero hot-path heap/VM allocations after arena init, zero speculative caller-output mutation on unverified decode, zero `%zmm` or ARM64 Q-register spills in hot loops, zero SVE/Crypto-PMULL64/AESE/SHA3 leaks in baseline `ARMv8.0-A` NEON TUs, zero GFNI leaks in non-GFNI TUs or `gf2p8affineinvqb` anywhere, zero root Rust/Go/Python package manifests outside `bindings/{rust,go,python}/`, zero exceptions/RTTI/LTO.
- **Primary Floors:** `0` silent false reconciliations across `>= 1,000,000` randomized & crafted adversarial trials; `0` cross-ISA golden-vector mismatches; `9980X` `1T` cold build `<= 60 ms` (`<= 100 ms` hard feasibility cap, `<= 25 ms` stretch) at `N = 1,000,000, d = 1,000` (`>= 5x` matched Go/Rust `RIBLT` cell throughput); serialized wire cost `<= 22.5 B/diff` (`SINGLETON`) / `<= 16.0 B/diff` (`PAIR3`) at `d >= 1,000` (`8 B` keys); exact `31`-symbol `@@OCELOT_1.0` + `28`-symbol `@@OCELOT_2.0` (`59` total) C99 ABI (`scripts/audit_isa.py --hooks-off --require-shared --check-linked-elfs` `exit == 0`).

### Mandatory Anti-Regression Rules (No Exceptions)
1. **Machine-Checked Spec Anchor:** Keep the `Repo Spec Anchor` above synchronized in `AGENTS.md` and mechanically enforced via `scripts/verify_perf_gates.py --check-source` (`0` banned symbols, `0` dead kernel-table slots, `>= 1` non-test production caller for every documented algorithm or fastpath).
2. **Fail-Closed Pre-Push Gates (`exit != 0` Blocks Push) + Post-Push SHA Check:** Require `scripts/verify_perf_gates.py` `exit == 0` on idle pinned-core `9980X` CSVs and `verify_github_math.py` `exit == 0` (`local_errs=0, gfm_errs=0, mathjax_tex_errs=0`) before push, then verify live GitHub SHA-pinned HTML post-push (`0` `<pre lang="math">` blocks and `0` unrendered math tokens).
3. **No Zero-Payload Pivots or Extreme-Scale Bleed:** Never replace a working engine or freeze a wire format from `0`-payload symbolic simulations; win a real-payload shootout at core operating points first.
4. **Separation of Powers & Self-Activating Pillar 0 Review:** Engine authors may run — never loosen floors or delete grid rows in — `bench/*` or `scripts/verify_perf_gates.py`. Every review (`Astra` / `Carbon` / `#613`) must enforce Pillar 0 first; any unapproved spec drift or red cell is an automatic `P0 HOLD`.
5. **Hard Stop-and-Ask on Tradeoffs:** Secondary goals must never regress primary `1T`/`MT` throughput or wire efficiency below pinned floors. If unavoidable, STOP unpushed and ask the user with the exact before/after table.
