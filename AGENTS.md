# Agent Instructions (`catid/ocelot`)

## 1. Documentation, Benchmarks & Math Update Policy

### When to Update Docs
Update `README.md`, `BENCHMARKS.md`, `docs/charts/*.png`, `math.md`, `math_details.md`, `code_math.md`, and `docs/math/*.md` **together** before landing any milestone or performance/algorithm wave on `main`:
- **Benchmark refreshes:** Re-run idle pinned-core `9980X` benchmarks (`results/*.jsonl`, `results/*.csv`), regenerate charts via `python3 -B -W error::UserWarning bench/scripts/plot_ocelot_benchmarks.py --input results/ocelot_shootout_9980x.jsonl --out-dir docs/charts && python3 -B -W error::UserWarning bench/scripts/plot_sync_benchmarks.py results/ocelot_sync_9980x.jsonl --out-png docs/charts/ocelot_sync_rateless.png`, **visually inspect** updated PNGs for label overlap or clipping, and update `README.md` + `BENCHMARKS.md` strictly from verified JSONL/CSVs.
- **Algorithm / proof changes:** Update `math.md` (short ~5-minute overview, keep `< 18 KiB`), `math_details.md` (chapter index), `code_math.md` (wire format & kernel table), and the relevant split chapter under `docs/math/` (keep each chapter `< 22 KiB`). Keep Lean theorem counts synchronized with `proofs/ocelot_bounds/README.md`.
- **README tone:** Keep `README.md` crisp and product-facing. Never leak internal workflow jargon (`"Wave 2"`, `"Cycle 1"`, `"Phase 3"`, internal ticket IDs) into `README.md`.

### README Editorial Standard (Chris's Policy)
- **95% of visitors only read `README.md`:** Keep it welcoming, fun, educational, and immediately clear to an engineer discovering the project for the first time, showcasing the full breadth of what the library does and *why* the core idea works.
- **Short paragraphs & clean tables:** Use 2–3 sentence paragraphs, generous whitespace, compact scannable tables, and a working Quick Start — never walls of text, number-blasts, or nested parentheticals (move exhaustive benchmarks and API knobs to `BENCHMARKS.md` / `docs/USAGE.md` / `math.md`).
- **Zero math-decorator `$` tokens in `README.md` and `docs/USAGE.md`:** Never use LaTeX math delimiters or `math` code blocks in `README.md` or `docs/USAGE.md`; use plain Unicode and inline code (`k`, `K`, `→`, `GF(2⁶⁴)`, `2⁻¹²⁶`, `A △ B`, `O(N·d)`) so GitHub Mobile, editors, package registries, and terminals render cleanly (reserve MathJax for `math.md`, `docs/math/*.md`, and `BENCHMARKS.md`).
- **Zero internal workflow jargon:** Never leak internal wave/phase/cycle labels, ticket IDs, or invariant tags (`Wave 4`, `Phase 3`, `Cycle 1`, `INV-*`) into `README.md` or `docs/USAGE.md`.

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
- After code edits, run `ctest --test-dir build --output-on-failure` and `python3 -B scripts/audit_isa.py --hooks-off --require-shared --check-linked-elfs`. Require zero baseline SIMD leaks, hot-path allocations and root Rust/Go/Python manifests. Keep `-fno-exceptions -fno-rtti -fno-lto` and PGO off by default (`OCELOT_ENABLE_PGO=OFF`).
- The [export map](cmake/ocelot.map) defines **80 C99 exports**. The 78 `OCELOT_2.0` symbols covered by the spec below are joined by two `OCELOT_2.1` commitment functions, `ocelot_stream_encoder_commitment` and `ocelot_kv_encoder_commitment`.

## 3. Spec Fidelity, Performance Non-Regression & Release Gates

### Repo Spec Anchor (Compaction-Proof — Edit Only on Explicit User Instruction)
- **Core invariants** — BSD-3-Clause C++20 integer-only set, KV-map/multiset, and page reconciliation behind a unified 78-symbol OCELOT_2.0 C99 ABI. Preserve the existing ocelot_stream_* Q24*Q15 Beta and exact HARMONIC samplers, SplitMix64, SipHash-2-4-128, AES-128-MMO, 512-cell radix slabs, GF(2^64) PAIR3, Artin-Schreier, odd checksums, NextIndex purity, modular VTC and Packet-0 PinSketch. Implement ocelot_sync_* as one-way rateless OCSY 1.0 with Gold G12, optional G24, GF(2^48) 0x2D, two depth-15 Haar trees, BCH3 transactional peeling, 128 groups, three 1024-slot tables per group, nine depth-10 global trees, eighteen depth-8 local trees, eleven GF(256) 0x11B completion rows, optional mod-4 orientation and DualVtc128 verification. Implement ocelot_kv_* (OCKV 2.0) with Rank-1 GF(2^64) 0x1B and Mersenne F_{2^61-1} Cauchy-Schwarz singleton purity, inline 0..512 B (64 B default) value XOR recovery, automatic 128-bit digest OVERSIZE peeling, and DualVtc128 verification, plus ocelot_page_* (OCPG/OCPD 2.0) 4/8/16 KiB 64-sub-block PATCH_1RTT (12-bit tags + GF(256) 0x11D Cauchy rescue) and ONEWAY_0RTT (2t-row GF(256) 0x11D Berlekamp-Massey + zero-stall heavy-split peeling).
- **Banned regressions** — Zero floating-point wire decisions, binary-heap bulk construction, XOR-only global verification, weak default wire PRFs, hot-path heap or VM allocations, speculative caller-output mutation, hot-loop vector spills, baseline ISA leaks, unconfigured GFNI, gf2p8affineinvqb, exceptions, RTTI, LTO and root binding-package manifests. Preserve all stream source, ABI, wire and performance gates.
- **Primary floors** — Zero silent false reconciliations across at least 2,000,000 randomized and crafted adversarial synchronization sessions, zero cross-ISA golden-vector mismatches, 9980X stream 1T cold build <= 60 ms at N=1,000,000 and d=1,000 with the existing 100 ms feasibility cap, 25 ms stretch target and >=5x matched RIBLT throughput, stream PAIR3 <=16.0 B/diff at d>=1,000, synchronization bounded decode working memory <16 MiB through d=100,000 and eight workers under the documented memory contract, and exactly 78 @@OCELOT_2.0 C99 exports.

### Mandatory Anti-Regression Rules (No Exceptions)
1. Run `python3 -B scripts/verify_perf_gates.py --check-source .` to check the protected spec above, banned symbols, dead kernel-table slots and production callers for documented algorithms and fast paths.
2. Before pushing, require exit code 0 from `python3 -B scripts/verify_perf_gates.py --results-jsonl results/ocelot_shootout_9980x.jsonl` on the idle, pinned-core 9980X shootout and from `verify_github_math.py` (`local_errs=0, gfm_errs=0, mathjax_tex_errs=0`). After pushing, verify the live GitHub HTML at that SHA for zero `<pre lang="math">` blocks and zero unrendered math tokens.
3. **No Zero-Payload Pivots or Extreme-Scale Bleed:** Never replace a working engine or freeze a wire format from `0`-payload symbolic simulations; win a real-payload shootout at core operating points first.
4. **Separation of Powers & Self-Activating Pillar 0 Review:** Engine authors may run — never loosen floors or delete grid rows in — `bench/*` or `scripts/verify_perf_gates.py`. Every review (`Astra` / `Carbon` / `#613`) must enforce Pillar 0 first; any unapproved spec drift or red cell is an automatic `P0 HOLD`.
5. **Hard Stop-and-Ask on Tradeoffs:** Secondary goals must never regress primary `1T`/`MT` throughput or wire efficiency below pinned floors. If unavoidable, STOP unpushed and ask the user with the exact before/after table.
