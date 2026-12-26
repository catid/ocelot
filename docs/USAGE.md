# Ocelot Integration & Usage Guide

This guide covers engine selection, caller-owned zero-allocation C99 workspaces, receiver storage modes, multi-threading, and transport session authentication for `libocelot` (`OCELOT_2.0` / `OCELOT_2.1`, `80` C99 exports).

For Rust, Go, Python, and WebAssembly SIMD128 APIs, see **[bindings/README.md](../bindings/README.md)**. For wire formats and kernel internals, see **[code_math.md](../code_math.md)**.

---

## 1. Choosing an Engine and Receiver Storage Mode

### `ocelot_stream_*` vs. `ocelot_sync_*`

- **`ocelot_stream_*` (Coded-Cell Peeling):** Best when CPU time, microsecond decode latency, or live incremental set mutations (`add_key` / `remove_key`) dominate. Supports `4`, `8`, `16`, and `32`-byte keys, optional `640 B` opening `PinSketch` Packet-0 anchor frames (resolving up to `32` differences in one packet), `20 B` session-tagged continuation headers, and 32-slot burst-loss interleaving (`ocelot_stream_burst_interleave32_frame` / `ocelot_stream_schedule_tx_frame`).
- **`ocelot_sync_*` (Two-Plane Haar `BCH(3)` + `M4RI`):** Best when wire bandwidth dominates on strictly unidirectional or multicast streams. Supports `8`, `16`, and `32`-byte keys, configurable frame MTU (`96–8,192 B`, default `1,408 B`), heterogeneous peer `max_diff` ceilings on multicast streams, and `< 16 MiB` combined decoder + `8`-thread scratch memory up to `d = 100,000`.

### Workload & Schedule Routing Guide

| Workload Regime | Recommended Engine & Configuration | Why It Wins |
| :--- | :--- | :--- |
| **`d <= 36`** (`4 B` / `8 B` keys, `0.5 RTT`) | `ocelot_stream_*` + `OCELOT_STREAM_FLAG_PINSKETCH_D32` + `OCELOT_SCHED_AUTO` | In tracked receiver mode (`max_keys > 0`), resolves `d <= 32` in one `640 B` anchor packet (`20.0 B/diff` at `d = 32`, or `19.5 B/diff` with `624 B` `OCELOT_COUNT_PACKED8_TAG24`, vs. `44.0 B/diff` for a single `1,408 B` `OCSY` frame) and closes `d = 20..36` via stateful post-peel `PinSketch-32` (`>= 600 B` continuation frames; stateless `max_keys == 0` bounds single-packet orientation to `n_c0 <= 16`, `n_free <= 8` and requests continuation cells on overflow). |
| **`36 < d <= 100,000`** (`8, 16, 32 B` keys, one-way batch `0.5 RTT`) | `ocelot_sync_*` (`OCSY 1.0`) | `~8.8–9.9 B/diff` (`8 B` keys) and `~33–35 B/diff` (`32 B` keys) across `d >= 1,000` (`14.1 B/diff` for one `1,408 B` frame at `d = 100`, with `mtu_bytes` tunable down to `96 B`) at `~20 ns/key` batch ingestion inside `< 16 MiB` decoder engine + `8T` scratch RAM (in borrowed/stateless modes, excluding optional owned local-index storage). |
| **Live mutable sets** (`add_key` / `remove_key` / `merge_partial`), `4 B` keys, or unordered/lossy UDP (`unknown` or `d < 3,000`) | `ocelot_stream_*` + `OCELOT_SCHED_AUTO` (`Beta = 1.50`, default) | Universal default across unknown and small `d`: avoids early degree-2 peeling stalls with sub-millisecond incremental decode. |
| **Large streaming gaps** (`known / estimated d >= 3,000`, or `d > 100,000`) | `ocelot_stream_*` + `OCELOT_SCHED_BETA_120` (`Beta = 1.20`) | Lowers asymptotic coded-cell wire overhead (`~12.9 B/diff` vs. `~14.4 B/diff` on `8 B` keys at `d >= 3,000`). Keep `OCELOT_SCHED_AUTO` whenever `d <= 1,000` or `d` is unknown so finite-sample variance never stalls early peeling. |

### Receiver Orientation & Local Key Storage (`ocelot_sync_*`)

Once Ocelot recovers the unsigned symmetric difference `A △ B`, the receiver splits keys into `remote_only` (`A \ B`) and `local_only` (`B \ A`) using one of three storage configurations:

| Orientation + Storage | Extra Key-Index RAM | When to Use |
| :--- | :--- | :--- |
| `OCELOT_ORIENT_MEMBER_INDEX` + `OCELOT_STORAGE_SORTED_VIEW` | **`0 B`** | Your storage engine (SSTable, B-tree snapshot, `mmap` file) already exposes an immutable slice of keys sorted in strictly ascending unsigned bytewise (`memcmp`) order via `ocelot_sync_decoder_set_sorted_local`. |
| `OCELOT_ORIENT_MEMBER_INDEX` + `OCELOT_STORAGE_OWNED_INDEX` | Pre-sized open-addressed table | Local keys arrive in arbitrary order in memory (`ocelot_sync_decoder_ingest_local_batch`). Uses a SipHash-1-3 index with automatic multi-shard parallel insertion on multi-thread pools. |
| `OCELOT_ORIENT_MOD4` + `OCELOT_STORAGE_NONE` | **`0 B`** | Stateless streaming: local keys stream off disk or network once and are not retained in RAM. Adds a compact 1-bit `mod 4` orientation column on the wire. |

> [!IMPORTANT]
> When using `OCELOT_STORAGE_SORTED_VIEW`, `ocelot_sync_decoder_set_sorted_local` validates strictly ascending unsigned bytewise (`memcmp`) key order once at bind time. The caller must keep that memory slice alive and unmodified until `ocelot_sync_decoder_reset` or `ocelot_sync_decoder_destroy`.

---

## 2. C99 Quick Start — One-Way Rateless Sync (`<ocelot.h>`)

`libocelot` links zero heap allocation symbols (`malloc`/`free`/`new`/`delete`). Size `64`-byte-aligned workspaces once via `ocelot_sync_plan`, initialize handles in place with `*_init`, and reuse the same buffers across sessions with `*_reset`:

```c
#include <ocelot.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static void *align64(void *p) { return (void *)(((uintptr_t)p + 63u) & ~(uintptr_t)63u); }

int main(void) {
  uint64_t a[105], b[104];
  uint8_t frame[1408];
  size_t flen = 0u, sent = 0u, i;
  void *er = NULL, *dr = NULL;
  ocelot_sync_config_t cfg = {
      .key_bytes = 8u,
      .orientation = OCELOT_ORIENT_MOD4,
      .storage = OCELOT_STORAGE_NONE,
      .flags = OCELOT_SYNC_FLAG_PUBLIC_SESSION, /* pass 32 B exporter_32 on untrusted links */
      .mtu_bytes = sizeof(frame),
      .max_diff = 64u,
      .session_id = {1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16},
  };
  ocelot_sync_plan_t plan;
  ocelot_sync_encoder_t *enc = NULL;
  ocelot_sync_decoder_t *dec = NULL;
  ocelot_progress_t prog = {OCELOT_PROGRESS_NEED_INPUT, 0u, 0u};
  ocelot_diff_view_t view;
  int rc = 1;

  for (i = 0u; i < 100u; ++i) a[i] = b[i] = UINT64_C(0x1000000000000000) + (uint64_t)i * 1315423911ULL;
  for (i = 0u; i < 5u; ++i) a[100u + i] = UINT64_C(0xAAAA000000000001) + (uint64_t)i;
  for (i = 0u; i < 4u; ++i) b[100u + i] = UINT64_C(0xBBBB000000000001) + (uint64_t)i;

  if (ocelot_sync_plan(&cfg, 1u, &plan) != OCELOT_OK) goto done;
  er = malloc(plan.encoder_workspace_bytes + 64u);
  dr = malloc(plan.decoder_workspace_bytes + 64u);
  if (!er || !dr ||
      ocelot_sync_encoder_init(&cfg, align64(er), plan.encoder_workspace_bytes, NULL, &enc) != OCELOT_OK ||
      ocelot_sync_decoder_init(&cfg, align64(dr), plan.decoder_workspace_bytes, NULL, &dec) != OCELOT_OK ||
      ocelot_sync_encoder_ingest_batch(enc, a, 105u) != OCELOT_OK ||
      ocelot_sync_decoder_ingest_local_batch(dec, b, 104u) != OCELOT_OK) goto done;

  while (prog.kind != OCELOT_PROGRESS_VERIFIED) {
    if (ocelot_sync_encoder_emit_frame(enc, frame, sizeof(frame), &flen) != OCELOT_OK ||
        ocelot_sync_decoder_ingest_frame(dec, frame, flen) != OCELOT_OK ||
        ocelot_sync_decoder_poll(dec, &prog) != OCELOT_OK) goto done;
    sent += flen;
  }
  if (ocelot_sync_decoder_diff_view(dec, &view) == OCELOT_OK &&
      view.remote_only.count == 5u && view.local_only.count == 4u) {
    printf("Reconciled |A\\B|=%lu |B\\A|=%lu in %lu wire B\n",
           (unsigned long)view.remote_only.count,
           (unsigned long)view.local_only.count, (unsigned long)sent);
    rc = 0;
  }
done:
  free(dr);
  free(er);
  return rc;
}
```

---

## 3. C99 Quick Start — Coded-Cell Streaming & 1-Packet `PinSketch` (`ocelot_stream_*`)

When sets differ by at most `32` items in tracked receiver mode (`max_keys > 0`) and `OCELOT_STREAM_FLAG_PINSKETCH_D32` is enabled, Packet 0 (`OCELOT_STREAM_PACKET0_CELLS`) resolves the entire difference in a single `640 B` anchor frame (stateless `max_keys == 0` receivers resolve bounded single-packet gaps directly and request continuation cells on larger orientation subspaces); larger differences continue seamlessly by streaming additional coded cells:

```c
#include <ocelot.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static void *align64(void *p) { return (void *)(((uintptr_t)p + 63u) & ~(uintptr_t)63u); }

int main(void) {
  uint64_t a[105], b[104], only_a[16], only_b[16];
  size_t flen = 0u, na = 0u, nb = 0u, i;
  void *er = NULL, *dr = NULL;
  uint8_t *frame = NULL;
  ocelot_stream_config_t cfg = {
      .key_bytes = 8u,
      .flags = OCELOT_STREAM_FLAG_PINSKETCH_D32,
      .max_keys = 256u,
      .max_cells = 128u,
      .max_diff = 64u,
      .session_id = {0x11u},
  };
  ocelot_stream_plan_t plan;
  ocelot_stream_encoder_t *enc = NULL;
  ocelot_stream_decoder_t *dec = NULL;
  ocelot_progress_t prog = {OCELOT_PROGRESS_NEED_INPUT, 0u, 0u};
  int rc = 1;

  for (i = 0u; i < 100u; ++i) a[i] = b[i] = UINT64_C(0x1000000000000000) + (uint64_t)i * 1315423911ULL;
  for (i = 0u; i < 5u; ++i) a[100u + i] = UINT64_C(0xAAAA000000000001) + (uint64_t)i;
  for (i = 0u; i < 4u; ++i) b[100u + i] = UINT64_C(0xBBBB000000000001) + (uint64_t)i;

  if (ocelot_stream_plan(&cfg, 1u, &plan) != OCELOT_OK) return 1;
  er = malloc(plan.encoder_workspace_bytes + 64u);
  dr = malloc(plan.decoder_workspace_bytes + 64u);
  frame = (uint8_t *)malloc(plan.packet0_frame_bytes);
  if (!er || !dr || !frame ||
      ocelot_stream_encoder_init(&cfg, align64(er), plan.encoder_workspace_bytes, NULL, &enc) != OCELOT_OK ||
      ocelot_stream_decoder_init(&cfg, align64(dr), plan.decoder_workspace_bytes, NULL, &dec) != OCELOT_OK ||
      ocelot_stream_encoder_ingest_batch(enc, a, 105u) != OCELOT_OK ||
      ocelot_stream_decoder_ingest_local_batch(dec, b, 104u) != OCELOT_OK) goto done;

  if (ocelot_stream_encoder_emit_cells(enc, 0u, OCELOT_STREAM_PACKET0_CELLS,
                                       frame, plan.packet0_frame_bytes, &flen) != OCELOT_OK ||
      ocelot_stream_decoder_ingest_frame(dec, frame, flen) != OCELOT_OK ||
      ocelot_stream_decoder_poll(dec, UINT32_MAX, 0u, &prog) != OCELOT_OK ||
      prog.kind != OCELOT_PROGRESS_VERIFIED ||
      ocelot_stream_decoder_extract_diff(dec, only_a, 16u, only_b, 16u, &na, &nb) != OCELOT_OK) goto done;

  if (na == 5u && nb == 4u) {
    printf("Packet-0 reconciled |A\\B|=%lu |B\\A|=%lu in %lu wire B\n",
           (unsigned long)na, (unsigned long)nb, (unsigned long)flen);
    rc = 0;
  }
done:
  free(frame);
  free(dr);
  free(er);
  return rc;
}
```

Set `max_cells = 0` on `ocelot_stream_config_t` when you want schedule-aware automatic cell-table sizing (`OCELOT_STREAM_AUTO_MAX_CELLS(max_diff, schedule)`) without hand-tuning `max_cells`. To bind an out-of-band `32`-byte dataset commitment on the sender and verify it on the receiver before `OCELOT_PROGRESS_VERIFIED`, call `ocelot_stream_encoder_commitment(enc, commit32)` (set `OCELOT_STREAM_FLAG_COMMITMENT` on stateless `max_keys == 0` encoders) and pass `commit32` as `cfg.remote_commitment_32` on the decoder.

See also [`examples/reconcile_demo.c`](../examples/reconcile_demo.c) and [`examples/sync_rateless_demo.c`](../examples/sync_rateless_demo.c) for complete runnable demos built by CMake.

---

## 4. Workspaces, Multi-Threading & Output Atomicity

- **Caller-Owned `64`-Byte-Aligned Arenas:** Pass `max_threads` (`1..64`) to `ocelot_stream_plan` or `ocelot_sync_plan` to compute `encoder_workspace_bytes`, `decoder_workspace_bytes`, and total multi-thread `encoder_scratch_bytes` / `decoder_scratch_bytes`. For `ocelot_kv_plan` and `ocelot_page_plan`, `mt_worker_scratch_bytes` reports the per-extra-worker slice, so `exec->scratch_bytes` must be at least `(num_threads - 1) * plan.mt_worker_scratch_bytes`. If you prefer custom heap callbacks over in-place arenas, pass an `ocelot_allocator_t` to `*_create` / `*_destroy`.
- **Bring-Your-Own Worker Pool (`ocelot_exec_t`):** Pass an optional `ocelot_exec_t` (`num_threads`, `thread_fn`, `pool_ctx`, `scratch`, and `scratch_bytes`) to `*_init` / `*_reset` to parallelize batch key ingestion, retained-key `reset` re-accumulation, SipHash index construction, sketch finalization, and `M4RI` linear solves with zero steady-state allocations. In C++20, Rust, Go, and Python, pre-built `ThreadPool` / `MtScratch` wrappers handle worker synchronization automatically.
- **Output Preservation Guarantees:** On any error return — or before reconciliation reaches `OCELOT_PROGRESS_VERIFIED` — `*_diff_view()` and `*_extract_diff()` leave caller output views, destination buffers, and count variables untouched. `*_poll()` zeroes `ocelot_progress_t` counts when returning `OCELOT_OK` in `NEED_INPUT` / `MORE_WORK` states and leaves `ocelot_progress_t` untouched on error returns.

---

## 5. Transport Authentication & Framing Contracts

- **Algebraic Verifiers vs. Cryptographic MACs:** `VTC-128` and `DualVtc128` are algebraic consistency verifiers designed to prevent false commits under random noise or premature truncation — they are not cryptographic MACs against an adversary who knows the active session keys.
- **Authenticated Channel Binding (`exporter_32`):** On untrusted networks, run Ocelot over an authenticated encrypted transport (TLS 1.3, QUIC, Noise, or WireGuard), supply a fresh non-zero `16`-byte `session_id`, and bind a `32`-byte RFC 8446 / RFC 5705 transport exporter secret via `exporter_32`. `ocelot_sync_*` derives session keys via HKDF-SHA-256 (`PRK = HKDF-Extract(session_id, exporter_32)`, with a `max_diff`-independent 9-byte `info` transcript so multicast receivers with different `max_diff` caps share one stream) and rejects `exporter_32 == NULL` unless `OCELOT_SYNC_FLAG_PUBLIC_SESSION` is explicitly set.
- **Public Sessions & Per-Engine Session Binding Contracts:** `ocelot_sync_*`, `ocelot_kv_*`, and `ocelot_page_*` all require a non-zero `16`-byte `session_id` and fail closed with `OCELOT_INVALID_INPUT` when `exporter_32 == NULL` unless the matching `OCELOT_{SYNC,KV,PAGE}_FLAG_PUBLIC_SESSION` bit is explicitly set. `ocelot_stream_*` accepts `exporter_32 == NULL` (keying PRFs from `session_id`) and permits `session_id = {0}` for backward `OCL1` wire compatibility, though production links should always supply a fresh non-zero `16`-byte `session_id` and `32`-byte `exporter_32`. Public-session flags are intended strictly for trusted local links, benchmarks, or protocols where adversarial key-collision precomputation is out of scope; always validate recovered items at the application layer.
- **Transport Delivery:** `ocelot_sync_*` expects ordered, contiguous-prefix frame delivery (`frame_seq = 0, 1, 2, ...`, such as QUIC streams, TCP, or sequence-checked datagrams). `ocelot_stream_*` tolerates arbitrary packet reordering, benign duplicate datagrams, and packet loss via `cell_start` framing and 32-slot burst interleaving.

---

## 6. Mobile, Edge ARM64 & WebAssembly

- **iOS / macOS (`Package.swift` & XCFramework):** Add the repository directly via Swift Package Manager (`Package.swift`, `include/module.modulemap`, `cmake/ocelot.exports`, zero custom build flags required) or build a multi-arch XCFramework with `./scripts/build_ios_xcframework.sh` (`cmake/ios.toolchain.cmake`).
- **Android (16 KiB Pages) & Raspberry Pi / Edge ARM64:** Build Android ABIs with `./scripts/build_android.sh` (`-DOCELOT_ANDROID_16K_PAGES=ON`, API `< 28` `arc4random_buf` fallback). On Linux/Apple/Android ARM64, Ocelot automatically dispatches between baseline `ARMv8.0-A` bitsliced NEON (Raspberry Pi 3/4), `FEAT_PMULL` + `FEAT_AES` (Raspberry Pi 5 / Apple Silicon), and `ARMv8.2-A` `FEAT_SHA3` (`eor3`) subtiers with zero cross-tier instruction leaks.
- **WebAssembly SIMD128 (`bindings/wasm/`):** Build freestanding single-file reactor modules (`ocelot_simd128.wasm` + `ocelot_scalar.wasm`, exporting the `80`-symbol `OCELOT_2.0` / `OCELOT_2.1` ABI with `--stack-first` stack guard and a single WebCrypto-compatible `random_get` import) via `./scripts/build_wasm.sh`, and consume them with the zero-copy ESM/TypeScript SDK in [`bindings/wasm/ocelot.mjs`](../bindings/wasm/ocelot.mjs) and [`bindings/wasm/ocelot.d.ts`](../bindings/wasm/ocelot.d.ts).

---

## 7. Key-Value Maps, Multisets (`ocelot_kv_*`) & Database Page Sync (`ocelot_page_*`)

- **Key-Value Map & Multiset Reconciliation (`ocelot_kv_*`, `20` C99 exports):**
  - **`OCELOT_KV_MODE_MAP`:** Reconciles primary-key stores (`4`, `8`, `16`, or `32 B` keys) with `OCELOT_KV_VALUE_FIXED` or `OCELOT_KV_VALUE_VARLEN` payloads (`value_slot_bytes` in `0..512`, defaulting to `64 B` in `VARLEN`). Identical `(k, v)` records cancel to zero wire cost; inline `INSERT` and `MUTATE` values (`<= value_slot_bytes`) recover directly in `0.5 RTT`, while values larger than `value_slot_bytes` peel cleanly via verified `128`-bit digests (`OCELOT_KV_OP_INSERT_OVERSIZE` / `OCELOT_KV_OP_MUTATE_OVERSIZE`) without stalling smaller inline mutations.
  - **`OCELOT_KV_MODE_MULTISET`:** Reconciles bags with arbitrary signed `int32` multiplicities (`multiplicities[]` in `[INT32_MIN + 1, INT32_MAX]`) over Mersenne `F_(2⁶¹-1)`, recovering exact `delta_multiplicity = mu_A(k) - mu_B(k)` (`OCELOT_KV_OP_MULTISET_DELTA`), including even multiplicity deltas such as `±2` (failing closed with `OCELOT_CAPACITY` if `delta_multiplicity` exceeds `[INT32_MIN + 1, INT32_MAX]`).
  - **Out-of-Band `32 B` Dataset Commitments & Wire Framing:** Call `ocelot_kv_encoder_commitment(enc, commit32)` (enable `OCELOT_KV_FLAG_COMMITMENT` on stateless `max_records == 0` encoders; stateful `max_records > 0` encoders track commitments automatically) and supply `commit32` via `cfg.remote_commitment_32` on the decoder. Note that `sizeof(ocelot_kv_wire_header_t) == 52` in C memory due to `reserved_u16` alignment padding, whereas serialized `OCKV` anchor wire headers are `OCELOT_KV_WIRE_HEADER_BYTES` (`48 B`) and `OCKC` continuation headers are `OCELOT_KV_WIRE_CONT_HEADER_BYTES` (`20 B`); encoder and decoder must agree on `key_bytes`, `mode`, `value_kind`, `prf`, `value_slot_bytes`, and `OCELOT_KV_FLAG_PINSKETCH_D32`.
- **SQLite & B-Tree Page Delta-Sync (`ocelot_page_*`, `9` C99 exports):**
  - Partitions `4,096 B`, `8,192 B`, or `16,384 B` pages into `64` equal sub-blocks (`64 B`, `128 B`, or `256 B`) while keeping `libocelot` 100% zero-dependency freestanding C99/C++20. Primary and replica must match on `page_bytes`, `mode`, `subpage_correct_t`, `prf`, and `OCELOT_PAGE_FLAG_DIGEST_ONLY`.
  - **`OCELOT_PAGE_MODE_PATCH_1RTT` (default `1.0 RTT`):** Replica emits an `OCPG` `12`-bit sub-block tag sketch (`140 B` cells, or compact `44 B` page-digest-only cells when `OCELOT_PAGE_FLAG_DIGEST_ONLY` is set) via `ocelot_page_sync_emit_sketch`; Primary peels changed page numbers (`ocelot_page_sync_build_patch`) and emits an authenticated `OCPD` delta patch carrying only mismatched sub-blocks plus `2 * subpage_correct_t` primitive `GF(256)` (`0x11D`) Cauchy rescue rows to heal rare `12`-bit tag collisions; Replica applies and verifies `128`-bit target page digests via `ocelot_page_sync_apply`.
  - **`OCELOT_PAGE_MODE_ONEWAY_0RTT` (`0.5 RTT`):** Primary pushes inline `2 * subpage_correct_t` (`subpage_correct_t` in `{1, 2, 4, 8}`, default `4`) `GF(256)` (`0x11D`) sub-page Cauchy syndromes in `OCPG` cells. Sparse edits (`<= t` dirty sub-blocks) heal immediately in `0.5 RTT`, while heavy full-page rewrites (`> t` dirty sub-blocks) still peel cleanly out of the coded sketch with zero cascade stall and report in `result.needs_full_fetch`.

### C99 Example — Key-Value Map Sync with `32 B` Commitment (`ocelot_kv_*`)

```c
#include <ocelot.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void *align64(void *p) { return (void *)(((uintptr_t)p + 63u) & ~(uintptr_t)63u); }

int main(void) {
  const uint64_t a_keys[3] = {1001ULL, 1002ULL, 1003ULL};
  const uint8_t a_vals[] = "same""v2-mut""new-row";
  const uint32_t a_offs[3] = {0u, 4u, 10u}, a_lens[3] = {4u, 6u, 7u};
  const uint64_t b_keys[3] = {1001ULL, 1002ULL, 1004ULL};
  const uint8_t b_vals[] = "same""v1-old"" gone";
  const uint32_t b_offs[3] = {0u, 4u, 10u}, b_lens[3] = {4u, 6u, 5u};
  uint8_t commit32[32], *frame = NULL;
  void *er = NULL, *dr = NULL;
  size_t cap = 0u, flen = 0u;
  ocelot_kv_config_t enc_cfg = {
      .key_bytes = 8u,
      .mode = OCELOT_KV_MODE_MAP,
      .value_kind = OCELOT_KV_VALUE_VARLEN,
      .value_slot_bytes = 32u,
      .flags = OCELOT_KV_FLAG_PUBLIC_SESSION, /* pass exporter_32 on untrusted links */
      .max_records = 32u,
      .max_diff = 16u,
      .session_id = {0x21u, 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u, 11u, 12u, 13u, 14u, 15u},
  };
  ocelot_kv_config_t dec_cfg = enc_cfg;
  ocelot_kv_plan_t plan;
  ocelot_kv_encoder_t *enc = NULL;
  ocelot_kv_decoder_t *dec = NULL;
  ocelot_kv_batch_t ba = {.keys = a_keys, .values = a_vals, .value_offsets = a_offs, .value_lengths = a_lens, .count = 3u};
  ocelot_kv_batch_t bb = {.keys = b_keys, .values = b_vals, .value_offsets = b_offs, .value_lengths = b_lens, .count = 3u};
  ocelot_progress_t prog = {OCELOT_PROGRESS_NEED_INPUT, 0u, 0u};
  ocelot_kv_diff_view_t view;
  int rc = 1;

  if (ocelot_kv_plan(&enc_cfg, 1u, &plan) != OCELOT_OK ||
      ocelot_kv_frame_bytes(&plan, 0u, 0u, plan.resolved_max_cells, &cap) != OCELOT_OK) return 1;
  er = malloc(plan.encoder_arena_bytes + 64u);
  dr = malloc(plan.decoder_arena_bytes + 64u);
  frame = (uint8_t *)malloc(cap);
  if (!er || !dr || !frame ||
      ocelot_kv_encoder_init(&enc_cfg, align64(er), plan.encoder_arena_bytes, NULL, &enc) != OCELOT_OK ||
      ocelot_kv_encoder_ingest_batch(enc, &ba) != OCELOT_OK ||
      ocelot_kv_encoder_commitment(enc, commit32) != OCELOT_OK ||
      ocelot_kv_encoder_emit_cells(enc, 0u, plan.resolved_max_cells, frame, cap, &flen) != OCELOT_OK) goto done;

  dec_cfg.remote_commitment_32 = commit32;
  if (ocelot_kv_decoder_init(&dec_cfg, align64(dr), plan.decoder_arena_bytes, NULL, &dec) != OCELOT_OK ||
      ocelot_kv_decoder_ingest_local_batch(dec, &bb) != OCELOT_OK ||
      ocelot_kv_decoder_ingest_frame(dec, frame, flen) != OCELOT_OK ||
      ocelot_kv_decoder_poll(dec, UINT32_MAX, &prog) != OCELOT_OK ||
      prog.kind != OCELOT_PROGRESS_VERIFIED ||
      ocelot_kv_decoder_diff_view(dec, &view) != OCELOT_OK) goto done;

  if (view.count == 3u) {
    printf("KV reconciled %lu record diffs (INSERT+MUTATE+DELETE) in %lu wire B\n",
           (unsigned long)view.count, (unsigned long)flen);
    rc = 0;
  }
done:
  free(frame);
  free(dr);
  free(er);
  return rc;
}
```

### C99 Example — `4 KiB` Sub-Page Delta-Sync (`ocelot_page_*`, `PATCH_1RTT`)

```c
#include <ocelot.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static void *align64(void *p) { return (void *)(((uintptr_t)p + 63u) & ~(uintptr_t)63u); }

typedef struct {
  const uint8_t *pages;
  uint32_t count;
} page_store_t;

static ocelot_status_t lookup_page(void *ctx, uint32_t page_no, const void **out_page) {
  const page_store_t *s = (const page_store_t *)ctx;
  if (page_no >= s->count) {
    *out_page = NULL;
    return OCELOT_MISSING_KEY;
  }
  *out_page = s->pages + (size_t)page_no * 4096u;
  return OCELOT_OK;
}

int main(void) {
  const uint32_t page_nos[2] = {0u, 1u};
  uint8_t *prim_pages = (uint8_t *)malloc(2u * 4096u);
  uint8_t *rep_pages = (uint8_t *)malloc(2u * 4096u);
  uint8_t *sketch = NULL, *patch = NULL;
  void *pr = NULL, *rr = NULL;
  size_t sk_cap = 0u, sk_len = 0u, patch_len = 0u, i;
  ocelot_page_config_t cfg = {
      .page_bytes = 4096u,
      .mode = OCELOT_PAGE_MODE_PATCH_1RTT,
      .subpage_correct_t = 1u,
      .flags = OCELOT_PAGE_FLAG_PUBLIC_SESSION, /* pass exporter_32 on untrusted links */
      .max_pages = 8u,
      .max_dirty_pages = 4u,
      .session_id = {0x31u, 1u, 2u, 3u, 4u, 5u, 6u, 7u, 8u, 9u, 10u, 11u, 12u, 13u, 14u, 15u},
  };
  ocelot_page_plan_t plan;
  ocelot_page_sync_t *prim = NULL, *rep = NULL;
  ocelot_page_result_t res;
  page_store_t prim_store, rep_store;
  int rc = 1;

  if (!prim_pages || !rep_pages) goto done;
  for (i = 0u; i < 2u * 4096u; ++i) prim_pages[i] = rep_pages[i] = (uint8_t)((i * 29u + 7u) & 0xFFu);
  memset(prim_pages + 4096u + 256u, 0xA5, 64u); /* mutate one 64 B sub-block on page 1 */
  prim_store.pages = prim_pages;
  prim_store.count = 2u;
  rep_store.pages = rep_pages;
  rep_store.count = 2u;

  if (ocelot_page_plan(&cfg, 1u, &plan) != OCELOT_OK) goto done;
  sk_cap = 48u + (size_t)plan.resolved_max_cells * plan.sketch_cell_bytes;
  pr = malloc(plan.workspace_bytes + 64u);
  rr = malloc(plan.workspace_bytes + 64u);
  sketch = (uint8_t *)malloc(sk_cap);
  patch = (uint8_t *)malloc(plan.max_patch_bytes);
  if (!pr || !rr || !sketch || !patch ||
      ocelot_page_sync_init(&cfg, align64(pr), plan.workspace_bytes, NULL, &prim) != OCELOT_OK ||
      ocelot_page_sync_init(&cfg, align64(rr), plan.workspace_bytes, NULL, &rep) != OCELOT_OK ||
      ocelot_page_sync_ingest_pages(prim, page_nos, prim_pages, 4096u, NULL, NULL, 2u) != OCELOT_OK ||
      ocelot_page_sync_ingest_pages(rep, page_nos, rep_pages, 4096u, NULL, NULL, 2u) != OCELOT_OK ||
      ocelot_page_sync_emit_sketch(rep, 0u, plan.resolved_max_cells, sketch, sk_cap, &sk_len) != OCELOT_OK ||
      ocelot_page_sync_build_patch(prim, sketch, &sk_len, 1u, lookup_page, &prim_store,
                                   patch, plan.max_patch_bytes, &patch_len) != OCELOT_OK ||
      ocelot_page_sync_apply(rep, patch, patch_len, lookup_page, &rep_store, &res) != OCELOT_OK) goto done;

  if (res.healed_count == 1u &&
      memcmp(res.healed_pages + res.actions[0].healed_offset, prim_pages + 4096u, 4096u) == 0) {
    printf("Page 1 healed identically in %lu patch B (vs 4096 B page)\n", (unsigned long)patch_len);
    rc = 0;
  }
done:
  free(patch);
  free(sketch);
  free(rr);
  free(pr);
  free(rep_pages);
  free(prim_pages);
  return rc;
}
```
