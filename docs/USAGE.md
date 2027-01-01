# Using Ocelot

Suppose A has keys `1, 2, 5` and B has `1, 3`. To make B match A, **add 2 and 5, then remove 3**. Ocelot calls these lists `remote_only` and `local_only`.

[Build](#how-do-i-link-it) · [Sessions](#what-must-the-peers-agree-on) · [Sync](#how-do-i-send-a-snapshot-in-one-direction) · [Stream](#how-do-i-send-numbered-cells) · [KV](#how-do-i-reconcile-a-map) · [Pages](#how-do-i-patch-database-pages) · [Memory](#how-much-memory-do-i-need) · [Errors](#what-should-i-do-if-a-call-fails)

## Which API should I start with?

| API | When to choose it |
| --- | --- |
| `ocelot_sync_*` | Snapshots of 8-, 16- or 32-byte keys. A sends frames in order. Each receiver stops when its result verifies. |
| `ocelot_stream_*` | Live set updates or reordered datagrams. A can resend named cell ranges. Keys can be 4, 8, 16 or 32 bytes. |
| `ocelot_kv_*` | Values under stable keys. B needs its local records for mutations. Larger variable values need a fetch. |
| `ocelot_kv_*` in multiset mode | Signed counts, including repeated keys. B gets one signed change per differing key. |
| `ocelot_page_*` | Pages of 4, 8 or 16 KiB. Choose a request and patch, or one-way frames with a separate fetch path. |

For a small set difference on four- or eight-byte keys, try a stream with PinSketch and a local key index. For a large snapshot, [compare the measured sizes and times](../BENCHMARKS.md). When the sets barely overlap, sending a direct list can cost less.

### What does a difference limit count?

Size the input and the result separately. If each side has a million keys and 500 are unique to each, the set difference is **1,000**.

| API | Input and result capacities |
| --- | --- |
| Sync | `max_keys` bounds the input when nonzero. An owned index requires it. Set `max_diff` from 1 to 100,000, rounded up to `plan.canonical_max_diff`. |
| Stream | `max_keys` limits retained keys, with 0 to skip retention. `max_diff` counts both sides together. Zero permits only equality. |
| KV | `max_records` limits retained records, with 0 for no index. `max_diff` bounds the number of distinct changed keys, up to 1,000,000. Zero uses the smaller of the resolved cell count and 1,000,000. |
| Page | `max_pages` bounds the snapshot and defaults to `max_dirty_pages` when zero. Set `max_dirty_pages` from 1 to 262,144. Check the [workspace size](#how-much-memory-do-i-need) before allocating. |

For KV, each changed key uses **one** slot in `max_diff` and produces one entry in `diff.count`. The verified progress counters describe the direction of the change.

| Change needed at B to match A | `remote_count` increases by | `local_count` increases by |
| --- | ---: | ---: |
| Insert or positive multiset delta | 1 | 0 |
| Delete or negative multiset delta | 0 | 1 |
| Mutation, including an oversize mutation | 1 | 1 |

Count a multiset key once regardless of the magnitude of its net change. A zero net change contributes nothing.

A successful plan sizes the workspace. It cannot predict how many cells a particular pair of snapshots will need.

<details>
<summary>When might a full list use fewer bytes?</summary>

[`ocelot_stream_estimated_wire_crossover`](../src/core/ocelot_api.cpp) estimates the gap at which the default stream cells alone would cost as much as sending A's keys. It assumes 0.65 cells per difference and ignores headers and replies.

For a million eight-byte keys, `floor(8,000,000 / (0.65 × 21)) = 586,080` differences. This is a sizing estimate. Use actual emitted lengths to choose between transfers near the crossover.

</details>

## How do I link it?

From the repository root, build with CMake 3.22 or later and C99 and C++20 compilers.

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build --parallel
ctest --test-dir build --output-on-failure
cmake --install build --prefix build/install
```

The top-level build includes [a stream demo](../examples/reconcile_demo.c) and [a sync demo](../examples/sync_rateless_demo.c). For C++20, see the [Quick Start](../README.md#quick-start) and [move-only wrappers](../include/ocelot/ocelot.hpp). For the other languages and WebAssembly, see [bindings](../bindings/README.md).

Each expandable C99 example below is a separate program. Save one as `example.c` and run these commands on Linux. The examples use POSIX `posix_memalign` for the caller-owned workspaces.

```bash
cc -std=c99 -DOCELOT_STATIC -Iinclude -c example.c -o example.o
c++ example.o build/libocelot_static.a -pthread -o example
./example
```

For `pkg-config`, use `ocelot` for the shared library when available or `ocelot_static` to select the archive and define `OCELOT_STATIC`. Both `OCELOT_ENABLE_PGO` and the optional Linux Arm kernel switch `OCELOT_SVE2` default to `OFF`.

For WebAssembly, [the build script](../scripts/build_wasm.sh) emits `ocelot_scalar.wasm` and `ocelot_simd128.wasm`. Set `WASM_RELAXED_SIMD=ON` to add `ocelot_relaxed_simd128.wasm`. The CMake option `OCELOT_WASM_RELAXED_SIMD` defaults to `OFF`. See the [binding examples](../bindings/README.md) and [NodeNext declarations](../bindings/wasm/ocelot.d.mts).

<details>
<summary>How do I consume the installed CMake package?</summary>

Use the following `CMakeLists.txt` beside `example.c`. Configure the consumer with `-DCMAKE_PREFIX_PATH=/absolute/path/to/ocelot/build/install`. The package includes the stream and KV commitment functions.

```cmake
cmake_minimum_required(VERSION 3.22)
project(example LANGUAGES C CXX)
find_package(ocelot 2.1 CONFIG REQUIRED)
add_executable(example example.c)
target_compile_features(example PRIVATE c_std_99)
target_link_libraries(example PRIVATE ocelot::ocelot)
```

`ocelot::ocelot` is the static target. For dynamic linking use `ocelot::ocelot_shared` when the library was built with `OCELOT_BUILD_SHARED=ON`, the default. The installed targets supply the include directory and the static target sets `OCELOT_STATIC`.

</details>

## What must the peers agree on?

Start with a zero-initialized configuration. A zero `key_bytes` selects eight bytes.

Pack keys as consecutive fixed-width byte strings. Use the same encoding on both sides. For instance, the examples spell the integer 2 as `02 00 00 00 00 00 00 00` on every machine.

Use each key once in a set or map. With no retained index the application must enforce uniqueness. Freeze both snapshots, including any data returned by callbacks, until reconciliation ends.

| Family | Match these settings in addition to the session |
| --- | --- |
| Sync | Key width, `orientation` and resolved `head_moments` |
| Stream | Key width, `count_width`, `schedule`, `prf` and PinSketch setting. Match the resolved `max_cells` for `OCELOT_SCHED_HARMONIC`. |
| KV | Key width, `mode`, `value_kind`, resolved `value_slot_bytes`, `schedule`, `prf` and PinSketch setting |
| Page | Page size, `mode`, resolved `subpage_correct_t`, `schedule`, `prf` and digest-only setting |

The processor, number of workers and application buffer addresses are local choices. Keep `isa` at `OCELOT_ISA_AUTO` unless [testing a kernel](../simd_details.md).

### What goes in a session?

Give both peers a fresh, nonzero 16-byte `session_id` and the same 32 bytes of channel key material via `exporter_32`. Use an authenticated transport and bind each session to the intended snapshots. Validate that the peer is authorized to propose the changes.

The fixed IDs and public settings below are for local examples. Stream accepts a zero ID and a null exporter.

Sync, KV and page require a nonzero ID. Without an exporter they also require `OCELOT_SYNC_FLAG_PUBLIC_SESSION`, `OCELOT_KV_FLAG_PUBLIC_SESSION` or `OCELOT_PAGE_FLAG_PUBLIC_SESSION` respectively.

A session tag helps match frames to a session and the [verification sums](../math.md#how-does-b-know-when-to-stop) check candidate results. Neither establishes the sender's identity. Transport complete frames with their lengths, including on a byte stream.

### How do I know when the result is ready?

For sync, stream and KV, check the return status of each call. After `poll` returns `OCELOT_OK`, read `progress.kind`.

| Kind | Next action |
| --- | --- |
| `OCELOT_PROGRESS_NEED_INPUT` | Send more of the same snapshot. |
| `OCELOT_PROGRESS_MORE_WORK` | Poll stream or KV again with a positive work budget. |
| `OCELOT_PROGRESS_VERIFIED` | Read the result. Stop feeding this decoder. |

The two progress counts are zero while unfinished. Read progress only on success. Pages use `OCELOT_NEED_MORE` and `OCELOT_OK` directly.

`ocelot_stream_decoder_diff_view` and `ocelot_sync_decoder_diff_view` borrow the workspace until reset or destruction. Each side is sorted by unsigned byte order, which can differ from integer order for little-endian keys. Check `count` before accessing `data` because an empty list can have a null pointer.

For owned copies, `ocelot_stream_decoder_extract_diff` and `ocelot_sync_decoder_extract_diff` take capacities in **keys**. Allocate `count × key_bytes` per side after checking for overflow. On failure, including `OCELOT_BUFFER_TOO_SMALL`, these calls leave the destination buffers and count outputs untouched.

## How do I send a snapshot in one direction?

Choose how B will tell additions from removals. A needs to know the `orientation`. Its own `storage` can be `OCELOT_STORAGE_NONE`.

| B has… | `orientation` and `storage` at B |
| --- | --- |
| A sorted array | `OCELOT_ORIENT_MEMBER_INDEX` with `OCELOT_STORAGE_SORTED_VIEW` |
| Room to index unordered input | `OCELOT_ORIENT_MEMBER_INDEX` with `OCELOT_STORAGE_OWNED_INDEX` |
| One pass over its data | `OCELOT_ORIENT_MOD4` with `OCELOT_STORAGE_NONE` |

For a **sorted view**, call `ocelot_sync_decoder_set_sorted_local` once, even if the array is empty. Keep the array strictly increasing by `memcmp`, alive and immutable until reset or destruction. Binding it builds B's sketch, so don't ingest the same keys again.

For the other two choices, call `ocelot_sync_decoder_ingest_local_batch`. An **owned index** needs `max_keys` large enough to retain the input. With **mod-4** orientation B can discard the keys as it goes and A sends additional direction bits.

**Check both settings.** Zero initialization selects member lookup and no index, a valid choice for the encoder. A decoder with that combination fails initialization even if the plan succeeded.

<details>
<summary>Run the three-edit example with a 96-byte frame and no index</summary>

```c
#define _POSIX_C_SOURCE 200112L
#include <ocelot.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TRY(call) do {                                         \
    ocelot_status_t status = (call);                           \
    if (status != OCELOT_OK) {                                 \
        fprintf(stderr, "%s\n", ocelot_status_string(status)); \
        goto done;                                             \
    }                                                          \
} while (0)

int main(void) {
    const uint8_t a[][8] = {{1}, {2}, {5}}, b[][8] = {{1}, {3}};
    uint8_t frame[96];
    ocelot_sync_config_t cfg = {
        .key_bytes = 8, .max_keys = 8, .max_diff = 8,
        .orientation = OCELOT_ORIENT_MOD4, .storage = OCELOT_STORAGE_NONE,
        .flags = OCELOT_SYNC_FLAG_PUBLIC_SESSION, .session_id = {1},
        .mtu_bytes = sizeof(frame)
    };
    ocelot_sync_plan_t plan;
    ocelot_sync_encoder_t *enc = NULL;
    ocelot_sync_decoder_t *dec = NULL;
    ocelot_progress_t progress;
    ocelot_diff_view_t diff;
    void *ea = NULL, *da = NULL;
    size_t size, sent = 0;
    int rc = 1;

    TRY(ocelot_sync_plan(&cfg, 1, &plan));
    if (posix_memalign(&ea, plan.alignment, plan.encoder_workspace_bytes) ||
        posix_memalign(&da, plan.alignment, plan.decoder_workspace_bytes)) goto done;
    TRY(ocelot_sync_encoder_init(&cfg, ea, plan.encoder_workspace_bytes, NULL, &enc));
    TRY(ocelot_sync_decoder_init(&cfg, da, plan.decoder_workspace_bytes, NULL, &dec));
    TRY(ocelot_sync_encoder_ingest_batch(enc, a, 3));
    TRY(ocelot_sync_decoder_ingest_local_batch(dec, b, 2));

    do {
        TRY(ocelot_sync_encoder_emit_frame(enc, frame, sizeof(frame), &size));
        sent += size;
        TRY(ocelot_sync_decoder_ingest_frame(dec, frame, size));
        TRY(ocelot_sync_decoder_poll(dec, &progress));
    } while (progress.kind == OCELOT_PROGRESS_NEED_INPUT);

    if (progress.kind != OCELOT_PROGRESS_VERIFIED) goto done;
    TRY(ocelot_sync_decoder_diff_view(dec, &diff));
    if (diff.remote_only.count != 2 || diff.local_only.count != 1 ||
        memcmp(diff.remote_only.data, a + 1, 16) ||
        memcmp(diff.local_only.data, b + 1, 8)) goto done;
    printf("Add 2 and 5, remove 3 (%zu bytes)\n", sent);
    rc = 0;
done:
    ocelot_sync_decoder_destroy(dec);
    ocelot_sync_encoder_destroy(enc);
    free(da);
    free(ea);
    return rc;
}
```

This prints `Add 2 and 5, remove 3 (96 bytes)`. Compare the [first frame](../code_math.md#how-can-i-recognize-the-first-frame) and the [recovered bytes](../codec_details.md#how-does-one-way-sync-work).

</details>

### What happens after the first frame?

Finish ingestion on both sides first. A's first successful `emit_frame` and B's first accepted `ingest_frame` finalize their sketches.

Buffer **exactly one `OCSY` frame** per `ocelot_sync_decoder_ingest_frame` call. On a byte stream, read the first 16 bytes and decode `frame_seq` and `bit_len` as little-endian 16-bit integers at offsets 12 and 14. The total length in bytes is `32 + ceil(bit_len/8)` for frame 0 and `16 + ceil(bit_len/8)` thereafter. Keep any trailing bytes for the next frame.

Despite its name, `ocelot_sync_wire_header_decode` checks the entire frame. It returns `OCELOT_INCOMPLETE` for a valid prefix and `OCELOT_CORRUPT` for extra bytes. Ingest returns `OCELOT_CORRUPT` in both cases.

Deliver frames in sequence from 0. Reorder, deduplicate and retransmit in the transport. A repeated or skipped sequence number reaches the decoder as `OCELOT_OUT_OF_ORDER`.

The example can stop A the instant B verifies because both handles live in one program. A one-way sender needs an application policy for how much to transmit. A multicast receiver can stop listening independently.

| Setting | How to choose |
| --- | --- |
| `mtu_bytes` | 96–8,192, default 1,408. Allocate `plan.max_frame_bytes` and transmit only the reported length. |
| `head_moments` | 0 or 12 for Gold G12, 24 for G24. The larger head gives the locator solver more equations and consumes more bits. |
| `max_diff` | The planner rounds up to one of 60 tiers from 1,024 to `OCELOT_SYNC_MAX_DIFF` (100,000). A advertises its tier. Each B can provision a different one. |

The smaller capacity can limit a session. Plan for the largest expected gap on the sender and the relevant gap at each receiver.

With very small frames, the sender can also run out of 16-bit sequence numbers. If the chosen size cannot carry the stream in that space, `emit_frame` returns `OCELOT_BUFFER_TOO_SMALL`.

[Sync API](../src/core/ocelot_sync_api.cpp) · [Wire layout](../code_math.md#one-way-set-sync) · [Memory figures](math/06-grouped-payload-and-orientation.md#what-fits-in-16-mib)

## How do I send numbered cells?

Ask `ocelot_stream_frame_bytes` for the exact size of a range, then call `ocelot_stream_encoder_emit_cells` with a starting index and a positive count. Index 0 produces the **anchor**. A positive index produces a continuation with a 20-byte header and up to 65,535 cells.

For the default four- and eight-byte profiles, 16 cells cost 336 bytes. Add the 48-byte anchor header for **384 bytes**, or include the 256-byte PinSketch for **640 bytes**. A further 16 cells cost **356 bytes** either way.

<details>
<summary>Run a PinSketch stream with a bounded polling loop and owned output</summary>

```c
#define _POSIX_C_SOURCE 200112L
#include <ocelot.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TRY(call) do {                                         \
    ocelot_status_t status = (call);                           \
    if (status != OCELOT_OK) {                                 \
        fprintf(stderr, "%s\n", ocelot_status_string(status)); \
        goto done;                                             \
    }                                                          \
} while (0)

int main(void) {
    const uint8_t a[][8] = {{1}, {2}, {5}}, b[][8] = {{1}, {3}};
    uint8_t add[8][8], remove[8][8], *frame = NULL;
    ocelot_stream_config_t cfg = {
        .key_bytes = 8, .max_keys = 8, .max_diff = 8, .max_cells = 64,
        .flags = OCELOT_STREAM_FLAG_PINSKETCH_D32, .session_id = {1}
    };
    ocelot_stream_plan_t plan;
    ocelot_stream_encoder_t *enc = NULL;
    ocelot_stream_decoder_t *dec = NULL;
    ocelot_progress_t progress = {0};
    void *ea = NULL, *da = NULL;
    size_t size, na, nb, sent = 0;
    int rc = 1;

    TRY(ocelot_stream_plan(&cfg, 1, &plan));
    if (posix_memalign(&ea, plan.alignment, plan.encoder_workspace_bytes) ||
        posix_memalign(&da, plan.alignment, plan.decoder_workspace_bytes)) goto done;
    frame = malloc(plan.packet0_frame_bytes);
    if (!frame) goto done;
    TRY(ocelot_stream_encoder_init(&cfg, ea, plan.encoder_workspace_bytes, NULL, &enc));
    TRY(ocelot_stream_decoder_init(&cfg, da, plan.decoder_workspace_bytes, NULL, &dec));
    TRY(ocelot_stream_encoder_ingest_batch(enc, a, 3));
    TRY(ocelot_stream_decoder_ingest_local_batch(dec, b, 2));

    for (uint32_t first = 0; first < cfg.max_cells; ) {
        uint32_t count = cfg.max_cells - first;
        if (count > OCELOT_STREAM_PACKET0_CELLS) count = OCELOT_STREAM_PACKET0_CELLS;
        TRY(ocelot_stream_encoder_emit_cells(enc, first, count, frame,
                                             plan.packet0_frame_bytes, &size));
        first += count;
        sent += size;
        TRY(ocelot_stream_decoder_ingest_frame(dec, frame, size));
        do {
            TRY(ocelot_stream_decoder_poll(dec, 8, 0, &progress));
        } while (progress.kind == OCELOT_PROGRESS_MORE_WORK);
        if (progress.kind == OCELOT_PROGRESS_VERIFIED) break;
    }

    if (progress.kind != OCELOT_PROGRESS_VERIFIED) goto done;
    TRY(ocelot_stream_decoder_extract_diff(dec, add, 8, remove, 8, &na, &nb));
    if (na != 2 || nb != 1 || memcmp(add, a + 1, 16) ||
        memcmp(remove, b + 1, 8)) goto done;
    printf("Add %zu, remove %zu (%zu bytes)\n", na, nb, sent);
    rc = 0;
done:
    ocelot_stream_decoder_destroy(dec);
    ocelot_stream_encoder_destroy(enc);
    free(frame);
    free(da);
    free(ea);
    return rc;
}
```

This prints `Add 2, remove 1 (640 bytes)`, where 2 and 1 are key counts. Here each frame contains at most 16 cells, so the anchor allocation also fits every continuation. The [C++ example](../README.md#quick-start) sends just two cells without PinSketch.

</details>

### What if datagrams go missing?

B can ingest disjoint cell ranges in any order but needs the anchor to verify. A valid retransmission of a fully received range is harmless.

A range mixing received and missing cells returns `OCELOT_OUT_OF_ORDER`. Retry the original whole frames or send only missing ranges.

`ocelot_stream_decoder_has_anchor` and `ocelot_stream_decoder_contiguous_prefix_cells` report coverage from zero. The prefix excludes received cells beyond the first gap. Missing continuations may be unnecessary if other cells suffice.

`ocelot_stream_burst_interleave32_frame` maps the first 32 continuation numbers to `1, 9, 17, 25, 2, 10, …`. `ocelot_stream_schedule_tx_frame` can also repeat the anchor. Your application maps the resulting frame numbers to valid cell ranges and sends them.

<details>
<summary>How should I choose the schedule, table size and work budget?</summary>

- Start with `OCELOT_SCHED_AUTO`, a fixed Beta 1.50 schedule. The [header](../include/ocelot.h) suggests trying `OCELOT_SCHED_BETA_120` for expected gaps of at least 3,000. [Chapter 1](math/01-skip-samplers-and-radix-slab.md) also covers Beta 1.62 and harmonic sampling.
- With `max_cells = 0`, evaluate `OCELOT_STREAM_AUTO_MAX_CELLS(cfg.max_diff, cfg.schedule)` to get the resolved bound. It uses `ceil(1.35 × d) + 64`, or `ceil(1.75 × d) + 128` for Beta 1.20, capped at 16,777,216. For sizing alone, zero `max_diff` uses `d = 64`.
- `max_keys` and `max_diff` each accept up to `0x3fffffff`. Workspace size and address space can impose tighter limits. With different Beta table sizes, keep all sent ranges inside the receiver's table.
- `OCELOT_COUNT_PACKED8` works with every stream key width. Four- and eight-byte keys can also use a 24-bit tag or 32-bit count. See [cell sizes](../code_math.md#how-big-is-a-cell).
- The work budget counts cell pops. Use `UINT32_MAX` to drain available work. A zero budget won't commit a new stream result.
- Leave `peel_gate_x100` at zero to disable the optional prefix gate. Pass `force_attempt = 1` to wake a gated attempt.

For four- and eight-byte keys, `OCELOT_STREAM_FLAG_PINSKETCH_D32` adds 32 odd sums for up to 32 nonzero residual differences. A retained index helps the decoder determine signs. Without one the sign search is [bounded](math/03-pinsketch-peeling-and-vtc.md#how-do-we-get-signs-and-the-zero-key), so even a small gap can require more cells.

</details>

### Can I update A between snapshots?

Use `ocelot_stream_encoder_add_key` and `ocelot_stream_encoder_remove_key`. With `max_keys > 0` the encoder retains the keys and checks membership. In stateless mode you must avoid duplicate inserts and missing deletes because replaying a change twice changes the sketch twice.

Use a fresh session for a fresh reconciliation. A retained handle can rebuild its sketch with `keep_keys = 1` on reset. For an independent batch, reset with `keep_keys = 0` and ingest the new data.

## How do I reconcile a map?

With `OCELOT_KV_MODE_MAP` the path depends on the primary key. The cell contents also depend on the value, so a change from `"yellow"` to `"orange"` produces one mutation. Give the decoder enough `max_records` for all local records when ingesting a nonempty map with values.

Use `value_kind` and `value_slot_bytes` to describe each `ocelot_kv_batch_t`. Check `plan.resolved_value_slot_bytes` when requesting a default.

| Value kind | Width and batch layout |
| --- | --- |
| `OCELOT_KV_VALUE_FIXED` | Set `value_slot_bytes = 0` for keys only and leave `values` null. For widths of 1–512 bytes, supply exactly that many bytes per value. Leave `value_lengths` null in both cases. |
| `OCELOT_KV_VALUE_VARLEN` | Set `value_slot_bytes = 0` for the 64-byte inline default, or choose 16–512 bytes. Supply `value_lengths` and the full values, including those too long to inline. |

For packed variable values, give each record a byte offset into `values` using `value_offsets`. Without offsets the start is `i × value_stride`, with zero stride defaulting to the resolved width. Limit each length to `0x7fffffff` and ensure the entire indicated slice is readable.

<details>
<summary>Run an insert, delete and mutation with a 32-byte commitment</summary>

```c
#define _POSIX_C_SOURCE 200112L
#include <ocelot.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TRY(call) do {                                         \
    ocelot_status_t status = (call);                           \
    if (status != OCELOT_OK) {                                 \
        fprintf(stderr, "%s\n", ocelot_status_string(status)); \
        goto done;                                             \
    }                                                          \
} while (0)

int main(void) {
    const uint8_t ka[][8] = {{1}, {2}, {3}}, kb[][8] = {{1}, {2}, {4}};
    const uint8_t va[] = "same" "orange" "new-row";
    const uint8_t vb[] = "same" "yellow" "gone";
    const uint32_t offsets[] = {0, 4, 10};
    const uint32_t la[] = {4, 6, 7}, lb[] = {4, 6, 4};
    const ocelot_kv_batch_t a = {
        .keys = ka, .values = va, .value_offsets = offsets,
        .value_lengths = la, .count = 3
    };
    const ocelot_kv_batch_t b = {
        .keys = kb, .values = vb, .value_offsets = offsets,
        .value_lengths = lb, .count = 3
    };
    ocelot_kv_config_t cfg = {
        .key_bytes = 8, .mode = OCELOT_KV_MODE_MAP,
        .value_kind = OCELOT_KV_VALUE_VARLEN, .value_slot_bytes = 32,
        .flags = OCELOT_KV_FLAG_PUBLIC_SESSION, .session_id = {1},
        .max_records = 8, .max_diff = 8, .max_cells = 16
    };
    ocelot_kv_plan_t plan;
    ocelot_kv_encoder_t *enc = NULL;
    ocelot_kv_decoder_t *dec = NULL;
    ocelot_progress_t progress;
    ocelot_kv_diff_view_t diff;
    void *ea = NULL, *da = NULL;
    uint8_t commitment[32], *frame = NULL;
    size_t size, capacity;
    int rc = 1;

    TRY(ocelot_kv_plan(&cfg, 1, &plan));
    TRY(ocelot_kv_frame_bytes(&plan, 0, 0, plan.resolved_max_cells, &capacity));
    if (posix_memalign(&ea, plan.alignment, plan.encoder_arena_bytes) ||
        posix_memalign(&da, plan.alignment, plan.decoder_arena_bytes)) goto done;
    frame = malloc(capacity);
    if (!frame) goto done;
    TRY(ocelot_kv_encoder_init(&cfg, ea, plan.encoder_arena_bytes, NULL, &enc));
    TRY(ocelot_kv_encoder_ingest_batch(enc, &a));
    TRY(ocelot_kv_encoder_commitment(enc, commitment));
    TRY(ocelot_kv_encoder_emit_cells(enc, 0, plan.resolved_max_cells,
                                     frame, capacity, &size));

    cfg.remote_commitment_32 = commitment;
    TRY(ocelot_kv_decoder_init(&cfg, da, plan.decoder_arena_bytes, NULL, &dec));
    TRY(ocelot_kv_decoder_ingest_local_batch(dec, &b));
    TRY(ocelot_kv_decoder_ingest_frame(dec, frame, size));
    do {
        TRY(ocelot_kv_decoder_poll(dec, UINT32_MAX, &progress));
    } while (progress.kind == OCELOT_PROGRESS_MORE_WORK);
    if (progress.kind != OCELOT_PROGRESS_VERIFIED) goto done;

    TRY(ocelot_kv_decoder_diff_view(dec, &diff));
    if (diff.count != 3 || progress.remote_count != 2 ||
        progress.local_count != 2) goto done;
    const ocelot_kv_diff_entry_t *e = diff.entries;
    if (e[0].op != OCELOT_KV_OP_MUTATE || e[0].value_bytes != 6 ||
        memcmp(diff.key_arena + e[0].key_offset, ka[1], 8) ||
        memcmp(diff.value_arena + e[0].value_offset, "orange", 6) ||
        e[1].op != OCELOT_KV_OP_INSERT || e[1].value_bytes != 7 ||
        memcmp(diff.key_arena + e[1].key_offset, ka[2], 8) ||
        memcmp(diff.value_arena + e[1].value_offset, "new-row", 7) ||
        e[2].op != OCELOT_KV_OP_DELETE ||
        memcmp(diff.key_arena + e[2].key_offset, kb[2], 8)) goto done;
    printf("Mutate 2, insert 3, delete 4 (%zu frame bytes)\n", size);
    rc = 0;
done:
    ocelot_kv_decoder_destroy(dec);
    ocelot_kv_encoder_destroy(enc);
    free(frame);
    free(da);
    free(ea);
    return rc;
}
```

The program sends all 16 cells in one **944-byte frame** plus the separate commitment. Key 1 cancels.

The mutation increments both progress counters. With one insert and one delete, `remote_count` and `local_count` are both 2, but only **three keys** count toward `max_diff`. Iterate over `diff.count` entries.

</details>

### How do I read an entry?

The verified view borrows the decoder's memory and sorts entries by unsigned key bytes. Read `key_stride` bytes at `key_arena + key_offset`. Copy any data you need before resetting or destroying the decoder.

| Operation | What to do at B |
| --- | --- |
| `OCELOT_KV_OP_INSERT` or `OCELOT_KV_OP_MUTATE` | Write the complete remote value. Read `value_bytes` bytes from `value_arena + value_offset` only if the length is positive. |
| `OCELOT_KV_OP_DELETE` | Remove the key. |
| `OCELOT_KV_OP_INSERT_OVERSIZE` or `OCELOT_KV_OP_MUTATE_OVERSIZE` | Fetch the full value from A's snapshot. The entry gives the length and `remote_digest128`. It contains no inline copy of the large value. |
| `OCELOT_KV_OP_MULTISET_DELTA` | Add `delta_multiplicity` to B's count. Remove a key whose resulting count is zero. |

A larger inline width reduces fetches but increases [bytes per cell](../code_math.md#what-follows-the-header). Empty values are valid and `value_arena` can be null. Check the operation before using any value offset.

### What if I have signed counts?

Set `mode = OCELOT_KV_MODE_MULTISET`, `value_kind = OCELOT_KV_VALUE_FIXED` and `value_slot_bytes = 0`. Omit values and lengths.

Each batch multiplicity defaults to +1. Explicit multiplicities must be nonzero and exclude `INT32_MIN`.

Repeated keys contribute to one count. If A counts 5 and B counts 3, one entry gives **+2** and `remote_count` increases by one.

Keep retained totals and signed differences within −2,147,483,647 through +2,147,483,647. An unrepresentable recovered change can return `OCELOT_CAPACITY`.

<details>
<summary>How do I update the encoder or split a larger frame?</summary>

`ocelot_kv_encoder_upsert` needs `max_records > 0`. In a map, pass multiplicity 1 to insert or replace and 0 to delete. In a multiset, pass zero value bytes and a nonzero signed increment to add to the stored count.

For a larger exchange, emit ranges within `plan.resolved_max_cells`, starting with the anchor. The decoder accepts reordered ranges and skips individual cells already received.

On `NEED_INPUT` send another range. On `MORE_WORK` poll again. A zero KV budget can still verify a result that needs no peeling.

Use `ocelot_kv_frame_bytes(&plan, use_pin, start, count, &size)`, where `use_pin` matches the configuration. `OCELOT_KV_FLAG_PINSKETCH_D32` is restricted to key-only maps with four- or eight-byte keys.

The [serialized anchor](../code_math.md#maps-and-counts) is 48 bytes before optional moments and cells. Don't use `sizeof(ocelot_kv_wire_header_t)` for the wire length.

</details>

### How do commitments work?

After A finishes ingesting a set, map or multiset, call `ocelot_stream_encoder_commitment` or `ocelot_kv_encoder_commitment`. Deliver those 32 bytes separately over the authenticated channel. Pass them to B in `remote_commitment_32` at initialization or reset so B can check them before publishing the result.

Retained encoders can compute the commitment on demand. For a stateless encoder enable `OCELOT_STREAM_FLAG_COMMITMENT` or `OCELOT_KV_FLAG_COMMITMENT` before ingestion. A non-null `remote_commitment_32` also enables tracking.

These settings add no frame bytes. Obtain the KV commitment for the current session.

## How do I patch database pages?

A is the primary and B the replica. Both ingest `uint32_t` page numbers and equal-size pages. Each page has 64 sub-blocks of 64, 128 or 256 bytes for 4, 8 or 16 KiB pages respectively.

Use `ocelot_page_sync_ingest_pages` with contiguous pages or a lookup callback. A zero stride selects the page size. Ingesting the same number again replaces its representation.

Keep the raw pages available in the same snapshot for subsequent lookups. A handle stores summaries, so it may ask for those bytes again.

Set `subpage_correct_t` to the number of changed sub-blocks each repair must handle. The mode determines which changes use that budget.

| Mode | Exchange and repair budget |
| --- | --- |
| `OCELOT_PAGE_MODE_PATCH_1RTT` (default) | B sends 12-bit tags. For a mutation with at most 28 tag mismatches, A sends replacements and `2t` rescue rows for changes hidden by matching tags. Above 28 mismatches it sends the full page. |
| Patch with `OCELOT_PAGE_FLAG_DIGEST_ONLY` | B omits the tags. A can send just the digest and rescue rows for a mutation. Every changed sub-block in that repair counts. |
| `OCELOT_PAGE_MODE_ONEWAY_0RTT` | A sends sketches containing repair rows. All changed sub-blocks count, relative to zero for a new page. |

Patch mode accepts 1 or 2, defaulting to 1. One-way mode accepts 1, 2, 4 or 8, defaulting to 4.

The [shared locator solver](math/07-kv-multiset-and-page-delta-sync.md#what-if-changes-occur-in-different-byte-columns) in `ocelot_page_sync_apply` finds changed sub-blocks in a nonzero byte column. It removes each location’s contribution from all columns and repeats on the residual. Back substitution recovers the bytes. A 128-bit page digest checks the result. This handles dense changes within a sub-block, including changes missed by a short tag.

### Which side calls each function?

For a **patch**, B calls `ocelot_page_sync_emit_sketch`. A passes consecutive, concatenated `OCPG` frames and an array of their byte lengths to `ocelot_page_sync_build_patch`. Provide A's lookup callback and a destination of `plan.max_patch_bytes`.

If A gets `OCELOT_NEED_MORE`, continue with additional cell ranges on the same handle. After `OCELOT_OK`, send only the reported length of the single `OCPD` patch. B passes it and its own lookup callback to `ocelot_page_sync_apply`.

For **one-way** delivery, A emits the sketches. B passes **one** `OCPG` frame to each `ocelot_page_sync_apply` call and continues on `OCELOT_NEED_MORE`. There is no patch builder or separate polling step in this mode.

<details>
<summary>Run a one-byte change on page 7 with a tagged request and patch</summary>

```c
#define _POSIX_C_SOURCE 200112L
#include <ocelot.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define TRY(call) do {                                         \
    ocelot_status_t status = (call);                           \
    if (status != OCELOT_OK) {                                 \
        fprintf(stderr, "%s\n", ocelot_status_string(status)); \
        goto done;                                             \
    }                                                          \
} while (0)

static ocelot_status_t lookup(void *ctx, uint32_t number, const void **out) {
    if (number != 7) return OCELOT_MISSING_KEY;
    *out = ctx;
    return OCELOT_OK;
}

int main(void) {
    const uint32_t number = 7;
    uint8_t a[4096] = {0}, b[4096] = {0};
    a[65] = 5;
    b[65] = 4;
    ocelot_page_config_t cfg = {
        .page_bytes = 4096, .mode = OCELOT_PAGE_MODE_PATCH_1RTT,
        .subpage_correct_t = 1, .flags = OCELOT_PAGE_FLAG_PUBLIC_SESSION,
        .max_pages = 8, .max_dirty_pages = 8, .max_cells = 16,
        .session_id = {1}
    };
    ocelot_page_plan_t plan;
    ocelot_page_sync_t *primary = NULL, *replica = NULL;
    ocelot_page_result_t result;
    void *pa = NULL, *ra = NULL;
    uint8_t *request = NULL, *patch = NULL;
    size_t request_bytes, patch_bytes;
    int rc = 1;

    TRY(ocelot_page_plan(&cfg, 1, &plan));
    if (posix_memalign(&pa, plan.alignment, plan.workspace_bytes) ||
        posix_memalign(&ra, plan.alignment, plan.workspace_bytes)) goto done;
    request = malloc(plan.anchor_sketch_bytes);
    patch = malloc(plan.max_patch_bytes);
    if (!request || !patch) goto done;
    TRY(ocelot_page_sync_init(&cfg, pa, plan.workspace_bytes, NULL, &primary));
    TRY(ocelot_page_sync_init(&cfg, ra, plan.workspace_bytes, NULL, &replica));
    TRY(ocelot_page_sync_ingest_pages(primary, &number, a, 0, NULL, NULL, 1));
    TRY(ocelot_page_sync_ingest_pages(replica, &number, b, 0, NULL, NULL, 1));

    TRY(ocelot_page_sync_emit_sketch(replica, 0, 1, request,
                                     plan.anchor_sketch_bytes, &request_bytes));
    TRY(ocelot_page_sync_build_patch(primary, request, &request_bytes, 1,
                                     lookup, a, patch, plan.max_patch_bytes,
                                     &patch_bytes));
    TRY(ocelot_page_sync_apply(replica, patch, patch_bytes, lookup, b, &result));
    if (result.action_count != 1 || result.healed_count != 1 ||
        result.actions[0].page_no != 7 || result.actions[0].op != OCELOT_PAGE_OP_HEALED ||
        memcmp(result.healed_pages + result.actions[0].healed_offset, a, sizeof(a)))
        goto done;
    printf("Page 7 matches (%zu request bytes + %zu patch bytes)\n",
           request_bytes, patch_bytes);
    rc = 0;
done:
    ocelot_page_sync_destroy(replica);
    ocelot_page_sync_destroy(primary);
    free(patch);
    free(request);
    free(ra);
    free(pa);
    return rc;
}
```

With one cell the request is **188 bytes** and the patch is **272 bytes**. The comparison checks all 4,096 recovered bytes. [Count the bytes](../code_math.md#pages) or [work through the same change in one-way mode](../codec_details.md#what-if-only-one-byte-of-a-page-changes).

</details>

### Does applying a patch write the database?

No. On `OCELOT_OK`, iterate `result.actions` in increasing page-number order. The result borrows the workspace, so copy or consume it before reusing that handle.

| `op` | Application action |
| --- | --- |
| `OCELOT_PAGE_OP_HEALED` | Copy one complete page from `healed_pages + healed_offset`. The offset is in bytes. |
| `OCELOT_PAGE_OP_DELETE` | Delete the numbered page. |
| `OCELOT_PAGE_OP_NEEDS_FULL_FETCH` | Fetch and validate the target page from A. There are no repaired bytes for this entry. |

A successful call can still return fetches in `needs_full_fetch`, a subset of the actions with length `needs_full_fetch_count`. Resolve them before committing the new snapshot in your database transaction. [Chapter 7](math/07-kv-multiset-and-page-delta-sync.md) explains the repair limit.

## How much memory do I need?

Call the plan function with your actual config and number of workers `T`, from 1 to `OCELOT_SYNC_MAX_THREADS` (64). Use the returned byte counts and `alignment`, currently `OCELOT_WORKSPACE_ALIGNMENT` (64 bytes). The workspace contains the handle, with extra scratch allocated separately.

| Planner | Persistent bytes per handle |
| --- | --- |
| `ocelot_stream_plan` | `encoder_workspace_bytes` or `decoder_workspace_bytes` |
| `ocelot_sync_plan` | `encoder_workspace_bytes` or `decoder_workspace_bytes` |
| `ocelot_kv_plan` | `encoder_arena_bytes` or `decoder_arena_bytes` |
| `ocelot_page_plan` | `workspace_bytes` on either side |

For pages, the resolved `max_pages` and `max_cells` are each capped at 16,777,216. Each workspace reserves `max_dirty_pages × page_bytes` for healed pages alone, plus the page summaries, cell tables and other state. At 262,144 dirty pages of 16 KiB each, the healed pages alone take **4 GiB**. Inspect `plan.workspace_bytes` before allocating on either peer.

For stream and sync, `encoder_scratch_bytes` and `decoder_scratch_bytes` already total the scratch for all workers. In sync each extra worker adds 128 KiB on A or 256 KiB on B. For KV and page allocate `(T − 1) × mt_worker_scratch_bytes`.

For example, sync with 32-byte keys, `max_diff = 100000`, a borrowed sorted view and eight workers needs **14,477,248 + 1,835,008 = 16,312,256 bytes** at B. This excludes input, application buffers and thread stacks. Choosing an owned index increases the planned workspace.

With `*_init`, supply aligned, nonoverlapping memory and release it yourself when finished. With C `*_create`, supply an `ocelot_allocator_t` with aligned allocation and matching free callbacks. Keep the allocator context alive until `*_destroy` has released the owned handle.

Reserve frame buffers separately. `packet0_frame_bytes`, `anchor_frame_bytes` and `anchor_sketch_bytes` cover the first **up to 16** cells for stream, KV and page respectively. Sync reports `max_frame_bytes` instead.

<details>
<summary>How do I supply a worker pool?</summary>

Pass a null executor for serial use. Otherwise fill `ocelot_exec_t` with `num_threads`, `thread_fn`, `pool_ctx`, aligned `scratch` and `scratch_bytes`.

The handle copies the descriptor. Keep its backing memory and pool alive, and pass the desired executor again at reset.

`thread_fn` must invoke `task_fn(task_ctx, i, num_threads)` exactly once for each index from 0 through `num_threads − 1`, including worker zero. Wait for every task before returning. [C++ ThreadPool](../include/ocelot/ocelot.hpp) provides a synchronous implementation on pthread builds.

Keep inputs, frame buffers, workspaces, scratch and output objects disjoint. Serialize operations on a handle. If independent handles share scratch, serialize all calls that can use it, including sync finalization and polling.

Parallel page ingestion can invoke the lookup callback concurrently.

</details>

<details>
<summary>Can I combine partial sketches?</summary>

Split input into disjoint key ranges. Match sessions and wire settings. Keep source and destination handles distinct.

| Call | Requirements |
| --- | --- |
| `ocelot_stream_encoder_merge_partial` | Match resolved cell limits and commitment tracking. A destination that retains keys requires a source that retains keys. |
| `ocelot_sync_encoder_merge_partial` | Both encoders must still be building, with matching capacity tiers. |
| `ocelot_kv_encoder_merge_partial` | Both encoders must be stateless, with matching cell limits and commitment tracking. |

For pages, ingest successive batches on one handle.

</details>

<details>
<summary>Which handles can I reuse?</summary>

Use the matching reset function on a handle obtained through either `*_init` or `*_create`. Reset invalidates borrowed results.

| Create with an allocator | Reuse the workspace |
| --- | --- |
| `ocelot_stream_encoder_create` | `ocelot_stream_encoder_reset` |
| `ocelot_stream_decoder_create` | `ocelot_stream_decoder_reset` |
| `ocelot_sync_encoder_create` | `ocelot_sync_encoder_reset` |
| `ocelot_sync_decoder_create` | `ocelot_sync_decoder_reset` |
| `ocelot_kv_encoder_create` | `ocelot_kv_encoder_reset` |
| `ocelot_kv_decoder_create` | `ocelot_kv_decoder_reset` |
| `ocelot_page_sync_create` | `ocelot_page_sync_reset` |

- **Stream.** Keep key width and `max_keys` fixed and fit the original cell storage and decoder limits. Retention requires tracked keys.
- **Sync.** Supply a configuration that fits, then ingest or bind the snapshot again.
- **KV.** With `keep_records = 0`, use any valid configuration that fits the arena. With `keep_records = 1`, retain records with no active oversize values and preserve widths, mode, value kind, record and cell capacities and the decoder's difference limit.
- **Page.** `keep_pages = 1` permits a new session ID. Preserve page size, mode, correction budget, digest setting, PRF, exporter and capacities.

With oversize map records, reset without retention and supply the original value bytes again. Their stored representation contains a session-dependent digest.

</details>

## What should I do if a call fails?

Log `ocelot_status_string(status)` and the operation that returned it. Consume only successful outputs. In particular, discard partial frame or patch bytes from a failed writer.

| Status | Next step |
| --- | --- |
| `OCELOT_INVALID_INPUT` or `OCELOT_INVALID_SIZE` | Check pointers, lengths, configuration ranges and overlaps between buffers. |
| `OCELOT_BUFFER_TOO_SMALL` or `OCELOT_UNALIGNED_ARENA` | Recheck sizes, alignment and worker count. Check the sync MTU and sequence limit too. |
| `OCELOT_UNSUPPORTED_ISA` | Request automatic dispatch or a [supported implementation](../simd_details.md#which-kernel-will-run). |
| `OCELOT_INCOMPLETE` | The parser lacks bytes. Assemble the full frame before ingestion. |
| `OCELOT_UNSUPPORTED_VERSION`, `OCELOT_RESERVED_NONZERO` or `OCELOT_UNSUPPORTED_FLAGS` | Check the selected format and zero-initialization of reserved fields. Reject incompatible frames. |
| `OCELOT_DUPLICATE_KEY` or `OCELOT_MISSING_KEY` | Check input uniqueness and that the snapshot still contains the key or page being removed or read. |
| `OCELOT_OUT_OF_ORDER` | Restore the missing sync sequence or fix a partially overlapping stream range. |
| `OCELOT_SESSION_MISMATCH` or `OCELOT_UNSUPPORTED_PROFILE` | Check peer settings and frame routing. Discard unrelated frames. |
| `OCELOT_CAPACITY` | Check the input index, difference bound and multiset delta range. Replan if a capacity is too small. |
| `OCELOT_STALLED` or `OCELOT_EXHAUSTED` | The current attempt reached a stopping limit. A stream can stall before the table ends. Retry with a fresh session and suitable capacity or transfer the data directly. |
| `OCELOT_CORRUPT` | Discard the result. Check the snapshot, transport and session before restarting. |
| `OCELOT_BAD_STATE` | Check call order, retention, callback completion and availability of local system randomness. |

[Public C declarations](../include/ocelot.h) · [Wire reference](../code_math.md) · [Scalar walkthrough](../codec_details.md) · [Platforms and bindings](../bindings/README.md)
