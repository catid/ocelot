# Ocelot wire formats and code reference

The bytes `4f 43 4c 31` at the start of a frame spell `OCL1` in ASCII. Byte 6 selects the cell format, byte 7 tells you whether to skip a 256-byte PinSketch, and bytes 12–15 tell you how many cells follow. [Decode a complete example](codec_details.md#what-does-one-cell-tell-us).

[Stream](#set-stream) · [Sync](#one-way-set-sync) · [Maps and counts](#maps-and-counts) · [Pages](#pages) · [Kernels](#kernel-table) · [Derivations](math_details.md)

All offsets below are **zero-based byte offsets**. Multibyte integers use little-endian order and the library treats keys as byte strings. Pass one complete frame at a time unless the API explicitly takes a collection of frames.

## Which public definitions should I use?

[`include/ocelot.h`](include/ocelot.h) defines the C99 interface, including the wire constants. [`ocelot/ocelot.hpp`](include/ocelot/ocelot.hpp) wraps it for C++20. Use the plan functions for workspace sizes and `ocelot_workspace_alignment()` for alignment (64 bytes).

| Family | Functions | Sizing function | Frame types |
| --- | ---: | --- | --- |
| Diagnostics and alignment | 4 | — | — |
| Set stream | 28 | `ocelot_stream_plan` | `OCL1`, `OCLC` |
| Set sync | 19 | `ocelot_sync_plan` | `OCSY` |
| Map and multiset | 20 | `ocelot_kv_plan` | `OCKV`, `OCKC` |
| Page | 9 | `ocelot_page_plan` | `OCPG`, `OCPD` |

The [ELF map](cmake/ocelot.map) exports 78 functions at `OCELOT_2.0` and two at `OCELOT_2.1`, `ocelot_stream_encoder_commitment` and `ocelot_kv_encoder_commitment`. The [Mach-O list](cmake/ocelot.exports) names the same 80 functions. Symbol versions and frame version bytes serve separate purposes.

<details>
<summary>Can I read just the header?</summary>

Stream and KV have header-only parsers. Pass the complete frame to the sync parser. The [page API](docs/USAGE.md#which-side-calls-each-function) reads its headers during patch construction or application.

- `ocelot_stream_wire_header_decode` fills an `ocelot_stream_wire_header_t` and reports the header length, 48 or 20 bytes.
- `ocelot_kv_wire_header_decode` fills an `ocelot_kv_wire_header_t` and reports `OCELOT_KV_WIRE_HEADER_BYTES` or `OCELOT_KV_WIRE_CONT_HEADER_BYTES`.
- `ocelot_sync_wire_header_decode` fills an `ocelot_sync_wire_header_t` after checking the exact frame length and final padding bits.

For the set stream, `ocelot_stream_wire_header_encode` takes the same full structure for both forms. Use `OCELOT_STREAM_WIRE_MAGIC_ANCHOR` with `cell_start = 0` or `OCELOT_STREAM_WIRE_MAGIC_CONT` with a positive start. The compact `ocelot_stream_wire_cont_header_t` describes the continuation layout.

A continuation carries only part of the session ID. Stream and KV parsers zero-fill the rest and the absent verification sum. Get the KV value width from the anchor or the agreed configuration.

Use `ocelot_api_version()` to read `OCELOT_API_VERSION` from the linked library. Read the frame fields separately to identify the protocol.

</details>

## Set stream

[Header functions](src/core/ocelot_api.cpp) · [Profile resolution](src/core/ocelot_core_internal.hpp) · [Encoder](src/core/ocelot_slab_builder.cpp) · [Cell packing](src/core/ocelot_wire.cpp) · [Decoder](src/core/ocelot_peel_decoder.cpp)

| Offset | `OCL1` anchor, 48 B | `OCLC` continuation, 20 B |
| --- | --- | --- |
| 0–3 | `OCL1` | `OCLC` |
| 4–5 | Major 1, minor 0 | Profile, flags |
| 6–7 | Profile, flags | Cell count, 1–65,535 |
| 8–11 | First cell, always 0 | First cell, positive |
| 12–15 | Cell count, positive | First four session ID bytes |
| 16–19 | Start of session ID | Next four session ID bytes |
| 20–31 | Rest of 16-byte ID | — |
| 32–47 | Sender's 128-bit modular sum | — |

The anchor carries the optional PinSketch immediately after the header, then the cells. The continuation echoes the settings but carries only cells after its header.

`ocelot_stream_frame_bytes` computes the length for a specified range. `packet0_frame_bytes` uses `min(16, resolved max_cells)` cells.

### How big is a cell?

| Profile byte | Key bytes | Count selector | XOR words | Tag + count | Wire | RAM stride |
| --- | --- | --- | ---: | --- | ---: | ---: |
| `0x01` | 4 or 8 | `OCELOT_COUNT_PACKED8` | 2 | 4 + 1 | 21 B | 32 B |
| `0x02` | 4 or 8 | `OCELOT_COUNT_PACKED8_TAG24` | 2 | 3 + 1 | 20 B | 32 B |
| `0x03` | 4 or 8 | `OCELOT_COUNT_ALIGNED32` | 2 | 4 + 4 | 24 B | 32 B |
| `0x12` | 16 | `OCELOT_COUNT_PACKED8` | 4 | 4 + 1 | 37 B | 48 B |
| `0x22` | 32 | `OCELOT_COUNT_PACKED8` | 8 | 4 + 1 | 69 B | 80 B |

The XOR words are the first-word sum, upper-word sums, cube sum, then the mixed upper-word sums, each eight bytes. The modular tag and count follow.

A four-byte key is zero-extended for field arithmetic. Its width must be agreed separately because it shares profiles with eight-byte keys.

### What does the flags byte tell me?

The `OCELOT_STREAM_WIRE_FLAG_*` constants apply to both headers. For example, the [90-byte frame](codec_details.md#what-does-one-cell-tell-us) has flags `0x04`, so it uses AES-128-MMO, the default schedule and no PinSketch.

| Mask | How to read it |
| --- | --- |
| `0x02` | `OCELOT_STREAM_WIRE_FLAG_PINSKETCH_D32` adds PinSketch for four- or eight-byte keys. |
| `0x04` | `OCELOT_STREAM_WIRE_FLAG_PRF_AES128_MMO` selects `OCELOT_PRF_AES128_MMO`. When clear, use `OCELOT_PRF_SIPHASH24`. |
| `0x30` | Mask with `OCELOT_STREAM_WIRE_FLAG_SCHED_MASK` and shift right by `OCELOT_STREAM_WIRE_FLAG_SCHED_SHIFT` (4) for the [skip schedule](docs/math/01-skip-samplers-and-radix-slab.md). |

Other bits are reserved. The local option `OCELOT_STREAM_FLAG_COMMITMENT` adds no frame bytes.

<details>
<summary>How can I check a byte count?</summary>

For the default narrow profile, 16 cells plus PinSketch cost `48 + 256 + 16 × 21 = 640` bytes. A further 16 cells cost `20 + 16 × 21 = 356` bytes. Dropping one tag byte saves 16 bytes in each frame.

The [benchmark](BENCHMARKS.md) with 624 cells in batches of 16 uses one anchor without PinSketch and 38 continuations. That costs `48 + 38 × 20 + 624 × 21 = 13,912` bytes before any application reply.

</details>

## One-way set sync

[Writer and reader](src/core/ocelot_sync_wire.cpp) · [Bit lengths](src/internal/ocelot_sync_wire.hpp) · [Header decoder](src/core/ocelot_sync_api.cpp) · [Tiers](src/internal/ocelot_sync_arena.hpp)

| Offset | `OCSY` frame |
| --- | --- |
| 0–3 | `OCSY` |
| 4–5 | Major 1, minor 0 |
| 6 | Key width `K` in bytes, 8, 16 or 32 |
| 7 | Bit 0 for `MOD4`, bit 1 for G24, bits 2–7 for the sender's capacity tier (0–59) |
| 8–11 | `session_tag32` from the session derivation |
| 12–13 | Sequence number, consecutive from 0 |
| 14–15 | `bit_len`, positive number of body bits |
| 16–31 | Only on frame 0, the two 64-bit sums of `DualVtc128` |

The header defines `OCELOT_SYNC_WIRE_MAGIC` for `OCSY`. The two low flag bits are `OCELOT_SYNC_WIRE_STATELESS` and `OCELOT_SYNC_WIRE_G24`.

**Frame length** is `16 + (seq == 0 ? 16 : 0) + ceil(bit_len / 8)` bytes. Bits run least significant first within a byte. Unused high bits in the last byte must be zero.

Records can straddle frames. Deliver frames intact and in order.

The default MTU of 1,408 bytes leaves 1,376 bytes of body in frame 0 and 1,392 in each subsequent full frame. The emitter uses the smaller of buffer capacity and MTU. Nonterminal frames need at least 96 bytes, and the remaining stream must fit the remaining 16-bit sequence space.

### How can I recognize the first frame?

Use the [worked sets](codec_details.md#how-does-one-way-sync-work) with `key_bytes = 8`, `max_keys = max_diff = 8`, `head_moments = 12` and `mtu_bytes = 96`. Select `OCELOT_ORIENT_MOD4` and `OCELOT_STORAGE_NONE`. In this [local example](docs/USAGE.md#how-do-i-send-a-snapshot-in-one-direction), set `flags = OCELOT_SYNC_FLAG_PUBLIC_SESSION`, `session_id[0] = 1` and leave the other fields zero.

```text
4f 43 53 59  01 00 08 01  0e 02 9c e2  00 00 00 02
b7 07 f6 9f  50 bc 5c 75  83 78 3b c2  2a 7b be 21
ab 1d 84 32  3a 47 c2 12  a1 c2 c2 82  06 73 82 c6  …
```

Flags `01` select G12, `MOD4` and tier 0 (1,024). The length `00 02` means 512 bits, or 64 body bytes.

The low nibble of `ab` is `1011` in binary. Read from bit 0 to get parity 1 and check 5. The 48-bit first moment starts **halfway through** that byte.

<details>
<summary>How do I unpack that first moment and payload row?</summary>

Read the 64-bit little-endian word starting at frame offset 32. Shift it right by four bits, then take the low 48 bits. The result is `0x2473a32841da`, the XOR of A's three locators.

| Body bits | Value | Meaning |
| --- | --- | --- |
| 0–3 | `0b` | Parity and check, shown in hex |
| 4–51 | `da 41 28 a3 73 24` | First moment, little-endian bytes |
| 52–67 | `2c 11` | Two weighted payload bytes |
| 68–75 | `2a` | Eight high count bits for direction |

B's locator XOR is `0x310dc64152b7`. Cancel it to get `0x157e6569136d`. The payload bytes likewise become `2c 11 ⊕ a1 a3 = 8d b2`, the first [weighted equation](docs/math/06-grouped-payload-and-orientation.md).

Each moment and row here takes `48 + 16 + 8 = 72` bits. After the four-bit prefix, seven complete records fit in the frame. Its final four bits start the eighth moment, which continues in the next frame.

</details>

<details>
<summary>What goes into the bitstream after the header?</summary>

Let `D` be the sender's `canonical_max_diff`, the first tier at least as large as the requested `max_diff`. Let `P = K − 6` and `g = 12` or `24`. There are `B = D + 640` binary rows, `R = B + 11` total payload rows and `S = 2 × min(32,767, floor(D / 4) + 512)` tree splits.

1. Write one root parity bit and three root check bits.
2. For `r = 1…g` write the 48-bit sum of locator powers `2r − 1`, then payload row `r`.
3. For `r = g + 1…R` write row `r` and add the weight below to an accumulator initially zero. At 100 or more, subtract 100 and write the next split if any remain.
4. Write all remaining splits.

| Row number `r` | `P = 2` | `P = 10` or `26` |
| --- | ---: | ---: |
| Below 128 | 48 | 48 |
| 128–1,023 | 42 | 43 |
| 1,024 and above | 40 | 42 |

A [payload row](docs/math/06-grouped-payload-and-orientation.md) carries `P` bytes. `MOD4` appends eight count bits to each of the first 11 rows and one count bit to each binary row. Its total cost over the complete stream is `B + 88` extra bits.

A [split](docs/math/05-rateless-sync-haar-bch3.md) at child depth `h` sends the low `48 − h` bits of the left routed XOR, two 48-bit sums (powers 3 and 5), then three check bits for `h ≤ 3` or one bit otherwise. Splits alternate between the two trees in breadth-first order.

The complete body has `4 + 48g + 8PR` bits plus the orientation bits and the split lengths. A receiver may finish on any verified prefix.

</details>

## Maps and counts

[Configuration, packing and decoding](src/core/ocelot_kv.cpp) · [Why the first value word is absent](docs/math/07-kv-multiset-and-page-delta-sync.md)

| Offset | `OCKV` anchor, 48 B | `OCKC` continuation, 20 B |
| --- | --- | --- |
| 0–3 | `OCKV` | `OCKC` |
| 4 | `0x20` (major 2 in high nibble, minor 0 in low nibble) | Key width |
| 5 | Key width | Mode flags |
| 6–7 | Mode flags, then zero | Cell count, 1–65,535 |
| 8–11 | Resolved value width as 16 bits, then two zeros | First cell, positive |
| 12–15 | Cell count, positive | First four session ID bytes |
| 16–19 | Start of session ID | Next four session ID bytes |
| 20–31 | Rest of 16-byte ID | — |
| 32–47 | Sender's 128-bit modular sum | — |

Mode bits 0–3 select multiset, variable length, PinSketch and AES-128-MMO respectively. Bits 4–5 give the schedule and bits 6–7 are zero.

**The configuration flag values differ from the wire bits.** Public-session opt-in and commitment tracking are local settings.

The decoded `ocelot_kv_wire_header_t` occupies 52 bytes in C. The parser supplies `cell_start = 0` for an anchor.

Use the returned header length, then skip 256 bytes of odd sums if the anchor carries PinSketch. That option requires key-only maps with four- or eight-byte keys.

### What follows the header?

| Cell offset | Field | Bytes |
| --- | --- | ---: |
| 0 | Count modulo 2³² | 4 |
| 4, 12, 20 | Weighted moments `S₀`, `S₁`, `S₂` | 24 |
| 28 | Weighted upper key words, `U` of them | `8U` |
| `28 + 8U` | Metadata XOR for `VARLEN` only | 4 or 0 |
| After metadata | XOR of the value representation starting at byte 8 | `max(0, V − 8)` |

`V` is the resolved width in bytes. `FIXED` allows 0–512. `VARLEN` allows 16–512, with a configured zero selecting 64.

The `VARLEN` metadata stores the original length in the low 31 bits and an oversize bit at the top. The representation is inline data or a 16-byte digest, padded with zeros to `V`.

Map keys use little-endian chunks of up to eight bytes, while multisets use up to seven bytes per chunk with `V = 0` and `FIXED`. In both cases `U` is the number of chunks after the first. Multiset field words must be less than `2⁶¹ − 1`.

| Key width | Map, fixed 0–8 B | Map, fixed 64 B | Map, variable 64 B | Multiset |
| --- | ---: | ---: | ---: | ---: |
| 4 B | 28 B | 84 B | 88 B | 28 B |
| 8 B | 28 B | 84 B | 88 B | 36 B |
| 16 B | 36 B | 92 B | 96 B | 44 B |
| 32 B | 52 B | 108 B | 112 B | 60 B |

`ocelot_kv_plan` reports the packed size and the anchor size for up to 16 cells. For eight-byte keys and the default variable width, `48 + 16 × 88 = 1,456` bytes. Use `ocelot_kv_frame_bytes` for other ranges.

The internal stride is 64 bytes plus the tail length rounded up to 64 bytes.

## Pages

[Page writer, reader and patch builder](src/core/ocelot_page.cpp) · [Worked byte repair](codec_details.md#what-if-only-one-byte-of-a-page-changes) · [Syndrome equations](docs/math/07-kv-multiset-and-page-delta-sync.md)

Let `Q` be the page size in bytes, `s = Q / 64` the sub-block size and `t` the resolved correction limit. In `PATCH_1RTT` B sends `OCPG` and A replies with `OCPD`. In `ONEWAY_0RTT` A sends `OCPG` directly to B.

| Offset | `OCPG` anchor, 48 B | `OCPG` continuation, 20 B | `OCPD` patch, 32 B header |
| --- | --- | --- | --- |
| 0–3 | `OCPG` | `OCPG` | `OCPD` |
| 4–5 | Major 2, minor 0 | `0x21` marker, flags | Major 2, minor 0 |
| 6–7 | Flags, `t` | `t`, page size in KiB | Flags, `t` |
| 8–11 | `Q` as 16 bits, two zeros | First cell, positive | `Q` as 16 bits, two zeros |
| 12–15 | Cell count | Cell count | Entry count |
| 16–19 | Start of session ID | First four ID bytes | Start of session ID |
| 20–31 | Rest of ID | — | Rest of ID |
| 32–47 | Sender's modular sum | — | Entries start at 32 |

Flags use bit 0 for one-way mode, bit 1 for digest-only patches, bit 2 for AES-128-MMO and bits 4–5 for the schedule. Other bits are zero.

A page continuation uses a **32-bit** cell count and carries the page size in KiB. Its anchor specifies bytes.

### How big is a sketch?

Each cell starts with the same 28 bytes of count and moments as a map cell. Then come the 16-byte page digest XOR and the mode-specific data below.

| Mode | Extra data | Total per cell |
| --- | --- | ---: |
| Tagged patch | 64 tags, two 12-bit tags per three little-endian bytes, first tag in low 12 bits | 140 B |
| Digest-only patch | None | 44 B |
| One-way | `2t` target syndrome rows | `44 + 2ts` B |

In patch mode `t` is 1 (default) or 2. In one-way mode `t` is 1, 2, 4 (default) or 8.

For a sketch of `n` cells, add `n × sketch_cell_bytes` to the appropriate header size. `anchor_sketch_bytes` uses up to 16 cells.

### How do I walk a patch?

Entries are in increasing page-number order. Each begins with a 32-bit page number, one opcode byte, one syndrome-row count, one raw sub-block count and a reserved zero byte.

Unused counts are zero. The opcode here differs from the public result enum.

| Opcode | After the first 8 bytes | Total entry length |
| --- | --- | ---: |
| 1 · Delete | Nothing | 8 B |
| 2 · Sparse | 64-bit mask, 16-byte target digest, `e` raw sub-blocks in increasing index order, `2t` syndrome rows | `32 + (e + 2t)s` B |
| 3 · Full | Target digest and entire page | `24 + Q` B |
| 4 · Zero | Target digest of the new zero page | 24 B |
| 5 · Syndrome | Target digest and `2t` syndrome rows for a digest-only mutation | `24 + 2ts` B |

For a tagged mutation `e` is the population count of the tag-mismatch mask. The [patch builder](src/core/ocelot_page.cpp) sends a sparse entry for 0–28 mismatches and a full entry above that limit. Only residual changes use the correction budget. The final 16 bytes of the frame are a keyed SipHash-2-4-128 integrity tag over the header and entries with the patch domain and entry count.

For one changed sub-block of a 4 KiB page with `t = 1` the whole patch is `32 + 32 + 3 × 64 + 16 = 272` bytes. A patch with no entries still costs 48 bytes. The planner's `max_patch_bytes = 64 + max_dirty_pages × (32 + Q)` is a conservative allocation bound.

## Kernel table

The internal [`OcelotKernelTable`](src/internal/ocelot_kernels.hpp) holds `isa_id`, `isa_name` and 19 function pointers. Static checks require 168 bytes with eight-byte pointers and 84 bytes with four-byte pointers. Offsets here are for **eight-byte pointers**.

Each `ocelot_get_kernels_*` function returns a complete table for one implementation. For example, [`ocelot_get_kernels_scalar`](src/kernels/ocelot_kernels_scalar.cpp) supplies the portable functions. See [dispatch](simd_details.md#which-kernel-will-run) for how a plan selects one.

| Offset | Function pointer | Work | Example caller |
| ---: | --- | --- | --- |
| 16 | `prf_eval_batch` | Item hashes, odd increments, tags, mixed keys and optional verification sum | [Builder](src/core/ocelot_slab_builder.cpp) |
| 24 | `splitmix64_step_batch` | Advance independent skip cursors | [Map](src/core/ocelot_kv.cpp) |
| 32 | `gf64_mul_batch` | Field products, also eight inverses with a null second input | [Field helpers](src/core/ocelot_gf64.hpp) |
| 40 | `gf64_cube_batch` | Cubes for PAIR3 | [Peeler](src/core/ocelot_peel_decoder.cpp) |
| 48 | `gf64_artin_schreier_batch` | Trace test and binary linear solve | [Peeler](src/core/ocelot_peel_decoder.cpp) |
| 56 | `gf64_pinsketch_accum_d32` | Accumulate 32 odd power sums | [PinSketch](src/core/ocelot_pinsketch.cpp) |
| 64 | `gf64_mul_scalar_xor_batch` | Multiply by one coefficient and XOR into a vector | [PinSketch](src/core/ocelot_pinsketch.cpp) |
| 72 | `cells_combine_homomorphic` | Combine stream XOR words, tags and counts | [Builder](src/core/ocelot_slab_builder.cpp) |
| 80 | `ingest_q24_stream` | Fused Beta-schedule ingestion | [Builder](src/core/ocelot_slab_builder.cpp) |
| 88 | `sync_ingest_tile` | Shuffle, locator powers, dense values and verification | [Sync ingestion](src/core/ocelot_sync_ingest.cpp) |
| 96 | `sync_locator_batch` | Regenerate coordinates and dense coefficients | [Payloads](src/core/ocelot_sync_plane2.cpp) |
| 104 | `sync_bch3_batch` | Propose roots for small regions | [Locators](src/core/ocelot_sync_plane1.cpp) |
| 112 | `sync_binary_factor` | Binary pivoting and elimination | [Binary solver](src/core/ocelot_sync_m4ri.cpp) |
| 120 | `sync_binary_backsub` | Express pivots in terms of free columns | [Binary solver](src/core/ocelot_sync_m4ri.cpp) |
| 128 | `sync_recover_tile` | Invert the shuffle and hash original keys | [Commit](src/core/ocelot_sync_commit.cpp) |
| 136 | `kv_moments_batch` | Rank-one field moments | [Map](src/core/ocelot_kv.cpp) |
| 144 | `kv_cells_xor_purity_scan` | Combine or scan cells and return a candidate mask | [Page](src/core/ocelot_page.cpp) |
| 152 | `page_digest_tags_syndromes` | Page digest and optional tags or syndrome rows | [Page](src/core/ocelot_page.cpp) |
| 160 | `page_cauchy0x11d_apply_64b` | Apply a GF(256) coefficient row over sub-blocks | [Page](src/core/ocelot_page.cpp) |

[Runtime selection](src/core/ocelot_dispatch.cpp) · [SIMD guide](simd_details.md) · [Scalar codec](codec_details.md) · [Math overview](math.md)
