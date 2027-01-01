# What does it cost to reconcile two sets?

Suppose two servers each hold a million eight-byte IDs. They have 999,500 in common. **What must cross the network to discover the other 1,000 IDs?**

| Method | A → B | B → A | What B needs |
| --- | ---: | ---: | --- |
| Send A's IDs in full | 8,000,000 B | — | Local comparison, before any protocol overhead |
| Ocelot stream | 13,912 B | 8 B | A local table and a way to stop the stream |
| Ocelot one-way sync | 9,856 B | 0 B | A borrowed sorted array in this run |

The two synthetic workloads use the same sizes but generate their keys separately. The full list is a size calculation. The benchmark adapter for sorted exchange also sends framing and a reply.

[Measurements](#what-was-measured) · [Stream](#where-do-the-stream-bytes-go) · [One-way sync](#how-many-frames-does-one-way-sync-take) · [Applications](#how-does-the-input-change-the-result) · [SIMD](#which-work-gets-faster-with-simd) · [Round trips](#what-if-the-gap-is-unknown) · [Maps and pages](#what-can-i-budget-for-maps-and-pages)

## What was measured?

The set benchmarks ran on an AMD Ryzen Threadripper 9980X using one thread (1T) or eight (8T). The one-way page-repair benchmark ran single-threaded (1T) on both the Threadripper 9980X and an NVIDIA Grace Neoverse-V2. Input generation, actual network transfer and applying a result to a database are outside the timings.

| Saved data | What a row means | Coverage |
| --- | --- | --- |
| [Stream and comparisons](results/ocelot_shootout_9980x.jsonl) | One timed repetition of one adapter and workload | 313 rows in 73 groups, including 185 Ocelot rows in 37 groups |
| [One-way sync](results/ocelot_sync_9980x.jsonl) | One configuration with separate time medians | 194 configurations, G12, capacity 100,000, MTU 1,408 B |
| [One-way page repair](results/ocelot_page_repair.csv) | One configuration across 201 timed 16-page batches (`median`, `p95`, `p99`) | 30 configurations: 4/8/16 KiB pages, `t = 0, 1, 2, 4, 8`, Zen 5 & Grace ARM64 |

All 507 set rows report `ok` and `exact_match`, and the page driver checks each recovered page byte for byte in every trial. It records the wire digest on the first measured trial of each configuration. All 15 pairs of digests match across architectures. The stream comparison includes nine [pinned upstream implementations](bench/competitors.lock) and two controls, `fixed_iblt` and `sorted_exchange`.

All 185 Ocelot stream rows report zero hot allocations. The other adapters leave that counter null.

The [reproduction guide](bench/README.md) gives the inputs, build commands, validators and chart commands. Record machine settings separately when repeating the tests. The files do not contain enough metadata to recover every compiler flag, CPU affinity or warm-up count.

### How should I read the charts?

`d` counts keys in exactly one set, **including both directions**. On these charts, B/d divides protocol bytes by that count.

The width of a raw ID is a useful reference. It is only the cost of listing IDs, without signs or framing, and makes no claim about the best possible compression.

![Bytes per difference versus selected processing time for one million keys and 1,000 differences](docs/charts/ocelot_wire_efficiency.png)

The horizontal axis excludes B's local preparation. For stream it shows the three timers below, while for sync it adds the encoder and decoder medians. Some points compare different thread counts, protocols or knowledge of `d`.

For the million-key example, the RIBLT-Go streaming run used 33,416 bytes including its reply, or **3.39 times** the seven sync datagrams (9,856 bytes). The RIBLT-Go subtotal was 4,174.165 ms for one repetition on one worker. The borrowed-array sync sums were **46.461 ms** on one worker (33.155 + 13.306) and **12.924 ms** on eight (8.974 + 3.950). Dividing gives the 90× and 323× ratios in the [overview](README.md). Receiver preparation for sync adds a separate median of 21.307 or 6.363 ms respectively. These are sums of component medians. End-to-end latency also depends on setup, network delay and how the sender stops.

In the eight-byte panel, **13.30 B/d at 1T** uses 20-byte cells with 24-bit tags. **13.92 B/d at 8T** uses 21-byte cells with 32-bit tags. The 21-byte run also costs 13.92 B/d at 1T.

## Where do the stream bytes go?

A built 2,048 cells and sent 624 in batches of 16. The first frame has a 48-byte header and the next 38 each have a 20-byte header. Each [packed cell](code_math.md#how-big-is-a-cell) holds 21 bytes.

```text
Cells              624 × 21    =  13,104 B
Headers            48 + 38 × 20 =     808 B
A → B                             13,912 B
Reply                                  8 B
Both directions                   13,920 B
```

With 32-byte IDs, 640 cells of 69 bytes plus 48 + 39 × 20 header bytes give **44,988 B**. The reply brings the total to **44,996 B**. `application_bytes` in the Ocelot rows is the size of the recovered ID lists, already represented by the sketch.

### Where does the time go?

For eight-byte keys, parallelizing A reduces its median build from **17.388 to 2.188 ms**. B still takes about 17 ms to build its table. On the 8T run the chart subtotal is **2.404 ms** and the sum of all seven timed operations has a median of **19.619 ms**.

| Key | A threads | Build A (ms) | Build B (ms) | Write (µs) | Read (µs) | Poll (µs) | Copy (µs) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 8 B | 1 | 17.388 | 17.190 | 1.99 | 3.54 | 216.16 | 0.12 |
| 8 B | 8 | 2.188 | 17.212 | 2.08 | 3.69 | 217.87 | 0.09 |
| 32 B | 1 | 30.555 | 30.451 | 9.36 | 5.78 | 309.07 | 1.11 |
| 32 B | 8 | 4.149 | 32.560 | 9.81 | 5.70 | 326.41 | 1.11 |

These are `pair3_aes` medians. The [adapter](bench/adapters/bench_adapter_ocelot.cpp) passes the worker pool only to the encoder. It prepares raw key buffers, the pool and arenas outside the timers.

![Median sender build plus encode plus receiver decode across stream benchmark adapters](docs/charts/ocelot_cpu_speed.png)

<details>
<summary>Which timers do the three- and seven-operation columns use?</summary>

| JSONL field | Ocelot stream measurement | In chart subtotal |
| --- | --- | --- |
| `build_a_ns` | Initialize A and ingest its keys | Yes |
| `build_b_ns` | Initialize B and ingest its keys | No |
| `encode_ns` | Zero, since ingestion builds the sketch | Yes |
| `serialize_ns` | Emit frames | No |
| `deserialize_ns` | Ingest frames, including any local replays | No |
| `decode_ns` | Poll, peel and check the result | Yes |
| `verify_ns` | Copy the differences out | No |

The independent comparison with the true differences is untimed. The harness counts inserts and deletes separately after success. In the 1T eight-byte run the medians divided by 10,000 operations each are 111.8 ns per insert and 112.8 ns per delete.

The [plotter](bench/scripts/plot_ocelot_benchmarks.py) sums the selected timers **within each repetition**, then takes the median. Adding the rounded medians of the individual columns can give a different answer. The seven-timer sum includes work on both machines, which may overlap in a real deployment.

</details>

### Which comparisons use the true gap?

An adapter that sizes a sketch using `d` gets information the peers might lack. For example, `pair3_prefix_aes` uses 752 cells at `d = 1,000` and sends one frame. The progressive `pair3_aes` starts from a capacity chosen by input size and stops after observing the decoder.

<details>
<summary>How are the other adapters sized?</summary>

| Decision | Modes in the saved results |
| --- | --- |
| Use the true gap to size an initial sketch or prefix | `oracle` variants, `pair3_prefix_aes`, `sketch`, `checked_sketch`, `block`, `fixed_prefix`, `circular_ell6` |
| Send symbols progressively | `streaming`, `progressive_prefix`, Ocelot stream modes other than `pair3_prefix_aes` |
| Estimate, extend or exchange ranges | `self_sizing`, `doubling`, `bip330_ext`, `btree_mem`, `vector_unsorted` |
| Exchange the set | `cold_bulk` |

Several progressive [adapters](bench/adapters) use the true gap for a safety cap on generated symbols. The decoder determines the successful stopping point.

`round_trips` counts protocol rounds as defined by each adapter. One recorded round can involve many frames and even zero reply bytes.

Check `short_id_bits` as well as `key_bytes`. In the four-byte workloads XYZ-Sketch uses 30-bit IDs, and in the eight-byte workload Negentropy uses 256-bit IDs. Exact comparison tests the resulting differences on those particular inputs.

</details>

The tables below report both directions together. **T** is the recorded thread count. **3** is the chart subtotal and **7** includes all seven timers.

Rows with one repetition are single observations. [Forced CPU tiers](#which-work-gets-faster-with-simd) have a separate table.

<details>
<summary>Eight-byte keys · one million per side · 1,000 differences</summary>

| Adapter · mode | T | Reps | Bytes | B/d | Rounds | 3 · ms | 7 · ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `minisketch` · `oracle` | 1 | 1 | 8,000 | 8.00 | 1 | 4724.683 | 9310.773 |
| `bulksketch` · `bucket16_oracle` | 1 | 5 | 12,218 | 12.22 | 1 | 24.846 | 48.010 |
| `ocelot` · `pair3_20b_aes` | 1 | 5 | 13,296 | 13.30 | 1 | 17.185 | 34.132 |
| `ocelot` · `pair3_aes` | 1 | 5 | 13,920 | 13.92 | 1 | 17.602 | 34.798 |
| `ocelot` · `pair3_aes` | 8 | 5 | 13,920 | 13.92 | 1 | 2.404 | 19.619 |
| `ocelot` · `pair3_sip` | 1 | 5 | 14,632 | 14.63 | 1 | 21.008 | 41.867 |
| `ocelot` · `pair3_prefix_aes` | 1 | 5 | 15,840 | 15.84 | 1 | 15.095 | 30.175 |
| `ocelot` · `pair3_prefix_aes` | 8 | 5 | 15,840 | 15.84 | 1 | 2.121 | 17.148 |
| `fixed_iblt` · `oracle_135` | 1 | 5 | 27,000 | 27.00 | 1 | 14.672 | 29.273 |
| `riblt_go` · `streaming` | 1 | 1 | 33,416 | 33.42 | 1 | 4174.165 | 4214.131 |
| `riblt_rust_stream` · `streaming` | 1 | 1 | 33,416 | 33.42 | 1 | 4150.250 | 4168.852 |
| `riblt_rust` · `progressive_prefix` | 1 | 5 | 33,800 | 33.80 | 1 | 511.584 | 535.312 |
| `riblt_go` · `sketch` | 1 | 5 | 43,584 | 43.58 | 1 | 152.803 | 304.104 |
| `riblt_rust` · `block` | 1 | 5 | 43,584 | 43.58 | 1 | 412.104 | 435.453 |
| `riblet` · `streaming` | 1 | 1 | 44,999 | 45.00 | 1 | 3307.850 | 3570.332 |
| `riblt_rust_stream` · `checked_sketch` | 1 | 5 | 46,176 | 46.18 | 1 | 123.016 | 247.721 |
| `riblet` · `fixed_prefix` | 1 | 5 | 60,677 | 60.68 | 1 | 457.384 | 911.888 |
| `fixed_iblt` · `doubling` | 1 | 5 | 61,008 | 61.01 | 7 | 94.844 | 189.736 |
| `self_sizing` · `self_sizing` | 1 | 5 | 70,192 | 70.19 | 2 | 37.349 | 75.117 |
| `negentropy` · `btree_mem` | 1 | 5 | 1,350,773 | 1350.77 | 3 | 369.176 | 687.084 |
| `negentropy` · `vector_unsorted` | 1 | 5 | 1,350,773 | 1350.77 | 3 | 104.335 | 178.072 |
| `sorted_exchange` · `cold_bulk` | 1 | 5 | 8,004,016 | 8004.02 | 1 | 114.945 | 243.143 |

</details>

<details>
<summary>32-byte keys · one million per side · 1,000 differences</summary>

| Adapter · mode | T | Reps | Bytes | B/d | Rounds | 3 · ms | 7 · ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ocelot` · `pair3_aes` | 1 | 5 | 44,996 | 45.00 | 1 | 30.864 | 61.331 |
| `ocelot` · `pair3_aes` | 8 | 5 | 44,996 | 45.00 | 1 | 4.476 | 37.053 |
| `ocelot` · `pair3_sip` | 1 | 5 | 46,120 | 46.12 | 1 | 40.254 | 79.843 |
| `ocelot` · `pair3_prefix_aes` | 1 | 5 | 51,936 | 51.94 | 1 | 28.091 | 55.617 |
| `ocelot` · `pair3_prefix_aes` | 8 | 5 | 51,936 | 51.94 | 1 | 3.952 | 33.535 |
| `fixed_iblt` · `oracle_135` | 1 | 3 | 59,400 | 59.40 | 1 | 17.039 | 34.006 |
| `riblt_go` · `sketch` | 1 | 3 | 87,168 | 87.17 | 1 | 299.336 | 598.803 |
| `riblt_rust` · `block` | 1 | 3 | 87,168 | 87.17 | 1 | 832.966 | 886.313 |
| `riblet` · `fixed_prefix` | 1 | 3 | 104,264 | 104.26 | 1 | 629.630 | 1259.348 |
| `negentropy` · `btree_mem` | 1 | 3 | 1,342,527 | 1342.53 | 3 | 382.739 | 713.982 |
| `negentropy` · `vector_unsorted` | 1 | 3 | 1,342,527 | 1342.53 | 3 | 134.888 | 209.424 |

</details>

## How many frames does one-way sync take?

The sender can emit consecutive frames without feedback. The [harness](bench/sync/bench_ocelot_sync.cpp) reports the prefix present when B first verifies at a scheduled poll. A real sender that keeps transmitting can put more bytes in flight.

Every frame in this dataset is 1,408 bytes. The first includes 32 bytes of overhead and each subsequent frame includes 16. For seven frames, **9,856 − 32 − 6 × 16 = 9,728 payload bytes**.

Here are selected **eight-byte, borrowed, 8T** results. Even an exact match at `d = 0` consumes one full frame with this policy.

| d | Frames | All bytes | Body B | B/d | A (ms) | B setup (ms) | Decode (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 1 | 1,408 | 1,376 | — | 9.349 | 6.331 | 2.622 |
| 100 | 1 | 1,408 | 1,376 | 14.08 | 9.258 | 6.326 | 3.170 |
| 1,000 | 7 | 9,856 | 9,728 | 9.86 | 8.974 | 6.363 | 3.950 |
| 10,000 | 67 | 94,336 | 93,248 | 9.43 | 9.195 | 6.306 | 13.358 |
| 100,000 | 660 | 929,280 | 918,704 | 9.29 | 12.127 | 6.330 | 55.788 |

![Sync body bytes divided by the raw ID bytes and receiver decode time, from 100 through 100,000 differences](docs/charts/ocelot_sync_rateless.png)

The efficiency plot divides **body bytes by the product of d and key width**. The table divides **all transmitted bytes by d**. The decode plot omits B's setup.

At `d = 1,000` with 32-byte keys, the borrowed run sends 25 frames, or 35,200 bytes including 34,784 body bytes.

<details>
<summary>What triggers a poll, and which costs are timed?</summary>

The configured set size is 1,000,000. Half the differences belong to A, rounded up. The shared count is 1,000,000 minus the larger directional count, so B has one fewer key for an odd gap.

The `blind_geom16` schedule polls after the first frame. After `NEED_INPUT` it waits for at least `max(1,392, floor(body bytes so far / 16))` additional body bytes. Polling on frame boundaries can overshoot the shortest decodable prefix.

At exhaustion the scheduler can try once more if untested input remains.

| Timer | What it includes |
| --- | --- |
| A · `encode_median_ns` | Encoder initialization, ingest and successful frame writes |
| B setup · `local_ingest_median_ns` | Decoder initialization plus local ingest or binding and validating a sorted view |
| Decode · `decode_median_ns` | Frame ingestion and polling, including verification in the codec |

The 8T runs supply executors on both sides. The program allocates buffers and prepares sorted inputs before timing. It extracts the two lists and compares them to ground truth afterward.

Each timer has its own median. The default is five repetitions, but the stored rows omit the count and the individual samples. Their sum cannot tell you the median elapsed time for a complete session.

</details>

### Does B need an index?

**Borrowed** uses a caller-owned sorted array for membership. **Owned** builds an index inside the decoder workspace. **Stateless** reads local keys to build the sketch and uses wire information to recover signs, so it needs no retained membership index.

These are planned **bytes**, with `max_diff = 100,000`. The encoder and decoder columns exclude worker scratch and the owned index. The owned measurement is single-threaded.

| Key | Mode | Encoder | Decoder | Decoder + 8T scratch | Index |
| --- | --- | ---: | ---: | ---: | ---: |
| 8 B | borrowed | 4,098,816 | 11,184,192 | 13,019,200 | 0 |
| 8 B | stateless | 4,492,032 | 11,284,864 | 13,119,872 | 0 |
| 32 B | borrowed | 14,055,808 | 14,477,248 | 16,312,256 | 0 |
| 32 B | stateless | 14,549,696 | 14,680,768 | 16,515,776 | 0 |
| 8 B | owned | 4,098,816 | 11,184,192 | — | 37,748,736 |

At 8T, encoder scratch adds 917,504 bytes and decoder scratch adds 1,835,008 bytes. The largest **decoder plus scratch** in these results is 16,515,776 bytes, below 16 MiB (16,777,216 bytes).

This limit excludes the optional index, key storage, input and output buffers, stacks and the sender. For instance, the 8-byte owned run reserves another 36 MiB for an index sized for 1,100,064 keys. [Plan for your own inputs](docs/USAGE.md#how-much-memory-do-i-need).

### What happens between the plotted points?

Each pair below reads **borrowed / stateless**. Times are separate medians in milliseconds.

The framed columns often agree because either prefix fits in the same number of full frames. The extra sign information can also change when decoding succeeds.

<details>
<summary>Eight-byte keys · eight threads · all 26 gap sizes</summary>

| d | Framed B | Body B | A (ms) | B setup (ms) | Decode (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0 | 1,408 / 1,408 | 1,376 / 1,376 | 9.349 / 10.211 | 6.331 / 6.665 | 2.622 / 3.817 |
| 1 | 1,408 / 1,408 | 1,376 / 1,376 | 9.343 / 9.956 | 6.329 / 6.629 | 3.073 / 3.478 |
| 2 | 1,408 / 1,408 | 1,376 / 1,376 | 9.283 / 9.917 | 6.323 / 6.631 | 3.039 / 3.495 |
| 3 | 1,408 / 1,408 | 1,376 / 1,376 | 9.447 / 10.178 | 6.313 / 6.642 | 2.921 / 3.442 |
| 10 | 1,408 / 1,408 | 1,376 / 1,376 | 9.554 / 10.101 | 6.320 / 6.643 | 3.081 / 3.433 |
| 11 | 1,408 / 1,408 | 1,376 / 1,376 | 9.438 / 10.117 | 6.334 / 6.648 | 3.031 / 3.374 |
| 12 | 1,408 / 1,408 | 1,376 / 1,376 | 9.299 / 9.975 | 6.371 / 6.631 | 2.948 / 3.485 |
| 13 | 1,408 / 1,408 | 1,376 / 1,376 | 9.591 / 10.018 | 6.341 / 6.643 | 3.063 / 3.422 |
| 22 | 1,408 / 1,408 | 1,376 / 1,376 | 9.464 / 10.109 | 6.346 / 6.619 | 3.144 / 3.623 |
| 24 | 1,408 / 1,408 | 1,376 / 1,376 | 9.283 / 9.979 | 6.302 / 6.658 | 3.077 / 3.486 |
| 25 | 1,408 / 1,408 | 1,376 / 1,376 | 9.466 / 10.262 | 6.318 / 6.639 | 3.104 / 3.579 |
| 100 | 1,408 / 1,408 | 1,376 / 1,376 | 9.258 / 9.833 | 6.326 / 6.612 | 3.170 / 3.593 |
| 350 | 4,224 / 4,224 | 4,160 / 4,160 | 9.254 / 10.080 | 6.301 / 6.629 | 3.422 / 3.775 |
| 700 | 7,040 / 7,040 | 6,944 / 6,944 | 8.910 / 10.030 | 6.331 / 6.624 | 3.841 / 4.074 |
| 1,000 | 9,856 / 9,856 | 9,728 / 9,728 | 8.974 / 9.964 | 6.363 / 6.657 | 3.950 / 4.445 |
| 1,500 | 15,488 / 15,488 | 15,296 / 15,296 | 8.962 / 9.727 | 6.326 / 6.604 | 4.752 / 5.516 |
| 2,048 | 19,712 / 19,712 | 19,472 / 19,472 | 9.218 / 9.743 | 6.648 / 6.631 | 5.460 / 5.749 |
| 2,186 | 21,120 / 21,120 | 20,864 / 20,864 | 9.051 / 9.786 | 6.454 / 6.642 | 6.127 / 5.852 |
| 2,400 | 22,528 / 22,528 | 22,256 / 22,256 | 9.205 / 9.724 | 6.338 / 6.646 | 5.031 / 5.902 |
| 3,000 | 29,568 / 29,568 | 29,216 / 29,216 | 9.282 / 9.738 | 6.354 / 6.619 | 5.392 / 6.555 |
| 4,096 | 38,016 / 38,016 | 37,568 / 37,568 | 9.390 / 9.806 | 6.347 / 6.630 | 6.279 / 6.874 |
| 10,000 | 94,336 / 94,336 | 93,248 / 93,248 | 9.195 / 10.281 | 6.306 / 6.640 | 13.358 / 13.891 |
| 36,721 | 323,840 / 344,960 | 320,144 / 341,024 | 10.199 / 10.823 | 6.350 / 6.633 | 27.530 / 38.788 |
| 50,000 | 471,680 / 471,680 | 466,304 / 466,304 | 10.656 / 11.452 | 6.328 / 6.665 | 28.950 / 28.994 |
| 75,000 | 682,880 / 682,880 | 675,104 / 675,104 | 11.373 / 12.353 | 6.343 / 6.636 | 63.369 / 42.741 |
| 100,000 | 929,280 / 929,280 | 918,704 / 918,704 | 12.127 / 13.027 | 6.330 / 6.669 | 55.788 / 54.472 |

</details>

<details>
<summary>32-byte keys · eight threads · all 26 gap sizes</summary>

| d | Framed B | Body B | A (ms) | B setup (ms) | Decode (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0 | 1,408 / 1,408 | 1,376 / 1,376 | 12.171 / 13.412 | 8.304 / 7.836 | 4.479 / 5.596 |
| 1 | 1,408 / 1,408 | 1,376 / 1,376 | 12.036 / 13.342 | 8.317 / 7.818 | 4.478 / 5.708 |
| 2 | 1,408 / 1,408 | 1,376 / 1,376 | 12.096 / 13.337 | 8.326 / 7.818 | 4.557 / 5.536 |
| 3 | 1,408 / 1,408 | 1,376 / 1,376 | 12.093 / 13.333 | 8.286 / 7.802 | 4.664 / 5.745 |
| 10 | 1,408 / 1,408 | 1,376 / 1,376 | 12.212 / 13.259 | 8.304 / 7.797 | 4.482 / 5.798 |
| 11 | 1,408 / 1,408 | 1,376 / 1,376 | 12.025 / 13.619 | 8.216 / 7.811 | 4.488 / 5.600 |
| 12 | 1,408 / 1,408 | 1,376 / 1,376 | 12.044 / 13.345 | 8.285 / 7.839 | 4.572 / 5.756 |
| 13 | 1,408 / 1,408 | 1,376 / 1,376 | 12.093 / 13.248 | 8.265 / 7.798 | 4.498 / 5.718 |
| 22 | 1,408 / 1,408 | 1,376 / 1,376 | 12.010 / 13.385 | 8.257 / 7.797 | 4.583 / 5.669 |
| 24 | 1,408 / 1,408 | 1,376 / 1,376 | 12.099 / 13.402 | 8.270 / 7.783 | 4.498 / 5.737 |
| 25 | 1,408 / 1,408 | 1,376 / 1,376 | 11.855 / 13.280 | 8.298 / 7.809 | 4.745 / 5.698 |
| 100 | 5,632 / 4,224 | 5,552 / 4,160 | 12.028 / 13.369 | 8.305 / 7.873 | 4.696 / 5.748 |
| 350 | 12,672 / 12,672 | 12,512 / 12,512 | 11.967 / 13.072 | 8.283 / 7.807 | 4.999 / 6.236 |
| 700 | 23,936 / 23,936 | 23,648 / 23,648 | 11.881 / 12.950 | 8.299 / 7.802 | 5.624 / 6.895 |
| 1,000 | 35,200 / 35,200 | 34,784 / 34,784 | 11.988 / 13.090 | 8.392 / 7.959 | 6.464 / 6.983 |
| 1,500 | 50,688 / 54,912 | 50,096 / 54,272 | 11.782 / 13.093 | 8.282 / 7.827 | 6.542 / 8.092 |
| 2,048 | 71,808 / 71,808 | 70,976 / 70,976 | 11.838 / 13.130 | 8.274 / 7.814 | 7.961 / 9.093 |
| 2,186 | 77,440 / 77,440 | 76,544 / 76,544 | 11.869 / 13.303 | 8.234 / 7.833 | 7.947 / 8.928 |
| 2,400 | 83,072 / 83,072 | 82,112 / 82,112 | 12.154 / 13.480 | 8.290 / 8.032 | 8.154 / 8.810 |
| 3,000 | 101,376 / 101,376 | 100,208 / 100,208 | 12.274 / 13.261 | 8.270 / 7.816 | 7.726 / 8.742 |
| 4,096 | 140,800 / 140,800 | 139,184 / 139,184 | 12.193 / 13.316 | 8.299 / 7.742 | 9.612 / 10.937 |
| 10,000 | 344,960 / 344,960 | 341,024 / 341,024 | 12.812 / 14.232 | 8.216 / 7.808 | 15.505 / 16.682 |
| 36,721 | 1,261,568 / 1,261,568 | 1,247,216 / 1,247,216 | 15.623 / 17.631 | 8.287 / 7.824 | 44.058 / 45.224 |
| 50,000 | 1,712,128 / 1,712,128 | 1,692,656 / 1,692,656 | 17.262 / 19.191 | 8.321 / 7.809 | 36.607 / 36.995 |
| 75,000 | 2,620,288 / 2,620,288 | 2,590,496 / 2,590,496 | 20.509 / 22.402 | 8.261 / 7.926 | 73.000 / 73.961 |
| 100,000 | 3,342,592 / 3,342,592 | 3,304,592 / 3,304,592 | 23.069 / 24.928 | 8.359 / 7.876 | 63.536 / 66.453 |

</details>

<details>
<summary>One thread · AVX512_GFNI_VAES · both widths and the owned index</summary>

**Eight-byte IDs, borrowed / stateless**

| d | Framed B | Body B | A (ms) | B setup (ms) | Decode (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0 | 1,408 / 1,408 | 1,376 / 1,376 | 33.125 / 38.547 | 21.332 / 24.166 | 12.039 / 13.801 |
| 10 | 1,408 / 1,408 | 1,376 / 1,376 | 33.620 / 37.659 | 21.325 / 24.002 | 12.085 / 13.660 |
| 100 | 1,408 / 1,408 | 1,376 / 1,376 | 33.161 / 37.738 | 21.384 / 23.951 | 12.301 / 13.690 |
| 1,000 | 9,856 / 9,856 | 9,728 / 9,728 | 33.155 / 37.949 | 21.307 / 24.039 | 13.306 / 14.730 |
| 10,000 | 94,336 / 94,336 | 93,248 / 93,248 | 33.636 / 38.095 | 21.350 / 24.067 | 26.999 / 27.687 |
| 100,000 | 929,280 / 929,280 | 918,704 / 918,704 | 36.174 / 40.649 | 21.317 / 24.035 | 118.918 / 109.145 |

**32-byte IDs, borrowed / stateless**

| d | Framed B | Body B | A (ms) | B setup (ms) | Decode (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0 | 1,408 / 1,408 | 1,376 / 1,376 | 45.789 / 51.460 | 29.206 / 32.780 | 18.403 / 21.440 |
| 10 | 1,408 / 1,408 | 1,376 / 1,376 | 45.928 / 51.711 | 30.261 / 30.754 | 17.839 / 21.570 |
| 100 | 5,632 / 4,224 | 5,552 / 4,160 | 45.815 / 51.665 | 29.458 / 31.588 | 18.034 / 21.640 |
| 1,000 | 35,200 / 35,200 | 34,784 / 34,784 | 46.061 / 52.207 | 29.492 / 32.039 | 19.634 / 22.974 |
| 10,000 | 344,960 / 344,960 | 341,024 / 341,024 | 47.896 / 53.478 | 30.026 / 30.894 | 34.942 / 36.601 |
| 100,000 | 3,342,592 / 3,342,592 | 3,304,592 / 3,304,592 | 57.851 / 64.132 | 30.261 / 30.899 | 137.404 / 128.859 |

**Eight-byte IDs, owned index**

| d | Frames | All bytes | Body B | B/d | A (ms) | B setup (ms) | Decode (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 1 | 1,408 | 1,376 | — | 33.390 | 39.408 | 12.060 |
| 10 | 1 | 1,408 | 1,376 | 140.80 | 33.240 | 39.263 | 12.299 |
| 100 | 1 | 1,408 | 1,376 | 14.08 | 33.248 | 40.074 | 12.411 |
| 1,000 | 7 | 9,856 | 9,728 | 9.86 | 33.254 | 39.860 | 13.313 |
| 10,000 | 67 | 94,336 | 93,248 | 9.43 | 33.593 | 39.670 | 26.594 |
| 100,000 | 660 | 929,280 | 918,704 | 9.29 | 36.384 | 40.110 | 113.899 |

</details>

## How does the input change the result?

![Synthetic short IDs, timestamp distributions, mempool churn and writer bursts](docs/charts/ocelot_profiles.png)

The [four profiles](bench/README.md#which-input-should-i-use) model application inputs with synthetic keys and timestamps. Each distribution has its own seed. The measurements describe these particular datasets, without a live Bitcoin node, relay, database or CRDT.

- **Short IDs.** At `d = 16` the plain stream finished in 384 bytes, or 640 bytes with PinSketch. At `d = 64` the gap already exceeds the capacity of the 32 odd sums alone.
- **Timestamps.** Negentropy's tree and Ocelot used 35,052 and 44,996 bytes for ten clustered gaps, compared with 785,981 and 43,872 for uniform timestamps. Ocelot hashes the keys independently of timestamp order.
- **Churn.** The 250,000-key stream sent 27,448 bytes including the reply. Updating the live table afterward is timed separately from reconciling the original sets.
- **Writer bursts.** For 500 differences in 32-byte IDs, the stream used 21,392 bytes. Transferring the changes those IDs name costs extra.

<details>
<summary>Four-byte IDs · 210 and 4,096 keys per side · times in microseconds</summary>

**210 keys, 16 differences**

| Adapter · mode | T | Reps | Bytes | B/d | Rounds | 3 · µs | 7 · µs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `minisketch` · `oracle` | 1 | 3 | 64 | 4.00 | 1 | 34.59 | 47.24 |
| `minisketch` · `bip330_ext` | 1 | 3 | 72 | 4.50 | 2 | 40.20 | 57.67 |
| `bulksketch` · `single_oracle` | 1 | 3 | 155 | 9.69 | 1 | 18.92 | 20.32 |
| `xyz_sketch` · `circular_ell6` | 1 | 5 | 184 | 11.50 | 1 | 7.96 | 12.61 |
| `ocelot` · `pair3_aes` | 1 | 5 | 384 | 24.00 | 1 | 5.41 | 9.15 |
| `ocelot` · `pair3_pkt0_aes` | 1 | 5 | 640 | 40.00 | 1 | 33.99 | 40.97 |

**4,096 keys, 64 differences**

| Adapter · mode | T | Reps | Bytes | B/d | Rounds | 3 · µs | 7 · µs |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `xyz_sketch` · `circular_ell6` | 1 | 5 | 460 | 7.19 | 1 | 94.35 | 173.54 |
| `minisketch` · `bip330_ext` | 1 | 3 | 680 | 10.63 | 2 | 4739.52 | 9034.42 |
| `ocelot` · `pair3_aes` | 1 | 5 | 1,332 | 20.81 | 1 | 76.71 | 146.71 |
| `ocelot` · `pair3_pkt0_aes` | 1 | 5 | 1,588 | 24.81 | 1 | 124.45 | 243.96 |
| `riblt_go` · `streaming` | 1 | 3 | 1,908 | 29.81 | 1 | 3610.97 | 3679.55 |

</details>

<details>
<summary>32-byte IDs · 100,000 keys per side · 1,000 differences</summary>

**Recent timestamps**

| Adapter · mode | T | Reps | Bytes | B/d | Rounds | 3 · ms | 7 · ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ocelot` · `pair3_aes` | 1 | 5 | 46,120 | 46.12 | 1 | 3.132 | 6.003 |
| `ocelot` · `pair3_aes` | 8 | 5 | 46,120 | 46.12 | 1 | 0.705 | 3.817 |
| `negentropy` · `btree_mem` | 1 | 3 | 123,505 | 123.50 | 3 | 22.494 | 42.283 |
| `negentropy` · `vector_unsorted` | 1 | 3 | 123,505 | 123.50 | 3 | 8.818 | 14.149 |

**Ten historical gaps**

| Adapter · mode | T | Reps | Bytes | B/d | Rounds | 3 · ms | 7 · ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `negentropy` · `btree_mem` | 1 | 3 | 35,052 | 35.05 | 3 | 20.303 | 39.849 |
| `ocelot` · `pair3_aes` | 1 | 5 | 44,996 | 45.00 | 1 | 3.125 | 5.992 |
| `ocelot` · `pair3_aes` | 8 | 5 | 44,996 | 45.00 | 1 | 0.702 | 3.831 |

**Uniform timestamps**

| Adapter · mode | T | Reps | Bytes | B/d | Rounds | 3 · ms | 7 · ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ocelot` · `pair3_aes` | 1 | 5 | 43,872 | 43.87 | 1 | 3.130 | 6.004 |
| `ocelot` · `pair3_aes` | 8 | 5 | 43,872 | 43.87 | 1 | 0.693 | 3.797 |
| `negentropy` · `btree_mem` | 1 | 3 | 785,981 | 785.98 | 2 | 30.698 | 50.352 |

</details>

<details>
<summary>Churn and writer bursts</summary>

**Eight-byte IDs, 250,000 keys per side, 2,000 differences, 2,000 later updates**

| Adapter · mode | T | Reps | Bytes | B/d | Rounds | 3 · ms | 7 · ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ocelot` · `pair3_aes` | 1 | 5 | 27,448 | 13.72 | 1 | 4.706 | 8.946 |
| `ocelot` · `pair3_aes` | 8 | 5 | 27,448 | 13.72 | 1 | 1.043 | 5.649 |
| `riblt_go` · `sketch` | 1 | 3 | 86,784 | 43.39 | 1 | 43.186 | 84.084 |
| `self_sizing` · `self_sizing` | 1 | 3 | 133,456 | 66.73 | 2 | 9.587 | 19.289 |

**32-byte IDs, 100,000 keys per side, 500 differences, ten writer bursts**

| Adapter · mode | T | Reps | Bytes | B/d | Rounds | 3 · ms | 7 · ms |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| `ocelot` · `pair3_aes` | 1 | 5 | 21,392 | 42.78 | 1 | 3.003 | 5.868 |
| `ocelot` · `pair3_aes` | 8 | 5 | 21,392 | 42.78 | 1 | 0.552 | 3.670 |
| `riblt_rust_stream` · `streaming` | 1 | 3 | 32,264 | 64.53 | 1 | 176.975 | 179.839 |

</details>

## Which work gets faster with SIMD?

The chart isolates **single-threaded stream construction at A**. For eight-byte keys the forced scalar and AVX-512 with GFNI and VAES builds took 305.192 ms and 16.946 ms respectively. Both sent 13,912 bytes before the reply.

![Single-threaded stream sender build times at six x86 CPU tiers](docs/charts/ocelot_isa_scaling.png)

Other steps scale differently. At the same gap and width, sync decode took 15.483 ms and 13.306 ms on those tiers. See [how the kernels divide the work](simd_details.md).

<details>
<summary>Both APIs · forced tiers · one thread · 1,000 differences</summary>

Times are in milliseconds. A and B are the two setup timers for stream. For borrowed sync, A also includes writing frames and B covers local preparation.

The stream comparison uses `pair3_aes`. An explicitly selected tier is a separate run from automatic dispatch.

**Eight-byte keys**

| Tier | Stream A | Stream B | Stream poll | Sync A | Sync B | Sync decode |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `SCALAR` | 305.192 | 305.651 | 1.194 | 180.001 | 167.801 | 15.483 |
| `SSSE3` | 157.764 | 157.635 | 0.509 | 270.081 | 258.337 | 14.833 |
| `AVX2` | 40.857 | 40.843 | 0.310 | 70.555 | 58.632 | 13.320 |
| `AVX2_GFNI` | 39.107 | 39.046 | 0.265 | 59.425 | 47.374 | 13.326 |
| `AVX512` | 17.821 | 17.826 | 0.244 | 45.608 | 33.705 | 13.278 |
| `AVX512_GFNI_VAES` | 16.946 | 16.888 | 0.215 | 33.155 | 21.307 | 13.306 |

**32-byte keys**

| Tier | Stream A | Stream B | Stream poll | Sync A | Sync B | Sync decode |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `SCALAR` | 971.384 | 970.312 | 2.498 | 359.329 | 337.107 | 21.965 |
| `SSSE3` | 425.231 | 427.873 | 1.037 | 278.034 | 261.192 | 21.148 |
| `AVX2` | 54.387 | 54.558 | 0.386 | 77.612 | 60.937 | 20.124 |
| `AVX2_GFNI` | 47.877 | 47.553 | 0.344 | 72.118 | 55.948 | 19.649 |
| `AVX512` | 33.181 | 33.446 | 0.333 | 52.810 | 36.760 | 19.599 |
| `AVX512_GFNI_VAES` | 30.269 | 30.117 | 0.299 | 46.061 | 29.492 | 19.634 |

</details>

## What if the gap is unknown?

![Model of bytes and round trips for 100,000 synthetic gaps of 1–4,096 eight-byte IDs](docs/charts/ocelot_protocol_rtt_bandwidth.png)

This chart is a **model**. It asks what happens when half the sessions differ by 1–64 IDs, 30% by 65–512 and 20% by 513–4,096. It samples 100,000 gaps logarithmically within those ranges.

The wire statistic is total modeled bytes divided by total differences. Large gaps carry more weight.

The curve spreads discrete round-trip counts out for readability. Its height represents bandwidth density, so it cannot be read as a probability of seeing a particular latency.

The wire chart's “0 RTT” describes zero feedback. The model charges 0.5 RTT for a one-way trip, assuming symmetric delays. Neither figure includes link throughput, congestion, loss or application processing.

<details>
<summary>How are the intermediate points estimated?</summary>

The [plotting code](bench/scripts/plot_ocelot_benchmarks.py) uses seed `0x0CE10720`. It checks selected values at 1,000 differences against the saved runs.

| Method | Model for eight-byte keys |
| --- | --- |
| Sync | Interpolate the borrowed frame counts, round up and multiply by 1,408. |
| Stream | Round `392 + 13.528 × d` to bytes and charge one round. |
| RIBLT | Round `1.392 × d` up to at least 16 symbols of 24 bytes, plus eight reply bytes. |
| Minisketch | Double a starting capacity of 16 or 512 until it covers `d`. Charge eight bytes per unit of final capacity and per extension request. |
| Fixed IBLT | Start at 24 cells, double toward `max(9, ceil(1.35 × d))` and charge for every table at 20 bytes per cell plus extension requests. |

The stream line joins a million-key uniform run at `d = 1,000` and a 250,000-key churn run at `d = 2,000`. It smooths over frame boundaries and extrapolates beyond both samples. Use the [frame sizes](code_math.md) when budgeting an actual transfer.

</details>

## What can I budget for maps and pages?

For maps, signed counts and single-cell page exchanges, the following are **wire-size examples** from the layouts and [runnable programs](docs/USAGE.md). Measured single-core one-way page-repair latencies and wire costs follow below; the repository does not compare against WAL shipping or rsync.

| Configuration | Calculation | Bytes |
| --- | --- | ---: |
| Map, 8-byte key, variable values up to 32 bytes inline, 16 cells | `48 + 16 × 56` | 944 |
| Map, same key with 64 bytes inline, 16 cells | `48 + 16 × 88` | 1,456 |
| Signed multiset, 8-byte key, 16 cells | `48 + 16 × 36` | 624 |
| Tagged page sketch, one cell | `48 + 140` | 188 |
| Patch, one changed 64-byte sub-block, `t = 1` | `32 + 32 + 3 × 64 + 16` | 272 |
| One-way page sketch, one cell, 4 KiB page, `t = 1` | `48 + 44 + 2 × 64` | 220 |

The map program also sends a separate 32-byte commitment. Oversize values need an application fetch. More differences may need more cells.

For the single-byte [page example](docs/USAGE.md#how-do-i-patch-database-pages), tagged repair costs **188 + 272 = 460 bytes** across both directions. With one-way repair the sketch already contains the two syndrome rows. Budget for a full page fetch if recovery fails.

### One-way 0-RTT page repair (`ocelot_page_sync_apply`)

[The page-repair benchmark](bench/page/bench_ocelot_page_repair.cpp) measures single-threaded receiver verification and sub-block repair in `OCELOT_PAGE_MODE_ONEWAY_0RTT` across **AMD Ryzen Threadripper 9980X** (`AVX512_GFNI_VAES`) and **NVIDIA Grace Neoverse-V2** (`NEON_PMULL`). Each batch holds 16 pages of 4, 8 or 16 KiB (64 sub-blocks of 64, 128 or 256 bytes). The sender prepares a 16-cell anchor frame followed by four-cell continuations. `wire_sketch_bytes_per_page` counts the consumed prefix per page, including headers and any retries. The timer covers the receiver’s frame loop, including wire hashing on the first measured trial and any retry loops over frames. Both peers ingest their local pages outside the timer. Each timing sample is the batch total divided by 16.

At `t = 0` all 16 pages match (`subpage_correct_t = 1`), so the 16-cell anchor cancels to zero with no local page reads during `apply`. At `t = 1, 2, 4, 8` every page in the batch has `t` densely corrupted sub-blocks (`subpage_correct_t = t`), exercising sketch peeling, shared-locator GF(256) (`0x11D`) root stripping and triangular solve, page lookup, delta application, and whole-page 128-bit AES-128-MMO digest verification. Here `t` denotes the number of damaged blocks. The configured correction budget is at least one. The Grace results use NEON with PMULL enabled. First-trial wire FNV-1a digests in [`results/ocelot_page_repair.csv`](results/ocelot_page_repair.csv) are bit-identical between x86-64 and ARM64 across all 15 configurations.

![Ocelot Page Repair](docs/charts/ocelot_page_repair.png)

| Page | `t` | Cell B | Wire B/page | Zen 5 `p50` (`p95` / `p99`) µs | Zen 5 GB/s (`k pages/s`) | Grace `p50` (`p95` / `p99`) µs | Grace GB/s (`k pages/s`) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 4 KiB | 0 | 172 | 175.00 | 0.022 (0.023 / 0.024) | — (45,584.05) | 0.034 (0.036 / 0.040) | — (29,411.76) |
| 4 KiB | 1 | 172 | 307.75 | 1.520 (2.110 / 2.502) | 2.694 (657.73) | 1.946 (2.596 / 2.974) | 2.105 (513.87) |
| 4 KiB | 2 | 300 | 531.75 | 1.845 (2.581 / 3.610) | 2.221 (542.12) | 2.458 (3.230 / 4.494) | 1.666 (406.82) |
| 4 KiB | 4 | 556 | 979.75 | 2.423 (3.270 / 6.011) | 1.690 (412.71) | 3.456 (4.576 / 8.028) | 1.185 (289.35) |
| 4 KiB | 8 | 1,068 | 1,875.75 | 3.916 (5.167 / 5.827) | 1.046 (255.37) | 5.924 (7.564 / 8.616) | 0.691 (168.80) |
| 8 KiB | 0 | 300 | 303.00 | 0.037 (0.038 / 0.038) | — (27,118.64) | 0.046 (0.048 / 0.050) | — (21,739.13) |
| 8 KiB | 1 | 300 | 531.75 | 1.913 (2.571 / 2.916) | 4.283 (522.77) | 2.610 (3.368 / 3.800) | 3.139 (383.14) |
| 8 KiB | 2 | 556 | 979.75 | 2.384 (3.041 / 4.048) | 3.436 (419.43) | 3.432 (4.324 / 5.468) | 2.387 (291.37) |
| 8 KiB | 4 | 1,068 | 1,875.75 | 3.505 (5.242 / 6.364) | 2.338 (285.34) | 5.264 (7.670 / 8.936) | 1.556 (189.97) |
| 8 KiB | 8 | 2,092 | 3,667.75 | 5.965 (7.671 / 8.995) | 1.373 (167.64) | 9.354 (11.972 / 13.574) | 0.876 (106.91) |
| 16 KiB | 0 | 556 | 559.00 | 0.046 (0.051 / 0.057) | — (21,592.44) | 0.072 (0.084 / 0.086) | — (13,888.89) |
| 16 KiB | 1 | 556 | 979.75 | 2.741 (3.683 / 6.646) | 5.978 (364.84) | 3.926 (5.106 / 8.856) | 4.173 (254.71) |
| 16 KiB | 2 | 1,068 | 1,875.75 | 3.753 (5.037 / 5.459) | 4.365 (266.44) | 5.580 (7.372 / 8.004) | 2.936 (179.21) |
| 16 KiB | 4 | 2,092 | 3,667.75 | 5.834 (7.907 / 10.765) | 2.809 (171.42) | 9.068 (11.948 / 16.108) | 1.807 (110.28) |
| 16 KiB | 8 | 4,140 | 7,251.75 | 9.939 (12.496 / 15.605) | 1.648 (100.61) | 16.082 (20.220 / 24.420) | 1.019 (62.18) |
