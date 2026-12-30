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

The published machine is an AMD Ryzen Threadripper 9980X. The runs use one thread (1T) or eight (8T). Input generation, actual network transfer and applying a result to a database are outside the timings.

| Saved data | What a row means | Coverage |
| --- | --- | --- |
| [Stream and comparisons](results/ocelot_shootout_9980x.jsonl) | One timed repetition of one adapter and workload | 313 rows in 73 groups, including 185 Ocelot rows in 37 groups |
| [One-way sync](results/ocelot_sync_9980x.jsonl) | One configuration with separate time medians | 194 configurations, G12, capacity 100,000, MTU 1,408 B |

All 507 rows report `ok` and `exact_match`. The stream comparison includes nine [pinned upstream implementations](bench/competitors.lock) and two controls, `fixed_iblt` and `sorted_exchange`.

All 185 Ocelot stream rows report zero hot allocations. The other adapters leave that counter null.

The [reproduction guide](bench/README.md) gives the inputs, build commands, validators and chart commands. Record machine settings separately when repeating the tests. The files do not contain enough metadata to recover every compiler flag, CPU affinity or warm-up count.

### How should I read the charts?

`d` counts keys in exactly one set, **including both directions**. On these charts, B/d divides protocol bytes by that count.

The width of a raw ID is a useful reference. It is only the cost of listing IDs, without signs or framing, and makes no claim about the best possible compression.

![Bytes per difference versus selected processing time for one million keys and 1,000 differences](docs/charts/ocelot_wire_efficiency.png)

The horizontal axis excludes B's local preparation. For stream it shows the three timers below, while for sync it adds the encoder and decoder medians. Some points compare different thread counts, protocols or knowledge of `d`.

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
| 0 | 1 | 1,408 | 1,376 | — | 8.963 | 6.012 | 2.849 |
| 100 | 1 | 1,408 | 1,376 | 14.08 | 8.961 | 5.965 | 2.987 |
| 1,000 | 7 | 9,856 | 9,728 | 9.86 | 8.573 | 5.942 | 4.027 |
| 10,000 | 67 | 94,336 | 93,248 | 9.43 | 8.914 | 5.958 | 14.510 |
| 100,000 | 660 | 929,280 | 918,704 | 9.29 | 11.800 | 5.979 | 60.030 |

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
| 0 | 1,408 / 1,408 | 1,376 / 1,376 | 8.963 / 10.114 | 6.012 / 6.659 | 2.849 / 3.336 |
| 1 | 1,408 / 1,408 | 1,376 / 1,376 | 8.804 / 9.901 | 5.904 / 6.688 | 2.842 / 3.447 |
| 2 | 1,408 / 1,408 | 1,376 / 1,376 | 8.744 / 10.068 | 5.921 / 6.640 | 2.790 / 3.320 |
| 3 | 1,408 / 1,408 | 1,376 / 1,376 | 8.959 / 9.976 | 5.920 / 6.635 | 2.819 / 3.466 |
| 10 | 1,408 / 1,408 | 1,376 / 1,376 | 8.784 / 10.062 | 5.922 / 6.708 | 2.685 / 3.335 |
| 11 | 1,408 / 1,408 | 1,376 / 1,376 | 8.786 / 10.014 | 5.917 / 6.653 | 2.521 / 3.332 |
| 12 | 1,408 / 1,408 | 1,376 / 1,376 | 8.770 / 10.093 | 5.925 / 6.656 | 2.505 / 3.339 |
| 13 | 1,408 / 1,408 | 1,376 / 1,376 | 8.866 / 9.977 | 5.925 / 6.656 | 2.790 / 3.357 |
| 22 | 1,408 / 1,408 | 1,376 / 1,376 | 8.816 / 9.955 | 5.936 / 6.669 | 2.693 / 3.393 |
| 24 | 1,408 / 1,408 | 1,376 / 1,376 | 8.856 / 10.000 | 5.957 / 6.672 | 2.685 / 3.374 |
| 25 | 1,408 / 1,408 | 1,376 / 1,376 | 8.687 / 10.041 | 5.941 / 6.648 | 2.824 / 3.401 |
| 100 | 1,408 / 1,408 | 1,376 / 1,376 | 8.961 / 9.909 | 5.965 / 6.629 | 2.987 / 3.448 |
| 350 | 4,224 / 4,224 | 4,160 / 4,160 | 8.800 / 9.706 | 5.921 / 6.640 | 3.212 / 3.718 |
| 700 | 7,040 / 7,040 | 6,944 / 6,944 | 8.589 / 9.706 | 5.951 / 6.646 | 3.665 / 4.149 |
| 1,000 | 9,856 / 9,856 | 9,728 / 9,728 | 8.573 / 9.707 | 5.942 / 6.637 | 4.027 / 4.658 |
| 1,500 | 15,488 / 15,488 | 15,296 / 15,296 | 8.574 / 9.869 | 5.944 / 6.658 | 4.600 / 5.702 |
| 2,048 | 19,712 / 19,712 | 19,472 / 19,472 | 8.674 / 9.769 | 5.920 / 6.660 | 5.403 / 5.721 |
| 2,186 | 21,120 / 21,120 | 20,864 / 20,864 | 8.597 / 9.809 | 5.966 / 6.645 | 6.174 / 6.190 |
| 2,400 | 22,528 / 22,528 | 22,256 / 22,256 | 8.619 / 9.841 | 5.932 / 6.652 | 4.602 / 6.467 |
| 3,000 | 29,568 / 29,568 | 29,216 / 29,216 | 9.295 / 9.825 | 6.051 / 6.674 | 5.692 / 6.820 |
| 4,096 | 38,016 / 38,016 | 37,568 / 37,568 | 9.394 / 9.859 | 6.123 / 6.666 | 6.024 / 7.166 |
| 10,000 | 94,336 / 94,336 | 93,248 / 93,248 | 8.914 / 10.002 | 5.958 / 6.666 | 14.510 / 15.649 |
| 36,721 | 323,840 / 344,960 | 320,144 / 341,024 | 9.581 / 11.055 | 6.009 / 6.690 | 29.119 / 45.064 |
| 50,000 | 471,680 / 471,680 | 466,304 / 466,304 | 10.000 / 11.452 | 5.988 / 6.668 | 30.977 / 33.179 |
| 75,000 | 682,880 / 682,880 | 675,104 / 675,104 | 10.620 / 12.410 | 5.946 / 6.680 | 70.533 / 48.930 |
| 100,000 | 929,280 / 929,280 | 918,704 / 918,704 | 11.800 / 12.839 | 5.979 / 6.683 | 60.030 / 62.247 |

</details>

<details>
<summary>32-byte keys · eight threads · all 26 gap sizes</summary>

| d | Framed B | Body B | A (ms) | B setup (ms) | Decode (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0 | 1,408 / 1,408 | 1,376 / 1,376 | 12.026 / 12.421 | 8.355 / 7.395 | 4.359 / 5.207 |
| 1 | 1,408 / 1,408 | 1,376 / 1,376 | 11.988 / 12.559 | 8.328 / 7.407 | 4.478 / 5.132 |
| 2 | 1,408 / 1,408 | 1,376 / 1,376 | 11.757 / 12.358 | 8.535 / 7.398 | 4.464 / 5.223 |
| 3 | 1,408 / 1,408 | 1,376 / 1,376 | 12.583 / 12.407 | 8.706 / 7.389 | 4.621 / 5.248 |
| 10 | 1,408 / 1,408 | 1,376 / 1,376 | 11.958 / 12.787 | 8.275 / 7.431 | 4.530 / 5.237 |
| 11 | 1,408 / 1,408 | 1,376 / 1,376 | 11.953 / 12.830 | 8.264 / 7.607 | 4.478 / 5.495 |
| 12 | 1,408 / 1,408 | 1,376 / 1,376 | 11.808 / 12.840 | 8.235 / 7.391 | 4.484 / 5.367 |
| 13 | 1,408 / 1,408 | 1,376 / 1,376 | 12.019 / 12.421 | 8.524 / 7.409 | 4.458 / 5.280 |
| 22 | 1,408 / 1,408 | 1,376 / 1,376 | 12.040 / 12.520 | 8.314 / 7.370 | 4.528 / 5.206 |
| 24 | 1,408 / 1,408 | 1,376 / 1,376 | 11.789 / 12.688 | 8.294 / 7.359 | 4.425 / 5.297 |
| 25 | 1,408 / 1,408 | 1,376 / 1,376 | 11.947 / 12.423 | 8.292 / 7.370 | 4.361 / 5.305 |
| 100 | 5,632 / 4,224 | 5,552 / 4,160 | 11.931 / 12.502 | 8.272 / 7.395 | 4.716 / 5.361 |
| 350 | 12,672 / 12,672 | 12,512 / 12,512 | 11.844 / 12.443 | 8.269 / 7.459 | 5.031 / 6.087 |
| 700 | 23,936 / 23,936 | 23,648 / 23,648 | 11.631 / 12.201 | 8.207 / 7.390 | 5.267 / 6.760 |
| 1,000 | 35,200 / 35,200 | 34,784 / 34,784 | 11.724 / 12.289 | 8.273 / 7.418 | 6.395 / 6.885 |
| 1,500 | 50,688 / 54,912 | 50,096 / 54,272 | 11.786 / 12.582 | 8.266 / 7.449 | 6.695 / 7.846 |
| 2,048 | 71,808 / 71,808 | 70,976 / 70,976 | 11.930 / 12.597 | 8.265 / 7.378 | 8.368 / 8.894 |
| 2,186 | 77,440 / 77,440 | 76,544 / 76,544 | 12.139 / 12.566 | 8.275 / 7.381 | 8.494 / 9.061 |
| 2,400 | 83,072 / 83,072 | 82,112 / 82,112 | 12.105 / 12.586 | 8.280 / 7.419 | 8.476 / 8.767 |
| 3,000 | 101,376 / 101,376 | 100,208 / 100,208 | 12.261 / 12.610 | 8.274 / 7.354 | 8.315 / 8.215 |
| 4,096 | 140,800 / 140,800 | 139,184 / 139,184 | 12.174 / 12.974 | 8.275 / 7.418 | 10.488 / 10.894 |
| 10,000 | 344,960 / 344,960 | 341,024 / 341,024 | 13.115 / 13.395 | 8.237 / 7.429 | 17.624 / 17.575 |
| 36,721 | 1,261,568 / 1,261,568 | 1,247,216 / 1,247,216 | 15.959 / 16.443 | 8.259 / 7.404 | 50.054 / 48.099 |
| 50,000 | 1,712,128 / 1,712,128 | 1,692,656 / 1,692,656 | 17.399 / 17.975 | 8.308 / 7.433 | 40.254 / 38.407 |
| 75,000 | 2,620,288 / 2,620,288 | 2,590,496 / 2,590,496 | 21.416 / 21.055 | 8.397 / 7.368 | 85.903 / 80.942 |
| 100,000 | 3,342,592 / 3,342,592 | 3,304,592 / 3,304,592 | 23.133 / 23.314 | 8.383 / 7.383 | 71.251 / 68.350 |

</details>

<details>
<summary>One thread · AVX512_GFNI_VAES · both widths and the owned index</summary>

**Eight-byte IDs, borrowed / stateless**

| d | Framed B | Body B | A (ms) | B setup (ms) | Decode (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0 | 1,408 / 1,408 | 1,376 / 1,376 | 30.601 / 34.671 | 19.638 / 22.131 | 11.365 / 12.640 |
| 10 | 1,408 / 1,408 | 1,376 / 1,376 | 30.596 / 34.743 | 19.650 / 22.106 | 11.243 / 12.707 |
| 100 | 1,408 / 1,408 | 1,376 / 1,376 | 30.629 / 34.972 | 19.654 / 22.101 | 11.322 / 12.749 |
| 1,000 | 9,856 / 9,856 | 9,728 / 9,728 | 30.613 / 35.511 | 19.641 / 22.148 | 12.703 / 13.886 |
| 10,000 | 94,336 / 94,336 | 93,248 / 93,248 | 31.127 / 35.694 | 19.719 / 22.112 | 26.962 / 27.353 |
| 100,000 | 929,280 / 929,280 | 918,704 / 918,704 | 33.798 / 37.792 | 19.992 / 22.218 | 119.780 / 109.570 |

**32-byte IDs, borrowed / stateless**

| d | Framed B | Body B | A (ms) | B setup (ms) | Decode (ms) |
| --- | ---: | ---: | ---: | ---: | ---: |
| 0 | 1,408 / 1,408 | 1,376 / 1,376 | 42.649 / 47.506 | 28.051 / 28.794 | 16.590 / 20.014 |
| 10 | 1,408 / 1,408 | 1,376 / 1,376 | 42.092 / 48.346 | 28.187 / 28.775 | 16.633 / 20.069 |
| 100 | 5,632 / 4,224 | 5,552 / 4,160 | 43.451 / 48.184 | 28.249 / 28.948 | 16.875 / 20.340 |
| 1,000 | 35,200 / 35,200 | 34,784 / 34,784 | 44.617 / 48.446 | 29.149 / 28.894 | 18.830 / 21.784 |
| 10,000 | 344,960 / 344,960 | 341,024 / 341,024 | 44.790 / 49.459 | 28.426 / 28.782 | 34.600 / 35.946 |
| 100,000 | 3,342,592 / 3,342,592 | 3,304,592 / 3,304,592 | 53.817 / 59.875 | 28.236 / 28.932 | 135.773 / 127.255 |

**Eight-byte IDs, owned index**

| d | Frames | All bytes | Body B | B/d | A (ms) | B setup (ms) | Decode (ms) |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 0 | 1 | 1,408 | 1,376 | — | 31.275 | 38.192 | 11.258 |
| 10 | 1 | 1,408 | 1,376 | 140.80 | 31.137 | 37.742 | 11.283 |
| 100 | 1 | 1,408 | 1,376 | 14.08 | 31.354 | 37.833 | 11.368 |
| 1,000 | 7 | 9,856 | 9,728 | 9.86 | 31.453 | 37.873 | 12.520 |
| 10,000 | 67 | 94,336 | 93,248 | 9.43 | 31.740 | 38.270 | 26.873 |
| 100,000 | 660 | 929,280 | 918,704 | 9.29 | 34.334 | 37.891 | 114.205 |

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

Other steps scale differently. At the same gap and width, sync decode took 14.637 ms and 12.703 ms on those tiers. See [how the kernels divide the work](simd_details.md).

<details>
<summary>Both APIs · forced tiers · one thread · 1,000 differences</summary>

Times are in milliseconds. A and B are the two setup timers for stream. For borrowed sync, A also includes writing frames and B covers local preparation.

The stream comparison uses `pair3_aes`. An explicitly selected tier is a separate run from automatic dispatch.

**Eight-byte keys**

| Tier | Stream A | Stream B | Stream poll | Sync A | Sync B | Sync decode |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `SCALAR` | 305.192 | 305.651 | 1.194 | 167.092 | 156.263 | 14.637 |
| `SSSE3` | 157.764 | 157.635 | 0.509 | 251.433 | 240.774 | 14.068 |
| `AVX2` | 40.857 | 40.843 | 0.310 | 65.476 | 54.081 | 12.666 |
| `AVX2_GFNI` | 39.107 | 39.046 | 0.265 | 54.996 | 43.894 | 12.519 |
| `AVX512` | 17.821 | 17.826 | 0.244 | 42.305 | 31.371 | 12.600 |
| `AVX512_GFNI_VAES` | 16.946 | 16.888 | 0.215 | 30.613 | 19.641 | 12.703 |

**32-byte keys**

| Tier | Stream A | Stream B | Stream poll | Sync A | Sync B | Sync decode |
| --- | ---: | ---: | ---: | ---: | ---: | ---: |
| `SCALAR` | 971.384 | 970.312 | 2.498 | 329.104 | 312.438 | 20.772 |
| `SSSE3` | 425.231 | 427.873 | 1.037 | 260.633 | 248.934 | 20.064 |
| `AVX2` | 54.387 | 54.558 | 0.386 | 71.451 | 56.286 | 18.506 |
| `AVX2_GFNI` | 47.877 | 47.553 | 0.344 | 67.740 | 52.544 | 18.662 |
| `AVX512` | 33.181 | 33.446 | 0.333 | 49.225 | 34.339 | 18.736 |
| `AVX512_GFNI_VAES` | 30.269 | 30.117 | 0.299 | 44.617 | 29.149 | 18.830 |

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

The two saved result files cover sets. For maps, signed counts and pages, the following are **wire-size examples** from the layouts and [runnable programs](docs/USAGE.md). The repository provides no matching CSVs for database throughput or comparisons with WAL shipping or rsync.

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
