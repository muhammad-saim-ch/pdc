# Phase 2 – First Parallel Implementation Report (OpenMP)
## Distributed PCAP and NetFlow Aggregator

**Course:** Parallel and Distributed Computing (Fall 2026) — Air University  
**Submitted to:** Mr. Muhammad Ahmad Nawaz  
**Team Members:**
- Muhammad Saim Ch (241559)
- Ashhal Yasir (241535)
- Eman Shabbir (241543)

**Date:** December 6, 2026  

---

## 1. Parallel Implementation Overview (OpenMP Shared-Memory)

For Phase 2, we implemented the **OpenMP shared-memory parallel paradigm** in C++17 (`src/omp_aggregator.cpp`) with a reusable PCAP packet-resynchronization module (`include/pcap_resync.h`). It shares the exact same `FlowKey`, `FlowStats`, and `parse_packet()` logic (`include/flow.h`, `include/packet_parser.h`) as the Phase 1 sequential baseline.

### Parallel Design
1. **Byte-Range Domain Decomposition & 3-Packet Lookahead Resynchronization (`include/pcap_resync.h`)**:
   - The main thread reads the 24-byte `PcapGlobalHeader` and the reference timestamp `ref_ts_sec` of packet 0.
   - Inside `#pragma omp parallel`, each thread $t \in \{0, \dots, T-1\}$ computes its nominal start offset $S_t = 24 + \lfloor t \cdot (\text{file\_size} - 24) / T \rfloor$.
   - Threads $t > 0$ scan forward from $S_t$ using stateless `pread()` to locate the first valid `PcapPacketHeader`, validated via `incl_len`/`orig_len` bounds, sub-second timestamp bounds, capture-window proximity, and **2-to-3-packet lookahead** (checking that `cand + 16 + incl_len` lands on subsequent valid packet headers or exact EOF).
   - After a `#pragma omp barrier`, thread $t$ owns the exact, non-overlapping byte range $[S'_t, S'_{t+1})$.
2. **Lock-Free Parallel Reading & Thread-Private Aggregation**:
   - Each thread streams its own byte range via `RangePcapReader` (4 MiB buffer backed by thread-safe `pread()`) and aggregates packets into a **thread-private** `std::unordered_map<FlowKey, FlowStats, FlowKeyHash>`.
   - Zero locks, zero atomics, and zero false sharing occur during packet decoding and aggregation.
3. **Parallel Hash-Partitioned Merge**:
   - Each thread $t$ shards its local flow map into $T$ buckets by `FlowKeyHash(key) % T`.
   - After a barrier, thread $t$ merges bucket $t$ from all $T$ threads into `merged_maps[t]` using `FlowStats::merge()`.
4. **Summary & Deterministic CSV Export**:
   - Global protocol, talker, and port statistics are combined across `merged_maps[0..T-1]`, and flows are sorted by `FlowKey::operator<` when `-o <csv>` is requested.

---

## 2. Build and Run Instructions

```bash
# Build all binaries (seq_aggregator, omp_aggregator, gen_pcap)
make

# Run side-by-side correctness verification (Sequential vs OpenMP T=1,2,4,8)
python3 scripts/verify_phase2.py

# Run OpenMP binary directly with 4 threads
./bin/omp_aggregator -i data/large_1500k.pcap -t 4 -o results/omp_flows.csv --top 10

# Run full Phase 2 scaling benchmarks
python3 scripts/run_phase2_benchmarks.py
```

---

## 3. Side-by-Side Correctness Evidence

`scripts/verify_phase2.py` compares the sorted 5-tuple CSV output (SHA-256 checksum and line count) of `bin/omp_aggregator` at `T = 1, 2, 4, 8` threads against `bin/seq_aggregator` across three datasets:

| Dataset | Packets | Unique Flows | Sequential CSV SHA-256 (prefix) | OpenMP `T=1, 2, 4, 8` Result |
|---|---:|---:|---|---|
| `data/validation.pcap` | 18 | 7 | `4149086830cef449...` | **100% Byte-for-Byte Match** (all $T$) |
| `data/small_100k.pcap` | 100,000 | 2,000 | `ed36cdbd99480503...` | **100% Byte-for-Byte Match** (all $T$) |
| `data/medium_500k.pcap` | 500,000 | 10,000 | `44e88cb357f163f3...` | **100% Byte-for-Byte Match** (all $T$) |

This confirms that byte-range resynchronization and parallel hash-partitioned merging neither drop nor duplicate packets, even for flows split across thread boundaries.

---

## 4. Preliminary Speedup & Efficiency Results

**Hardware:** 13th Gen Intel Core i5-1334U (2 physical cores, 4 logical CPUs), 1.9 GiB RAM Linux VM.  
**Methodology:** 1 warmup run + 5 timed runs per configuration (`--quiet`, no CSV disk write).  
Speedup $S(T) = T_{\text{seq}} / T_{\text{omp}}(T)$ and Efficiency $E(T) = S(T) / T$.

### 4.1 Large Dataset (842.64 MB, 1,500,000 packets, 25,000 flows)

| Mode | Threads ($T$) | Resync (s) | Parse+Agg (s) | Merge (s) | Total Mean (s) | Stdev (s) | Speedup vs Seq | Efficiency |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Sequential | 1 | — | 3.4797 | — | 3.5446 | 1.2706 | 1.00× | 100.0% |
| OpenMP | 1 | 0.00004 | 2.2907 | 0.00001 | 2.3056 | 0.3947 | 1.54× | 153.7% |
| OpenMP | 2 | 0.00294 | 2.0777 | 0.02089 | 2.1129 | 0.3924 | 1.68× | 83.9% |
| **OpenMP** | **4** | **0.01354** | **1.8209** | **0.04041** | **1.8973** | **0.2165** | **1.87×** | **46.7%** |
| OpenMP | 8 | 0.01008 | 1.9351 | 0.05981 | 2.0268 | 0.2678 | 1.75× | 21.9% |

### 4.2 Medium Dataset (280.51 MB, 500,000 packets, 10,000 flows)

| Mode | Threads ($T$) | Resync (s) | Parse+Agg (s) | Merge (s) | Total Mean (s) | Stdev (s) | Speedup vs Seq | Efficiency |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Sequential | 1 | — | 0.9124 | — | 0.9479 | 0.0653 | 1.00× | 100.0% |
| OpenMP | 1 | 0.00004 | 0.8064 | 0.00002 | 0.8125 | 0.0496 | 1.17× | 116.7% |
| OpenMP | 2 | 0.00585 | 0.6594 | 0.01678 | 0.6964 | 0.1306 | 1.36× | 68.1% |
| OpenMP | 4 | 0.01313 | 0.6214 | 0.03287 | 0.7090 | 0.0461 | 1.34× | 33.4% |
| OpenMP | 8 | 0.00572 | 0.5560 | 0.02136 | 0.6031 | 0.0309 | 1.57× | 19.6% |

### 4.3 Small Dataset (56.11 MB, 100,000 packets, 2,000 flows)

| Mode | Threads ($T$) | Resync (s) | Parse+Agg (s) | Merge (s) | Total Mean (s) | Stdev (s) | Speedup vs Seq | Efficiency |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| Sequential | 1 | — | 0.0525 | — | 0.0804 | 0.0250 | 1.00× | 100.0% |
| OpenMP | 1 | 0.00003 | 0.0493 | 0.00001 | 0.0508 | 0.0055 | 1.58× | 158.3% |
| OpenMP | 2 | 0.00315 | 0.0816 | 0.00360 | 0.0933 | 0.0355 | 0.86× | 43.1% |
| OpenMP | 4 | 0.01786 | 0.0724 | 0.01443 | 0.1395 | 0.0355 | 0.58× | 14.4% |
| OpenMP | 8 | 0.00968 | 0.0972 | 0.00654 | 0.1303 | 0.0177 | 0.62× | 7.7% |

Raw per-run data is stored in `results/phase2_omp_benchmarks.csv` and summary JSON in `results/phase2_omp_summary.json`.

---

## 5. Observed vs. Ideal Behaviour

1. **Super-linear 1-Thread Baseline Effect (`omp t=1` vs `seq`):** `omp_aggregator -t 1` is **1.17×–1.58×** faster than `seq_aggregator` because `RangePcapReader` uses raw `pread()` into a 4 MiB buffer without `stdio` locking/buffering indirection.
2. **I/O Bandwidth Saturation vs. Ideal Linear Scaling:** On **Large** (842.64 MB), speedup reaches **1.87×** at $T=4$ (vs. ideal 4.0×). Because the 842.64 MB file exceeds the VM's free RAM (~142 MiB), all threads stream from a **single virtual disk**, saturating disk read bandwidth (~450 MB/s) around 2–4 threads. Additionally, the host CPU has **2 physical cores** (4 logical threads), so scaling from $T=2$ to $T=4$ yields diminishing returns.
3. **Amdahl's Law & Parallel Overhead on Small Workloads:** On **Small** (56.11 MB, ~50 ms), OpenMP thread-team setup, resynchronization (`0.003–0.018 s`), barriers, and hash-sharded merge (`0.004–0.014 s`) exceed the parallel compute savings, causing slowdown ($0.58\times$ at $T=4$).
4. **Oversubscription Penalty at $T=8$:** On **Large**, increasing threads beyond the 4 logical CPUs ($T=8$) increases context-switching, memory-bus contention, and merge overhead (`merge_s` rises from `0.040 s` to `0.060 s`), degrading total runtime from `1.897 s` to `2.027 s`.

---

## 6. Next Steps (Phase 3)
- Implement the **MPI distributed-memory version** (`src/mpi_aggregator.cpp` using `MPI-IO` and `MPI_Alltoallv`) and a **Hybrid MPI+OpenMP** version, plus strong/weak scaling experiments and the full draft report.
