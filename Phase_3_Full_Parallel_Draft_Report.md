# Distributed PCAP and NetFlow Aggregator
## Phase 3 – Full Parallel Suite & Draft Professional Report

**Course:** Parallel and Distributed Computing (Fall 2026) — Air University  
**Submitted to:** Mr. Muhammad Ahmad Nawaz  
**Team Members:**
- Muhammad Saim Ch (241559)
- Ashhal Yasir (241535)
- Eman Shabbir (241543)

**Date:** December 13, 2026  

---

## Abstract

We design, implement, verify, and benchmark a parallel PCAP-to-NetFlow 5-tuple aggregator in C++17 across four execution models: a **Sequential** baseline (`seq_aggregator`), **OpenMP** shared-memory (`omp_aggregator`), **Multi-Process IPC** distributed-memory style via `fork()` and POSIX pipes (`mp_aggregator`), and a **Hybrid Multi-Process + OpenMP** model (`hybrid_aggregator`). All parallel variants share a deterministic 2-to-3-packet lookahead PCAP resynchronization algorithm (`pcap_resync.h`) and identical Ethernet/VLAN/IPv4/IPv6/TCP/UDP/ICMP decoding (`packet_parser.h`), achieving 100% byte-for-byte identical sorted flow CSV outputs against `seq_aggregator` and `tshark`. On a 4-vCPU (2 physical cores) Linux VM, **Hybrid (P=1, T=4)** achieves **3.61×** speedup (90.2% efficiency) on the cache-resident Medium dataset (280.51 MB), while **Multi-Process (P=4)** achieves **2.27×** speedup on the disk-bound Large dataset (842.64 MB). Weak-scaling experiments (250k packets/worker) expose a clear OS page-cache-to-disk bandwidth cliff once total dataset size exceeds available RAM.

---

## 1. System Architecture & Parallel Paradigms

All four implementations share [pcap_format.h](file:///home/kali/Documents/PDC/include/pcap_format.h), [flow.h](file:///home/kali/Documents/PDC/include/flow.h) (38-byte directional 5-tuple `FlowKey` + 64-bit FNV-1a `FlowKeyHash` + `FlowStats`), [packet_parser.h](file:///home/kali/Documents/PDC/include/packet_parser.h), and [pcap_resync.h](file:///home/kali/Documents/PDC/include/pcap_resync.h).

1. **Sequential Baseline (`src/seq_aggregator.cpp`)**: Single-threaded `fread()` with a 4 MiB `setvbuf` buffer, `std::unordered_map` flow table, and $O(F \log F)$ deterministic CSV export.
2. **Paradigm 1 — OpenMP Shared-Memory (`src/omp_aggregator.cpp`)**:
   - Byte-range domain decomposition across $T$ threads using stateless `pread()` (4 MiB per-thread buffer) and 3-packet lookahead resynchronization.
   - Lock-free thread-private `unordered_map` aggregation followed by a two-stage parallel hash-partitioned merge (`FlowKeyHash % T`).
3. **Paradigm 2 — Multi-Process Message-Passing (`src/mp_aggregator.cpp`)**:
   - Forks $P-1$ worker processes with completely isolated address spaces.
   - Each process independently resynchronizes its byte slice `[my_start, my_end)`, aggregates into a process-private `unordered_map`, and serializes packed `FlowRecordMsg` structs (fixed-size `FlowKey + FlowStats`) over POSIX `pipe()` channels to rank 0 for final merging.
4. **Hybrid Paradigm — Multi-Process + OpenMP (`src/hybrid_aggregator.cpp`)**:
   - Coarse-grained process decomposition across $P$ processes, where each process spawns $T$ OpenMP threads to sub-partition and aggregate its slice in parallel, merges thread-locally, and sends packed flow records to rank 0 over pipes.

---

## 2. Concurrency & Parallelism (CP) Mapping Table

| Pipeline Stage | Decomposition Type | Paradigm / Mechanism | Synchronization / Communication | Memory & OS/Hardware Mapping |
|---|---|---|---|---|
| **Global Header & Ref Timestamp** | Serial (Replicate / Inherit) | All | Read once before fork/parallel region; inherited via `fork()` COW or shared memory | Single 24 B + 16 B `pread` on rank 0 |
| **PCAP Boundary Resynchronization** | Domain (1D byte-range) | OpenMP / Multi-Proc / Hybrid | OpenMP: `#pragma omp barrier`; Multi-Proc: deterministic pure function (zero IPC) | Stateless `pread()` on shared `fd`; 2-to-3-packet lookahead |
| **Packet Read, Decode & Local Aggregation** | Data-Parallel (Independent Slices) | OpenMP (`RangePcapReader`), Multi-Proc (`fork`), Hybrid (2-level) | **None** (lock-free, zero atomics, thread/process-private hash tables) | 2–4 MiB private read buffers per worker; L1/L2 cache-local `unordered_map` |
| **Flow Table Merge** | Hash-Partitioned Reduction | OpenMP: sharded `T×T` buckets; Multi-Proc/Hybrid: `pipe()` gather-merge | OpenMP: `#pragma omp barrier`; Multi-Proc/Hybrid: `write()`/`read()` over OS pipes + `waitpid()` | Packed `FlowRecordMsg` binary transfer; $O(F)$ communication vs $O(N)$ packets |
| **Global Summary & CSV Export** | Serial Post-Processing | Rank 0 / Main Thread | Post-barrier / post-`waitpid` | `std::sort` ($O(F \log F)$) + 1 MiB buffered `fprintf` |

---

## 3. Correctness Verification

Both [verify_phase2.py](file:///home/kali/Documents/PDC/scripts/verify_phase2.py) and [verify_phase3.py](file:///home/kali/Documents/PDC/scripts/verify_phase3.py) verify **100% byte-for-byte identical** sorted flow CSVs (matching SHA-256 digests) against `seq_aggregator` (which itself matches `tshark` 100% via `scripts/validate_tshark.py`):

| Dataset | Packets | Flows | Sequential | OpenMP (`T=1,2,4,8`) | MultiProc (`P=1,2,4,8`) | Hybrid (`1×4, 2×2, 4×1, 2×4`) |
|---|---:|---:|---|---|---|---|
| `validation.pcap` | 18 | 7 | `41490868...` | **100% Match** | **100% Match** | **100% Match** |
| `small_100k.pcap` | 100,000 | 2,000 | `ed36cdbd...` | **100% Match** | **100% Match** | **100% Match** |
| `medium_500k.pcap` | 500,000 | 10,000 | `44e88cb3...` | **100% Match** | **100% Match** | **100% Match** |

---

## 4. Systematic Experimental Campaign

**Hardware:** 13th Gen Intel Core i5-1334U (2 physical cores, 4 logical CPUs), 1.9 GiB RAM Linux VM.  
**Protocol:** 1 warmup run + 5 timed runs per configuration (`--quiet`), via [run_phase3_benchmarks.py](file:///home/kali/Documents/PDC/scripts/run_phase3_benchmarks.py).

### 4.1 Strong Scaling — Medium Dataset (280.51 MB, 500,000 packets)

| Paradigm | Config ($P \times T$) | Total Workers | Mean Total (s) | Stdev (s) | Throughput (Mpps) | Speedup vs Seq | Efficiency |
|---|---|---:|---:|---:|---:|---:|---:|
| Sequential | `1×1` | 1 | 0.3065 | 0.0442 | 1.72 | 1.00× | 100.0% |
| OpenMP | `1×1` | 1 | 0.2901 | 0.0258 | 1.76 | 1.06× | 105.6% |
| OpenMP | `1×2` | 2 | 0.1855 | 0.0369 | 3.04 | 1.65× | 82.6% |
| OpenMP | `1×4` | 4 | 0.1858 | 0.0566 | 3.24 | 1.65× | 41.2% |
| OpenMP | `1×8` | 8 | 0.1722 | 0.0352 | 3.57 | 1.78× | 22.2% |
| MultiProc | `1×1` | 1 | 0.2208 | 0.0309 | 2.34 | 1.39× | 138.8% |
| MultiProc | `2×1` | 2 | 0.1626 | 0.0145 | 3.31 | 1.88× | 94.2% |
| MultiProc | `4×1` | 4 | 0.1943 | 0.0209 | 2.75 | 1.58× | 39.4% |
| MultiProc | `8×1` | 8 | 0.1867 | 0.0156 | 2.91 | 1.64× | 20.5% |
| **Hybrid** | **`1×4`** | **4** | **0.0849** | **0.0085** | **7.73** | **3.61×** | **90.2%** |
| **Hybrid** | **`2×2`** | **4** | **0.0901** | **0.0138** | **6.86** | **3.40×** | **85.0%** |
| Hybrid | `4×1` | 4 | 0.1344 | 0.0152 | 3.92 | 2.28× | 57.0% |
| Hybrid | `2×4` | 8 | 0.1630 | 0.0256 | 3.91 | 1.88× | 23.5% |

### 4.2 Strong Scaling — Large Dataset (842.64 MB, 1,500,000 packets)

| Paradigm | Config ($P \times T$) | Total Workers | Mean Total (s) | Stdev (s) | Throughput (Mpps) | Speedup vs Seq | Efficiency |
|---|---|---:|---:|---:|---:|---:|---:|
| Sequential | `1×1` | 1 | 2.2689 | 0.7200 | 0.74 | 1.00× | 100.0% |
| OpenMP | `1×1` | 1 | 2.1597 | 0.1670 | 0.70 | 1.05× | 105.1% |
| OpenMP | `1×2` | 2 | 1.2247 | 0.1190 | 1.25 | 1.85× | 92.6% |
| OpenMP | `1×4` | 4 | 1.1163 | 0.1726 | 1.40 | 2.03× | 50.8% |
| OpenMP | `1×8` | 8 | 1.0531 | 0.0953 | 1.49 | 2.15× | 26.9% |
| MultiProc | `1×1` | 1 | 1.4551 | 0.1612 | 1.05 | 1.56× | 155.9% |
| MultiProc | `2×1` | 2 | 1.0833 | 0.1595 | 1.45 | 2.09× | 104.7% |
| **MultiProc** | **`4×1`** | **4** | **0.9993** | **0.1103** | **1.54** | **2.27×** | **56.8%** |
| MultiProc | `8×1` | 8 | 1.3180 | 0.1653 | 1.33 | 1.72× | 21.5% |
| Hybrid | `1×4` | 4 | 1.8328 | 0.2588 | 0.90 | 1.24× | 30.9% |
| Hybrid | `2×2` | 4 | 2.2429 | 0.4539 | 0.78 | 1.01× | 25.3% |
| Hybrid | `4×1` | 4 | 1.7382 | 0.1819 | 0.92 | 1.31× | 32.6% |
| Hybrid | `2×4` | 8 | 1.4644 | 0.1626 | 1.12 | 1.55× | 19.4% |

### 4.3 Weak Scaling (Fixed 250,000 Packets / ~140 MB per Worker)

| Paradigm | Workers ($w$) | Dataset | Size (MB) | Packets | Mean Total (s) | Weak Efficiency $T(1)/T(w)$ |
|---|---:|---|---:|---:|---:|---:|
| OpenMP | 1 | `W1` | 140.2 | 250,000 | 0.0786 | 100.0% |
| OpenMP | 2 | `W2` | 280.9 | 500,000 | 0.1333 | 59.0% |
| OpenMP | 4 | `W4` | 562.2 | 1,000,000 | 0.4619 | 17.0% |
| MultiProc | 1 | `W1` | 140.2 | 250,000 | 0.0541 | 100.0% |
| MultiProc | 2 | `W2` | 280.9 | 500,000 | 0.1759 | 30.7% |
| MultiProc | 4 | `W4` | 562.2 | 1,000,000 | 0.6581 | 8.2% |

Raw experimental CSVs and JSON are stored in `results/phase3_strong_scaling.csv`, `results/phase3_weak_scaling.csv`, and `results/phase3_summary.json`.

---

## 5. Trade-Off Analysis

1. **Shared Memory (OpenMP) vs. Distributed-Style IPC (Multi-Process):**
   - **Memory & Allocator Isolation:** In `omp_aggregator`, all threads share one `glibc` heap arena pool; in `mp_aggregator`, each forked process has an isolated heap and zero OpenMP barrier overhead, giving `mp_aggregator` the fastest Large-dataset runtime (`0.9993 s`, **2.27×** at `P=4`).
   - **Communication Cost:** `mp_aggregator` serializes $O(F)$ flow records over OS pipes, whereas `omp_aggregator` merges in shared memory. Because local aggregation collapses 1.5M packets into 25k flows (~1.4 MB total), pipe IPC overhead remains small (`~0.02–0.10 s`), making Multi-Process highly competitive up to `P=4`.
   - **Oversubscription (`8` workers):** `mp_aggregator -p 8` degrades (`1.318 s` vs `0.999 s` at `P=4`) due to 8 process context switches and 8 concurrent `write()` pipe streams, whereas `omp_aggregator -t 8` slightly improves (`1.053 s`) by hiding I/O latency across lightweight threads.
2. **Hybrid (Multi-Process + OpenMP):**
   - **Cache-Resident Sweet Spot:** On Medium (280.51 MB), `hybrid_aggregator -p 1 -t 4` (**3.61×**) and `-p 2 -t 2` (**3.40×**) outperform both standalone OpenMP and Multi-Process because 2 MiB per-thread buffers fit cleanly in L3/RAM without cross-process pipe overhead.
   - **Disk-Bound Penalty:** On Large (842.64 MB), `hybrid_aggregator` is slower (`1.74–2.24 s`) because combining `fork()` + OpenMP creates multiple independent page-fault/read-ahead streams competing on the single virtual disk.
3. **Page-Cache Cliff in Weak Scaling:**
   - Weak efficiency drops sharply from `W1` (140.2 MB, 100% cache-resident) to `W4` (562.2 MB, exceeds free RAM) — 17.0% for OpenMP and 8.2% for Multi-Process — proving that **disk I/O bandwidth**, not CPU parsing or merge communication, is the primary scaling limit on single-disk VMs.

---

## 6. Phase 4 Roadmap
- Finalize report polish and any additional visualizations, create tagged GitHub releases (`phase-3`, `phase-4`), and prepare the live sequential-vs-parallel demonstration and viva defense.
