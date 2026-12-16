# Distributed PCAP and NetFlow Aggregator
## Phase 4 – Final Project Report

**Course:** Parallel and Distributed Computing (Fall 2026) — Air University  
**Submitted to:** Mr. Muhammad Ahmad Nawaz  
**Team Members:**
- Muhammad Saim Ch (241559)
- Ashhal Yasir (241535)
- Eman Shabbir (241543)

**Repository:** https://github.com/muhammad-saim-ch/pdc  
**Release Tags:** `phase-1`, `phase-2`, `phase-3`, `phase-4`  
**Date:** December 16, 2026  

---

## Executive Summary

Network traffic captures in `libpcap` format routinely reach hundreds of megabytes to hundreds of gigabytes, making single-threaded packet-to-flow aggregation slow. We designed, implemented, verified, and benchmarked a C++17 **PCAP-to-NetFlow 5-Tuple Aggregator** across four execution paradigms:
1. **Sequential Baseline (`seq_aggregator`)** — single-threaded `fread()` with 4 MiB buffered streaming.
2. **OpenMP Shared-Memory (`omp_aggregator`)** — thread-parallel `pread()` + lock-free thread-private hash maps + two-stage sharded merge.
3. **Multi-Process Message-Passing (`mp_aggregator`)** — `fork()`ed isolated worker processes + deterministic boundary resynchronization + binary `FlowRecordMsg` IPC over POSIX `pipe()`s.
4. **Hybrid Multi-Process + OpenMP (`hybrid_aggregator`)** — coarse-grained process slicing combined with fine-grained OpenMP thread parallelism.

All parallel implementations achieve **100% byte-for-byte identical** sorted 5-tuple CSV output against `seq_aggregator` (SHA-256 verified) and `tshark`. On our 2-physical-core (4-vCPU), 1.9 GiB RAM Linux VM, **Hybrid (P=1, T=4)** achieved **3.61×** speedup (**90.2% efficiency**) on cache-resident workloads (280.51 MB), while **Multi-Process (P=4)** achieved **2.27×** speedup on disk-bound workloads (842.64 MB). We also built an interactive **Web Analyst Workstation** (`make web`) and **Live Demo Suite** (`make demo`) for side-by-side evaluation.

---

## 1. System Architecture & Core Components

All four binaries share the same header-only decoding and flow-aggregation core so that parsing semantics are identical:

- **[pcap_format.h](file:///home/kali/Documents/PDC/include/pcap_format.h):** Packed definitions for `libpcap` global/packet headers (LE/BE, µs/ns timestamps), Ethernet II, 802.1Q/QinQ VLAN, IPv4, IPv6, TCP, and UDP.
- **[flow.h](file:///home/kali/Documents/PDC/include/flow.h):** 38-byte directional 5-tuple `FlowKey` `(src_ip[16], dst_ip[16], src_port, dst_port, protocol, ip_version)`, 64-bit FNV-1a `FlowKeyHash` with avalanche mixing, and `FlowStats` (`packet_count`, `byte_count`, `first_ts_ns`, `last_ts_ns`, `tcp_flags`).
- **[packet_parser.h](file:///home/kali/Documents/PDC/include/packet_parser.h):** Decodes Ethernet II (up to 4 stacked VLAN tags), Linux SLL (`113`), IPv4 (variable `IHL`), IPv6 (walking extension headers), TCP, UDP, and ICMP/ICMPv6.
- **[pcap_resync.h](file:///home/kali/Documents/PDC/include/pcap_resync.h):** **2-to-3-packet lookahead resynchronization** (`resync_packet_offset`) for byte-range domain decomposition. Because PCAP packets have variable lengths, nominal byte splits land mid-packet. Each worker scans forward for a candidate 16-byte `PcapPacketHeader` passing `incl_len`/`orig_len` bounds, sub-second timestamp bounds, capture-window proximity, and verifying that `cand + 16 + incl_len` lands on subsequent valid headers or exact EOF.

---

## 2. Concurrency & Parallelism (CP) Mapping Table

| Pipeline Stage | Decomposition | Paradigm / Mechanism | Synchronization / Communication | Memory & Hardware Mapping |
|---|---|---|---|---|
| **Global Header & Ref Timestamp** | Serial (Replicate) | All | Read once before `fork()` / `#pragma omp parallel` | Single 24 B + 16 B `pread` on rank 0 |
| **PCAP Boundary Resync** | Domain (1D Byte-Range) | OpenMP / MultiProc / Hybrid | OpenMP: `#pragma omp barrier`; MultiProc: deterministic pure function (zero IPC) | Stateless `pread()` on shared `fd`; 3-packet lookahead |
| **Read, Decode & Local Aggregation** | Data-Parallel Slices | OpenMP (`RangePcapReader`), MultiProc (`fork`), Hybrid (2-level) | **None** (lock-free, zero atomics, private hash tables) | 2–4 MiB private buffers; L1/L2 cache-local `unordered_map` |
| **Flow Table Merge** | Hash-Partitioned Reduction | OpenMP: $T \times T$ sharded buckets; MultiProc/Hybrid: `pipe()` gather | OpenMP: `#pragma omp barrier`; MultiProc/Hybrid: `write()`/`read()` + `waitpid()` | Packed `FlowRecordMsg` $O(F)$ transfer vs $O(N)$ packets |
| **Summary & CSV Export** | Serial Post-Processing | Rank 0 / Main Thread | Post-barrier / post-`waitpid` | `std::sort` $O(F \log F)$ + 1 MiB buffered `fprintf` |

---

## 3. Correctness Verification

1. **Ground-Truth `tshark` Validation (`make test` / [validate_tshark.py](file:///home/kali/Documents/PDC/scripts/validate_tshark.py)):** Crafted a multi-protocol PCAP with Scapy (IPv4 TCP/UDP/ICMP, 802.1Q VLAN TCP, IPv6 TCP/UDP, and ARP) and confirmed a **100% match** across all 7 flows, 17 IP packets, and 18 total frames.
2. **Parallel Byte-for-Byte Equivalence ([verify_phase2.py](file:///home/kali/Documents/PDC/scripts/verify_phase2.py), [verify_phase3.py](file:///home/kali/Documents/PDC/scripts/verify_phase3.py)):** Sorted CSV outputs from OpenMP (`T=1,2,4,8`), Multi-Process (`P=1,2,4,8`), and Hybrid (`1×4, 2×2, 4×1, 2×4`) produced **100% identical SHA-256 checksums** to `seq_aggregator` on `validation.pcap` (18 frames), `small_100k.pcap` (100k packets), and `medium_500k.pcap` (500k packets).

---

## 4. Experimental Evaluation

**Testbed:** 13th Gen Intel Core i5-1334U (2 physical cores, 4 logical CPUs), 1.9 GiB RAM, 1.0 GiB Swap, `g++ 14.2 -O3 -std=c++17`.  
**Protocol:** 1 warmup + 5 timed runs per configuration (`--quiet`).

### 4.1 Phase 1 Sequential Baseline (3 Problem Sizes)

| Dataset | Size (MB) | Packets | Unique Flows | Parse+Agg Mean (s) | Total Mean (s) | Throughput (Mpps) | Throughput (MB/s) |
|---|---:|---:|---:|---:|---:|---:|---:|
| Small | 56.11 | 100,000 | 2,000 | 0.0539 | 0.0679 | 3.54 | 1,986.51 |
| Medium | 280.51 | 500,000 | 10,000 | 0.5851 | 0.6077 | 0.89 | 499.20 |
| Large | 842.64 | 1,500,000 | 25,000 | 1.6323 | 1.6657 | 0.93 | 520.53 |

`parse_agg` accounts for **96–98%** of sequential runtime, validating our decision to parallelize packet I/O, decoding, and local hash aggregation.

### 4.2 Strong Scaling (Medium 280.51 MB & Large 842.64 MB)

| Paradigm | Config ($P \times T$) | Medium Total (s) | Medium Speedup | Medium Eff | Large Total (s) | Large Speedup | Large Eff |
|---|---|---:|---:|---:|---:|---:|---:|
| Sequential | `1×1` | 0.3065 | 1.00× | 100.0% | 2.2689 | 1.00× | 100.0% |
| OpenMP | `1×1` | 0.2901 | 1.06× | 105.6% | 2.1597 | 1.05× | 105.1% |
| OpenMP | `1×2` | 0.1855 | 1.65× | 82.6% | 1.2247 | 1.85× | 92.6% |
| OpenMP | `1×4` | 0.1858 | 1.65× | 41.2% | 1.1163 | 2.03× | 50.8% |
| OpenMP | `1×8` | 0.1722 | 1.78× | 22.2% | 1.0531 | 2.15× | 26.9% |
| MultiProc | `1×1` | 0.2208 | 1.39× | 138.8% | 1.4551 | 1.56× | 155.9% |
| MultiProc | `2×1` | 0.1626 | 1.88× | 94.2% | 1.0833 | 2.09× | 104.7% |
| MultiProc | `4×1` | 0.1943 | 1.58× | 39.4% | **0.9993** | **2.27×** | **56.8%** |
| MultiProc | `8×1` | 0.1867 | 1.64× | 20.5% | 1.3180 | 1.72× | 21.5% |
| Hybrid | `1×4` | **0.0849** | **3.61×** | **90.2%** | 1.8328 | 1.24× | 30.9% |
| Hybrid | `2×2` | 0.0901 | 3.40× | 85.0% | 2.2429 | 1.01× | 25.3% |
| Hybrid | `4×1` | 0.1344 | 2.28× | 57.0% | 1.7382 | 1.31× | 32.6% |
| Hybrid | `2×4` | 0.1630 | 1.88× | 23.5% | 1.4644 | 1.55× | 19.4% |

### 4.3 Weak Scaling (250,000 Packets / ~140 MB per Worker)

| Paradigm | Workers ($w$) | Dataset | Size (MB) | Mean Total (s) | Weak Efficiency $T(1)/T(w)$ |
|---|---:|---|---:|---:|---:|
| OpenMP | 1 | `W1` | 140.2 | 0.0786 | 100.0% |
| OpenMP | 2 | `W2` | 280.9 | 0.1333 | 59.0% |
| OpenMP | 4 | `W4` | 562.2 | 0.4619 | 17.0% |
| MultiProc | 1 | `W1` | 140.2 | 0.0541 | 100.0% |
| MultiProc | 2 | `W2` | 280.9 | 0.1759 | 30.7% |
| MultiProc | 4 | `W4` | 562.2 | 0.6581 | 8.2% |

---

## 5. Trade-Off Analysis & Performance Anomalies

1. **Compute-Bound (Medium) vs. Disk-I/O-Bound (Large):** When the 280.51 MB Medium capture resides in the OS page cache, CPU decoding dominates and **Hybrid (`1×4`)** reaches **3.61×** speedup. On the 842.64 MB Large capture (exceeding free RAM), all workers share one virtual disk (~500 MB/s cap), limiting speedup to **2.27×** (`MultiProc P=4`).
2. **Thread-Private Maps vs. Shared Locking:** Zipfian traffic concentrates 60% of packets in 10% of flows. Using thread/process-private `unordered_map`s eliminates lock contention on hot elephant flows and reduces IPC transfer from $O(N)$ packets to $O(F)$ flows.
3. **2 Physical Cores & Oversubscription:** Scaling from 2 to 4 workers yields diminishing returns, and 8 workers (`8×1`) degrades due to context switching and pipe contention.
4. **Weak-Scaling Page-Cache Cliff:** Efficiency drops sharply at `W4` (562.2 MB) once total data exceeds free RAM and spills to disk.

---

## 6. Build, Live Demo & UI Instructions

```bash
# Build all binaries
make

# Validate correctness against tshark
make test

# Run Phase 4 Live Demonstration (Sequential vs Parallel on same hardware)
make demo

# Launch Interactive Web Analyst Workstation (http://127.0.0.1:8080)
make web

# Launch Desktop Tkinter GUI
make gui
```

---

## Statement on the Use of AI
AI assistance was used for code structuring, documentation formatting, and building the interactive Web/Tkinter evaluation interfaces. All architectural decisions, C++ parallel implementations, correctness verification runs, and experimental measurements were executed and verified directly on the team's Linux testbed.
