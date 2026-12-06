# Phase 1 – Sequential Baseline Report
## Distributed PCAP and NetFlow Aggregator

**Course:** Parallel and Distributed Computing (Fall 2026) — Air University  
**Submitted to:** Mr. Muhammad Ahmad Nawaz  
**Team Members:**
- Muhammad Saim Ch (241559)
- Ashhal Yasir (241535)
- Eman Shabbir (241543)

**Date:** November 29, 2026  

---

## 1. Sequential Implementation Overview

We implemented the sequential baseline in C++17 (`src/seq_aggregator.cpp`) with shared, reusable headers in `include/` so that the exact same packet-decoding and flow-aggregation logic will be reused by the parallel versions in Phases 2 and 3.

### Key Components
1. **PCAP & Protocol Definitions (`include/pcap_format.h`)**:
   - Supports standard little-endian and big-endian `libpcap` formats, both microsecond (`0xa1b2c3d4`, `0xd4c3b2a1`) and nanosecond (`0xa1b23c4d`, `0x4d3cb2a1`) timestamp resolutions.
   - Defines packed structures for Ethernet II, 802.1Q/802.1ad VLAN tags, IPv4, IPv6, TCP, and UDP headers.
2. **Flow Representation (`include/flow.h`)**:
   - `FlowKey`: 38-byte directional 5-tuple `(src_ip[16], dst_ip[16], src_port, dst_port, protocol, ip_version)`. IPv4 addresses occupy the first 4 bytes (zero-padded to 16 bytes), allowing uniform handling of IPv4 and IPv6 flows.
   - `FlowKeyHash`: 64-bit FNV-1a hash with avalanche mixing over the exact `FlowKey` fields.
   - `FlowStats`: Tracks `packet_count`, `byte_count` (wire `orig_len`), `first_ts_ns`, `last_ts_ns`, and bitwise-ORed `tcp_flags`.
3. **Packet Parser (`include/packet_parser.h`)**:
   - Decodes `LINKTYPE_ETHERNET` (including up to 4 stacked 802.1Q/QinQ VLAN tags) and `LINKTYPE_LINUX_SLL`.
   - Decodes IPv4 (respecting variable `IHL`) and IPv6 (safely walking Hop-by-Hop, Routing, Fragment, AH, and Destination Options extension headers).
   - Extracts TCP/UDP source and destination ports and TCP flags; assigns port `0` for ICMP/ICMPv6 and other IP protocols; skips non-IP frames (e.g., ARP) while counting them in total frames read.
4. **Streaming Sequential Aggregator (`src/seq_aggregator.cpp`)**:
   - Uses a 4 MiB `setvbuf` I/O buffer and a single reusable packet buffer to avoid per-packet heap allocations and keep memory usage $O(F)$ in the number of unique flows $F$ rather than $O(N)$ in file size.
   - Aggregates all packets into `std::unordered_map<FlowKey, FlowStats, FlowKeyHash>` ($O(N)$ expected time).
   - Computes protocol distribution, top-$N$ source talkers, top-$N$ busiest destination ports, top-$N$ flows, and optionally exports deterministically sorted flow records to CSV ($O(F \log F)$).
5. **Synthetic PCAP Generator (`src/gen_pcap.cpp`)**:
   - Generates deterministic, valid `libpcap` captures with skewed (Zipf-like) flow popularity (60% of packets hitting the top 10% of flows), mixed IPv4 (85%) / IPv6 (15%), and TCP (70%) / UDP (25%) / ICMP (5%) traffic.

---

## 2. Build and Run Instructions

### Prerequisites
- `g++` (C++17), `make`
- `python3`, `scapy`, and `tshark` (for validation and benchmark automation)

### Build
```bash
make
```
Outputs `bin/seq_aggregator` and `bin/gen_pcap`.

### Run Correctness Validation (`tshark` Cross-Check)
```bash
make test
```
Runs `scripts/validate_tshark.py`, which crafts a multi-protocol PCAP (IPv4 TCP/UDP/ICMP, 802.1Q VLAN-tagged TCP, IPv6 TCP/UDP, and ARP) using Scapy, runs `bin/seq_aggregator`, and compares every 5-tuple flow's packet and byte counts against `tshark`.

### Run Aggregator Manually
```bash
./bin/gen_pcap -o data/test.pcap -n 100000 -f 2000 --seed 42
./bin/seq_aggregator -i data/test.pcap -o results/flows.csv --top 10
```

### Run Multi-Size Baseline Benchmarks
```bash
python3 scripts/run_benchmarks.py
```

---

## 3. Correctness Verification

Running `make test` (`scripts/validate_tshark.py`) produced an exact 100% match against `tshark`:
- **Total frames read:** 18 (17 IP packets + 1 non-IP ARP frame)
- **Unique 5-tuple flows:** 7 (across IPv4 TCP, IPv4 UDP, IPv4 ICMP, 802.1Q VLAN IPv4 TCP, IPv6 TCP, IPv6 UDP)
- **Result:** `VALIDATION PASSED: 7 flows, 17 IP packets (18 total frames) match tshark 100%.`

---

## 4. Baseline Wall-Clock Measurements

### Test Environment
- **CPU:** 13th Gen Intel(R) Core(TM) i5-1334U (2 physical cores, 4 logical CPUs)
- **Memory:** 1.9 GiB RAM, 1.0 GiB Swap (Linux VM)
- **Compiler:** `g++ -O3 -std=c++17`

### Benchmark Results (5 Repeats per Problem Size)

| Dataset | File Size (MB) | Packets | Unique Flows | Parse+Agg Mean (s) | Total Mean (s) | Total Min–Max (s) | Total Stdev (s) | Throughput (Mpps) | Throughput (MB/s) |
|---|---:|---:|---:|---:|---:|---|---:|---:|---:|
| **Small** | 56.11 | 100,000 | 2,000 | 0.053907 | 0.067879 | 0.0316 – 0.1950 | 0.071286 | 3.54 | 1,986.51 |
| **Medium** | 280.51 | 500,000 | 10,000 | 0.585147 | 0.607703 | 0.4689 – 0.8032 | 0.136051 | 0.89 | 499.20 |
| **Large** | 842.64 | 1,500,000 | 25,000 | 1.632323 | 1.665744 | 1.5098 – 1.8977 | 0.161345 | 0.93 | 520.53 |

Raw per-run measurements are saved in `results/phase1_baseline.csv` and aggregated statistics in `results/phase1_summary.json`.

### Key Observations from Baseline Profiling
1. **Parse + Aggregation Dominates Runtime:** Across Medium and Large datasets, `parse_agg` accounts for **96.3% – 98.0%** of total execution time, while summary computation and CSV export take less than 4%. This confirms that parallelizing packet reading, decoding, and local flow aggregation targets the primary bottleneck.
2. **OS Page-Cache Transition:** On the Small dataset (56.11 MB), Run 1 (cold cache + CSV write) took `0.1950 s`, whereas Runs 2–5 hit the OS page cache and ran in `0.0316 – 0.0450 s` (~4.4–5.2 Mpps). On Medium (280.51 MB) and Large (842.64 MB), the file size exceeds available free RAM (~142 MiB), so every run streams from virtual disk at ~500–520 MB/s (~0.9 Mpps).
3. **Low Memory Footprint:** Streaming I/O keeps resident memory proportional to the flow table size ($<5\text{ MB}$ for 25,000 flows), ensuring stability even on memory-constrained VMs.

---

## 5. Updated Decomposition and Mapping Plan for Parallel Versions

Based on our Phase 1 implementation and baseline observations, we refine the parallelization plan from Phase 0 as follows:

### 5.1 Domain Decomposition & PCAP Resynchronization
- **Byte-Range Partitioning:** After rank 0 reads the 24-byte `PcapGlobalHeader` and broadcasts `(snaplen, link_type, is_ns, swap_endian, file_size)` via `MPI_Bcast`, the payload `[24, file_size)` is partitioned into $P$ contiguous byte ranges $[S_r, E_r)$ where $S_r = 24 + \lfloor r \cdot (file\_size - 24) / P \rfloor$.
- **Two-Packet Lookahead Resynchronization:** Because PCAP records have variable lengths, $S_r$ for $r > 0$ may land mid-packet. Rank $r$ scans forward from $S_r$ for a valid 16-byte `PcapPacketHeader` satisfying:
  1. `14 <= incl_len <= snaplen` and `incl_len <= orig_len` (and `incl_len <= 65535`),
  2. Valid timestamp bounds (`ts_sec` within capture window),
  3. **Lookahead check:** Advancing `16 + incl_len` bytes from the candidate header lands on a second valid `PcapPacketHeader` (or exact `file_size`).
- **Boundary Exchange:** Rank $r$ sends its discovered true start offset $S'_r$ to rank $r-1$ via `MPI_Sendrecv` (or `MPI_Allgather` of $P$ `uint64_t` offsets). Each rank $r$ then reads and processes $[S'_r, S'_{r+1})$ using `MPI_File_read_at` (MPI-IO), guaranteeing zero missed or duplicated packets.

### 5.2 Mapping to Processes (MPI Distributed Memory)
1. **Phase A — Parallel Read & Local Aggregation (No Communication):** Each rank $r$ streams its byte range $[S'_r, S'_{r+1})$ using `MPI_File_read_at` in 4 MiB chunks, decodes packets with `pcap_agg::parse_packet`, and inserts into its local `unordered_map<FlowKey, FlowStats, FlowKeyHash>`.
2. **Phase B — Hash-Partitioned Global Shuffle (`MPI_Alltoallv`):**
   - Each local flow `(FlowKey, FlowStats)` is assigned an owner rank $owner = \text{FlowKeyHash}(key) \bmod P$.
   - Ranks serialize packed `(FlowKey, FlowStats)` records (58 bytes per flow, fixed-size struct — no string serialization needed) into $P$ send buffers, exchange counts with `MPI_Alltoall`, and transfer records with `MPI_Alltoallv`.
   - Each rank merges incoming records into its owned partition using `FlowStats::merge()`.
3. **Phase C — Global Summary & Output:**
   - Global counters (`total_packets`, `ip_packets`, `non_ip_pkts`, `total_bytes`, per-protocol totals) are combined via `MPI_Reduce` to rank 0.
   - Top-$N$ talkers/ports/flows (or full sorted flows for CSV verification) are gathered on rank 0 via `MPI_Gatherv`.

### 5.3 Shared-Memory (OpenMP) Alternative / Hybrid Considerations
- For single-node multi-core scaling (e.g., Phase 3 comparison), an OpenMP implementation can reuse the exact same `S'_r` byte-range boundaries across $T$ threads, maintain **thread-private flow hash tables** (eliminating lock/atomic contention on hot elephant flows), and perform a parallel hash-bucketed merge.

### 5.4 Predicted Bottlenecks & Mitigation
- **Single-Disk I/O Contention:** On a single VM with 1 virtual disk, concurrent `MPI_File_read_at` from $P$ ranks may saturate disk bandwidth (~500 MB/s), capping speedup on cold-cache runs. We will measure both cold-cache and warm-cache scaling and separate `t_io`, `t_parse`, `t_comm`, and `t_merge` in Phase 2.
- **Flow Skew:** Zipfian traffic creates elephant flows, but because local aggregation collapses each rank's elephant flow to a single 58-byte record before `MPI_Alltoallv`, communication volume scales with unique flows $F$ rather than total packets $N$.
