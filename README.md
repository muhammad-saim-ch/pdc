# Distributed PCAP and NetFlow Aggregator

**Course:** Parallel and Distributed Computing (Fall 2026) — Air University  
**Team:** Muhammad Saim Ch (241559), Ashhal Yasir (241535), Eman Shabbir (241543)  
**Instructor:** Mr. Muhammad Ahmad Nawaz  

---

## Project Structure

```
.
├── include/
│   ├── flow.h              # 5-tuple FlowKey, FNV-1a hash, FlowStats, formatting helpers
│   ├── packet_parser.h     # Shared Ethernet/VLAN/IPv4/IPv6/TCP/UDP/ICMP parser
│   └── pcap_format.h       # Standard libpcap & protocol header definitions
├── src/
│   ├── seq_aggregator.cpp  # Phase 1: Single-threaded sequential baseline aggregator
│   └── gen_pcap.cpp        # Deterministic synthetic PCAP generator (IPv4/IPv6, TCP/UDP/ICMP)
├── scripts/
│   ├── validate_tshark.py  # Scapy + tshark correctness verification suite
│   └── run_benchmarks.py   # Multi-size baseline benchmark runner (Small/Medium/Large)
├── data/                   # Generated test PCAP files (created by test/benchmark scripts)
├── results/                # Benchmark CSV/JSON outputs and flow CSV exports
├── Makefile
└── Phase_1_Sequential_Baseline_Report.md
```

---

## Build Instructions

### Prerequisites
- `g++` with C++17 support (tested on GCC/G++ on Linux)
- `make`
- `python3`, `scapy`, and `tshark` (for correctness validation and benchmark automation)

### Compile
```bash
make
```
This produces two binaries in `bin/`:
- `bin/seq_aggregator` — sequential PCAP & NetFlow-style 5-tuple aggregator
- `bin/gen_pcap` — synthetic PCAP traffic generator

To clean build artifacts:
```bash
make clean
```

---

## Run Instructions

### 1. Generate a Synthetic PCAP File
```bash
./bin/gen_pcap -o data/test.pcap -n 100000 -f 2000 --seed 42
```
Options:
- `-o, --output <path>`: Output PCAP file path
- `-n, --packets <count>`: Number of packets to generate (default: `100000`)
- `-f, --flows <count>`: Number of unique 5-tuple flows (default: `5000`)
- `--seed <int>`: RNG seed for reproducibility (default: `42`)

### 2. Run the Sequential Aggregator
```bash
./bin/seq_aggregator -i data/test.pcap -o results/flows.csv --top 10
```
Options:
- `-i, --input <path>`: Input `.pcap` file (required)
- `-o, --output <path>`: Optional CSV output path for sorted 5-tuple flow records
- `--top <N>`: Number of top talkers, busiest ports, and top flows to display (default: `10`)
- `-q, --quiet`: Suppress summary tables and print only the `TIMING` line (used for benchmarking)

### 3. Validate Correctness Against `tshark`
```bash
make test
```
Runs `scripts/validate_tshark.py`, which crafts a multi-protocol PCAP (IPv4, IPv6, TCP, UDP, ICMP, 802.1Q VLAN, and non-IP ARP) with Scapy and verifies a 100% flow-by-flow match against `tshark`.

### 4. Run Phase 1 Baseline Benchmarks
```bash
python3 scripts/run_benchmarks.py
```
Generates Small (`100,000` packets), Medium (`500,000` packets), and Large (`1,500,000` packets) PCAP files, runs `bin/seq_aggregator` 5 times per size, and writes raw timings to `results/phase1_baseline.csv` and summary statistics to `results/phase1_summary.json`.
