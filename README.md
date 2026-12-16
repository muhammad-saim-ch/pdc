# Distributed PCAP and NetFlow Aggregator

**Course:** Parallel and Distributed Computing (Fall 2026) — Air University  
**Team:** Muhammad Saim Ch (241559), Ashhal Yasir (241535), Eman Shabbir (241543)  
**Instructor:** Mr. Muhammad Ahmad Nawaz  
**Repository:** https://github.com/muhammad-saim-ch/pdc  

---

## Project Structure

```
.
├── include/
│   ├── flow.h              # 5-tuple FlowKey (IPv4/IPv6), FNV-1a hash, FlowStats
│   ├── packet_parser.h     # Shared Ethernet/VLAN/Linux SLL/IPv4/IPv6/TCP/UDP/ICMP parser
│   ├── pcap_format.h       # Standard libpcap & protocol header definitions
│   └── pcap_resync.h       # Byte-range 2-to-3-packet lookahead PCAP resynchronization
├── src/
│   ├── seq_aggregator.cpp  # Phase 1: Single-threaded sequential baseline
│   ├── omp_aggregator.cpp  # Phase 2: OpenMP shared-memory parallel aggregator
│   ├── mp_aggregator.cpp   # Phase 3: Multi-Process IPC (fork + POSIX pipe) aggregator
│   ├── hybrid_aggregator.cpp # Phase 3: Hybrid Multi-Process + OpenMP aggregator
│   └── gen_pcap.cpp        # Deterministic synthetic PCAP generator
├── scripts/
│   ├── validate_tshark.py        # Scapy + tshark ground-truth validation
│   ├── verify_phase2.py          # Sequential vs OpenMP SHA-256 CSV verification
│   ├── verify_phase3.py          # Sequential vs MultiProc & Hybrid SHA-256 verification
│   ├── run_benchmarks.py         # Phase 1 multi-size baseline benchmarks
│   ├── run_phase2_benchmarks.py  # Phase 2 OpenMP scaling benchmarks
│   ├── run_phase3_benchmarks.py  # Phase 3 strong & weak scaling campaign
│   ├── live_demo.py              # Phase 4 one-command live demonstration
│   ├── pdc_gui.py                # Desktop Tkinter GUI
│   └── web_server.py             # Local HTTP API + static server for Web Console
├── web/                    # Enterprise Analyst Web Workstation (Tailwind + Lucide)
├── results/                # Benchmark CSV/JSON outputs
├── Makefile
├── Phase_1_Sequential_Baseline_Report.md
├── Phase_2_First_Parallel_Report.md
├── Phase_3_Full_Parallel_Draft_Report.md
└── Phase_4_Final_Report.md
```

---

## Quick Start

### 1. Build All Binaries
```bash
make
```
Produces `bin/seq_aggregator`, `bin/omp_aggregator`, `bin/mp_aggregator`, `bin/hybrid_aggregator`, and `bin/gen_pcap`.

### 2. Generate Test PCAPs & Run Live Demonstration (Phase 4)
```bash
# Validate against tshark
make test

# Generate Small (100k), Medium (500k), and Large (1.5M) captures
python3 scripts/run_benchmarks.py

# Run live side-by-side demonstration (Sequential vs OpenMP, MultiProc, Hybrid)
make demo
```
*(Or pass a custom capture: `python3 scripts/live_demo.py --pcap data/large_1500k.pcap`)*

### 3. Launch Interactive UI
- **Web Analyst Workstation:** `make web` → open `http://127.0.0.1:8080`
- **Desktop Tkinter GUI:** `make gui`

### 4. Manual CLI Usage
```bash
./bin/seq_aggregator -i data/medium_500k.pcap -o results/seq.csv --top 10
./bin/omp_aggregator -i data/medium_500k.pcap -t 4 -o results/omp.csv --top 10
./bin/mp_aggregator -i data/medium_500k.pcap -p 4 -o results/mp.csv --top 10
./bin/hybrid_aggregator -i data/medium_500k.pcap -p 2 -t 2 -o results/hyb.csv --top 10
```

---

## Tagged Repository Releases
- `phase-1` — Sequential baseline, `tshark` validation, and multi-size benchmarks
- `phase-2` — OpenMP shared-memory implementation and preliminary scaling
- `phase-3` — Multi-Process IPC + Hybrid MP+OpenMP, strong/weak scaling campaign, and draft report
- `phase-4` — Final report, Web/Desktop UIs, live demonstration suite, and final release
