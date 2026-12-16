#!/usr/bin/env python3
"""
Phase 4 Live Demonstration Script.
Runs Sequential baseline vs OpenMP, Multi-Process IPC, and Hybrid (MP+OpenMP)
on the same hardware and dataset, verifies 100% SHA-256 CSV equivalence,
and prints a live speedup & efficiency comparison table.
"""

import argparse
import hashlib
import os
import re
import subprocess
import sys

TIMING_RE = re.compile(r"TIMING\s+(.*?)(?:\n|$)")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_kv(line: str) -> dict:
    return dict(tok.split("=", 1) for tok in line.split() if "=" in tok)


def main():
    parser = argparse.ArgumentParser(description="PDC Phase 4 Live Demonstration")
    parser.add_argument("--pcap", default="data/medium_500k.pcap", help="PCAP file to benchmark")
    args = parser.parse_args()

    if not os.path.exists(args.pcap):
        print(f"Error: {args.pcap} not found. Run 'python3 scripts/run_benchmarks.py' first.", file=sys.stderr)
        sys.exit(1)

    size_mb = os.path.getsize(args.pcap) / (1024.0 * 1024.0)
    os.makedirs("results/demo", exist_ok=True)

    plan = [
        ("Sequential",        "./bin/seq_aggregator",    [],               1, 1),
        ("OpenMP (T=2)",      "./bin/omp_aggregator",    ["-t", "2"],      1, 2),
        ("OpenMP (T=4)",      "./bin/omp_aggregator",    ["-t", "4"],      1, 4),
        ("MultiProc (P=2)",   "./bin/mp_aggregator",     ["-p", "2"],      2, 1),
        ("MultiProc (P=4)",   "./bin/mp_aggregator",     ["-p", "4"],      4, 1),
        ("Hybrid (P=1,T=4)",  "./bin/hybrid_aggregator", ["-p", "1", "-t", "4"], 1, 4),
        ("Hybrid (P=2,T=2)",  "./bin/hybrid_aggregator", ["-p", "2", "-t", "2"], 2, 2),
    ]

    print("=" * 92)
    print(f" PHASE 4 LIVE DEMONSTRATION — {args.pcap} ({size_mb:.2f} MB)")
    print("=" * 92)

    # Warmup once so OS page cache is consistent across all runs
    subprocess.run(["./bin/seq_aggregator", "-i", args.pcap, "--quiet"],
                   capture_output=True, text=True, check=True)

    seq_time = None
    seq_hash = None

    header = f"{'Paradigm':<20} {'P×T':<6} {'Total(s)':>9} {'Mpps':>7} {'MB/s':>8} {'Speedup':>9} {'Eff(%)':>8} {'CSV Match':>12}"
    print(header)
    print("-" * 92)

    for label, bin_path, extra, p_cnt, t_cnt in plan:
        csv_path = f"results/demo/{label.replace(' ', '_').replace('(', '').replace(')', '').replace(',', '_')}.csv"
        cmd = [bin_path, "-i", args.pcap, "-o", csv_path, "--quiet"] + extra
        res = subprocess.run(cmd, capture_output=True, text=True, check=True)
        m = TIMING_RE.search(res.stdout)
        kv = parse_kv(m.group(1))

        total_s = float(kv["total_s"])
        mpps = float(kv["throughput_mpps"])
        mbs = float(kv["throughput_mbs"])
        csv_hash = sha256_file(csv_path)

        if seq_time is None:
            seq_time = total_s
            seq_hash = csv_hash
            match_str = "BASELINE"
        else:
            match_str = "100% MATCH" if csv_hash == seq_hash else "MISMATCH"

        workers = p_cnt * t_cnt
        speedup = seq_time / total_s
        eff = (speedup / workers) * 100.0

        print(f"{label:<20} {f'{p_cnt}×{t_cnt}':<6} {total_s:>9.4f} {mpps:>7.2f} {mbs:>8.1f} {speedup:>8.2f}× {eff:>7.1f}% {match_str:>12}")
        if match_str == "MISMATCH":
            sys.exit(1)

    print("=" * 92)
    print("All parallel runs matched Sequential baseline byte-for-byte (SHA-256 verified).")


if __name__ == "__main__":
    main()
