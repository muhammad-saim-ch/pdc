#!/usr/bin/env python3
"""
Phase 1 Baseline Benchmark Runner.
Generates Small, Medium, and Large synthetic PCAP datasets (if absent),
runs bin/seq_aggregator multiple times per dataset, and records wall-clock
timings and throughput to results/phase1_baseline.csv and results/phase1_summary.json.
"""

import csv
import json
import os
import re
import statistics
import subprocess
import sys

DATASETS = [
    {"name": "Small",  "path": "data/small_100k.pcap",  "packets": 100_000,   "flows": 2_000,  "seed": 101},
    {"name": "Medium", "path": "data/medium_500k.pcap", "packets": 500_000,   "flows": 10_000, "seed": 202},
    {"name": "Large",  "path": "data/large_1500k.pcap", "packets": 1_500_000, "flows": 25_000, "seed": 303},
]

REPEATS = 5
TIMING_RE = re.compile(
    r"TIMING\s+parse_agg_s=([0-9.]+)\s+summary_export_s=([0-9.]+)\s+total_s=([0-9.]+)\s+"
    r"throughput_mpps=([0-9.]+)\s+throughput_mbs=([0-9.]+)\s+packets=(\d+)\s+flows=(\d+)"
)


def main():
    os.makedirs("data", exist_ok=True)
    os.makedirs("results", exist_ok=True)

    for ds in DATASETS:
        if not os.path.exists(ds["path"]):
            print(f"Generating {ds['name']} dataset ({ds['packets']} packets)...")
            subprocess.run(
                [
                    "./bin/gen_pcap",
                    "-o", ds["path"],
                    "-n", str(ds["packets"]),
                    "-f", str(ds["flows"]),
                    "--seed", str(ds["seed"]),
                ],
                check=True,
            )
        ds["size_bytes"] = os.path.getsize(ds["path"])
        ds["size_mb"] = ds["size_bytes"] / (1024.0 * 1024.0)

    raw_rows = []
    summary = []

    for ds in DATASETS:
        print(f"\nBenchmarking {ds['name']} ({ds['size_mb']:.2f} MB, {ds['packets']} packets)...")
        parse_times = []
        summary_times = []
        total_times = []
        mpps_list = []
        mbs_list = []
        flows_seen = 0

        csv_out = f"results/{ds['name'].lower()}_flows.csv"

        for run_idx in range(1, REPEATS + 1):
            cmd = ["./bin/seq_aggregator", "-i", ds["path"], "--quiet"]
            if run_idx == 1:
                cmd.extend(["-o", csv_out])
            res = subprocess.run(cmd, capture_output=True, text=True, check=True)
            m = TIMING_RE.search(res.stdout)
            if not m:
                raise RuntimeError(f"Failed to parse TIMING line from: {res.stdout}")

            p_s = float(m.group(1))
            s_s = float(m.group(2))
            t_s = float(m.group(3))
            mpps = float(m.group(4))
            mbs = float(m.group(5))
            pkts = int(m.group(6))
            flws = int(m.group(7))
            flows_seen = flws

            parse_times.append(p_s)
            summary_times.append(s_s)
            total_times.append(t_s)
            mpps_list.append(mpps)
            mbs_list.append(mbs)

            raw_rows.append({
                "dataset": ds["name"],
                "run": run_idx,
                "size_mb": round(ds["size_mb"], 2),
                "packets": pkts,
                "flows": flws,
                "parse_agg_s": p_s,
                "summary_export_s": s_s,
                "total_s": t_s,
                "throughput_mpps": mpps,
                "throughput_mbs": mbs,
            })
            print(f"  Run {run_idx}/{REPEATS}: parse_agg={p_s:.4f}s, total={t_s:.4f}s, {mpps:.2f} Mpps, {mbs:.2f} MB/s")

        summary.append({
            "dataset": ds["name"],
            "size_bytes": ds["size_bytes"],
            "size_mb": round(ds["size_mb"], 2),
            "packets": ds["packets"],
            "unique_flows": flows_seen,
            "repeats": REPEATS,
            "parse_agg_mean_s": round(statistics.mean(parse_times), 6),
            "parse_agg_stdev_s": round(statistics.stdev(parse_times), 6),
            "total_mean_s": round(statistics.mean(total_times), 6),
            "total_stdev_s": round(statistics.stdev(total_times), 6),
            "total_min_s": round(min(total_times), 6),
            "total_max_s": round(max(total_times), 6),
            "throughput_mpps_mean": round(statistics.mean(mpps_list), 2),
            "throughput_mbs_mean": round(statistics.mean(mbs_list), 2),
        })

    csv_path = "results/phase1_baseline.csv"
    with open(csv_path, "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(raw_rows[0].keys()))
        writer.writeheader()
        writer.writerows(raw_rows)

    json_path = "results/phase1_summary.json"
    with open(json_path, "w") as f:
        json.dump(summary, f, indent=2)

    print(f"\nSaved raw runs -> {csv_path}")
    print(f"Saved summary  -> {json_path}")


if __name__ == "__main__":
    main()
