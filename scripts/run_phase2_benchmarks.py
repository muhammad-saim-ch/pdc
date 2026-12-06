#!/usr/bin/env python3
"""
Phase 2 Scaling Benchmark Runner.
Benchmarks bin/seq_aggregator and bin/omp_aggregator (threads = 1, 2, 4, 8)
across Small, Medium, and Large PCAP datasets. Computes Speedup and Efficiency
and saves results to results/phase2_omp_benchmarks.csv and results/phase2_omp_summary.json.
"""

import csv
import json
import os
import re
import statistics
import subprocess

DATASETS = [
    {"name": "Small",  "path": "data/small_100k.pcap",  "packets": 100_000},
    {"name": "Medium", "path": "data/medium_500k.pcap", "packets": 500_000},
    {"name": "Large",  "path": "data/large_1500k.pcap", "packets": 1_500_000},
]
THREAD_COUNTS = [1, 2, 4, 8]
REPEATS = 5

SEQ_RE = re.compile(
    r"TIMING\s+parse_agg_s=([0-9.]+)\s+summary_export_s=([0-9.]+)\s+total_s=([0-9.]+)\s+"
    r"throughput_mpps=([0-9.]+)\s+throughput_mbs=([0-9.]+)\s+packets=(\d+)\s+flows=(\d+)"
)
OMP_RE = re.compile(
    r"TIMING\s+threads=(\d+)\s+resync_s=([0-9.]+)\s+parse_agg_s=([0-9.]+)\s+merge_s=([0-9.]+)\s+"
    r"summary_export_s=([0-9.]+)\s+total_s=([0-9.]+)\s+"
    r"throughput_mpps=([0-9.]+)\s+throughput_mbs=([0-9.]+)\s+packets=(\d+)\s+flows=(\d+)"
)


def main():
    os.makedirs("results", exist_ok=True)
    raw_rows = []
    summary = []

    for ds in DATASETS:
        size_mb = round(os.path.getsize(ds["path"]) / (1024.0 * 1024.0), 2)
        print(f"\n=== Benchmarking {ds['name']} ({size_mb:.2f} MB, {ds['packets']} packets) ===")

        # 1. Sequential baseline (1 warmup + REPEATS)
        subprocess.run(["./bin/seq_aggregator", "-i", ds["path"], "--quiet"],
                       capture_output=True, text=True, check=True)
        seq_totals = []
        seq_parses = []
        for r in range(1, REPEATS + 1):
            res = subprocess.run(["./bin/seq_aggregator", "-i", ds["path"], "--quiet"],
                                 capture_output=True, text=True, check=True)
            m = SEQ_RE.search(res.stdout)
            p_s, s_s, t_s = float(m.group(1)), float(m.group(2)), float(m.group(3))
            mpps, mbs = float(m.group(4)), float(m.group(5))
            seq_parses.append(p_s)
            seq_totals.append(t_s)
            raw_rows.append({
                "dataset": ds["name"], "size_mb": size_mb, "mode": "seq", "threads": 1, "run": r,
                "resync_s": 0.0, "parse_agg_s": p_s, "merge_s": 0.0, "summary_export_s": s_s,
                "total_s": t_s, "throughput_mpps": mpps, "throughput_mbs": mbs,
            })

        t_seq_mean = statistics.mean(seq_totals)
        print(f"  Sequential   : total_mean={t_seq_mean:.4f}s (parse_mean={statistics.mean(seq_parses):.4f}s)")
        summary.append({
            "dataset": ds["name"], "size_mb": size_mb, "mode": "seq", "threads": 1,
            "resync_mean_s": 0.0, "parse_agg_mean_s": round(statistics.mean(seq_parses), 6),
            "merge_mean_s": 0.0, "total_mean_s": round(t_seq_mean, 6),
            "total_stdev_s": round(statistics.stdev(seq_totals), 6),
            "speedup": 1.0, "efficiency": 1.0,
        })

        # 2. OpenMP across thread counts
        for t in THREAD_COUNTS:
            subprocess.run(["./bin/omp_aggregator", "-i", ds["path"], "-t", str(t), "--quiet"],
                           capture_output=True, text=True, check=True)
            omp_resyncs, omp_parses, omp_merges, omp_totals = [], [], [], []
            for r in range(1, REPEATS + 1):
                res = subprocess.run(
                    ["./bin/omp_aggregator", "-i", ds["path"], "-t", str(t), "--quiet"],
                    capture_output=True, text=True, check=True
                )
                m = OMP_RE.search(res.stdout)
                rs, ps, ms, ss, ts = float(m.group(2)), float(m.group(3)), float(m.group(4)), float(m.group(5)), float(m.group(6))
                mpps, mbs = float(m.group(7)), float(m.group(8))
                omp_resyncs.append(rs)
                omp_parses.append(ps)
                omp_merges.append(ms)
                omp_totals.append(ts)
                raw_rows.append({
                    "dataset": ds["name"], "size_mb": size_mb, "mode": "omp", "threads": t, "run": r,
                    "resync_s": rs, "parse_agg_s": ps, "merge_s": ms, "summary_export_s": ss,
                    "total_s": ts, "throughput_mpps": mpps, "throughput_mbs": mbs,
                })

            t_omp_mean = statistics.mean(omp_totals)
            speedup = t_seq_mean / t_omp_mean
            eff = speedup / t
            print(f"  OpenMP t={t:<2}  : total_mean={t_omp_mean:.4f}s (parse={statistics.mean(omp_parses):.4f}s, "
                  f"merge={statistics.mean(omp_merges):.4f}s) | Speedup={speedup:.2f}x, Eff={eff*100:.1f}%")
            summary.append({
                "dataset": ds["name"], "size_mb": size_mb, "mode": "omp", "threads": t,
                "resync_mean_s": round(statistics.mean(omp_resyncs), 6),
                "parse_agg_mean_s": round(statistics.mean(omp_parses), 6),
                "merge_mean_s": round(statistics.mean(omp_merges), 6),
                "total_mean_s": round(t_omp_mean, 6),
                "total_stdev_s": round(statistics.stdev(omp_totals), 6),
                "speedup": round(speedup, 3),
                "efficiency": round(eff, 3),
            })

    with open("results/phase2_omp_benchmarks.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(raw_rows[0].keys()))
        writer.writeheader()
        writer.writerows(raw_rows)

    with open("results/phase2_omp_summary.json", "w") as f:
        json.dump(summary, f, indent=2)

    print("\nSaved raw runs -> results/phase2_omp_benchmarks.csv")
    print("Saved summary  -> results/phase2_omp_summary.json")


if __name__ == "__main__":
    main()
