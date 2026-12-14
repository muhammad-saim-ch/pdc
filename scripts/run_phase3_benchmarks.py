#!/usr/bin/env python3
"""
Phase 3 Systematic Experimental Campaign:
1. Strong Scaling on Medium (280.51 MB) and Large (842.64 MB) across:
   - Sequential
   - OpenMP (T = 1, 2, 4, 8)
   - Multi-Process IPC (P = 1, 2, 4, 8)
   - Hybrid MP+OpenMP ((P,T) = (1,4), (2,2), (4,1), (2,4))
2. Weak Scaling (250k packets per worker):
   - W1 (250k pkts) on 1 worker
   - W2 (500k pkts) on 2 workers
   - W4 (1000k pkts) on 4 workers
   for both OpenMP and Multi-Process IPC.
"""

import csv
import json
import os
import re
import statistics
import subprocess

REPEATS = 5

TOTAL_RE = re.compile(r"total_s=([0-9.]+)")
PARSE_RE = re.compile(r"parse_agg_s=([0-9.]+)")
MPPS_RE  = re.compile(r"throughput_mpps=([0-9.]+)")
MBS_RE   = re.compile(r"throughput_mbs=([0-9.]+)")


def run_timed(cmd):
    # 1 warmup
    subprocess.run(cmd, capture_output=True, text=True, check=True)
    totals, parses, mpps_l, mbs_l = [], [], [], []
    for _ in range(REPEATS):
        res = subprocess.run(cmd, capture_output=True, text=True, check=True)
        out = res.stdout
        totals.append(float(TOTAL_RE.search(out).group(1)))
        parses.append(float(PARSE_RE.search(out).group(1)))
        mpps_l.append(float(MPPS_RE.search(out).group(1)))
        mbs_l.append(float(MBS_RE.search(out).group(1)))
    return {
        "total_mean_s": round(statistics.mean(totals), 6),
        "total_stdev_s": round(statistics.stdev(totals), 6),
        "parse_mean_s": round(statistics.mean(parses), 6),
        "mpps_mean": round(statistics.mean(mpps_l), 2),
        "mbs_mean": round(statistics.mean(mbs_l), 2),
    }


def main():
    os.makedirs("data", exist_ok=True)
    os.makedirs("results", exist_ok=True)

    # Ensure weak-scaling datasets exist
    weak_specs = [
        ("W1", "data/weak_250k.pcap",  250_000,   5_000,  401),
        ("W2", "data/weak_500k.pcap",  500_000,  10_000,  402),
        ("W4", "data/weak_1000k.pcap", 1_000_000, 20_000, 403),
    ]
    for _, path, pkts, flws, seed in weak_specs:
        if not os.path.exists(path):
            print(f"Generating {path} ({pkts} packets)...")
            subprocess.run(
                ["./bin/gen_pcap", "-o", path, "-n", str(pkts), "-f", str(flws), "--seed", str(seed)],
                check=True,
            )

    strong_rows = []
    strong_datasets = [
        ("Medium", "data/medium_500k.pcap", 500_000),
        ("Large",  "data/large_1500k.pcap", 1_500_000),
    ]

    for ds_name, ds_path, pkts in strong_datasets:
        size_mb = round(os.path.getsize(ds_path) / (1024.0 * 1024.0), 2)
        print(f"\n=== Strong Scaling: {ds_name} ({size_mb:.2f} MB, {pkts} packets) ===")

        seq_m = run_timed(["./bin/seq_aggregator", "-i", ds_path, "--quiet"])
        t_seq = seq_m["total_mean_s"]
        print(f"  Sequential         : total={t_seq:.4f}s")
        strong_rows.append({
            "dataset": ds_name, "size_mb": size_mb, "packets": pkts,
            "paradigm": "Sequential", "procs": 1, "threads": 1, "workers": 1,
            **seq_m, "speedup_vs_seq": 1.0, "efficiency": 1.0,
        })

        for t in [1, 2, 4, 8]:
            m = run_timed(["./bin/omp_aggregator", "-i", ds_path, "-t", str(t), "--quiet"])
            sp = t_seq / m["total_mean_s"]
            eff = sp / t
            print(f"  OpenMP (T={t:<2})      : total={m['total_mean_s']:.4f}s | Speedup={sp:.2f}x, Eff={eff*100:.1f}%")
            strong_rows.append({
                "dataset": ds_name, "size_mb": size_mb, "packets": pkts,
                "paradigm": "OpenMP", "procs": 1, "threads": t, "workers": t,
                **m, "speedup_vs_seq": round(sp, 3), "efficiency": round(eff, 3),
            })

        for p in [1, 2, 4, 8]:
            m = run_timed(["./bin/mp_aggregator", "-i", ds_path, "-p", str(p), "--quiet"])
            sp = t_seq / m["total_mean_s"]
            eff = sp / p
            print(f"  MultiProc (P={p:<2})   : total={m['total_mean_s']:.4f}s | Speedup={sp:.2f}x, Eff={eff*100:.1f}%")
            strong_rows.append({
                "dataset": ds_name, "size_mb": size_mb, "packets": pkts,
                "paradigm": "MultiProc", "procs": p, "threads": 1, "workers": p,
                **m, "speedup_vs_seq": round(sp, 3), "efficiency": round(eff, 3),
            })

        for p, t in [(1, 4), (2, 2), (4, 1), (2, 4)]:
            w = p * t
            m = run_timed(["./bin/hybrid_aggregator", "-i", ds_path, "-p", str(p), "-t", str(t), "--quiet"])
            sp = t_seq / m["total_mean_s"]
            eff = sp / w
            print(f"  Hybrid (P={p},T={t})   : total={m['total_mean_s']:.4f}s | Speedup={sp:.2f}x, Eff={eff*100:.1f}%")
            strong_rows.append({
                "dataset": ds_name, "size_mb": size_mb, "packets": pkts,
                "paradigm": "Hybrid", "procs": p, "threads": t, "workers": w,
                **m, "speedup_vs_seq": round(sp, 3), "efficiency": round(eff, 3),
            })

    # Weak Scaling
    weak_rows = []
    print("\n=== Weak Scaling (250k packets/worker) ===")
    weak_map = {1: ("W1", "data/weak_250k.pcap", 250_000),
                2: ("W2", "data/weak_500k.pcap", 500_000),
                4: ("W4", "data/weak_1000k.pcap", 1_000_000)}

    for paradigm, bin_path, flag in [
        ("OpenMP", "./bin/omp_aggregator", "-t"),
        ("MultiProc", "./bin/mp_aggregator", "-p"),
    ]:
        t1 = None
        for w in [1, 2, 4]:
            w_label, w_path, pkts = weak_map[w]
            size_mb = round(os.path.getsize(w_path) / (1024.0 * 1024.0), 2)
            m = run_timed([bin_path, "-i", w_path, flag, str(w), "--quiet"])
            if t1 is None:
                t1 = m["total_mean_s"]
            weak_eff = t1 / m["total_mean_s"]
            print(f"  {paradigm:<9} w={w} ({w_label}, {size_mb:.1f} MB): total={m['total_mean_s']:.4f}s | WeakEff={weak_eff*100:.1f}%")
            weak_rows.append({
                "paradigm": paradigm, "workers": w, "dataset": w_label,
                "size_mb": size_mb, "packets": pkts,
                **m, "weak_efficiency": round(weak_eff, 3),
            })

    with open("results/phase3_strong_scaling.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(strong_rows[0].keys()))
        writer.writeheader()
        writer.writerows(strong_rows)

    with open("results/phase3_weak_scaling.csv", "w", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(weak_rows[0].keys()))
        writer.writeheader()
        writer.writerows(weak_rows)

    with open("results/phase3_summary.json", "w") as f:
        json.dump({"strong_scaling": strong_rows, "weak_scaling": weak_rows}, f, indent=2)

    print("\nSaved Phase 3 experimental data to results/phase3_*.csv and results/phase3_summary.json")


if __name__ == "__main__":
    main()
