#!/usr/bin/env python3
"""
Phase 3 Side-by-Side Correctness Verification:
Compares bin/mp_aggregator (P = 1, 2, 4, 8) and bin/hybrid_aggregator
((P, T) = (1,4), (2,2), (4,1), (2,4)) against bin/seq_aggregator
across validation.pcap, small_100k.pcap, and medium_500k.pcap.
"""

import hashlib
import os
import subprocess
import sys

TEST_FILES = [
    ("validation", "data/validation.pcap"),
    ("small_100k", "data/small_100k.pcap"),
    ("medium_500k", "data/medium_500k.pcap"),
]
MP_PROCS = [1, 2, 4, 8]
HYBRID_CONFIGS = [(1, 4), (2, 2), (4, 1), (2, 4)]


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def main():
    os.makedirs("results/verify", exist_ok=True)

    for label, pcap_path in TEST_FILES:
        if not os.path.exists(pcap_path):
            print(f"Skipping {label} ({pcap_path} not found)")
            continue

        seq_csv = f"results/verify/{label}_seq.csv"
        print(f"\n=== Verifying {label} ({pcap_path}) ===")
        subprocess.run(
            ["./bin/seq_aggregator", "-i", pcap_path, "-o", seq_csv, "--quiet"],
            capture_output=True, text=True, check=True
        )
        seq_hash = sha256_file(seq_csv)
        print(f"  Sequential       : csv_sha256={seq_hash[:16]}...")

        for p in MP_PROCS:
            mp_csv = f"results/verify/{label}_mp_p{p}.csv"
            res = subprocess.run(
                ["./bin/mp_aggregator", "-i", pcap_path, "-o", mp_csv, "-p", str(p), "--quiet"],
                capture_output=True, text=True, check=True
            )
            h = sha256_file(mp_csv)
            if h != seq_hash:
                print(f"  FAIL MP p={p}: {h} != {seq_hash}", file=sys.stderr)
                sys.exit(1)
            print(f"  MultiProc p={p:<2}   : MATCH ({h[:16]}...) | {res.stdout.strip()}")

        for p, t in HYBRID_CONFIGS:
            hyb_csv = f"results/verify/{label}_hyb_p{p}_t{t}.csv"
            res = subprocess.run(
                ["./bin/hybrid_aggregator", "-i", pcap_path, "-o", hyb_csv, "-p", str(p), "-t", str(t), "--quiet"],
                capture_output=True, text=True, check=True
            )
            h = sha256_file(hyb_csv)
            if h != seq_hash:
                print(f"  FAIL Hybrid p={p},t={t}: {h} != {seq_hash}", file=sys.stderr)
                sys.exit(1)
            print(f"  Hybrid p={p},t={t}   : MATCH ({h[:16]}...) | {res.stdout.strip()}")

    print("\nALL PHASE 3 CORRECTNESS CHECKS PASSED (100% byte-for-byte identical CSVs).")


if __name__ == "__main__":
    main()
