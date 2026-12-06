#!/usr/bin/env python3
"""
Phase 2 Side-by-Side Correctness Verification:
Compares bin/omp_aggregator (for T = 1, 2, 4, 8 threads) against
bin/seq_aggregator on both data/validation.pcap and data/small_100k.pcap.
Verifies byte-for-byte identical sorted flow CSV output.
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
THREAD_COUNTS = [1, 2, 4, 8]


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
        seq_res = subprocess.run(
            ["./bin/seq_aggregator", "-i", pcap_path, "-o", seq_csv, "--quiet"],
            capture_output=True, text=True, check=True
        )
        seq_hash = sha256_file(seq_csv)
        with open(seq_csv) as f:
            seq_lines = sum(1 for _ in f) - 1
        print(f"  Sequential : flows={seq_lines}, csv_sha256={seq_hash[:16]}...")
        print(f"    {seq_res.stdout.strip()}")

        for t in THREAD_COUNTS:
            omp_csv = f"results/verify/{label}_omp_t{t}.csv"
            omp_res = subprocess.run(
                ["./bin/omp_aggregator", "-i", pcap_path, "-o", omp_csv, "-t", str(t), "--quiet"],
                capture_output=True, text=True, check=True
            )
            omp_hash = sha256_file(omp_csv)
            if omp_hash != seq_hash:
                print(f"  FAIL (threads={t}): CSV hash mismatch! {omp_hash} != {seq_hash}", file=sys.stderr)
                sys.exit(1)
            print(f"  OpenMP t={t} : MATCH (csv_sha256={omp_hash[:16]}...) | {omp_res.stdout.strip()}")

    print("\nALL PHASE 2 SIDE-BY-SIDE CORRECTNESS CHECKS PASSED (100% byte-for-byte identical CSVs).")


if __name__ == "__main__":
    main()
