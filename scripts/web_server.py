#!/usr/bin/env python3
"""
Lightweight HTTP API + Static Server for the Distributed PCAP & NetFlow Aggregator Web Console.
Runs on http://127.0.0.1:8080 with zero external Python dependencies.
"""

import glob
import hashlib
import json
import mimetypes
import os
import re
import subprocess
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
WEB_DIR = os.path.join(ROOT_DIR, "web")
TIMING_RE = re.compile(r"TIMING\s+(.*?)(?:\n|$)")


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_kv_line(line: str) -> dict:
    res = {}
    for tok in line.split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            res[k] = v
    return res


def parse_flow_summary(stdout: str) -> dict:
    summary = {"protocols": [], "talkers": [], "ports": [], "flows": []}
    section = None
    for raw_line in stdout.splitlines():
        line = raw_line.strip()
        if line.startswith("--- Protocol Distribution"):
            section = "protocols"
            continue
        if line.startswith("--- Top") and "Source Talkers" in line:
            section = "talkers"
            continue
        if line.startswith("--- Top") and "Destination Ports" in line:
            section = "ports"
            continue
        if line.startswith("--- Top") and "Flows" in line:
            section = "flows"
            continue
        if not line or line.startswith("TIMING") or line.startswith("==="):
            if line.startswith("TIMING"):
                section = None
            continue

        if section == "protocols":
            m = re.match(r"^(\S+)\s+packets=(\d+)\s+bytes=(\d+)\s+\(([\d.]+)%\)", line)
            if m:
                summary["protocols"].append({
                    "protocol": m.group(1),
                    "packets": int(m.group(2)),
                    "bytes": int(m.group(3)),
                    "pct": float(m.group(4)),
                })
        elif section == "talkers":
            m = re.match(r"^(\S+)\s+packets=(\d+)\s+bytes=(\d+)", line)
            if m:
                summary["talkers"].append({
                    "ip": m.group(1),
                    "packets": int(m.group(2)),
                    "bytes": int(m.group(3)),
                })
        elif section == "ports":
            m = re.match(r"^Port\s+(\d+)\s+packets=(\d+)\s+bytes=(\d+)", line)
            if m:
                summary["ports"].append({
                    "port": int(m.group(1)),
                    "packets": int(m.group(2)),
                    "bytes": int(m.group(3)),
                })
        elif section == "flows":
            m = re.match(r"^(\S+):(\d+)\s+->\s+(\S+):(\d+)\s+\[(\S+)\]\s+pkts=(\d+)\s+bytes=(\d+)", line)
            if m:
                summary["flows"].append({
                    "src": f"{m.group(1)}:{m.group(2)}",
                    "dst": f"{m.group(3)}:{m.group(4)}",
                    "protocol": m.group(5),
                    "packets": int(m.group(6)),
                    "bytes": int(m.group(7)),
                })
    return summary


class ConsoleHandler(BaseHTTPRequestHandler):
    def log_message(self, format, *args):
        pass

    def _send_json(self, code: int, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json(self) -> dict:
        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length) if length > 0 else b"{}"
        return json.loads(raw.decode("utf-8"))

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/api/datasets":
            pcaps = sorted(glob.glob(os.path.join(ROOT_DIR, "data", "*.pcap")))
            items = []
            for p in pcaps:
                sz = os.path.getsize(p)
                items.append({
                    "name": os.path.basename(p),
                    "path": os.path.relpath(p, ROOT_DIR),
                    "size_bytes": sz,
                    "size_mb": round(sz / (1024.0 * 1024.0), 2),
                })
            return self._send_json(200, {"datasets": items})

        if parsed.path == "/api/benchmarks":
            out = {}
            for key, rel in [
                ("phase1", "results/phase1_summary.json"),
                ("phase2", "results/phase2_omp_summary.json"),
                ("phase3", "results/phase3_summary.json"),
            ]:
                p = os.path.join(ROOT_DIR, rel)
                if os.path.exists(p):
                    with open(p) as f:
                        out[key] = json.load(f)
            return self._send_json(200, out)

        # Static file serving
        rel_path = parsed.path.lstrip("/") or "index.html"
        safe_path = os.path.normpath(os.path.join(WEB_DIR, rel_path))
        if not safe_path.startswith(WEB_DIR) or not os.path.isfile(safe_path):
            self.send_error(404, "Not Found")
            return
        ctype, _ = mimetypes.guess_type(safe_path)
        with open(safe_path, "rb") as f:
            data = f.read()
        self.send_response(200)
        self.send_header("Content-Type", ctype or "application/octet-stream")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        parsed = urlparse(self.path)
        try:
            body = self._read_json()
        except Exception as e:
            return self._send_json(400, {"error": f"Invalid JSON: {e}"})

        if parsed.path == "/api/build":
            res = subprocess.run(["make"], cwd=ROOT_DIR, capture_output=True, text=True)
            return self._send_json(200 if res.returncode == 0 else 500, {
                "ok": res.returncode == 0,
                "output": res.stdout + res.stderr,
            })

        if parsed.path == "/api/generate":
            name = os.path.basename(body.get("filename", "custom.pcap"))
            if not name.endswith(".pcap"):
                name += ".pcap"
            packets = max(100, int(body.get("packets", 100000)))
            flows = max(1, int(body.get("flows", 2000)))
            seed = int(body.get("seed", 42))
            out_path = os.path.join(ROOT_DIR, "data", name)
            os.makedirs(os.path.dirname(out_path), exist_ok=True)
            res = subprocess.run(
                [os.path.join(ROOT_DIR, "bin/gen_pcap"), "-o", out_path, "-n", str(packets), "-f", str(flows), "--seed", str(seed)],
                cwd=ROOT_DIR, capture_output=True, text=True
            )
            if res.returncode != 0:
                return self._send_json(500, {"error": res.stderr})
            return self._send_json(200, {
                "ok": True,
                "path": os.path.relpath(out_path, ROOT_DIR),
                "output": res.stdout.strip(),
            })

        if parsed.path == "/api/run":
            rel_pcap = body.get("pcap", "")
            abs_pcap = os.path.normpath(os.path.join(ROOT_DIR, rel_pcap))
            if not abs_pcap.startswith(ROOT_DIR) or not os.path.isfile(abs_pcap):
                return self._send_json(400, {"error": f"PCAP file not found: {rel_pcap}"})

            mode = body.get("mode", "Compare All Paradigms")
            procs = max(1, min(16, int(body.get("procs", 4))))
            threads = max(1, min(16, int(body.get("threads", 4))))
            top_n = max(3, min(50, int(body.get("top_n", 10))))
            verify = bool(body.get("verify", True))

            if mode == "Compare All Paradigms":
                plan = [
                    ("Sequential", "bin/seq_aggregator", [], 1, 1),
                    ("OpenMP", "bin/omp_aggregator", ["-t", str(threads)], 1, threads),
                    ("Multi-Process IPC", "bin/mp_aggregator", ["-p", str(procs)], procs, 1),
                    ("Hybrid (MP+OMP)", "bin/hybrid_aggregator", ["-p", "2", "-t", "2"], 2, 2),
                ]
            elif mode == "Sequential":
                plan = [("Sequential", "bin/seq_aggregator", [], 1, 1)]
            elif mode == "OpenMP":
                plan = [("OpenMP", "bin/omp_aggregator", ["-t", str(threads)], 1, threads)]
            elif mode == "Multi-Process IPC":
                plan = [("Multi-Process IPC", "bin/mp_aggregator", ["-p", str(procs)], procs, 1)]
            elif mode == "Hybrid (MP+OMP)":
                plan = [("Hybrid (MP+OMP)", "bin/hybrid_aggregator", ["-p", str(procs), "-t", str(threads)], procs, threads)]
            else:
                return self._send_json(400, {"error": f"Unknown mode: {mode}"})

            verify_dir = os.path.join(ROOT_DIR, "results", "web_verify")
            os.makedirs(verify_dir, exist_ok=True)

            results = []
            logs = []
            seq_time = None
            seq_hash = None
            flow_summary = None

            for idx, (name, bin_rel, extra, p_cnt, t_cnt) in enumerate(plan):
                csv_path = os.path.join(verify_dir, f"{name.replace(' ', '_')}.csv")
                cmd = [os.path.join(ROOT_DIR, bin_rel), "-i", abs_pcap, "--top", str(top_n)] + extra
                if verify:
                    cmd.extend(["-o", csv_path])

                res = subprocess.run(cmd, cwd=ROOT_DIR, capture_output=True, text=True)
                logs.append(f"$ {' '.join(cmd)}\n{res.stdout}{res.stderr}")
                if res.returncode != 0:
                    return self._send_json(500, {"error": f"{name} failed", "logs": "\n".join(logs)})

                m = TIMING_RE.search(res.stdout)
                if not m:
                    return self._send_json(500, {"error": f"Missing TIMING output from {name}", "logs": "\n".join(logs)})
                kv = parse_kv_line(m.group(1))

                total_s = float(kv.get("total_s", 0.0))
                parse_s = float(kv.get("parse_agg_s", 0.0))
                merge_s = float(kv.get("merge_s", kv.get("ipc_merge_s", 0.0)))
                mpps = float(kv.get("throughput_mpps", 0.0))
                mbs = float(kv.get("throughput_mbs", 0.0))
                pkts = int(kv.get("packets", 0))
                flws = int(kv.get("flows", 0))

                csv_hash = sha256_file(csv_path) if (verify and os.path.exists(csv_path)) else None
                if name == "Sequential":
                    seq_time = total_s
                    seq_hash = csv_hash
                if idx == 0 or name == "OpenMP":
                    parsed_sum = parse_flow_summary(res.stdout)
                    if parsed_sum["flows"]:
                        flow_summary = parsed_sum

                workers = p_cnt * t_cnt
                speedup = (seq_time / total_s) if (seq_time and total_s > 0) else 1.0
                eff = speedup / workers if workers > 0 else 1.0

                if not verify:
                    match_status = "SKIPPED"
                elif seq_hash is None:
                    match_status = "BASELINE" if name == "Sequential" else "UNCHECKED"
                elif csv_hash == seq_hash:
                    match_status = "VERIFIED"
                else:
                    match_status = "MISMATCH"

                results.append({
                    "paradigm": name,
                    "procs": p_cnt,
                    "threads": t_cnt,
                    "config": f"{p_cnt}x{t_cnt}",
                    "parse_s": parse_s,
                    "merge_s": merge_s,
                    "total_s": total_s,
                    "mpps": mpps,
                    "mbs": mbs,
                    "packets": pkts,
                    "flows": flws,
                    "speedup": round(speedup, 3),
                    "efficiency": round(eff, 3),
                    "match": match_status,
                    "csv_sha256": csv_hash[:16] if csv_hash else None,
                })

            return self._send_json(200, {
                "results": results,
                "summary": flow_summary,
                "logs": "\n".join(logs),
                "size_mb": round(os.path.getsize(abs_pcap) / (1024.0 * 1024.0), 2),
            })

        self.send_error(404, "Unknown endpoint")


def main():
    port = int(os.environ.get("PORT", "8080"))
    server = ThreadingHTTPServer(("127.0.0.1", port), ConsoleHandler)
    print(f"NetFlow PDC Console listening on http://127.0.0.1:{port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nShutting down.")


if __name__ == "__main__":
    main()
