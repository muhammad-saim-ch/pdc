#!/usr/bin/env python3
"""
Distributed PCAP & NetFlow Aggregator — Interactive GUI
Supports Sequential, OpenMP, Multi-Process IPC, Hybrid (MP+OpenMP),
side-by-side CSV SHA-256 verification, and live Speedup/Efficiency charts.
"""

import glob
import hashlib
import os
import re
import subprocess
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk

ROOT_DIR = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))

TIMING_RE = re.compile(
    r"TIMING\s+(.*?)(?:\n|$)"
)


def parse_kv_line(line: str) -> dict:
    res = {}
    for tok in line.split():
        if "=" in tok:
            k, v = tok.split("=", 1)
            res[k] = v
    return res


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


class PdcAggregatorGUI:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("Distributed PCAP & NetFlow Aggregator — PDC Suite")
        self.root.geometry("1120x740")
        self.root.minsize(960, 640)

        self.results_data = []  # list of dicts for table & chart
        self.running = False

        self._setup_style()
        self._build_ui()
        self._refresh_pcap_list()

    def _setup_style(self):
        style = ttk.Style()
        available = style.theme_names()
        if "clam" in available:
            style.theme_use("clam")
        self.bg_dark = "#1e2430"
        self.bg_panel = "#262d3d"
        self.fg_text = "#e6edf3"
        self.accent = "#3b82f6"
        self.green = "#22c55e"
        self.amber = "#f59e0b"
        self.purple = "#a855f7"

        self.root.configure(bg=self.bg_dark)
        style.configure("TFrame", background=self.bg_dark)
        style.configure("Panel.TFrame", background=self.bg_panel)
        style.configure("TLabel", background=self.bg_dark, foreground=self.fg_text, font=("Sans", 10))
        style.configure("Panel.TLabel", background=self.bg_panel, foreground=self.fg_text, font=("Sans", 10))
        style.configure("Header.TLabel", background=self.bg_dark, foreground="#ffffff", font=("Sans", 14, "bold"))
        style.configure("KPI.TLabel", background=self.bg_panel, foreground="#60a5fa", font=("Sans", 13, "bold"))
        style.configure("TCheckbutton", background=self.bg_panel, foreground=self.fg_text, font=("Sans", 10))
        style.configure("TButton", font=("Sans", 10, "bold"), padding=5)
        style.configure("Accent.TButton", background=self.accent, foreground="#ffffff", font=("Sans", 10, "bold"), padding=6)
        style.configure("Treeview", background="#1a202c", foreground=self.fg_text, fieldbackground="#1a202c", rowheight=26, font=("Monospace", 9))
        style.configure("Treeview.Heading", background="#334155", foreground="#ffffff", font=("Sans", 9, "bold"))
        style.configure("TNotebook", background=self.bg_dark)
        style.configure("TNotebook.Tab", padding=[12, 6], font=("Sans", 10, "bold"))

    def _build_ui(self):
        # Header
        hdr = ttk.Frame(self.root, padding=(14, 10, 14, 4))
        hdr.pack(fill=tk.X)
        ttk.Label(hdr, text="Distributed PCAP & NetFlow Aggregator", style="Header.TLabel").pack(side=tk.LEFT)
        ttk.Label(hdr, text="Sequential  |  OpenMP  |  Multi-Process IPC  |  Hybrid (MP+OpenMP)", foreground="#94a3b8").pack(side=tk.RIGHT)

        # Control Panel
        ctrl = ttk.Frame(self.root, style="Panel.TFrame", padding=12)
        ctrl.pack(fill=tk.X, padx=14, pady=6)

        # Row 1: PCAP file & Generate
        row1 = ttk.Frame(ctrl, style="Panel.TFrame")
        row1.pack(fill=tk.X, pady=(0, 8))

        ttk.Label(row1, text="PCAP File:", style="Panel.TLabel").pack(side=tk.LEFT, padx=(0, 6))
        self.pcap_var = tk.StringVar()
        self.pcap_combo = ttk.Combobox(row1, textvariable=self.pcap_var, width=44)
        self.pcap_combo.pack(side=tk.LEFT, padx=(0, 6))

        ttk.Button(row1, text="Browse...", command=self._browse_pcap).pack(side=tk.LEFT, padx=3)
        ttk.Button(row1, text="Generate PCAP...", command=self._open_gen_dialog).pack(side=tk.LEFT, padx=3)
        ttk.Button(row1, text="Build (make)", command=self._run_make).pack(side=tk.RIGHT, padx=3)

        # Row 2: Paradigm, P, T, Verify, Run
        row2 = ttk.Frame(ctrl, style="Panel.TFrame")
        row2.pack(fill=tk.X)

        ttk.Label(row2, text="Mode:", style="Panel.TLabel").pack(side=tk.LEFT, padx=(0, 6))
        self.mode_var = tk.StringVar(value="Compare All Paradigms")
        mode_cb = ttk.Combobox(
            row2,
            textvariable=self.mode_var,
            state="readonly",
            width=24,
            values=[
                "Compare All Paradigms",
                "Sequential",
                "OpenMP",
                "Multi-Process IPC",
                "Hybrid (MP + OpenMP)",
            ],
        )
        mode_cb.pack(side=tk.LEFT, padx=(0, 14))

        ttk.Label(row2, text="Processes (P):", style="Panel.TLabel").pack(side=tk.LEFT, padx=(0, 4))
        self.procs_var = tk.IntVar(value=4)
        ttk.Spinbox(row2, from_=1, to=16, textvariable=self.procs_var, width=4).pack(side=tk.LEFT, padx=(0, 12))

        ttk.Label(row2, text="Threads (T):", style="Panel.TLabel").pack(side=tk.LEFT, padx=(0, 4))
        self.threads_var = tk.IntVar(value=4)
        ttk.Spinbox(row2, from_=1, to=16, textvariable=self.threads_var, width=4).pack(side=tk.LEFT, padx=(0, 12))

        ttk.Label(row2, text="Top-N:", style="Panel.TLabel").pack(side=tk.LEFT, padx=(0, 4))
        self.topn_var = tk.IntVar(value=10)
        ttk.Spinbox(row2, from_=3, to=50, textvariable=self.topn_var, width=4).pack(side=tk.LEFT, padx=(0, 12))

        self.verify_var = tk.BooleanVar(value=True)
        ttk.Checkbutton(row2, text="Verify CSV Match", variable=self.verify_var).pack(side=tk.LEFT, padx=(0, 12))

        self.run_btn = ttk.Button(row2, text="▶ Run", style="Accent.TButton", command=self._on_run)
        self.run_btn.pack(side=tk.RIGHT, padx=(6, 0))
        ttk.Button(row2, text="Clear", command=self._clear_results).pack(side=tk.RIGHT, padx=4)

        # KPI Cards
        kpi_frame = ttk.Frame(self.root, padding=(14, 4))
        kpi_frame.pack(fill=tk.X)
        self.kpi_vars = {
            "size": tk.StringVar(value="—"),
            "packets": tk.StringVar(value="—"),
            "flows": tk.StringVar(value="—"),
            "speedup": tk.StringVar(value="—"),
        }
        for title, key in [
            ("PCAP Size", "size"),
            ("Total Packets", "packets"),
            ("Unique 5-Tuples", "flows"),
            ("Best Speedup", "speedup"),
        ]:
            card = ttk.Frame(kpi_frame, style="Panel.TFrame", padding=(12, 8))
            card.pack(side=tk.LEFT, fill=tk.X, expand=True, padx=4)
            ttk.Label(card, text=title, style="Panel.TLabel", foreground="#94a3b8").pack(anchor=tk.W)
            ttk.Label(card, textvariable=self.kpi_vars[key], style="KPI.TLabel").pack(anchor=tk.W)

        # Notebook Tabs
        nb = ttk.Notebook(self.root)
        nb.pack(fill=tk.BOTH, expand=True, padx=14, pady=6)

        # Tab 1: Performance & Speedup
        tab1 = ttk.Frame(nb, padding=8)
        nb.add(tab1, text="Performance & Speedup")

        cols = ("paradigm", "config", "parse_s", "merge_s", "total_s", "mpps", "mbs", "speedup", "eff", "match")
        self.tree = ttk.Treeview(tab1, columns=cols, show="headings", height=7)
        headers = {
            "paradigm": ("Paradigm", 150),
            "config": ("P × T", 70),
            "parse_s": ("Parse+Agg (s)", 105),
            "merge_s": ("Merge/IPC (s)", 105),
            "total_s": ("Total (s)", 90),
            "mpps": ("Mpps", 75),
            "mbs": ("MB/s", 80),
            "speedup": ("Speedup", 85),
            "eff": ("Efficiency", 90),
            "match": ("CSV Match", 100),
        }
        for c, (label, w) in headers.items():
            self.tree.heading(c, text=label)
            self.tree.column(c, width=w, anchor=tk.CENTER if c != "paradigm" else tk.W)
        self.tree.pack(fill=tk.X, pady=(0, 8))

        self.canvas = tk.Canvas(tab1, bg="#161b22", highlightthickness=1, highlightbackground="#334155")
        self.canvas.pack(fill=tk.BOTH, expand=True)
        self.canvas.bind("<Configure>", lambda _e: self._draw_chart())

        # Tab 2: Flow Summary & Top-N
        tab2 = ttk.Frame(nb, padding=8)
        nb.add(tab2, text="Flow Summary & Top-N")
        self.summary_text = tk.Text(
            tab2, bg="#161b22", fg=self.fg_text, font=("Monospace", 10),
            insertbackground="#ffffff", relief=tk.FLAT, padx=10, pady=10
        )
        self.summary_text.pack(fill=tk.BOTH, expand=True)

        # Tab 3: Raw Logs
        tab3 = ttk.Frame(nb, padding=8)
        nb.add(tab3, text="Console Log")
        self.log_text = tk.Text(
            tab3, bg="#0d1117", fg="#cbd5e1", font=("Monospace", 9),
            insertbackground="#ffffff", relief=tk.FLAT, padx=10, pady=10
        )
        self.log_text.pack(fill=tk.BOTH, expand=True)

        # Status Bar
        self.status_var = tk.StringVar(value="Ready.")
        status_bar = ttk.Label(self.root, textvariable=self.status_var, padding=(14, 4), foreground="#94a3b8")
        status_bar.pack(fill=tk.X)

    def _refresh_pcap_list(self):
        pcaps = sorted(glob.glob(os.path.join(ROOT_DIR, "data", "*.pcap")))
        rel_pcaps = [os.path.relpath(p, ROOT_DIR) for p in pcaps]
        self.pcap_combo["values"] = rel_pcaps
        if rel_pcaps and not self.pcap_var.get():
            preferred = "data/medium_500k.pcap" if "data/medium_500k.pcap" in rel_pcaps else rel_pcaps[0]
            self.pcap_var.set(preferred)

    def _browse_pcap(self):
        path = filedialog.askopenfilename(
            initialdir=os.path.join(ROOT_DIR, "data"),
            title="Select PCAP file",
            filetypes=[("PCAP files", "*.pcap *.cap"), ("All files", "*.*")],
        )
        if path:
            self.pcap_var.set(path)

    def _open_gen_dialog(self):
        dlg = tk.Toplevel(self.root)
        dlg.title("Generate Synthetic PCAP")
        dlg.geometry("360x200")
        dlg.configure(bg=self.bg_panel)
        dlg.transient(self.root)
        dlg.grab_set()

        name_v = tk.StringVar(value="data/custom_200k.pcap")
        pkts_v = tk.StringVar(value="200000")
        flows_v = tk.StringVar(value="5000")

        for r, (lbl, var) in enumerate([("Output path:", name_v), ("Packets:", pkts_v), ("Unique flows:", flows_v)]):
            ttk.Label(dlg, text=lbl, style="Panel.TLabel").grid(row=r, column=0, padx=12, pady=8, sticky=tk.W)
            ttk.Entry(dlg, textvariable=var, width=24).grid(row=r, column=1, padx=8, pady=8)

        def do_gen():
            out_p = name_v.get().strip()
            abs_out = out_p if os.path.isabs(out_p) else os.path.join(ROOT_DIR, out_p)
            os.makedirs(os.path.dirname(abs_out), exist_ok=True)
            try:
                subprocess.run(
                    [os.path.join(ROOT_DIR, "bin/gen_pcap"), "-o", abs_out, "-n", pkts_v.get(), "-f", flows_v.get()],
                    check=True, capture_output=True, text=True
                )
                self._refresh_pcap_list()
                self.pcap_var.set(out_p)
                dlg.destroy()
                self._set_status(f"Generated {out_p}")
            except Exception as e:
                messagebox.showerror("Generation Failed", str(e))

        ttk.Button(dlg, text="Generate", style="Accent.TButton", command=do_gen).grid(row=3, column=0, columnspan=2, pady=12)

    def _run_make(self):
        def worker():
            self._set_status("Building binaries with make...")
            res = subprocess.run(["make"], cwd=ROOT_DIR, capture_output=True, text=True)
            self.root.after(0, lambda: self._append_log(res.stdout + res.stderr))
            if res.returncode == 0:
                self.root.after(0, lambda: self._set_status("Build succeeded."))
            else:
                self.root.after(0, lambda: self._set_status("Build failed — see Console Log."))
        threading.Thread(target=worker, daemon=True).start()

    def _clear_results(self):
        self.results_data.clear()
        for item in self.tree.get_children():
            self.tree.delete(item)
        self.summary_text.delete("1.0", tk.END)
        self.log_text.delete("1.0", tk.END)
        self._draw_chart()

    def _set_status(self, msg: str):
        self.status_var.set(msg)

    def _append_log(self, text: str):
        self.log_text.insert(tk.END, text + "\n")
        self.log_text.see(tk.END)

    def _on_run(self):
        if self.running:
            return
        pcap = self.pcap_var.get().strip()
        if not pcap:
            messagebox.showwarning("No PCAP Selected", "Please select or generate a PCAP file.")
            return
        abs_pcap = pcap if os.path.isabs(pcap) else os.path.join(ROOT_DIR, pcap)
        if not os.path.exists(abs_pcap):
            messagebox.showerror("File Not Found", f"PCAP not found:\n{abs_pcap}")
            return

        mode = self.mode_var.get()
        procs = self.procs_var.get()
        threads = self.threads_var.get()
        top_n = self.topn_var.get()
        do_verify = self.verify_var.get()

        self.running = True
        self.run_btn.configure(state=tk.DISABLED)
        threading.Thread(
            target=self._execute_runs,
            args=(abs_pcap, mode, procs, threads, top_n, do_verify),
            daemon=True,
        ).start()

    def _execute_runs(self, abs_pcap, mode, procs, threads, top_n, do_verify):
        try:
            size_mb = os.path.getsize(abs_pcap) / (1024.0 * 1024.0)
            self.root.after(0, lambda: self.kpi_vars["size"].set(f"{size_mb:.2f} MB"))

            verify_dir = os.path.join(ROOT_DIR, "results", "gui_verify")
            os.makedirs(verify_dir, exist_ok=True)

            runs = []
            if mode == "Compare All Paradigms":
                runs = [
                    ("Sequential", "bin/seq_aggregator", [], 1, 1),
                    ("OpenMP", "bin/omp_aggregator", ["-t", str(threads)], 1, threads),
                    ("Multi-Process IPC", "bin/mp_aggregator", ["-p", str(procs)], procs, 1),
                    ("Hybrid (MP+OMP)", "bin/hybrid_aggregator", ["-p", "2", "-t", "2"], 2, 2),
                ]
            elif mode == "Sequential":
                runs = [("Sequential", "bin/seq_aggregator", [], 1, 1)]
            elif mode == "OpenMP":
                runs = [("OpenMP", "bin/omp_aggregator", ["-t", str(threads)], 1, threads)]
            elif mode == "Multi-Process IPC":
                runs = [("Multi-Process IPC", "bin/mp_aggregator", ["-p", str(procs)], procs, 1)]
            elif mode == "Hybrid (MP + OpenMP)":
                runs = [("Hybrid (MP+OMP)", "bin/hybrid_aggregator", ["-p", str(procs), "-t", str(threads)], procs, threads)]

            seq_time = None
            seq_hash = None
            for r in self.results_data:
                if r["paradigm"] == "Sequential":
                    seq_time = r["total_s"]
                    seq_hash = r.get("csv_hash")

            best_speedup = 1.0
            last_summary = ""

            for name, bin_rel, extra_args, p_cnt, t_cnt in runs:
                self.root.after(0, lambda n=name, p=p_cnt, t=t_cnt: self._set_status(f"Running {n} (P={p}, T={t})..."))
                csv_path = os.path.join(verify_dir, f"{name.replace(' ', '_')}.csv")
                cmd = [os.path.join(ROOT_DIR, bin_rel), "-i", abs_pcap, "--top", str(top_n)] + extra_args
                if do_verify:
                    cmd.extend(["-o", csv_path])

                res = subprocess.run(cmd, cwd=ROOT_DIR, capture_output=True, text=True)
                self.root.after(0, lambda out=res.stdout, err=res.stderr, c=" ".join(cmd): self._append_log(f"$ {c}\n{out}{err}"))
                if res.returncode != 0:
                    raise RuntimeError(f"{name} failed:\n{res.stderr}")

                m = TIMING_RE.search(res.stdout)
                if not m:
                    raise RuntimeError(f"Could not parse TIMING output from {name}")
                kv = parse_kv_line(m.group(1))

                total_s = float(kv.get("total_s", 0.0))
                parse_s = float(kv.get("parse_agg_s", 0.0))
                merge_s = float(kv.get("merge_s", kv.get("ipc_merge_s", 0.0)))
                mpps = float(kv.get("throughput_mpps", 0.0))
                mbs = float(kv.get("throughput_mbs", 0.0))
                pkts = int(kv.get("packets", 0))
                flws = int(kv.get("flows", 0))

                csv_hash = sha256_file(csv_path) if do_verify and os.path.exists(csv_path) else None
                if name == "Sequential":
                    seq_time = total_s
                    seq_hash = csv_hash

                workers = p_cnt * t_cnt
                speedup = (seq_time / total_s) if (seq_time and total_s > 0) else 1.0
                eff = speedup / workers if workers > 0 else 1.0
                if speedup > best_speedup:
                    best_speedup = speedup

                if not do_verify:
                    match_str = "Skipped"
                elif seq_hash is None:
                    match_str = "Baseline" if name == "Sequential" else "No Seq Ref"
                elif csv_hash == seq_hash:
                    match_str = "100% Match"
                else:
                    match_str = "MISMATCH"

                entry = {
                    "paradigm": name,
                    "config": f"{p_cnt}×{t_cnt}",
                    "parse_s": parse_s,
                    "merge_s": merge_s,
                    "total_s": total_s,
                    "mpps": mpps,
                    "mbs": mbs,
                    "speedup": speedup,
                    "eff": eff,
                    "match": match_str,
                    "csv_hash": csv_hash,
                }
                last_summary = res.stdout.split("TIMING ")[0].strip()
                self.root.after(0, lambda e=entry, pk=pkts, fl=flws: self._add_result_row(e, pk, fl))

            self.root.after(0, lambda s=last_summary, bs=best_speedup: self._finish_ui(s, bs))
        except Exception as exc:
            self.root.after(0, lambda e=str(exc): messagebox.showerror("Run Error", e))
            self.root.after(0, lambda: self._set_status("Error occurred — check Console Log."))
        finally:
            self.running = False
            self.root.after(0, lambda: self.run_btn.configure(state=tk.NORMAL))

    def _add_result_row(self, e: dict, pkts: int, flws: int):
        self.results_data.append(e)
        self.tree.insert(
            "", tk.END,
            values=(
                e["paradigm"],
                e["config"],
                f"{e['parse_s']:.4f}",
                f"{e['merge_s']:.4f}",
                f"{e['total_s']:.4f}",
                f"{e['mpps']:.2f}",
                f"{e['mbs']:.1f}",
                f"{e['speedup']:.2f}×",
                f"{e['eff']*100:.1f}%",
                e["match"],
            ),
        )
        self.kpi_vars["packets"].set(f"{pkts:,}")
        self.kpi_vars["flows"].set(f"{flws:,}")
        self._draw_chart()

    def _finish_ui(self, summary_str: str, best_speedup: float):
        self.kpi_vars["speedup"].set(f"{best_speedup:.2f}×")
        self.summary_text.delete("1.0", tk.END)
        self.summary_text.insert("1.0", summary_str)
        self._set_status("Completed.")

    def _draw_chart(self):
        c = self.canvas
        c.delete("all")
        w = c.winfo_width()
        h = c.winfo_height()
        if w < 100 or h < 100:
            return
        if not self.results_data:
            c.create_text(w // 2, h // 2, text="Run a benchmark to view Execution Time & Speedup charts",
                          fill="#64748b", font=("Sans", 11))
            return

        # Two side-by-side bar charts: Left = Total Time (s), Right = Speedup (x)
        panels = [
            ("Total Execution Time (s) — Lower is Better", "total_s", "#3b82f6", 0, w // 2, "{:.3f}s"),
            ("Speedup vs Sequential (×) — Higher is Better", "speedup", "#22c55e", w // 2, w, "{:.2f}×"),
        ]
        colors = ["#64748b", "#3b82f6", "#22c55e", "#a855f7", "#f59e0b"]

        for title, key, _default_col, x0, x1, fmt in panels:
            pw = x1 - x0
            c.create_text(x0 + pw // 2, 18, text=title, fill="#e2e8f0", font=("Sans", 10, "bold"))
            vals = [r[key] for r in self.results_data]
            max_v = max(vals) if max(vals) > 0 else 1.0

            pad_l, pad_r, pad_t, pad_b = x0 + 40, x1 - 24, 42, h - 42
            chart_w = max(10, pad_r - pad_l)
            chart_h = max(10, pad_b - pad_t)
            c.create_line(pad_l, pad_b, pad_r, pad_b, fill="#475569")
            c.create_line(pad_l, pad_t, pad_l, pad_b, fill="#475569")

            n = len(self.results_data)
            slot_w = chart_w / max(1, n)
            bar_w = min(56, slot_w * 0.62)

            for idx, r in enumerate(self.results_data):
                v = r[key]
                bh = (v / max_v) * (chart_h * 0.88)
                cx = pad_l + (idx + 0.5) * slot_w
                bx0 = cx - bar_w / 2
                bx1 = cx + bar_w / 2
                by0 = pad_b - bh
                col = colors[idx % len(colors)]

                c.create_rectangle(bx0, by0, bx1, pad_b, fill=col, outline="")
                c.create_text(cx, by0 - 10, text=fmt.format(v), fill="#f8fafc", font=("Sans", 9, "bold"))
                short_lbl = r["paradigm"].replace("Multi-Process IPC", "MultiProc").replace("Hybrid (MP+OMP)", "Hybrid")
                c.create_text(cx, pad_b + 16, text=f"{short_lbl}\n({r['config']})",
                              fill="#cbd5e1", font=("Sans", 8), justify=tk.CENTER)


def main():
    root = tk.Tk()
    PdcAggregatorGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()
