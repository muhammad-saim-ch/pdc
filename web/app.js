const state = {
  view: 'runner',
  datasets: [],
  activeDataset: '',
  mode: 'Compare All Paradigms',
  procs: 4,
  threads: 4,
  topN: 10,
  verify: true,
  running: false,
  runResults: [],
  flowSummary: null,
  logs: '',
  benchmarks: null,
  strongTab: 'Large',
};

function init() {
  loadDatasets();
  loadBenchmarks();
  switchView('runner');
  lucide.createIcons();
}

function toggleSidebar(open) {
  const sb = document.getElementById('sidebar');
  const bd = document.getElementById('sidebar-backdrop');
  if (open) {
    sb.classList.remove('-translate-x-full');
    bd.classList.remove('hidden');
  } else {
    sb.classList.add('-translate-x-full');
    bd.classList.add('hidden');
  }
}

function toggleTheme() {
  const html = document.documentElement;
  const isDark = html.classList.toggle('dark');
  const icon = document.getElementById('theme-icon');
  icon.setAttribute('data-lucide', isDark ? 'sun' : 'moon');
  lucide.createIcons();
}

function toggleGenForm() {
  document.getElementById('gen-form').classList.toggle('hidden');
}

async function loadDatasets() {
  try {
    const res = await fetch('/api/datasets');
    const data = await res.json();
    state.datasets = data.datasets || [];
    const sel = document.getElementById('dataset-select');
    sel.innerHTML = state.datasets
      .map(d => `<option value="${d.path}">${d.name} (${d.size_mb} MB)</option>`)
      .join('');
    if (state.datasets.length > 0 && !state.activeDataset) {
      const med = state.datasets.find(d => d.name.includes('medium'));
      state.activeDataset = med ? med.path : state.datasets[0].path;
    }
    sel.value = state.activeDataset;
    updateTopbar();
  } catch (e) {
    appendLog(`Error loading datasets: ${e.message}`);
  }
}

async function loadBenchmarks() {
  try {
    const res = await fetch('/api/benchmarks');
    state.benchmarks = await res.json();
    if (state.view === 'strong' || state.view === 'weak') render();
  } catch (e) {
    appendLog(`Error loading benchmarks: ${e.message}`);
  }
}

function onDatasetChange() {
  state.activeDataset = document.getElementById('dataset-select').value;
  updateTopbar();
}

function updateTopbar() {
  const ds = state.datasets.find(d => d.path === state.activeDataset);
  const titleEl = document.getElementById('topbar-dataset');
  const metaEl = document.getElementById('topbar-meta');
  if (ds) {
    titleEl.textContent = ds.path;
    metaEl.textContent = `${ds.size_mb} MB (${ds.size_bytes.toLocaleString()} bytes) · Ready`;
  } else {
    titleEl.textContent = 'No capture selected';
    metaEl.textContent = 'Generate or select a .pcap file';
  }
}

function setStatusPill(text, tone = 'sky') {
  const pill = document.getElementById('status-pill');
  const txt = document.getElementById('status-pill-text');
  txt.textContent = text;
  const tones = {
    sky: 'bg-sky-500/15 text-sky-600 dark:text-sky-400 border-sky-500/20',
    amber: 'bg-amber-500/10 text-amber-600 dark:text-amber-400 border-amber-500/30',
    emerald: 'bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border-emerald-500/30',
    rose: 'bg-rose-500/10 text-rose-600 dark:text-rose-400 border-rose-500/30',
  };
  pill.className = `hidden sm:inline-flex items-center gap-1.5 rounded-full text-xs font-medium px-2.5 py-1 border ${tones[tone] || tones.sky}`;
}

function appendLog(msg) {
  state.logs += (state.logs ? '\n' : '') + msg;
  if (state.view === 'console') render();
}

async function generateDataset() {
  const filename = document.getElementById('gen-name').value.trim();
  const packets = Number(document.getElementById('gen-pkts').value);
  const flows = Number(document.getElementById('gen-flows').value);
  const btn = document.getElementById('gen-btn');
  btn.disabled = true;
  btn.textContent = 'Generating...';
  setStatusPill('Generating PCAP', 'amber');
  try {
    const res = await fetch('/api/generate', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ filename, packets, flows }),
    });
    const data = await res.json();
    if (!res.ok) throw new Error(data.error || 'Generation failed');
    appendLog(data.output);
    state.activeDataset = data.path;
    await loadDatasets();
    document.getElementById('gen-form').classList.add('hidden');
    setStatusPill('Generated', 'emerald');
  } catch (e) {
    setStatusPill('Error', 'rose');
    appendLog(`Generate error: ${e.message}`);
  } finally {
    btn.disabled = false;
    btn.textContent = 'Generate PCAP';
  }
}

async function rebuildBinaries() {
  setStatusPill('Building...', 'amber');
  try {
    const res = await fetch('/api/build', { method: 'POST', body: '{}' });
    const data = await res.json();
    appendLog(`$ make\n${data.output}`);
    setStatusPill(data.ok ? 'Build OK' : 'Build Failed', data.ok ? 'emerald' : 'rose');
  } catch (e) {
    setStatusPill('Build Error', 'rose');
  }
}

async function executeRun() {
  if (state.running || !state.activeDataset) return;
  state.running = true;
  setStatusPill('Running...', 'amber');
  render();
  try {
    const res = await fetch('/api/run', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        pcap: state.activeDataset,
        mode: state.mode,
        procs: state.procs,
        threads: state.threads,
        top_n: state.topN,
        verify: state.verify,
      }),
    });
    const data = await res.json();
    if (!res.ok) {
      if (data.logs) appendLog(data.logs);
      throw new Error(data.error || 'Execution failed');
    }
    state.runResults = data.results || [];
    state.flowSummary = data.summary || state.flowSummary;
    if (data.logs) appendLog(data.logs);

    const allVerified = state.runResults.every(r => r.match === 'VERIFIED' || r.match === 'BASELINE' || r.match === 'SKIPPED');
    const vPill = document.getElementById('verify-pill');
    const vTxt = document.getElementById('verify-pill-text');
    if (allVerified) {
      vPill.className = 'hidden md:inline-flex items-center gap-1.5 rounded-full text-xs font-medium px-2.5 py-1 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/30';
      vTxt.textContent = state.verify ? 'CSV SHA-256 Verified' : 'Check Skipped';
    } else {
      vPill.className = 'hidden md:inline-flex items-center gap-1.5 rounded-full text-xs font-medium px-2.5 py-1 bg-rose-500/10 text-rose-600 dark:text-rose-400 border border-rose-500/30';
      vTxt.textContent = 'CSV Mismatch';
    }
    setStatusPill('Completed', 'emerald');
  } catch (e) {
    setStatusPill('Failed', 'rose');
    appendLog(`Run error: ${e.message}`);
  } finally {
    state.running = false;
    render();
  }
}

function switchView(view) {
  state.view = view;
  document.querySelectorAll('.nav-item').forEach(btn => {
    const active = btn.getAttribute('data-nav') === view;
    btn.className = active
      ? 'nav-item w-full flex items-center gap-2.5 px-2.5 py-2 rounded-lg text-sm font-medium transition-colors bg-sky-500/15 text-sky-600 dark:text-sky-400 border border-sky-500/20'
      : 'nav-item w-full flex items-center gap-2.5 px-2.5 py-2 rounded-lg text-sm font-medium transition-colors text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800/70 border border-transparent';
  });
  toggleSidebar(false);
  render();
}

function badgeForMatch(m) {
  if (m === 'VERIFIED' || m === 'BASELINE') {
    return `<span class="rounded-full px-2 py-0.5 text-[10px] font-bold uppercase bg-emerald-500/10 text-emerald-600 dark:text-emerald-400 border border-emerald-500/30">${m}</span>`;
  }
  if (m === 'MISMATCH') {
    return `<span class="rounded-full px-2 py-0.5 text-[10px] font-bold uppercase bg-rose-500/10 text-rose-600 dark:text-rose-400 border border-rose-500/30">${m}</span>`;
  }
  return `<span class="rounded-full px-2 py-0.5 text-[10px] font-bold uppercase bg-slate-500/10 text-slate-500 dark:text-slate-400 border border-slate-500/20">${m}</span>`;
}

function renderBarChart(items, valueKey, title, unit, colorClass) {
  if (!items || items.length === 0) {
    return `<div class="h-48 flex items-center justify-center text-xs text-slate-500 dark:text-slate-400 border border-dashed border-slate-200 dark:border-slate-800 rounded-xl">Run a benchmark to populate ${title}</div>`;
  }
  const maxVal = Math.max(...items.map(i => Number(i[valueKey]) || 0), 0.001);
  return `
    <div class="rounded-xl border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 p-4 space-y-3">
      <div class="text-xs font-semibold text-slate-700 dark:text-slate-200">${title}</div>
      <div class="space-y-2.5">
        ${items.map(item => {
          const val = Number(item[valueKey]) || 0;
          const pct = Math.max(2, Math.min(100, (val / maxVal) * 100));
          const lbl = item.label || `${item.paradigm} (${item.config})`;
          return `
            <div class="space-y-1">
              <div class="flex justify-between text-[11px]">
                <span class="font-medium text-slate-700 dark:text-slate-300">${lbl}</span>
                <span class="font-mono text-slate-900 dark:text-white font-semibold">${val.toFixed(valueKey === 'speedup' ? 2 : 4)}${unit}</span>
              </div>
              <div class="h-2 rounded-full bg-slate-200 dark:bg-slate-800 overflow-hidden">
                <div class="h-full rounded-full ${colorClass}" style="width: ${pct}%"></div>
              </div>
            </div>
          `;
        }).join('')}
      </div>
    </div>
  `;
}

function renderRunner() {
  const ds = state.datasets.find(d => d.path === state.activeDataset);
  const latest = state.runResults[0];
  const bestSpeedup = state.runResults.length ? Math.max(...state.runResults.map(r => r.speedup)) : null;

  return `
    <div class="flex flex-wrap items-center justify-between gap-4">
      <div>
        <h1 class="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">Live Parallel Runner</h1>
        <p class="text-sm text-slate-500 dark:text-slate-400">Execute and compare Sequential, OpenMP, Multi-Process IPC, and Hybrid pipelines on live PCAP captures.</p>
      </div>
      <div class="flex items-center gap-2">
        <button onclick="executeRun()" ${state.running ? 'disabled' : ''} class="inline-flex items-center gap-1.5 rounded-lg text-xs font-medium px-3.5 py-2 bg-sky-600 hover:bg-sky-500 disabled:opacity-50 text-white transition-colors">
          <i data-lucide="${state.running ? 'loader-2' : 'play'}" class="h-3.5 w-3.5 ${state.running ? 'animate-spin' : ''}"></i>
          <span>${state.running ? 'Executing...' : 'Run Benchmark'}</span>
        </button>
      </div>
    </div>

    <!-- Execution Controls Card -->
    <div class="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5">
      <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-4 items-end">
        <div>
          <label class="block text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-1.5">Execution Mode</label>
          <select onchange="state.mode = this.value" class="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-2 text-xs focus:outline-none focus:ring-2 focus:ring-sky-500">
            ${['Compare All Paradigms', 'Sequential', 'OpenMP', 'Multi-Process IPC', 'Hybrid (MP+OMP)'].map(m =>
              `<option value="${m}" ${state.mode === m ? 'selected' : ''}>${m}</option>`
            ).join('')}
          </select>
        </div>
        <div>
          <label class="block text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-1.5">Processes (P)</label>
          <input type="number" min="1" max="16" value="${state.procs}" onchange="state.procs = Number(this.value)" class="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-2 text-xs font-mono focus:outline-none focus:ring-2 focus:ring-sky-500" />
        </div>
        <div>
          <label class="block text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-1.5">Threads (T)</label>
          <input type="number" min="1" max="16" value="${state.threads}" onchange="state.threads = Number(this.value)" class="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-2 text-xs font-mono focus:outline-none focus:ring-2 focus:ring-sky-500" />
        </div>
        <div>
          <label class="block text-[11px] font-semibold uppercase tracking-wider text-slate-500 dark:text-slate-400 mb-1.5">Top-N Summary</label>
          <input type="number" min="3" max="50" value="${state.topN}" onchange="state.topN = Number(this.value)" class="w-full rounded-lg border border-slate-300 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 px-3 py-2 text-xs font-mono focus:outline-none focus:ring-2 focus:ring-sky-500" />
        </div>
        <div class="flex items-center h-9">
          <label class="inline-flex items-center gap-2 text-xs text-slate-700 dark:text-slate-300 cursor-pointer">
            <input type="checkbox" ${state.verify ? 'checked' : ''} onchange="state.verify = this.checked" class="rounded border-slate-300 dark:border-slate-700 text-sky-600 focus:ring-sky-500" />
            <span>Verify CSV SHA-256</span>
          </label>
        </div>
      </div>
    </div>

    <!-- KPI Grid -->
    <div class="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
      <div class="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 flex items-center gap-3.5">
        <div class="p-2.5 rounded-lg bg-sky-500/15 text-sky-500"><i data-lucide="hard-drive" class="h-4 w-4"></i></div>
        <div>
          <div class="text-[11px] text-slate-500 dark:text-slate-400">Capture Size</div>
          <div class="text-lg font-bold font-mono text-slate-900 dark:text-white">${ds ? ds.size_mb + ' MB' : '—'}</div>
          <div class="text-[11px] font-mono text-slate-500">${ds ? ds.name : 'No capture'}</div>
        </div>
      </div>
      <div class="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 flex items-center gap-3.5">
        <div class="p-2.5 rounded-lg bg-sky-500/15 text-sky-500"><i data-lucide="layers" class="h-4 w-4"></i></div>
        <div>
          <div class="text-[11px] text-slate-500 dark:text-slate-400">Total Packets</div>
          <div class="text-lg font-bold font-mono text-slate-900 dark:text-white">${latest ? latest.packets.toLocaleString() : '—'}</div>
          <div class="text-[11px] text-slate-500">Wire frames decoded</div>
        </div>
      </div>
      <div class="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 flex items-center gap-3.5">
        <div class="p-2.5 rounded-lg bg-emerald-500/15 text-emerald-500"><i data-lucide="git-branch" class="h-4 w-4"></i></div>
        <div>
          <div class="text-[11px] text-slate-500 dark:text-slate-400">Unique 5-Tuples</div>
          <div class="text-lg font-bold font-mono text-slate-900 dark:text-white">${latest ? latest.flows.toLocaleString() : '—'}</div>
          <div class="text-[11px] text-slate-500">Directional NetFlow records</div>
        </div>
      </div>
      <div class="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-4 flex items-center gap-3.5">
        <div class="p-2.5 rounded-lg bg-amber-500/15 text-amber-500"><i data-lucide="zap" class="h-4 w-4"></i></div>
        <div>
          <div class="text-[11px] text-slate-500 dark:text-slate-400">Peak Speedup</div>
          <div class="text-lg font-bold font-mono text-slate-900 dark:text-white">${bestSpeedup ? bestSpeedup.toFixed(2) + 'x' : '—'}</div>
          <div class="text-[11px] text-slate-500">vs. sequential baseline</div>
        </div>
      </div>
    </div>

    <!-- Results Table -->
    <div class="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
      <div class="flex items-center justify-between">
        <h2 class="text-base font-bold text-slate-900 dark:text-white">Execution Telemetry</h2>
        <span class="text-xs text-slate-500 dark:text-slate-400">${state.runResults.length} run(s) recorded</span>
      </div>
      <div class="overflow-x-auto">
        <table class="w-full text-left text-xs">
          <thead class="bg-slate-50 dark:bg-slate-950 text-slate-500 dark:text-slate-400 border-y border-slate-200 dark:border-slate-800">
            <tr>
              <th class="px-3 py-2 font-semibold">Paradigm</th>
              <th class="px-3 py-2 font-semibold">P × T</th>
              <th class="px-3 py-2 font-semibold">Parse+Agg (s)</th>
              <th class="px-3 py-2 font-semibold">Merge/IPC (s)</th>
              <th class="px-3 py-2 font-semibold">Total (s)</th>
              <th class="px-3 py-2 font-semibold">Throughput</th>
              <th class="px-3 py-2 font-semibold">Speedup</th>
              <th class="px-3 py-2 font-semibold">Efficiency</th>
              <th class="px-3 py-2 font-semibold">Correctness</th>
              <th class="px-3 py-2 font-semibold">CSV SHA-256</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-slate-200 dark:divide-slate-800">
            ${state.runResults.length === 0 ? `
              <tr><td colspan="10" class="px-3 py-8 text-center text-slate-500 dark:text-slate-400">Click "Run Benchmark" above to execute the aggregators.</td></tr>
            ` : state.runResults.map(r => `
              <tr class="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                <td class="px-3 py-2 font-medium text-slate-900 dark:text-white">${r.paradigm}</td>
                <td class="px-3 py-2 font-mono text-slate-600 dark:text-slate-300">${r.config}</td>
                <td class="px-3 py-2 font-mono">${r.parse_s.toFixed(4)}</td>
                <td class="px-3 py-2 font-mono">${r.merge_s.toFixed(4)}</td>
                <td class="px-3 py-2 font-mono font-semibold text-slate-900 dark:text-white">${r.total_s.toFixed(4)}</td>
                <td class="px-3 py-2 font-mono">${r.mpps.toFixed(2)} Mpps · ${r.mbs.toFixed(0)} MB/s</td>
                <td class="px-3 py-2 font-mono font-semibold text-sky-600 dark:text-sky-400">${r.speedup.toFixed(2)}x</td>
                <td class="px-3 py-2 font-mono">${(r.efficiency * 100).toFixed(1)}%</td>
                <td class="px-3 py-2">${badgeForMatch(r.match)}</td>
                <td class="px-3 py-2 font-mono text-slate-500">${r.csv_sha256 || '—'}</td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      </div>

      <!-- Charts -->
      <div class="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-2">
        ${renderBarChart(state.runResults, 'total_s', 'Total Execution Time (Lower is Better)', 's', 'bg-sky-500')}
        ${renderBarChart(state.runResults, 'speedup', 'Speedup vs. Sequential (Higher is Better)', 'x', 'bg-emerald-500')}
      </div>
    </div>
  `;
}

function renderFlows() {
  const s = state.flowSummary;
  return `
    <div>
      <h1 class="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">Flow Inspector</h1>
      <p class="text-sm text-slate-500 dark:text-slate-400">Aggregated 5-tuple NetFlow statistics, protocol breakdown, top talkers, and busiest ports.</p>
    </div>

    ${!s ? `
      <div class="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-8 text-center text-sm text-slate-500 dark:text-slate-400">
        No flow telemetry loaded yet. Run any benchmark from the Live Runner first.
      </div>
    ` : `
      <div class="grid grid-cols-1 lg:grid-cols-3 gap-4">
        <!-- Protocols -->
        <div class="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3">
          <h2 class="text-base font-bold">Protocol Distribution</h2>
          <table class="w-full text-left text-xs">
            <thead class="bg-slate-50 dark:bg-slate-950 text-slate-500 border-y border-slate-200 dark:border-slate-800">
              <tr><th class="px-3 py-2">Proto</th><th class="px-3 py-2">Packets</th><th class="px-3 py-2">Share</th></tr>
            </thead>
            <tbody class="divide-y divide-slate-200 dark:divide-slate-800">
              ${s.protocols.map(p => `
                <tr>
                  <td class="px-3 py-2 font-mono font-semibold">${p.protocol}</td>
                  <td class="px-3 py-2 font-mono">${p.packets.toLocaleString()}</td>
                  <td class="px-3 py-2 font-mono">${p.pct.toFixed(2)}%</td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>

        <!-- Top Talkers -->
        <div class="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3">
          <h2 class="text-base font-bold">Top Source Talkers</h2>
          <div class="overflow-x-auto">
            <table class="w-full text-left text-xs">
              <thead class="bg-slate-50 dark:bg-slate-950 text-slate-500 border-y border-slate-200 dark:border-slate-800">
                <tr><th class="px-3 py-2">Source IP</th><th class="px-3 py-2">Packets</th><th class="px-3 py-2">Bytes</th></tr>
              </thead>
              <tbody class="divide-y divide-slate-200 dark:divide-slate-800">
                ${s.talkers.map(t => `
                  <tr>
                    <td class="px-3 py-2 font-mono">${t.ip}</td>
                    <td class="px-3 py-2 font-mono">${t.packets.toLocaleString()}</td>
                    <td class="px-3 py-2 font-mono">${t.bytes.toLocaleString()}</td>
                  </tr>
                `).join('')}
              </tbody>
            </table>
          </div>
        </div>

        <!-- Busiest Ports -->
        <div class="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3">
          <h2 class="text-base font-bold">Busiest Destination Ports</h2>
          <table class="w-full text-left text-xs">
            <thead class="bg-slate-50 dark:bg-slate-950 text-slate-500 border-y border-slate-200 dark:border-slate-800">
              <tr><th class="px-3 py-2">Port</th><th class="px-3 py-2">Packets</th><th class="px-3 py-2">Bytes</th></tr>
            </thead>
            <tbody class="divide-y divide-slate-200 dark:divide-slate-800">
              ${s.ports.map(p => `
                <tr>
                  <td class="px-3 py-2 font-mono font-semibold">${p.port}</td>
                  <td class="px-3 py-2 font-mono">${p.packets.toLocaleString()}</td>
                  <td class="px-3 py-2 font-mono">${p.bytes.toLocaleString()}</td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      </div>

      <!-- Top Flows -->
      <div class="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3">
        <h2 class="text-base font-bold">Top 5-Tuple Flows (by Bytes)</h2>
        <div class="overflow-x-auto">
          <table class="w-full text-left text-xs">
            <thead class="bg-slate-50 dark:bg-slate-950 text-slate-500 border-y border-slate-200 dark:border-slate-800">
              <tr>
                <th class="px-3 py-2">Source Endpoint</th>
                <th class="px-3 py-2">Destination Endpoint</th>
                <th class="px-3 py-2">Protocol</th>
                <th class="px-3 py-2">Packets</th>
                <th class="px-3 py-2">Bytes</th>
              </tr>
            </thead>
            <tbody class="divide-y divide-slate-200 dark:divide-slate-800">
              ${s.flows.map(f => `
                <tr class="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                  <td class="px-3 py-2 font-mono">${f.src}</td>
                  <td class="px-3 py-2 font-mono">${f.dst}</td>
                  <td class="px-3 py-2 font-mono">${f.protocol}</td>
                  <td class="px-3 py-2 font-mono">${f.packets.toLocaleString()}</td>
                  <td class="px-3 py-2 font-mono font-semibold">${f.bytes.toLocaleString()}</td>
                </tr>
              `).join('')}
            </tbody>
          </table>
        </div>
      </div>
    `}
  `;
}

function renderStrongScaling() {
  const rows = state.benchmarks?.phase3?.strong_scaling || [];
  const filtered = rows.filter(r => r.dataset === state.strongTab);
  const chartItems = filtered.map(r => ({
    label: `${r.paradigm} (${r.procs}x${r.threads})`,
    speedup: r.speedup_vs_seq,
    total_mean_s: r.total_mean_s,
  }));

  return `
    <div class="flex flex-wrap items-center justify-between gap-4">
      <div>
        <h1 class="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">Strong Scaling Campaign</h1>
        <p class="text-sm text-slate-500 dark:text-slate-400">Phase 3 experimental campaign (1 warmup + 5 repeats) across Medium (280.51 MB) and Large (842.64 MB).</p>
      </div>
      <div class="rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-1 inline-flex gap-1">
        ${['Medium', 'Large'].map(tab => `
          <button onclick="state.strongTab='${tab}'; render();" class="px-3 py-1.5 rounded-lg text-xs font-medium transition-colors ${state.strongTab === tab ? 'bg-sky-600 text-white' : 'text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800'}">${tab}</button>
        `).join('')}
      </div>
    </div>

    <div class="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
      <div class="overflow-x-auto">
        <table class="w-full text-left text-xs">
          <thead class="bg-slate-50 dark:bg-slate-950 text-slate-500 border-y border-slate-200 dark:border-slate-800">
            <tr>
              <th class="px-3 py-2">Paradigm</th>
              <th class="px-3 py-2">Config</th>
              <th class="px-3 py-2">Workers</th>
              <th class="px-3 py-2">Mean Total (s)</th>
              <th class="px-3 py-2">Stdev (s)</th>
              <th class="px-3 py-2">Throughput</th>
              <th class="px-3 py-2">Speedup</th>
              <th class="px-3 py-2">Efficiency</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-slate-200 dark:divide-slate-800">
            ${filtered.map(r => `
              <tr class="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                <td class="px-3 py-2 font-medium text-slate-900 dark:text-white">${r.paradigm}</td>
                <td class="px-3 py-2 font-mono">${r.procs}x${r.threads}</td>
                <td class="px-3 py-2 font-mono">${r.workers}</td>
                <td class="px-3 py-2 font-mono font-semibold">${r.total_mean_s.toFixed(4)}</td>
                <td class="px-3 py-2 font-mono text-slate-500">${r.total_stdev_s.toFixed(4)}</td>
                <td class="px-3 py-2 font-mono">${r.mpps_mean.toFixed(2)} Mpps</td>
                <td class="px-3 py-2 font-mono font-semibold text-sky-600 dark:text-sky-400">${r.speedup_vs_seq.toFixed(2)}x</td>
                <td class="px-3 py-2 font-mono">${(r.efficiency * 100).toFixed(1)}%</td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      </div>
      <div class="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-2">
        ${renderBarChart(chartItems, 'total_mean_s', `${state.strongTab} — Mean Execution Time (s)`, 's', 'bg-sky-500')}
        ${renderBarChart(chartItems, 'speedup', `${state.strongTab} — Speedup vs Sequential`, 'x', 'bg-emerald-500')}
      </div>
    </div>
  `;
}

function renderWeakScaling() {
  const rows = state.benchmarks?.phase3?.weak_scaling || [];
  const chartItems = rows.map(r => ({
    label: `${r.paradigm} w=${r.workers} (${r.dataset})`,
    weak_eff_pct: Number((r.weak_efficiency * 100).toFixed(1)),
    total_mean_s: r.total_mean_s,
  }));

  return `
    <div>
      <h1 class="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">Weak Scaling Analysis</h1>
      <p class="text-sm text-slate-500 dark:text-slate-400">Fixed 250,000 packets (~140 MB) per worker, illustrating the OS page-cache-to-disk bandwidth cliff at W4.</p>
    </div>

    <div class="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-4">
      <div class="overflow-x-auto">
        <table class="w-full text-left text-xs">
          <thead class="bg-slate-50 dark:bg-slate-950 text-slate-500 border-y border-slate-200 dark:border-slate-800">
            <tr>
              <th class="px-3 py-2">Paradigm</th>
              <th class="px-3 py-2">Workers</th>
              <th class="px-3 py-2">Dataset</th>
              <th class="px-3 py-2">Size (MB)</th>
              <th class="px-3 py-2">Packets</th>
              <th class="px-3 py-2">Mean Total (s)</th>
              <th class="px-3 py-2">Weak Efficiency</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-slate-200 dark:divide-slate-800">
            ${rows.map(r => `
              <tr class="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                <td class="px-3 py-2 font-medium text-slate-900 dark:text-white">${r.paradigm}</td>
                <td class="px-3 py-2 font-mono">${r.workers}</td>
                <td class="px-3 py-2 font-mono">${r.dataset}</td>
                <td class="px-3 py-2 font-mono">${r.size_mb}</td>
                <td class="px-3 py-2 font-mono">${r.packets.toLocaleString()}</td>
                <td class="px-3 py-2 font-mono font-semibold">${r.total_mean_s.toFixed(4)}</td>
                <td class="px-3 py-2 font-mono font-semibold text-amber-600 dark:text-amber-400">${(r.weak_efficiency * 100).toFixed(1)}%</td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      </div>
      <div class="grid grid-cols-1 lg:grid-cols-2 gap-4 pt-2">
        ${renderBarChart(chartItems, 'total_mean_s', 'Weak Scaling Total Time (s)', 's', 'bg-sky-500')}
        ${renderBarChart(chartItems, 'weak_eff_pct', 'Weak Scaling Efficiency (%)', '%', 'bg-amber-500')}
      </div>
    </div>
  `;
}

function renderMapping() {
  const rows = [
    ['Global Header & Ref Timestamp', 'Serial (Replicate)', 'All', 'Read once pre-fork / pre-parallel', 'Single 24B + 16B pread on rank 0'],
    ['PCAP Boundary Resync', 'Domain (1D byte-range)', 'OpenMP / MultiProc / Hybrid', 'OMP barrier / Deterministic pure fn', 'Stateless pread; 3-packet lookahead'],
    ['Packet Read, Decode & Local Agg', 'Data-Parallel Slices', 'OpenMP / fork() / Hybrid', 'None (lock-free private maps)', '2-4 MiB private buffers; L1/L2 local'],
    ['Flow Table Merge', 'Hash-Partitioned Reduction', 'OMP Sharded / Pipe IPC', 'OMP barrier / write()+read() pipes', 'Packed FlowRecordMsg O(F) transfer'],
    ['Summary & CSV Export', 'Serial Post-Processing', 'Rank 0 / Main Thread', 'Post-barrier / waitpid()', 'std::sort O(F log F) + 1 MiB fwrite'],
  ];
  return `
    <div>
      <h1 class="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">Concurrency & Parallelism (CP) Mapping</h1>
      <p class="text-sm text-slate-500 dark:text-slate-400">Architectural mapping across pipeline stages, decomposition strategies, synchronization, and hardware resources.</p>
    </div>

    <div class="rounded-2xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5">
      <div class="overflow-x-auto">
        <table class="w-full text-left text-xs">
          <thead class="bg-slate-50 dark:bg-slate-950 text-slate-500 border-y border-slate-200 dark:border-slate-800">
            <tr>
              <th class="px-3 py-2">Pipeline Stage</th>
              <th class="px-3 py-2">Decomposition</th>
              <th class="px-3 py-2">Paradigm</th>
              <th class="px-3 py-2">Sync / Communication</th>
              <th class="px-3 py-2">Memory & OS Mapping</th>
            </tr>
          </thead>
          <tbody class="divide-y divide-slate-200 dark:divide-slate-800">
            ${rows.map(r => `
              <tr>
                <td class="px-3 py-2.5 font-semibold text-slate-900 dark:text-white">${r[0]}</td>
                <td class="px-3 py-2.5">${r[1]}</td>
                <td class="px-3 py-2.5 font-mono text-sky-600 dark:text-sky-400">${r[2]}</td>
                <td class="px-3 py-2.5">${r[3]}</td>
                <td class="px-3 py-2.5 font-mono text-slate-600 dark:text-slate-300">${r[4]}</td>
              </tr>
            `).join('')}
          </tbody>
        </table>
      </div>
    </div>
  `;
}

function renderConsole() {
  return `
    <div class="flex items-center justify-between">
      <div>
        <h1 class="text-2xl font-bold tracking-tight text-slate-900 dark:text-white">Console Output</h1>
        <p class="text-sm text-slate-500 dark:text-slate-400">Raw stdout/stderr stream from C++ aggregator binaries and build commands.</p>
      </div>
      <button onclick="state.logs=''; render();" class="inline-flex items-center gap-1.5 rounded-lg text-xs font-medium px-3 py-1.5 border border-slate-200 dark:border-slate-800 hover:bg-slate-100 dark:hover:bg-slate-800">
        <i data-lucide="trash-2" class="h-3.5 w-3.5"></i> Clear Log
      </button>
    </div>
    <div class="rounded-2xl border border-slate-200 dark:border-slate-800 bg-slate-950 p-4">
      <pre class="text-xs font-mono text-slate-300 whitespace-pre-wrap overflow-x-auto max-h-[65vh] overflow-y-auto">${state.logs || 'No commands executed yet.'}</pre>
    </div>
  `;
}

function render() {
  const el = document.getElementById('main-content');
  if (state.view === 'runner') el.innerHTML = renderRunner();
  else if (state.view === 'flows') el.innerHTML = renderFlows();
  else if (state.view === 'strong') el.innerHTML = renderStrongScaling();
  else if (state.view === 'weak') el.innerHTML = renderWeakScaling();
  else if (state.view === 'mapping') el.innerHTML = renderMapping();
  else if (state.view === 'console') el.innerHTML = renderConsole();
  lucide.createIcons();
}

document.addEventListener('DOMContentLoaded', init);
