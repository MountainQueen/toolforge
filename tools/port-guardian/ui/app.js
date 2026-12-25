const isTauri = Boolean(window.__TAURI__ && window.__TAURI__.core && window.__TAURI__.core.invoke);

const state = {
  scan: null,
  tab: 'listening',
  selected: null,
  timer: null,
};

const els = {
  subtitle: document.getElementById('subtitle'),
  btnScan: document.getElementById('btnScan'),
  btnDemo: document.getElementById('btnDemo'),
  autoRefresh: document.getElementById('autoRefresh'),
  search: document.getElementById('search'),
  protoFilter: document.getElementById('protoFilter'),
  tableBody: document.getElementById('tableBody'),
  inspectorContent: document.getElementById('inspectorContent'),
  btnKill: document.getElementById('btnKill'),
  statusBar: document.getElementById('statusBar'),
  kpiListening: document.getElementById('kpiListening'),
  kpiExposed: document.getElementById('kpiExposed'),
  kpiConns: document.getElementById('kpiConns'),
  kpiRisks: document.getElementById('kpiRisks'),
  kpiChanges: document.getElementById('kpiChanges'),
};

function browserFallbackDemo() {
  return {
    snapshot: {
      hostOs: 'browser-preview',
      version: '1.0.0',
      summary: {
        listeningPorts: 5,
        publicExposedListening: 4,
        activeConnections: 2,
        criticalRisks: 2,
        highRisks: 0,
        watchRisks: 1,
      },
      entries: [
        {
          id: 'demo-pg', protocol: 'tcp', localAddr: '0.0.0.0', localPort: 5432,
          remoteAddr: '0.0.0.0', remotePort: 0, state: 'LISTEN', isListening: true,
          exposure: 'public-all-interfaces', pid: 1405, processName: 'postgres',
          commandLine: '/usr/lib/postgresql/bin/postgres -c listen_addresses=*',
          serviceHint: 'PostgreSQL', risk: 'critical',
          riskReason: 'PostgreSQL (port 5432) is listening on all interfaces (0.0.0.0/::) — bind to 127.0.0.1.',
        },
        {
          id: 'demo-redis', protocol: 'tcp', localAddr: '0.0.0.0', localPort: 6379,
          remoteAddr: '0.0.0.0', remotePort: 0, state: 'LISTEN', isListening: true,
          exposure: 'public-all-interfaces', pid: 6214, processName: 'redis-server',
          commandLine: 'redis-server *:6379 --protected-mode no',
          serviceHint: 'Redis', risk: 'critical',
          riskReason: 'Redis (port 6379) is listening on all interfaces (0.0.0.0/::).',
        },
        {
          id: 'demo-node', protocol: 'tcp', localAddr: '127.0.0.1', localPort: 3000,
          remoteAddr: '0.0.0.0', remotePort: 0, state: 'LISTEN', isListening: true,
          exposure: 'loopback', pid: 4120, processName: 'node',
          commandLine: 'node server.js --port 3000',
          serviceHint: 'Dev Web Server', risk: 'safe', riskReason: null,
        },
      ],
    },
    changes: [],
  };
}

async function runScan(useDemo = false) {
  els.statusBar.textContent = useDemo ? 'Loading demo snapshot...' : 'Scanning local network sockets & processes...';
  try {
    if (isTauri) {
      const cmd = useDemo ? 'load_demo_snapshot' : 'scan_ports';
      state.scan = await window.__TAURI__.core.invoke(cmd);
    } else {
      state.scan = browserFallbackDemo();
    }
    render();
    const s = state.scan.snapshot.summary;
    els.statusBar.textContent = `Updated (${state.scan.snapshot.hostOs}) — ${s.listeningPorts} listening, ${s.activeConnections} active, ${state.scan.changes.length} diff event(s).`;
  } catch (err) {
    els.statusBar.textContent = `Error: ${err}`;
  }
}

function render() {
  if (!state.scan) return;
  const { snapshot, changes } = state.scan;
  const s = snapshot.summary;

  els.kpiListening.textContent = s.listeningPorts;
  els.kpiExposed.textContent = s.publicExposedListening;
  els.kpiConns.textContent = s.activeConnections;
  els.kpiRisks.textContent = s.criticalRisks + s.highRisks;
  els.kpiChanges.textContent = changes.length;

  const q = els.search.value.trim().toLowerCase();
  const proto = els.protoFilter.value;

  const rows =
    state.tab === 'changes'
      ? changes.map((c) => ({ ...c.entry, _changeKind: c.kind }))
      : snapshot.entries.filter((e) => {
          if (state.tab === 'listening') return e.isListening;
          if (state.tab === 'exposed') return e.isListening && e.exposure === 'public-all-interfaces';
          if (state.tab === 'connections') return !e.isListening;
          if (state.tab === 'risks') return e.risk === 'critical' || e.risk === 'high' || e.risk === 'watch';
          return true;
        });

  const filtered = rows.filter((e) => {
    const isTcp = e.protocol === 'tcp' || e.protocol === 'tcp6';
    if (proto === 'tcp' && !isTcp) return false;
    if (proto === 'udp' && isTcp) return false;
    if (!q) return true;
    const hay = `${e.protocol} ${e.localAddr}:${e.localPort} ${e.remoteAddr}:${e.remotePort} ${e.pid ?? ''} ${e.processName} ${e.serviceHint ?? ''} ${e.riskReason ?? ''}`.toLowerCase();
    return hay.includes(q);
  });

  els.tableBody.innerHTML = '';
  for (const e of filtered) {
    const tr = document.createElement('tr');
    if (state.selected && state.selected.id === e.id) tr.classList.add('selected');
    const remote = e.remotePort ? `${e.remoteAddr}:${e.remotePort}` : '*';
    const badge = e._changeKind
      ? `<span class="badge ${e._changeKind}">${e._changeKind.toUpperCase()}</span>`
      : `<span class="badge ${e.risk}">${e.risk.toUpperCase()}</span>`;

    tr.innerHTML = `
      <td class="mono">${e.protocol.toUpperCase()}</td>
      <td class="mono">${e.localAddr}:${e.localPort}</td>
      <td class="mono">${remote}</td>
      <td>${e.state}</td>
      <td class="mono">${e.pid ?? '—'}</td>
      <td><strong>${e.processName}</strong>${e.serviceHint ? ` <span class="muted">(${e.serviceHint})</span>` : ''}</td>
      <td>${e.exposure}</td>
      <td>${badge}</td>
    `;
    tr.addEventListener('click', () => selectEntry(e, tr));
    els.tableBody.appendChild(tr);
  }
}

function selectEntry(entry, tr) {
  state.selected = entry;
  document.querySelectorAll('#tableBody tr.selected').forEach((r) => r.classList.remove('selected'));
  tr.classList.add('selected');

  els.inspectorContent.textContent = [
    `Process   : ${entry.processName} (PID: ${entry.pid ?? 'unknown'})`,
    `Protocol  : ${entry.protocol.toUpperCase()} [${entry.state}]`,
    `Local     : ${entry.localAddr}:${entry.localPort}`,
    `Remote    : ${entry.remotePort ? `${entry.remoteAddr}:${entry.remotePort}` : '*'}`,
    `Exposure  : ${entry.exposure}`,
    `Service   : ${entry.serviceHint ?? '—'}`,
    `Risk      : ${entry.risk.toUpperCase()}${entry.riskReason ? `\nReason    : ${entry.riskReason}` : ''}`,
    `Binary    : ${entry.executablePath ?? '—'}`,
    `Command   : ${entry.commandLine ?? '—'}`,
  ].join('\n');

  els.btnKill.disabled = !(isTauri && entry.pid && entry.pid > 4);
}

document.querySelectorAll('.kpi').forEach((btn) => {
  btn.addEventListener('click', () => {
    document.querySelectorAll('.kpi').forEach((b) => b.classList.remove('active'));
    btn.classList.add('active');
    state.tab = btn.dataset.tab;
    render();
  });
});

els.btnScan.addEventListener('click', () => runScan(false));
els.btnDemo.addEventListener('click', () => runScan(true));
els.search.addEventListener('input', render);
els.protoFilter.addEventListener('change', render);

els.autoRefresh.addEventListener('change', () => {
  if (state.timer) {
    clearInterval(state.timer);
    state.timer = null;
  }
  if (els.autoRefresh.checked) {
    state.timer = setInterval(() => runScan(false), 3000);
  }
});

els.btnKill.addEventListener('click', async () => {
  if (!state.selected || !state.selected.pid || !isTauri) return;
  const pid = state.selected.pid;
  if (!confirm(`Terminate process ${state.selected.processName} (PID ${pid})?`)) return;
  try {
    const msg = await window.__TAURI__.core.invoke('stop_process', { pid });
    els.statusBar.textContent = msg;
    await runScan(false);
  } catch (err) {
    els.statusBar.textContent = `Terminate failed: ${err}`;
  }
});

runScan(!isTauri);
