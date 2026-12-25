#!/usr/bin/env node
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import {
  FlightStore,
  replayRecordedSession,
  startRecorderProxy,
  TOOL_VERSION,
} from './index.js';
import type { ReplayReport } from './types.js';

const HELP = `API Flight Recorder v${TOOL_VERSION} (ToolForge — Node.js / SQLite)
Records HTTP API traffic into SQLite with automatic PII/secret redaction,
and replays recorded flight logs against new versions to catch status & schema regressions.

USAGE:
  api-flight-recorder record --target <url> --db ./flight.sqlite [--port 8088] [--session s1]
  api-flight-recorder replay --db ./flight.sqlite --target <url> [--json report.json] [--fail-on-regression]
  api-flight-recorder inspect --db ./flight.sqlite
  api-flight-recorder --demo`;

function printReplayReport(rep: ReplayReport): void {
  console.log('\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
  console.log(`  API Flight Recorder v${rep.version} — Replay Report`);
  console.log('━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━');
  console.log(`  SQLite DB : ${rep.dbPath}`);
  console.log(`  Target    : ${rep.targetBaseUrl}`);
  console.log(`  Summary   : Replayed=${rep.totalReplayed} | Passed=${rep.passedCount} | Regressions=${rep.regressionCount}\n`);
  for (const e of rep.entries) {
    const tag = e.statusMatched && e.bodyShapeMatched ? '[PASS]' : '[DIFF]';
    console.log(`  ${tag} #${e.exchangeId} ${e.method} ${e.path}  HTTP ${e.expectedStatus} -> ${e.actualStatus} (${e.recordedDurationMs}ms -> ${e.replayDurationMs}ms)`);
    if (e.diffNote) console.log(`         ↳ ${e.diffNote}`);
  }
  console.log('\n━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━\n');
}

async function runDemo(): Promise<void> {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'afr-demo-'));
  const dbPath = path.join(tmpDir, 'demo-flight.sqlite');

  const v1 = http.createServer((req, res) => {
    if (req.url === '/api/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok', version: '1.0' }));
    } else if (req.url === '/api/users/me') {
      res.writeHead(200, { 'Content-Type': 'application/json', 'Set-Cookie': 'sid=secret123; HttpOnly' });
      res.end(JSON.stringify({ id: 42, email: 'alice@company.com', role: 'admin' }));
    } else {
      res.writeHead(201, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ orderId: 9001, total: 49.99 }));
    }
  });

  // v2 introduces a schema drift on /api/users/me and a 500 regression on POST /api/orders!
  const v2 = http.createServer((req, res) => {
    if (req.url === '/api/health') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ status: 'ok', version: '2.0' }));
    } else if (req.url === '/api/users/me') {
      res.writeHead(200, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ userId: 42, role: 'admin' })); // schema key drift!
    } else {
      res.writeHead(500, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Database timeout' }));
    }
  });

  await Promise.all([
    new Promise<void>((r) => v1.listen(0, '127.0.0.1', () => r())),
    new Promise<void>((r) => v2.listen(0, '127.0.0.1', () => r())),
  ]);

  const v1Url = `http://127.0.0.1:${(v1.address() as { port: number }).port}`;
  const v2Url = `http://127.0.0.1:${(v2.address() as { port: number }).port}`;
  const store = new FlightStore(dbPath);
  const proxy = await startRecorderProxy(v1Url, store, 'demo-session');

  try {
    await fetch(`${proxy.proxyUrl}/api/health`);
    await fetch(`${proxy.proxyUrl}/api/users/me`, {
      headers: { Authorization: 'Bearer eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiI0MiJ9.secretSig999' },
    });
    await fetch(`${proxy.proxyUrl}/api/orders`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: 'buyer@example.com', password: 'MySecretPassword', item: 'pro-plan' }),
    });

    const saved = store.listAll();
    const totalRedactions = saved.reduce((sum, x) => sum + x.redactionsCount, 0);
    console.log(`\n[api-flight-recorder] Recorded ${saved.length} exchanges to SQLite (${totalRedactions} secrets/PII auto-redacted).`);

    const report = await replayRecordedSession(store, v2Url);
    printReplayReport(report);
  } finally {
    await proxy.close();
    store.close();
    await Promise.all([
      new Promise<void>((r) => v1.close(() => r())),
      new Promise<void>((r) => v2.close(() => r())),
    ]);
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes('-h') || args.includes('--help')) {
    console.log(HELP);
    return;
  }
  if (args.includes('-v') || args.includes('--version')) {
    console.log(TOOL_VERSION);
    return;
  }
  if (args.includes('--demo')) {
    await runDemo();
    return;
  }

  const mode = args[0];
  const getFlag = (name: string): string | undefined => {
    const idx = args.indexOf(name);
    return idx >= 0 ? args[idx + 1] : undefined;
  };

  const dbPath = getFlag('--db') ?? './flight-log.sqlite';
  const target = getFlag('--target');
  const session = getFlag('--session') ?? `session-${Date.now()}`;

  if (mode === 'record') {
    if (!target) throw new Error('--target <url> is required for record mode.');
    const port = Number(getFlag('--port') ?? '8088');
    const store = new FlightStore(dbPath);
    const proxy = await startRecorderProxy(target, store, session, port);
    console.log(`[api-flight-recorder] Recording proxy on ${proxy.proxyUrl} -> ${target} (SQLite: ${store.dbPath})`);
    process.on('SIGINT', async () => {
      await proxy.close();
      store.close();
      process.exit(0);
    });
    return;
  }

  if (mode === 'replay') {
    if (!target) throw new Error('--target <url> is required for replay mode.');
    const store = new FlightStore(dbPath);
    try {
      const rep = await replayRecordedSession(store, target, getFlag('--session'));
      printReplayReport(rep);
      const jsonOut = getFlag('--json');
      if (jsonOut) fs.writeFileSync(jsonOut, JSON.stringify(rep, null, 2), 'utf8');
      if (args.includes('--fail-on-regression') && rep.regressionCount > 0) process.exitCode = 1;
    } finally {
      store.close();
    }
    return;
  }

  if (mode === 'inspect') {
    const store = new FlightStore(dbPath);
    try {
      const all = store.listAll();
      console.log(`Recorded exchanges in ${store.dbPath}: ${all.length}`);
      for (const e of all) {
        console.log(`  #${e.id} [${e.sessionId}] ${e.method} ${e.path} -> HTTP ${e.responseStatus} (${e.durationMs}ms, redactions=${e.redactionsCount})`);
      }
    } finally {
      store.close();
    }
    return;
  }

  console.log(HELP);
  process.exitCode = 2;
}

main().catch((err) => {
  console.error(`[api-flight-recorder] Error: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 1;
});
