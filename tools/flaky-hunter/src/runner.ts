import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import http from 'node:http';
import os from 'node:os';
import path from 'node:path';
import { chromium } from 'playwright-core';
import { buildFlakyReport, type RawTestSample } from './analyzer.js';
import type { FlakyReport } from './types.js';

const BROWSER_CANDIDATES = [
  process.env.CHROME_PATH || '',
  process.env.CHROMIUM_PATH || '',
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
  '/usr/bin/google-chrome',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
].filter(Boolean);

function findChromium(): string {
  try {
    const pw = chromium.executablePath();
    if (pw && fs.existsSync(pw)) return pw;
  } catch {
    // fallback
  }
  for (const c of BROWSER_CANDIDATES) {
    if (fs.existsSync(c)) return c;
  }
  throw new Error('No Chromium executable found. Install Chromium or run `npx playwright-core install chromium`.');
}

/**
 * Runs a real Playwright headless browser demo suite N times against a local web page
 * containing a stable test, a timing-race flaky test, and a consistently failing test.
 */
export async function runPlaywrightFlakyDemo(runs = 4): Promise<FlakyReport> {
  const server = http.createServer((req, res) => {
    const parsed = new URL(req.url || '/', 'http://127.0.0.1');
    const runNum = Number(parsed.searchParams.get('run') || '1');
    const delayMs = runNum % 2 === 0 ? 450 : 20; // Deterministic timing race on alternating runs!
    res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
    res.end(`<!doctype html><html><body>
      <h1 id="header">Checkout Demo</h1>
      <div id="toast" style="display:none">Order Confirmed!</div>
      <script>setTimeout(() => { document.getElementById('toast').style.display = 'block'; }, ${delayMs});</script>
    </body></html>`);
  });

  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const addr = server.address();
  const url = `http://127.0.0.1:${typeof addr === 'object' && addr ? addr.port : 0}`;

  const xdgTmp = path.join(os.tmpdir(), 'flaky-hunter-xdg');
  fs.mkdirSync(xdgTmp, { recursive: true });
  const browser = await chromium.launch({
    executablePath: findChromium(),
    headless: true,
    args: ['--no-sandbox', '--disable-setuid-sandbox', '--disable-dev-shm-usage', '--disable-crash-reporter'],
    env: { ...process.env, XDG_CONFIG_HOME: xdgTmp, XDG_CACHE_HOME: xdgTmp },
  });

  const samples: RawTestSample[] = [];
  try {
    const scenarios: Array<{ id: string; title: string; file: string; fn: (page: import('playwright-core').Page, run: number) => Promise<void> }> = [
      {
        id: 'checkout.spec.ts::header renders reliably',
        title: 'checkout header renders reliably',
        file: 'tests/checkout.spec.ts',
        fn: async (page, run) => {
          await page.goto(`${url}?run=${run}`, { waitUntil: 'domcontentloaded' });
          await page.locator('#header').waitFor({ state: 'visible', timeout: 1000 });
        },
      },
      {
        id: 'checkout.spec.ts::toast appears within 150ms (race condition)',
        title: 'toast appears within 150ms (timing race)',
        file: 'tests/checkout.spec.ts',
        fn: async (page, run) => {
          await page.goto(`${url}?run=${run}`, { waitUntil: 'domcontentloaded' });
          await page.locator('#toast').waitFor({ state: 'visible', timeout: 150 });
        },
      },
      {
        id: 'checkout.spec.ts::removed legacy promo banner',
        title: 'removed legacy promo banner',
        file: 'tests/checkout.spec.ts',
        fn: async (page, run) => {
          await page.goto(`${url}?run=${run}`, { waitUntil: 'domcontentloaded' });
          await page.locator('#non-existent-promo').waitFor({ state: 'visible', timeout: 100 });
        },
      },
    ];

    for (let run = 1; run <= runs; run++) {
      const page = await browser.newPage();
      for (const sc of scenarios) {
        const t0 = Date.now();
        try {
          await sc.fn(page, run);
          samples.push({
            id: sc.id,
            title: sc.title,
            file: sc.file,
            execution: { runIndex: run, passed: true, durationMs: Date.now() - t0 },
          });
        } catch (err) {
          samples.push({
            id: sc.id,
            title: sc.title,
            file: sc.file,
            execution: {
              runIndex: run,
              passed: false,
              durationMs: Date.now() - t0,
              error: err instanceof Error ? err.message.split('\n')[0] : String(err),
            },
          });
        }
      }
      await page.close();
    }
  } finally {
    await browser.close().catch(() => {});
    await new Promise<void>((resolve) => server.close(() => resolve()));
  }

  return buildFlakyReport('playwright-demo', url, runs, samples);
}

/**
 * Repeats any shell test command N times to detect flaky command-level failures.
 */
export function runRepeatedCommand(command: string, runs: number): FlakyReport {
  const samples: RawTestSample[] = [];
  for (let i = 1; i <= runs; i++) {
    const t0 = Date.now();
    const res = spawnSync(command, { shell: true, encoding: 'utf8' });
    const passed = res.status === 0;
    const errLine = passed
      ? undefined
      : (res.stderr || res.stdout || `Exit code ${res.status}`).trim().split('\n').slice(-2).join(' | ');
    samples.push({
      id: `cmd::${command}`,
      title: command,
      execution: {
        runIndex: i,
        passed,
        durationMs: Date.now() - t0,
        error: errLine,
      },
    });
  }
  return buildFlakyReport('command-repeat', command, runs, samples);
}
