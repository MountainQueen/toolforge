import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { chromium, type Browser } from 'playwright-core';
import { NetworkChaosEngine } from './chaos-engine.js';
import { collectPageDiagnostics, evaluateScenario, scoreToGrade } from './evaluator.js';
import { resolveScenario } from './profiles.js';
import type { AuditOptions, AuditReport, ScenarioId, ScenarioResult } from './types.js';

export const TOOL_VERSION = '1.0.0';

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

const SYSTEM_BROWSER_CANDIDATES: string[] = [
  process.env.CHROME_PATH || '',
  process.env.CHROMIUM_PATH || '',
  process.env.PLAYWRIGHT_CHROMIUM_EXECUTABLE_PATH || '',
  '/usr/bin/chromium',
  '/usr/bin/chromium-browser',
  '/usr/bin/google-chrome',
  '/usr/bin/google-chrome-stable',
  '/snap/bin/chromium',
  '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome',
  '/Applications/Chromium.app/Contents/MacOS/Chromium',
  'C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe',
  'C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe',
].filter(Boolean);

export function detectBrowserExecutable(explicitPath?: string): string | undefined {
  if (explicitPath) {
    if (!fs.existsSync(explicitPath)) {
      throw new Error(`Browser executable not found at --browser-path: ${explicitPath}`);
    }
    return explicitPath;
  }

  // Prefer Playwright-managed Chromium if installed
  try {
    const pwPath = chromium.executablePath();
    if (pwPath && fs.existsSync(pwPath)) {
      return pwPath;
    }
  } catch {
    // Fall through to system browsers
  }

  for (const candidate of SYSTEM_BROWSER_CANDIDATES) {
    if (fs.existsSync(candidate)) {
      return candidate;
    }
  }

  return undefined;
}

async function triggerOptionalAction(page: import('playwright-core').Page, selector?: string): Promise<void> {
  if (selector) {
    const locator = page.locator(selector).first();
    if ((await locator.count()) > 0) {
      await locator.click({ timeout: 2000 }).catch(() => {});
    }
    return;
  }

  // Otherwise try clicking common data-refresh / sync buttons if tagged explicitly
  const tagged = page.locator('[data-oft-action], [data-testid="refresh"], [data-testid="sync"]').first();
  if ((await tagged.count()) > 0) {
    await tagged.click({ timeout: 1500 }).catch(() => {});
  }
}

async function runSingleScenario(
  browser: Browser,
  scenarioId: ScenarioId,
  options: AuditOptions,
  scenarioIndex: number
): Promise<ScenarioResult> {
  const startedAt = Date.now();
  const scenario = resolveScenario(scenarioId, options.profile, options.customFaultOverrides);
  const context = await browser.newContext({
    viewport: { width: 1280, height: 800 },
    ignoreHTTPSErrors: true,
  });
  const page = await context.newPage();

  const consoleErrors: string[] = [];
  const pageErrors: string[] = [];

  page.on('console', (msg) => {
    if (msg.type() === 'error') {
      consoleErrors.push(msg.text());
    }
  });
  page.on('pageerror', (err) => {
    pageErrors.push(err?.message || String(err));
  });

  const chaos = new NetworkChaosEngine(page, context, options.seed + scenarioIndex * 997);
  await chaos.attachTelemetry();

  let diagnosticsDuringFault = await collectPageDiagnostics(page);
  let diagnosticsAfterRecovery = diagnosticsDuringFault;
  let recoveredCleanly = false;
  let offlineReloadSucceeded = false;
  let screenshotBase64: string | undefined;

  try {
    if (scenarioId === 'outage') {
      // Load cleanly online first
      await page.goto(options.url, { waitUntil: 'domcontentloaded', timeout: options.timeoutMs });
      await sleep(options.settleMs);

      // Cut internet mid-session
      await chaos.setOffline(true);
      await triggerOptionalAction(page, options.actionSelector);
      await sleep(scenario.faults.outageDurationMs ?? 2500);

      diagnosticsDuringFault = await collectPageDiagnostics(page);
      if (options.screenshots) {
        const buf = await page.screenshot({ type: 'png' }).catch(() => undefined);
        if (buf) screenshotBase64 = buf.toString('base64');
      }

      // Restore connectivity and test recovery
      await chaos.clearFaults();
      await triggerOptionalAction(page, options.actionSelector);
      await sleep(Math.max(options.settleMs, 1200));

      diagnosticsAfterRecovery = await collectPageDiagnostics(page);
      recoveredCleanly = !diagnosticsAfterRecovery.isBlankScreen && diagnosticsAfterRecovery.bodyTextLength > 10;
    } else if (scenarioId === 'offline-reload') {
      // Prime cache online first
      await page.goto(options.url, { waitUntil: 'networkidle', timeout: options.timeoutMs }).catch(async () => {
        await page.goto(options.url, { waitUntil: 'domcontentloaded', timeout: options.timeoutMs }).catch(() => {});
      });
      await sleep(options.settleMs);

      // Cut internet and attempt a reload
      await chaos.setOffline(true);
      try {
        const resp = await page.reload({ waitUntil: 'domcontentloaded', timeout: Math.min(options.timeoutMs, 8000) });
        offlineReloadSucceeded = Boolean(resp && resp.status() < 500);
      } catch {
        offlineReloadSucceeded = false;
      }
      await sleep(scenario.faults.outageDurationMs ?? 1500);

      diagnosticsDuringFault = await collectPageDiagnostics(page);
      if (options.screenshots) {
        const buf = await page.screenshot({ type: 'png' }).catch(() => undefined);
        if (buf) screenshotBase64 = buf.toString('base64');
      }

      // Restore network and reload cleanly
      await chaos.clearFaults();
      try {
        await page.goto(options.url, { waitUntil: 'domcontentloaded', timeout: options.timeoutMs });
        await sleep(options.settleMs);
        recoveredCleanly = true;
      } catch {
        recoveredCleanly = false;
      }
      diagnosticsAfterRecovery = await collectPageDiagnostics(page);
    } else if (scenarioId === 'unstable') {
      await chaos.applyFaults(scenario.faults);
      await page.goto(options.url, { waitUntil: 'domcontentloaded', timeout: options.timeoutMs }).catch(() => {});
      await sleep(Math.min(options.settleMs, 1000));

      // Run flapping cycles while triggering user actions
      const cycles = scenario.faults.flapCycles ?? 2;
      const interval = scenario.faults.flapIntervalMs ?? 1200;
      const flapPromise = chaos.runFlapping(interval, cycles);
      await sleep(Math.floor(interval / 2));
      await triggerOptionalAction(page, options.actionSelector);
      await flapPromise;

      diagnosticsDuringFault = await collectPageDiagnostics(page);
      if (options.screenshots) {
        const buf = await page.screenshot({ type: 'png' }).catch(() => undefined);
        if (buf) screenshotBase64 = buf.toString('base64');
      }

      // Restore clean network and verify recovery
      await chaos.clearFaults();
      await triggerOptionalAction(page, options.actionSelector);
      await sleep(Math.max(options.settleMs, 1200));
      diagnosticsAfterRecovery = await collectPageDiagnostics(page);
      recoveredCleanly = !diagnosticsAfterRecovery.isBlankScreen;
    } else {
      // packet-loss & slow-dns: apply chaos before navigation so full load + API requests experience faults
      await chaos.applyFaults(scenario.faults);
      await page.goto(options.url, { waitUntil: 'domcontentloaded', timeout: options.timeoutMs }).catch(() => {});
      await sleep(Math.max(options.settleMs, 1500));
      await triggerOptionalAction(page, options.actionSelector);
      await sleep(1200);

      diagnosticsDuringFault = await collectPageDiagnostics(page);
      if (options.screenshots) {
        const buf = await page.screenshot({ type: 'png' }).catch(() => undefined);
        if (buf) screenshotBase64 = buf.toString('base64');
      }

      // Clear faults and test recovery
      await chaos.clearFaults();
      await triggerOptionalAction(page, options.actionSelector);
      await sleep(Math.max(options.settleMs, 1000));
      diagnosticsAfterRecovery = await collectPageDiagnostics(page);
      recoveredCleanly = !diagnosticsAfterRecovery.isBlankScreen;
    }
  } finally {
    await chaos.detach();
    await context.close().catch(() => {});
  }

  const telemetry = chaos.getMetrics();
  const evaluation = evaluateScenario({
    scenarioId,
    diagnosticsDuringFault,
    diagnosticsAfterRecovery,
    pageErrors,
    consoleErrors,
    recoveredCleanly,
    offlineReloadSucceeded,
  });

  return {
    id: scenario.id,
    name: scenario.name,
    description: scenario.description,
    durationMs: Date.now() - startedAt,
    score: evaluation.score,
    status: evaluation.status,
    checks: evaluation.checks,
    consoleErrors,
    pageErrors,
    metrics: {
      totalRequests: telemetry.totalRequests,
      failedRequests: telemetry.failedRequests,
      injectedFaults: telemetry.injectedFaults,
      p50LatencyMs: telemetry.p50LatencyMs,
      p95LatencyMs: telemetry.p95LatencyMs,
      maxLatencyMs: telemetry.maxLatencyMs,
    },
    diagnosticsDuringFault,
    diagnosticsAfterRecovery,
    recoveredCleanly,
    failedRequestSamples: telemetry.failedSamples,
    screenshotBase64,
    recommendations: evaluation.recommendations,
  };
}

export async function runOfflineAudit(
  options: AuditOptions,
  onProgress?: (message: string) => void
): Promise<AuditReport> {
  const startedAt = new Date();
  const startTime = Date.now();
  const executablePath = detectBrowserExecutable(options.browserPath);

  if (!executablePath) {
    throw new Error(
      'No Chromium/Chrome executable found. Install Playwright Chromium via `npm run install-browser` (or `npx playwright-core install chromium`) or pass `--browser-path /path/to/chromium`.'
    );
  }

  onProgress?.(`Launching Chromium (${executablePath})...`);
  const xdgTmp = path.join(os.tmpdir(), 'offline-first-tester-xdg');
  fs.mkdirSync(xdgTmp, { recursive: true });
  const browser = await chromium.launch({
    executablePath,
    headless: options.headless,
    args: [
      '--no-sandbox',
      '--disable-setuid-sandbox',
      '--disable-dev-shm-usage',
      '--disable-crash-reporter',
    ],
    env: {
      ...process.env,
      XDG_CONFIG_HOME: xdgTmp,
      XDG_CACHE_HOME: xdgTmp,
    },
  });

  const scenarioResults: ScenarioResult[] = [];
  try {
    for (let i = 0; i < options.scenarios.length; i++) {
      const id = options.scenarios[i];
      onProgress?.(`[${i + 1}/${options.scenarios.length}] Running scenario: ${id}...`);
      const result = await runSingleScenario(browser, id, options, i);
      scenarioResults.push(result);
    }
  } finally {
    await browser.close().catch(() => {});
  }

  const overallScore =
    scenarioResults.length > 0
      ? Math.round(scenarioResults.reduce((sum, r) => sum + r.score, 0) / scenarioResults.length)
      : 0;

  const uniqueRecommendations = Array.from(
    new Set(scenarioResults.flatMap((r) => r.recommendations))
  );

  const passed =
    options.failUnder !== undefined ? overallScore >= options.failUnder : overallScore >= 60;

  return {
    tool: '@toolforge/offline-first-tester',
    version: TOOL_VERSION,
    url: options.url,
    profile: options.profile,
    seed: options.seed,
    startedAt: startedAt.toISOString(),
    finishedAt: new Date().toISOString(),
    totalDurationMs: Date.now() - startTime,
    overallScore,
    grade: scoreToGrade(overallScore),
    passed,
    failUnder: options.failUnder,
    environment: {
      nodeVersion: process.version,
      platform: `${process.platform}-${process.arch}`,
      browserExecutable: executablePath,
    },
    scenarios: scenarioResults,
    summaryRecommendations: uniqueRecommendations,
  };
}
