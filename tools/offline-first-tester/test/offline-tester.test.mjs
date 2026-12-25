import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  ALL_SCENARIOS,
  createSeededRandom,
  renderHtmlReport,
  runOfflineAudit,
  startDemoServer,
  writeHtmlReport,
  writeJsonReport,
} from '../dist/index.js';

test('seeded PRNG produces deterministic sequences', () => {
  const r1 = createSeededRandom(1337);
  const r2 = createSeededRandom(1337);
  for (let i = 0; i < 20; i++) {
    assert.equal(r1(), r2());
  }
});

test('end-to-end audit scores resilient demo higher than fragile demo across chaos scenarios', async () => {
  const demo = await startDemoServer();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'oft-test-'));

  try {
    const resilientReport = await runOfflineAudit({
      url: demo.resilientUrl,
      scenarios: ['outage', 'packet-loss', 'slow-dns', 'unstable', 'offline-reload'],
      profile: 'default',
      headless: true,
      timeoutMs: 15000,
      settleMs: 500,
      seed: 42,
      screenshots: true,
      customFaultOverrides: {
        outageDurationMs: 600,
        dnsDelayMs: 400,
        flapIntervalMs: 350,
        flapCycles: 2,
        stallMs: 500,
      },
    });

    assert.equal(resilientReport.scenarios.length, ALL_SCENARIOS.length);
    assert.ok(
      resilientReport.overallScore >= 80,
      `Expected resilient app score >= 80, got ${resilientReport.overallScore}`
    );

    const fragileReport = await runOfflineAudit({
      url: demo.fragileUrl,
      scenarios: ['outage', 'packet-loss', 'offline-reload'],
      profile: 'default',
      headless: true,
      timeoutMs: 15000,
      settleMs: 400,
      seed: 42,
      screenshots: false,
      customFaultOverrides: {
        outageDurationMs: 600,
      },
    });

    assert.ok(
      fragileReport.overallScore < resilientReport.overallScore,
      `Expected fragile (${fragileReport.overallScore}) < resilient (${resilientReport.overallScore})`
    );

    // Verify JSON & HTML report writers
    const jsonPath = writeJsonReport(resilientReport, path.join(tmpDir, 'report.json'));
    const htmlPath = writeHtmlReport(resilientReport, path.join(tmpDir, 'report.html'));
    assert.ok(fs.existsSync(jsonPath));
    assert.ok(fs.existsSync(htmlPath));

    const parsed = JSON.parse(fs.readFileSync(jsonPath, 'utf8'));
    assert.equal(parsed.overallScore, resilientReport.overallScore);

    const html = renderHtmlReport(resilientReport);
    assert.ok(html.includes('OfflineFirst Tester Report'));
    assert.ok(html.includes('data:image/png;base64,'));
  } finally {
    await demo.close();
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
