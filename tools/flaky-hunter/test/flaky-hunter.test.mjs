import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import {
  parsePlaywrightJsonFiles,
  renderHtmlReport,
  runPlaywrightFlakyDemo,
} from '../dist/index.js';

test('Playwright JSON parser classifies stable, flaky, and consistently broken tests', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'fh-test-'));
  try {
    const pwReport = {
      suites: [
        {
          title: 'auth.spec.ts',
          file: 'auth.spec.ts',
          specs: [
            {
              title: 'login succeeds',
              tests: [
                {
                  projectName: 'chromium',
                  results: [
                    { status: 'passed', duration: 120 },
                    { status: 'passed', duration: 110 },
                    { status: 'passed', duration: 130 },
                  ],
                },
              ],
            },
            {
              title: 'race condition modal',
              tests: [
                {
                  projectName: 'chromium',
                  results: [
                    { status: 'passed', duration: 100 },
                    { status: 'failed', duration: 500, error: { message: 'Timeout 150ms exceeded' } },
                    { status: 'passed', duration: 95 },
                  ],
                },
              ],
            },
          ],
        },
      ],
    };
    const fp = path.join(tmpDir, 'pw.json');
    fs.writeFileSync(fp, JSON.stringify(pwReport));

    const rep = parsePlaywrightJsonFiles([fp]);
    assert.equal(rep.stableCount, 1);
    assert.equal(rep.flakyCount, 1);
    assert.equal(rep.quarantine.length, 1);
    assert.ok(renderHtmlReport(rep).includes('FlakyHunter Stability Dashboard'));
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('Live Playwright demo catches real browser timing-race flaky test', async () => {
  const rep = await runPlaywrightFlakyDemo(4);
  assert.equal(rep.totalTests, 3);
  assert.equal(rep.stableCount, 1);
  assert.equal(rep.flakyCount, 1);
  assert.equal(rep.consistentFailCount, 1);
  assert.equal(rep.quarantine.length, 1);
});
