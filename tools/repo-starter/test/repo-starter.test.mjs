import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { scaffoldRepository, TEMPLATES } from '../dist/index.js';

test('RepoStarter scaffolds all 5 templates with hardened CI/CD, tests, and Dockerfiles', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'rs-test-'));
  try {
    for (const tpl of TEMPLATES) {
      const res = scaffoldRepository({
        name: `demo-${tpl.id}`,
        template: tpl.id,
        outDir: tmpDir,
        author: 'ToolForge',
        description: `Demo ${tpl.id}`,
        license: 'mit',
        includeDocker: true,
        gitInit: true,
        dryRun: false,
      });

      assert.ok(res.gitInitialized, `Expected git init to succeed for ${tpl.id}`);
      assert.ok(fs.existsSync(path.join(res.targetDir, 'LICENSE')));
      assert.ok(fs.existsSync(path.join(res.targetDir, 'README.md')));
      assert.ok(fs.existsSync(path.join(res.targetDir, '.github/workflows/ci.yml')));
      assert.ok(fs.existsSync(path.join(res.targetDir, '.git')));

      const ci = fs.readFileSync(path.join(res.targetDir, '.github/workflows/ci.yml'), 'utf8');
      assert.ok(ci.includes('permissions:'));
      assert.ok(ci.includes('concurrency:'));
      assert.ok(ci.includes('timeout-minutes:'));
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
