import { spawnSync } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import { buildTemplateFiles, isValidTemplate, TEMPLATES } from './templates.js';
import type { ScaffoldOptions, ScaffoldResult } from './types.js';

export const TOOL_NAME = '@toolforge/repo-starter';
export const TOOL_VERSION = '1.0.0';

export function scaffoldRepository(opts: ScaffoldOptions): ScaffoldResult {
  const targetDir = path.resolve(opts.outDir, opts.name);
  const generated = buildTemplateFiles(opts);

  if (!opts.dryRun) {
    fs.mkdirSync(targetDir, { recursive: true });
    for (const file of generated) {
      const fullPath = path.join(targetDir, file.relativePath);
      fs.mkdirSync(path.dirname(fullPath), { recursive: true });
      fs.writeFileSync(fullPath, file.content, 'utf8');
    }
  }

  let gitInitialized = false;
  if (opts.gitInit && !opts.dryRun) {
    const res = spawnSync('git', ['init', '-b', 'main'], { cwd: targetDir, encoding: 'utf8' });
    gitInitialized = res.status === 0;
  }

  return {
    targetDir,
    template: opts.template,
    files: generated.map((f) => f.relativePath),
    gitInitialized,
    dryRun: opts.dryRun,
  };
}

export { buildTemplateFiles, isValidTemplate, TEMPLATES };
export type * from './types.js';
