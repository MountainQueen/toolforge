import type { ParsedWorkflow, WorkflowJob, WorkflowStep } from './types.js';

interface RawLine {
  num: number;
  indent: number;
  trimmed: string;
  raw: string;
}

function stripComment(line: string): string {
  let inSingle = false;
  let inDouble = false;
  for (let i = 0; i < line.length; i++) {
    const ch = line[i];
    if (ch === "'" && !inDouble) inSingle = !inSingle;
    else if (ch === '"' && !inSingle) inDouble = !inDouble;
    else if (ch === '#' && !inSingle && !inDouble && (i === 0 || line[i - 1] === ' ' || line[i - 1] === '\t')) {
      return line.slice(0, i).trimEnd();
    }
  }
  return line;
}

function unquote(val: string): string {
  const t = val.trim();
  if ((t.startsWith('"') && t.endsWith('"')) || (t.startsWith("'") && t.endsWith("'"))) {
    return t.slice(1, -1);
  }
  return t;
}

function parseInlineArray(raw: string): string[] {
  const t = raw.trim();
  if (t.startsWith('[') && t.endsWith(']')) {
    return t
      .slice(1, -1)
      .split(',')
      .map((s) => unquote(s))
      .filter(Boolean);
  }
  const single = unquote(t);
  return single ? [single] : [];
}

function splitKeyVal(text: string): [string, string] | null {
  const idx = text.indexOf(':');
  if (idx <= 0) return null;
  const key = text.slice(0, idx).trim();
  const val = text.slice(idx + 1).trim();
  return [key, val];
}

/**
 * Purpose-built line-tracking YAML parser for GitHub Actions workflows.
 * Captures triggers, concurrency, permissions, jobs, steps, `with:` maps, and multiline `run:` blocks.
 */
export function parseWorkflowYaml(filePath: string, content: string): ParsedWorkflow {
  const rawLines = content.replace(/\r\n/g, '\n').split('\n');
  const lines: RawLine[] = [];

  for (let i = 0; i < rawLines.length; i++) {
    const cleaned = stripComment(rawLines[i]);
    const trimmed = cleaned.trim();
    if (!trimmed) continue;
    const indent = cleaned.length - cleaned.trimStart().length;
    lines.push({ num: i + 1, indent, trimmed, raw: rawLines[i] });
  }

  let name = filePath.split(/[\\/]/).pop() || 'workflow';
  const triggers: string[] = [];
  let hasConcurrency = false;
  let cancelInProgress = false;
  let hasTopLevelPermissions = false;
  let topLevelPermissions: string | undefined;
  const jobs: WorkflowJob[] = [];

  let i = 0;
  while (i < lines.length) {
    const cur = lines[i];
    if (cur.indent !== 0) {
      i++;
      continue;
    }

    const kv = splitKeyVal(cur.trimmed);
    if (!kv) {
      i++;
      continue;
    }
    const [key, val] = kv;

    if (key === 'name' && val) {
      name = unquote(val);
      i++;
    } else if (key === 'on') {
      if (val) {
        triggers.push(...parseInlineArray(val));
        i++;
      } else {
        i++;
        while (i < lines.length && lines[i].indent > 0) {
          const tLine = lines[i];
          if (tLine.trimmed.startsWith('- ')) {
            triggers.push(unquote(tLine.trimmed.slice(2)));
          } else if (tLine.indent === 2) {
            const tkv = splitKeyVal(tLine.trimmed);
            if (tkv) triggers.push(tkv[0]);
          }
          i++;
        }
      }
    } else if (key === 'concurrency') {
      hasConcurrency = true;
      i++;
      while (i < lines.length && lines[i].indent > 0) {
        if (/cancel-in-progress\s*:\s*true/i.test(lines[i].trimmed)) {
          cancelInProgress = true;
        }
        i++;
      }
    } else if (key === 'permissions') {
      hasTopLevelPermissions = true;
      if (val) {
        topLevelPermissions = unquote(val);
        i++;
      } else {
        const perms: string[] = [];
        i++;
        while (i < lines.length && lines[i].indent > 0) {
          perms.push(lines[i].trimmed);
          i++;
        }
        topLevelPermissions = perms.join(', ');
      }
    } else if (key === 'jobs') {
      i++;
      const jobIndent = i < lines.length ? lines[i].indent : 2;
      while (i < lines.length && lines[i].indent >= jobIndent) {
        if (lines[i].indent !== jobIndent) {
          i++;
          continue;
        }
        const jkv = splitKeyVal(lines[i].trimmed);
        if (!jkv) {
          i++;
          continue;
        }
        const job: WorkflowJob = {
          id: jkv[0],
          needs: [],
          steps: [],
          line: lines[i].num,
        };
        i++;

        while (i < lines.length && lines[i].indent > jobIndent) {
          const prop = lines[i];
          const pkv = splitKeyVal(prop.trimmed);
          if (!pkv) {
            i++;
            continue;
          }
          const [pKey, pVal] = pkv;
          const propIndent = prop.indent;

          if (pKey === 'name') {
            job.name = unquote(pVal);
            i++;
          } else if (pKey === 'runs-on') {
            job.runsOn = unquote(pVal);
            i++;
          } else if (pKey === 'timeout-minutes') {
            const n = Number(pVal);
            if (!Number.isNaN(n)) job.timeoutMinutes = n;
            i++;
          } else if (pKey === 'needs') {
            if (pVal) {
              job.needs.push(...parseInlineArray(pVal));
              i++;
            } else {
              i++;
              while (i < lines.length && lines[i].indent > propIndent) {
                if (lines[i].trimmed.startsWith('- ')) {
                  job.needs.push(unquote(lines[i].trimmed.slice(2)));
                }
                i++;
              }
            }
          } else if (pKey === 'permissions') {
            if (pVal) {
              job.permissions = unquote(pVal);
              i++;
            } else {
              const pMap: Record<string, string> = {};
              i++;
              while (i < lines.length && lines[i].indent > propIndent) {
                const sub = splitKeyVal(lines[i].trimmed);
                if (sub) pMap[sub[0]] = unquote(sub[1]);
                i++;
              }
              job.permissions = pMap;
            }
          } else if (pKey === 'steps') {
            i++;
            while (i < lines.length && lines[i].indent > propIndent) {
              const sLine = lines[i];
              if (!sLine.trimmed.startsWith('-')) {
                i++;
                continue;
              }
              const stepIndent = sLine.indent;
              const step: WorkflowStep = { line: sLine.num, with: {}, env: {} };
              const afterDash = sLine.trimmed.slice(1).trim();
              if (afterDash) {
                const firstKv = splitKeyVal(afterDash);
                if (firstKv) applyStepField(step, firstKv[0], firstKv[1]);
              }
              i++;

              while (
                i < lines.length &&
                (lines[i].indent > stepIndent ||
                  (lines[i].indent === stepIndent && !lines[i].trimmed.startsWith('-')))
              ) {
                const fLine = lines[i];
                const fkv = splitKeyVal(fLine.trimmed);
                if (!fkv) {
                  i++;
                  continue;
                }
                const [fKey, fVal] = fkv;
                const fieldIndent = fLine.indent;

                if (fKey === 'run' && (fVal === '|' || fVal === '>' || fVal === '|-' || fVal === '>-' || fVal === '')) {
                  const blockLines: string[] = [];
                  i++;
                  while (i < lines.length && lines[i].indent > fieldIndent) {
                    blockLines.push(lines[i].trimmed);
                    i++;
                  }
                  step.run = blockLines.join('\n');
                } else if (fKey === 'with' || fKey === 'env') {
                  const targetMap = fKey === 'with' ? step.with! : step.env!;
                  i++;
                  while (i < lines.length && lines[i].indent > fieldIndent) {
                    const sub = splitKeyVal(lines[i].trimmed);
                    if (sub) targetMap[sub[0]] = unquote(sub[1]);
                    i++;
                  }
                } else {
                  applyStepField(step, fKey, fVal);
                  i++;
                }
              }
              job.steps.push(step);
            }
          } else {
            i++;
          }
        }
        jobs.push(job);
      }
    } else {
      i++;
    }
  }

  return {
    filePath,
    name,
    triggers: Array.from(new Set(triggers)),
    hasConcurrency,
    cancelInProgress,
    hasTopLevelPermissions,
    topLevelPermissions,
    jobs,
    rawText: content,
  };
}

function applyStepField(step: WorkflowStep, key: string, val: string): void {
  if (key === 'name') step.name = unquote(val);
  else if (key === 'uses') step.uses = unquote(val);
  else if (key === 'run') step.run = unquote(val);
}
