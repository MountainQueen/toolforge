import fs from 'node:fs';
import type { FlakyReport, QuarantineEntry, SingleExecution, TestClassification, TestStabilityRecord } from './types.js';

export const TOOL_NAME = '@toolforge/flaky-hunter';
export const TOOL_VERSION = '1.0.0';

export interface RawTestSample {
  id: string;
  title: string;
  file?: string;
  execution: SingleExecution;
}

function percentile(sorted: number[], p: number): number {
  if (sorted.length === 0) return 0;
  const idx = Math.min(sorted.length - 1, Math.floor((sorted.length - 1) * p));
  return Math.round(sorted[idx]);
}

export function buildFlakyReport(
  mode: FlakyReport['mode'],
  target: string,
  runsExecuted: number,
  samples: RawTestSample[]
): FlakyReport {
  const grouped = new Map<string, { title: string; file?: string; history: SingleExecution[] }>();

  for (const s of samples) {
    const existing = grouped.get(s.id);
    if (existing) {
      existing.history.push(s.execution);
    } else {
      grouped.set(s.id, { title: s.title, file: s.file, history: [s.execution] });
    }
  }

  const tests: TestStabilityRecord[] = [];
  for (const [id, data] of grouped.entries()) {
    const history = data.history.sort((a, b) => a.runIndex - b.runIndex);
    const totalRuns = history.length;
    const passedRuns = history.filter((h) => h.passed).length;
    const failedRuns = totalRuns - passedRuns;
    const passRate = totalRuns > 0 ? Math.round((passedRuns / totalRuns) * 1000) / 10 : 0;

    let flipCount = 0;
    for (let i = 1; i < history.length; i++) {
      if (history[i].passed !== history[i - 1].passed) flipCount++;
    }

    let classification: TestClassification;
    let flakinessScore = 0;
    if (passedRuns === totalRuns) {
      classification = 'STABLE_PASS';
    } else if (failedRuns === totalRuns) {
      classification = 'CONSISTENT_FAIL';
    } else {
      classification = 'FLAKY';
      const balance = 1 - Math.abs(passedRuns - failedRuns) / totalRuns; // 1.0 when 50/50 split
      const flipRatio = totalRuns > 1 ? flipCount / (totalRuns - 1) : 0;
      flakinessScore = Math.min(100, Math.max(15, Math.round((balance * 0.6 + flipRatio * 0.4) * 100)));
    }

    const durations = history.map((h) => h.durationMs).sort((a, b) => a - b);
    const sampleErrors = Array.from(
      new Set(history.map((h) => h.error).filter((e): e is string => Boolean(e)))
    ).slice(0, 3);

    tests.push({
      id,
      title: data.title,
      file: data.file,
      totalRuns,
      passedRuns,
      failedRuns,
      passRate,
      flipCount,
      flakinessScore,
      classification,
      p50DurationMs: percentile(durations, 0.5),
      p95DurationMs: percentile(durations, 0.95),
      maxDurationMs: durations.length > 0 ? Math.round(durations[durations.length - 1]) : 0,
      history,
      sampleErrors,
    });
  }

  tests.sort((a, b) => {
    const order = (c: TestClassification) => (c === 'FLAKY' ? 0 : c === 'CONSISTENT_FAIL' ? 1 : 2);
    return order(a.classification) - order(b.classification) || b.flakinessScore - a.flakinessScore;
  });

  const flakyCount = tests.filter((t) => t.classification === 'FLAKY').length;
  const consistentFailCount = tests.filter((t) => t.classification === 'CONSISTENT_FAIL').length;
  const stableCount = tests.filter((t) => t.classification === 'STABLE_PASS').length;

  const suiteStabilityScore =
    tests.length === 0
      ? 100
      : Math.max(0, Math.round(100 - (flakyCount * 35 + consistentFailCount * 20) / Math.max(1, tests.length) * 1.5));

  const quarantine: QuarantineEntry[] = tests
    .filter((t) => t.classification === 'FLAKY')
    .map((t) => ({
      id: t.id,
      title: t.title,
      file: t.file,
      flakinessScore: t.flakinessScore,
      passRate: t.passRate,
      sampleError: t.sampleErrors[0],
    }));

  return {
    tool: TOOL_NAME,
    version: TOOL_VERSION,
    mode,
    target,
    runsExecuted,
    generatedAtUtc: new Date().toISOString(),
    totalTests: tests.length,
    stableCount,
    flakyCount,
    consistentFailCount,
    suiteStabilityScore,
    tests,
    quarantine,
  };
}

interface PwSuite {
  title?: string;
  file?: string;
  suites?: PwSuite[];
  specs?: Array<{
    title: string;
    file?: string;
    tests?: Array<{
      projectName?: string;
      results?: Array<{ status: string; duration: number; error?: { message?: string } }>;
    }>;
  }>;
}

/**
 * Parses one or more Playwright `--reporter=json` files into a unified FlakyReport.
 */
export function parsePlaywrightJsonFiles(filePaths: string[]): FlakyReport {
  const samples: RawTestSample[] = [];
  let globalRun = 0;

  const walkSuite = (suite: PwSuite, runOffset: number, prefix = '') => {
    const scope = suite.title ? (prefix ? `${prefix} > ${suite.title}` : suite.title) : prefix;
    for (const spec of suite.specs ?? []) {
      for (const t of spec.tests ?? []) {
        const fullTitle = scope ? `${scope} > ${spec.title}` : spec.title;
        const proj = t.projectName ? `[${t.projectName}] ` : '';
        const id = `${spec.file ?? suite.file ?? 'spec'}::${proj}${fullTitle}`;
        (t.results ?? []).forEach((res, idx) => {
          samples.push({
            id,
            title: `${proj}${fullTitle}`,
            file: spec.file ?? suite.file,
            execution: {
              runIndex: runOffset + idx + 1,
              passed: res.status === 'passed',
              durationMs: res.duration ?? 0,
              error: res.error?.message,
            },
          });
        });
      }
    }
    for (const child of suite.suites ?? []) {
      walkSuite(child, runOffset, scope);
    }
  };

  for (const fp of filePaths) {
    const parsed = JSON.parse(fs.readFileSync(fp, 'utf8')) as { suites?: PwSuite[] };
    for (const s of parsed.suites ?? []) {
      walkSuite(s, globalRun);
    }
    globalRun += 10;
  }

  return buildFlakyReport('playwright-json', filePaths.join(', '), filePaths.length, samples);
}
