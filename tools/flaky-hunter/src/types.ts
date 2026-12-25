export type TestClassification = 'STABLE_PASS' | 'FLAKY' | 'CONSISTENT_FAIL';

export interface SingleExecution {
  runIndex: number;
  passed: boolean;
  durationMs: number;
  error?: string;
}

export interface TestStabilityRecord {
  id: string;
  title: string;
  file?: string;
  totalRuns: number;
  passedRuns: number;
  failedRuns: number;
  passRate: number;
  flipCount: number;
  flakinessScore: number; // 0..100
  classification: TestClassification;
  p50DurationMs: number;
  p95DurationMs: number;
  maxDurationMs: number;
  history: SingleExecution[];
  sampleErrors: string[];
}

export interface QuarantineEntry {
  id: string;
  title: string;
  file?: string;
  flakinessScore: number;
  passRate: number;
  sampleError?: string;
}

export interface FlakyReport {
  tool: string;
  version: string;
  mode: 'playwright-demo' | 'command-repeat' | 'playwright-json';
  target: string;
  runsExecuted: number;
  generatedAtUtc: string;
  totalTests: number;
  stableCount: number;
  flakyCount: number;
  consistentFailCount: number;
  suiteStabilityScore: number; // 0..100
  tests: TestStabilityRecord[];
  quarantine: QuarantineEntry[];
}
