import fs from 'node:fs';
import path from 'node:path';
import { analyzeWorkflow, scoreToGrade } from './analyzer.js';
import { parseWorkflowYaml } from './parser.js';
import type { DoctorReport, WorkflowFileReport } from './types.js';

export const TOOL_NAME = '@toolforge/workflow-doctor';
export const TOOL_VERSION = '1.0.0';

export const DEMO_PROBLEMATIC_WORKFLOW = `name: Legacy Deploy Pipeline

on:
  pull_request_target:
  push:
    branches: [main]

permissions: write-all

jobs:
  build-and-deploy:
    runs-on: ubuntu-20.04
    steps:
      - uses: actions/checkout@v3
        with:
          ref: \${{ github.event.pull_request.head.sha }}
      - uses: actions/setup-node@v3
        with:
          node-version: 20
      - uses: thirdparty/magic-action@main
      - name: Print PR title
        run: |
          echo "PR: \${{ github.event.pull_request.title }}"
          npm install
          echo "::set-output name=done::true"
`;

export const DEMO_HEALTHY_WORKFLOW = `name: Hardened CI

on:
  push:
    branches: [main]
  pull_request:

permissions:
  contents: read

concurrency:
  group: \${{ github.workflow }}-\${{ github.ref }}
  cancel-in-progress: true

jobs:
  test:
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
          cache: npm
      - run: npm ci && npm test
`;

export function discoverWorkflowFiles(targetPath: string): string[] {
  const abs = path.resolve(targetPath);
  if (!fs.existsSync(abs)) {
    throw new Error(`Path not found: ${abs}`);
  }
  const stat = fs.statSync(abs);
  if (stat.isFile()) return [abs];

  const ghDir = path.join(abs, '.github', 'workflows');
  const searchDir = fs.existsSync(ghDir) ? ghDir : abs;
  return fs
    .readdirSync(searchDir)
    .filter((f) => f.endsWith('.yml') || f.endsWith('.yaml'))
    .map((f) => path.join(searchDir, f))
    .sort();
}

export function auditWorkflowFiles(filePaths: string[]): DoctorReport {
  const reports: WorkflowFileReport[] = filePaths.map((fp) => {
    const content = fs.readFileSync(fp, 'utf8');
    return analyzeWorkflow(parseWorkflowYaml(fp, content));
  });
  return aggregateReports(reports);
}

export function auditDemoWorkflows(): DoctorReport {
  const r1 = analyzeWorkflow(parseWorkflowYaml('demo/hardened-ci.yml', DEMO_HEALTHY_WORKFLOW));
  const r2 = analyzeWorkflow(parseWorkflowYaml('demo/legacy-deploy.yml', DEMO_PROBLEMATIC_WORKFLOW));
  return aggregateReports([r1, r2]);
}

export function aggregateReports(workflows: WorkflowFileReport[]): DoctorReport {
  const allFindings = workflows.flatMap((w) => w.findings);
  const overallScore =
    workflows.length > 0
      ? Math.round(workflows.reduce((sum, w) => sum + w.score, 0) / workflows.length)
      : 100;

  return {
    tool: TOOL_NAME,
    version: TOOL_VERSION,
    scannedAtUtc: new Date().toISOString(),
    overallScore,
    grade: scoreToGrade(overallScore),
    totalWorkflows: workflows.length,
    totalFindings: allFindings.length,
    criticalCount: allFindings.filter((f) => f.severity === 'critical').length,
    highCount: allFindings.filter((f) => f.severity === 'high').length,
    mediumCount: allFindings.filter((f) => f.severity === 'medium').length,
    lowCount: allFindings.filter((f) => f.severity === 'low').length,
    workflows,
  };
}

export { analyzeWorkflow, scoreToGrade } from './analyzer.js';
export { parseWorkflowYaml } from './parser.js';
export { formatConsoleReport, renderHtmlReport, writeFileReport } from './reporters.js';
export type * from './types.js';
