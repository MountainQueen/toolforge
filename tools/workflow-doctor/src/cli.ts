#!/usr/bin/env node
import {
  auditDemoWorkflows,
  auditWorkflowFiles,
  discoverWorkflowFiles,
  formatConsoleReport,
  renderHtmlReport,
  TOOL_VERSION,
  writeFileReport,
} from './index.js';

const HELP = `WorkflowDoctor v${TOOL_VERSION} (ToolForge — TypeScript / YAML)
Audits and optimizes GitHub Actions workflows for security, caching, concurrency, and reliability.

USAGE:
  workflow-doctor [path-to-repo-or-yaml] [options]
  workflow-doctor --demo [--html report.html] [--json report.json]

OPTIONS:
  --html <path>         Write dark-mode HTML report
  --json <path>         Write JSON report
  --fail-under <0..100> Exit code 1 if overall score < threshold
  --no-color            Disable ANSI colors
  --demo                Audit built-in hardened vs problematic demo workflows
  -v, --version         Print version
  -h, --help            Show help`;

function main(): void {
  const args = process.argv.slice(2);
  let target = '.';
  let demo = false;
  let htmlOut: string | undefined;
  let jsonOut: string | undefined;
  let failUnder: number | undefined;
  let noColor = false;

  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    const next = () => {
      const v = args[++i];
      if (!v) throw new Error(`Missing value for ${a}`);
      return v;
    };
    switch (a) {
      case '-h':
      case '--help':
        console.log(HELP);
        return;
      case '-v':
      case '--version':
        console.log(TOOL_VERSION);
        return;
      case '--demo':
        demo = true;
        break;
      case '--html':
        htmlOut = next();
        break;
      case '--json':
        jsonOut = next();
        break;
      case '--fail-under':
        failUnder = Number(next());
        break;
      case '--no-color':
        noColor = true;
        break;
      default:
        if (!a.startsWith('-')) target = a;
        else throw new Error(`Unknown argument: ${a}`);
    }
  }

  const report = demo ? auditDemoWorkflows() : auditWorkflowFiles(discoverWorkflowFiles(target));
  console.log(formatConsoleReport(report, !noColor));

  if (jsonOut) {
    const saved = writeFileReport(JSON.stringify(report, null, 2), jsonOut);
    console.error(`  [workflow-doctor] JSON report saved to ${saved}`);
  }
  if (htmlOut) {
    const saved = writeFileReport(renderHtmlReport(report), htmlOut);
    console.error(`  [workflow-doctor] HTML report saved to ${saved}`);
  }
  if (failUnder !== undefined && report.overallScore < failUnder) {
    process.exitCode = 1;
  }
}

try {
  main();
} catch (err) {
  console.error(`[workflow-doctor] Error: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 1;
}
