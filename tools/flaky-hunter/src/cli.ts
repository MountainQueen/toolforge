#!/usr/bin/env node
import {
  formatConsoleReport,
  parsePlaywrightJsonFiles,
  renderHtmlReport,
  runPlaywrightFlakyDemo,
  runRepeatedCommand,
  TOOL_VERSION,
  writeOutputFile,
} from './index.js';

const HELP = `FlakyHunter v${TOOL_VERSION} (ToolForge — Node.js / Playwright)
Hunts flaky automated tests via repeated runs or Playwright JSON reports,
builds pass/fail heatmaps, and exports quarantine manifests.

USAGE:
  flaky-hunter --demo [--runs 4] [--html report.html] [--quarantine q.json]
  flaky-hunter run --cmd "<test command>" --runs 5 [options]
  flaky-hunter parse <pw-report-1.json> [pw-report-2.json ...] [options]

OPTIONS:
  --runs <n>              Number of repeated runs (default: 4)
  --cmd <command>         Shell test command to execute repeatedly
  --html <path>           Write HTML flakiness dashboard
  --json <path>           Write JSON report
  --quarantine <path>     Write flaky test quarantine JSON manifest
  --fail-on-flaky         Exit code 1 if any flaky test is detected
  --no-color              Disable ANSI colors
  --demo                  Run live Playwright browser flaky-test detection demo
  -v, --version           Print version
  -h, --help              Show help`;

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  let mode = '';
  let cmd = '';
  let runs = 4;
  let demo = false;
  let htmlOut: string | undefined;
  let jsonOut: string | undefined;
  let quarantineOut: string | undefined;
  let failOnFlaky = false;
  let noColor = false;
  const parseFiles: string[] = [];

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
      case 'run':
      case 'parse':
        mode = a;
        break;
      case '--demo':
        demo = true;
        break;
      case '--runs':
        runs = Math.max(2, Number(next()));
        break;
      case '--cmd':
        cmd = next();
        break;
      case '--html':
        htmlOut = next();
        break;
      case '--json':
        jsonOut = next();
        break;
      case '--quarantine':
        quarantineOut = next();
        break;
      case '--fail-on-flaky':
        failOnFlaky = true;
        break;
      case '--no-color':
        noColor = true;
        break;
      default:
        if (mode === 'parse' && !a.startsWith('-')) parseFiles.push(a);
        else throw new Error(`Unknown argument: ${a}`);
    }
  }

  let report;
  if (demo) {
    report = await runPlaywrightFlakyDemo(runs);
  } else if (mode === 'run') {
    if (!cmd) throw new Error('Pass --cmd "<command>" with `run` mode.');
    report = runRepeatedCommand(cmd, runs);
  } else if (mode === 'parse') {
    if (parseFiles.length === 0) throw new Error('Pass one or more Playwright JSON report files.');
    report = parsePlaywrightJsonFiles(parseFiles);
  } else {
    console.log(HELP);
    process.exitCode = 2;
    return;
  }

  console.log(formatConsoleReport(report, !noColor));

  if (jsonOut) console.error(`  [flaky-hunter] JSON report saved to ${writeOutputFile(JSON.stringify(report, null, 2), jsonOut)}`);
  if (htmlOut) console.error(`  [flaky-hunter] HTML dashboard saved to ${writeOutputFile(renderHtmlReport(report), htmlOut)}`);
  if (quarantineOut) console.error(`  [flaky-hunter] Quarantine list saved to ${writeOutputFile(JSON.stringify(report.quarantine, null, 2), quarantineOut)}`);

  if (failOnFlaky && report.flakyCount > 0) {
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error(`[flaky-hunter] Error: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 1;
});
