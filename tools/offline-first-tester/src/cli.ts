#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { startDemoServer } from './demo-server.js';
import { ALL_SCENARIOS, PROFILE_MODIFIERS } from './profiles.js';
import { formatConsoleReport } from './reporters/console.js';
import { writeHtmlReport } from './reporters/html.js';
import { writeJsonReport } from './reporters/json.js';
import { runOfflineAudit, TOOL_VERSION } from './runner.js';
import type { AuditOptions, ConfigFileSchema, FaultConfig, ProfileName, ScenarioId } from './types.js';

const HELP_TEXT = `
OfflineFirst Tester v${TOOL_VERSION} (ToolForge)
Simulates internet outages, packet loss, slow DNS, and unstable connections
using Playwright + Node.js to measure how well web apps survive bad networks.

USAGE:
  offline-first-tester --url <URL> [options]
  offline-first-tester --demo [--demo-mode resilient|fragile|compare]

OPTIONS:
  -u, --url <url>              Target web application URL to audit
  -s, --scenarios <list>       Comma-separated scenarios or "all"
                               Values: outage, packet-loss, slow-dns, unstable, offline-reload
  -p, --profile <name>         Network chaos preset
                               Values: default, subway-tunnel, rural-dns, chaos-extreme
  -c, --config <path>          Load options from a JSON config file
      --packet-loss <0..1>     Override packet loss drop probability (e.g. 0.4)
      --dns-delay <ms>         Override simulated DNS lookup delay in ms
      --action-selector <css>  CSS selector to click during fault & recovery
      --timeout <ms>           Navigation timeout in ms (default: 15000)
      --settle <ms>            Wait time to settle UI in ms (default: 800)
      --seed <number>          PRNG seed for deterministic faults (default: 42)
      --html <path>            Write interactive HTML report to path
      --json <path>            Write machine-readable JSON report to path
      --screenshots            Capture base64 PNG screenshots during faults
      --fail-under <0..100>    Exit with code 1 if overall score < threshold (CI gate)
      --headed                 Launch visible browser window instead of headless
      --browser-path <path>    Explicit path to Chromium/Chrome binary
      --demo                   Run against built-in local demo web application
      --demo-mode <mode>       Demo mode: resilient | fragile | compare (default: resilient)
  -q, --quiet                  Suppress progress logs
  -v, --version                Print version
  -h, --help                   Show this help message

EXAMPLES:
  offline-first-tester --demo --html ./reports/demo.html
  offline-first-tester --url http://localhost:3000 --profile subway-tunnel
  offline-first-tester --url https://example.com --scenarios outage,slow-dns --fail-under 75
`;

interface ParsedArgs {
  url?: string;
  scenarios?: ScenarioId[];
  profile?: ProfileName;
  configPath?: string;
  packetLoss?: number;
  dnsDelay?: number;
  actionSelector?: string;
  timeoutMs?: number;
  settleMs?: number;
  seed?: number;
  htmlPath?: string;
  jsonPath?: string;
  screenshots?: boolean;
  failUnder?: number;
  headed?: boolean;
  browserPath?: string;
  demo?: boolean;
  demoMode?: 'resilient' | 'fragile' | 'compare';
  quiet?: boolean;
  help?: boolean;
  version?: boolean;
}

function parseScenarios(raw: string): ScenarioId[] {
  if (raw.trim().toLowerCase() === 'all') return [...ALL_SCENARIOS];
  const items = raw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean);
  for (const item of items) {
    if (!ALL_SCENARIOS.includes(item as ScenarioId)) {
      throw new Error(`Unknown scenario "${item}". Allowed: ${ALL_SCENARIOS.join(', ')}, all`);
    }
  }
  return items as ScenarioId[];
}

function parseArgs(argv: string[]): ParsedArgs {
  const out: ParsedArgs = {};
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i];
    const next = () => {
      const val = argv[++i];
      if (val === undefined) throw new Error(`Missing value for ${arg}`);
      return val;
    };

    switch (arg) {
      case '-h':
      case '--help':
        out.help = true;
        break;
      case '-v':
      case '--version':
        out.version = true;
        break;
      case '-u':
      case '--url':
        out.url = next();
        break;
      case '-s':
      case '--scenarios':
        out.scenarios = parseScenarios(next());
        break;
      case '-p':
      case '--profile': {
        const p = next() as ProfileName;
        if (!(p in PROFILE_MODIFIERS)) {
          throw new Error(`Unknown profile "${p}". Allowed: ${Object.keys(PROFILE_MODIFIERS).join(', ')}`);
        }
        out.profile = p;
        break;
      }
      case '-c':
      case '--config':
        out.configPath = next();
        break;
      case '--packet-loss':
        out.packetLoss = Number(next());
        break;
      case '--dns-delay':
        out.dnsDelay = Number(next());
        break;
      case '--action-selector':
        out.actionSelector = next();
        break;
      case '--timeout':
        out.timeoutMs = Number(next());
        break;
      case '--settle':
        out.settleMs = Number(next());
        break;
      case '--seed':
        out.seed = Number(next());
        break;
      case '--html':
        out.htmlPath = next();
        break;
      case '--json':
        out.jsonPath = next();
        break;
      case '--screenshots':
        out.screenshots = true;
        break;
      case '--fail-under':
        out.failUnder = Number(next());
        break;
      case '--headed':
        out.headed = true;
        break;
      case '--browser-path':
        out.browserPath = next();
        break;
      case '--demo':
        out.demo = true;
        break;
      case '--demo-mode': {
        const mode = next();
        if (mode !== 'resilient' && mode !== 'fragile' && mode !== 'compare') {
          throw new Error(`Invalid --demo-mode "${mode}". Use resilient, fragile, or compare.`);
        }
        out.demoMode = mode;
        break;
      }
      case '-q':
      case '--quiet':
        out.quiet = true;
        break;
      default:
        if (!arg.startsWith('-') && !out.url) {
          out.url = arg;
        } else {
          throw new Error(`Unknown argument: ${arg}. Run with --help to see options.`);
        }
    }
  }
  return out;
}

async function main(): Promise<void> {
  const args = parseArgs(process.argv.slice(2));

  if (args.help) {
    console.log(HELP_TEXT.trim());
    return;
  }
  if (args.version) {
    console.log(TOOL_VERSION);
    return;
  }

  let fileCfg: ConfigFileSchema = {};
  if (args.configPath) {
    const abs = path.resolve(args.configPath);
    fileCfg = JSON.parse(fs.readFileSync(abs, 'utf8')) as ConfigFileSchema;
  }

  const customFaultOverrides: Partial<FaultConfig> = { ...(fileCfg.faults ?? {}) };
  if (args.packetLoss !== undefined) customFaultOverrides.packetLossRate = args.packetLoss;
  if (args.dnsDelay !== undefined) customFaultOverrides.dnsDelayMs = args.dnsDelay;

  const htmlOut = args.htmlPath ?? fileCfg.htmlReport;
  const jsonOut = args.jsonPath ?? fileCfg.jsonReport;

  const baseOptions: Omit<AuditOptions, 'url'> = {
    scenarios: args.scenarios ?? fileCfg.scenarios ?? [...ALL_SCENARIOS],
    profile: args.profile ?? fileCfg.profile ?? 'default',
    headless: args.headed ? false : (fileCfg.headless ?? true),
    timeoutMs: args.timeoutMs ?? fileCfg.timeoutMs ?? 15000,
    settleMs: args.settleMs ?? fileCfg.settleMs ?? 800,
    seed: args.seed ?? fileCfg.seed ?? 42,
    browserPath: args.browserPath ?? fileCfg.browserPath,
    screenshots: args.screenshots ?? fileCfg.screenshots ?? Boolean(htmlOut),
    actionSelector: args.actionSelector ?? fileCfg.actionSelector,
    customFaultOverrides,
    failUnder: args.failUnder ?? fileCfg.failUnder,
    quiet: args.quiet ?? false,
  };

  const logProgress = (msg: string) => {
    if (!baseOptions.quiet) {
      process.stderr.write(`  [oft] ${msg}\n`);
    }
  };

  if (args.demo) {
    const demoMode = args.demoMode ?? 'resilient';
    const server = await startDemoServer();
    try {
      const targets =
        demoMode === 'compare'
          ? [
              { label: 'Resilient App', url: server.resilientUrl },
              { label: 'Fragile App', url: server.fragileUrl },
            ]
          : [
              {
                label: demoMode === 'fragile' ? 'Fragile App' : 'Resilient App',
                url: demoMode === 'fragile' ? server.fragileUrl : server.resilientUrl,
              },
            ];

      let lastReport;
      for (const target of targets) {
        logProgress(`Starting demo audit on ${target.label} (${target.url})`);
        const report = await runOfflineAudit({ ...baseOptions, url: target.url }, logProgress);
        console.log(formatConsoleReport(report));
        lastReport = report;
      }

      if (lastReport && jsonOut) {
        const saved = writeJsonReport(lastReport, jsonOut);
        logProgress(`JSON report saved to ${saved}`);
      }
      if (lastReport && htmlOut) {
        const saved = writeHtmlReport(lastReport, htmlOut);
        logProgress(`HTML report saved to ${saved}`);
      }
      if (lastReport && baseOptions.failUnder !== undefined && !lastReport.passed) {
        process.exitCode = 1;
      }
    } finally {
      await server.close();
    }
    return;
  }

  const targetUrl = args.url ?? fileCfg.url;
  if (!targetUrl) {
    console.error('Error: --url <URL> is required (or pass --demo to test against the built-in app).\n');
    console.log(HELP_TEXT.trim());
    process.exitCode = 2;
    return;
  }

  const report = await runOfflineAudit({ ...baseOptions, url: targetUrl }, logProgress);
  console.log(formatConsoleReport(report));

  if (jsonOut) {
    const saved = writeJsonReport(report, jsonOut);
    logProgress(`JSON report saved to ${saved}`);
  }
  if (htmlOut) {
    const saved = writeHtmlReport(report, htmlOut);
    logProgress(`HTML report saved to ${saved}`);
  }

  if (baseOptions.failUnder !== undefined && !report.passed) {
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error(`\n[offline-first-tester] Fatal error: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 1;
});
