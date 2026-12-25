#!/usr/bin/env node
import fs from 'node:fs';
import {
  formatConsoleReport,
  renderHtmlReport,
  runAuthFlowAudit,
  startAuthDemoServers,
  TOOL_VERSION,
  writeOutputFile,
} from './index.js';
import type { AuthFlowConfig } from './types.js';

const HELP = `AuthFlow Tester v${TOOL_VERSION} (ToolForge — Playwright / Node.js)
Defensive QA & security auditor for authentication, session rotation, cookie flags,
logout invalidation, and RBAC boundaries on web applications you own.

USAGE:
  authflow-tester --config ./auth-flow.json [--html report.html] [--fail-under 80]
  authflow-tester --demo [--demo-mode hardened|flawed|compare]`;

async function main(): Promise<void> {
  const args = process.argv.slice(2);
  let configPath: string | undefined;
  let demo = false;
  let demoMode = 'compare';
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
      case '-h': case '--help': console.log(HELP); return;
      case '-v': case '--version': console.log(TOOL_VERSION); return;
      case '--config': configPath = next(); break;
      case '--demo': demo = true; break;
      case '--demo-mode': demoMode = next(); break;
      case '--html': htmlOut = next(); break;
      case '--json': jsonOut = next(); break;
      case '--fail-under': failUnder = Number(next()); break;
      case '--no-color': noColor = true; break;
      default: throw new Error(`Unknown argument: ${a}`);
    }
  }

  if (demo) {
    const srv = await startAuthDemoServers();
    try {
      const makeCfg = (baseUrl: string): AuthFlowConfig => ({
        baseUrl,
        loginPath: '/login',
        protectedPath: '/profile',
        adminPath: '/admin',
        logoutPath: '/logout',
        sessionCookieName: 'sid',
        credentials: { username: 'alice', password: 'Password123!' },
      });

      const urls =
        demoMode === 'hardened'
          ? [srv.hardenedBaseUrl]
          : demoMode === 'flawed'
            ? [srv.flawedBaseUrl]
            : [srv.hardenedBaseUrl, srv.flawedBaseUrl];

      let last;
      for (const u of urls) {
        last = await runAuthFlowAudit(makeCfg(u));
        console.log(formatConsoleReport(last, !noColor));
      }
      if (last && jsonOut) writeOutputFile(JSON.stringify(last, null, 2), jsonOut);
      if (last && htmlOut) writeOutputFile(renderHtmlReport(last), htmlOut);
      if (last && failUnder !== undefined && last.score < failUnder) process.exitCode = 1;
    } finally {
      await srv.close();
    }
    return;
  }

  if (!configPath) {
    console.log(HELP);
    process.exitCode = 2;
    return;
  }

  const cfg = JSON.parse(fs.readFileSync(configPath, 'utf8')) as AuthFlowConfig;
  const report = await runAuthFlowAudit(cfg);
  console.log(formatConsoleReport(report, !noColor));
  if (jsonOut) writeOutputFile(JSON.stringify(report, null, 2), jsonOut);
  if (htmlOut) writeOutputFile(renderHtmlReport(report), htmlOut);
  if (failUnder !== undefined && report.score < failUnder) process.exitCode = 1;
}

main().catch((err) => {
  console.error(`[authflow-tester] Error: ${err instanceof Error ? err.message : String(err)}`);
  process.exitCode = 1;
});
