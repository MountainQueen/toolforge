import type { AuditReport, ScenarioResult } from '../types.js';

const C = {
  reset: '\x1b[0m',
  bold: '\x1b[1m',
  dim: '\x1b[2m',
  red: '\x1b[31m',
  green: '\x1b[32m',
  yellow: '\x1b[33m',
  blue: '\x1b[34m',
  cyan: '\x1b[36m',
  magenta: '\x1b[35m',
};

function colorByScore(score: number): string {
  if (score >= 80) return C.green;
  if (score >= 55) return C.yellow;
  return C.red;
}

function statusBadge(status: ScenarioResult['status']): string {
  if (status === 'pass') return `${C.green}${C.bold}PASS${C.reset}`;
  if (status === 'warn') return `${C.yellow}${C.bold}WARN${C.reset}`;
  return `${C.red}${C.bold}FAIL${C.reset}`;
}

export function formatConsoleReport(report: AuditReport): string {
  const lines: string[] = [];
  const scoreColor = colorByScore(report.overallScore);

  lines.push('');
  lines.push(`${C.cyan}${C.bold}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${C.reset}`);
  lines.push(`${C.bold}  OfflineFirst Tester ${C.dim}v${report.version}${C.reset}`);
  lines.push(`${C.cyan}${C.bold}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${C.reset}`);
  lines.push(`  Target URL : ${C.bold}${report.url}${C.reset}`);
  lines.push(`  Profile    : ${report.profile}  ${C.dim}(seed=${report.seed})${C.reset}`);
  lines.push(`  Duration   : ${(report.totalDurationMs / 1000).toFixed(2)}s`);
  lines.push(
    `  Resilience : ${scoreColor}${C.bold}${report.overallScore}/100 (Grade ${report.grade})${C.reset}` +
      (report.failUnder !== undefined
        ? `  ${report.passed ? `${C.green}[>= ${report.failUnder} OK]` : `${C.red}[< ${report.failUnder} FAILED]`}${C.reset}`
        : '')
  );
  lines.push('');

  for (const sc of report.scenarios) {
    const scColor = colorByScore(sc.score);
    lines.push(
      `  ${statusBadge(sc.status)}  ${C.bold}${sc.name}${C.reset}  ` +
        `${scColor}${sc.score}/100${C.reset}  ${C.dim}(${(sc.durationMs / 1000).toFixed(2)}s)${C.reset}`
    );
    lines.push(
      `        ${C.dim}Reqs: ${sc.metrics.totalRequests} | Failed: ${sc.metrics.failedRequests} | ` +
        `Injected Faults: ${sc.metrics.injectedFaults} | p50: ${sc.metrics.p50LatencyMs}ms | p95: ${sc.metrics.p95LatencyMs}ms${C.reset}`
    );

    for (const check of sc.checks) {
      const icon = check.passed ? `${C.green}✓${C.reset}` : check.severity === 'critical' ? `${C.red}✗${C.reset}` : `${C.yellow}!${C.reset}`;
      lines.push(`        ${icon} ${check.label} ${C.dim}— ${check.detail}${C.reset}`);
    }
    lines.push('');
  }

  if (report.summaryRecommendations.length > 0) {
    lines.push(`  ${C.magenta}${C.bold}Recommendations:${C.reset}`);
    for (const rec of report.summaryRecommendations) {
      lines.push(`    • ${rec}`);
    }
    lines.push('');
  }

  lines.push(`${C.cyan}${C.bold}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${C.reset}`);
  return lines.join('\n');
}
