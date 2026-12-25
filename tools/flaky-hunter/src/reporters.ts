import fs from 'node:fs';
import path from 'node:path';
import type { FlakyReport } from './types.js';

export function formatConsoleReport(report: FlakyReport, useColor = true): string {
  const c = (code: string) => (useColor ? code : '');
  const r = c('\x1b[0m');
  const b = c('\x1b[1m');
  const d = c('\x1b[2m');
  const red = c('\x1b[31m');
  const grn = c('\x1b[32m');
  const yel = c('\x1b[33m');
  const cyn = c('\x1b[36m');

  const lines = [
    '',
    `${cyn}${b}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${r}`,
    `${b}  FlakyHunter ${d}v${report.version} (${report.mode} · ${report.runsExecuted} runs)${r}`,
    `${cyn}${b}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${r}`,
    `  Suite Stability : ${report.suiteStabilityScore >= 85 ? grn : report.suiteStabilityScore >= 60 ? yel : red}${b}${report.suiteStabilityScore}/100${r}  |  ` +
      `Stable=${grn}${report.stableCount}${r}  Flaky=${yel}${report.flakyCount}${r}  Broken=${red}${report.consistentFailCount}${r}`,
    '',
  ];

  for (const t of report.tests) {
    const badge =
      t.classification === 'STABLE_PASS'
        ? `${grn}[STABLE]${r}`
        : t.classification === 'FLAKY'
          ? `${yel}[FLAKY ${t.flakinessScore}%]${r}`
          : `${red}[BROKEN]${r}`;

    const heatmap = t.history.map((h) => (h.passed ? `${grn}✓${r}` : `${red}✗${r}`)).join(' ');
    lines.push(`  ${badge}  ${b}${t.title}${r}`);
    lines.push(
      `           Runs: ${heatmap}  ${d}(pass=${t.passRate}%, flips=${t.flipCount}, p50=${t.p50DurationMs}ms, p95=${t.p95DurationMs}ms)${r}`
    );
    if (t.sampleErrors.length > 0) {
      lines.push(`           ${d}Error: ${t.sampleErrors[0].slice(0, 120)}${r}`);
    }
  }

  lines.push('');
  lines.push(`${cyn}${b}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${r}`);
  return lines.join('\n');
}

function escapeHtml(s: string): string {
  return s.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
}

export function renderHtmlReport(report: FlakyReport): string {
  const rows = report.tests
    .map((t) => {
      const cells = t.history
        .map((h) => `<span class="dot ${h.passed ? 'ok' : 'fail'}" title="Run #${h.runIndex} (${h.durationMs}ms)">${h.passed ? '✓' : '✗'}</span>`)
        .join('');
      return `<tr>
        <td><span class="badge ${t.classification.toLowerCase()}">${t.classification}</span></td>
        <td><strong>${escapeHtml(t.title)}</strong><div class="muted">${escapeHtml(t.file ?? '')}</div></td>
        <td>${cells}</td>
        <td>${t.passRate}%</td>
        <td>${t.flakinessScore}</td>
        <td>${t.p50DurationMs}ms / ${t.p95DurationMs}ms</td>
      </tr>`;
    })
    .join('');

  return `<!doctype html>
<html lang="en"><head><meta charset="utf-8" /><title>FlakyHunter Dashboard</title>
<style>
:root { --bg:#0b1020; --panel:#121933; --border:#232d52; --text:#e6ecff; --muted:#95a3c7; }
body { margin:0; padding:26px; font-family:Inter,system-ui,sans-serif; background:var(--bg); color:var(--text); }
.wrap { max-width:1140px; margin:0 auto; }
.card { background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:20px; margin-bottom:18px; }
table { width:100%; border-collapse:collapse; font-size:13px; }
th, td { text-align:left; padding:8px; border-bottom:1px solid var(--border); }
th { color:var(--muted); }
.muted { color:var(--muted); font-size:12px; }
.dot { display:inline-block; width:20px; height:20px; text-align:center; border-radius:5px; margin-right:3px; font-weight:700; }
.dot.ok { background:rgba(34,197,94,.2); color:#4ade80; }
.dot.fail { background:rgba(239,68,68,.22); color:#f87171; }
.badge { font-size:11px; font-weight:700; padding:2px 7px; border-radius:6px; }
.badge.stable_pass { background:rgba(34,197,94,.2); color:#4ade80; }
.badge.flaky { background:rgba(234,179,8,.22); color:#facc15; }
.badge.consistent_fail { background:rgba(239,68,68,.22); color:#f87171; }
</style></head><body><div class="wrap">
<div class="card"><h1>FlakyHunter Stability Dashboard (${report.suiteStabilityScore}/100)</h1>
<div class="muted">Mode: ${escapeHtml(report.mode)} · Runs: ${report.runsExecuted} · Flaky: ${report.flakyCount} · Stable: ${report.stableCount} · Broken: ${report.consistentFailCount}</div></div>
<div class="card"><table><thead><tr><th>Status</th><th>Test</th><th>Run Heatmap</th><th>Pass Rate</th><th>Flakiness</th><th>p50 / p95</th></tr></thead><tbody>${rows}</tbody></table></div>
</div></body></html>`;
}

export function writeOutputFile(content: string, outPath: string): string {
  const abs = path.resolve(outPath);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content, 'utf8');
  return abs;
}
