import fs from 'node:fs';
import path from 'node:path';
import type { AuthAuditReport } from './types.js';

export function formatConsoleReport(r: AuthAuditReport, useColor = true): string {
  const c = (code: string) => (useColor ? code : '');
  const rst = c('\x1b[0m'), b = c('\x1b[1m'), d = c('\x1b[2m');
  const red = c('\x1b[31m'), grn = c('\x1b[32m'), yel = c('\x1b[33m'), cyn = c('\x1b[36m');
  const scCol = r.score >= 85 ? grn : r.score >= 60 ? yel : red;

  const lines = [
    '',
    `${cyn}${b}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${rst}`,
    `${b}  AuthFlow Tester ${d}v${r.version}${rst}`,
    `${cyn}${b}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${rst}`,
    `  Target : ${b}${r.targetUrl}${rst}  ${d}(${r.durationMs}ms)${rst}`,
    `  Score  : ${scCol}${b}${r.score}/100 (Grade ${r.grade})${rst}`,
    '',
  ];

  for (const ch of r.checks) {
    const badge = ch.passed ? `${grn}[PASS]${rst}` : `${red}[FAIL ${ch.severity.toUpperCase()}]${rst}`;
    lines.push(`  ${badge}  ${b}${ch.ruleId}${rst} ${ch.title}`);
    lines.push(`          ${d}${ch.detail}${rst}`);
    if (ch.recommendation) lines.push(`          ${grn}Fix:${rst} ${ch.recommendation}`);
  }

  lines.push(`\n${cyn}${b}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${rst}`);
  return lines.join('\n');
}

export function renderHtmlReport(r: AuthAuditReport): string {
  const esc = (s: string) => s.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;');
  const rows = r.checks
    .map(
      (ch) => `<tr>
        <td><span class="badge ${ch.passed ? 'pass' : ch.severity}">${ch.passed ? 'PASS' : ch.severity.toUpperCase()}</span></td>
        <td class="mono">${esc(ch.ruleId)}</td>
        <td><strong>${esc(ch.title)}</strong><div class="muted">${esc(ch.detail)}</div></td>
        <td class="fix">${esc(ch.recommendation ?? '—')}</td>
      </tr>`
    )
    .join('');

  return `<!doctype html><html lang="en"><head><meta charset="utf-8" /><title>AuthFlow Tester Report</title>
<style>
:root { --bg:#0b1020; --panel:#121933; --border:#232d52; --text:#e6ecff; --muted:#95a3c7; }
body { margin:0; padding:26px; font-family:Inter,system-ui,sans-serif; background:var(--bg); color:var(--text); }
.wrap { max-width:1120px; margin:0 auto; }
.card { background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:20px; margin-bottom:18px; }
table { width:100%; border-collapse:collapse; font-size:13px; }
th, td { text-align:left; padding:8px; border-bottom:1px solid var(--border); vertical-align:top; }
th { color:var(--muted); }
.muted { color:var(--muted); font-size:12px; }
.mono { font-family:ui-monospace,Menlo,monospace; }
.fix { color:#86efac; }
.badge { font-size:11px; font-weight:700; padding:2px 7px; border-radius:6px; }
.badge.pass { background:rgba(34,197,94,.2); color:#4ade80; }
.badge.critical, .badge.high { background:rgba(239,68,68,.22); color:#f87171; }
</style></head><body><div class="wrap">
<div class="card"><h1>AuthFlow Security Audit — ${r.score}/100 (Grade ${r.grade})</h1><div class="muted">${esc(r.targetUrl)}</div></div>
<div class="card"><table><thead><tr><th>Status</th><th>Rule</th><th>Check</th><th>Remediation</th></tr></thead><tbody>${rows}</tbody></table></div>
</div></body></html>`;
}

export function writeOutputFile(content: string, outPath: string): string {
  const abs = path.resolve(outPath);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content, 'utf8');
  return abs;
}
