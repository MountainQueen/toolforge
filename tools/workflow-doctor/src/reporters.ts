import fs from 'node:fs';
import path from 'node:path';
import type { DoctorReport, WorkflowFileReport } from './types.js';

export function formatConsoleReport(report: DoctorReport, useColor = true): string {
  const c = (code: string) => (useColor ? code : '');
  const r = c('\x1b[0m');
  const b = c('\x1b[1m');
  const d = c('\x1b[2m');
  const red = c('\x1b[31m');
  const grn = c('\x1b[32m');
  const yel = c('\x1b[33m');
  const cyn = c('\x1b[36m');

  const lines: string[] = [
    '',
    `${cyn}${b}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${r}`,
    `${b}  WorkflowDoctor ${d}v${report.version}${r}`,
    `${cyn}${b}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${r}`,
    `  Workflows : ${report.totalWorkflows} | Score: ${report.overallScore >= 80 ? grn : report.overallScore >= 60 ? yel : red}${b}${report.overallScore}/100 (Grade ${report.grade})${r}`,
    `  Findings  : ${report.totalFindings} (${red}CRIT=${report.criticalCount}${r}, ${red}HIGH=${report.highCount}${r}, ${yel}MED=${report.mediumCount}${r}, ${cyn}LOW=${report.lowCount}${r})`,
    '',
  ];

  for (const wf of report.workflows) {
    const col = wf.score >= 80 ? grn : wf.score >= 60 ? yel : red;
    lines.push(
      `  ${b}${wf.workflowName}${r} ${d}(${wf.filePath})${r} — ${col}${b}${wf.score}/100 (${wf.grade})${r}`
    );
    lines.push(`    ${d}Jobs: ${wf.jobCount} | Steps: ${wf.stepCount} | Triggers: ${wf.triggers.join(', ') || 'none'} | ${wf.estimatedTimeSavingsHint}${r}`);

    if (wf.findings.length === 0) {
      lines.push(`    ${grn}✓ No issues found!${r}`);
    } else {
      for (const f of wf.findings) {
        const sevCol = f.severity === 'critical' || f.severity === 'high' ? red : f.severity === 'medium' ? yel : cyn;
        lines.push(`    ${sevCol}[${f.severity.toUpperCase()}]${r} ${b}${f.ruleId}${r} (L${f.line}) ${f.title}`);
        lines.push(`      ${d}${f.detail}${r}`);
        lines.push(`      ${grn}Fix:${r} ${f.suggestion}`);
      }
    }
    lines.push('');
  }

  lines.push(`${cyn}${b}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━${r}`);
  return lines.join('\n');
}

function escapeHtml(s: string): string {
  return s.replaceAll('&', '&amp;').replaceAll('<', '&lt;').replaceAll('>', '&gt;').replaceAll('"', '&quot;');
}

export function renderHtmlReport(report: DoctorReport): string {
  const wfCards = report.workflows
    .map((wf: WorkflowFileReport) => {
      const col = wf.score >= 80 ? '#22c55e' : wf.score >= 60 ? '#eab308' : '#ef4444';
      const rows = wf.findings
        .map(
          (f) => `<tr>
            <td><span class="badge ${f.severity}">${f.severity.toUpperCase()}</span></td>
            <td class="mono">${escapeHtml(f.ruleId)}</td>
            <td>L${f.line}</td>
            <td><strong>${escapeHtml(f.title)}</strong><div class="muted">${escapeHtml(f.detail)}</div></td>
            <td class="fix">${escapeHtml(f.suggestion)}</td>
          </tr>`
        )
        .join('');
      return `<section class="card">
        <div class="head">
          <div><h2>${escapeHtml(wf.workflowName)}</h2><div class="muted">${escapeHtml(wf.filePath)} · ${escapeHtml(wf.estimatedTimeSavingsHint)}</div></div>
          <div class="pill" style="border-color:${col};color:${col}">${wf.score}/100 · ${wf.grade}</div>
        </div>
        ${
          wf.findings.length === 0
            ? '<p class="muted">No security, performance, or reliability issues detected.</p>'
            : `<table><thead><tr><th>Severity</th><th>Rule</th><th>Line</th><th>Finding</th><th>Optimization / Fix</th></tr></thead><tbody>${rows}</tbody></table>`
        }
      </section>`;
    })
    .join('');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>WorkflowDoctor Report</title>
  <style>
    :root { --bg:#0b1020; --panel:#121933; --border:#232d52; --text:#e6ecff; --muted:#95a3c7; }
    body { margin:0; padding:26px; font-family:Inter,system-ui,sans-serif; background:var(--bg); color:var(--text); }
    .wrap { max-width:1180px; margin:0 auto; }
    .card { background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:20px; margin-bottom:18px; }
    .head { display:flex; justify-content:space-between; align-items:center; gap:16px; margin-bottom:14px; }
    .pill { border:2px solid; border-radius:999px; padding:6px 14px; font-weight:800; }
    .muted { color:var(--muted); font-size:13px; }
    table { width:100%; border-collapse:collapse; font-size:13px; }
    th, td { text-align:left; padding:8px; border-bottom:1px solid var(--border); vertical-align:top; }
    th { color:var(--muted); }
    .mono { font-family:ui-monospace,Menlo,monospace; }
    .fix { color:#86efac; font-size:12.5px; }
    .badge { font-size:11px; font-weight:700; padding:2px 7px; border-radius:6px; }
    .badge.critical, .badge.high { background:rgba(239,68,68,.22); color:#f87171; }
    .badge.medium { background:rgba(234,179,8,.22); color:#facc15; }
    .badge.low { background:rgba(56,189,248,.2); color:#38bdf8; }
  </style>
</head>
<body><div class="wrap"><h1>WorkflowDoctor Audit Report (${report.overallScore}/100 · Grade ${report.grade})</h1>${wfCards}</div></body>
</html>`;
}

export function writeFileReport(content: string, outPath: string): string {
  const abs = path.resolve(outPath);
  fs.mkdirSync(path.dirname(abs), { recursive: true });
  fs.writeFileSync(abs, content, 'utf8');
  return abs;
}
