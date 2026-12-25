import fs from 'node:fs';
import path from 'node:path';
import type { AuditReport } from '../types.js';

function escapeHtml(value: string): string {
  return value
    .replaceAll('&', '&amp;')
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
    .replaceAll('"', '&quot;')
    .replaceAll("'", '&#39;');
}

function scoreColorHex(score: number): string {
  if (score >= 80) return '#22c55e';
  if (score >= 55) return '#eab308';
  return '#ef4444';
}

export function renderHtmlReport(report: AuditReport): string {
  const mainColor = scoreColorHex(report.overallScore);

  const scenarioCards = report.scenarios
    .map((sc) => {
      const col = scoreColorHex(sc.score);
      const checksHtml = sc.checks
        .map(
          (ch) => `
          <li class="check ${ch.passed ? 'pass' : ch.severity}">
            <span class="badge">${ch.passed ? 'PASS' : ch.severity.toUpperCase()}</span>
            <div>
              <div class="check-title">${escapeHtml(ch.label)}</div>
              <div class="check-detail">${escapeHtml(ch.detail)}</div>
            </div>
          </li>`
        )
        .join('');

      const failedReqsHtml =
        sc.failedRequestSamples.length > 0
          ? `<details class="details-box">
              <summary>Failed Requests (${sc.failedRequestSamples.length} sample${sc.failedRequestSamples.length === 1 ? '' : 's'})</summary>
              <table>
                <thead><tr><th>Method</th><th>Type</th><th>URL</th><th>Fault / Reason</th><th>Duration</th></tr></thead>
                <tbody>
                  ${sc.failedRequestSamples
                    .map(
                      (r) =>
                        `<tr>
                          <td>${escapeHtml(r.method)}</td>
                          <td>${escapeHtml(r.resourceType)}</td>
                          <td class="mono">${escapeHtml(r.url.slice(0, 90))}</td>
                          <td>${escapeHtml(r.injectedFault ? `[${r.injectedFault}] ` : '')}${escapeHtml(r.failureReason || 'failed')}</td>
                          <td>${r.durationMs} ms</td>
                        </tr>`
                    )
                    .join('')}
                </tbody>
              </table>
            </details>`
          : '';

      const screenshotHtml = sc.screenshotBase64
        ? `<details class="details-box">
            <summary>Captured Screenshot During Fault</summary>
            <img class="shot" src="data:image/png;base64,${sc.screenshotBase64}" alt="${escapeHtml(sc.name)} screenshot" />
          </details>`
        : '';

      return `
      <section class="card">
        <div class="card-head">
          <div>
            <h2>${escapeHtml(sc.name)}</h2>
            <p class="desc">${escapeHtml(sc.description)}</p>
          </div>
          <div class="pill" style="border-color:${col};color:${col}">${sc.score}/100</div>
        </div>
        <div class="metrics-grid">
          <div class="metric"><span>Duration</span><strong>${(sc.durationMs / 1000).toFixed(2)}s</strong></div>
          <div class="metric"><span>Requests</span><strong>${sc.metrics.totalRequests}</strong></div>
          <div class="metric"><span>Failed</span><strong>${sc.metrics.failedRequests}</strong></div>
          <div class="metric"><span>Injected Faults</span><strong>${sc.metrics.injectedFaults}</strong></div>
          <div class="metric"><span>p50 Latency</span><strong>${sc.metrics.p50LatencyMs} ms</strong></div>
          <div class="metric"><span>p95 Latency</span><strong>${sc.metrics.p95LatencyMs} ms</strong></div>
        </div>
        <ul class="checks">${checksHtml}</ul>
        ${failedReqsHtml}
        ${screenshotHtml}
      </section>`;
    })
    .join('');

  const recsHtml =
    report.summaryRecommendations.length > 0
      ? `<section class="card">
          <h2>Actionable Recommendations</h2>
          <ul class="recs">
            ${report.summaryRecommendations.map((r) => `<li>${escapeHtml(r)}</li>`).join('')}
          </ul>
        </section>`
      : '';

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>OfflineFirst Tester Report — ${escapeHtml(report.url)}</title>
  <style>
    :root { --bg:#0b1020; --panel:#121933; --border:#232d52; --text:#e6ecff; --muted:#95a3c7; }
    * { box-sizing:border-box; }
    body { margin:0; font-family:Inter,system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; padding:28px; }
    .wrap { max-width:1080px; margin:0 auto; }
    header { display:flex; justify-content:space-between; align-items:center; gap:24px; background:var(--panel); border:1px solid var(--border); border-radius:16px; padding:24px; margin-bottom:24px; flex-wrap:wrap; }
    h1 { margin:0 0 6px; font-size:24px; }
    h2 { margin:0 0 6px; font-size:18px; }
    .meta { color:var(--muted); font-size:13px; }
    .score-ring { width:112px; height:112px; border-radius:50%; border:6px solid ${mainColor}; display:flex; flex-direction:column; align-items:center; justify-content:center; }
    .score-num { font-size:30px; font-weight:800; color:${mainColor}; line-height:1; }
    .score-grade { font-size:13px; color:var(--muted); margin-top:4px; }
    .card { background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:20px; margin-bottom:18px; }
    .card-head { display:flex; justify-content:space-between; align-items:flex-start; gap:16px; margin-bottom:16px; }
    .desc { margin:0; color:var(--muted); font-size:14px; }
    .pill { border:2px solid; border-radius:999px; padding:6px 14px; font-weight:700; white-space:nowrap; }
    .metrics-grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(130px,1fr)); gap:10px; margin-bottom:16px; }
    .metric { background:#0d1429; border:1px solid var(--border); border-radius:10px; padding:10px 12px; }
    .metric span { display:block; font-size:11px; color:var(--muted); text-transform:uppercase; letter-spacing:.04em; }
    .metric strong { font-size:16px; }
    .checks { list-style:none; padding:0; margin:0; display:flex; flex-direction:column; gap:8px; }
    .check { display:flex; gap:10px; align-items:flex-start; background:#0d1429; border:1px solid var(--border); border-radius:10px; padding:10px 12px; }
    .badge { font-size:11px; font-weight:700; padding:2px 8px; border-radius:6px; white-space:nowrap; margin-top:2px; }
    .check.pass .badge { background:rgba(34,197,94,.18); color:#4ade80; }
    .check.critical .badge { background:rgba(239,68,68,.2); color:#f87171; }
    .check.warning .badge { background:rgba(234,179,8,.2); color:#facc15; }
    .check.info .badge { background:rgba(56,189,248,.2); color:#38bdf8; }
    .check-title { font-weight:600; font-size:14px; }
    .check-detail { color:var(--muted); font-size:13px; }
    .details-box { margin-top:14px; background:#0d1429; border:1px solid var(--border); border-radius:10px; padding:10px 14px; }
    .details-box summary { cursor:pointer; font-weight:600; font-size:14px; }
    table { width:100%; border-collapse:collapse; margin-top:10px; font-size:12px; }
    th, td { text-align:left; padding:6px 8px; border-bottom:1px solid var(--border); }
    th { color:var(--muted); }
    .mono { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; word-break:break-all; }
    .shot { width:100%; max-height:460px; object-fit:contain; border-radius:8px; margin-top:12px; border:1px solid var(--border); }
    .recs { margin:8px 0 0 18px; color:#cbd5f5; }
    .recs li { margin-bottom:6px; }
    footer { text-align:center; color:var(--muted); font-size:12px; margin-top:26px; }
  </style>
</head>
<body>
  <div class="wrap">
    <header>
      <div>
        <h1>OfflineFirst Tester Report</h1>
        <div class="meta"><strong>Target:</strong> ${escapeHtml(report.url)}</div>
        <div class="meta"><strong>Profile:</strong> ${escapeHtml(report.profile)} · <strong>Seed:</strong> ${report.seed} · <strong>Duration:</strong> ${(report.totalDurationMs / 1000).toFixed(2)}s</div>
        <div class="meta"><strong>Generated:</strong> ${escapeHtml(report.finishedAt)}</div>
      </div>
      <div class="score-ring">
        <div class="score-num">${report.overallScore}</div>
        <div class="score-grade">Grade ${report.grade}</div>
      </div>
    </header>
    ${scenarioCards}
    ${recsHtml}
    <footer>Generated by ${escapeHtml(report.tool)} v${escapeHtml(report.version)} · ToolForge Open Source</footer>
  </div>
</body>
</html>`;
}

export function writeHtmlReport(report: AuditReport, filePath: string): string {
  const absPath = path.resolve(filePath);
  fs.mkdirSync(path.dirname(absPath), { recursive: true });
  fs.writeFileSync(absPath, renderHtmlReport(report), 'utf8');
  return absPath;
}
