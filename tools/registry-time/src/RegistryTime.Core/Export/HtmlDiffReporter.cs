using System.Net;
using System.Text;
using RegistryTime.Core.Models;

namespace RegistryTime.Core.Export;

public static class HtmlDiffReporter
{
    private static string E(string? value) => WebUtility.HtmlEncode(value ?? string.Empty);

    public static string Render(RegistryDiffReport report)
    {
        var s = report.Summary;
        var rows = new StringBuilder();
        foreach (var e in report.Entries)
        {
            var cls = e.Change switch
            {
                ChangeKind.Added => "add",
                ChangeKind.Removed => "rem",
                _ => "mod"
            };

            var riskHtml = e.RiskTag is not null
                ? $"<span class='risk'>{E(e.RiskTag)}</span>"
                : "<span class='muted'>—</span>";

            rows.AppendLine($"""
                <tr class="{cls}" data-change="{cls}" data-risk="{(e.RiskTag is not null ? "1" : "0")}">
                  <td><span class="badge {cls}">{E(e.Change.ToString().ToUpperInvariant())}</span></td>
                  <td>{E(e.TargetKind.ToString())}</td>
                  <td class="mono small">{E(e.KeyPath)}</td>
                  <td class="mono">{E(e.ValueName ?? "(Key)")}</td>
                  <td class="mono small">{E(e.OldValue ?? "—")}</td>
                  <td class="mono small">{E(e.NewValue ?? "—")}</td>
                  <td>{riskHtml}</td>
                </tr>
            """);
        }

        return $$"""
        <!doctype html>
        <html lang="en">
        <head>
          <meta charset="utf-8" />
          <meta name="viewport" content="width=device-width,initial-scale=1" />
          <title>RegistryTime Diff Report — {{E(report.BeforeLabel)}} → {{E(report.AfterLabel)}}</title>
          <style>
            :root { --bg:#0b1020; --panel:#121933; --border:#232d52; --text:#e6ecff; --muted:#95a3c7; }
            * { box-sizing:border-box; }
            body { margin:0; padding:26px; font-family:Inter,system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); line-height:1.45; }
            .wrap { max-width:1280px; margin:0 auto; }
            header, .card { background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:20px; margin-bottom:18px; }
            h1 { margin:0 0 6px; font-size:24px; }
            .muted { color:var(--muted); font-size:13px; }
            .stats { display:grid; grid-template-columns:repeat(auto-fit,minmax(145px,1fr)); gap:10px; margin-top:14px; }
            .stat { background:#0d1429; border:1px solid var(--border); border-radius:10px; padding:12px; }
            .stat span { display:block; font-size:11px; color:var(--muted); text-transform:uppercase; }
            .stat strong { font-size:20px; }
            .toolbar { display:flex; gap:10px; flex-wrap:wrap; margin-bottom:14px; align-items:center; }
            input[type="search"], select { padding:8px 12px; border-radius:8px; border:1px solid var(--border); background:#0d1429; color:var(--text); }
            input[type="search"] { flex:1; min-width:240px; }
            table { width:100%; border-collapse:collapse; font-size:13px; }
            th, td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--border); vertical-align:top; }
            th { color:var(--muted); }
            tr.add { background:rgba(34,197,94,.07); }
            tr.rem { background:rgba(239,68,68,.08); }
            tr.mod { background:rgba(234,179,8,.08); }
            .badge { font-size:11px; font-weight:700; padding:2px 8px; border-radius:6px; }
            .badge.add { background:rgba(34,197,94,.2); color:#4ade80; }
            .badge.rem { background:rgba(239,68,68,.2); color:#f87171; }
            .badge.mod { background:rgba(234,179,8,.2); color:#facc15; }
            .risk { font-size:11px; font-weight:700; padding:2px 7px; border-radius:6px; background:rgba(244,63,94,.22); color:#fb7185; }
            .mono { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }
            .small { font-size:12px; word-break:break-all; }
            footer { text-align:center; color:var(--muted); font-size:12px; margin-top:20px; }
          </style>
        </head>
        <body>
          <div class="wrap">
            <header>
              <h1>RegistryTime Diff Report</h1>
              <div class="muted"><strong>Before:</strong> {{E(report.BeforeLabel)}} ({{E(report.BeforeCapturedAtUtc.ToString("u"))}}) &nbsp;→&nbsp; <strong>After:</strong> {{E(report.AfterLabel)}} ({{E(report.AfterCapturedAtUtc.ToString("u"))}})</div>
              <div class="stats">
                <div class="stat"><span>Total Changes</span><strong>{{s.TotalChanges}}</strong></div>
                <div class="stat"><span>Added Keys</span><strong style="color:#4ade80">+{{s.AddedKeys}}</strong></div>
                <div class="stat"><span>Removed Keys</span><strong style="color:#f87171">-{{s.RemovedKeys}}</strong></div>
                <div class="stat"><span>Added Values</span><strong style="color:#4ade80">+{{s.AddedValues}}</strong></div>
                <div class="stat"><span>Removed Values</span><strong style="color:#f87171">-{{s.RemovedValues}}</strong></div>
                <div class="stat"><span>Modified Values</span><strong style="color:#facc15">~{{s.ModifiedValues}}</strong></div>
                <div class="stat"><span>Persistence Alerts</span><strong style="color:{{(s.PersistenceAlerts > 0 ? "#fb7185" : "#4ade80")}}">{{s.PersistenceAlerts}}</strong></div>
              </div>
            </header>

            <section class="card">
              <div class="toolbar">
                <input id="q" type="search" placeholder="Search registry path, value name, or data..." oninput="applyFilter()" />
                <select id="kind" onchange="applyFilter()">
                  <option value="all">All Changes</option>
                  <option value="add">Added Only</option>
                  <option value="rem">Removed Only</option>
                  <option value="mod">Modified Only</option>
                  <option value="risk">Persistence / Security Alerts</option>
                </select>
              </div>
              <table id="diffTable">
                <thead>
                  <tr><th>Change</th><th>Type</th><th>Registry Key Path</th><th>Value</th><th>Old Data</th><th>New Data</th><th>Alert</th></tr>
                </thead>
                <tbody>
                  {{rows}}
                </tbody>
              </table>
            </section>

            <footer>Generated by {{E(report.Tool)}} v{{E(report.Version)}} · ToolForge Open Source</footer>
          </div>
          <script>
            function applyFilter() {
              const q = document.getElementById('q').value.toLowerCase();
              const kind = document.getElementById('kind').value;
              for (const tr of document.querySelectorAll('#diffTable tbody tr')) {
                const matchText = tr.textContent.toLowerCase().includes(q);
                const matchKind =
                  kind === 'all' ||
                  (kind === 'risk' ? tr.dataset.risk === '1' : tr.dataset.change === kind);
                tr.style.display = (matchText && matchKind) ? '' : 'none';
              }
            }
          </script>
        </body>
        </html>
        """;
    }

    public static string WriteToFile(RegistryDiffReport report, string filePath)
    {
        var abs = Path.GetFullPath(filePath);
        var dir = Path.GetDirectoryName(abs);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        File.WriteAllText(abs, Render(report));
        return abs;
    }
}
