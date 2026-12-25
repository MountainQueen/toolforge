using System.Net;
using System.Text;
using StartupMap.Core.Models;

namespace StartupMap.Core.Export;

public static class StartupHtmlExporter
{
    private static string E(string? s) => WebUtility.HtmlEncode(s ?? string.Empty);

    public static string Render(StartupDiffReport report)
    {
        var s = report.Summary;
        var changeLookup = report.Changes.ToDictionary(c => c.Id, c => c.Change, StringComparer.OrdinalIgnoreCase);

        var rows = new StringBuilder();
        foreach (var e in report.CurrentEntries)
        {
            var change = changeLookup.TryGetValue(e.Id, out var ck) ? ck : StartupChangeKind.Unchanged;
            var rowCls = e.Risk == RiskLevel.Suspicious ? "susp" : change == StartupChangeKind.Added ? "add" : change == StartupChangeKind.Modified ? "mod" : "";

            rows.AppendLine($"""
                <tr class="{rowCls}">
                  <td><span class="tag">{E(e.Mechanism.ToString())}</span></td>
                  <td>{E(e.Scope.ToString())}</td>
                  <td><strong>{E(e.Name)}</strong></td>
                  <td class="mono small">{E(e.Command)}</td>
                  <td class="mono small">{E(e.Location)}</td>
                  <td><span class="badge {change.ToString().ToLowerInvariant()}">{E(change.ToString().ToUpperInvariant())}</span></td>
                  <td><span class="badge risk-{e.Risk.ToString().ToLowerInvariant()}">{E(e.Risk.ToString().ToUpperInvariant())}</span></td>
                </tr>
            """);
        }

        var diffRows = new StringBuilder();
        foreach (var c in report.Changes)
        {
            diffRows.AppendLine($"""
                <tr>
                  <td><span class="badge {c.Change.ToString().ToLowerInvariant()}">{E(c.Change.ToString().ToUpperInvariant())}</span></td>
                  <td>{E(c.Mechanism.ToString())}</td>
                  <td><strong>{E(c.Name)}</strong></td>
                  <td class="mono small">{E(c.OldCommand ?? "—")}</td>
                  <td class="mono small">{E(c.NewCommand ?? "—")}</td>
                  <td>{E(c.RiskReason ?? "—")}</td>
                </tr>
            """);
        }

        return $$"""
        <!doctype html>
        <html lang="en">
        <head>
          <meta charset="utf-8" />
          <meta name="viewport" content="width=device-width,initial-scale=1" />
          <title>StartupMap Report — {{E(report.MachineName)}}</title>
          <style>
            :root { --bg:#0b1020; --panel:#121933; --border:#232d52; --text:#e6ecff; --muted:#95a3c7; }
            * { box-sizing:border-box; }
            body { margin:0; padding:26px; font-family:Inter,system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); }
            .wrap { max-width:1280px; margin:0 auto; }
            header, .card { background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:20px; margin-bottom:18px; }
            h1 { margin:0 0 6px; font-size:24px; }
            h2 { margin:0 0 12px; font-size:18px; }
            .muted { color:var(--muted); font-size:13px; }
            .cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(150px,1fr)); gap:10px; margin-top:14px; }
            .tile { background:#0d1429; border:1px solid var(--border); border-radius:10px; padding:12px; }
            .tile span { display:block; font-size:11px; color:var(--muted); text-transform:uppercase; }
            .tile strong { font-size:22px; }
            table { width:100%; border-collapse:collapse; font-size:13px; }
            th, td { text-align:left; padding:8px; border-bottom:1px solid var(--border); vertical-align:top; }
            th { color:var(--muted); }
            .mono { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }
            .small { font-size:12px; word-break:break-all; }
            .tag { background:#1e293b; color:#cbd5e1; padding:2px 7px; border-radius:6px; font-size:11px; }
            .badge { font-size:11px; font-weight:700; padding:2px 7px; border-radius:6px; }
            .badge.added { background:rgba(34,197,94,.2); color:#4ade80; }
            .badge.removed { background:rgba(239,68,68,.2); color:#f87171; }
            .badge.modified { background:rgba(234,179,8,.2); color:#facc15; }
            .badge.unchanged { background:#1e293b; color:#94a3b8; }
            .badge.risk-suspicious { background:rgba(244,63,94,.25); color:#fb7185; }
            .badge.risk-watch { background:rgba(234,179,8,.2); color:#facc15; }
            .badge.risk-normal { background:rgba(34,197,94,.16); color:#4ade80; }
            tr.susp { background:rgba(244,63,94,.09); }
            tr.add { background:rgba(34,197,94,.06); }
            tr.mod { background:rgba(234,179,8,.07); }
          </style>
        </head>
        <body>
          <div class="wrap">
            <header>
              <h1>StartupMap Visual Report</h1>
              <div class="muted"><strong>Machine:</strong> {{E(report.MachineName)}} · <strong>Scanned:</strong> {{E(report.CurrentCapturedAtUtc.ToString("u"))}} · <strong>Baseline:</strong> {{E(report.PreviousCapturedAtUtc?.ToString("u") ?? "None")}}</div>
              <div class="cards">
                <div class="tile"><span>Run Keys</span><strong style="color:#38bdf8">{{s.RunKeyCount}}</strong></div>
                <div class="tile"><span>Startup Folders</span><strong style="color:#a78bfa">{{s.StartupFolderCount}}</strong></div>
                <div class="tile"><span>Scheduled Tasks</span><strong style="color:#f59e0b">{{s.ScheduledTaskCount}}</strong></div>
                <div class="tile"><span>Win Services</span><strong style="color:#22c55e">{{s.WindowsServiceCount}}</strong></div>
                <div class="tile"><span>Added / Mod / Rem</span><strong>+{{s.AddedCount}} / ~{{s.ModifiedCount}} / -{{s.RemovedCount}}</strong></div>
                <div class="tile"><span>Suspicious</span><strong style="color:{{(s.SuspiciousCount > 0 ? "#fb7185" : "#4ade80")}}">{{s.SuspiciousCount}}</strong></div>
              </div>
            </header>

            <section class="card">
              <h2>Changes Since Last Run ({{report.Changes.Count}})</h2>
              {{(report.Changes.Count > 0 ? $"<table><thead><tr><th>Change</th><th>Mechanism</th><th>Name</th><th>Old Command</th><th>New Command</th><th>Note</th></tr></thead><tbody>{diffRows}</tbody></table>" : "<p class='muted'>No changes since previous baseline.</p>")}}
            </section>

            <section class="card">
              <h2>All Active Startup Entries ({{report.CurrentEntries.Count}})</h2>
              <table>
                <thead><tr><th>Mechanism</th><th>Scope</th><th>Name</th><th>Command</th><th>Location</th><th>Diff</th><th>Risk</th></tr></thead>
                <tbody>{{rows}}</tbody>
              </table>
            </section>
          </div>
        </body>
        </html>
        """;
    }

    public static string WriteToFile(StartupDiffReport report, string filePath)
    {
        var abs = Path.GetFullPath(filePath);
        var dir = Path.GetDirectoryName(abs);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        File.WriteAllText(abs, Render(report));
        return abs;
    }
}
