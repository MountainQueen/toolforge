using System.Net;
using System.Text;
using DllDetective.Models;

namespace DllDetective.Reporters;

public static class HtmlReporter
{
    private static string E(string? value) => WebUtility.HtmlEncode(value ?? string.Empty);

    public static string Render(InspectionReport report)
    {
        var s = report.Summary;
        var rows = new StringBuilder();
        foreach (var m in report.FlatModules)
        {
            var statusClass = m.IsMissing
                ? "crit"
                : m.ArchitectureMismatch || m.HijackRiskWarning is not null || m.Signature.Status == SignatureStatus.InvalidSignature
                    ? "warn"
                    : "ok";

            var sigLabel = m.Signature.Status switch
            {
                SignatureStatus.ValidTrusted => $"Trusted ({m.Signature.Subject ?? "WinVerifyTrust"})",
                SignatureStatus.ValidEmbeddedUnverifiedOs => $"Embedded ({m.Signature.Subject ?? "PKCS#7"})",
                SignatureStatus.Unsigned => "Unsigned",
                SignatureStatus.InvalidSignature => "INVALID",
                SignatureStatus.Expired => "Expired",
                SignatureStatus.UntrustedRoot => "Untrusted Root",
                _ => "N/A"
            };

            rows.AppendLine($"""
                <tr class="{statusClass}">
                  <td class="mono"><strong>{E(m.Name)}</strong>{(m.IsDelayLoad ? " <span class='tag'>delay-load</span>" : "")}</td>
                  <td>{E(m.Origin.ToString())}</td>
                  <td>{E(m.Architecture.ToString())}{(m.ArchitectureMismatch ? " <span class='tag crit'>MISMATCH</span>" : "")}</td>
                  <td>{E(sigLabel)}</td>
                  <td class="mono small">{E(m.ResolvedPath ?? "—")}</td>
                  <td class="mono small">{E(m.Sha256?[..16] ?? "—")}</td>
                </tr>
            """);
        }

        var findingsHtml = new StringBuilder();
        if (report.Findings.Count == 0)
        {
            findingsHtml.AppendLine("<p class='muted'>No critical issues or missing dependencies detected.</p>");
        }
        else
        {
            findingsHtml.AppendLine("<ul class='findings'>");
            foreach (var f in report.Findings)
            {
                findingsHtml.AppendLine(
                    $"<li class='finding {E(f.Severity)}'><span class='badge'>{E(f.Severity.ToUpperInvariant())}</span> " +
                    $"<strong>{E(f.ModuleName)}</strong> — {E(f.Message)}</li>");
            }
            findingsHtml.AppendLine("</ul>");
        }

        return $$"""
        <!doctype html>
        <html lang="en">
        <head>
          <meta charset="utf-8" />
          <meta name="viewport" content="width=device-width,initial-scale=1" />
          <title>DLL Detective Report — {{E(report.Root.Name)}}</title>
          <style>
            :root { --bg:#0b1020; --panel:#121933; --border:#232d52; --text:#e6ecff; --muted:#95a3c7; }
            * { box-sizing:border-box; }
            body { margin:0; padding:28px; font-family:Inter,system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }
            .wrap { max-width:1180px; margin:0 auto; }
            header, .card { background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:20px; margin-bottom:18px; }
            h1 { margin:0 0 6px; font-size:24px; }
            h2 { margin:0 0 12px; font-size:18px; }
            .muted { color:var(--muted); font-size:13px; }
            .stats { display:grid; grid-template-columns:repeat(auto-fit,minmax(145px,1fr)); gap:10px; margin-top:14px; }
            .stat { background:#0d1429; border:1px solid var(--border); border-radius:10px; padding:12px; }
            .stat span { display:block; font-size:11px; color:var(--muted); text-transform:uppercase; }
            .stat strong { font-size:20px; }
            .findings { list-style:none; padding:0; margin:0; display:flex; flex-direction:column; gap:8px; }
            .finding { background:#0d1429; border:1px solid var(--border); border-radius:10px; padding:10px 12px; font-size:14px; }
            .badge { font-size:11px; font-weight:700; padding:2px 8px; border-radius:6px; margin-right:6px; }
            .finding.critical .badge { background:rgba(239,68,68,.2); color:#f87171; }
            .finding.warning .badge { background:rgba(234,179,8,.2); color:#facc15; }
            .finding.info .badge { background:rgba(56,189,248,.2); color:#38bdf8; }
            input[type="search"] { width:100%; max-width:360px; padding:8px 12px; border-radius:8px; border:1px solid var(--border); background:#0d1429; color:var(--text); margin-bottom:12px; }
            table { width:100%; border-collapse:collapse; font-size:13px; }
            th, td { text-align:left; padding:8px 10px; border-bottom:1px solid var(--border); }
            th { color:var(--muted); font-weight:600; }
            tr.crit { background:rgba(239,68,68,.09); }
            tr.warn { background:rgba(234,179,8,.08); }
            .mono { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }
            .small { font-size:12px; word-break:break-all; color:var(--muted); }
            .tag { font-size:10px; padding:2px 6px; border-radius:4px; background:#1e293b; color:#cbd5e1; }
            .tag.crit { background:rgba(239,68,68,.25); color:#fca5a5; }
            footer { text-align:center; color:var(--muted); font-size:12px; margin-top:24px; }
          </style>
        </head>
        <body>
          <div class="wrap">
            <header>
              <h1>DLL Detective Report</h1>
              <div class="muted"><strong>Target:</strong> {{E(report.Target)}}</div>
              <div class="muted"><strong>Mode:</strong> {{E(report.Mode)}} · <strong>Arch:</strong> {{E(report.TargetArchitecture.ToString())}} · <strong>Generated:</strong> {{E(report.GeneratedAtUtc.ToString("u"))}}</div>
              <div class="stats">
                <div class="stat"><span>Total Modules</span><strong>{{s.TotalUniqueModules}}</strong></div>
                <div class="stat"><span>Resolved</span><strong>{{s.ResolvedModules}}</strong></div>
                <div class="stat"><span>Missing (Req)</span><strong style="color:{{(s.MissingModules > 0 ? "#f87171" : "#4ade80")}}">{{s.MissingModules}}</strong></div>
                <div class="stat"><span>Signed</span><strong style="color:#4ade80">{{s.SignedModules}}</strong></div>
                <div class="stat"><span>Unsigned</span><strong style="color:{{(s.UnsignedModules > 0 ? "#facc15" : "#95a3c7")}}">{{s.UnsignedModules}}</strong></div>
                <div class="stat"><span>Side-Load Risks</span><strong style="color:{{(s.HijackRiskCount > 0 ? "#facc15" : "#4ade80")}}">{{s.HijackRiskCount}}</strong></div>
              </div>
            </header>

            <section class="card">
              <h2>Findings &amp; Alerts</h2>
              {{findingsHtml}}
            </section>

            <section class="card">
              <h2>Loaded &amp; Imported Modules</h2>
              <input id="filter" type="search" placeholder="Filter by DLL name, origin, signature, path..." oninput="filterRows()" />
              <table id="modules">
                <thead>
                  <tr><th>DLL</th><th>Origin</th><th>Arch</th><th>Digital Signature</th><th>Resolved Path</th><th>SHA-256 (prefix)</th></tr>
                </thead>
                <tbody>
                  {{rows}}
                </tbody>
              </table>
            </section>

            <footer>Generated by {{E(report.Tool)}} v{{E(report.Version)}} · ToolForge Open Source</footer>
          </div>
          <script>
            function filterRows() {
              const q = document.getElementById('filter').value.toLowerCase();
              for (const tr of document.querySelectorAll('#modules tbody tr')) {
                tr.style.display = tr.textContent.toLowerCase().includes(q) ? '' : 'none';
              }
            }
          </script>
        </body>
        </html>
        """;
    }

    public static string WriteToFile(InspectionReport report, string filePath)
    {
        var absPath = Path.GetFullPath(filePath);
        var dir = Path.GetDirectoryName(absPath);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(dir);
        }
        File.WriteAllText(absPath, Render(report));
        return absPath;
    }
}
