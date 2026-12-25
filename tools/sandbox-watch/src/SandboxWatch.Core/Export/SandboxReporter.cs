using System.Net;
using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;
using SandboxWatch.Core.Models;

namespace SandboxWatch.Core.Export;

public static class SandboxReporter
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        Converters = { new JsonStringEnumConverter() }
    };

    public static string FormatConsole(SandboxReport r, bool useColor = true)
    {
        string C(string code) => useColor ? code : string.Empty;
        var rst = C("\x1b[0m"); var b = C("\x1b[1m"); var d = C("\x1b[2m");
        var red = C("\x1b[31m"); var grn = C("\x1b[32m"); var yel = C("\x1b[33m"); var cyn = C("\x1b[36m");
        var vCol = r.Verdict == "HIGH_RISK" ? red : r.Verdict == "SUSPICIOUS" ? yel : grn;

        var sb = new StringBuilder();
        sb.AppendLine();
        sb.AppendLine($"{cyn}{b}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{rst}");
        sb.AppendLine($"{b}  SandboxWatch {d}v{r.Version} ({r.Mode}){rst}");
        sb.AppendLine($"{cyn}{b}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{rst}");
        sb.AppendLine($"  Command  : {b}{r.TargetCommand}{rst}");
        sb.AppendLine($"  Sandbox  : {r.WatchedDirectory}  {d}(ETW Kernel: {(r.EtwKernelEnabled ? "Active" : "User-Mode/Cross-Platform")}){rst}");
        sb.AppendLine($"  Verdict  : {vCol}{b}{r.Verdict} (Risk Score {r.RiskScore}/100){rst}  |  Events: {r.Timeline.Count}  |  Alerts: {r.Alerts.Count}");
        sb.AppendLine();

        sb.AppendLine($"  {b}Activity Timeline:{rst}");
        foreach (var ev in r.Timeline)
        {
            sb.AppendLine($"    {d}{ev.TimestampUtc:HH:mm:ss.fff}{rst}  {cyn}[{ev.Kind}]{rst} {ev.Target} {d}— {ev.Detail}{rst}");
        }

        if (r.Alerts.Count > 0)
        {
            sb.AppendLine();
            sb.AppendLine($"  {b}Behavioral IOC Alerts:{rst}");
            foreach (var a in r.Alerts)
            {
                var sc = a.Severity is "critical" or "high" ? red : yel;
                sb.AppendLine($"    {sc}[{a.Severity.ToUpperInvariant()}]{rst} {b}{a.RuleId}{rst} {a.Title} {d}(+{a.RiskScoreDelta} risk){rst}");
                sb.AppendLine($"      {d}{a.Detail}{rst}");
            }
        }

        sb.AppendLine($"\n{cyn}{b}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{rst}");
        return sb.ToString();
    }

    public static string RenderHtml(SandboxReport r)
    {
        static string E(string? s) => WebUtility.HtmlEncode(s ?? string.Empty);
        var evRows = string.Join("", r.Timeline.Select(ev =>
            $"<tr><td class='mono'>{ev.TimestampUtc:HH:mm:ss.fff}</td><td><span class='tag'>{E(ev.Kind.ToString())}</span></td><td class='mono'>{E(ev.Target)}</td><td class='muted'>{E(ev.Detail)}</td></tr>"));
        var alertRows = string.Join("", r.Alerts.Select(a =>
            $"<tr><td><span class='badge {E(a.Severity)}'>{E(a.Severity.ToUpperInvariant())}</span></td><td class='mono'>{E(a.RuleId)}</td><td><strong>{E(a.Title)}</strong><div class='muted'>{E(a.Detail)}</div></td></tr>"));

        return $$"""
        <!doctype html>
        <html lang="en"><head><meta charset="utf-8" /><title>SandboxWatch Report</title>
        <style>
        :root { --bg:#0b1020; --panel:#121933; --border:#232d52; --text:#e6ecff; --muted:#95a3c7; }
        body { margin:0; padding:26px; font-family:Inter,system-ui,sans-serif; background:var(--bg); color:var(--text); }
        .wrap { max-width:1160px; margin:0 auto; }
        .card { background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:20px; margin-bottom:18px; }
        table { width:100%; border-collapse:collapse; font-size:13px; }
        th, td { text-align:left; padding:8px; border-bottom:1px solid var(--border); }
        th { color:var(--muted); }
        .mono { font-family:ui-monospace,Menlo,monospace; font-size:12px; }
        .muted { color:var(--muted); font-size:12px; }
        .tag { background:#1e293b; padding:2px 6px; border-radius:5px; font-size:11px; }
        .badge { font-size:11px; font-weight:700; padding:2px 7px; border-radius:6px; }
        .badge.critical, .badge.high { background:rgba(239,68,68,.22); color:#f87171; }
        .badge.medium { background:rgba(234,179,8,.22); color:#facc15; }
        </style></head><body><div class="wrap">
        <div class="card"><h1>SandboxWatch Behavioral Report — {{E(r.Verdict)}} ({{r.RiskScore}}/100)</h1>
        <div class="muted">Command: {{E(r.TargetCommand)}} · Sandbox: {{E(r.WatchedDirectory)}} · Events: {{r.Timeline.Count}}</div></div>
        <div class="card"><h2>Behavioral IOC Alerts ({{r.Alerts.Count}})</h2><table><thead><tr><th>Severity</th><th>Rule</th><th>Detail</th></tr></thead><tbody>{{alertRows}}</tbody></table></div>
        <div class="card"><h2>Execution Timeline</h2><table><thead><tr><th>Time</th><th>Type</th><th>Target</th><th>Detail</th></tr></thead><tbody>{{evRows}}</tbody></table></div>
        </div></body></html>
        """;
    }

    public static string WriteJson(SandboxReport r, string path)
    {
        var abs = Path.GetFullPath(path);
        var dir = Path.GetDirectoryName(abs);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        File.WriteAllText(abs, JsonSerializer.Serialize(r, JsonOptions));
        return abs;
    }

    public static string WriteHtml(SandboxReport r, string path)
    {
        var abs = Path.GetFullPath(path);
        var dir = Path.GetDirectoryName(abs);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        File.WriteAllText(abs, RenderHtml(r));
        return abs;
    }
}
