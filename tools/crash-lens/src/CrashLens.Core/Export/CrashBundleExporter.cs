using System.IO.Compression;
using System.Net;
using System.Text;
using System.Text.Json;
using CrashLens.Core.Models;

namespace CrashLens.Core.Export;

public static class CrashBundleExporter
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true,
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase
    };

    public static string SerializeJson(CrashReport report) =>
        JsonSerializer.Serialize(report, JsonOptions);

    public static string WriteJson(CrashReport report, string filePath)
    {
        var abs = Path.GetFullPath(filePath);
        EnsureDir(abs);
        File.WriteAllText(abs, SerializeJson(report), Encoding.UTF8);
        return abs;
    }

    public static string RenderMarkdown(CrashReport report)
    {
        var sb = new StringBuilder();
        sb.AppendLine($"# CrashLens Report — `{report.ApplicationName}`");
        sb.AppendLine();
        sb.AppendLine($"- **Report ID:** `{report.ReportId}`");
        sb.AppendLine($"- **Fingerprint:** `{report.Fingerprint}`");
        sb.AppendLine($"- **Trigger:** `{report.TriggerMode}`" + (report.ExitCode is not null ? $" (Exit code `{report.ExitCode}`)" : ""));
        sb.AppendLine($"- **Captured (UTC):** `{report.CapturedAtUtc:u}`");
        sb.AppendLine($"- **Secrets Redacted:** `{report.SecretsRedactedCount}`");
        sb.AppendLine();

        if (report.Exception is not null)
        {
            sb.AppendLine("## Exception Chain");
            AppendExceptionMarkdown(sb, report.Exception, 0);
            sb.AppendLine();
        }

        if (report.DiagnosticHints.Count > 0)
        {
            sb.AppendLine("## Diagnostic Hints");
            foreach (var h in report.DiagnosticHints)
            {
                sb.AppendLine($"- {h}");
            }
            sb.AppendLine();
        }

        var sys = report.System;
        sb.AppendLine("## System Diagnostics");
        sb.AppendLine($"| Metric | Value |");
        sb.AppendLine($"| :--- | :--- |");
        sb.AppendLine($"| OS | `{sys.OsDescription}` ({sys.OsArchitecture}) |");
        sb.AppendLine($"| Runtime | `{sys.DotNetRuntime}` ({sys.ProcessArchitecture}) |");
        sb.AppendLine($"| CPU Cores | `{sys.ProcessorCount}` |");
        sb.AppendLine($"| Working Set | `{FormatBytes(sys.WorkingSetBytes)}` |");
        sb.AppendLine($"| GC Heap / Collections | `{FormatBytes(sys.GcTotalMemoryBytes)}` (Gen0={sys.GcGen0Collections}, Gen1={sys.GcGen1Collections}, Gen2={sys.GcGen2Collections}) |");
        sb.AppendLine($"| Threads | `{sys.ThreadCount}` |");
        sb.AppendLine();

        if (report.CapturedStdErrTail.Count > 0)
        {
            sb.AppendLine("## Captured stderr (tail)");
            sb.AppendLine("```text");
            foreach (var line in report.CapturedStdErrTail.TakeLast(30)) sb.AppendLine(line);
            sb.AppendLine("```");
            sb.AppendLine();
        }

        if (report.EventLogs.Count > 0)
        {
            sb.AppendLine($"## OS Event Logs ({report.EventLogs.Count})");
            foreach (var ev in report.EventLogs.Take(10))
            {
                sb.AppendLine($"- **[{ev.Source} / {ev.Level}]** `{ev.Message.Replace('\n', ' ')}`");
            }
            sb.AppendLine();
        }

        return sb.ToString();
    }

    public static string WriteMarkdown(CrashReport report, string filePath)
    {
        var abs = Path.GetFullPath(filePath);
        EnsureDir(abs);
        File.WriteAllText(abs, RenderMarkdown(report), Encoding.UTF8);
        return abs;
    }

    public static string RenderHtml(CrashReport report)
    {
        static string E(string? s) => WebUtility.HtmlEncode(s ?? string.Empty);

        var exHtml = new StringBuilder();
        if (report.Exception is not null)
        {
            RenderExceptionHtml(exHtml, report.Exception, 0);
        }
        else
        {
            exHtml.AppendLine("<p class='muted'>No structured exception parsed (check stderr / event logs below).</p>");
        }

        var hintsHtml = report.DiagnosticHints.Count > 0
            ? "<ul class='hints'>" + string.Join("", report.DiagnosticHints.Select(h => $"<li>{E(h)}</li>")) + "</ul>"
            : "<p class='muted'>No specific automated hints triggered.</p>";

        var eventsHtml = report.EventLogs.Count > 0
            ? "<table><thead><tr><th>Source</th><th>Level</th><th>Message</th></tr></thead><tbody>" +
              string.Join("", report.EventLogs.Select(ev =>
                  $"<tr><td>{E(ev.Source)}</td><td><span class='badge warn'>{E(ev.Level)}</span></td><td class='mono small'>{E(ev.Message)}</td></tr>")) +
              "</tbody></table>"
            : "<p class='muted'>No recent OS error/warning events captured.</p>";

        var logsHtml = new StringBuilder();
        foreach (var log in report.ApplicationLogs)
        {
            logsHtml.AppendLine($"<details open><summary>{E(log.FileName)} ({log.LinesCaptured} lines)</summary><pre>{E(string.Join("\n", log.Lines))}</pre></details>");
        }
        if (report.CapturedStdErrTail.Count > 0)
        {
            logsHtml.AppendLine($"<details open><summary>stderr tail ({report.CapturedStdErrTail.Count} lines)</summary><pre>{E(string.Join("\n", report.CapturedStdErrTail))}</pre></details>");
        }

        var sys = report.System;
        return $$"""
        <!doctype html>
        <html lang="en">
        <head>
          <meta charset="utf-8" />
          <meta name="viewport" content="width=device-width,initial-scale=1" />
          <title>CrashLens Report — {{E(report.ApplicationName)}} ({{E(report.Fingerprint)}})</title>
          <style>
            :root { --bg:#0b1020; --panel:#121933; --border:#232d52; --text:#e6ecff; --muted:#95a3c7; }
            * { box-sizing:border-box; }
            body { margin:0; padding:26px; font-family:Inter,system-ui,-apple-system,sans-serif; background:var(--bg); color:var(--text); line-height:1.5; }
            .wrap { max-width:1120px; margin:0 auto; }
            header, .card { background:var(--panel); border:1px solid var(--border); border-radius:14px; padding:20px; margin-bottom:18px; }
            h1 { margin:0 0 6px; font-size:24px; }
            h2 { margin:0 0 12px; font-size:18px; }
            .muted { color:var(--muted); font-size:13px; }
            .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(175px,1fr)); gap:10px; margin-top:14px; }
            .stat { background:#0d1429; border:1px solid var(--border); border-radius:10px; padding:10px 12px; }
            .stat span { display:block; font-size:11px; color:var(--muted); text-transform:uppercase; }
            .stat strong { font-size:15px; }
            .ex-box { background:#1c1224; border:1px solid #5b2142; border-radius:10px; padding:14px; margin-bottom:12px; }
            .ex-type { color:#fb7185; font-weight:700; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }
            .ex-msg { margin:4px 0 10px; font-size:15px; }
            .frames { list-style:none; padding:0; margin:0; font-family:ui-monospace,SFMono-Regular,Menlo,monospace; font-size:12px; }
            .frames li { padding:3px 6px; border-radius:4px; }
            .frames li.user { background:rgba(56,189,248,.14); color:#7dd3fc; font-weight:600; }
            .frames li.sys { color:var(--muted); }
            .hints { margin:0 0 0 18px; color:#fde68a; }
            .hints li { margin-bottom:6px; }
            .badge { font-size:11px; font-weight:700; padding:2px 8px; border-radius:6px; }
            .badge.warn { background:rgba(234,179,8,.2); color:#facc15; }
            pre { background:#0d1429; border:1px solid var(--border); border-radius:8px; padding:12px; overflow:auto; max-height:320px; font-size:12px; }
            table { width:100%; border-collapse:collapse; font-size:13px; }
            th, td { text-align:left; padding:8px; border-bottom:1px solid var(--border); }
            th { color:var(--muted); }
            .mono { font-family:ui-monospace,SFMono-Regular,Menlo,monospace; }
            .small { font-size:12px; word-break:break-all; }
            footer { text-align:center; color:var(--muted); font-size:12px; margin-top:20px; }
          </style>
        </head>
        <body>
          <div class="wrap">
            <header>
              <h1>CrashLens Diagnostic Report</h1>
              <div class="muted"><strong>App:</strong> {{E(report.ApplicationName)}} · <strong>Fingerprint:</strong> <span class="mono">{{E(report.Fingerprint)}}</span> · <strong>Report ID:</strong> <span class="mono">{{E(report.ReportId)}}</span></div>
              <div class="muted"><strong>Trigger:</strong> {{E(report.TriggerMode)}}{{(report.ExitCode is not null ? $" (Exit {report.ExitCode})" : "")}} · <strong>Captured:</strong> {{E(report.CapturedAtUtc.ToString("u"))}} · <strong>Secrets Redacted:</strong> {{report.SecretsRedactedCount}}</div>
              <div class="grid">
                <div class="stat"><span>OS</span><strong>{{E(sys.OsDescription)}}</strong></div>
                <div class="stat"><span>Runtime</span><strong>{{E(sys.DotNetRuntime)}}</strong></div>
                <div class="stat"><span>CPU / Arch</span><strong>{{sys.ProcessorCount}} cores ({{E(sys.ProcessArchitecture)}})</strong></div>
                <div class="stat"><span>Working Set</span><strong>{{FormatBytes(sys.WorkingSetBytes)}}</strong></div>
                <div class="stat"><span>GC Heap</span><strong>{{FormatBytes(sys.GcTotalMemoryBytes)}}</strong></div>
                <div class="stat"><span>Threads</span><strong>{{sys.ThreadCount}}</strong></div>
              </div>
            </header>

            <section class="card">
              <h2>Exception &amp; Call Stack</h2>
              {{exHtml}}
            </section>

            <section class="card">
              <h2>Diagnostic Hints</h2>
              {{hintsHtml}}
            </section>

            <section class="card">
              <h2>Captured Logs</h2>
              {{(logsHtml.Length > 0 ? logsHtml.ToString() : "<p class='muted'>No application logs or stderr captured.</p>")}}
            </section>

            <section class="card">
              <h2>OS Event Logs</h2>
              {{eventsHtml}}
            </section>

            <footer>Generated by {{E(report.Tool)}} v{{E(report.Version)}} · ToolForge Open Source</footer>
          </div>
        </body>
        </html>
        """;
    }

    public static string WriteHtml(CrashReport report, string filePath)
    {
        var abs = Path.GetFullPath(filePath);
        EnsureDir(abs);
        File.WriteAllText(abs, RenderHtml(report), Encoding.UTF8);
        return abs;
    }

    public static string ExportZipBundle(CrashReport report, string zipFilePath)
    {
        var abs = Path.GetFullPath(zipFilePath);
        EnsureDir(abs);
        if (File.Exists(abs)) File.Delete(abs);

        using var archive = ZipFile.Open(abs, ZipArchiveMode.Create);
        WriteZipTextEntry(archive, "crash-report.json", SerializeJson(report));
        WriteZipTextEntry(archive, "crash-report.html", RenderHtml(report));
        WriteZipTextEntry(archive, "summary.md", RenderMarkdown(report));

        if (report.EventLogs.Count > 0)
        {
            var evText = string.Join("\n\n", report.EventLogs.Select(e => $"[{e.Source} | {e.Level}]\n{e.Message}"));
            WriteZipTextEntry(archive, "events.txt", evText);
        }

        if (report.CapturedStdErrTail.Count > 0)
        {
            WriteZipTextEntry(archive, "logs/stderr.log", string.Join("\n", report.CapturedStdErrTail));
        }

        if (report.CapturedStdOutTail.Count > 0)
        {
            WriteZipTextEntry(archive, "logs/stdout.log", string.Join("\n", report.CapturedStdOutTail));
        }

        foreach (var log in report.ApplicationLogs)
        {
            WriteZipTextEntry(archive, $"logs/{log.FileName}", string.Join("\n", log.Lines));
        }

        return abs;
    }

    public static string FormatConsole(CrashReport report, bool useColor = true)
    {
        string C(string code) => useColor ? code : string.Empty;
        var r = C("\x1b[0m");
        var b = C("\x1b[1m");
        var d = C("\x1b[2m");
        var red = C("\x1b[31m");
        var grn = C("\x1b[32m");
        var yel = C("\x1b[33m");
        var cyn = C("\x1b[36m");

        var sb = new StringBuilder();
        sb.AppendLine();
        sb.AppendLine($"{cyn}{b}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{r}");
        sb.AppendLine($"{b}  CrashLens {d}v{report.Version} ({report.TriggerMode}){r}");
        sb.AppendLine($"{cyn}{b}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{r}");
        sb.AppendLine($"  App         : {b}{report.ApplicationName}{r}" + (report.ExitCode is not null ? $"  {red}(Exit {report.ExitCode}){r}" : ""));
        sb.AppendLine($"  Report ID   : {report.ReportId}   Fingerprint: {cyn}{b}{report.Fingerprint}{r}");
        sb.AppendLine($"  System      : {report.System.OsDescription} | {report.System.DotNetRuntime} | {report.System.ProcessorCount} cores | RAM {FormatBytes(report.System.WorkingSetBytes)}");
        sb.AppendLine($"  Privacy     : {grn}{report.SecretsRedactedCount} secret(s) automatically redacted{r}");
        sb.AppendLine();

        if (report.Exception is not null)
        {
            sb.AppendLine($"  {red}{b}Exception Chain:{r}");
            AppendExceptionConsole(sb, report.Exception, 0, red, cyn, d, r);
            sb.AppendLine();
        }

        if (report.DiagnosticHints.Count > 0)
        {
            sb.AppendLine($"  {yel}{b}Diagnostic Hints:{r}");
            foreach (var h in report.DiagnosticHints)
            {
                sb.AppendLine($"    • {h}");
            }
            sb.AppendLine();
        }

        sb.AppendLine($"  {d}OS Event Logs: {report.EventLogs.Count} | App Logs: {report.ApplicationLogs.Count} | stderr lines: {report.CapturedStdErrTail.Count}{r}");
        sb.AppendLine($"{cyn}{b}━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━{r}");
        return sb.ToString();
    }

    private static void AppendExceptionConsole(StringBuilder sb, ExceptionDetail ex, int depth, string red, string cyn, string dim, string reset)
    {
        var pad = new string(' ', 4 + depth * 2);
        sb.AppendLine($"{pad}{red}{ex.TypeName}{reset}: {ex.Message}" + (ex.HResultHex is not null ? $" {dim}({ex.HResultHex}){reset}" : ""));
        foreach (var f in ex.Frames.Take(8))
        {
            var loc = f.FileName is not null ? $" {dim}in {f.FileName}:{f.LineNumber}{reset}" : string.Empty;
            var color = f.IsUserCode ? cyn : dim;
            sb.AppendLine($"{pad}  {color}at {f.Method}{reset}{loc}");
        }
        foreach (var inner in ex.InnerExceptions)
        {
            AppendExceptionConsole(sb, inner, depth + 1, red, cyn, dim, reset);
        }
    }

    private static void AppendExceptionMarkdown(StringBuilder sb, ExceptionDetail ex, int depth)
    {
        var prefix = depth == 0 ? "###" : "####";
        sb.AppendLine($"{prefix} `{ex.TypeName}`{(ex.HResultHex is not null ? $" (`{ex.HResultHex}`)" : "")}");
        sb.AppendLine($"> {ex.Message}");
        if (ex.Frames.Count > 0)
        {
            sb.AppendLine("```text");
            foreach (var f in ex.Frames) sb.AppendLine(f.RawLine);
            sb.AppendLine("```");
        }
        foreach (var inner in ex.InnerExceptions) AppendExceptionMarkdown(sb, inner, depth + 1);
    }

    private static void RenderExceptionHtml(StringBuilder sb, ExceptionDetail ex, int depth)
    {
        static string E(string? s) => WebUtility.HtmlEncode(s ?? string.Empty);
        sb.AppendLine($"<div class='ex-box' style='margin-left:{depth * 18}px'>");
        sb.AppendLine($"<div class='ex-type'>{E(ex.TypeName)}{(ex.HResultHex is not null ? $" ({E(ex.HResultHex)})" : "")}</div>");
        sb.AppendLine($"<div class='ex-msg'>{E(ex.Message)}</div>");
        if (ex.Frames.Count > 0)
        {
            sb.AppendLine("<ul class='frames'>");
            foreach (var f in ex.Frames)
            {
                var cls = f.IsUserCode ? "user" : "sys";
                sb.AppendLine($"<li class='{cls}'>{E(f.RawLine)}</li>");
            }
            sb.AppendLine("</ul>");
        }
        sb.AppendLine("</div>");
        foreach (var inner in ex.InnerExceptions) RenderExceptionHtml(sb, inner, depth + 1);
    }

    private static void WriteZipTextEntry(ZipArchive archive, string entryName, string content)
    {
        var entry = archive.CreateEntry(entryName, CompressionLevel.Optimal);
        using var writer = new StreamWriter(entry.Open(), Encoding.UTF8);
        writer.Write(content);
    }

    private static void EnsureDir(string absPath)
    {
        var dir = Path.GetDirectoryName(absPath);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
    }

    private static string FormatBytes(long bytes)
    {
        if (bytes >= 1024L * 1024 * 1024) return $"{bytes / (1024.0 * 1024 * 1024):F2} GB";
        if (bytes >= 1024L * 1024) return $"{bytes / (1024.0 * 1024):F1} MB";
        if (bytes >= 1024L) return $"{bytes / 1024.0:F1} KB";
        return $"{bytes} B";
    }
}
