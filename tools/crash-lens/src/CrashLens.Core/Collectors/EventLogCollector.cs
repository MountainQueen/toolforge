using System.Diagnostics;
using CrashLens.Core.Models;
using CrashLens.Core.Security;

namespace CrashLens.Core.Collectors;

/// <summary>
/// Collects recent OS event logs (Windows Application Event Log via wevtutil, Linux systemd journalctl)
/// and tails specified application log files with automatic secret redaction.
/// </summary>
public static class EventLogCollector
{
    public static (List<EventLogEntryRecord> Events, int Redactions) CollectOsEvents(
        string? appFilter = null,
        int maxEvents = 20)
    {
        var events = new List<EventLogEntryRecord>();
        int redactions = 0;

        if (OperatingSystem.IsWindows())
        {
            var raw = TryRunCommand(
                "wevtutil",
                $"qe Application /c:{maxEvents} /rd:true /f:text /q:\"*[System[(Level=1 or Level=2 or Level=3)]]\"",
                timeoutMs: 4000);
            ParseTextEvents("Windows-Application", raw, appFilter, events, ref redactions, maxEvents);
        }
        else if (OperatingSystem.IsLinux())
        {
            var raw = TryRunCommand(
                "journalctl",
                $"--no-pager -p err..warning -n {maxEvents} --output=short-iso",
                timeoutMs: 3000);
            ParseLineEvents("systemd-journal", raw, appFilter, events, ref redactions, maxEvents);
        }

        return (events, redactions);
    }

    public static (List<AppLogExcerpt> Excerpts, int Redactions) CollectAppLogFiles(
        IEnumerable<string> logPaths,
        int tailLines = 100)
    {
        var excerpts = new List<AppLogExcerpt>();
        int totalRedactions = 0;

        foreach (var path in logPaths)
        {
            if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) continue;
            try
            {
                var allLines = File.ReadLines(path).TakeLast(tailLines).ToList();
                var (scrubbed, r) = SecretScrubber.ScrubLines(allLines);
                totalRedactions += r;
                excerpts.Add(new AppLogExcerpt(Path.GetFileName(path), scrubbed.Count, scrubbed));
            }
            catch
            {
                // Skip locked or unreadable log files gracefully
            }
        }

        return (excerpts, totalRedactions);
    }

    private static string? TryRunCommand(string fileName, string arguments, int timeoutMs)
    {
        try
        {
            using var proc = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = fileName,
                    Arguments = arguments,
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                }
            };

            if (!proc.Start()) return null;
            var output = proc.StandardOutput.ReadToEnd();
            if (!proc.WaitForExit(timeoutMs))
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                return null;
            }
            return proc.ExitCode == 0 ? output : null;
        }
        catch
        {
            return null;
        }
    }

    private static void ParseTextEvents(
        string source,
        string? raw,
        string? appFilter,
        List<EventLogEntryRecord> events,
        ref int redactions,
        int maxEvents)
    {
        if (string.IsNullOrWhiteSpace(raw)) return;
        var blocks = raw.Split("Event[", StringSplitOptions.RemoveEmptyEntries);
        foreach (var block in blocks)
        {
            if (events.Count >= maxEvents) break;
            var cleaned = block.Trim();
            if (!string.IsNullOrEmpty(appFilter) &&
                !cleaned.Contains(appFilter, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            var (scrubbed, r) = SecretScrubber.Scrub(cleaned);
            redactions += r;
            var level = scrubbed.Contains("Level: Error", StringComparison.OrdinalIgnoreCase) ? "Error" : "Warning";
            events.Add(new EventLogEntryRecord(source, level, null, scrubbed.Length > 600 ? scrubbed[..600] + "…" : scrubbed));
        }
    }

    private static void ParseLineEvents(
        string source,
        string? raw,
        string? appFilter,
        List<EventLogEntryRecord> events,
        ref int redactions,
        int maxEvents)
    {
        if (string.IsNullOrWhiteSpace(raw)) return;
        foreach (var line in raw.Split('\n', StringSplitOptions.RemoveEmptyEntries))
        {
            if (events.Count >= maxEvents) break;
            var trimmed = line.Trim();
            if (trimmed.StartsWith("--", StringComparison.Ordinal)) continue;
            if (!string.IsNullOrEmpty(appFilter) &&
                !trimmed.Contains(appFilter, StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }
            var (scrubbed, r) = SecretScrubber.Scrub(trimmed);
            redactions += r;
            events.Add(new EventLogEntryRecord(source, "Error/Warn", null, scrubbed));
        }
    }
}
