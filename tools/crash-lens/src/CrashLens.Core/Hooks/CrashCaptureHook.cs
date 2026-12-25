using CrashLens.Core.Analysis;
using CrashLens.Core.Collectors;
using CrashLens.Core.Export;
using CrashLens.Core.Models;

namespace CrashLens.Core.Hooks;

public sealed record CrashHookOptions(
    string ApplicationName,
    string OutputDirectory,
    IReadOnlyList<string>? LogFiles = null,
    bool CollectOsEvents = true,
    bool CreateZipBundle = true
);

/// <summary>
/// One-line global crash hook for any .NET application.
/// Captures AppDomain.UnhandledException and TaskScheduler.UnobservedTaskException
/// and writes a complete diagnostic report + optional .zip bundle automatically.
/// </summary>
public static class CrashCaptureHook
{
    public const string ToolName = "@toolforge/crash-lens";
    public const string ToolVersion = "1.0.0";

    private static CrashHookOptions? _options;
    private static bool _installed;

    public static void Install(CrashHookOptions options)
    {
        _options = options;
        if (_installed) return;
        _installed = true;

        AppDomain.CurrentDomain.UnhandledException += (_, e) =>
        {
            if (e.ExceptionObject is Exception ex)
            {
                CaptureAndPersist(ex, "unhandled-hook");
            }
        };

        TaskScheduler.UnobservedTaskException += (_, e) =>
        {
            CaptureAndPersist(e.Exception, "unobserved-task");
        };
    }

    public static CrashReport BuildReport(
        Exception? exception,
        string applicationName,
        string triggerMode,
        int? exitCode = null,
        IEnumerable<string>? logFiles = null,
        bool collectOsEvents = true,
        IEnumerable<string>? stdOutTail = null,
        IEnumerable<string>? stdErrTail = null,
        string? rawCrashText = null)
    {
        int totalRedactions = 0;
        ExceptionDetail? exDetail = null;

        if (exception is not null)
        {
            var (detail, r) = ExceptionAnalyzer.FromException(exception);
            exDetail = detail;
            totalRedactions += r;
        }
        else if (!string.IsNullOrWhiteSpace(rawCrashText))
        {
            var (detail, r) = ExceptionAnalyzer.TryParseFromText(rawCrashText);
            exDetail = detail;
            totalRedactions += r;
        }

        var sys = SystemInfoCollector.Collect();

        var events = new List<EventLogEntryRecord>();
        if (collectOsEvents)
        {
            var (ev, r) = EventLogCollector.CollectOsEvents(appFilter: null, maxEvents: 15);
            events = ev;
            totalRedactions += r;
        }

        var appLogs = new List<AppLogExcerpt>();
        if (logFiles is not null)
        {
            var (excerpts, r) = EventLogCollector.CollectAppLogFiles(logFiles, tailLines: 100);
            appLogs = excerpts;
            totalRedactions += r;
        }

        var (cleanOut, rOut) = Security.SecretScrubber.ScrubLines(stdOutTail ?? []);
        var (cleanErr, rErr) = Security.SecretScrubber.ScrubLines(stdErrTail ?? []);
        totalRedactions += rOut + rErr;

        var fingerprint = ExceptionAnalyzer.ComputeFingerprint(exDetail, applicationName);
        var hints = ExceptionAnalyzer.GenerateDiagnosticHints(exDetail, sys);
        var reportId = $"crash-{DateTimeOffset.UtcNow:yyyyMMdd-HHmmss}-{fingerprint[..6]}";

        return new CrashReport(
            Tool: ToolName,
            Version: ToolVersion,
            ReportId: reportId,
            Fingerprint: fingerprint,
            TriggerMode: triggerMode,
            ApplicationName: applicationName,
            ExitCode: exitCode,
            CapturedAtUtc: DateTimeOffset.UtcNow,
            Exception: exDetail,
            DiagnosticHints: hints,
            System: sys,
            EventLogs: events,
            ApplicationLogs: appLogs,
            CapturedStdOutTail: cleanOut,
            CapturedStdErrTail: cleanErr,
            SecretsRedactedCount: totalRedactions
        );
    }

    public static string? CaptureAndPersist(Exception ex, string triggerMode = "unhandled-hook")
    {
        var opts = _options;
        if (opts is null) return null;

        try
        {
            var report = BuildReport(
                exception: ex,
                applicationName: opts.ApplicationName,
                triggerMode: triggerMode,
                logFiles: opts.LogFiles,
                collectOsEvents: opts.CollectOsEvents);

            Directory.CreateDirectory(opts.OutputDirectory);
            if (opts.CreateZipBundle)
            {
                var zipPath = Path.Combine(opts.OutputDirectory, $"{report.ReportId}.zip");
                return CrashBundleExporter.ExportZipBundle(report, zipPath);
            }

            var jsonPath = Path.Combine(opts.OutputDirectory, $"{report.ReportId}.json");
            return CrashBundleExporter.WriteJson(report, jsonPath);
        }
        catch
        {
            return null;
        }
    }
}
