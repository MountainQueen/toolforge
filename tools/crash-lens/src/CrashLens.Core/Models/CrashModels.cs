namespace CrashLens.Core.Models;

public sealed record StackFrameRecord(
    string Method,
    string? FileName,
    int? LineNumber,
    bool IsUserCode,
    string RawLine
);

public sealed record ExceptionDetail(
    string TypeName,
    string Message,
    string? HResultHex,
    string? Source,
    IReadOnlyList<StackFrameRecord> Frames,
    IReadOnlyDictionary<string, string> Data,
    IReadOnlyList<ExceptionDetail> InnerExceptions
);

public sealed record DriveMetrics(
    string Name,
    string DriveType,
    long TotalBytes,
    long FreeBytes,
    double FreePercent
);

public sealed record AssemblyEntry(
    string Name,
    string Version
);

public sealed record SystemDiagnostics(
    string MachineName,
    string OsDescription,
    string OsArchitecture,
    string ProcessArchitecture,
    string DotNetRuntime,
    int ProcessorCount,
    long ProcessId,
    string ProcessName,
    long WorkingSetBytes,
    long PrivateMemoryBytes,
    long GcTotalMemoryBytes,
    int GcGen0Collections,
    int GcGen1Collections,
    int GcGen2Collections,
    int ThreadCount,
    double ProcessUptimeSeconds,
    IReadOnlyList<DriveMetrics> Drives,
    IReadOnlyList<AssemblyEntry> LoadedAssemblies,
    IReadOnlyDictionary<string, string> SafeEnvironment
);

public sealed record EventLogEntryRecord(
    string Source,
    string Level,
    DateTimeOffset? TimestampUtc,
    string Message
);

public sealed record AppLogExcerpt(
    string FileName,
    int LinesCaptured,
    IReadOnlyList<string> Lines
);

public sealed record CrashReport(
    string Tool,
    string Version,
    string ReportId,
    string Fingerprint,
    string TriggerMode, // "unhandled-hook" | "process-watch" | "log-analyze" | "manual-collect" | "demo"
    string ApplicationName,
    int? ExitCode,
    DateTimeOffset CapturedAtUtc,
    ExceptionDetail? Exception,
    IReadOnlyList<string> DiagnosticHints,
    SystemDiagnostics System,
    IReadOnlyList<EventLogEntryRecord> EventLogs,
    IReadOnlyList<AppLogExcerpt> ApplicationLogs,
    IReadOnlyList<string> CapturedStdOutTail,
    IReadOnlyList<string> CapturedStdErrTail,
    int SecretsRedactedCount
);
