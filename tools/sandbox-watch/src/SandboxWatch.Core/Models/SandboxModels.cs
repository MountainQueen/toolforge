namespace SandboxWatch.Core.Models;

public enum TelemetryEventKind
{
    ProcessStart,
    ProcessExit,
    FileCreated,
    FileModified,
    FileDeleted,
    FileRenamed,
    NetworkConnection,
    RegistryWrite,
    EtwProviderEvent
}

public sealed record TelemetryEvent(
    DateTimeOffset TimestampUtc,
    TelemetryEventKind Kind,
    string Source,
    string Target,
    string Detail,
    int? ProcessId = null
);

public sealed record BehavioralAlert(
    string RuleId,
    string Severity, // critical | high | medium | low
    string Title,
    string Detail,
    int RiskScoreDelta
);

public sealed record SandboxReport(
    string Tool,
    string Version,
    string Mode, // live-watch | demo
    string TargetCommand,
    string WatchedDirectory,
    bool EtwKernelEnabled,
    DateTimeOffset StartedAtUtc,
    long DurationMs,
    int? ExitCode,
    int RiskScore, // 0..100
    string Verdict, // CLEAN | SUSPICIOUS | HIGH_RISK
    IReadOnlyList<TelemetryEvent> Timeline,
    IReadOnlyList<BehavioralAlert> Alerts
);
