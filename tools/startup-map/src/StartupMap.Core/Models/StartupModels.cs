namespace StartupMap.Core.Models;

public enum StartupMechanism
{
    RegistryRun,
    RegistryRunOnce,
    StartupFolder,
    ScheduledTask,
    WindowsService
}

public enum StartupScope
{
    CurrentUser,
    LocalMachine
}

public enum RiskLevel
{
    Normal,
    Watch,
    Suspicious
}

public enum StartupChangeKind
{
    Unchanged,
    Added,
    Removed,
    Modified
}

public sealed record StartupEntry(
    string Id,
    StartupMechanism Mechanism,
    StartupScope Scope,
    string Name,
    string Command,
    string Location,
    bool Enabled,
    string Detail,
    RiskLevel Risk,
    string? RiskReason
);

public sealed record StartupSnapshot(
    string Tool,
    string Version,
    string Label,
    DateTimeOffset CapturedAtUtc,
    string MachineName,
    IReadOnlyList<StartupEntry> Entries
);

public sealed record StartupDiffEntry(
    StartupChangeKind Change,
    string Id,
    StartupMechanism Mechanism,
    StartupScope Scope,
    string Name,
    string Location,
    string? OldCommand,
    string? NewCommand,
    bool? OldEnabled,
    bool? NewEnabled,
    RiskLevel Risk,
    string? RiskReason
);

public sealed record StartupDiffSummary(
    int TotalCurrent,
    int RunKeyCount,
    int StartupFolderCount,
    int ScheduledTaskCount,
    int WindowsServiceCount,
    int AddedCount,
    int RemovedCount,
    int ModifiedCount,
    int SuspiciousCount
);

public sealed record StartupDiffReport(
    string Tool,
    string Version,
    DateTimeOffset ComparedAtUtc,
    DateTimeOffset? PreviousCapturedAtUtc,
    DateTimeOffset CurrentCapturedAtUtc,
    string MachineName,
    StartupDiffSummary Summary,
    IReadOnlyList<StartupEntry> CurrentEntries,
    IReadOnlyList<StartupDiffEntry> Changes
);
