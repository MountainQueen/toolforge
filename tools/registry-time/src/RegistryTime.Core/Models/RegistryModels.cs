namespace RegistryTime.Core.Models;

public enum RegistryValueKindDto
{
    String,
    ExpandString,
    Binary,
    DWord,
    MultiString,
    QWord,
    None,
    Unknown
}

public enum ChangeKind
{
    Added,
    Removed,
    Modified
}

public enum DiffTargetKind
{
    Key,
    Value
}

public sealed record RegistryValueRecord(
    string Name,
    RegistryValueKindDto Kind,
    string FormattedValue,
    string? RawBase64 = null
);

public sealed record RegistryKeySnapshot(
    string FullPath,
    IReadOnlyDictionary<string, RegistryValueRecord> Values
);

public sealed record RegistrySnapshot(
    string Tool,
    string Version,
    string Label,
    DateTimeOffset CapturedAtUtc,
    string MachineName,
    IReadOnlyList<string> RootPaths,
    int TotalKeys,
    int TotalValues,
    int AccessDeniedCount,
    long CaptureDurationMs,
    IReadOnlyDictionary<string, RegistryKeySnapshot> Keys
);

public sealed record DiffEntry(
    ChangeKind Change,
    DiffTargetKind TargetKind,
    string KeyPath,
    string? ValueName,
    RegistryValueKindDto? OldKind,
    RegistryValueKindDto? NewKind,
    string? OldValue,
    string? NewValue,
    string? OldRawBase64,
    string? NewRawBase64,
    string? RiskTag,
    string? RiskNote
);

public sealed record DiffSummary(
    int AddedKeys,
    int RemovedKeys,
    int AddedValues,
    int RemovedValues,
    int ModifiedValues,
    int PersistenceAlerts,
    int TotalChanges
);

public sealed record RegistryDiffReport(
    string Tool,
    string Version,
    string BeforeLabel,
    string AfterLabel,
    DateTimeOffset BeforeCapturedAtUtc,
    DateTimeOffset AfterCapturedAtUtc,
    DateTimeOffset ComparedAtUtc,
    IReadOnlyList<string> ComparedRoots,
    DiffSummary Summary,
    IReadOnlyList<DiffEntry> Entries
);

public sealed record SnapshotProgress(
    string CurrentPath,
    int KeysScanned,
    int ValuesScanned,
    int AccessDeniedCount
);
