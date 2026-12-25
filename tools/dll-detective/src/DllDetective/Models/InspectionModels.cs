namespace DllDetective.Models;

public enum PeArchitecture
{
    Unknown,
    X86,
    X64,
    Arm,
    Arm64,
    Itanium
}

public enum DllOrigin
{
    TargetBinary,
    AppDirectory,
    System32,
    SysWow64,
    WindowsDirectory,
    PathEnvironment,
    CustomSearchDir,
    ApiSetVirtual,
    LoadedInMemory,
    Missing
}

public enum SignatureStatus
{
    ValidTrusted,
    ValidEmbeddedUnverifiedOs,
    Unsigned,
    InvalidSignature,
    Expired,
    UntrustedRoot,
    NotApplicable
}

public sealed record ImportEntry(
    string DllName,
    bool IsDelayLoad,
    int FunctionCount
);

public sealed record PeMetadata(
    string FilePath,
    string FileName,
    PeArchitecture Architecture,
    bool IsDll,
    long FileSizeBytes,
    string Sha256,
    IReadOnlyList<ImportEntry> Imports,
    bool HasEmbeddedSecurityDirectory,
    byte[]? RawAuthenticodeBlob
);

public sealed record SignatureInfo(
    SignatureStatus Status,
    string Summary,
    string? Subject,
    string? Issuer,
    string? Thumbprint,
    DateTimeOffset? NotBefore,
    DateTimeOffset? NotAfter,
    bool VerifiedWithWinApi,
    uint? WinVerifyTrustCode
);

public sealed record DependencyNode(
    string Name,
    string? ResolvedPath,
    DllOrigin Origin,
    bool IsDelayLoad,
    bool IsMissing,
    PeArchitecture Architecture,
    long? FileSizeBytes,
    string? Sha256,
    SignatureInfo Signature,
    int Depth,
    bool IsCycleReference,
    bool ArchitectureMismatch,
    string? HijackRiskWarning,
    IReadOnlyList<DependencyNode> Children
);

public sealed record RiskFinding(
    string Severity, // "critical" | "warning" | "info"
    string Code,
    string ModuleName,
    string Message
);

public sealed record InspectionSummary(
    int TotalUniqueModules,
    int ResolvedModules,
    int MissingModules,
    int DelayLoadMissingModules,
    int VirtualApiSets,
    int SignedModules,
    int UnsignedModules,
    int ArchitectureMismatches,
    int HijackRiskCount
);

public sealed record InspectionReport(
    string Tool,
    string Version,
    string Mode, // "static-pe" | "live-process" | "demo"
    string Target,
    int? ProcessId,
    string HostPlatform,
    DateTimeOffset GeneratedAtUtc,
    long DurationMs,
    PeArchitecture TargetArchitecture,
    DependencyNode Root,
    IReadOnlyList<DependencyNode> FlatModules,
    IReadOnlyList<RiskFinding> Findings,
    InspectionSummary Summary
);
