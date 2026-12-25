using System.Diagnostics;
using System.Runtime.InteropServices;
using DllDetective.Models;

namespace DllDetective.Analysis;

public sealed record AnalysisOptions(
    int MaxDepth = 6,
    IReadOnlyList<string>? CustomSearchDirs = null,
    string? System32Override = null,
    string? SysWow64Override = null,
    string? WindowsDirOverride = null
);

public static class DependencyAnalyzer
{
    public const string ToolName = "@toolforge/dll-detective";
    public const string ToolVersion = "1.0.0";

    public static InspectionReport AnalyzePeFile(
        string filePath,
        AnalysisOptions? options = null,
        string mode = "static-pe")
    {
        var sw = Stopwatch.StartNew();
        options ??= new AnalysisOptions();

        var fullPath = Path.GetFullPath(filePath);
        if (!File.Exists(fullPath))
        {
            throw new FileNotFoundException($"Target PE file not found: {fullPath}", fullPath);
        }

        var rootPe = PeInspector.TryInspect(fullPath)
            ?? throw new InvalidDataException($"File is not a valid Windows PE32/PE32+ binary: {fullPath}");

        var appDir = Path.GetDirectoryName(fullPath) ?? Environment.CurrentDirectory;
        var resolver = new DllResolver(
            appDir,
            options.CustomSearchDirs,
            options.System32Override,
            options.SysWow64Override,
            options.WindowsDirOverride);

        var visitedPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase) { fullPath };
        var flatMap = new Dictionary<string, DependencyNode>(StringComparer.OrdinalIgnoreCase);

        var rootSig = SignatureVerifier.Verify(fullPath, rootPe);
        var children = BuildChildren(
            rootPe,
            rootPe.Architecture,
            resolver,
            options.MaxDepth,
            depth: 1,
            visitedPaths,
            flatMap);

        var rootNode = new DependencyNode(
            Name: rootPe.FileName,
            ResolvedPath: fullPath,
            Origin: DllOrigin.TargetBinary,
            IsDelayLoad: false,
            IsMissing: false,
            Architecture: rootPe.Architecture,
            FileSizeBytes: rootPe.FileSizeBytes,
            Sha256: rootPe.Sha256,
            Signature: rootSig,
            Depth: 0,
            IsCycleReference: false,
            ArchitectureMismatch: false,
            HijackRiskWarning: null,
            Children: children
        );

        var flatModules = flatMap.Values
            .OrderByDescending(m => m.IsMissing)
            .ThenByDescending(m => m.HijackRiskWarning is not null)
            .ThenBy(m => m.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var findings = BuildFindings(rootNode, flatModules);
        var summary = BuildSummary(flatModules);

        sw.Stop();
        return new InspectionReport(
            Tool: ToolName,
            Version: ToolVersion,
            Mode: mode,
            Target: fullPath,
            ProcessId: null,
            HostPlatform: $"{RuntimeInformation.OSDescription.Trim()} ({RuntimeInformation.ProcessArchitecture})",
            GeneratedAtUtc: DateTimeOffset.UtcNow,
            DurationMs: sw.ElapsedMilliseconds,
            TargetArchitecture: rootPe.Architecture,
            Root: rootNode,
            FlatModules: flatModules,
            Findings: findings,
            Summary: summary
        );
    }

    public static InspectionReport AnalyzeLiveProcess(int pid, AnalysisOptions? options = null)
    {
        var sw = Stopwatch.StartNew();
        options ??= new AnalysisOptions();

        var loaded = ProcessInspector.EnumerateLoadedModules(pid);
        if (loaded.Count == 0)
        {
            throw new InvalidOperationException($"No modules returned for PID {pid}. Try running with elevated privileges.");
        }

        var mainMod = loaded[0];
        var mainPe = PeInspector.TryInspect(mainMod.FullPath);
        var targetArch = mainPe?.Architecture ?? PeArchitecture.Unknown;
        var appDir = Path.GetDirectoryName(mainMod.FullPath) ?? Environment.CurrentDirectory;
        var resolver = new DllResolver(appDir, options.CustomSearchDirs);

        var children = new List<DependencyNode>();
        var flatModules = new List<DependencyNode>();

        foreach (var mod in loaded.Skip(1))
        {
            var pe = PeInspector.TryInspect(mod.FullPath);
            var sig = SignatureVerifier.Verify(mod.FullPath, pe);
            var origin = resolver.ClassifyPath(mod.FullPath);
            bool archMismatch = targetArch != PeArchitecture.Unknown &&
                                pe is not null &&
                                pe.Architecture != PeArchitecture.Unknown &&
                                pe.Architecture != targetArch;

            string? hijackWarn = origin == DllOrigin.AppDirectory &&
                                 sig.Status != SignatureStatus.ValidTrusted &&
                                 resolver.Resolve(mod.ModuleName, targetArch).HijackRiskWarning is { } hw
                ? hw
                : null;

            var node = new DependencyNode(
                Name: mod.ModuleName,
                ResolvedPath: mod.FullPath,
                Origin: origin,
                IsDelayLoad: false,
                IsMissing: false,
                Architecture: pe?.Architecture ?? PeArchitecture.Unknown,
                FileSizeBytes: pe?.FileSizeBytes ?? mod.SizeBytes,
                Sha256: pe?.Sha256,
                Signature: sig,
                Depth: 1,
                IsCycleReference: false,
                ArchitectureMismatch: archMismatch,
                HijackRiskWarning: hijackWarn,
                Children: []
            );

            children.Add(node);
            flatModules.Add(node);
        }

        // Also check static imports of the main executable to catch any delay-loaded / missing DLLs
        if (mainPe is not null)
        {
            var loadedNames = new HashSet<string>(loaded.Select(m => m.ModuleName), StringComparer.OrdinalIgnoreCase);
            foreach (var imp in mainPe.Imports)
            {
                if (loadedNames.Contains(imp.DllName)) continue;
                var resolved = resolver.Resolve(imp.DllName, targetArch);
                if (resolved.Origin == DllOrigin.Missing)
                {
                    var missingNode = new DependencyNode(
                        Name: imp.DllName,
                        ResolvedPath: null,
                        Origin: DllOrigin.Missing,
                        IsDelayLoad: imp.IsDelayLoad,
                        IsMissing: true,
                        Architecture: PeArchitecture.Unknown,
                        FileSizeBytes: null,
                        Sha256: null,
                        Signature: SignatureVerifier.NotApplicable("DLL missing"),
                        Depth: 1,
                        IsCycleReference: false,
                        ArchitectureMismatch: false,
                        HijackRiskWarning: null,
                        Children: []
                    );
                    children.Add(missingNode);
                    flatModules.Add(missingNode);
                }
            }
        }

        var rootSig = SignatureVerifier.Verify(mainMod.FullPath, mainPe);
        var rootNode = new DependencyNode(
            Name: mainMod.ModuleName,
            ResolvedPath: mainMod.FullPath,
            Origin: DllOrigin.TargetBinary,
            IsDelayLoad: false,
            IsMissing: false,
            Architecture: targetArch,
            FileSizeBytes: mainPe?.FileSizeBytes ?? mainMod.SizeBytes,
            Sha256: mainPe?.Sha256,
            Signature: rootSig,
            Depth: 0,
            IsCycleReference: false,
            ArchitectureMismatch: false,
            HijackRiskWarning: null,
            Children: children
        );

        var findings = BuildFindings(rootNode, flatModules);
        var summary = BuildSummary(flatModules);
        sw.Stop();

        return new InspectionReport(
            Tool: ToolName,
            Version: ToolVersion,
            Mode: "live-process",
            Target: mainMod.FullPath,
            ProcessId: pid,
            HostPlatform: $"{RuntimeInformation.OSDescription.Trim()} ({RuntimeInformation.ProcessArchitecture})",
            GeneratedAtUtc: DateTimeOffset.UtcNow,
            DurationMs: sw.ElapsedMilliseconds,
            TargetArchitecture: targetArch,
            Root: rootNode,
            FlatModules: flatModules,
            Findings: findings,
            Summary: summary
        );
    }

    private static List<DependencyNode> BuildChildren(
        PeMetadata parentPe,
        PeArchitecture targetArch,
        DllResolver resolver,
        int maxDepth,
        int depth,
        HashSet<string> activeAncestors,
        Dictionary<string, DependencyNode> flatMap)
    {
        if (depth > maxDepth) return [];

        var children = new List<DependencyNode>();

        foreach (var imp in parentPe.Imports)
        {
            var resolved = resolver.Resolve(imp.DllName, targetArch);

            if (resolved.Origin == DllOrigin.ApiSetVirtual)
            {
                var virtualNode = new DependencyNode(
                    Name: imp.DllName,
                    ResolvedPath: null,
                    Origin: DllOrigin.ApiSetVirtual,
                    IsDelayLoad: imp.IsDelayLoad,
                    IsMissing: false,
                    Architecture: targetArch,
                    FileSizeBytes: null,
                    Sha256: null,
                    Signature: SignatureVerifier.NotApplicable("Windows Virtual API Set"),
                    Depth: depth,
                    IsCycleReference: false,
                    ArchitectureMismatch: false,
                    HijackRiskWarning: null,
                    Children: []
                );
                children.Add(virtualNode);
                flatMap.TryAdd(imp.DllName, virtualNode);
                continue;
            }

            if (resolved.FullPath is null)
            {
                var missingNode = new DependencyNode(
                    Name: imp.DllName,
                    ResolvedPath: null,
                    Origin: DllOrigin.Missing,
                    IsDelayLoad: imp.IsDelayLoad,
                    IsMissing: true,
                    Architecture: PeArchitecture.Unknown,
                    FileSizeBytes: null,
                    Sha256: null,
                    Signature: SignatureVerifier.NotApplicable("DLL not found"),
                    Depth: depth,
                    IsCycleReference: false,
                    ArchitectureMismatch: false,
                    HijackRiskWarning: null,
                    Children: []
                );
                children.Add(missingNode);
                flatMap.TryAdd(imp.DllName, missingNode);
                continue;
            }

            var isCycle = activeAncestors.Contains(resolved.FullPath);
            var childPe = PeInspector.TryInspect(resolved.FullPath);
            var sig = SignatureVerifier.Verify(resolved.FullPath, childPe);
            bool archMismatch = targetArch != PeArchitecture.Unknown &&
                                childPe is not null &&
                                childPe.Architecture != PeArchitecture.Unknown &&
                                childPe.Architecture != targetArch;

            // Only flag hijack risk if the local shadow DLL is NOT a valid trusted signature
            var hijackWarning = resolved.HijackRiskWarning is not null &&
                                sig.Status != SignatureStatus.ValidTrusted
                ? resolved.HijackRiskWarning
                : null;

            List<DependencyNode> grandChildren = [];
            if (!isCycle && childPe is not null && depth < maxDepth)
            {
                activeAncestors.Add(resolved.FullPath);
                grandChildren = BuildChildren(
                    childPe,
                    targetArch,
                    resolver,
                    maxDepth,
                    depth + 1,
                    activeAncestors,
                    flatMap);
                activeAncestors.Remove(resolved.FullPath);
            }

            var node = new DependencyNode(
                Name: imp.DllName,
                ResolvedPath: resolved.FullPath,
                Origin: resolved.Origin,
                IsDelayLoad: imp.IsDelayLoad,
                IsMissing: false,
                Architecture: childPe?.Architecture ?? PeArchitecture.Unknown,
                FileSizeBytes: childPe?.FileSizeBytes,
                Sha256: childPe?.Sha256,
                Signature: sig,
                Depth: depth,
                IsCycleReference: isCycle,
                ArchitectureMismatch: archMismatch,
                HijackRiskWarning: hijackWarning,
                Children: grandChildren
            );

            children.Add(node);
            flatMap.TryAdd(imp.DllName, node);
        }

        return children;
    }

    private static List<RiskFinding> BuildFindings(DependencyNode root, List<DependencyNode> modules)
    {
        var findings = new List<RiskFinding>();

        if (root.Signature.Status is SignatureStatus.Unsigned or SignatureStatus.InvalidSignature or SignatureStatus.Expired)
        {
            findings.Add(new RiskFinding(
                root.Signature.Status == SignatureStatus.InvalidSignature ? "critical" : "info",
                "TARGET_SIGNATURE",
                root.Name,
                $"Target binary signature status: {root.Signature.Summary}"));
        }

        foreach (var mod in modules)
        {
            if (mod.IsMissing)
            {
                findings.Add(new RiskFinding(
                    mod.IsDelayLoad ? "warning" : "critical",
                    mod.IsDelayLoad ? "MISSING_DELAY_LOAD_DLL" : "MISSING_REQUIRED_DLL",
                    mod.Name,
                    mod.IsDelayLoad
                        ? $"Delay-loaded dependency '{mod.Name}' was not found in search paths (may fail at runtime if invoked)."
                        : $"Required dependency '{mod.Name}' is MISSING — program may fail to launch with 0xc0000135 (STATUS_DLL_NOT_FOUND)."));
            }

            if (mod.ArchitectureMismatch)
            {
                findings.Add(new RiskFinding(
                    "critical",
                    "ARCHITECTURE_MISMATCH",
                    mod.Name,
                    $"Architecture mismatch: target is {root.Architecture}, but '{mod.Name}' is {mod.Architecture} (0xc000007b STATUS_INVALID_IMAGE_FORMAT)."));
            }

            if (mod.HijackRiskWarning is not null)
            {
                findings.Add(new RiskFinding(
                    "warning",
                    "DLL_SIDELOAD_RISK",
                    mod.Name,
                    mod.HijackRiskWarning));
            }

            if (!mod.IsMissing && mod.Origin != DllOrigin.ApiSetVirtual &&
                mod.Signature.Status == SignatureStatus.InvalidSignature)
            {
                findings.Add(new RiskFinding(
                    "critical",
                    "INVALID_SIGNATURE",
                    mod.Name,
                    $"Digital signature check FAILED for '{mod.Name}': {mod.Signature.Summary}"));
            }
            else if (!mod.IsMissing && mod.Origin == DllOrigin.AppDirectory &&
                     mod.Signature.Status == SignatureStatus.Unsigned)
            {
                findings.Add(new RiskFinding(
                    "info",
                    "UNSIGNED_LOCAL_DLL",
                    mod.Name,
                    $"Local DLL '{mod.Name}' in application directory has no digital signature."));
            }
        }

        return findings;
    }

    private static InspectionSummary BuildSummary(List<DependencyNode> modules)
    {
        int missingRequired = modules.Count(m => m.IsMissing && !m.IsDelayLoad);
        int missingDelay = modules.Count(m => m.IsMissing && m.IsDelayLoad);
        int virtualApiSets = modules.Count(m => m.Origin == DllOrigin.ApiSetVirtual);
        int resolved = modules.Count(m => !m.IsMissing && m.Origin != DllOrigin.ApiSetVirtual);
        int signed = modules.Count(m => m.Signature.Status is SignatureStatus.ValidTrusted or SignatureStatus.ValidEmbeddedUnverifiedOs);
        int unsigned = modules.Count(m => !m.IsMissing && m.Origin != DllOrigin.ApiSetVirtual &&
                                          m.Signature.Status is SignatureStatus.Unsigned or SignatureStatus.InvalidSignature or SignatureStatus.Expired or SignatureStatus.UntrustedRoot);
        int archMismatches = modules.Count(m => m.ArchitectureMismatch);
        int hijackRisks = modules.Count(m => m.HijackRiskWarning is not null);

        return new InspectionSummary(
            TotalUniqueModules: modules.Count,
            ResolvedModules: resolved,
            MissingModules: missingRequired,
            DelayLoadMissingModules: missingDelay,
            VirtualApiSets: virtualApiSets,
            SignedModules: signed,
            UnsignedModules: unsigned,
            ArchitectureMismatches: archMismatches,
            HijackRiskCount: hijackRisks
        );
    }
}
