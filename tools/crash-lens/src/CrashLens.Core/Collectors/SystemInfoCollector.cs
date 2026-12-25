using System.Diagnostics;
using System.Runtime.InteropServices;
using CrashLens.Core.Models;

namespace CrashLens.Core.Collectors;

/// <summary>
/// Captures host hardware/OS specs, .NET runtime version, memory/GC telemetry, drives,
/// loaded assemblies, and a strictly whitelisted subset of safe environment variables.
/// </summary>
public static class SystemInfoCollector
{
    private static readonly string[] SafeEnvKeys =
    [
        "DOTNET_ENVIRONMENT",
        "ASPNETCORE_ENVIRONMENT",
        "DOTNET_ROOT",
        "PROCESSOR_ARCHITECTURE",
        "NUMBER_OF_PROCESSORS",
        "OS",
        "LANG",
        "TERM",
        "TZ"
    ];

    public static SystemDiagnostics Collect()
    {
        using var proc = Process.GetCurrentProcess();
        double uptimeSec = 0;
        try
        {
            uptimeSec = Math.Max(0, (DateTime.UtcNow - proc.StartTime.ToUniversalTime()).TotalSeconds);
        }
        catch
        {
            uptimeSec = Environment.TickCount64 / 1000.0;
        }

        var drives = new List<DriveMetrics>();
        try
        {
            foreach (var d in DriveInfo.GetDrives())
            {
                if (!d.IsReady || d.TotalSize <= 0) continue;
                // Skip tiny virtual mounts on Linux
                if (d.TotalSize < 100L * 1024 * 1024) continue;
                double pct = Math.Round((double)d.AvailableFreeSpace / d.TotalSize * 100.0, 2);
                drives.Add(new DriveMetrics(d.Name, d.DriveType.ToString(), d.TotalSize, d.AvailableFreeSpace, pct));
                if (drives.Count >= 8) break;
            }
        }
        catch
        {
            // Ignore drive enumeration restrictions
        }

        var assemblies = AppDomain.CurrentDomain.GetAssemblies()
            .Where(a => !a.IsDynamic)
            .Select(a => a.GetName())
            .Where(n => !string.IsNullOrWhiteSpace(n.Name))
            .OrderBy(n => n.Name, StringComparer.OrdinalIgnoreCase)
            .Take(60)
            .Select(n => new AssemblyEntry(n.Name!, n.Version?.ToString() ?? "0.0.0.0"))
            .ToList();

        var safeEnv = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        foreach (var key in SafeEnvKeys)
        {
            var val = Environment.GetEnvironmentVariable(key);
            if (!string.IsNullOrWhiteSpace(val))
            {
                safeEnv[key] = val;
            }
        }

        return new SystemDiagnostics(
            MachineName: Environment.MachineName,
            OsDescription: RuntimeInformation.OSDescription.Trim(),
            OsArchitecture: RuntimeInformation.OSArchitecture.ToString(),
            ProcessArchitecture: RuntimeInformation.ProcessArchitecture.ToString(),
            DotNetRuntime: RuntimeInformation.FrameworkDescription,
            ProcessorCount: Environment.ProcessorCount,
            ProcessId: proc.Id,
            ProcessName: proc.ProcessName,
            WorkingSetBytes: proc.WorkingSet64,
            PrivateMemoryBytes: proc.PrivateMemorySize64,
            GcTotalMemoryBytes: GC.GetTotalMemory(forceFullCollection: false),
            GcGen0Collections: GC.CollectionCount(0),
            GcGen1Collections: GC.CollectionCount(1),
            GcGen2Collections: GC.CollectionCount(2),
            ThreadCount: proc.Threads.Count,
            ProcessUptimeSeconds: Math.Round(uptimeSec, 2),
            Drives: drives,
            LoadedAssemblies: assemblies,
            SafeEnvironment: safeEnv
        );
    }
}
