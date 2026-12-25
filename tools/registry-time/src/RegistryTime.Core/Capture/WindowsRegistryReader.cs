using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security;
using Microsoft.Win32;
using RegistryTime.Core.Models;

namespace RegistryTime.Core.Capture;

/// <summary>
/// Captures live snapshots of selected Windows Registry branches using Microsoft.Win32.Registry.
/// Handles AccessDenied gracefully, supports cancellation and real-time progress reporting.
/// </summary>
public sealed class WindowsRegistryReader
{
    public const string ToolName = "@toolforge/registry-time";
    public const string ToolVersion = "1.0.0";

    public Task<RegistrySnapshot> CaptureAsync(
        IEnumerable<string> rootPaths,
        string label,
        IProgress<SnapshotProgress>? progress = null,
        CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException(
                "Live Windows Registry capture requires Windows. On non-Windows hosts, use RegFileParser, saved .rtsnap.json snapshots, or DemoSnapshotFactory.");
        }

        return Task.Run(() =>
        {
            if (!OperatingSystem.IsWindows())
            {
                throw new PlatformNotSupportedException("Live Windows Registry capture requires Windows.");
            }
            return CaptureWindows(rootPaths, label, progress, cancellationToken);
        }, cancellationToken);
    }

    [SupportedOSPlatform("windows")]
    private static RegistrySnapshot CaptureWindows(
        IEnumerable<string> rootPaths,
        string label,
        IProgress<SnapshotProgress>? progress,
        CancellationToken ct)
    {
        var sw = Stopwatch.StartNew();
        var normalizedRoots = rootPaths
            .Select(RegistryPresets.NormalizeHivePrefix)
            .Where(p => !string.IsNullOrWhiteSpace(p))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var keys = new Dictionary<string, RegistryKeySnapshot>(StringComparer.OrdinalIgnoreCase);
        int totalKeys = 0;
        int totalValues = 0;
        int accessDenied = 0;

        foreach (var rootPath in normalizedRoots)
        {
            ct.ThrowIfCancellationRequested();
            var (hive, subPath) = SplitRootPath(rootPath);
            if (hive is null) continue;

            using var baseKey = RegistryKey.OpenBaseKey(hive.Value, RegistryView.Default);
            if (string.IsNullOrEmpty(subPath))
            {
                WalkKey(baseKey, rootPath, keys, ref totalKeys, ref totalValues, ref accessDenied, progress, ct);
            }
            else
            {
                try
                {
                    using var subKey = baseKey.OpenSubKey(subPath, writable: false);
                    if (subKey is not null)
                    {
                        WalkKey(subKey, rootPath, keys, ref totalKeys, ref totalValues, ref accessDenied, progress, ct);
                    }
                }
                catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException)
                {
                    accessDenied++;
                }
            }
        }

        sw.Stop();
        progress?.Report(new SnapshotProgress("Done", totalKeys, totalValues, accessDenied));

        return new RegistrySnapshot(
            Tool: ToolName,
            Version: ToolVersion,
            Label: label,
            CapturedAtUtc: DateTimeOffset.UtcNow,
            MachineName: Environment.MachineName,
            RootPaths: normalizedRoots,
            TotalKeys: totalKeys,
            TotalValues: totalValues,
            AccessDeniedCount: accessDenied,
            CaptureDurationMs: sw.ElapsedMilliseconds,
            Keys: keys
        );
    }

    [SupportedOSPlatform("windows")]
    private static void WalkKey(
        RegistryKey key,
        string fullPath,
        Dictionary<string, RegistryKeySnapshot> acc,
        ref int totalKeys,
        ref int totalValues,
        ref int accessDenied,
        IProgress<SnapshotProgress>? progress,
        CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();

        var values = new Dictionary<string, RegistryValueRecord>(StringComparer.OrdinalIgnoreCase);
        try
        {
            foreach (var valueName in key.GetValueNames())
            {
                var kind = key.GetValueKind(valueName);
                var raw = key.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                var dtoKind = MapKind(kind);
                var (formatted, rawB64) = FormatValue(dtoKind, raw);
                var displayName = string.IsNullOrEmpty(valueName) ? "(Default)" : valueName;
                values[displayName] = new RegistryValueRecord(displayName, dtoKind, formatted, rawB64);
                totalValues++;
            }
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException)
        {
            accessDenied++;
        }

        acc[fullPath] = new RegistryKeySnapshot(fullPath, values);
        totalKeys++;

        if (totalKeys % 50 == 0)
        {
            progress?.Report(new SnapshotProgress(fullPath, totalKeys, totalValues, accessDenied));
        }

        string[] subKeyNames;
        try
        {
            subKeyNames = key.GetSubKeyNames();
        }
        catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException)
        {
            accessDenied++;
            return;
        }

        foreach (var childName in subKeyNames)
        {
            ct.ThrowIfCancellationRequested();
            var childPath = $"{fullPath}\\{childName}";
            try
            {
                using var childKey = key.OpenSubKey(childName, writable: false);
                if (childKey is not null)
                {
                    WalkKey(childKey, childPath, acc, ref totalKeys, ref totalValues, ref accessDenied, progress, ct);
                }
            }
            catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException)
            {
                accessDenied++;
            }
        }
    }

    [SupportedOSPlatform("windows")]
    private static (RegistryHive? Hive, string SubPath) SplitRootPath(string normalizedPath)
    {
        int idx = normalizedPath.IndexOf('\\');
        string hiveName = idx >= 0 ? normalizedPath[..idx] : normalizedPath;
        string subPath = idx >= 0 ? normalizedPath[(idx + 1)..] : string.Empty;

        RegistryHive? hive = hiveName.ToUpperInvariant() switch
        {
            "HKEY_CURRENT_USER" => RegistryHive.CurrentUser,
            "HKEY_LOCAL_MACHINE" => RegistryHive.LocalMachine,
            "HKEY_CLASSES_ROOT" => RegistryHive.ClassesRoot,
            "HKEY_USERS" => RegistryHive.Users,
            "HKEY_CURRENT_CONFIG" => RegistryHive.CurrentConfig,
            _ => null
        };
        return (hive, subPath);
    }

    [SupportedOSPlatform("windows")]
    private static RegistryValueKindDto MapKind(RegistryValueKind kind) => kind switch
    {
        RegistryValueKind.String => RegistryValueKindDto.String,
        RegistryValueKind.ExpandString => RegistryValueKindDto.ExpandString,
        RegistryValueKind.Binary => RegistryValueKindDto.Binary,
        RegistryValueKind.DWord => RegistryValueKindDto.DWord,
        RegistryValueKind.MultiString => RegistryValueKindDto.MultiString,
        RegistryValueKind.QWord => RegistryValueKindDto.QWord,
        RegistryValueKind.None => RegistryValueKindDto.None,
        _ => RegistryValueKindDto.Unknown
    };

    private static (string Formatted, string? RawBase64) FormatValue(RegistryValueKindDto kind, object? raw)
    {
        if (raw is null) return (string.Empty, null);

        return kind switch
        {
            RegistryValueKindDto.DWord when raw is int i => ($"0x{unchecked((uint)i):x8} ({unchecked((uint)i)})", null),
            RegistryValueKindDto.DWord => (raw.ToString() ?? string.Empty, null),
            RegistryValueKindDto.QWord when raw is long l => ($"0x{unchecked((ulong)l):x16} ({unchecked((ulong)l)})", null),
            RegistryValueKindDto.QWord => (raw.ToString() ?? string.Empty, null),
            RegistryValueKindDto.Binary when raw is byte[] bytes => (
                BitConverter.ToString(bytes).Replace("-", " ").ToLowerInvariant(),
                Convert.ToBase64String(bytes)),
            RegistryValueKindDto.MultiString when raw is string[] lines => (string.Join("\n", lines), null),
            _ => (raw.ToString() ?? string.Empty, null)
        };
    }
}
