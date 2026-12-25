using DllDetective.Models;
using DllDetective.Native;

namespace DllDetective.Analysis;

public sealed record ResolvedDll(
    string DllName,
    string? FullPath,
    DllOrigin Origin,
    string? HijackRiskWarning
);

/// <summary>
/// Resolves DLL names following Windows Safe DLL Search Order, detects virtual Windows API Sets,
/// and flags potential DLL side-loading / shadowing risks.
/// </summary>
public sealed class DllResolver
{
    private static readonly HashSet<string> SensitiveSystemDlls = new(StringComparer.OrdinalIgnoreCase)
    {
        "version.dll", "winmm.dll", "dwmapi.dll", "uxtheme.dll", "dbghelp.dll",
        "winhttp.dll", "cryptbase.dll", "cryptsp.dll", "userenv.dll", "profapi.dll",
        "secur32.dll", "wtsapi32.dll", "iphlpapi.dll", "netapi32.dll", "propsys.dll",
        "shcore.dll", "msimg32.dll", "d3d11.dll", "dxgi.dll", "oleacc.dll",
        "kernel32.dll", "user32.dll", "advapi32.dll", "ntdll.dll", "ws2_32.dll"
    };

    private readonly string _appDirectory;
    private readonly IReadOnlyList<string> _customSearchDirs;
    private readonly string? _system32Dir;
    private readonly string? _sysWow64Dir;
    private readonly string? _windowsDir;
    private readonly IReadOnlyList<string> _pathDirs;

    public DllResolver(
        string appDirectory,
        IEnumerable<string>? customSearchDirs = null,
        string? system32Override = null,
        string? sysWow64Override = null,
        string? windowsDirOverride = null)
    {
        _appDirectory = Path.GetFullPath(appDirectory);
        _customSearchDirs = (customSearchDirs ?? [])
            .Where(d => !string.IsNullOrWhiteSpace(d))
            .Select(Path.GetFullPath)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (OperatingSystem.IsWindows())
        {
            _system32Dir = system32Override ?? WinApi.TryGetSystemDirectory() ?? Environment.SystemDirectory;
            _windowsDir = windowsDirOverride ?? WinApi.TryGetWindowsDirectory() ?? Path.GetDirectoryName(_system32Dir);
            _sysWow64Dir = sysWow64Override ?? (_windowsDir is not null ? Path.Combine(_windowsDir, "SysWOW64") : null);
        }
        else
        {
            _system32Dir = system32Override;
            _sysWow64Dir = sysWow64Override;
            _windowsDir = windowsDirOverride;
        }

        var pathEnv = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
        _pathDirs = pathEnv
            .Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
    }

    public static bool IsVirtualApiSet(string dllName) =>
        dllName.StartsWith("api-ms-win-", StringComparison.OrdinalIgnoreCase) ||
        dllName.StartsWith("ext-ms-win-", StringComparison.OrdinalIgnoreCase);

    public ResolvedDll Resolve(string dllName, PeArchitecture targetArch)
    {
        if (IsVirtualApiSet(dllName))
        {
            return new ResolvedDll(dllName, null, DllOrigin.ApiSetVirtual, null);
        }

        // 1. Application directory (highest precedence after KnownDLLs in Safe DLL Search Mode)
        var appHit = FindFileCaseInsensitive(_appDirectory, dllName);
        if (appHit is not null)
        {
            string? hijackWarning = SensitiveSystemDlls.Contains(dllName)
                ? $"Local copy of system DLL '{dllName}' found in application directory — verify authenticity (common DLL side-loading / hijacking vector)."
                : null;
            return new ResolvedDll(dllName, appHit, DllOrigin.AppDirectory, hijackWarning);
        }

        // 2. Custom user-provided search directories (e.g., side-by-side plugin folders or sysroot)
        foreach (var dir in _customSearchDirs)
        {
            var customHit = FindFileCaseInsensitive(dir, dllName);
            if (customHit is not null)
            {
                return new ResolvedDll(dllName, customHit, DllOrigin.CustomSearchDir, null);
            }
        }

        // 3. System directory matching target PE architecture
        if (targetArch == PeArchitecture.X86 && _sysWow64Dir is not null)
        {
            var wowHit = FindFileCaseInsensitive(_sysWow64Dir, dllName);
            if (wowHit is not null)
            {
                return new ResolvedDll(dllName, wowHit, DllOrigin.SysWow64, null);
            }
        }

        if (_system32Dir is not null)
        {
            var sysHit = FindFileCaseInsensitive(_system32Dir, dllName);
            if (sysHit is not null)
            {
                return new ResolvedDll(dllName, sysHit, DllOrigin.System32, null);
            }
        }

        // 4. Windows directory
        if (_windowsDir is not null)
        {
            var winHit = FindFileCaseInsensitive(_windowsDir, dllName);
            if (winHit is not null)
            {
                return new ResolvedDll(dllName, winHit, DllOrigin.WindowsDirectory, null);
            }
        }

        // 5. PATH directories
        foreach (var dir in _pathDirs)
        {
            var pathHit = FindFileCaseInsensitive(dir, dllName);
            if (pathHit is not null)
            {
                return new ResolvedDll(dllName, pathHit, DllOrigin.PathEnvironment, null);
            }
        }

        return new ResolvedDll(dllName, null, DllOrigin.Missing, null);
    }

    public DllOrigin ClassifyPath(string fullPath)
    {
        var dir = Path.GetDirectoryName(Path.GetFullPath(fullPath)) ?? string.Empty;
        if (dir.Equals(_appDirectory, StringComparison.OrdinalIgnoreCase)) return DllOrigin.AppDirectory;
        if (_system32Dir is not null && dir.StartsWith(_system32Dir, StringComparison.OrdinalIgnoreCase)) return DllOrigin.System32;
        if (_sysWow64Dir is not null && dir.StartsWith(_sysWow64Dir, StringComparison.OrdinalIgnoreCase)) return DllOrigin.SysWow64;
        if (_windowsDir is not null && dir.StartsWith(_windowsDir, StringComparison.OrdinalIgnoreCase)) return DllOrigin.WindowsDirectory;
        if (_customSearchDirs.Any(d => dir.StartsWith(d, StringComparison.OrdinalIgnoreCase))) return DllOrigin.CustomSearchDir;
        return DllOrigin.LoadedInMemory;
    }

    private static string? FindFileCaseInsensitive(string directory, string fileName)
    {
        if (!Directory.Exists(directory)) return null;

        var direct = Path.Combine(directory, fileName);
        if (File.Exists(direct)) return direct;

        // On case-sensitive filesystems (Linux/macOS), Windows DLL names are case-insensitive
        try
        {
            foreach (var entry in Directory.EnumerateFiles(directory))
            {
                if (Path.GetFileName(entry).Equals(fileName, StringComparison.OrdinalIgnoreCase))
                {
                    return entry;
                }
            }
        }
        catch
        {
            // Ignore unreadable directories in PATH
        }

        return null;
    }
}
