using System.Diagnostics;
using System.Runtime.Versioning;
using System.Security;
using Microsoft.Win32;
using StartupMap.Core.Analysis;
using StartupMap.Core.Models;

namespace StartupMap.Core.Collectors;

/// <summary>
/// Collects all major Windows startup persistence locations:
/// 1. Registry Run & RunOnce keys (HKCU, HKLM, WOW6432Node)
/// 2. User & Common Startup folders
/// 3. Scheduled Tasks (logon/boot/startup triggers via schtasks)
/// 4. Auto-Start Windows Services (HKLM\SYSTEM\CurrentControlSet\Services)
/// </summary>
public sealed class WindowsStartupCollector
{
    public const string ToolName = "@toolforge/startup-map";
    public const string ToolVersion = "1.0.0";

    public Task<StartupSnapshot> CollectAsync(string label = "Current Scan", CancellationToken ct = default)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new PlatformNotSupportedException(
                "Live Windows startup scanning requires Windows. Use StartupDemoFactory or load a saved snapshot on non-Windows hosts.");
        }

        return Task.Run(() =>
        {
            if (!OperatingSystem.IsWindows())
            {
                throw new PlatformNotSupportedException("Live Windows startup scanning requires Windows.");
            }
            return CollectWindows(label, ct);
        }, ct);
    }

    [SupportedOSPlatform("windows")]
    private static StartupSnapshot CollectWindows(string label, CancellationToken ct)
    {
        var entries = new List<StartupEntry>();

        CollectRegistryRunKeys(entries, ct);
        CollectStartupFolders(entries, ct);
        CollectScheduledTasks(entries, ct);
        CollectAutoStartServices(entries, ct);

        return new StartupSnapshot(
            Tool: ToolName,
            Version: ToolVersion,
            Label: label,
            CapturedAtUtc: DateTimeOffset.UtcNow,
            MachineName: Environment.MachineName,
            Entries: entries
                .OrderBy(e => e.Mechanism)
                .ThenBy(e => e.Name, StringComparer.OrdinalIgnoreCase)
                .ToList()
        );
    }

    [SupportedOSPlatform("windows")]
    private static void CollectRegistryRunKeys(List<StartupEntry> entries, CancellationToken ct)
    {
        var targets = new (RegistryHive Hive, string HiveName, string SubPath, StartupScope Scope, StartupMechanism Mechanism)[]
        {
            (RegistryHive.CurrentUser, "HKCU", @"Software\Microsoft\Windows\CurrentVersion\Run", StartupScope.CurrentUser, StartupMechanism.RegistryRun),
            (RegistryHive.CurrentUser, "HKCU", @"Software\Microsoft\Windows\CurrentVersion\RunOnce", StartupScope.CurrentUser, StartupMechanism.RegistryRunOnce),
            (RegistryHive.LocalMachine, "HKLM", @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run", StartupScope.LocalMachine, StartupMechanism.RegistryRun),
            (RegistryHive.LocalMachine, "HKLM", @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce", StartupScope.LocalMachine, StartupMechanism.RegistryRunOnce),
            (RegistryHive.LocalMachine, "HKLM", @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", StartupScope.LocalMachine, StartupMechanism.RegistryRun),
            (RegistryHive.LocalMachine, "HKLM", @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", StartupScope.LocalMachine, StartupMechanism.RegistryRunOnce)
        };

        foreach (var t in targets)
        {
            ct.ThrowIfCancellationRequested();
            try
            {
                using var baseKey = RegistryKey.OpenBaseKey(t.Hive, RegistryView.Default);
                using var key = baseKey.OpenSubKey(t.SubPath, writable: false);
                if (key is null) continue;

                foreach (var valName in key.GetValueNames())
                {
                    var cmd = key.GetValue(valName, string.Empty, RegistryValueOptions.DoNotExpandEnvironmentNames)?.ToString() ?? string.Empty;
                    if (string.IsNullOrWhiteSpace(cmd)) continue;

                    var displayName = string.IsNullOrEmpty(valName) ? "(Default)" : valName;
                    var location = $@"{t.HiveName}\{t.SubPath}";
                    var (risk, reason) = StartupRiskAnalyzer.Evaluate(cmd, t.Mechanism);

                    entries.Add(new StartupEntry(
                        Id: $"REG::{location}::{displayName}",
                        Mechanism: t.Mechanism,
                        Scope: t.Scope,
                        Name: displayName,
                        Command: cmd,
                        Location: location,
                        Enabled: true,
                        Detail: $"Registry value in {location}",
                        Risk: risk,
                        RiskReason: reason
                    ));
                }
            }
            catch (Exception ex) when (ex is SecurityException or UnauthorizedAccessException or IOException)
            {
                // Skip restricted keys gracefully
            }
        }
    }

    [SupportedOSPlatform("windows")]
    private static void CollectStartupFolders(List<StartupEntry> entries, CancellationToken ct)
    {
        var folders = new (string? Path, StartupScope Scope, string Label)[]
        {
            (Environment.GetFolderPath(Environment.SpecialFolder.Startup), StartupScope.CurrentUser, "User Startup Folder"),
            (Environment.GetFolderPath(Environment.SpecialFolder.CommonStartup), StartupScope.LocalMachine, "Common Startup Folder")
        };

        foreach (var f in folders)
        {
            ct.ThrowIfCancellationRequested();
            if (string.IsNullOrWhiteSpace(f.Path) || !Directory.Exists(f.Path)) continue;

            try
            {
                foreach (var file in Directory.EnumerateFiles(f.Path))
                {
                    var name = Path.GetFileName(file);
                    if (name.Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;

                    var (risk, reason) = StartupRiskAnalyzer.Evaluate(file, StartupMechanism.StartupFolder);
                    entries.Add(new StartupEntry(
                        Id: $"FOLDER::{f.Scope}::{name}",
                        Mechanism: StartupMechanism.StartupFolder,
                        Scope: f.Scope,
                        Name: name,
                        Command: file,
                        Location: f.Path,
                        Enabled: true,
                        Detail: $"{f.Label} ({Path.GetExtension(file)})",
                        Risk: risk,
                        RiskReason: reason
                    ));
                }
            }
            catch
            {
                // Ignore inaccessible folders
            }
        }
    }

    [SupportedOSPlatform("windows")]
    private static void CollectScheduledTasks(List<StartupEntry> entries, CancellationToken ct)
    {
        ct.ThrowIfCancellationRequested();
        try
        {
            using var proc = new Process
            {
                StartInfo = new ProcessStartInfo
                {
                    FileName = "schtasks.exe",
                    Arguments = "/query /fo CSV /v",
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true
                }
            };

            if (!proc.Start()) return;
            var csv = proc.StandardOutput.ReadToEnd();
            if (!proc.WaitForExit(6000))
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
                return;
            }
            if (proc.ExitCode == 0)
            {
                entries.AddRange(SchtasksCsvParser.Parse(csv));
            }
        }
        catch
        {
            // Skip if schtasks unavailable
        }
    }

    [SupportedOSPlatform("windows")]
    private static void CollectAutoStartServices(List<StartupEntry> entries, CancellationToken ct)
    {
        const string servicesRoot = @"SYSTEM\CurrentControlSet\Services";
        try
        {
            using var hklm = RegistryKey.OpenBaseKey(RegistryHive.LocalMachine, RegistryView.Default);
            using var root = hklm.OpenSubKey(servicesRoot, writable: false);
            if (root is null) return;

            foreach (var svcName in root.GetSubKeyNames())
            {
                ct.ThrowIfCancellationRequested();
                try
                {
                    using var svc = root.OpenSubKey(svcName, writable: false);
                    if (svc is null) continue;

                    // Start == 2 => Automatic; Type 0x10 or 0x20 => Win32 user-mode service
                    int start = Convert.ToInt32(svc.GetValue("Start", -1));
                    int type = Convert.ToInt32(svc.GetValue("Type", 0));
                    if (start != 2 || (type & 0x30) == 0) continue;

                    var imagePath = svc.GetValue("ImagePath", string.Empty, RegistryValueOptions.DoNotExpandEnvironmentNames)?.ToString() ?? string.Empty;
                    if (string.IsNullOrWhiteSpace(imagePath)) continue;

                    var displayName = svc.GetValue("DisplayName", svcName)?.ToString() ?? svcName;
                    bool delayed = Convert.ToInt32(svc.GetValue("DelayedAutostart", 0)) == 1;

                    var (risk, reason) = StartupRiskAnalyzer.Evaluate(imagePath, StartupMechanism.WindowsService);
                    entries.Add(new StartupEntry(
                        Id: $"SVC::{svcName}",
                        Mechanism: StartupMechanism.WindowsService,
                        Scope: StartupScope.LocalMachine,
                        Name: svcName,
                        Command: imagePath,
                        Location: $@"HKLM\{servicesRoot}\{svcName}",
                        Enabled: true,
                        Detail: $"{displayName} ({(delayed ? "Automatic Delayed" : "Automatic")})",
                        Risk: risk,
                        RiskReason: reason
                    ));
                }
                catch
                {
                    // Skip individual unreadable service keys
                }
            }
        }
        catch
        {
            // Ignore top-level access errors
        }
    }
}
