using RegistryTime.Core.Capture;
using RegistryTime.Core.Models;

namespace RegistryTime.Core.Demo;

/// <summary>
/// Generates realistic Before & After Windows Registry snapshots simulating an installer
/// (adding app settings, autostart Run entry, Uninstall metadata, modifying a value, and removing a legacy key).
/// </summary>
public static class DemoSnapshotFactory
{
    public static (RegistrySnapshot Before, RegistrySnapshot After) CreateInstallerDemoSnapshots()
    {
        var roots = new List<string>
        {
            @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run",
            @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Uninstall",
            @"HKEY_CURRENT_USER\Software"
        };

        var beforeKeys = new Dictionary<string, RegistryKeySnapshot>(StringComparer.OrdinalIgnoreCase)
        {
            [@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run"] = new(
                @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run",
                new Dictionary<string, RegistryValueRecord>(StringComparer.OrdinalIgnoreCase)
                {
                    ["OneDrive"] = new("OneDrive", RegistryValueKindDto.String, @"C:\Users\Dev\AppData\Local\Microsoft\OneDrive\OneDrive.exe /background")
                }),
            [@"HKEY_CURRENT_USER\Software\LegacyTool"] = new(
                @"HKEY_CURRENT_USER\Software\LegacyTool",
                new Dictionary<string, RegistryValueRecord>(StringComparer.OrdinalIgnoreCase)
                {
                    ["InstallPath"] = new("InstallPath", RegistryValueKindDto.String, @"C:\Program Files\LegacyTool"),
                    ["TelemetryEnabled"] = new("TelemetryEnabled", RegistryValueKindDto.DWord, "0x00000001 (1)")
                }),
            [@"HKEY_CURRENT_USER\Software\SharedSettings"] = new(
                @"HKEY_CURRENT_USER\Software\SharedSettings",
                new Dictionary<string, RegistryValueRecord>(StringComparer.OrdinalIgnoreCase)
                {
                    ["DefaultBrowser"] = new("DefaultBrowser", RegistryValueKindDto.String, "ChromeHTML"),
                    ["CheckIntervalMinutes"] = new("CheckIntervalMinutes", RegistryValueKindDto.DWord, "0x0000003c (60)")
                })
        };

        var afterKeys = new Dictionary<string, RegistryKeySnapshot>(StringComparer.OrdinalIgnoreCase)
        {
            [@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run"] = new(
                @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run",
                new Dictionary<string, RegistryValueRecord>(StringComparer.OrdinalIgnoreCase)
                {
                    ["OneDrive"] = new("OneDrive", RegistryValueKindDto.String, @"C:\Users\Dev\AppData\Local\Microsoft\OneDrive\OneDrive.exe /background"),
                    ["AcmeUpdaterAgent"] = new("AcmeUpdaterAgent", RegistryValueKindDto.String, @"""C:\Program Files\AcmeSuite\updater.exe"" --silent")
                }),
            [@"HKEY_CURRENT_USER\Software\SharedSettings"] = new(
                @"HKEY_CURRENT_USER\Software\SharedSettings",
                new Dictionary<string, RegistryValueRecord>(StringComparer.OrdinalIgnoreCase)
                {
                    ["DefaultBrowser"] = new("DefaultBrowser", RegistryValueKindDto.String, "ChromeHTML"),
                    ["CheckIntervalMinutes"] = new("CheckIntervalMinutes", RegistryValueKindDto.DWord, "0x00000005 (5)")
                }),
            [@"HKEY_CURRENT_USER\Software\AcmeSuite"] = new(
                @"HKEY_CURRENT_USER\Software\AcmeSuite",
                new Dictionary<string, RegistryValueRecord>(StringComparer.OrdinalIgnoreCase)
                {
                    ["InstallDir"] = new("InstallDir", RegistryValueKindDto.String, @"C:\Program Files\AcmeSuite"),
                    ["AutoUpdate"] = new("AutoUpdate", RegistryValueKindDto.DWord, "0x00000001 (1)"),
                    ["LicenseHash"] = new("LicenseHash", RegistryValueKindDto.Binary, "de ad be ef 01 02", Convert.ToBase64String([0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02]))
                }),
            [@"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Uninstall\AcmeSuite"] = new(
                @"HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Uninstall\AcmeSuite",
                new Dictionary<string, RegistryValueRecord>(StringComparer.OrdinalIgnoreCase)
                {
                    ["DisplayName"] = new("DisplayName", RegistryValueKindDto.String, "AcmeSuite 2.4"),
                    ["UninstallString"] = new("UninstallString", RegistryValueKindDto.String, @"""C:\Program Files\AcmeSuite\uninstall.exe""")
                })
        };

        var beforeTime = DateTimeOffset.UtcNow.AddMinutes(-3);
        var afterTime = DateTimeOffset.UtcNow;

        var before = new RegistrySnapshot(
            WindowsRegistryReader.ToolName,
            WindowsRegistryReader.ToolVersion,
            "Before Install (Baseline)",
            beforeTime,
            "WORKSTATION-DEMO",
            roots,
            beforeKeys.Count,
            beforeKeys.Values.Sum(k => k.Values.Count),
            0,
            42,
            beforeKeys);

        var after = new RegistrySnapshot(
            WindowsRegistryReader.ToolName,
            WindowsRegistryReader.ToolVersion,
            "After AcmeSuite Setup",
            afterTime,
            "WORKSTATION-DEMO",
            roots,
            afterKeys.Count,
            afterKeys.Values.Sum(k => k.Values.Count),
            0,
            47,
            afterKeys);

        return (before, after);
    }
}
