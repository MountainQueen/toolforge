using RegistryTime.Core.Capture;
using RegistryTime.Core.Demo;
using RegistryTime.Core.Diff;
using RegistryTime.Core.Export;
using RegistryTime.Core.Models;
using RegistryTime.Core.Parsing;
using Xunit;

namespace RegistryTime.Tests;

public sealed class RegistryTimeTests
{
    [Fact]
    public void DiffEngine_DetectsAddedRemovedModified_AndPersistenceAlerts()
    {
        var (before, after) = DemoSnapshotFactory.CreateInstallerDemoSnapshots();
        var report = SnapshotDiffEngine.Compare(before, after);

        Assert.Equal(2, report.Summary.AddedKeys);       // AcmeSuite + Uninstall\AcmeSuite
        Assert.Equal(1, report.Summary.RemovedKeys);     // LegacyTool
        Assert.Equal(1, report.Summary.ModifiedValues);  // SharedSettings\CheckIntervalMinutes (60 -> 5)
        Assert.True(report.Summary.PersistenceAlerts >= 1);

        Assert.Contains(report.Entries, e =>
            e.Change == ChangeKind.Added &&
            e.TargetKind == DiffTargetKind.Value &&
            e.ValueName == "AcmeUpdaterAgent" &&
            e.RiskTag == "AUTOSTART");

        Assert.Contains(report.Entries, e =>
            e.Change == ChangeKind.Modified &&
            e.ValueName == "CheckIntervalMinutes" &&
            e.OldValue == "0x0000003c (60)" &&
            e.NewValue == "0x00000005 (5)");

        Assert.Contains(report.Entries, e =>
            e.Change == ChangeKind.Removed &&
            e.TargetKind == DiffTargetKind.Key &&
            e.KeyPath.EndsWith(@"Software\LegacyTool", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void RollbackRegGenerator_ProducesValidUndoScript()
    {
        var (before, after) = DemoSnapshotFactory.CreateInstallerDemoSnapshots();
        var report = SnapshotDiffEngine.Compare(before, after);

        var reg = RollbackRegGenerator.Generate(report);

        Assert.StartsWith("Windows Registry Editor Version 5.00", reg);
        // Deletes added keys
        Assert.Contains(@"[-HKEY_CURRENT_USER\Software\AcmeSuite]", reg);
        Assert.Contains(@"[-HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Uninstall\AcmeSuite]", reg);
        // Deletes added autostart value on existing Run key
        Assert.Contains("\"AcmeUpdaterAgent\"=-", reg);
        // Restores modified DWORD back to 0x0000003c
        Assert.Contains("\"CheckIntervalMinutes\"=dword:0000003c", reg);
        // Recreates deleted LegacyTool key & values
        Assert.Contains(@"[HKEY_CURRENT_USER\Software\LegacyTool]", reg);
        Assert.Contains("\"InstallPath\"=\"C:\\\\Program Files\\\\LegacyTool\"", reg);
    }

    [Fact]
    public void RegFileParser_ParsesVersion5Export_AndDiffsCleanly()
    {
        const string beforeReg = """
            Windows Registry Editor Version 5.00

            [HKEY_CURRENT_USER\Software\SampleApp]
            "Version"="1.0"
            "Enabled"=dword:00000001
            "OldFlag"="remove-me"
            """;

        const string afterReg = """
            Windows Registry Editor Version 5.00

            [HKEY_CURRENT_USER\Software\SampleApp]
            "Version"="2.0"
            "Enabled"=dword:00000001
            "NewFeature"="active"

            [HKEY_CURRENT_USER\Software\Microsoft\Windows\CurrentVersion\Run]
            "SampleAppHelper"="C:\\Program Files\\SampleApp\\helper.exe"
            """;

        var beforeSnap = RegFileParser.ParseText(beforeReg, "Before .reg");
        var afterSnap = RegFileParser.ParseText(afterReg, "After .reg");
        var diff = SnapshotDiffEngine.Compare(beforeSnap, afterSnap);

        Assert.Equal(1, diff.Summary.ModifiedValues);
        Assert.Equal(1, diff.Summary.RemovedValues);
        Assert.Equal(2, diff.Summary.AddedValues);
        Assert.Equal(1, diff.Summary.AddedKeys);
        Assert.Equal(2, diff.Summary.PersistenceAlerts); // Run key + SampleAppHelper value
    }

    [Fact]
    public void JsonStoreAndHtmlReporter_RoundTripSnapshotAndRenderReport()
    {
        var tmpDir = Path.Combine(Path.GetTempPath(), $"rt-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        try
        {
            var (before, after) = DemoSnapshotFactory.CreateInstallerDemoSnapshots();
            var snapPath = Path.Combine(tmpDir, "before.rtsnap.json");
            JsonSnapshotStore.SaveSnapshot(before, snapPath);

            var reloaded = JsonSnapshotStore.LoadSnapshot(snapPath);
            Assert.Equal(before.TotalKeys, reloaded.TotalKeys);
            Assert.Equal(before.TotalValues, reloaded.TotalValues);

            var report = SnapshotDiffEngine.Compare(reloaded, after);
            var htmlPath = HtmlDiffReporter.WriteToFile(report, Path.Combine(tmpDir, "diff.html"));
            var regPath = RollbackRegGenerator.WriteToFile(report, Path.Combine(tmpDir, "rollback.reg"));

            Assert.True(File.Exists(htmlPath));
            Assert.True(File.Exists(regPath));
            Assert.Contains("RegistryTime Diff Report", File.ReadAllText(htmlPath));
            Assert.Contains("AcmeUpdaterAgent", File.ReadAllText(htmlPath));
        }
        finally
        {
            if (Directory.Exists(tmpDir)) Directory.Delete(tmpDir, recursive: true);
        }
    }

    [Fact]
    public void PresetNormalizer_ExpandsShortHiveAliases()
    {
        Assert.Equal(@"HKEY_CURRENT_USER\Software\Test", RegistryPresets.NormalizeHivePrefix(@"HKCU\Software\Test"));
        Assert.Equal(@"HKEY_LOCAL_MACHINE\SOFTWARE\Test", RegistryPresets.NormalizeHivePrefix(@"HKLM\SOFTWARE\Test\"));
    }
}
