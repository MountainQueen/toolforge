using StartupMap.Core.Analysis;
using StartupMap.Core.Collectors;
using StartupMap.Core.Demo;
using StartupMap.Core.Diff;
using StartupMap.Core.Export;
using StartupMap.Core.Models;
using StartupMap.Core.Storage;
using Xunit;

namespace StartupMap.Tests;

public sealed class StartupMapTests
{
    [Fact]
    public void DiffEngine_DetectsAddedRemovedModified_AndCountsByMechanism()
    {
        var (prev, curr) = StartupDemoFactory.CreateDemoSnapshots();
        var report = StartupDiffEngine.Compare(prev, curr);

        Assert.Equal(8, report.Summary.TotalCurrent);
        Assert.Equal(3, report.Summary.RunKeyCount);
        Assert.Equal(1, report.Summary.StartupFolderCount);
        Assert.Equal(2, report.Summary.ScheduledTaskCount);
        Assert.Equal(2, report.Summary.WindowsServiceCount);

        Assert.Equal(3, report.Summary.AddedCount);
        Assert.Equal(1, report.Summary.RemovedCount);
        Assert.Equal(1, report.Summary.ModifiedCount);
        Assert.Equal(1, report.Summary.SuspiciousCount);

        Assert.Contains(report.Changes, c => c.Change == StartupChangeKind.Added && c.Name == "TempHealthCheck" && c.Risk == RiskLevel.Suspicious);
        Assert.Contains(report.Changes, c => c.Change == StartupChangeKind.Removed && c.Name == "OldUpdater");
        Assert.Contains(report.Changes, c => c.Change == StartupChangeKind.Modified && c.Name == "Slack.lnk");
    }

    [Fact]
    public void RiskAnalyzer_FlagsEncodedPowerShell_TempPaths_AndLolBins()
    {
        var (lvl1, _) = StartupRiskAnalyzer.Evaluate("powershell.exe -EncodedCommand SQBFAFgA", StartupMechanism.ScheduledTask);
        var (lvl2, _) = StartupRiskAnalyzer.Evaluate(@"C:\Users\Dev\AppData\Local\Temp\helper.exe", StartupMechanism.RegistryRun);
        var (lvl3, _) = StartupRiskAnalyzer.Evaluate(@"mshta.exe https://example.invalid/run.hta", StartupMechanism.RegistryRun);
        var (lvl4, _) = StartupRiskAnalyzer.Evaluate(@"C:\Program Files\App\app.exe --tray", StartupMechanism.RegistryRun);

        Assert.Equal(RiskLevel.Suspicious, lvl1);
        Assert.Equal(RiskLevel.Suspicious, lvl2);
        Assert.Equal(RiskLevel.Suspicious, lvl3);
        Assert.Equal(RiskLevel.Normal, lvl4);
    }

    [Fact]
    public void SchtasksCsvParser_ParsesStartupTasksAndHandlesQuotedCommas()
    {
        const string csv = """
            "HostName","TaskName","Next Run Time","Status","Logon Mode","Last Run Time","Last Result","Author","Task To Run","Schedule Type"
            "WIN11","\MyUpdater","N/A","Ready","Interactive only","N/A","0","Acme, Inc.","C:\Program Files\Acme\up.exe --quiet","At logon time"
            "WIN11","\DailyCleanup","03:00","Ready","Interactive only","N/A","0","Microsoft","C:\Windows\clean.exe","Daily"
            "WIN11","\BootMonitor","N/A","Disabled","Background","N/A","0","Dev","powershell -enc AAAAAAAAAAAAAAAAAAAA","At startup"
            """;

        var tasks = SchtasksCsvParser.Parse(csv);
        Assert.Equal(2, tasks.Count);
        Assert.Contains(tasks, t => t.Name == "MyUpdater" && t.Enabled && t.Risk == RiskLevel.Normal);
        Assert.Contains(tasks, t => t.Name == "BootMonitor" && !t.Enabled && t.Risk == RiskLevel.Suspicious);
    }

    [Fact]
    public void SnapshotStore_AndHtmlExporter_RoundTripCleanly()
    {
        var tmpDir = Path.Combine(Path.GetTempPath(), $"sm-test-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tmpDir);
        try
        {
            var (prev, curr) = StartupDemoFactory.CreateDemoSnapshots();
            var baselinePath = Path.Combine(tmpDir, "baseline.json");
            SnapshotStore.SaveSnapshot(prev, baselinePath);

            var loaded = SnapshotStore.TryLoadSnapshot(baselinePath);
            Assert.NotNull(loaded);
            Assert.Equal(prev.Entries.Count, loaded.Entries.Count);

            var report = StartupDiffEngine.Compare(loaded, curr);
            var htmlPath = StartupHtmlExporter.WriteToFile(report, Path.Combine(tmpDir, "startup-map.html"));
            var jsonPath = SnapshotStore.SaveReportJson(report, Path.Combine(tmpDir, "startup-map.json"));

            Assert.True(File.Exists(htmlPath));
            Assert.True(File.Exists(jsonPath));
            Assert.Contains("StartupMap Visual Report", File.ReadAllText(htmlPath));
            Assert.Contains("TempHealthCheck", File.ReadAllText(htmlPath));
        }
        finally
        {
            if (Directory.Exists(tmpDir)) Directory.Delete(tmpDir, recursive: true);
        }
    }
}
