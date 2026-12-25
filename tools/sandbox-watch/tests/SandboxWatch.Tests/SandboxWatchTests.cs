using SandboxWatch.Core.Export;
using SandboxWatch.Core.Monitors;
using Xunit;

namespace SandboxWatch.Tests;

public sealed class SandboxWatchTests
{
    [Fact]
    public void DemoReport_DetectsHighRiskBehavioralChain()
    {
        var report = SandboxMonitor.BuildDemoReport();
        Assert.Equal("HIGH_RISK", report.Verdict);
        Assert.Equal(100, report.RiskScore);
        Assert.Contains(report.Alerts, a => a.RuleId == "SBX-001"); // dropped DLL
        Assert.Contains(report.Alerts, a => a.RuleId == "SBX-002"); // encoded powershell
        Assert.Contains(report.Alerts, a => a.RuleId == "SBX-003"); // outbound beacon
        Assert.Contains(report.Alerts, a => a.RuleId == "SBX-004"); // persistence Run key

        var html = SandboxReporter.RenderHtml(report);
        Assert.Contains("SandboxWatch Behavioral Report", html);
    }

    [Fact]
    public void LiveSandboxWatch_CapturesChildProcessAndDroppedScript()
    {
        var sandboxDir = Path.Combine(Path.GetTempPath(), $"sbx-live-{Guid.NewGuid():N}");
        Directory.CreateDirectory(sandboxDir);
        try
        {
            var shell = OperatingSystem.IsWindows() ? "cmd.exe" : "/bin/sh";
            string[] args = OperatingSystem.IsWindows()
                ? ["/c", "echo test > dropped.ps1"]
                : ["-c", "echo '#!/bin/sh' > dropped.sh && echo 'ok' > notes.txt"];

            var report = SandboxMonitor.RunAndWatch(sandboxDir, shell, args, timeoutMs: 10000);
            Assert.Equal(0, report.ExitCode);
            Assert.Contains(report.Timeline, e => e.Kind == Core.Models.TelemetryEventKind.ProcessStart);
            Assert.Contains(report.Alerts, a => a.RuleId == "SBX-001"); // dropped .sh/.ps1
            Assert.NotEqual("CLEAN", report.Verdict);
        }
        finally
        {
            if (Directory.Exists(sandboxDir)) Directory.Delete(sandboxDir, recursive: true);
        }
    }

    [Fact]
    public void Cli_DemoWithFailOnRisk_ReturnsExitCode1()
    {
        int code = SandboxWatch.Cli.Program.Main(["--demo", "--no-color", "--fail-on-risk", "50"]);
        Assert.Equal(1, code);
    }
}
