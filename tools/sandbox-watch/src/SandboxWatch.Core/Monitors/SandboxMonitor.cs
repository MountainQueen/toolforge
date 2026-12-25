using System.Collections.Concurrent;
using System.Diagnostics;
using SandboxWatch.Core.Analysis;
using SandboxWatch.Core.Etw;
using SandboxWatch.Core.Models;

namespace SandboxWatch.Core.Monitors;

public static class SandboxMonitor
{
    public const string ToolName = "@toolforge/sandbox-watch";
    public const string ToolVersion = "1.0.0";

    public static SandboxReport RunAndWatch(
        string watchedDirectory,
        string command,
        IReadOnlyList<string> arguments,
        int timeoutMs = 30000)
    {
        var absDir = Path.GetFullPath(watchedDirectory);
        Directory.CreateDirectory(absDir);

        var startedAt = DateTimeOffset.UtcNow;
        var sw = Stopwatch.StartNew();
        var events = new ConcurrentQueue<TelemetryEvent>();

        bool etwKernel = false;
        ulong etwHandle = 0;
        var sessionName = $"ToolForge-SandboxWatch-{Guid.NewGuid():N}"[..32];

        if (OperatingSystem.IsWindows())
        {
            etwHandle = NativeEtwApi.TryStartKernelSession(sessionName);
            etwKernel = etwHandle != 0;
        }

        using var runtimeEtw = new RuntimeEtwListener(ev => events.Enqueue(ev));
        using var watcher = new FileSystemWatcher(absDir)
        {
            IncludeSubdirectories = true,
            NotifyFilter = NotifyFilters.FileName | NotifyFilters.DirectoryName | NotifyFilters.LastWrite | NotifyFilters.Size
        };

        watcher.Created += (_, e) => events.Enqueue(new TelemetryEvent(DateTimeOffset.UtcNow, TelemetryEventKind.FileCreated, "FileSystemWatcher", e.FullPath, "Created"));
        watcher.Changed += (_, e) => events.Enqueue(new TelemetryEvent(DateTimeOffset.UtcNow, TelemetryEventKind.FileModified, "FileSystemWatcher", e.FullPath, "Modified"));
        watcher.Deleted += (_, e) => events.Enqueue(new TelemetryEvent(DateTimeOffset.UtcNow, TelemetryEventKind.FileDeleted, "FileSystemWatcher", e.FullPath, "Deleted"));
        watcher.Renamed += (_, e) => events.Enqueue(new TelemetryEvent(DateTimeOffset.UtcNow, TelemetryEventKind.FileRenamed, "FileSystemWatcher", e.FullPath, $"Renamed from {e.OldFullPath}"));
        watcher.EnableRaisingEvents = true;

        int? exitCode = null;
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = command,
                WorkingDirectory = absDir,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true
            };
            foreach (var a in arguments) psi.ArgumentList.Add(a);

            using var proc = new Process { StartInfo = psi };
            proc.Start();
            events.Enqueue(new TelemetryEvent(
                DateTimeOffset.UtcNow,
                TelemetryEventKind.ProcessStart,
                "ProcessMonitor",
                command,
                string.Join(" ", arguments),
                proc.Id));

            if (!proc.WaitForExit(timeoutMs))
            {
                try { proc.Kill(entireProcessTree: true); } catch { }
            }
            exitCode = proc.HasExited ? proc.ExitCode : -1;
            events.Enqueue(new TelemetryEvent(
                DateTimeOffset.UtcNow,
                TelemetryEventKind.ProcessExit,
                "ProcessMonitor",
                command,
                $"Exited with code {exitCode}",
                proc.Id));

            // Allow FileSystemWatcher buffer to flush trailing events
            Thread.Sleep(150);
        }
        finally
        {
            watcher.EnableRaisingEvents = false;
            if (OperatingSystem.IsWindows() && etwHandle != 0)
            {
                NativeEtwApi.StopSession(etwHandle, sessionName);
            }
        }

        sw.Stop();
        var timeline = events.OrderBy(e => e.TimestampUtc).ToList();
        var (riskScore, verdict, alerts) = BehaviorAnalyzer.Evaluate(timeline);

        return new SandboxReport(
            Tool: ToolName,
            Version: ToolVersion,
            Mode: "live-watch",
            TargetCommand: $"{command} {string.Join(" ", arguments)}".Trim(),
            WatchedDirectory: absDir,
            EtwKernelEnabled: etwKernel,
            StartedAtUtc: startedAt,
            DurationMs: sw.ElapsedMilliseconds,
            ExitCode: exitCode,
            RiskScore: riskScore,
            Verdict: verdict,
            Timeline: timeline,
            Alerts: alerts
        );
    }

    public static SandboxReport BuildDemoReport()
    {
        var t0 = DateTimeOffset.UtcNow.AddSeconds(-4);
        var timeline = new List<TelemetryEvent>
        {
            new(t0, TelemetryEventKind.ProcessStart, "ETW-Kernel-Process", "sample-installer.exe", "--silent", 4812),
            new(t0.AddMilliseconds(320), TelemetryEventKind.FileCreated, "ETW-Kernel-File", @"C:\Sandbox\Temp\stage2.dll", "Created 48 KB PE binary", 4812),
            new(t0.AddMilliseconds(650), TelemetryEventKind.ProcessStart, "ETW-Kernel-Process", "powershell.exe", "-WindowStyle Hidden -EncodedCommand SQBFAFgA", 5104),
            new(t0.AddMilliseconds(910), TelemetryEventKind.RegistryWrite, "ETW-Kernel-Registry", @"HKCU\Software\Microsoft\Windows\CurrentVersion\Run\UpdaterSvc", @"C:\Sandbox\Temp\stage2.dll", 5104),
            new(t0.AddMilliseconds(1240), TelemetryEventKind.NetworkConnection, "ETW-Kernel-Network", "198.51.100.77:4444", "TCP SYN -> ESTABLISHED outbound beacon", 5104),
            new(t0.AddMilliseconds(2100), TelemetryEventKind.ProcessExit, "ETW-Kernel-Process", "sample-installer.exe", "Exited with code 0", 4812)
        };

        var (riskScore, verdict, alerts) = BehaviorAnalyzer.Evaluate(timeline);
        return new SandboxReport(
            Tool: ToolName,
            Version: ToolVersion,
            Mode: "demo",
            TargetCommand: "sample-installer.exe --silent",
            WatchedDirectory: @"C:\Sandbox\Temp",
            EtwKernelEnabled: true,
            StartedAtUtc: t0,
            DurationMs: 2100,
            ExitCode: 0,
            RiskScore: riskScore,
            Verdict: verdict,
            Timeline: timeline,
            Alerts: alerts
        );
    }
}
