using System.Diagnostics;
using CrashLens.Core.Hooks;
using CrashLens.Core.Models;

namespace CrashLens.Core.Watch;

public sealed record WatchResult(int ExitCode, bool Crashed, CrashReport? Report);

/// <summary>
/// Launches a target process, mirrors stdout/stderr while buffering the last N lines,
/// and automatically builds a rich CrashReport if the process exits with a non-zero exit code.
/// </summary>
public static class ProcessCrashWatcher
{
    public static WatchResult RunAndWatch(
        string command,
        IReadOnlyList<string> arguments,
        string? appName = null,
        IEnumerable<string>? logFiles = null,
        bool collectOsEvents = true,
        bool mirrorOutput = true,
        int maxBufferLines = 150)
    {
        var stdOut = new Queue<string>(maxBufferLines + 1);
        var stdErr = new Queue<string>(maxBufferLines + 1);
        var sync = new object();

        var psi = new ProcessStartInfo
        {
            FileName = command,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true
        };
        foreach (var arg in arguments) psi.ArgumentList.Add(arg);

        using var proc = new Process { StartInfo = psi };

        void Enqueue(Queue<string> q, string line)
        {
            lock (sync)
            {
                if (q.Count >= maxBufferLines) q.Dequeue();
                q.Enqueue(line);
            }
        }

        proc.OutputDataReceived += (_, e) =>
        {
            if (e.Data is null) return;
            Enqueue(stdOut, e.Data);
            if (mirrorOutput) Console.Out.WriteLine(e.Data);
        };
        proc.ErrorDataReceived += (_, e) =>
        {
            if (e.Data is null) return;
            Enqueue(stdErr, e.Data);
            if (mirrorOutput) Console.Error.WriteLine(e.Data);
        };

        proc.Start();
        proc.BeginOutputReadLine();
        proc.BeginErrorReadLine();
        proc.WaitForExit();

        int exitCode = proc.ExitCode;
        if (exitCode == 0)
        {
            return new WatchResult(0, Crashed: false, Report: null);
        }

        var outLines = stdOut.ToList();
        var errLines = stdErr.ToList();
        var combinedCrashText = string.Join("\n", errLines.Count > 0 ? errLines : outLines);

        var report = CrashCaptureHook.BuildReport(
            exception: null,
            applicationName: appName ?? Path.GetFileName(command),
            triggerMode: "process-watch",
            exitCode: exitCode,
            logFiles: logFiles,
            collectOsEvents: collectOsEvents,
            stdOutTail: outLines,
            stdErrTail: errLines,
            rawCrashText: combinedCrashText);

        return new WatchResult(exitCode, Crashed: true, Report: report);
    }
}
