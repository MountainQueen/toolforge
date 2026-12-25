using SandboxWatch.Core.Models;

namespace SandboxWatch.Core.Analysis;

public static class BehaviorAnalyzer
{
    private static readonly string[] ExecutableExtensions =
        [".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".scr", ".msi", ".sh"];

    private static readonly string[] SuspiciousBinaries =
        ["powershell", "pwsh", "cmd.exe", "mshta", "wscript", "cscript", "certutil", "regsvr32", "rundll32"];

    public static (int RiskScore, string Verdict, List<BehavioralAlert> Alerts) Evaluate(IReadOnlyList<TelemetryEvent> timeline)
    {
        var alerts = new List<BehavioralAlert>();
        int score = 0;

        int fileMutations = 0;
        var droppedBins = new List<string>();

        foreach (var ev in timeline)
        {
            if (ev.Kind is TelemetryEventKind.FileCreated or TelemetryEventKind.FileModified)
            {
                fileMutations++;
                var ext = Path.GetExtension(ev.Target).ToLowerInvariant();
                if (ExecutableExtensions.Contains(ext) && !droppedBins.Contains(ev.Target, StringComparer.OrdinalIgnoreCase))
                {
                    droppedBins.Add(ev.Target);
                    alerts.Add(new BehavioralAlert(
                        "SBX-001",
                        "high",
                        $"Executable/script dropped: {Path.GetFileName(ev.Target)}",
                        $"Process wrote executable artifact `{ev.Target}` inside sandbox.",
                        28));
                    score += 28;
                }
            }

            if (ev.Kind == TelemetryEventKind.ProcessStart)
            {
                var combined = $"{ev.Target} {ev.Detail}".ToLowerInvariant();
                if (SuspiciousBinaries.Any(b => combined.Contains(b)))
                {
                    bool encoded = combined.Contains("-enc") || combined.Contains("encodedcommand");
                    alerts.Add(new BehavioralAlert(
                        "SBX-002",
                        encoded ? "critical" : "high",
                        $"Suspicious child process spawned: {ev.Target}",
                        $"Command: {ev.Detail}",
                        encoded ? 40 : 25));
                    score += encoded ? 40 : 25;
                }
            }

            if (ev.Kind == TelemetryEventKind.NetworkConnection)
            {
                bool suspiciousPort = ev.Target.EndsWith(":4444") || ev.Target.EndsWith(":1337") || ev.Target.EndsWith(":8443");
                alerts.Add(new BehavioralAlert(
                    "SBX-003",
                    suspiciousPort ? "critical" : "medium",
                    $"Outbound network activity: {ev.Target}",
                    ev.Detail,
                    suspiciousPort ? 35 : 15));
                score += suspiciousPort ? 35 : 15;
            }

            if (ev.Kind == TelemetryEventKind.RegistryWrite &&
                (ev.Target.Contains(@"\Run", StringComparison.OrdinalIgnoreCase) ||
                 ev.Target.Contains("Services", StringComparison.OrdinalIgnoreCase)))
            {
                alerts.Add(new BehavioralAlert(
                    "SBX-004",
                    "critical",
                    "Persistence registry key modified",
                    $"Target: {ev.Target} ({ev.Detail})",
                    35));
                score += 35;
            }
        }

        if (fileMutations >= 25)
        {
            alerts.Add(new BehavioralAlert(
                "SBX-005",
                "high",
                $"High-volume filesystem burst ({fileMutations} mutations)",
                "Rapid creation/modification burst detected (possible unpacker or ransomware behavior).",
                25));
            score += 25;
        }

        score = Math.Clamp(score, 0, 100);
        string verdict = score >= 60 ? "HIGH_RISK" : score >= 25 ? "SUSPICIOUS" : "CLEAN";
        return (score, verdict, alerts);
    }
}
