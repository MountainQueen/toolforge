using StartupMap.Core.Collectors;
using StartupMap.Core.Models;

namespace StartupMap.Core.Diff;

/// <summary>
/// Compares the current Windows startup snapshot against the previous saved baseline
/// to show every Added, Removed, or Modified autostart item since the last run.
/// </summary>
public static class StartupDiffEngine
{
    public static StartupDiffReport Compare(StartupSnapshot? previous, StartupSnapshot current)
    {
        var changes = new List<StartupDiffEntry>();

        if (previous is not null)
        {
            var prevMap = previous.Entries.ToDictionary(e => e.Id, StringComparer.OrdinalIgnoreCase);
            var currMap = current.Entries.ToDictionary(e => e.Id, StringComparer.OrdinalIgnoreCase);

            foreach (var curr in current.Entries)
            {
                if (!prevMap.TryGetValue(curr.Id, out var prev))
                {
                    changes.Add(new StartupDiffEntry(
                        Change: StartupChangeKind.Added,
                        Id: curr.Id,
                        Mechanism: curr.Mechanism,
                        Scope: curr.Scope,
                        Name: curr.Name,
                        Location: curr.Location,
                        OldCommand: null,
                        NewCommand: curr.Command,
                        OldEnabled: null,
                        NewEnabled: curr.Enabled,
                        Risk: curr.Risk,
                        RiskReason: curr.RiskReason
                    ));
                }
                else if (!string.Equals(prev.Command, curr.Command, StringComparison.OrdinalIgnoreCase) ||
                         prev.Enabled != curr.Enabled ||
                         !string.Equals(prev.Location, curr.Location, StringComparison.OrdinalIgnoreCase))
                {
                    changes.Add(new StartupDiffEntry(
                        Change: StartupChangeKind.Modified,
                        Id: curr.Id,
                        Mechanism: curr.Mechanism,
                        Scope: curr.Scope,
                        Name: curr.Name,
                        Location: curr.Location,
                        OldCommand: prev.Command,
                        NewCommand: curr.Command,
                        OldEnabled: prev.Enabled,
                        NewEnabled: curr.Enabled,
                        Risk: curr.Risk,
                        RiskReason: curr.RiskReason
                    ));
                }
            }

            foreach (var prev in previous.Entries)
            {
                if (!currMap.ContainsKey(prev.Id))
                {
                    changes.Add(new StartupDiffEntry(
                        Change: StartupChangeKind.Removed,
                        Id: prev.Id,
                        Mechanism: prev.Mechanism,
                        Scope: prev.Scope,
                        Name: prev.Name,
                        Location: prev.Location,
                        OldCommand: prev.Command,
                        NewCommand: null,
                        OldEnabled: prev.Enabled,
                        NewEnabled: null,
                        Risk: prev.Risk,
                        RiskReason: prev.RiskReason
                    ));
                }
            }
        }

        var orderedChanges = changes
            .OrderByDescending(c => c.Risk)
            .ThenBy(c => c.Change)
            .ThenBy(c => c.Name, StringComparer.OrdinalIgnoreCase)
            .ToList();

        var summary = new StartupDiffSummary(
            TotalCurrent: current.Entries.Count,
            RunKeyCount: current.Entries.Count(e => e.Mechanism is StartupMechanism.RegistryRun or StartupMechanism.RegistryRunOnce),
            StartupFolderCount: current.Entries.Count(e => e.Mechanism == StartupMechanism.StartupFolder),
            ScheduledTaskCount: current.Entries.Count(e => e.Mechanism == StartupMechanism.ScheduledTask),
            WindowsServiceCount: current.Entries.Count(e => e.Mechanism == StartupMechanism.WindowsService),
            AddedCount: orderedChanges.Count(c => c.Change == StartupChangeKind.Added),
            RemovedCount: orderedChanges.Count(c => c.Change == StartupChangeKind.Removed),
            ModifiedCount: orderedChanges.Count(c => c.Change == StartupChangeKind.Modified),
            SuspiciousCount: current.Entries.Count(e => e.Risk == RiskLevel.Suspicious)
        );

        return new StartupDiffReport(
            Tool: WindowsStartupCollector.ToolName,
            Version: WindowsStartupCollector.ToolVersion,
            ComparedAtUtc: DateTimeOffset.UtcNow,
            PreviousCapturedAtUtc: previous?.CapturedAtUtc,
            CurrentCapturedAtUtc: current.CapturedAtUtc,
            MachineName: current.MachineName,
            Summary: summary,
            CurrentEntries: current.Entries,
            Changes: orderedChanges
        );
    }
}
