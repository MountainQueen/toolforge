using RegistryTime.Core.Capture;
using RegistryTime.Core.Models;

namespace RegistryTime.Core.Diff;

/// <summary>
/// Compares two Windows Registry snapshots (Before vs After) and classifies every added/removed key,
/// added/removed/modified value, and security/autostart persistence alert.
/// </summary>
public static class SnapshotDiffEngine
{
    private static readonly (string Fragment, string Tag, string Note)[] PersistenceWatchRules =
    [
        (@"\CurrentVersion\RunOnce", "AUTOSTART", "Modifies Windows RunOnce startup persistence key."),
        (@"\CurrentVersion\Run", "AUTOSTART", "Modifies Windows Run startup persistence key (launches automatically on logon)."),
        (@"\CurrentControlSet\Services\", "SERVICE", "Adds or alters a Windows Service / driver registration."),
        (@"\Image File Execution Options\", "IFEO-HOOK", "Modifies Image File Execution Options (debugger hijacking vector)."),
        (@"\Windows NT\CurrentVersion\Winlogon", "WINLOGON", "Alters Windows logon shell/userinit execution."),
        (@"\AppInit_DLLs", "DLL-INJECT", "Modifies AppInit_DLLs global DLL injection list."),
        (@"\shell\open\command", "FILE-ASSOC", "Changes shell command handler / file type association."),
        (@"\CurrentVersion\Uninstall", "INSTALLER", "Registers or modifies Add/Remove Programs uninstall metadata.")
    ];

    public static RegistryDiffReport Compare(RegistrySnapshot before, RegistrySnapshot after)
    {
        var entries = new List<DiffEntry>();

        int addedKeys = 0;
        int removedKeys = 0;
        int addedValues = 0;
        int removedValues = 0;
        int modifiedValues = 0;

        // 1. Detect Added Keys & Values in Added Keys, plus Value Changes in Existing Keys
        foreach (var (keyPath, afterKey) in after.Keys)
        {
            var (riskTag, riskNote) = DetectRisk(keyPath);

            if (!before.Keys.TryGetValue(keyPath, out var beforeKey))
            {
                addedKeys++;
                entries.Add(new DiffEntry(
                    Change: ChangeKind.Added,
                    TargetKind: DiffTargetKind.Key,
                    KeyPath: keyPath,
                    ValueName: null,
                    OldKind: null,
                    NewKind: null,
                    OldValue: null,
                    NewValue: $"{afterKey.Values.Count} value(s)",
                    OldRawBase64: null,
                    NewRawBase64: null,
                    RiskTag: riskTag,
                    RiskNote: riskNote
                ));

                foreach (var (_, afterVal) in afterKey.Values)
                {
                    addedValues++;
                    entries.Add(new DiffEntry(
                        Change: ChangeKind.Added,
                        TargetKind: DiffTargetKind.Value,
                        KeyPath: keyPath,
                        ValueName: afterVal.Name,
                        OldKind: null,
                        NewKind: afterVal.Kind,
                        OldValue: null,
                        NewValue: afterVal.FormattedValue,
                        OldRawBase64: null,
                        NewRawBase64: afterVal.RawBase64,
                        RiskTag: riskTag,
                        RiskNote: riskNote
                    ));
                }
                continue;
            }

            // Key exists in both snapshots -> diff its values
            foreach (var (valName, afterVal) in afterKey.Values)
            {
                if (!beforeKey.Values.TryGetValue(valName, out var beforeVal))
                {
                    addedValues++;
                    entries.Add(new DiffEntry(
                        Change: ChangeKind.Added,
                        TargetKind: DiffTargetKind.Value,
                        KeyPath: keyPath,
                        ValueName: valName,
                        OldKind: null,
                        NewKind: afterVal.Kind,
                        OldValue: null,
                        NewValue: afterVal.FormattedValue,
                        OldRawBase64: null,
                        NewRawBase64: afterVal.RawBase64,
                        RiskTag: riskTag,
                        RiskNote: riskNote
                    ));
                }
                else if (beforeVal.Kind != afterVal.Kind ||
                         !string.Equals(beforeVal.FormattedValue, afterVal.FormattedValue, StringComparison.Ordinal))
                {
                    modifiedValues++;
                    entries.Add(new DiffEntry(
                        Change: ChangeKind.Modified,
                        TargetKind: DiffTargetKind.Value,
                        KeyPath: keyPath,
                        ValueName: valName,
                        OldKind: beforeVal.Kind,
                        NewKind: afterVal.Kind,
                        OldValue: beforeVal.FormattedValue,
                        NewValue: afterVal.FormattedValue,
                        OldRawBase64: beforeVal.RawBase64,
                        NewRawBase64: afterVal.RawBase64,
                        RiskTag: riskTag,
                        RiskNote: riskNote
                    ));
                }
            }

            foreach (var (valName, beforeVal) in beforeKey.Values)
            {
                if (!afterKey.Values.ContainsKey(valName))
                {
                    removedValues++;
                    entries.Add(new DiffEntry(
                        Change: ChangeKind.Removed,
                        TargetKind: DiffTargetKind.Value,
                        KeyPath: keyPath,
                        ValueName: valName,
                        OldKind: beforeVal.Kind,
                        NewKind: null,
                        OldValue: beforeVal.FormattedValue,
                        NewValue: null,
                        OldRawBase64: beforeVal.RawBase64,
                        NewRawBase64: null,
                        RiskTag: riskTag,
                        RiskNote: riskNote
                    ));
                }
            }
        }

        // 2. Detect Removed Keys
        foreach (var (keyPath, beforeKey) in before.Keys)
        {
            if (after.Keys.ContainsKey(keyPath)) continue;

            var (riskTag, riskNote) = DetectRisk(keyPath);
            removedKeys++;
            entries.Add(new DiffEntry(
                Change: ChangeKind.Removed,
                TargetKind: DiffTargetKind.Key,
                KeyPath: keyPath,
                ValueName: null,
                OldKind: null,
                NewKind: null,
                OldValue: $"{beforeKey.Values.Count} value(s)",
                NewValue: null,
                OldRawBase64: null,
                NewRawBase64: null,
                RiskTag: riskTag,
                RiskNote: riskNote
            ));

            foreach (var (_, beforeVal) in beforeKey.Values)
            {
                removedValues++;
                entries.Add(new DiffEntry(
                    Change: ChangeKind.Removed,
                    TargetKind: DiffTargetKind.Value,
                    KeyPath: keyPath,
                    ValueName: beforeVal.Name,
                    OldKind: beforeVal.Kind,
                    NewKind: null,
                    OldValue: beforeVal.FormattedValue,
                    NewValue: null,
                    OldRawBase64: beforeVal.RawBase64,
                    NewRawBase64: null,
                    RiskTag: riskTag,
                    RiskNote: riskNote
                ));
            }
        }

        var ordered = entries
            .OrderBy(e => e.KeyPath, StringComparer.OrdinalIgnoreCase)
            .ThenBy(e => e.TargetKind)
            .ThenBy(e => e.ValueName ?? string.Empty, StringComparer.OrdinalIgnoreCase)
            .ToList();

        int persistenceAlerts = ordered.Count(e => e.RiskTag is "AUTOSTART" or "SERVICE" or "IFEO-HOOK" or "WINLOGON" or "DLL-INJECT");
        var roots = before.RootPaths.Union(after.RootPaths, StringComparer.OrdinalIgnoreCase).ToList();

        return new RegistryDiffReport(
            Tool: WindowsRegistryReader.ToolName,
            Version: WindowsRegistryReader.ToolVersion,
            BeforeLabel: before.Label,
            AfterLabel: after.Label,
            BeforeCapturedAtUtc: before.CapturedAtUtc,
            AfterCapturedAtUtc: after.CapturedAtUtc,
            ComparedAtUtc: DateTimeOffset.UtcNow,
            ComparedRoots: roots,
            Summary: new DiffSummary(
                AddedKeys: addedKeys,
                RemovedKeys: removedKeys,
                AddedValues: addedValues,
                RemovedValues: removedValues,
                ModifiedValues: modifiedValues,
                PersistenceAlerts: persistenceAlerts,
                TotalChanges: ordered.Count
            ),
            Entries: ordered
        );
    }

    private static (string? Tag, string? Note) DetectRisk(string keyPath)
    {
        foreach (var (fragment, tag, note) in PersistenceWatchRules)
        {
            if (keyPath.Contains(fragment, StringComparison.OrdinalIgnoreCase))
            {
                return (tag, note);
            }
        }
        return (null, null);
    }
}
