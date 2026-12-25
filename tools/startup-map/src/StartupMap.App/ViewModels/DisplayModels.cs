using StartupMap.Core.Models;

namespace StartupMap.App.ViewModels;

public sealed record StartupMapRow(
    StartupEntry Entry,
    StartupChangeKind ChangeKind)
{
    public string MechanismLabel => Entry.Mechanism switch
    {
        StartupMechanism.RegistryRun => "Run Key",
        StartupMechanism.RegistryRunOnce => "RunOnce Key",
        StartupMechanism.StartupFolder => "Startup Folder",
        StartupMechanism.ScheduledTask => "Scheduled Task",
        StartupMechanism.WindowsService => "Windows Service",
        _ => Entry.Mechanism.ToString()
    };

    public string ScopeLabel => Entry.Scope == StartupScope.CurrentUser ? "User" : "Machine";
    public string Name => Entry.Name;
    public string Command => Entry.Command;
    public string Location => Entry.Location;
    public string ChangeBadge => ChangeKind == StartupChangeKind.Unchanged ? "—" : ChangeKind.ToString().ToUpperInvariant();
    public string RiskBadge => Entry.Risk.ToString().ToUpperInvariant();
}

public sealed record StartupDiffRow(StartupDiffEntry Diff)
{
    public string ChangeBadge => Diff.Change.ToString().ToUpperInvariant();
    public string MechanismLabel => Diff.Mechanism.ToString();
    public string Name => Diff.Name;
    public string OldCommand => Diff.OldCommand ?? "—";
    public string NewCommand => Diff.NewCommand ?? "—";
    public string RiskBadge => Diff.Risk.ToString().ToUpperInvariant();
    public string Note => Diff.RiskReason ?? Diff.Location;
}
