using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;
using StartupMap.App.ViewModels;
using StartupMap.Core.Collectors;
using StartupMap.Core.Demo;
using StartupMap.Core.Diff;
using StartupMap.Core.Export;
using StartupMap.Core.Models;
using StartupMap.Core.Storage;

namespace StartupMap.App;

public partial class MainWindow : Window
{
    private readonly WindowsStartupCollector _collector = new();
    private StartupSnapshot? _previousBaseline;
    private StartupSnapshot? _currentSnapshot;
    private StartupDiffReport? _currentReport;
    private string _activeFilter = "all";

    public MainWindow()
    {
        InitializeComponent();
        _previousBaseline = SnapshotStore.TryLoadSnapshot();
        if (_previousBaseline is not null)
        {
            StatusText.Text = $"Loaded previous baseline from {_previousBaseline.CapturedAtUtc.ToLocalTime():g} ({_previousBaseline.Entries.Count} items). Click 'Scan Windows Startup' to compare.";
        }
    }

    private async void BtnScan_Click(object sender, RoutedEventArgs e)
    {
        BtnScan.IsEnabled = false;
        StatusText.Text = "Scanning Registry Run keys, Startup folders, Scheduled Tasks, and Auto-Start Services...";
        try
        {
            _currentSnapshot = await _collector.CollectAsync("Live Scan");
            _currentReport = StartupDiffEngine.Compare(_previousBaseline, _currentSnapshot);
            RenderReport();
            StatusText.Text = _previousBaseline is null
                ? $"Scan complete: {_currentSnapshot.Entries.Count} startup entries found. Click 'Save as Baseline' to track future changes."
                : $"Scan complete: {_currentSnapshot.Entries.Count} entries ({_currentReport.Changes.Count} change(s) since baseline).";
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "StartupMap Scan Error", MessageBoxButton.OK, MessageBoxImage.Error);
            StatusText.Text = $"Scan failed: {ex.Message}";
        }
        finally
        {
            BtnScan.IsEnabled = true;
        }
    }

    private void BtnSaveBaseline_Click(object sender, RoutedEventArgs e)
    {
        if (_currentSnapshot is null) return;
        SnapshotStore.SaveSnapshot(_currentSnapshot);
        _previousBaseline = _currentSnapshot;
        _currentReport = StartupDiffEngine.Compare(_previousBaseline, _currentSnapshot);
        RenderReport();
        StatusText.Text = $"Saved baseline ({_currentSnapshot.Entries.Count} entries) to {SnapshotStore.DefaultBaselinePath}";
    }

    private void BtnDemo_Click(object sender, RoutedEventArgs e)
    {
        (_previousBaseline, _currentSnapshot) = StartupDemoFactory.CreateDemoSnapshots();
        _currentReport = StartupDiffEngine.Compare(_previousBaseline, _currentSnapshot);
        RenderReport();
        StatusText.Text = "Loaded demo Windows startup map showing Added, Modified, Removed entries and a Suspicious PowerShell scheduled task.";
    }

    private void BtnExportHtml_Click(object sender, RoutedEventArgs e)
    {
        if (_currentReport is null) return;
        var dlg = new SaveFileDialog
        {
            Filter = "HTML Report (*.html)|*.html",
            FileName = $"startup-map-{DateTime.Now:yyyyMMdd-HHmmss}.html"
        };
        if (dlg.ShowDialog(this) == true)
        {
            var saved = StartupHtmlExporter.WriteToFile(_currentReport, dlg.FileName);
            StatusText.Text = $"HTML report saved to {saved}";
        }
    }

    private void BtnExportJson_Click(object sender, RoutedEventArgs e)
    {
        if (_currentReport is null) return;
        var dlg = new SaveFileDialog
        {
            Filter = "JSON Report (*.json)|*.json",
            FileName = $"startup-map-{DateTime.Now:yyyyMMdd-HHmmss}.json"
        };
        if (dlg.ShowDialog(this) == true)
        {
            var saved = SnapshotStore.SaveReportJson(_currentReport, dlg.FileName);
            StatusText.Text = $"JSON report saved to {saved}";
        }
    }

    private void RenderReport()
    {
        if (_currentReport is null) return;
        var s = _currentReport.Summary;

        SubtitleText.Text = $"Machine: {_currentReport.MachineName}  ·  Scanned: {_currentReport.CurrentCapturedAtUtc.ToLocalTime():g}  ·  Baseline: {(_currentReport.PreviousCapturedAtUtc?.ToLocalTime().ToString("g") ?? "None")}";

        TileAllCount.Text = s.TotalCurrent.ToString();
        TileRunCount.Text = s.RunKeyCount.ToString();
        TileFolderCount.Text = s.StartupFolderCount.ToString();
        TileTaskCount.Text = s.ScheduledTaskCount.ToString();
        TileServiceCount.Text = s.WindowsServiceCount.ToString();
        TileDiffSummary.Text = $"{_currentReport.Changes.Count} / {s.SuspiciousCount}";

        // Update proportional distribution bar
        ColRun.Width = new GridLength(Math.Max(0.2, s.RunKeyCount), GridUnitType.Star);
        ColFolder.Width = new GridLength(Math.Max(0.2, s.StartupFolderCount), GridUnitType.Star);
        ColTask.Width = new GridLength(Math.Max(0.2, s.ScheduledTaskCount), GridUnitType.Star);
        ColService.Width = new GridLength(Math.Max(0.2, s.WindowsServiceCount), GridUnitType.Star);

        ChangesTab.Header = $"Changes Since Last Run ({_currentReport.Changes.Count})";
        DiffGrid.ItemsSource = _currentReport.Changes.Select(c => new StartupDiffRow(c)).ToList();

        BtnSaveBaseline.IsEnabled = _currentSnapshot is not null;
        BtnExportHtml.IsEnabled = true;
        BtnExportJson.IsEnabled = true;

        ApplyFilter();
    }

    private void ApplyFilter()
    {
        if (_currentReport is null) return;
        var changeMap = _currentReport.Changes.ToDictionary(c => c.Id, c => c.Change, StringComparer.OrdinalIgnoreCase);
        var q = SearchBox.Text.Trim();

        var filtered = _currentReport.CurrentEntries
            .Select(e => new StartupMapRow(e, changeMap.TryGetValue(e.Id, out var ck) ? ck : StartupChangeKind.Unchanged))
            .Where(row => _activeFilter switch
            {
                "run" => row.Entry.Mechanism is StartupMechanism.RegistryRun or StartupMechanism.RegistryRunOnce,
                "folder" => row.Entry.Mechanism == StartupMechanism.StartupFolder,
                "task" => row.Entry.Mechanism == StartupMechanism.ScheduledTask,
                "service" => row.Entry.Mechanism == StartupMechanism.WindowsService,
                "changes" => row.ChangeKind != StartupChangeKind.Unchanged || row.Entry.Risk != RiskLevel.Normal,
                _ => true
            })
            .Where(row => string.IsNullOrEmpty(q) ||
                          row.Name.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                          row.Command.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                          row.Location.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                          row.MechanismLabel.Contains(q, StringComparison.OrdinalIgnoreCase))
            .ToList();

        EntriesGrid.ItemsSource = filtered;
    }

    private void SetFilter(string filter, string label)
    {
        _activeFilter = filter;
        ActiveFilterLabel.Text = $"Filter: {label}";
        ApplyFilter();
    }

    private void FilterAll_Click(object sender, RoutedEventArgs e) => SetFilter("all", "All");
    private void FilterRunKeys_Click(object sender, RoutedEventArgs e) => SetFilter("run", "Run / RunOnce Keys");
    private void FilterFolders_Click(object sender, RoutedEventArgs e) => SetFilter("folder", "Startup Folders");
    private void FilterTasks_Click(object sender, RoutedEventArgs e) => SetFilter("task", "Scheduled Tasks");
    private void FilterServices_Click(object sender, RoutedEventArgs e) => SetFilter("service", "Auto-Start Services");
    private void FilterChanges_Click(object sender, RoutedEventArgs e)
    {
        SetFilter("changes", "Changed & Risky");
        if (_currentReport?.Changes.Count > 0) MainTabs.SelectedIndex = 1;
    }

    private void SearchBox_TextChanged(object sender, TextChangedEventArgs e) => ApplyFilter();

    private void EntriesGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (EntriesGrid.SelectedItem is not StartupMapRow row) return;
        var entry = row.Entry;
        InspectorBox.Text =
            $"Name      : {entry.Name}  [{row.MechanismLabel} / {row.ScopeLabel}]\n" +
            $"Location  : {entry.Location}\n" +
            $"Command   : {entry.Command}\n" +
            $"Detail    : {entry.Detail}\n" +
            $"Diff      : {row.ChangeBadge}\n" +
            $"Risk      : {row.RiskBadge}" + (entry.RiskReason is not null ? $" — {entry.RiskReason}" : string.Empty);
    }

    private void DiffGrid_SelectionChanged(object sender, SelectionChangedEventArgs e)
    {
        if (DiffGrid.SelectedItem is not StartupDiffRow row) return;
        var d = row.Diff;
        InspectorBox.Text =
            $"Change    : {row.ChangeBadge} ({d.Mechanism})\n" +
            $"Name      : {d.Name}\n" +
            $"Location  : {d.Location}\n" +
            $"Old Cmd   : {d.OldCommand ?? "(did not exist)"}\n" +
            $"New Cmd   : {d.NewCommand ?? "(removed)"}\n" +
            $"Risk      : {row.RiskBadge}" + (d.RiskReason is not null ? $" — {d.RiskReason}" : string.Empty);
    }

    private void BtnCopyCommand_Click(object sender, RoutedEventArgs e)
    {
        if (EntriesGrid.SelectedItem is StartupMapRow row)
        {
            Clipboard.SetText(row.Command);
            StatusText.Text = $"Copied command for {row.Name}";
        }
    }

    private void BtnCopyLocation_Click(object sender, RoutedEventArgs e)
    {
        if (EntriesGrid.SelectedItem is StartupMapRow row)
        {
            Clipboard.SetText(row.Location);
            StatusText.Text = $"Copied location for {row.Name}";
        }
    }
}
