using RegistryTime.Core.Capture;
using RegistryTime.Core.Demo;
using RegistryTime.Core.Diff;
using RegistryTime.Core.Export;
using RegistryTime.Core.Models;

namespace RegistryTime.App;

/// <summary>
/// Flicker-free double-buffered ListView for large registry diffs.
/// </summary>
internal sealed class BufferedListView : ListView
{
    public BufferedListView()
    {
        DoubleBuffered = true;
    }
}

public sealed class MainForm : Form
{
    private static readonly Color BgDark = Color.FromArgb(15, 20, 36);
    private static readonly Color PanelDark = Color.FromArgb(22, 30, 52);
    private static readonly Color SurfaceDark = Color.FromArgb(30, 41, 68);
    private static readonly Color TextPrimary = Color.FromArgb(236, 241, 255);
    private static readonly Color TextMuted = Color.FromArgb(150, 166, 204);
    private static readonly Color AccentBlue = Color.FromArgb(56, 189, 248);
    private static readonly Color AccentGreen = Color.FromArgb(34, 197, 94);
    private static readonly Color AccentRed = Color.FromArgb(239, 68, 68);
    private static readonly Color AccentAmber = Color.FromArgb(234, 179, 8);
    private static readonly Color AccentRose = Color.FromArgb(244, 63, 94);

    private readonly WindowsRegistryReader _reader = new();
    private CancellationTokenSource? _captureCts;

    private RegistrySnapshot? _beforeSnapshot;
    private RegistrySnapshot? _afterSnapshot;
    private RegistryDiffReport? _currentReport;

    // Controls
    private readonly CheckedListBox _branchList = new();
    private readonly TextBox _customPathBox = new();
    private readonly Button _btnAddPath = new();
    private readonly Button _btnBefore = new();
    private readonly Button _btnAfter = new();
    private readonly Button _btnCancel = new();
    private readonly Button _btnDemo = new();
    private readonly Button _btnLoadBefore = new();
    private readonly Button _btnLoadAfter = new();
    private readonly Button _btnSaveBefore = new();
    private readonly Button _btnExportHtml = new();
    private readonly Button _btnExportJson = new();
    private readonly Button _btnExportRollback = new();

    private readonly Label _lblBeforeState = new();
    private readonly Label _lblAfterState = new();
    private readonly Label _lblSummary = new();

    private readonly TextBox _searchBox = new();
    private readonly ComboBox _filterCombo = new();
    private readonly BufferedListView _diffList = new();
    private readonly TextBox _detailsBox = new();
    private readonly Button _btnCopyPath = new();
    private readonly Button _btnPreviewRollback = new();

    private readonly StatusStrip _statusStrip = new();
    private readonly ToolStripStatusLabel _statusLabel = new();
    private readonly ToolStripProgressBar _progressBar = new();

    public MainForm()
    {
        Text = "RegistryTime — Windows Registry Snapshot & Diff (ToolForge)";
        MinimumSize = new Size(1120, 700);
        Size = new Size(1340, 820);
        StartPosition = FormStartPosition.CenterScreen;
        BackColor = BgDark;
        ForeColor = TextPrimary;
        Font = new Font("Segoe UI", 9.5f, FontStyle.Regular);

        BuildLayout();
        LoadPresets();
        UpdateUiState();
    }

    private void BuildLayout()
    {
        // Top Action Bar
        var topBar = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            Height = 56,
            BackColor = PanelDark,
            Padding = new Padding(12, 10, 12, 8),
            WrapContents = false,
            AutoScroll = true
        };

        ConfigureButton(_btnBefore, "1. Capture BEFORE", AccentBlue, Color.Black, 155);
        _btnBefore.Click += async (_, _) => await CaptureSnapshotAsync(isBefore: true);

        ConfigureButton(_btnAfter, "2. Capture AFTER & Diff", AccentGreen, Color.Black, 180);
        _btnAfter.Click += async (_, _) => await CaptureSnapshotAsync(isBefore: false);

        ConfigureButton(_btnCancel, "Cancel", AccentRed, Color.White, 82);
        _btnCancel.Enabled = false;
        _btnCancel.Click += (_, _) => _captureCts?.Cancel();

        ConfigureButton(_btnDemo, "Load Demo Diff", SurfaceDark, TextPrimary, 125);
        _btnDemo.Click += (_, _) => LoadDemoDiff();

        ConfigureButton(_btnExportHtml, "Export HTML", SurfaceDark, TextPrimary, 110);
        _btnExportHtml.Click += (_, _) => ExportHtml();

        ConfigureButton(_btnExportJson, "Export JSON", SurfaceDark, TextPrimary, 108);
        _btnExportJson.Click += (_, _) => ExportJson();

        ConfigureButton(_btnExportRollback, "Rollback .reg", AccentAmber, Color.Black, 118);
        _btnExportRollback.Click += (_, _) => ExportRollbackReg();

        topBar.Controls.AddRange([
            _btnBefore, _btnAfter, _btnCancel,
            _btnDemo, _btnExportHtml, _btnExportJson, _btnExportRollback
        ]);

        // Main SplitContainer (Left: Branches & Snapshot files, Right: Diff Table & Inspector)
        var mainSplit = new SplitContainer
        {
            Dock = DockStyle.Fill,
            Orientation = Orientation.Vertical,
            SplitterDistance = 320,
            BackColor = BgDark,
            Panel1MinSize = 260,
            Panel2MinSize = 600
        };

        BuildLeftSidebar(mainSplit.Panel1);
        BuildRightWorkspace(mainSplit.Panel2);

        // Status Bar
        _statusStrip.BackColor = PanelDark;
        _statusStrip.ForeColor = TextMuted;
        _statusLabel.Spring = true;
        _statusLabel.TextAlign = ContentAlignment.MiddleLeft;
        _statusLabel.Text = "Ready — Select registry branches and capture a BEFORE snapshot, then install your app and capture AFTER.";
        _progressBar.Visible = false;
        _progressBar.Style = ProgressBarStyle.Marquee;
        _progressBar.Width = 160;
        _statusStrip.Items.AddRange([_statusLabel, _progressBar]);

        Controls.Add(mainSplit);
        Controls.Add(topBar);
        Controls.Add(_statusStrip);
    }

    private void BuildLeftSidebar(SplitterPanel panel)
    {
        panel.BackColor = PanelDark;
        panel.Padding = new Padding(12);

        var title = new Label
        {
            Text = "Monitored Registry Branches",
            Dock = DockStyle.Top,
            Height = 26,
            Font = new Font("Segoe UI Semibold", 10.5f, FontStyle.Bold),
            ForeColor = TextPrimary
        };

        var customRow = new Panel { Dock = DockStyle.Top, Height = 34, Padding = new Padding(0, 4, 0, 4) };
        _customPathBox.Dock = DockStyle.Fill;
        _customPathBox.BackColor = SurfaceDark;
        _customPathBox.ForeColor = TextPrimary;
        _customPathBox.BorderStyle = BorderStyle.FixedSingle;
        _customPathBox.PlaceholderText = @"Add custom path (e.g. HKCU\Software\MyApp)";

        ConfigureButton(_btnAddPath, "+ Add", SurfaceDark, AccentBlue, 64);
        _btnAddPath.Dock = DockStyle.Right;
        _btnAddPath.Height = 26;
        _btnAddPath.Click += (_, _) => AddCustomBranch();

        customRow.Controls.Add(_customPathBox);
        customRow.Controls.Add(_btnAddPath);

        _branchList.Dock = DockStyle.Fill;
        _branchList.BackColor = BgDark;
        _branchList.ForeColor = TextPrimary;
        _branchList.BorderStyle = BorderStyle.FixedSingle;
        _branchList.CheckOnClick = true;

        // Snapshot file controls at bottom of left sidebar
        var snapBox = new Panel
        {
            Dock = DockStyle.Bottom,
            Height = 165,
            Padding = new Padding(0, 10, 0, 0),
            BackColor = PanelDark
        };

        _lblBeforeState.Dock = DockStyle.Top;
        _lblBeforeState.Height = 24;
        _lblBeforeState.ForeColor = TextMuted;
        _lblBeforeState.Text = "BEFORE: (none)";

        _lblAfterState.Dock = DockStyle.Top;
        _lblAfterState.Height = 24;
        _lblAfterState.ForeColor = TextMuted;
        _lblAfterState.Text = "AFTER:  (none)";

        var fileBtns = new FlowLayoutPanel
        {
            Dock = DockStyle.Fill,
            FlowDirection = FlowDirection.TopDown,
            WrapContents = false,
            Padding = new Padding(0, 6, 0, 0)
        };

        ConfigureButton(_btnSaveBefore, "Save BEFORE Snapshot (.json)...", SurfaceDark, TextPrimary, 285);
        _btnSaveBefore.Click += (_, _) => SaveSnapshotFile(_beforeSnapshot, "before");

        ConfigureButton(_btnLoadBefore, "Load BEFORE (.json or .reg)...", SurfaceDark, TextPrimary, 285);
        _btnLoadBefore.Click += (_, _) => LoadSnapshotFile(isBefore: true);

        ConfigureButton(_btnLoadAfter, "Load AFTER & Diff (.json or .reg)...", SurfaceDark, TextPrimary, 285);
        _btnLoadAfter.Click += (_, _) => LoadSnapshotFile(isBefore: false);

        fileBtns.Controls.AddRange([_btnSaveBefore, _btnLoadBefore, _btnLoadAfter]);
        snapBox.Controls.Add(fileBtns);
        snapBox.Controls.Add(_lblAfterState);
        snapBox.Controls.Add(_lblBeforeState);

        panel.Controls.Add(_branchList);
        panel.Controls.Add(customRow);
        panel.Controls.Add(title);
        panel.Controls.Add(snapBox);
    }

    private void BuildRightWorkspace(SplitterPanel panel)
    {
        panel.BackColor = BgDark;
        panel.Padding = new Padding(10);

        // Summary + Filter bar
        var headerBar = new Panel { Dock = DockStyle.Top, Height = 72, BackColor = BgDark };

        _lblSummary.Dock = DockStyle.Top;
        _lblSummary.Height = 28;
        _lblSummary.Font = new Font("Segoe UI Semibold", 10f, FontStyle.Bold);
        _lblSummary.ForeColor = AccentBlue;
        _lblSummary.Text = "No diff loaded yet — Capture BEFORE & AFTER snapshots or click 'Load Demo Diff'.";

        var filterRow = new Panel { Dock = DockStyle.Top, Height = 36, Padding = new Padding(0, 4, 0, 4) };
        _searchBox.Dock = DockStyle.Fill;
        _searchBox.BackColor = SurfaceDark;
        _searchBox.ForeColor = TextPrimary;
        _searchBox.BorderStyle = BorderStyle.FixedSingle;
        _searchBox.PlaceholderText = "Search by key path, value name, old/new data, or alert tag...";
        _searchBox.TextChanged += (_, _) => RefreshDiffList();

        _filterCombo.Dock = DockStyle.Right;
        _filterCombo.Width = 210;
        _filterCombo.DropDownStyle = ComboBoxStyle.DropDownList;
        _filterCombo.BackColor = SurfaceDark;
        _filterCombo.ForeColor = TextPrimary;
        _filterCombo.Items.AddRange([
            "All Changes",
            "Added Only",
            "Removed Only",
            "Modified Only",
            "Persistence / Security Alerts"
        ]);
        _filterCombo.SelectedIndex = 0;
        _filterCombo.SelectedIndexChanged += (_, _) => RefreshDiffList();

        filterRow.Controls.Add(_searchBox);
        filterRow.Controls.Add(_filterCombo);

        headerBar.Controls.Add(filterRow);
        headerBar.Controls.Add(_lblSummary);

        // Split between Diff ListView (top) and Inspector Details (bottom)
        var rightSplit = new SplitContainer
        {
            Dock = DockStyle.Fill,
            Orientation = Orientation.Horizontal,
            SplitterDistance = 420,
            BackColor = BgDark
        };

        _diffList.Dock = DockStyle.Fill;
        _diffList.View = View.Details;
        _diffList.FullRowSelect = true;
        _diffList.GridLines = false;
        _diffList.BackColor = PanelDark;
        _diffList.ForeColor = TextPrimary;
        _diffList.BorderStyle = BorderStyle.FixedSingle;
        _diffList.Columns.Add("Change", 85);
        _diffList.Columns.Add("Type", 65);
        _diffList.Columns.Add("Registry Key Path", 360);
        _diffList.Columns.Add("Value", 150);
        _diffList.Columns.Add("Old Value", 170);
        _diffList.Columns.Add("New Value", 170);
        _diffList.Columns.Add("Alert", 100);
        _diffList.SelectedIndexChanged += (_, _) => ShowSelectedDetails();

        rightSplit.Panel1.Controls.Add(_diffList);

        // Inspector Details Panel
        var detailHeader = new FlowLayoutPanel
        {
            Dock = DockStyle.Top,
            Height = 36,
            BackColor = PanelDark,
            Padding = new Padding(6, 4, 6, 4)
        };
        var detailTitle = new Label
        {
            Text = "Selected Entry Inspector",
            AutoSize = true,
            Padding = new Padding(0, 6, 12, 0),
            Font = new Font("Segoe UI Semibold", 9.5f, FontStyle.Bold),
            ForeColor = TextPrimary
        };
        ConfigureButton(_btnCopyPath, "Copy Key Path", SurfaceDark, TextPrimary, 115);
        _btnCopyPath.Height = 26;
        _btnCopyPath.Click += (_, _) => CopySelectedPath();

        ConfigureButton(_btnPreviewRollback, "Preview Rollback .reg", SurfaceDark, AccentAmber, 155);
        _btnPreviewRollback.Height = 26;
        _btnPreviewRollback.Click += (_, _) => PreviewRollbackInDetails();

        detailHeader.Controls.AddRange([detailTitle, _btnCopyPath, _btnPreviewRollback]);

        _detailsBox.Dock = DockStyle.Fill;
        _detailsBox.Multiline = true;
        _detailsBox.ReadOnly = true;
        _detailsBox.ScrollBars = ScrollBars.Both;
        _detailsBox.WordWrap = false;
        _detailsBox.BackColor = BgDark;
        _detailsBox.ForeColor = TextPrimary;
        _detailsBox.BorderStyle = BorderStyle.FixedSingle;
        _detailsBox.Font = new Font("Consolas", 9.5f, FontStyle.Regular);

        rightSplit.Panel2.Controls.Add(_detailsBox);
        rightSplit.Panel2.Controls.Add(detailHeader);

        panel.Controls.Add(rightSplit);
        panel.Controls.Add(headerBar);
    }

    private static void ConfigureButton(Button btn, string text, Color bg, Color fg, int width)
    {
        btn.Text = text;
        btn.Width = width;
        btn.Height = 32;
        btn.FlatStyle = FlatStyle.Flat;
        btn.FlatAppearance.BorderSize = 0;
        btn.BackColor = bg;
        btn.ForeColor = fg;
        btn.Font = new Font("Segoe UI Semibold", 9f, FontStyle.Bold);
        btn.Cursor = Cursors.Hand;
        btn.Margin = new Padding(0, 0, 8, 4);
    }

    private void LoadPresets()
    {
        _branchList.Items.Clear();
        foreach (var preset in RegistryPresets.CommonInstallBranches)
        {
            _branchList.Items.Add(preset.Path, preset.DefaultChecked);
        }
    }

    private void AddCustomBranch()
    {
        var normalized = RegistryPresets.NormalizeHivePrefix(_customPathBox.Text);
        if (string.IsNullOrWhiteSpace(normalized)) return;

        for (int i = 0; i < _branchList.Items.Count; i++)
        {
            if (string.Equals(_branchList.Items[i]?.ToString(), normalized, StringComparison.OrdinalIgnoreCase))
            {
                _branchList.SetItemChecked(i, true);
                _customPathBox.Clear();
                return;
            }
        }

        _branchList.Items.Add(normalized, true);
        _customPathBox.Clear();
    }

    private List<string> GetSelectedBranches() =>
        _branchList.CheckedItems.Cast<object>().Select(o => o.ToString() ?? string.Empty).Where(s => !string.IsNullOrWhiteSpace(s)).ToList();

    private async Task CaptureSnapshotAsync(bool isBefore)
    {
        var branches = GetSelectedBranches();
        if (branches.Count == 0)
        {
            MessageBox.Show(this, "Please check at least one registry branch to monitor.", "RegistryTime", MessageBoxButtons.OK, MessageBoxIcon.Warning);
            return;
        }

        _captureCts = new CancellationTokenSource();
        SetBusy(true, $"Capturing {(isBefore ? "BEFORE" : "AFTER")} snapshot...");

        var progress = new Progress<SnapshotProgress>(p =>
        {
            _statusLabel.Text = $"Scanning: {p.KeysScanned:N0} keys, {p.ValuesScanned:N0} values (denied: {p.AccessDeniedCount}) — {p.CurrentPath}";
        });

        try
        {
            var label = isBefore
                ? $"Before ({DateTime.Now:HH:mm:ss})"
                : $"After ({DateTime.Now:HH:mm:ss})";

            var snap = await _reader.CaptureAsync(branches, label, progress, _captureCts.Token);

            if (isBefore)
            {
                _beforeSnapshot = snap;
                _statusLabel.Text = $"Captured BEFORE snapshot: {snap.TotalKeys:N0} keys, {snap.TotalValues:N0} values in {snap.CaptureDurationMs} ms. Install your program, then click '2. Capture AFTER & Diff'.";
            }
            else
            {
                _afterSnapshot = snap;
                if (_beforeSnapshot is not null)
                {
                    ComputeAndDisplayDiff();
                }
                else
                {
                    _statusLabel.Text = $"Captured AFTER snapshot ({snap.TotalKeys:N0} keys). Load or capture a BEFORE snapshot to compare.";
                }
            }
        }
        catch (OperationCanceledException)
        {
            _statusLabel.Text = "Snapshot capture cancelled.";
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, ex.Message, "Registry Capture Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
            _statusLabel.Text = $"Error: {ex.Message}";
        }
        finally
        {
            _captureCts?.Dispose();
            _captureCts = null;
            SetBusy(false);
            UpdateUiState();
        }
    }

    private void LoadDemoDiff()
    {
        (_beforeSnapshot, _afterSnapshot) = DemoSnapshotFactory.CreateInstallerDemoSnapshots();
        ComputeAndDisplayDiff();
        _statusLabel.Text = "Loaded synthetic AcmeSuite installer demo diff (shows Added, Removed, Modified, and Autostart alerts).";
        UpdateUiState();
    }

    private void ComputeAndDisplayDiff()
    {
        if (_beforeSnapshot is null || _afterSnapshot is null) return;
        _currentReport = SnapshotDiffEngine.Compare(_beforeSnapshot, _afterSnapshot);

        var s = _currentReport.Summary;
        _lblSummary.Text =
            $"Changes: {s.TotalChanges}  |  +Keys: {s.AddedKeys}  |  -Keys: {s.RemovedKeys}  |  " +
            $"+Values: {s.AddedValues}  |  -Values: {s.RemovedValues}  |  ~Modified: {s.ModifiedValues}  |  " +
            $"Persistence Alerts: {s.PersistenceAlerts}";

        RefreshDiffList();
    }

    private void RefreshDiffList()
    {
        _diffList.BeginUpdate();
        try
        {
            _diffList.Items.Clear();
            if (_currentReport is null) return;

            var q = _searchBox.Text.Trim();
            var filterIdx = _filterCombo.SelectedIndex;

            foreach (var entry in _currentReport.Entries)
            {
                bool matchesFilter = filterIdx switch
                {
                    1 => entry.Change == ChangeKind.Added,
                    2 => entry.Change == ChangeKind.Removed,
                    3 => entry.Change == ChangeKind.Modified,
                    4 => entry.RiskTag is not null,
                    _ => true
                };
                if (!matchesFilter) continue;

                if (!string.IsNullOrEmpty(q))
                {
                    bool hit = entry.KeyPath.Contains(q, StringComparison.OrdinalIgnoreCase) ||
                               (entry.ValueName?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false) ||
                               (entry.OldValue?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false) ||
                               (entry.NewValue?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false) ||
                               (entry.RiskTag?.Contains(q, StringComparison.OrdinalIgnoreCase) ?? false);
                    if (!hit) continue;
                }

                var item = new ListViewItem(entry.Change.ToString().ToUpperInvariant())
                {
                    Tag = entry,
                    ForeColor = entry.Change switch
                    {
                        ChangeKind.Added => AccentGreen,
                        ChangeKind.Removed => AccentRed,
                        _ => AccentAmber
                    }
                };
                item.SubItems.Add(entry.TargetKind.ToString());
                item.SubItems.Add(entry.KeyPath);
                item.SubItems.Add(entry.ValueName ?? "(Key)");
                item.SubItems.Add(Truncate(entry.OldValue));
                item.SubItems.Add(Truncate(entry.NewValue));
                item.SubItems.Add(entry.RiskTag ?? string.Empty);

                if (entry.RiskTag is "AUTOSTART" or "SERVICE" or "IFEO-HOOK" or "WINLOGON" or "DLL-INJECT")
                {
                    item.BackColor = Color.FromArgb(55, 22, 36);
                    item.ForeColor = AccentRose;
                }

                _diffList.Items.Add(item);
            }
        }
        finally
        {
            _diffList.EndUpdate();
        }
    }

    private void ShowSelectedDetails()
    {
        if (_diffList.SelectedItems.Count == 0 || _diffList.SelectedItems[0].Tag is not DiffEntry e)
        {
            return;
        }

        var lines = new List<string>
        {
            $"Change      : {e.Change.ToString().ToUpperInvariant()} ({e.TargetKind})",
            $"Key Path    : {e.KeyPath}",
            $"Value Name  : {e.ValueName ?? "(Registry Key)"}",
            $"Old Type    : {e.OldKind?.ToString() ?? "—"}",
            $"New Type    : {e.NewKind?.ToString() ?? "—"}"
        };

        if (e.RiskTag is not null)
        {
            lines.Add($"ALERT [{e.RiskTag}]: {e.RiskNote}");
        }

        lines.Add(string.Empty);
        lines.Add("--- OLD VALUE (BEFORE) ---");
        lines.Add(e.OldValue ?? "(did not exist)");
        lines.Add(string.Empty);
        lines.Add("--- NEW VALUE (AFTER) ---");
        lines.Add(e.NewValue ?? "(removed)");

        _detailsBox.Text = string.Join(Environment.NewLine, lines);
    }

    private void CopySelectedPath()
    {
        if (_diffList.SelectedItems.Count == 0 || _diffList.SelectedItems[0].Tag is not DiffEntry e) return;
        Clipboard.SetText(e.KeyPath);
        _statusLabel.Text = $"Copied key path: {e.KeyPath}";
    }

    private void PreviewRollbackInDetails()
    {
        if (_currentReport is null) return;
        _detailsBox.Text = RollbackRegGenerator.Generate(_currentReport);
        _statusLabel.Text = "Previewing Rollback .reg script in inspector pane.";
    }

    private void SaveSnapshotFile(RegistrySnapshot? snapshot, string defaultPrefix)
    {
        if (snapshot is null) return;
        using var dlg = new SaveFileDialog
        {
            Filter = "RegistryTime Snapshot (*.rtsnap.json)|*.rtsnap.json|JSON Files (*.json)|*.json",
            FileName = $"{defaultPrefix}-{DateTime.Now:yyyyMMdd-HHmmss}.rtsnap.json"
        };
        if (dlg.ShowDialog(this) == DialogResult.OK)
        {
            JsonSnapshotStore.SaveSnapshot(snapshot, dlg.FileName);
            _statusLabel.Text = $"Snapshot saved to {dlg.FileName}";
        }
    }

    private void LoadSnapshotFile(bool isBefore)
    {
        using var dlg = new OpenFileDialog
        {
            Filter = "Snapshots & Reg Files (*.rtsnap.json;*.json;*.reg)|*.rtsnap.json;*.json;*.reg|All Files (*.*)|*.*"
        };
        if (dlg.ShowDialog(this) != DialogResult.OK) return;

        try
        {
            var snap = Program.LoadAnySnapshot(dlg.FileName);
            if (isBefore) _beforeSnapshot = snap;
            else _afterSnapshot = snap;

            if (_beforeSnapshot is not null && _afterSnapshot is not null)
            {
                ComputeAndDisplayDiff();
            }
            _statusLabel.Text = $"Loaded {(isBefore ? "BEFORE" : "AFTER")} snapshot from {Path.GetFileName(dlg.FileName)} ({snap.TotalKeys:N0} keys).";
            UpdateUiState();
        }
        catch (Exception ex)
        {
            MessageBox.Show(this, $"Failed to load snapshot: {ex.Message}", "Load Error", MessageBoxButtons.OK, MessageBoxIcon.Error);
        }
    }

    private void ExportHtml()
    {
        if (_currentReport is null) return;
        using var dlg = new SaveFileDialog
        {
            Filter = "HTML Report (*.html)|*.html",
            FileName = $"registry-diff-{DateTime.Now:yyyyMMdd-HHmmss}.html"
        };
        if (dlg.ShowDialog(this) == DialogResult.OK)
        {
            var path = HtmlDiffReporter.WriteToFile(_currentReport, dlg.FileName);
            _statusLabel.Text = $"HTML diff report saved to {path}";
        }
    }

    private void ExportJson()
    {
        if (_currentReport is null) return;
        using var dlg = new SaveFileDialog
        {
            Filter = "JSON Report (*.json)|*.json",
            FileName = $"registry-diff-{DateTime.Now:yyyyMMdd-HHmmss}.json"
        };
        if (dlg.ShowDialog(this) == DialogResult.OK)
        {
            var path = JsonSnapshotStore.SaveReport(_currentReport, dlg.FileName);
            _statusLabel.Text = $"JSON diff report saved to {path}";
        }
    }

    private void ExportRollbackReg()
    {
        if (_currentReport is null) return;
        using var dlg = new SaveFileDialog
        {
            Filter = "Windows Registry Script (*.reg)|*.reg",
            FileName = $"rollback-{DateTime.Now:yyyyMMdd-HHmmss}.reg"
        };
        if (dlg.ShowDialog(this) == DialogResult.OK)
        {
            var path = RollbackRegGenerator.WriteToFile(_currentReport, dlg.FileName);
            _statusLabel.Text = $"Rollback .reg script saved to {path} (review before importing!)";
        }
    }

    private void SetBusy(bool busy, string? message = null)
    {
        _btnBefore.Enabled = !busy;
        _btnAfter.Enabled = !busy;
        _btnDemo.Enabled = !busy;
        _btnCancel.Enabled = busy;
        _progressBar.Visible = busy;
        if (message is not null) _statusLabel.Text = message;
    }

    private void UpdateUiState()
    {
        _lblBeforeState.Text = _beforeSnapshot is null
            ? "BEFORE: (none)"
            : $"BEFORE: {_beforeSnapshot.Label} ({_beforeSnapshot.TotalKeys:N0} keys)";
        _lblBeforeState.ForeColor = _beforeSnapshot is null ? TextMuted : AccentBlue;

        _lblAfterState.Text = _afterSnapshot is null
            ? "AFTER:  (none)"
            : $"AFTER:  {_afterSnapshot.Label} ({_afterSnapshot.TotalKeys:N0} keys)";
        _lblAfterState.ForeColor = _afterSnapshot is null ? TextMuted : AccentGreen;

        bool hasDiff = _currentReport is not null;
        _btnSaveBefore.Enabled = _beforeSnapshot is not null;
        _btnExportHtml.Enabled = hasDiff;
        _btnExportJson.Enabled = hasDiff;
        _btnExportRollback.Enabled = hasDiff;
        _btnPreviewRollback.Enabled = hasDiff;
    }

    private static string Truncate(string? value, int max = 90)
    {
        if (string.IsNullOrEmpty(value)) return string.Empty;
        var flat = value.Replace("\r", "").Replace("\n", " ↵ ");
        return flat.Length <= max ? flat : flat[..(max - 1)] + "…";
    }
}
