using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.CompilerServices;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Data;
using System.Windows.Input;
using System.Windows.Threading;
using AdwareButcher.App.Views;
using AdwareButcher.Core.Data;
using AdwareButcher.Core.Match;
using AdwareButcher.Core.Models;
using AdwareButcher.Core.Scan;
using AdwareButcher.Core.Uninstall;
using AdwareButcher.Core.Update;
using AdwareButcher.Core.Util;

namespace AdwareButcher.App.Common;

public sealed class MainViewModel : INotifyPropertyChanged
{
    private readonly CollectionViewSource _collectorSource;
    private readonly CollectionViewSource _cleanupSource;
    private readonly RelayCommand _scanCommand;
    private readonly RelayCommand _cancelCommand;
    private readonly RelayCommand _uninstallCommand;
    private readonly RelayCommand _tagCommand;
    private readonly RelayCommand _exportCommand;
    private readonly RelayCommand _updateCommand;
    private readonly RelayCommand _addPortableRootCommand;
    private readonly RelayCommand _addExcludedRootCommand;
    private readonly RelayCommand _deleteRowCommand;
    private readonly RelayCommand _deleteAllPortableCommand;
    private readonly RelayCommand _addManualEntryCommand;
    private readonly RelayCommand _removeManualEntryCommand;
    private readonly RelayCommand _sniffCommand;
    private readonly RelayCommand _diagnosticCommand;
    private readonly List<string> _manualRoots = new();
    private readonly List<string> _sniffRoots = new();
    private readonly HashSet<string> _hiddenKeys = new(StringComparer.OrdinalIgnoreCase);
    private CancellationTokenSource? _cts;
    private bool _isBusy;
    private bool _showAll;
    private bool _onlyRisk;
    private bool _showSystem;
    private bool _dryRun = true;
    private bool _startupUpdateStarted;
    private string _searchText = "";
    private string _statusText = "就绪。点击“扫描本机”开始。";
    private string _progressText = "";
    private ScanResult? _lastResult;

    public MainViewModel()
    {
        Rows = new ObservableCollection<ItemRow>();
        RowsView = CollectionViewSource.GetDefaultView(Rows);
        RowsView.Filter = FilterCleaner;
        // 风险优先：建议卸载在最上，其次疑似，白名单沉底；同分按名称排序。
        RowsView.SortDescriptions.Add(new SortDescription(nameof(ItemRow.Severity), ListSortDirection.Descending));
        RowsView.SortDescriptions.Add(new SortDescription(nameof(ItemRow.Score), ListSortDirection.Descending));
        RowsView.SortDescriptions.Add(new SortDescription(nameof(ItemRow.Name), ListSortDirection.Ascending));

        _collectorSource = new CollectionViewSource { Source = Rows };
        CollectorView = _collectorSource.View;
        CollectorView.Filter = FilterCollector;
        CollectorView.SortDescriptions.Add(new SortDescription(nameof(ItemRow.Name), ListSortDirection.Ascending));

        _cleanupSource = new CollectionViewSource { Source = Rows };
        CleanupView = _cleanupSource.View;
        CleanupView.Filter = FilterCleanup;
        CleanupView.SortDescriptions.Add(new SortDescription(nameof(ItemRow.Name), ListSortDirection.Ascending));

        // Persisted user choices: folders that are always treated as portable, and
        // folders that must never be scanned as portable (installers, downloads).
        try
        {
            using var db = new LocalDatabase();
            foreach (string dir in db.GetManualPortableRoots()) ExtraPortableRoots.Add(dir);
            foreach (string dir in db.GetManualExcludedDirs()) ExcludedRoots.Add(dir);
            foreach (string dir in db.GetSniffRoots()) _sniffRoots.Add(dir);
            foreach (string key in db.GetHiddenPortableKeys()) _hiddenKeys.Add(key);
        }
        catch
        {
            // A missing/broken local database must not stop the UI from starting.
        }

        _scanCommand = new RelayCommand(async () => await ScanAsync(), () => !IsBusy);
        _cancelCommand = new RelayCommand(Cancel, () => IsBusy);
        _uninstallCommand = new RelayCommand(async () => await UninstallSelectedAsync(), () => !IsBusy);
        _tagCommand = new RelayCommand(TagSelected, () => !IsBusy);
        _exportCommand = new RelayCommand(ExportCollector, () => !IsBusy);
        _updateCommand = new RelayCommand(async () => await UpdateCatalogAsync(), () => !IsBusy);
        _addPortableRootCommand = new RelayCommand(AddPortableRoot, () => !IsBusy);
        _addExcludedRootCommand = new RelayCommand(AddExcludedRoot, () => !IsBusy);
        _deleteRowCommand = new RelayCommand(DeleteRow, _ => !IsBusy);
        _deleteAllPortableCommand = new RelayCommand(DeleteAllPortable, () => !IsBusy);
        _addManualEntryCommand = new RelayCommand(AddManualEntry, () => !IsBusy);
        _removeManualEntryCommand = new RelayCommand(RemoveManualEntry, () => !IsBusy);
        _sniffCommand = new RelayCommand(async () => await SniffAsync(), () => !IsBusy);
        _diagnosticCommand = new RelayCommand(GenerateDiagnostic);
        SelectAllCommand = new RelayCommand(() => SetCleanerSelection(true));
        ClearSelectionCommand = new RelayCommand(() => SetCleanerSelection(false));
        SelectAllCollectorCommand = new RelayCommand(() => SetCollectorSelection(true));
        ClearCollectorCommand = new RelayCommand(() => SetCollectorSelection(false));
    }

    public ObservableCollection<ItemRow> Rows { get; }

    public ICollectionView RowsView { get; }

    public ICollectionView CollectorView { get; }

    public ICollectionView CleanupView { get; }

    /// <summary>Collector verdicts shown in the “标记” column.</summary>
    public ObservableCollection<string> CollectorLabels { get; } = new() { "未知", "流氓", "正常" };

    /// <summary>User-picked folders that are scanned in addition to the automatic roots.</summary>
    public ObservableCollection<string> ExtraPortableRoots { get; } = new();

    /// <summary>Folders the user never wants to see as portable (installers/downloads).</summary>
    public ObservableCollection<string> ExcludedRoots { get; } = new();

    public string ExtraRootsText => ExtraPortableRoots.Count == 0
        ? "指定便携目录：未设置"
        : "指定便携目录：" + string.Join("；", ExtraPortableRoots.Take(3))
          + (ExtraPortableRoots.Count > 3 ? $" 等 {ExtraPortableRoots.Count} 个" : "");

    public string ExcludedRootsText => ExcludedRoots.Count == 0
        ? "不识别目录：未设置"
        : "不识别目录：" + string.Join("；", ExcludedRoots.Take(3))
          + (ExcludedRoots.Count > 3 ? $" 等 {ExcludedRoots.Count} 个" : "");

    public string SniffRootsText => _sniffRoots.Count == 0
        ? "嗅探目录：未设置（每次扫描时自动包含已保存的目录）"
        : "嗅探目录（每次扫描都会匹配）：" + string.Join("；", _sniffRoots.Take(3))
          + (_sniffRoots.Count > 3 ? $" 等 {_sniffRoots.Count} 个" : "");

    public string CleanerHint => "清理器只显示“已确认的流氓软件 + 已验证的便携程序”；已安装软件不会混进来。";
    public string CleanupHint => "这里放的是扫描到但无法确认的便携目录（可能是安装包、下载器或组件）。勾选后点击“删除记录”即可从列表移除，下次扫描不再显示。";
    public string CollectorHint { get; private set; } =
        "采集器显示已安装软件和已验证的便携程序；未确认的便携目录会自动进入“清理列表”。";

    public ICommand ScanCommand => _scanCommand;
    public ICommand CancelCommand => _cancelCommand;
    public ICommand UninstallCommand => _uninstallCommand;
    public ICommand TagCommand => _tagCommand;
    public ICommand ExportCommand => _exportCommand;
    public ICommand UpdateCommand => _updateCommand;
    public ICommand AddPortableRootCommand => _addPortableRootCommand;
    public ICommand AddExcludedRootCommand => _addExcludedRootCommand;
    public ICommand DeleteRowCommand => _deleteRowCommand;
    public ICommand DeleteAllPortableCommand => _deleteAllPortableCommand;
    public ICommand AddManualEntryCommand => _addManualEntryCommand;
    public ICommand RemoveManualEntryCommand => _removeManualEntryCommand;
    public ICommand SniffCommand => _sniffCommand;
    public ICommand DiagnosticCommand => _diagnosticCommand;
    public ICommand SelectAllCommand { get; }
    public ICommand ClearSelectionCommand { get; }
    public ICommand SelectAllCollectorCommand { get; }
    public ICommand ClearCollectorCommand { get; }

    public bool IsBusy
    {
        get => _isBusy;
        private set
        {
            if (_isBusy == value) return;
            _isBusy = value;
            OnPropertyChanged();
            OnPropertyChanged(nameof(IsIdle));
            _scanCommand.RaiseCanExecuteChanged();
            _cancelCommand.RaiseCanExecuteChanged();
            _uninstallCommand.RaiseCanExecuteChanged();
            _tagCommand.RaiseCanExecuteChanged();
            _exportCommand.RaiseCanExecuteChanged();
            _updateCommand.RaiseCanExecuteChanged();
            _addPortableRootCommand.RaiseCanExecuteChanged();
            _addExcludedRootCommand.RaiseCanExecuteChanged();
            _deleteRowCommand.RaiseCanExecuteChanged();
            _deleteAllPortableCommand.RaiseCanExecuteChanged();
            _addManualEntryCommand.RaiseCanExecuteChanged();
            _removeManualEntryCommand.RaiseCanExecuteChanged();
        }
    }

    public bool IsIdle => !IsBusy;

    public bool ShowAll
    {
        get => _showAll;
        set
        {
            if (_showAll == value) return;
            _showAll = value;
            foreach (var row in Rows) row.ShowAll = value;
            OnPropertyChanged();
        }
    }

    public bool OnlyRisk
    {
        get => _onlyRisk;
        set
        {
            if (_onlyRisk == value) return;
            _onlyRisk = value;
            OnPropertyChanged();
            RowsView.Refresh();
        }
    }

    public bool ShowSystem
    {
        get => _showSystem;
        set
        {
            if (_showSystem == value) return;
            _showSystem = value;
            OnPropertyChanged();
            RowsView.Refresh();
            CollectorView.Refresh();
        }
    }

    public bool DryRun
    {
        get => _dryRun;
        set { if (_dryRun != value) { _dryRun = value; OnPropertyChanged(); } }
    }

    public string SearchText
    {
        get => _searchText;
        set
        {
            if (_searchText == value) return;
            _searchText = value;
            OnPropertyChanged();
            RowsView.Refresh();
            CollectorView.Refresh();
        }
    }

    public string StatusText
    {
        get => _statusText;
        private set { if (_statusText != value) { _statusText = value; OnPropertyChanged(); } }
    }

    public string ProgressText
    {
        get => _progressText;
        private set { if (_progressText != value) { _progressText = value; OnPropertyChanged(); } }
    }

    public string SummaryText
    {
        get
        {
            if (_lastResult is null) return "尚未扫描";
            var r = _lastResult;
            return $"共 {r.Items.Count} 项 · 安装版 {r.InstalledCount} · 便携版 {r.PortableCount} · 建议卸载 {r.SuggestCount} · 疑似 {r.CandidateCount} · 库 {r.CatalogVersion}";
        }
    }

    private bool FilterCleaner(object obj)
    {
        if (obj is not ItemRow row) return false;
        if (row.IsHidden) return false;
        if (!ShowSystem && (row.Item.IsSystemComponent || row.Item.IsUpdate)) return false;
        // The cleaner is only for rogue software that is also portable. Installed
        // software belongs to the collector, never to the cleaner.
        if (!row.IsCleanerCandidate) return false;
        return MatchesSearch(row);
    }

    private bool FilterCollector(object obj)
    {
        if (obj is not ItemRow row) return false;
        if (row.IsHidden) return false;
        if (!ShowSystem && (row.Item.IsSystemComponent || row.Item.IsUpdate)) return false;
        // Installed software + verified portable software are selectable reports.
        // Unverified portable folders are not collector material.
        if (row.IsPortable && !row.IsVerifiedPortable) return false;
        return MatchesSearch(row);
    }

    private bool FilterCleanup(object obj)
    {
        if (obj is not ItemRow row) return false;
        if (row.IsHidden) return false;
        if (!row.IsCleanupCandidate) return false;
        return MatchesSearch(row);
    }

    private bool MatchesSearch(ItemRow row) =>
        string.IsNullOrWhiteSpace(SearchText) ||
        row.SearchBlob.Contains(SearchText.Trim(), StringComparison.OrdinalIgnoreCase);

    private void AddPortableRoot()
    {
        var dialog = new Microsoft.Win32.OpenFolderDialog
        {
            Title = "选择便携/绿化软件所在目录",
            Multiselect = true,
        };
        if (dialog.ShowDialog() != true) return;

        try
        {
            using var db = new LocalDatabase();
            foreach (string folder in dialog.FolderNames)
            {
                if (string.IsNullOrWhiteSpace(folder)) continue;
                if (ExtraPortableRoots.Contains(folder, StringComparer.OrdinalIgnoreCase)) continue;
                db.AddManualPortableRoot(folder);
                ExtraPortableRoots.Add(folder);
            }
        }
        catch (Exception ex)
        {
            MessageBox.Show(ErrorMessage(ex, "保存便携目录"), "保存便携目录失败", MessageBoxButton.OK, MessageBoxImage.Warning);
        }

        OnPropertyChanged(nameof(ExtraRootsText));
        StatusText = ExtraPortableRoots.Count == 0
            ? "未添加指定便携目录。"
            : $"已保存 {ExtraPortableRoots.Count} 个指定便携目录，下次扫描生效。";
    }

    private void AddExcludedRoot()
    {
        var dialog = new Microsoft.Win32.OpenFolderDialog
        {
            Title = "选择不识别为便携软件的目录（安装包、下载目录等）",
            Multiselect = true,
        };
        if (dialog.ShowDialog() != true) return;

        try
        {
            using var db = new LocalDatabase();
            foreach (string folder in dialog.FolderNames)
            {
                if (string.IsNullOrWhiteSpace(folder)) continue;
                if (ExcludedRoots.Contains(folder, StringComparer.OrdinalIgnoreCase)) continue;
                db.AddManualExcludedDir(folder);
                ExcludedRoots.Add(folder);
            }
        }
        catch (Exception ex)
        {
            MessageBox.Show(ErrorMessage(ex, "保存排除目录"), "保存排除目录失败", MessageBoxButton.OK, MessageBoxImage.Warning);
        }

        OnPropertyChanged(nameof(ExcludedRootsText));
        StatusText = ExcludedRoots.Count == 0
            ? "未添加不识别目录。"
            : $"已保存 {ExcludedRoots.Count} 个不识别目录，下次扫描生效。";
    }

    /// <summary>
    /// Adds a user-defined scan entry. The user first picks the application core
    /// executable, then its uninstall entry; the pair is persisted so later scans
    /// keep showing it without requiring a registry entry.
    /// </summary>
    private void AddManualEntry()
    {
        var mainDialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "第一步：选择程序主体（主程序 exe）",
            Filter = "程序 (*.exe)|*.exe|所有文件 (*.*)|*.*",
            CheckFileExists = true,
            Multiselect = false,
        };
        if (mainDialog.ShowDialog() != true) return;
        string mainExe = Path.GetFullPath(mainDialog.FileName);

        var uninstallDialog = new Microsoft.Win32.OpenFileDialog
        {
            Title = "第二步：选择对应的卸载入口（取消表示没有卸载入口）",
            Filter = "卸载程序 (*.exe)|*.exe|所有文件 (*.*)|*.*",
            CheckFileExists = true,
            Multiselect = false,
            InitialDirectory = Path.GetDirectoryName(mainExe) ?? "",
        };
        string? uninstaller = uninstallDialog.ShowDialog() == true
            ? Path.GetFullPath(uninstallDialog.FileName)
            : null;
        if (uninstaller is not null
            && string.Equals(uninstaller, mainExe, StringComparison.OrdinalIgnoreCase))
        {
            MessageBox.Show("卸载入口不能与程序主体相同。", "手动录入", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        try
        {
            using var db = new LocalDatabase();
            if (db.GetManualScanEntries().Any(e =>
                    string.Equals(e.MainExe, mainExe, StringComparison.OrdinalIgnoreCase)))
            {
                MessageBox.Show("这个程序主体已经在手动条目中了。", "手动录入", MessageBoxButton.OK, MessageBoxImage.Information);
                return;
            }

            var pe = PeInfoReader.Read(mainExe);
            var signature = SignatureInspector.Inspect(mainExe);
            string displayName = FirstNonEmpty(pe.ProductName, pe.FileDescription,
                Path.GetFileNameWithoutExtension(mainExe));
            var item = new ScanItem
            {
                Id = IdGen.New("mn_"),
                Source = AppSource.Manual,
                DisplayName = TextNormalizer.CleanString(displayName, 300) ?? displayName,
                DisplayVersion = TextNormalizer.CleanString(pe.ProductVersion ?? pe.FileVersion, 100),
                Publisher = TextNormalizer.CleanString(pe.CompanyName, 300),
                InstallLocation = Path.GetDirectoryName(mainExe),
                MainExe = mainExe,
                UninstallString = uninstaller is null ? null : "\"" + uninstaller + "\"",
                FileSha256 = PeInfoReader.ComputeSha256(mainExe),
                CertThumbprint = signature.Thumbprint,
                CertSubject = signature.Subject,
                CertIssuer = signature.Issuer,
                Signed = signature.HasSignature,
                SignatureStatus = signature.Status,
                CompanyName = pe.CompanyName,
                ProductName = pe.ProductName,
                FileDescription = pe.FileDescription,
                OriginalFilename = pe.OriginalFilename,
            };
            item.Raw["manualEntry"] = "true";
            if (uninstaller is not null) item.Raw["manualUninstaller"] = uninstaller;
            db.AddManualScanEntry(item);

            CatalogSnapshot snapshot;
            try { using var catalog = new CatalogDatabase(); snapshot = catalog.LoadSnapshot(); }
            catch { snapshot = new CatalogSnapshot(); }
            item.Match = new MatchEngine(snapshot).Match(item);

            var tags = db.GetLocalTags();
            tags.TryGetValue(item.NormalizedDisplayName + "|" + item.NormalizedPublisher, out var manualTags);
            var row = new ItemRow(item, manualTags) { ShowAll = ShowAll, IsCollectorSelected = true };
            Rows.Add(row);
            _lastResult?.Items.Add(item);
            OnPropertyChanged(nameof(SummaryText));
            StatusText = uninstaller is null
                ? $"已添加手动条目：{row.Name}（未指定卸载入口）"
                : $"已添加手动条目：{row.Name}，卸载入口：{uninstaller}";
        }
        catch (Exception ex)
        {
            MessageBox.Show(ErrorMessage(ex, "手动录入条目"), "手动录入失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void RemoveManualEntry()
    {
        var rows = Rows.Where(r => r.IsManualEntry && r.IsCollectorSelected).ToList();
        if (rows.Count == 0)
        {
            MessageBox.Show("请先在采集器中勾选要移除的手动条目。", "未选择", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }
        if (MessageBox.Show($"将移除 {rows.Count} 条手动录入条目（不会删除磁盘文件），是否继续？",
                "移除手动条目", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes)
        {
            return;
        }

        try
        {
            using var db = new LocalDatabase();
            foreach (var row in rows)
            {
                db.RemoveManualScanEntry(row.Item.Id);
                Rows.Remove(row);
                _lastResult?.Items.Remove(row.Item);
            }
            OnPropertyChanged(nameof(SummaryText));
            StatusText = $"已移除 {rows.Count} 条手动录入条目。";
        }
        catch (Exception ex)
        {
            MessageBox.Show(ErrorMessage(ex, "移除手动条目"), "移除手动条目失败", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private static string FirstNonEmpty(params string?[] values) =>
        values.FirstOrDefault(v => !string.IsNullOrWhiteSpace(v)) ?? "未命名";

    private async Task ScanAsync()
    {
        if (IsBusy) return;
        _cts = new CancellationTokenSource();
        IsBusy = true;
        Rows.Clear();
        _lastResult = null;
        OnPropertyChanged(nameof(SummaryText));
        StatusText = "正在读取本地标签库…";
        ProgressText = "";

        try
        {
            var progress = new Progress<ScanProgress>(p =>
            {
                StatusText = p.Message;
                ProgressText = p.Total > 0 ? $"{p.Current}/{p.Total}" : "";
            });

            var options = new ScanOptions
            {
                IncludePortable = true,
                // Test hook: UI automation cannot afford WinVerifyTrust on every exe.
                VerifySignatures = !string.Equals(
                    Environment.GetEnvironmentVariable("ADWAREBUTCHER_SKIP_SIGNATURE"), "1",
                    StringComparison.OrdinalIgnoreCase),
                SaveToDatabase = true,
            };
            foreach (string root in ExtraPortableRoots) options.ManualPortableRoots.Add(root);
            foreach (string root in ExcludedRoots) options.ExcludedPortableDirs.Add(root);
            foreach (string root in _sniffRoots) options.SniffRoots.Add(root);

            var result = await Task.Run(() => new ScanService().Scan(options, progress, _cts.Token));
            _lastResult = result;

            Dictionary<string, List<string>> tags;
            try
            {
                using var db = new LocalDatabase();
                tags = db.GetLocalTags();
            }
            catch (Exception ex)
            {
                tags = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
                StatusText = "标签读取失败：" + ex.Message;
                DiagnosticReport.WriteException(ex, "扫描时读取本地标签");
            }

            foreach (var item in result.Items)
            {
                string key = item.NormalizedDisplayName + "|" + item.NormalizedPublisher;
                tags.TryGetValue(key, out var manual);
                bool manuallyAdded = item.Raw.TryGetValue("portableManualRoot", out string? manualRoot)
                    && string.Equals(manualRoot, "true", StringComparison.OrdinalIgnoreCase);
                var row = new ItemRow(item, manual, manuallyAdded) { ShowAll = ShowAll };
                // Manually entered entries are explicitly collected for reporting;
                // keep them checked after every scan so exporting does not require
                // hunting them down again.
                if (item.Source == AppSource.Manual) row.IsCollectorSelected = true;
                if (_hiddenKeys.Count > 0)
                {
                    row.IsHidden = _hiddenKeys.Contains(row.Key)
                        || _hiddenKeys.Contains(TextNormalizer.NormalizePath(item.EffectiveInstallRoot ?? ""));
                }
                Rows.Add(row);
            }

            if (result.Items.Count == 0)
            {
                StatusText = "没有扫描到软件。若已用管理员运行，请检查过滤条件或标签库。";
            }
            else
            {
                StatusText = $"扫描完成：{result.Items.Count} 项，建议卸载 {result.SuggestCount}，疑似 {result.CandidateCount}。";
            }
        }
        catch (OperationCanceledException)
        {
            StatusText = "扫描已取消。";
        }
        catch (Exception ex)
        {
            string? report = DiagnosticReport.WriteException(ex, "扫描");
            StatusText = "扫描失败：" + ex.Message;
            MessageBox.Show(ErrorMessage(ex.Message, report), "扫描失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            ProgressText = "";
            IsBusy = false;
            _cts?.Dispose();
            _cts = null;
            OnPropertyChanged(nameof(SummaryText));
        }
    }

    /// <summary>
    /// Picks one or more folders and immediately sniffs them for catalog matches.
    /// The selected folders are remembered and included in later full scans too.
    /// </summary>
    private async Task SniffAsync()
    {
        if (IsBusy) return;
        var dialog = new Microsoft.Win32.OpenFolderDialog
        {
            Title = "选择要嗅探的目录（按标签库匹配其中的程序）",
            Multiselect = true,
        };
        if (dialog.ShowDialog() != true) return;

        var folders = dialog.FolderNames
            .Where(f => !string.IsNullOrWhiteSpace(f))
            .Select(Path.GetFullPath)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (folders.Count == 0) return;

        try
        {
            using var db = new LocalDatabase();
            foreach (string folder in folders)
            {
                if (_sniffRoots.Contains(folder, StringComparer.OrdinalIgnoreCase)) continue;
                db.AddSniffRoot(folder);
                _sniffRoots.Add(folder);
            }
        }
        catch (Exception ex)
        {
            MessageBox.Show(ErrorMessage(ex, "保存嗅探目录"), "保存嗅探目录失败", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
        OnPropertyChanged(nameof(SniffRootsText));

        _cts = new CancellationTokenSource();
        IsBusy = true;
        ProgressText = "";
        StatusText = "正在嗅探目录…";

        try
        {
            var progress = new Progress<ScanProgress>(p =>
            {
                StatusText = p.Message;
                ProgressText = p.Total > 0 ? $"{p.Current}/{p.Total}" : "";
            });
            bool verify = !string.Equals(
                Environment.GetEnvironmentVariable("ADWAREBUTCHER_SKIP_SIGNATURE"), "1",
                StringComparison.OrdinalIgnoreCase);

            string catalogVersion = "";
            try
            {
                using var catalog = new CatalogDatabase();
                catalogVersion = catalog.GetInfo().Version;
            }
            catch { /* sniffing still reports matching failures through the service */ }

            var found = await Task.Run(() =>
                new SniffService().Sniff(folders, progress, _cts.Token, verify));

            // Sniff hits are per-executable: a folder can contain several matched
            // installers/apps, so dedupe by full exe path (fall back to folder only
            // when MainExe is unknown).
            var existingTargets = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (var row in Rows)
            {
                if (!string.IsNullOrWhiteSpace(row.Item.MainExe))
                    existingTargets.Add("exe:" + TextNormalizer.NormalizePath(row.Item.MainExe));
                else if (!string.IsNullOrWhiteSpace(row.Item.EffectiveInstallRoot))
                    existingTargets.Add("dir:" + TextNormalizer.NormalizePath(row.Item.EffectiveInstallRoot));
            }

            var fresh = new List<ScanItem>();
            foreach (var item in found)
            {
                string targetKey = !string.IsNullOrWhiteSpace(item.MainExe)
                    ? "exe:" + TextNormalizer.NormalizePath(item.MainExe)
                    : "dir:" + TextNormalizer.NormalizePath(item.EffectiveInstallRoot);
                if (existingTargets.Add(targetKey)) fresh.Add(item);
            }

            Dictionary<string, List<string>> tags;
            try
            {
                using var db = new LocalDatabase();
                tags = db.GetLocalTags();
            }
            catch
            {
                tags = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
            }

            if (fresh.Count > 0)
            {
                _lastResult ??= new ScanResult { CatalogVersion = catalogVersion };
                if (string.IsNullOrWhiteSpace(_lastResult.CatalogVersion))
                    _lastResult.CatalogVersion = catalogVersion;

                foreach (var item in fresh)
                {
                    _lastResult.Items.Add(item);
                    string key = item.NormalizedDisplayName + "|" + item.NormalizedPublisher;
                    tags.TryGetValue(key, out var manual);
                    bool manuallyAdded = item.Raw.TryGetValue("portableManualRoot", out string? manualRoot)
                        && string.Equals(manualRoot, "true", StringComparison.OrdinalIgnoreCase);
                    var row = new ItemRow(item, manual, manuallyAdded) { ShowAll = ShowAll };
                    if (_hiddenKeys.Count > 0)
                    {
                        row.IsHidden = _hiddenKeys.Contains(row.Key)
                            || _hiddenKeys.Contains(TextNormalizer.NormalizePath(item.EffectiveInstallRoot ?? ""));
                    }
                    Rows.Add(row);
                }
                RowsView.Refresh();
                CollectorView.Refresh();
                CleanupView.Refresh();
                OnPropertyChanged(nameof(SummaryText));
            }

            int suggest = found.Count(i => i.Match.Decision == MatchDecision.Suggest);
            StatusText = found.Count == 0
                ? "嗅探完成：未发现与标签库匹配的程序。"
                : $"嗅探完成：匹配 {found.Count} 项（建议卸载 {suggest}），新增 {fresh.Count} 项。";
        }
        catch (OperationCanceledException)
        {
            StatusText = "嗅探已取消。";
        }
        catch (Exception ex)
        {
            string? report = DiagnosticReport.WriteException(ex, "嗅探目录");
            StatusText = "嗅探失败：" + ex.Message;
            MessageBox.Show(ErrorMessage(ex.Message, report), "嗅探失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            ProgressText = "";
            IsBusy = false;
            _cts?.Dispose();
            _cts = null;
            OnPropertyChanged(nameof(SummaryText));
        }
    }

    private void Cancel()
    {
        _cts?.Cancel();
        StatusText = "正在取消…";
    }

    private void SetCleanerSelection(bool value)
    {
        foreach (var row in RowsView.Cast<ItemRow>()) row.IsSelected = value;
    }

    private void SetCollectorSelection(bool value)
    {
        foreach (var row in CollectorView.Cast<ItemRow>()) row.IsCollectorSelected = value;
    }

    private void DeleteRow(object? parameter)
    {
        ItemRow? row = parameter as ItemRow;
        if (row is null)
        {
            row = Rows.FirstOrDefault(r => r.IsSelected && r.IsCleanupCandidate);
            if (row is null) return;
        }
        if (!row.IsCleanupCandidate) return;

        try
        {
            using var db = new LocalDatabase();
            db.HidePortableItem(row.Key, row.Name, row.Item.EffectiveInstallRoot);
            _hiddenKeys.Add(row.Key);
        }
        catch (Exception ex)
        {
            MessageBox.Show(ErrorMessage(ex, "保存删除记录"), "保存删除记录失败", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        row.IsHidden = true;
        Rows.Remove(row);
        StatusText = $"已从清理列表移除：{row.Name}（下次扫描不再显示）";
    }

    /// <summary>Deletes the checked rows shown in the cleanup tab.</summary>
    public void DeleteSelectedCleanupRows()
    {
        var rows = Rows.Where(r => r.IsSelected && r.IsCleanupCandidate && !r.IsHidden).ToList();
        if (rows.Count == 0)
        {
            MessageBox.Show("请先勾选要删除的清理记录。", "未选择", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        try
        {
            using var db = new LocalDatabase();
            foreach (var row in rows)
            {
                db.HidePortableItem(row.Key, row.Name, row.Item.EffectiveInstallRoot);
                _hiddenKeys.Add(row.Key);
                row.IsHidden = true;
            }
        }
        catch (Exception ex)
        {
            MessageBox.Show(ErrorMessage(ex, "保存删除记录"), "保存删除记录失败", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        foreach (var row in rows) Rows.Remove(row);
        StatusText = $"已删除 {rows.Count} 条清理记录（磁盘文件未改动）。";
    }

    private void DeleteAllPortable()
    {
        var rows = Rows.Where(r => r.IsCleanupCandidate && !r.IsHidden).ToList();
        if (rows.Count == 0)
        {
            MessageBox.Show("清理列表是空的。", "无需删除", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        if (MessageBox.Show($"将从清理列表移除 {rows.Count} 条记录（不会删除磁盘文件），是否继续？",
                "确认删除记录", MessageBoxButton.YesNo, MessageBoxImage.Question) != MessageBoxResult.Yes)
        {
            return;
        }

        try
        {
            using var db = new LocalDatabase();
            foreach (var row in rows)
            {
                db.HidePortableItem(row.Key, row.Name, row.Item.EffectiveInstallRoot);
                _hiddenKeys.Add(row.Key);
                row.IsHidden = true;
            }
        }
        catch (Exception ex)
        {
            MessageBox.Show(ErrorMessage(ex, "保存删除记录"), "保存删除记录失败", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }

        foreach (var row in rows) Rows.Remove(row);
        StatusText = $"已移除 {rows.Count} 条清理记录（磁盘文件未改动）。";
    }

    private async Task UninstallSelectedAsync()
    {
        await UninstallRowsAsync(Rows.Where(r => r.IsSelected).ToList());
    }

    /// <summary>Removes one or more rows, including the right-click "尝试卸载" path.</summary>
    public async Task UninstallRowsAsync(IReadOnlyList<ItemRow> rows)
    {
        if (rows.Count == 0)
        {
            MessageBox.Show("请先勾选要处理的软件。", "未选择", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        var service = new UninstallService();
        var plans = rows.Select(r => (Row: r, Plan: service.BuildPlan(r.Item))).ToList();

        if (DryRun)
        {
            var text = new StringBuilder("预演结果（不会执行任何操作）：\n\n");
            foreach (var (row, plan) in plans)
            {
                text.AppendLine($"• {row.Name}");
                text.AppendLine($"  {plan.Description}");
                text.AppendLine();
            }
            MessageBox.Show(text.ToString(), "预演", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        bool forceDeletes = plans.Any(p => p.Plan.Kind == "force-delete");
        string confirm = $"将对 {rows.Count} 个软件执行卸载：\n\n" +
                         string.Join("\n", plans.Select(p => "• " + p.Row.Name + " — " + p.Plan.Description)) +
                         (forceDeletes
                             ? "\n\n其中包含“强制删除”：文件会移入隔离区，并导出注册表备份，可在隔离区还原。"
                             : "") +
                         "\n\n是否继续？";
        if (MessageBox.Show(confirm, "确认卸载", MessageBoxButton.YesNo, MessageBoxImage.Warning) != MessageBoxResult.Yes)
        {
            return;
        }

        IsBusy = true;
        int ok = 0, failed = 0, cancelled = 0;
        try
        {
            using var db = new LocalDatabase();
            foreach (var (row, plan) in plans)
            {
                if (_cts?.IsCancellationRequested == true) break;
                row.Status = "执行中";
                row.StatusDetail = null;
                StatusText = $"正在处理：{row.Name}";
                var progress = new Progress<string>(m => ProgressText = m);
                var result = await service.UninstallAsync(row.Item, false, progress, CancellationToken.None);
                if (result.Success)
                {
                    ok++;
                    row.Status = "成功";
                    Rows.Remove(row);
                }
                else if (result.Cancelled)
                {
                    cancelled++;
                    row.Status = "用户取消";
                    row.StatusDetail = result.Message;
                    StatusText = $"{row.Name}：{result.Message}";
                }
                else
                {
                    failed++;
                    row.Status = "失败";
                    row.StatusDetail = result.Message;
                    StatusText = $"{row.Name} 处理失败：{result.Message}";
                }
            }
        }
        catch (Exception ex)
        {
            MessageBox.Show(ErrorMessage(ex, "卸载过程"), "卸载过程出错", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            IsBusy = false;
            ProgressText = "";
            StatusText = cancelled > 0
                ? $"处理完成：成功 {ok}，用户取消 {cancelled}，失败 {failed}。"
                : $"处理完成：成功 {ok}，失败 {failed}。";
            OnPropertyChanged(nameof(SummaryText));
        }
    }

    /// <summary>Opens Explorer at the program's file, or at its install folder.</summary>
    public void Locate(ItemRow row)
    {
        string? target = row.Item.MainExe;
        if (string.IsNullOrWhiteSpace(target) || (!File.Exists(target) && !Directory.Exists(target)))
        {
            target = row.Item.EffectiveInstallRoot;
        }
        if (string.IsNullOrWhiteSpace(target) || (!File.Exists(target) && !Directory.Exists(target)))
        {
            target = row.Item.InstallLocation;
        }

        if (string.IsNullOrWhiteSpace(target) || (!File.Exists(target) && !Directory.Exists(target)))
        {
            MessageBox.Show("没有记录到可定位的安装路径。", "定位位置", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "explorer.exe",
                UseShellExecute = true,
            };
            psi.Arguments = File.Exists(target)
                ? $"/select,\"{target}\""
                : $"\"{target}\"";
            Process.Start(psi);
        }
        catch (Exception ex)
        {
            MessageBox.Show(ErrorMessage(ex, "定位位置"), "定位位置", MessageBoxButton.OK, MessageBoxImage.Warning);
        }
    }

    private void TagSelected()
    {
        var rows = Rows.Where(r => r.IsSelected).ToList();
        if (rows.Count == 0)
        {
            MessageBox.Show("请先勾选要打标签的软件（可多选）。", "未选择", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        string? input = TagDialog.Prompt(Application.Current.MainWindow, "");
        if (string.IsNullOrWhiteSpace(input)) return;

        // Free text: several tags can be separated by comma / Chinese comma / semicolon.
        string[] tags = input.Split(new[] { ',', '，', ';', '；' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
        if (tags.Length == 0) return;

        try
        {
            using var db = new LocalDatabase();
            foreach (var row in rows)
            {
                foreach (string tag in tags)
                {
                    row.AddTag(tag);
                    db.AddLocalTag(row.Key, tag);
                }
            }
            StatusText = $"已为 {rows.Count} 个软件添加标签“{string.Join("、", tags)}”。";
        }
        catch (Exception ex)
        {
            MessageBox.Show(ErrorMessage(ex, "保存标签"), "保存标签失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    /// <summary>
    /// Runs once when the main window is first shown. It quietly refreshes the catalog
    /// from the default feed so a fresh install does not require a manual click; failures
    /// stay in the status bar instead of interrupting the user with a dialog.
    /// </summary>
    public async Task RunStartupTasksAsync()
    {
        if (_startupUpdateStarted) return;
        _startupUpdateStarted = true;

        string feed;
        try
        {
            using var db = new LocalDatabase();
            feed = db.GetTag("catalog.feed_url") ?? "";
        }
        catch
        {
            feed = "";
        }
        if (string.IsNullOrWhiteSpace(feed)) feed = CatalogUpdater.DefaultFeedUrl;

        try
        {
            IsBusy = true;
            StatusText = "正在自动检查标签库更新…";
            var progress = new Progress<string>(m => StatusText = m);
            var result = await new CatalogUpdater().UpdateAsync(feed, progress, CancellationToken.None);
            StatusText = result.Updated
                ? "标签库已自动更新：" + result.Message
                : result.Message;

            if (result.Updated)
            {
                try
                {
                    using var db = new LocalDatabase();
                    db.SaveTag("catalog.feed_url", feed);
                }
                catch
                {
                    // The downloaded catalog is already installed; the setting is only a hint.
                }
            }
        }
        catch (Exception ex)
        {
            StatusText = "自动更新标签库失败：" + ex.Message + "（仍可使用本地标签库）";
        }
        finally
        {
            IsBusy = false;
        }
    }

    private async Task UpdateCatalogAsync()
    {
        string? feed;
        try
        {
            using var db = new LocalDatabase();
            feed = db.GetTag("catalog.feed_url");
        }
        catch (Exception ex)
        {
            MessageBox.Show(ex.Message, "读取设置失败", MessageBoxButton.OK, MessageBoxImage.Error);
            return;
        }

        if (string.IsNullOrWhiteSpace(feed))
        {
            feed = InputDialog.Prompt(Application.Current.MainWindow, "标签库更新源",
                "请输入 manifest.json 的 HTTPS 地址。更新包必须通过 SHA-256 校验，且建议附带 ECDSA 签名。",
                CatalogUpdater.DefaultFeedUrl);
            if (string.IsNullOrWhiteSpace(feed)) return;
            if (!Uri.TryCreate(feed, UriKind.Absolute, out var uri)
                || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
            {
                MessageBox.Show("更新源必须是 http/https 绝对地址。", "地址无效", MessageBoxButton.OK, MessageBoxImage.Warning);
                return;
            }

            try
            {
                using var db = new LocalDatabase();
                db.SaveTag("catalog.feed_url", uri.ToString());
            }
            catch (Exception ex)
            {
                MessageBox.Show(ex.Message, "保存设置失败", MessageBoxButton.OK, MessageBoxImage.Error);
                return;
            }
        }

        IsBusy = true;
        StatusText = "正在检查标签库更新…";
        try
        {
            var progress = new Progress<string>(m => StatusText = m);
            var result = await new CatalogUpdater().UpdateAsync(feed, progress, CancellationToken.None);
            StatusText = result.Message;
            MessageBox.Show(result.Message, result.Updated ? "标签库已更新" : "标签库更新",
                MessageBoxButton.OK, result.Updated ? MessageBoxImage.Information : MessageBoxImage.Warning);
        }
        catch (Exception ex)
        {
            StatusText = "更新失败：" + ex.Message;
            MessageBox.Show(ErrorMessage(ex, "更新标签库"), "更新失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
        finally
        {
            IsBusy = false;
        }
    }

    private void ExportCollector()
    {
        var rows = Rows.Where(r => r.IsCollectorSelected).ToList();
        if (rows.Count == 0)
        {
            MessageBox.Show("请先勾选要导出的软件。", "未选择", MessageBoxButton.OK, MessageBoxImage.Information);
            return;
        }

        try
        {
            Directory.CreateDirectory(AppPaths.ExportRoot);
            string stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss");
            string jsonPath = Path.Combine(AppPaths.ExportRoot, $"collector-{stamp}.json");
            string csvPath = Path.Combine(AppPaths.ExportRoot, $"collector-{stamp}.csv");

            var payload = new
            {
                exportedAt = DateTimeOffset.Now.ToString("O"),
                host = Environment.MachineName,
                catalogVersion = _lastResult?.CatalogVersion ?? "",
                count = rows.Count,
                items = rows.Select(r => new
                {
                    name = r.Name,
                    version = r.Version,
                    publisher = r.Publisher,
                    source = r.SourceText,
                    installPath = r.SourcePath,
                    // Machine-independent pattern (C:\Users\*\...); this is what the
                    // importer stores. The raw installPath stays for humans.
                    installPathPattern = TextNormalizer.GeneralizeUserPath(r.SourcePath),
                    mainExe = r.Item.MainExe,
                    portable = r.Item.IsPortable,
                    matched = r.MatchedName,
                    // Keep the reviewer's severity. "rogue" is the admission label;
                    // severity only expresses priority (1..5), it never means "skip".
                    severity = r.Severity,
                    score = r.Item.Match.Score,
                    decision = r.Item.Match.Decision.ToString(),
                    // Collector verdict: 未知 / 流氓 / 正常. “流氓” is exported with at
                    // least severity 4 so the importer will accept it after review.
                    label = r.CollectorLabelText switch
                    {
                        "流氓" => "rogue",
                        "正常" => "clean",
                        _ => "unknown"
                    },
                    collectorVerdict = r.CollectorLabelText,
                    uninstallString = r.Item.UninstallString,
                    certThumbprint = r.Item.CertThumbprint,
                    certSubject = r.Item.CertSubject,
                    productCode = r.Item.ProductCode,
                    upgradeCode = r.Item.UpgradeCode,
                    signed = r.Item.Signed,
                    signatureStatus = r.Item.SignatureStatus,
                    tags = r.ManualTags,
                }),
            };

            File.WriteAllText(jsonPath, JsonSerializer.Serialize(payload, JsonUtil.Indented), new UTF8Encoding(false));

            var csv = new StringBuilder();
            csv.AppendLine("name,version,publisher,source,install_path,install_path_pattern,main_exe,uninstall_path,portable,matched,severity,score,decision,mark,tags");
            foreach (var r in rows)
            {
                csv.AppendLine(string.Join(',',
                    Csv(r.Name), Csv(r.Version), Csv(r.Publisher), Csv(r.SourceText), Csv(r.SourcePath),
                    Csv(TextNormalizer.GeneralizeUserPath(r.SourcePath)),
                    Csv(r.Item.MainExe), Csv(r.Item.UninstallString),
                    r.Item.IsPortable ? "1" : "0", Csv(r.MatchedName), r.Severity, r.Item.Match.Score,
                    Csv(r.Item.Match.Decision.ToString()), Csv(r.CollectorLabelText),
                    Csv(string.Join(" #", r.ManualTags))));
            }
            File.WriteAllText(csvPath, csv.ToString(), new UTF8Encoding(true));

            string? sessionId = null;
            try
            {
                using var db = new LocalDatabase();
                sessionId = db.CreateCollectorSession("UI 导出");
                foreach (var r in rows)
                {
                    string mark = r.CollectorLabelText switch { "流氓" => "rogue", "正常" => "clean", _ => "unknown" };
                    db.SaveCollectorMark(sessionId, r.Item.Id, mark, r.Severity, r.ManualTags, null);
                }
            }
            catch
            {
                // Export files are still useful when the local database is unavailable.
            }

            StatusText = $"已导出 {rows.Count} 项到 {AppPaths.ExportRoot}";
            MessageBox.Show($"已导出 {rows.Count} 项：\n\n{jsonPath}\n{csvPath}" +
                            (sessionId is null ? "" : $"\n\n采集会话：{sessionId}"),
                "导出完成", MessageBoxButton.OK, MessageBoxImage.Information);
        }
        catch (Exception ex)
        {
            MessageBox.Show(ErrorMessage(ex, "导出采集数据"), "导出失败", MessageBoxButton.OK, MessageBoxImage.Error);
        }
    }

    private void GenerateDiagnostic()
    {
        string? path = DiagnosticReport.WriteDiagnostic(
            "用户手动生成。说明：清理器/采集器/清理列表当前状态 " +
            $"共 {Rows.Count} 项，清理器视图 {RowsView.Cast<object>().Count()} 项，" +
            $"采集器视图 {CollectorView.Cast<object>().Count()} 项，清理列表 {CleanupView.Cast<object>().Count()} 项；" +
            $"标签库版本 {_lastResult?.CatalogVersion ?? "未扫描"}。");
        if (path is null)
        {
            MessageBox.Show("诊断文件生成失败，请检查程序目录和本地数据目录是否可写。",
                "生成诊断文件", MessageBoxButton.OK, MessageBoxImage.Warning);
            return;
        }
        StatusText = "已生成诊断文件：" + path;
        MessageBox.Show($"诊断文件已生成：\n\n{path}\n\n请把该文件发给开发者用于排查。",
            "生成诊断文件", MessageBoxButton.OK, MessageBoxImage.Information);
    }

    private static string ErrorMessage(Exception ex, string source) =>
        ErrorMessage(ex.Message, DiagnosticReport.WriteException(ex, source));

    private static string ErrorMessage(string message, string? report) =>
        report is null
            ? message + "\n\n错误报告文件生成失败，详细信息已尝试写入日志。"
            : message + $"\n\n错误报告已生成：\n{report}\n\n请把该文件发给开发者用于排查。";

    private static string Csv(string? value)
    {
        string v = value ?? "";
        if (v.Contains('"') || v.Contains(',') || v.Contains('\n') || v.Contains('\r'))
        {
            return "\"" + v.Replace("\"", "\"\"") + "\"";
        }
        return v;
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    private void OnPropertyChanged([CallerMemberName] string? name = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}
