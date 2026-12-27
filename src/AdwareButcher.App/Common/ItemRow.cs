using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Globalization;
using System.IO;
using System.Runtime.CompilerServices;
using System.Windows.Media;
using AdwareButcher.Core.Models;
using AdwareButcher.Core.Util;

namespace AdwareButcher.App.Common;

/// <summary>One grid row: a scanned item plus view-only state (selection, tags, status).</summary>
public sealed class ItemRow : INotifyPropertyChanged
{
    private static readonly Brush CriticalBrush = Freeze(Color.FromRgb(0xC6, 0x28, 0x28));
    private static readonly Brush HighBrush = Freeze(Color.FromRgb(0xE6, 0x51, 0x00));
    private static readonly Brush MediumBrush = Freeze(Color.FromRgb(0xF9, 0xA8, 0x25));
    private static readonly Brush LowBrush = Freeze(Color.FromRgb(0x15, 0x65, 0xC0));
    private static readonly Brush NeutralBrush = Freeze(Color.FromRgb(0x60, 0x7D, 0x8B));
    private static readonly Brush MutedBrush = Freeze(Color.FromRgb(0x90, 0xA4, 0xAE));
    private static readonly Brush SuccessBrush = Freeze(Color.FromRgb(0x2E, 0x7D, 0x32));
    private static readonly Brush CancelBrush = Freeze(Color.FromRgb(0xB4, 0x53, 0x09));

    private static readonly Brush PillRedBg = Freeze(Color.FromRgb(0xFD, 0xEC, 0xEA));
    private static readonly Brush PillRedFg = Freeze(Color.FromRgb(0xB7, 0x1C, 0x1C));
    private static readonly Brush PillRedBorder = Freeze(Color.FromRgb(0xF3, 0xB8, 0xB3));
    private static readonly Brush PillOrangeBg = Freeze(Color.FromRgb(0xFF, 0xF1, 0xE5));
    private static readonly Brush PillOrangeFg = Freeze(Color.FromRgb(0xB3, 0x4A, 0x00));
    private static readonly Brush PillOrangeBorder = Freeze(Color.FromRgb(0xF0, 0xC9, 0xA8));
    private static readonly Brush PillAmberBg = Freeze(Color.FromRgb(0xFF, 0xF8, 0xE1));
    private static readonly Brush PillAmberFg = Freeze(Color.FromRgb(0x8A, 0x61, 0x00));
    private static readonly Brush PillAmberBorder = Freeze(Color.FromRgb(0xE8, 0xD4, 0x9A));
    private static readonly Brush PillBlueBg = Freeze(Color.FromRgb(0xE8, 0xF1, 0xFF));
    private static readonly Brush PillBlueFg = Freeze(Color.FromRgb(0x15, 0x50, 0x9E));
    private static readonly Brush PillBlueBorder = Freeze(Color.FromRgb(0xC3, 0xD8, 0xF7));
    private static readonly Brush PillGreenBg = Freeze(Color.FromRgb(0xE9, 0xF7, 0xEF));
    private static readonly Brush PillGreenFg = Freeze(Color.FromRgb(0x1E, 0x6B, 0x3A));
    private static readonly Brush PillGreenBorder = Freeze(Color.FromRgb(0xBF, 0xE3, 0xCC));
    private static readonly Brush PillGrayBg = Freeze(Color.FromRgb(0xF1, 0xF3, 0xF5));
    private static readonly Brush PillGrayFg = Freeze(Color.FromRgb(0x5F, 0x6B, 0x7A));
    private static readonly Brush PillGrayBorder = Freeze(Color.FromRgb(0xDD, 0xE1, 0xE6));
    private static readonly Brush PillVendorBg = Freeze(Color.FromRgb(0xEE, 0xF3, 0xFB));
    private static readonly Brush PillVendorFg = Freeze(Color.FromRgb(0x33, 0x47, 0x5B));
    private static readonly Brush PillVendorBorder = Freeze(Color.FromRgb(0xD6, 0xE2, 0xF2));
    private static readonly Brush PillPathBg = Freeze(Color.FromRgb(0xF4, 0xF5, 0xF7));
    private static readonly Brush PillPathFg = Freeze(Color.FromRgb(0x4A, 0x55, 0x60));
    private static readonly Brush PillPathBorder = Freeze(Color.FromRgb(0xDD, 0xE1, 0xE6));
    private static readonly Brush PillInstallBg = Freeze(Color.FromRgb(0xEA, 0xF4, 0xF4));
    private static readonly Brush PillInstallFg = Freeze(Color.FromRgb(0x1F, 0x6E, 0x78));
    private static readonly Brush PillInstallBorder = Freeze(Color.FromRgb(0xC7, 0xE3, 0xE6));
    private static readonly Brush PillPortableBg = Freeze(Color.FromRgb(0xF3, 0xEE, 0xFA));
    private static readonly Brush PillPortableFg = Freeze(Color.FromRgb(0x5B, 0x3E, 0x96));
    private static readonly Brush PillPortableBorder = Freeze(Color.FromRgb(0xDC, 0xCE, 0xF0));
    private static readonly Brush PillManualBg = Freeze(Color.FromRgb(0xFB, 0xF0, 0xFF));
    private static readonly Brush PillManualFg = Freeze(Color.FromRgb(0x7B, 0x3F, 0xA0));
    private static readonly Brush PillManualBorder = Freeze(Color.FromRgb(0xE7, 0xCC, 0xF2));

    private bool _isSelected;
    private bool _isCollectorSelected;
    private bool _showAll;
    private string _collectorLabel = "未知";
    private string _status = "待处理";
    private string? _statusDetail;

    public ItemRow(ScanItem item, IEnumerable<string>? manualTags = null, bool manuallyAdded = false)
    {
        Item = item;
        IsManuallyAdded = manuallyAdded;
        if (manualTags is not null)
        {
            ManualTags.AddRange(manualTags.Where(t => !string.IsNullOrWhiteSpace(t)));
        }

        RefreshTags();
    }

    public ScanItem Item { get; }

    public bool IsPortable => Item.IsPortable;

    public bool IsManualEntry => Item.Source == AppSource.Manual;

    /// <summary>True when the entry came from a directory sniffing pass.</summary>
    public bool IsSniffed =>
        Item.Raw.TryGetValue("sniffed", out string? sniffed)
        && string.Equals(sniffed, "true", StringComparison.OrdinalIgnoreCase);

    /// <summary>True when the user explicitly added this folder as a portable root.</summary>
    public bool IsManuallyAdded { get; }

    public bool IsHidden { get; set; }

    public double PortableConfidence =>
        Item.Raw.TryGetValue("portableConfidence", out string? raw)
        && double.TryParse(raw, NumberStyles.Float, CultureInfo.InvariantCulture, out double value)
            ? value
            : 0;

    public bool HasUninstaller =>
        Item.Raw.TryGetValue("portableHasUninstaller", out string? raw)
        && string.Equals(raw, "true", StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// Only "no installer and high confidence" folders are treated as real portable
    /// software. Everything else stays in the cleanup list, where the user can delete it.
    /// </summary>
    public bool IsVerifiedPortable =>
        Item.IsPortable
        && (IsManuallyAdded || IsSniffed || (!HasUninstaller && PortableConfidence >= 0.60));

    /// <summary>Unconfirmed portable folders — but never folders that carry an uninstaller
    /// (those are installed software, just registered somewhere we could not read).</summary>
    public bool IsCleanupCandidate => Item.IsPortable && !IsVerifiedPortable && !HasUninstaller && !IsSniffed;

    public string ConfidenceText => Item.IsPortable ? (PortableConfidence * 100).ToString("0") + "%" : "";

    public string Key => Item.NormalizedDisplayName + "|" + Item.NormalizedPublisher;

    public string Name => TextNormalizer.SanitizeUtf16(
        string.IsNullOrWhiteSpace(Item.DisplayName) ? "(未命名)" : Item.DisplayName);

    public string Version => TextNormalizer.SanitizeUtf16(Item.DisplayVersion ?? "");

    public string Publisher => TextNormalizer.SanitizeUtf16(
        string.IsNullOrWhiteSpace(Item.Publisher) ? "未知厂商" : Item.Publisher);

    public string SourcePath
    {
        get
        {
            string? root = Item.EffectiveInstallRoot;
            if (!string.IsNullOrWhiteSpace(root)) return TextNormalizer.SanitizeUtf16(root);
            if (!string.IsNullOrWhiteSpace(Item.MainExe))
            {
                string mainExe = TextNormalizer.SanitizeUtf16(Item.MainExe);
                try { return Path.GetDirectoryName(mainExe) ?? mainExe; }
                catch { return mainExe; }
            }
            if (!string.IsNullOrWhiteSpace(Item.RegistryKey)) return TextNormalizer.SanitizeUtf16(Item.RegistryKey);
            return "未记录路径";
        }
    }

    public string TypeText => IsSniffed
        ? (HasUninstaller ? "嗅探·带卸载" : "嗅探命中")
        : IsManuallyAdded
        ? "手动便携"
        : IsManualEntry
            ? "手动录入"
        : Item.Source == AppSource.Portable
            ? (IsVerifiedPortable ? "便携版" : "待确认便携")
            : "安装版";

    public string SourceText => Item.Source == AppSource.Portable && IsSniffed
        ? "嗅探"
        : Item.Source switch
    {
        AppSource.Registry => "注册表",
        AppSource.Msi => "MSI",
        AppSource.Store => "商店",
        AppSource.Portable => "便携",
        AppSource.Service => "服务",
        AppSource.Manual => "手动",
        _ => "快捷方式"
    };

    public int Severity => Item.Match.Severity;

    /// <summary>Short numeric severity for the sortable column (0/unknown shows a dash).</summary>
    public string SeverityLevelText => Severity <= 0 ? "-" : Severity.ToString();

    public string SeverityText => Item.Match.Decision switch
    {
        MatchDecision.Suggest => "建议卸载 · " + SeverityName(Severity),
        MatchDecision.Candidate => "疑似 · " + SeverityName(Severity),
        MatchDecision.Whitelisted => "白名单",
        _ => "未评级"
    };

    public string TagText
    {
        get
        {
            var parts = new List<string> { SeverityText };
            if (_showAll)
            {
                parts.Add("厂商：" + Publisher);
                parts.Add("路径：" + SourcePath);
                parts.Add("类型：" + TypeText);
            }
            if (ManualTags.Count > 0) parts.Add("#" + string.Join(" #", ManualTags));
            if (Item.Match.Decision == MatchDecision.Suggest && Item.Match.Tags.Count > 0)
                parts.Add("库标签：" + string.Join(" / ", Item.Match.Tags));
            return string.Join("   ·   ", parts);
        }
    }

    public int Score => Item.Match.Score;
    public string ScoreText => Item.Match.Decision == MatchDecision.None ? "" : Item.Match.Score.ToString("0");

    public string MatchedName => Item.Match.SoftwareName ?? "";
    public string MatchedNameDisplay =>
        string.IsNullOrWhiteSpace(MatchedName) || string.Equals(MatchedName, Name, StringComparison.OrdinalIgnoreCase)
            ? ""
            : MatchedName;

    public Brush SeverityBrush => Severity switch
    {
        >= 5 => CriticalBrush,
        4 => HighBrush,
        3 => MediumBrush,
        2 => LowBrush,
        1 => NeutralBrush,
        _ => MutedBrush
    };

    public bool IsRisk => Item.Match.Decision is MatchDecision.Suggest or MatchDecision.Candidate;

    /// <summary>The cleaner only lists confirmed rogue software that is portable.</summary>
    public bool IsCleanerCandidate => Item.Match.Decision == MatchDecision.Suggest && IsVerifiedPortable;

    public string CatalogTagsText =>
        Item.Match.Decision == MatchDecision.Suggest
            ? TextNormalizer.SanitizeUtf16(string.Join(" / ", Item.Match.Tags))
            : "";

    public string SearchBlob => string.Join(' ', Name, Publisher, Version, SourcePath, TypeText, MatchedName,
        string.Join(' ', ManualTags),
        Item.Match.Decision == MatchDecision.Suggest ? string.Join(' ', Item.Match.Tags) : "");

    public List<string> ManualTags { get; } = new();

    /// <summary>Ordered tag chips: severity, then vendor/path/type when "show all" is on.</summary>
    public ObservableCollection<TagPill> Tags { get; } = new();

    public bool IsSelected
    {
        get => _isSelected;
        set { if (_isSelected != value) { _isSelected = value; OnPropertyChanged(); } }
    }

    public bool IsCollectorSelected
    {
        get => _isCollectorSelected;
        set { if (_isCollectorSelected != value) { _isCollectorSelected = value; OnPropertyChanged(); } }
    }

    /// <summary>Collector-side manual verdict: 未知 / 流氓 / 正常.</summary>
    public string CollectorLabelText
    {
        get => _collectorLabel;
        set
        {
            if (_collectorLabel != value)
            {
                _collectorLabel = value;
                OnPropertyChanged();
            }
        }
    }

    public bool ShowAll
    {
        get => _showAll;
        set
        {
            if (_showAll != value)
            {
                _showAll = value;
                RefreshTags();
                OnPropertyChanged();
                OnPropertyChanged(nameof(TagText));
            }
        }
    }

    public string Status
    {
        get => _status;
        set
        {
            if (_status != value)
            {
                _status = value;
                OnPropertyChanged();
                OnPropertyChanged(nameof(StatusBrush));
            }
        }
    }

    public Brush StatusBrush => _status switch
    {
        "成功" => SuccessBrush,
        "取消" or "用户取消" => CancelBrush,
        "失败" => CriticalBrush,
        "执行中" => LowBrush,
        _ => MutedBrush
    };

    public string? StatusDetail
    {
        get => _statusDetail;
        set { if (_statusDetail != value) { _statusDetail = value; OnPropertyChanged(); } }
    }

    public void AddTag(string tag)
    {
        string cleaned = tag.Trim().TrimStart('#');
        if (cleaned.Length == 0 || ManualTags.Contains(cleaned, StringComparer.OrdinalIgnoreCase)) return;
        ManualTags.Add(cleaned);
        RefreshTags();
        OnPropertyChanged(nameof(TagText));
        OnPropertyChanged(nameof(SearchBlob));
    }

    private void RefreshTags()
    {
        Tags.Clear();

        var (bg, fg, border) = Item.Match.Decision switch
        {
            MatchDecision.Suggest when Severity >= 5 => (PillRedBg, PillRedFg, PillRedBorder),
            MatchDecision.Suggest when Severity == 4 => (PillOrangeBg, PillOrangeFg, PillOrangeBorder),
            MatchDecision.Suggest when Severity == 3 => (PillAmberBg, PillAmberFg, PillAmberBorder),
            MatchDecision.Suggest => (PillBlueBg, PillBlueFg, PillBlueBorder),
            MatchDecision.Candidate => (PillAmberBg, PillAmberFg, PillAmberBorder),
            MatchDecision.Whitelisted => (PillGreenBg, PillGreenFg, PillGreenBorder),
            _ => (PillGrayBg, PillGrayFg, PillGrayBorder)
        };

        Tags.Add(new TagPill
        {
            Text = SeverityText,
            Background = bg,
            Foreground = fg,
            Border = border,
            ToolTip = SeverityText,
            MaxWidth = 150
        });

        if (_showAll)
        {
            Tags.Add(new TagPill
            {
                Text = "厂商：" + Publisher,
                Background = PillVendorBg,
                Foreground = PillVendorFg,
                Border = PillVendorBorder,
                ToolTip = Publisher,
                MaxWidth = 150
            });
            Tags.Add(new TagPill
            {
                Text = "路径：" + SourcePath,
                Background = PillPathBg,
                Foreground = PillPathFg,
                Border = PillPathBorder,
                ToolTip = SourcePath,
                MaxWidth = 210
            });
            Tags.Add(new TagPill
            {
                Text = "类型：" + TypeText,
                Background = Item.Source == AppSource.Portable ? PillPortableBg
                    : Item.Source == AppSource.Manual ? PillManualBg : PillInstallBg,
                Foreground = Item.Source == AppSource.Portable ? PillPortableFg
                    : Item.Source == AppSource.Manual ? PillManualFg : PillInstallFg,
                Border = Item.Source == AppSource.Portable ? PillPortableBorder
                    : Item.Source == AppSource.Manual ? PillManualBorder : PillInstallBorder,
                ToolTip = TypeText,
                MaxWidth = 85
            });
        }

        foreach (string tag in ManualTags)
        {
            Tags.Add(new TagPill
            {
                Text = "#" + tag,
                Background = PillManualBg,
                Foreground = PillManualFg,
                Border = PillManualBorder,
                ToolTip = tag,
                MaxWidth = 120
            });
        }
    }

    private static string SeverityName(int severity) => severity switch
    {
        >= 5 => "严重",
        4 => "高危",
        3 => "中危",
        2 => "低危",
        1 => "提示",
        _ => "无等级"
    };

    private static Brush Freeze(Color color)
    {
        var brush = new SolidColorBrush(color);
        brush.Freeze();
        return brush;
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    private void OnPropertyChanged([CallerMemberName] string? name = null) =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(name));
}
