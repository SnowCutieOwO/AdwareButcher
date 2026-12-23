using AdwareButcher.Core.Util;

namespace AdwareButcher.Core.Models;

public enum AppSource
{
    Registry,
    Msi,
    Store,
    Portable,
    Service,
    Shortcut,
    Manual,
}

public enum MatchDecision
{
    None,
    Candidate,
    Suggest,
    Whitelisted,
}

public sealed class ScanOptions
{
    public bool IncludePortable { get; set; } = true;
    public bool IncludeShortcuts { get; set; } = true;
    public bool IncludeManualEntries { get; set; } = true;
    public bool VerifySignatures { get; set; } = true;
    public bool SaveToDatabase { get; set; } = true;

    /// <summary>
    /// When true (default) only folders whose names occur in the catalog are examined.
    /// Custom/manual roots are still scanned fully. Set false to walk every fixed drive
    /// with the old heuristic.
    /// </summary>
    public bool PortableFolderMatchOnly { get; set; } = true;

    public List<string> ExtraPortableRoots { get; set; } = new();
    public List<string> ManualPortableRoots { get; set; } = new();
    public List<string> ExcludedPortableDirs { get; set; } = new();
    /// <summary>Directories searched proactively for catalog matches (sniffing).</summary>
    public List<string> SniffRoots { get; set; } = new();
    public int MaxItems { get; set; } = 6000;
}

public sealed class ScanProgress
{
    public string Phase { get; init; } = "";
    public string Message { get; init; } = "";
    public int Current { get; init; }
    public int Total { get; init; }
    public double? Fraction => Total > 0 ? Math.Clamp((double)Current / Total, 0, 1) : null;
}

public sealed class ScanResult
{
    public string SessionId { get; set; } = IdGen.New("ss_");
    public DateTime StartedAt { get; set; } = DateTime.UtcNow;
    public DateTime FinishedAt { get; set; }
    public string CatalogVersion { get; set; } = "";
    public List<ScanItem> Items { get; set; } = new();
    public string? Error { get; set; }

    public int InstalledCount => Items.Count(i => !i.IsPortable);
    public int PortableCount => Items.Count(i => i.IsPortable);
    public int SuggestCount => Items.Count(i => i.Match.Decision == MatchDecision.Suggest);
    public int CandidateCount => Items.Count(i => i.Match.Decision == MatchDecision.Candidate);
}

public sealed class ScanItem
{
    public string Id { get; set; } = IdGen.New("si_");
    public AppSource Source { get; set; }
    public bool IsPortable => Source == AppSource.Portable;

    public string? RegistryKey { get; set; }
    public string? RegistryView { get; set; }

    public string DisplayName { get; set; } = "";
    public string? DisplayVersion { get; set; }
    public string? Publisher { get; set; }
    public string? InstallLocation { get; set; }
    public string? UninstallString { get; set; }
    public string? QuietUninstallString { get; set; }
    public string? MainExe { get; set; }

    public string? FileSha256 { get; set; }
    public string? CertThumbprint { get; set; }
    public string? CertSubject { get; set; }
    public string? CertIssuer { get; set; }
    public string? ProductCode { get; set; }
    public string? UpgradeCode { get; set; }

    public long? EstimatedSizeKb { get; set; }
    public string? InstallDate { get; set; }
    public bool? Signed { get; set; }
    public string? SignatureStatus { get; set; }

    public bool IsSystemComponent { get; set; }
    public bool IsUpdate { get; set; }

    public string? CompanyName { get; set; }
    public string? ProductName { get; set; }
    public string? FileDescription { get; set; }
    public string? OriginalFilename { get; set; }
    public int? FileCount { get; set; }
    public bool? DirectoryInAppData { get; set; }
    public string? InstallerFamily { get; set; }

    public Dictionary<string, string?> Raw { get; } = new(StringComparer.OrdinalIgnoreCase);

    public MatchResult Match { get; set; } = new();

    public string EffectiveInstallRoot
    {
        get
        {
            if (!string.IsNullOrWhiteSpace(InstallLocation)) return InstallLocation!;
            if (!string.IsNullOrWhiteSpace(MainExe))
            {
                try { return System.IO.Path.GetDirectoryName(MainExe!) ?? string.Empty; }
                catch { return string.Empty; }
            }
            return string.Empty;
        }
    }

    public string NormalizedDisplayName => TextNormalizer.NormalizeName(DisplayName);
    public string NormalizedPublisher => TextNormalizer.NormalizePublisher(Publisher);
    public string NormalizedInstallRoot => TextNormalizer.NormalizePath(EffectiveInstallRoot);
    public string ExeName
    {
        get
        {
            if (string.IsNullOrWhiteSpace(MainExe)) return string.Empty;
            try { return System.IO.Path.GetFileName(MainExe!); } catch { return string.Empty; }
        }
    }
}

public sealed class MatchResult
{
    public string? SoftwareId { get; set; }
    public string? SoftwareName { get; set; }
    public string? VendorName { get; set; }
    public string? Category { get; set; }
    public int Severity { get; set; }
    public int Score { get; set; }
    public MatchDecision Decision { get; set; }
    public bool IsWhitelisted { get; set; }
    public string? WhitelistReason { get; set; }
    public List<string> Tags { get; set; } = new();
    public List<MatchEvidence> Evidence { get; set; } = new();
}

public sealed class MatchEvidence
{
    public string? FingerprintId { get; set; }
    public string? RuleId { get; set; }
    public string Field { get; set; } = "";
    public string Expected { get; set; } = "";
    public string Actual { get; set; } = "";
    public int Weight { get; set; }
    public int Contribution { get; set; }
    public string? Note { get; set; }
}
