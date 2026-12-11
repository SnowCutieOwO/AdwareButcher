namespace AdwareButcher.Core.Models;

public sealed class CatalogSoftware
{
    public string Id { get; set; } = "";
    public string CanonicalName { get; set; } = "";
    public string? VendorId { get; set; }
    public string? VendorName { get; set; }
    public string? Category { get; set; }
    public int Severity { get; set; } = 3;
    public string Status { get; set; } = "active";
    public string? Summary { get; set; }
    public List<string> Tags { get; } = new();
}

public sealed class CatalogFingerprint
{
    public string Id { get; set; } = "";
    public string SoftwareId { get; set; } = "";
    public string Kind { get; set; } = "";
    public string Value { get; set; } = "";
    public string MatchMode { get; set; } = "exact";
    public int Weight { get; set; } = 50;
    public bool Negate { get; set; }
    public string? Platform { get; set; }
    public string? Arch { get; set; }
    public string? VersionMin { get; set; }
    public string? VersionMax { get; set; }
    public string? Note { get; set; }
}

public sealed class CatalogRule
{
    public string Id { get; set; } = "";
    public string? SoftwareId { get; set; }
    public string Name { get; set; } = "";
    public string Logic { get; set; } = "score";
    public List<RuleCondition> Conditions { get; set; } = new();
    public int MinScore { get; set; }
    public int Weight { get; set; } = 50;
    public bool Enabled { get; set; } = true;
    public int Severity { get; set; } = 3;
    public string? VersionMin { get; set; }
    public string? VersionMax { get; set; }
}

public sealed class RuleCondition
{
    public string Field { get; set; } = "";
    public string Op { get; set; } = "eq";
    public string? Value { get; set; }
    public int Weight { get; set; } = 10;
    public bool Negate { get; set; }
    public string? Note { get; set; }
}

public sealed class WhitelistEntry
{
    public string Id { get; set; } = "";
    public string Kind { get; set; } = "";
    public string Value { get; set; } = "";
    public string? Reason { get; set; }
    public string Scope { get; set; } = "global";
}

public sealed class UninstallHint
{
    public string SoftwareId { get; set; } = "";
    public string InstallerFamily { get; set; } = "custom";
    public string? SilentArgs { get; set; }
    public string? UninstallStringOverride { get; set; }
    public List<string> ForceDeletePaths { get; set; } = new();
    public List<string> RegistryKeys { get; set; } = new();
    public List<string> Services { get; set; } = new();
    public List<string> Tasks { get; set; } = new();
    public List<string> StopProcesses { get; set; } = new();
    public bool RequiresReboot { get; set; }
    public string? RiskNote { get; set; }
}

public sealed class CatalogSnapshot
{
    public string Version { get; set; } = "";
    public int SchemaVersion { get; set; }
    public string BuiltAt { get; set; } = "";
    public Dictionary<string, CatalogSoftware> Softwares { get; } = new(StringComparer.Ordinal);
    public Dictionary<string, List<CatalogFingerprint>> Fingerprints { get; } = new(StringComparer.Ordinal);
    public Dictionary<string, List<CatalogRule>> Rules { get; } = new(StringComparer.Ordinal);
    public List<CatalogRule> GlobalRules { get; } = new();
    public List<WhitelistEntry> Whitelist { get; } = new();
    public Dictionary<string, UninstallHint> Hints { get; } = new(StringComparer.Ordinal);

    public int SoftwareCount => Softwares.Count;
    public int FingerprintCount => Fingerprints.Values.Sum(v => v.Count);
    public int RuleCount => Rules.Values.Sum(v => v.Count) + GlobalRules.Count;

    public IEnumerable<CatalogSoftware> ActiveSoftwares => Softwares.Values.Where(s => s.Status == "active");
}
