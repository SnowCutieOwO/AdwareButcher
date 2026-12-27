using System.Text.Json;
using AdwareButcher.Core.Data;
using AdwareButcher.Core.Util;

namespace AdwareButcher.Core.Catalog;

public sealed record CatalogImportResult(
    int Imported,
    int Fingerprints,
    int Skipped,
    string Version,
    string Path);

/// <summary>Per-file merge counters. Items is every row in the report, Imported is the accepted subset.</summary>
public sealed record CatalogMergeResult(int Items, int Imported, int Fingerprints, int Skipped);

/// <summary>
/// Turns a collector export into catalog entries. The collector never writes the
/// catalog directly: a human reviews the exported JSON, sets <c>label</c> to
/// <c>rogue</c> (or raises <c>severity</c>), and only then runs the import.
/// </summary>
public static class CatalogImporter
{
    private static readonly string[] RogueLabels =
    {
        "rogue", "unwanted", "pua", "adware", "malware", "流氓", "恶意", "推广", "捆绑",
    };

    // Large platform vendors sign many unrelated, perfectly legitimate products with
    // the same certificate. Storing "signed by Microsoft" or "publisher = Microsoft"
    // as a catalog fingerprint makes every one of their components a false positive
    // (OfficePLUS is the concrete case). Those entries are still matched by product
    // name, install directory, folder name and executable name.
    private static readonly HashSet<string> BroadPublisherNormalized = new(StringComparer.Ordinal)
    {
        "microsoft", "google", "apple", "adobe", "intel", "nvidia", "amd", "lenovo",
        "dell", "hp", "hewlett packard", "realtek", "asus", "acer", "samsung", "oracle",
    };

    /// <summary>Imports one reviewed report into the default catalog (CLI compatibility path).</summary>
    public static CatalogImportResult Import(string jsonPath, string? version = null)
    {
        using var catalog = new CatalogDatabase();
        CatalogMergeResult merge = MergeFile(catalog, jsonPath);
        string finalVersion = string.IsNullOrWhiteSpace(version)
            ? DateTime.Now.ToString("yyyy.MM.dd.HHmm")
            : version.Trim();
        catalog.SetCatalogVersion(finalVersion);
        return new CatalogImportResult(merge.Imported, merge.Fingerprints, merge.Skipped, finalVersion, catalog.Path);
    }

    /// <summary>
    /// Merges one collector report into an already-open master catalog. Safe to call
    /// repeatedly: software is merged by normalized name and identical fingerprints are
    /// skipped. <paramref name="includeUnreviewed"/> is for testing only; normal reports
    /// must carry a rogue label/tag or severity &gt;= 4.
    /// </summary>
    public static CatalogMergeResult MergeFile(CatalogDatabase catalog, string jsonPath, bool includeUnreviewed = false)
    {
        using var document = JsonDocument.Parse(File.ReadAllText(jsonPath));
        JsonElement items;
        if (document.RootElement.ValueKind == JsonValueKind.Array)
        {
            items = document.RootElement;
        }
        else if (document.RootElement.ValueKind == JsonValueKind.Object
                 && document.RootElement.TryGetProperty("items", out var array)
                 && array.ValueKind == JsonValueKind.Array)
        {
            items = array;
        }
        else
        {
            throw new InvalidDataException("导出文件格式无效：需要 JSON 数组或包含 items 数组的对象。");
        }

        string origin = "report:" + Path.GetFileName(jsonPath);
        int total = 0, imported = 0, fingerprints = 0, skipped = 0;

        foreach (var item in items.EnumerateArray())
        {
            total++;
            string name = GetString(item, "displayName");
            if (string.IsNullOrWhiteSpace(name)) name = GetString(item, "name");
            if (string.IsNullOrWhiteSpace(name))
            {
                skipped++;
                continue;
            }

            string label = GetString(item, "label");
            int severity = GetInt(item, "severity") ?? 3;
            bool rogueByLabel = RogueLabels.Any(l => string.Equals(l, label, StringComparison.OrdinalIgnoreCase));
            bool rogueByTag = GetStrings(item, "tags").Any(t =>
                RogueLabels.Any(l => t.Contains(l, StringComparison.OrdinalIgnoreCase)));
            if (!includeUnreviewed && !rogueByLabel && !rogueByTag && severity < 4)
            {
                skipped++;
                continue;
            }

            // 保留审核者给出的优先级：1=提示、2=低危、3=中危、4=高危、5=严重。
            // 是否入库由 label/tag/severity 门槛决定，不能用“抬到 4”来伪装已确认。
            severity = severity <= 0 ? 3 : Math.Clamp(severity, 1, 5);
            string softwareId = catalog.UpsertSoftware(name, severity, source: origin);
            imported++;

            foreach (string tag in GetStrings(item, "tags")
                         .Select(t => t.Trim())
                         .Where(t => t.Length > 0)
                         .Distinct(StringComparer.OrdinalIgnoreCase))
            {
                catalog.AddSoftwareTag(softwareId, tag);
            }

            if (catalog.AddFingerprint(softwareId, "display_name_norm",
                    TextNormalizer.NormalizeName(name), "exact", 70, "收集器：程序名")) fingerprints++;

            string publisher = GetString(item, "publisher");
            string publisherNorm = TextNormalizer.NormalizePublisher(publisher);
            bool broadPublisher = BroadPublisherNormalized.Contains(publisherNorm);
            if (!string.IsNullOrWhiteSpace(publisher) && !IsPlaceholderPublisher(publisher))
            {
                if (!broadPublisher
                    && catalog.AddFingerprint(softwareId, "publisher_norm",
                        publisherNorm, "exact", 40, "收集器：厂商"))
                    fingerprints++;
            }

            string installPath = GetString(item, "installPath");
            string installPattern = GetString(item, "installPathPattern");
            // Reports from other machines must not bake in C:\Users\<name>. Prefer the
            // generalized pattern; when absent, generalize the raw path on the fly.
            if (!LooksLikeFileSystemPattern(installPattern) && LooksLikeFileSystemPath(installPath))
                installPattern = TextNormalizer.GeneralizeUserPath(installPath);
            if (LooksLikeFileSystemPattern(installPattern))
            {
                installPattern = installPattern.TrimEnd('\\');
                if (catalog.AddFingerprint(softwareId, "install_dir_glob",
                        installPattern, "glob", 50, "收集器：安装目录（用户名已泛化）"))
                    fingerprints++;

                string folderName = TextNormalizer.FolderNameFromPath(installPattern);
                if (folderName.Length >= 3
                    && catalog.AddFingerprint(softwareId, "folder_name",
                        folderName, "iexact", 45, "收集器：目录名关键词"))
                    fingerprints++;
            }

            string mainExe = GetString(item, "mainExe");
            if (!string.IsNullOrWhiteSpace(mainExe))
            {
                string fileName = System.IO.Path.GetFileName(mainExe);
                if (!string.IsNullOrWhiteSpace(fileName)
                    && !LooksLikeInstallerFile(fileName)
                    && catalog.AddFingerprint(softwareId, "file_name", fileName, "iexact", 50, "收集器：主程序名"))
                    fingerprints++;
            }

            string certThumbprint = GetString(item, "certThumbprint");
            if (!broadPublisher
                && !string.IsNullOrWhiteSpace(certThumbprint)
                && certThumbprint.Length >= 40
                && catalog.AddFingerprint(softwareId, "cert_thumbprint", certThumbprint, "iexact", 85, "收集器：签名证书"))
                fingerprints++;

            string productCode = GetString(item, "productCode");
            if (!string.IsNullOrWhiteSpace(productCode)
                && catalog.AddFingerprint(softwareId, "product_code", productCode, "iexact", 90, "收集器：MSI ProductCode"))
                fingerprints++;

            string upgradeCode = GetString(item, "upgradeCode");
            if (!string.IsNullOrWhiteSpace(upgradeCode)
                && catalog.AddFingerprint(softwareId, "upgrade_code", upgradeCode, "iexact", 95, "收集器：MSI UpgradeCode"))
                fingerprints++;
        }

        return new CatalogMergeResult(total, imported, fingerprints, skipped);
    }

    private static bool IsPlaceholderPublisher(string publisher)
    {
        string value = publisher.Trim();
        return value.Equals("未知厂商", StringComparison.OrdinalIgnoreCase)
            || value.Equals("unknown", StringComparison.OrdinalIgnoreCase)
            || value.Contains("TODO", StringComparison.OrdinalIgnoreCase)
            || value.Contains("<公司名>", StringComparison.Ordinal);
    }

    private static bool LooksLikeFileSystemPath(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        if (path.StartsWith("HKEY_", StringComparison.OrdinalIgnoreCase)) return false;
        try
        {
            return Path.IsPathFullyQualified(path);
        }
        catch
        {
            return false;
        }
    }

    private static bool LooksLikeFileSystemPattern(string path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        if (path.StartsWith("HKEY_", StringComparison.OrdinalIgnoreCase)) return false;
        return path.Length >= 3
            && char.IsLetter(path[0])
            && path[1] == ':'
            && (path[2] == '\\' || path[2] == '/');
    }

    private static bool LooksLikeInstallerFile(string fileName)
    {
        string stem = Path.GetFileNameWithoutExtension(fileName).ToLowerInvariant();
        return stem.StartsWith("unins")
            || stem.StartsWith("uninstall")
            || stem.StartsWith("setup")
            || stem.StartsWith("install")
            || stem.StartsWith("update")
            || stem.StartsWith("updater")
            || stem.StartsWith("helper")
            || stem.StartsWith("vcredist")
            || stem.StartsWith("dxsetup");
    }

    private static string GetString(JsonElement item, string name)
    {
        if (!item.TryGetProperty(name, out var value)) return "";
        return value.ValueKind switch
        {
            JsonValueKind.String => CleanText(ReadJsonString(value)),
            JsonValueKind.Number => value.ToString(),
            _ => "",
        };
    }

    private static string ReadJsonString(JsonElement value)
    {
        try { return value.GetString() ?? ""; }
        catch (InvalidOperationException) { return ""; }
    }

    private static string CleanText(string? value) =>
        TextNormalizer.SanitizeUtf16(value).Replace("\0", "").Trim();

    private static int? GetInt(JsonElement item, string name)
    {
        if (!item.TryGetProperty(name, out var value)) return null;
        if (value.ValueKind == JsonValueKind.Number && value.TryGetInt32(out int number)) return number;
        if (value.ValueKind == JsonValueKind.String)
        {
            try
            {
                if (int.TryParse(value.GetString(), out int parsed)) return parsed;
            }
            catch (InvalidOperationException)
            {
                // Invalid UTF-16 (for example a lone \ud800 escape) in a report must not
                // abort the whole catalog merge.
            }
        }
        return null;
    }

    private static IEnumerable<string> GetStrings(JsonElement item, string name)
    {
        if (!item.TryGetProperty(name, out var value) || value.ValueKind != JsonValueKind.Array)
            yield break;
        foreach (var entry in value.EnumerateArray())
        {
            if (entry.ValueKind == JsonValueKind.String)
            {
                string text;
                try { text = entry.GetString() ?? ""; }
                catch (InvalidOperationException) { text = ""; }
                yield return CleanText(text);
            }
        }
    }
}
