using AdwareButcher.Core.Models;
using AdwareButcher.Core.Util;

namespace AdwareButcher.Core.Scan;

/// <summary>
/// Builds the "known folder name" vocabulary from the catalog. The catalog stores
/// install paths from other machines; their last segment is the most portable part
/// and is also the only part that survives a different user name or drive letter.
/// </summary>
public static class FolderKeywordExtractor
{
    private static readonly HashSet<string> TooGeneric = new(StringComparer.Ordinal)
    {
        "app", "apps", "application", "applications", "bin", "binaries", "cache", "common",
        "data", "default", "desktop", "documents", "download", "downloads", "driver", "drivers",
        "install", "installer", "lib", "libs", "local", "microsoft", "program", "programs",
        "resources", "roaming", "setup", "soft", "software", "system", "temp", "tools", "update",
        "updater", "user", "users", "windows", "x64", "x86",
    };

    public static List<string> FromCatalog(CatalogSnapshot catalog)
    {
        var keywords = new HashSet<string>(StringComparer.Ordinal);
        foreach (var list in catalog.Fingerprints.Values)
        {
            foreach (var fingerprint in list)
            {
                string kind = fingerprint.Kind.ToLowerInvariant();
                if (kind is not ("install_dir_glob" or "folder_name" or "file_name")) continue;

                string segment = kind == "file_name"
                    ? TextNormalizer.FolderNameFromPath(fingerprint.Value)
                    : TextNormalizer.FolderNameFromPath(fingerprint.Value);
                string normalized = TextNormalizer.NormalizeName(segment);
                if (normalized.Length < 3 || TooGeneric.Contains(normalized)) continue;
                keywords.Add(normalized);
            }
        }

        return keywords.OrderBy(k => k, StringComparer.Ordinal).ToList();
    }

    public static bool Matches(string? folderName, IReadOnlyCollection<string> keywords)
    {
        if (keywords.Count == 0 || string.IsNullOrWhiteSpace(folderName)) return false;
        string normalized = TextNormalizer.NormalizeName(folderName);
        if (normalized.Length < 3) return false;

        foreach (string keyword in keywords)
        {
            if (normalized.Equals(keyword, StringComparison.Ordinal)) return true;
            // "360Wallpaper" should match "360Wallpaper5" and vice versa, but never
            // let a two-character token match everything.
            if (keyword.Length >= 4 && normalized.Contains(keyword, StringComparison.Ordinal)) return true;
            if (normalized.Length >= 4 && keyword.Contains(normalized, StringComparison.Ordinal)) return true;
        }
        return false;
    }
}
