using AdwareButcher.Core.Data;
using AdwareButcher.Core.Match;
using AdwareButcher.Core.Models;
using AdwareButcher.Core.Util;

namespace AdwareButcher.Core.Scan;

/// <summary>
/// Orchestrates installed-software discovery, portable discovery, catalog matching
/// and (optionally) persistence of the scan result.
/// </summary>
public sealed class ScanService
{
    public ScanResult Scan(ScanOptions options, IProgress<ScanProgress>? progress, CancellationToken cancellationToken)
    {
        var result = new ScanResult
        {
            SessionId = IdGen.New("ss_"),
            StartedAt = DateTime.UtcNow,
        };

        CatalogSnapshot snapshot;
        try
        {
            using var catalog = new CatalogDatabase();
            snapshot = catalog.LoadSnapshot();
        }
        catch (Exception ex)
        {
            snapshot = new CatalogSnapshot();
            progress?.Report(new ScanProgress
            {
                Phase = "catalog",
                Message = $"标签库不可用，仅执行扫描：{ex.Message}",
            });
        }

        result.CatalogVersion = snapshot.Version;

        // 1. Installed software from the uninstall registry keys.
        progress?.Report(new ScanProgress { Phase = "registry", Message = "读取已安装程序列表…" });
        var registryScanner = new RegistryScanner();
        var installed = Deduplicate(registryScanner.Scan(progress, cancellationToken, options.VerifySignatures));
        result.Items.AddRange(installed);

        // 2. Portable / green software that has no uninstall entry.
        if (options.IncludePortable && !cancellationToken.IsCancellationRequested)
        {
            // The catalog is the vocabulary: only folders whose name appears in a
            // fingerprint are inspected. This is the "folder name" mode requested for
            // noisy machines; --portable-full restores the broad heuristic.
            var folderKeywords = FolderKeywordExtractor.FromCatalog(snapshot);
            var installedLocations = installed
                .Select(i => i.EffectiveInstallRoot)
                .Where(p => !string.IsNullOrWhiteSpace(p))
                .Select(p => p!)
                .ToList();

            var installedNames = new HashSet<string>(
                installed.Select(i => i.NormalizedDisplayName + "|" + i.NormalizedPublisher),
                StringComparer.Ordinal);

            // 2a. Folders without an uninstall entry (all drives, green-software folders).
            var portableScanner = new PortableScanner();
            var portable = portableScanner.Scan(
                installedLocations, progress, cancellationToken, options.VerifySignatures,
                options.ExtraPortableRoots, options.ExcludedPortableDirs, options.ManualPortableRoots,
                folderKeywords, options.PortableFolderMatchOnly);
            foreach (var item in portable)
            {
                // Explicitly added roots are the user's declaration of intent and
                // must survive registry-name/root deduplication.
                bool manual = item.Raw.TryGetValue("portableManualRoot", out string? manualFlag)
                    && string.Equals(manualFlag, "true", StringComparison.OrdinalIgnoreCase);
                if (!manual && installedNames.Contains(item.NormalizedDisplayName + "|" + item.NormalizedPublisher)) continue;
                if (!manual && HasSameInstallRoot(result.Items, item)) continue;
                result.Items.Add(item);
            }

            // 2b. Start Menu / desktop shortcuts pointing at portable exes.
            var shortcutScanner = new ShortcutScanner();
            var fromShortcuts = options.IncludeShortcuts
                ? shortcutScanner.Scan(
                    result.Items.Select(i => i.EffectiveInstallRoot)
                        .Where(p => !string.IsNullOrWhiteSpace(p))
                        .Select(p => p!)
                        .ToList(),
                    progress, cancellationToken, options.VerifySignatures)
                : new List<ScanItem>();
            foreach (var item in fromShortcuts)
            {
                if (installedNames.Contains(item.NormalizedDisplayName + "|" + item.NormalizedPublisher)) continue;
                if (options.PortableFolderMatchOnly
                    && !FolderKeywordExtractor.Matches(
                        TextNormalizer.FolderNameFromPath(item.InstallLocation), folderKeywords)) continue;
                if (HasSameInstallRoot(result.Items, item)) continue;
                result.Items.Add(item);
            }
        }

        // 2c. Manually entered entries: user picked the main executable and its
        // uninstall entry. They live in local state and are injected on every scan.
        if (options.IncludeManualEntries && !cancellationToken.IsCancellationRequested)
        {
            try
            {
                using var local = new LocalDatabase();
                foreach (var manual in local.GetManualScanEntries())
                {
                    string? exe = manual.MainExe;
                    if (!string.IsNullOrWhiteSpace(exe)
                        && result.Items.Any(i => i.Source == AppSource.Manual
                            && string.Equals(i.MainExe, exe, StringComparison.OrdinalIgnoreCase)))
                        continue;
                    result.Items.Add(manual);
                }
            }
            catch
            {
                // A broken local database must not prevent the normal scan.
            }
        }

        // 2d. Proactive "sniffing" of user-chosen directories. Only catalog-matched
        // programs are kept; unmatched files stay out of the scan list.
        if (options.SniffRoots.Count > 0 && !cancellationToken.IsCancellationRequested)
        {
            var sniffed = new SniffService().Sniff(
                options.SniffRoots, progress, cancellationToken, options.VerifySignatures, snapshot);
            foreach (var item in sniffed)
            {
                // Sniff hits are individual executables, so several matches may live in
                // the same folder (e.g. two installers in Downloads). Dedupe by exe,
                // not by folder.
                bool duplicate = !string.IsNullOrWhiteSpace(item.MainExe)
                    ? result.Items.Any(i => string.Equals(i.MainExe, item.MainExe, StringComparison.OrdinalIgnoreCase))
                    : HasSameInstallRoot(result.Items, item);
                if (duplicate) continue;
                result.Items.Add(item);
            }
        }

        // A suite often yields both the parent folder and a sub-folder (Fix, Bin,
        // an inner app). Keep the parent and drop the nested duplicate.
        result.Items = RemoveNestedPortable(result.Items);

        if (result.Items.Count > options.MaxItems)
        {
            result.Items.RemoveRange(options.MaxItems, result.Items.Count - options.MaxItems);
        }

        // 3. Match every item against the catalog.
        progress?.Report(new ScanProgress { Phase = "match", Message = $"匹配标签库（{result.Items.Count} 项）…" });
        var engine = new MatchEngine(snapshot);
        int done = 0;
        foreach (var item in result.Items)
        {
            cancellationToken.ThrowIfCancellationRequested();
            item.Match = engine.Match(item);
            done++;
            if (done % 25 == 0)
            {
                progress?.Report(new ScanProgress
                {
                    Phase = "match",
                    Message = $"匹配中 {done}/{result.Items.Count}",
                    Current = done,
                    Total = result.Items.Count,
                });
            }
        }

        result.Items.Sort((a, b) =>
        {
            int decision = a.Match.Decision.CompareTo(b.Match.Decision);
            if (decision != 0) return -decision;
            int score = b.Match.Score.CompareTo(a.Match.Score);
            if (score != 0) return score;
            return string.Compare(a.DisplayName, b.DisplayName, StringComparison.OrdinalIgnoreCase);
        });

        result.FinishedAt = DateTime.UtcNow;

        if (options.SaveToDatabase)
        {
            progress?.Report(new ScanProgress { Phase = "save", Message = "保存扫描结果…" });
            using var local = new LocalDatabase();
            local.SaveScan(result);
        }

        progress?.Report(new ScanProgress
        {
            Phase = "done",
            Message = $"完成：{result.Items.Count} 项，建议卸载 {result.SuggestCount}，候选 {result.CandidateCount}，便携 {result.PortableCount}",
            Current = result.Items.Count,
            Total = result.Items.Count,
        });

        return result;
    }

    /// <summary>Drop a portable child folder when its parent folder is already a candidate.</summary>
    private static List<ScanItem> RemoveNestedPortable(List<ScanItem> items)
    {
        var portables = items
            .Where(i => i.Source == AppSource.Portable && !string.IsNullOrWhiteSpace(i.EffectiveInstallRoot))
            .OrderBy(i => (i.EffectiveInstallRoot ?? "").Length)
            .ToList();
        if (portables.Count < 2) return items;

        var remove = new HashSet<ScanItem>();
        foreach (var parent in portables)
        {
            if (remove.Contains(parent)) continue;
            string root = TextNormalizer.NormalizePath(parent.EffectiveInstallRoot!).TrimEnd('\\');
            if (root.Length <= 3) continue;
            foreach (var child in portables)
            {
                if (ReferenceEquals(parent, child) || remove.Contains(child)) continue;
                // A manually selected folder is never silently collapsed into a
                // parent candidate.
                if (child.Raw.TryGetValue("portableManualRoot", out string? manualFlag)
                    && string.Equals(manualFlag, "true", StringComparison.OrdinalIgnoreCase)) continue;
                // Sniff results are explicit per-exe catalog matches; never collapse them.
                if (child.Raw.TryGetValue("sniffed", out string? sniffFlag)
                    && string.Equals(sniffFlag, "true", StringComparison.OrdinalIgnoreCase)) continue;
                string path = TextNormalizer.NormalizePath(child.EffectiveInstallRoot!).TrimEnd('\\');
                if (path.Length > root.Length && path.StartsWith(root + "\\", StringComparison.OrdinalIgnoreCase))
                    remove.Add(child);
            }
        }

        return remove.Count == 0 ? items : items.Where(i => !remove.Contains(i)).ToList();
    }

    /// <summary>Portable folders are discovered twice (disk walk + shortcuts); keep one row per folder.</summary>
    private static bool HasSameInstallRoot(List<ScanItem> items, ScanItem candidate)
    {
        string? root = candidate.EffectiveInstallRoot;
        if (string.IsNullOrWhiteSpace(root)) return false;
        string normalized = TextNormalizer.NormalizePath(root);
        if (normalized.Length <= 3) return false;
        foreach (var item in items)
        {
            string? existing = item.EffectiveInstallRoot;
            if (string.IsNullOrWhiteSpace(existing)) continue;
            if (string.Equals(TextNormalizer.NormalizePath(existing), normalized, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    /// <summary>
    /// The uninstall registry is visible through four views and many products register
    /// themselves more than once. Collapse identical (name, publisher, version) rows and
    /// keep the entry that carries the most actionable data.
    /// </summary>
    private static List<ScanItem> Deduplicate(List<ScanItem> items)
    {
        var map = new Dictionary<string, ScanItem>(StringComparer.Ordinal);
        var order = new List<string>();

        foreach (var item in items)
        {
            string key = item.NormalizedDisplayName + "|" + item.NormalizedPublisher + "|" + (item.DisplayVersion ?? "").Trim().ToLowerInvariant();
            if (key.Trim('|').Length == 0) continue;

            if (!map.TryGetValue(key, out var existing))
            {
                map[key] = item;
                order.Add(key);
                continue;
            }

            if (Rank(item) > Rank(existing))
            {
                MergeFrom(item, existing);
                map[key] = item;
            }
            else
            {
                MergeFrom(existing, item);
            }
        }

        return order.Select(k => map[k]).ToList();
    }

    private static int Rank(ScanItem item)
    {
        int rank = 0;
        if (!string.IsNullOrWhiteSpace(item.InstallLocation)) rank += 4;
        if (!string.IsNullOrWhiteSpace(item.UninstallString)) rank += 2;
        if (!string.IsNullOrWhiteSpace(item.MainExe)) rank += 2;
        if (item.RegistryView == "64") rank += 1;
        if (item.Signed == true) rank += 1;
        return rank;
    }

    private static void MergeFrom(ScanItem source, ScanItem target)
    {
        target.InstallLocation ??= source.InstallLocation;
        target.UninstallString ??= source.UninstallString;
        target.QuietUninstallString ??= source.QuietUninstallString;
        target.MainExe ??= source.MainExe;
        target.ProductCode ??= source.ProductCode;
        target.UpgradeCode ??= source.UpgradeCode;
        target.EstimatedSizeKb ??= source.EstimatedSizeKb;
        target.InstallDate ??= source.InstallDate;
        target.CertThumbprint ??= source.CertThumbprint;
        target.CertSubject ??= source.CertSubject;
        target.Signed ??= source.Signed;
        target.SignatureStatus ??= source.SignatureStatus;
        foreach (var pair in source.Raw)
        {
            if (!target.Raw.ContainsKey(pair.Key)) target.Raw[pair.Key] = pair.Value;
        }
    }
}
