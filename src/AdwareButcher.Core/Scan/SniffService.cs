using System.Diagnostics;
using AdwareButcher.Core.Data;
using AdwareButcher.Core.Match;
using AdwareButcher.Core.Models;
using AdwareButcher.Core.Util;

namespace AdwareButcher.Core.Scan;

/// <summary>
/// Directory sniffing ("嗅探"): walk user-chosen folders and test each executable
/// individually against the catalog. Unlike the portable scanner this does not
/// pick one "main" exe per folder — a Downloads folder can hold several installers,
/// each of which must be matched on its own metadata.
/// </summary>
public sealed class SniffService
{
    private const int MaxVisitedDirs = 40000;
    private const int MaxFiles = 20000;
    private static readonly TimeSpan MaxDuration = TimeSpan.FromMinutes(8);

    public List<ScanItem> Sniff(
        IReadOnlyCollection<string> roots,
        IProgress<ScanProgress>? progress,
        CancellationToken cancellationToken,
        bool verifySignatures = true,
        CatalogSnapshot? snapshot = null)
    {
        var selected = roots
            .Where(r => !string.IsNullOrWhiteSpace(r))
            .Select(r => r.Trim())
            .Where(r => Directory.Exists(r))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (selected.Count == 0) return new List<ScanItem>();

        snapshot ??= LoadCatalog(out _);
        var engine = new MatchEngine(snapshot);
        bool needHash = snapshot.Fingerprints.Values
            .SelectMany(v => v)
            .Any(f => f.Kind.Equals("file_sha256", StringComparison.OrdinalIgnoreCase));
        if (!needHash)
        {
            needHash = snapshot.Whitelist.Any(w =>
                w.Kind.Equals("file_sha256", StringComparison.OrdinalIgnoreCase));
        }

        var result = new List<ScanItem>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var stopwatch = Stopwatch.StartNew();
        int visitedDirs = 0;
        int inspected = 0;
        int files = 0;

        for (int rootIndex = 0; rootIndex < selected.Count; rootIndex++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string root = selected[rootIndex];
            progress?.Report(new ScanProgress
            {
                Phase = "sniff",
                Message = $"嗅探目录：{root}",
                Current = rootIndex,
                Total = selected.Count,
            });

            var stack = new Stack<(string Path, int Depth)>();
            stack.Push((Path.GetFullPath(root), 0));

            while (stack.Count > 0)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (visitedDirs++ > MaxVisitedDirs || files >= MaxFiles || stopwatch.Elapsed > MaxDuration)
                    break;

                var (dir, depth) = stack.Pop();
                if (depth > 16) continue;
                if (IsSystemDirectory(dir)) continue;

                List<string> exes;
                try
                {
                    exes = Directory.EnumerateFiles(dir, "*.exe", SearchOption.TopDirectoryOnly).ToList();
                }
                catch
                {
                    exes = new List<string>();
                }

                foreach (string exe in exes)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    if (files++ >= MaxFiles || stopwatch.Elapsed > MaxDuration) break;
                    string full;
                    try { full = Path.GetFullPath(exe); } catch { continue; }
                    if (!seen.Add(full)) continue;

                    inspected++;
                    if (inspected % 50 == 0)
                    {
                        progress?.Report(new ScanProgress
                        {
                            Phase = "sniff",
                            Message = $"嗅探中：{inspected} 个程序，命中 {result.Count} 项",
                            Current = inspected,
                            Total = inspected + 1,
                        });
                    }

                    ScanItem? item = Inspect(full, dir, verifySignatures, needHash, root);
                    if (item is null) continue;

                    item.Match = engine.Match(item);
                    if (item.Match.Decision is not (MatchDecision.Suggest or MatchDecision.Candidate))
                        continue;
                    result.Add(item);
                }

                try
                {
                    foreach (string sub in Directory.EnumerateDirectories(dir))
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        try
                        {
                            var attributes = File.GetAttributes(sub);
                            if ((attributes & FileAttributes.ReparsePoint) != 0) continue;
                        }
                        catch { continue; }
                        stack.Push((sub, depth + 1));
                    }
                }
                catch { /* inaccessible */ }
            }
        }

        result.Sort((a, b) =>
        {
            int decision = b.Match.Decision.CompareTo(a.Match.Decision);
            if (decision != 0) return decision;
            int score = b.Match.Score.CompareTo(a.Match.Score);
            if (score != 0) return score;
            return string.Compare(a.DisplayName, b.DisplayName, StringComparison.OrdinalIgnoreCase);
        });

        progress?.Report(new ScanProgress
        {
            Phase = "sniff",
            Message = $"嗅探完成：检查 {inspected} 个程序，命中 {result.Count} 项",
            Current = inspected,
            Total = inspected,
        });
        return result;
    }

    private static ScanItem? Inspect(
        string exe, string dir, bool verifySignatures, bool needHash, string sniffRoot)
    {
        try
        {
            var pe = PeInfoReader.Read(exe);
            var signature = verifySignatures
                ? SignatureInspector.Inspect(exe)
                : new SignatureInfo(false, null, null, null, "Skipped", false);
            string fileName = Path.GetFileNameWithoutExtension(exe);
            string display = pe.ProductName ?? pe.FileDescription ?? fileName;
            if (string.IsNullOrWhiteSpace(display)) display = fileName;
            display = TextNormalizer.TruncateSafe(display.Trim(), 200);
            if (display.Length == 0) return null;

            var item = new ScanItem
            {
                Source = AppSource.Portable,
                DisplayName = display,
                DisplayVersion = pe.ProductVersion ?? pe.FileVersion,
                Publisher = pe.CompanyName,
                InstallLocation = dir,
                MainExe = exe,
                FileSha256 = needHash ? PeInfoReader.ComputeSha256(exe) : null,
                Signed = signature.HasSignature,
                SignatureStatus = signature.Status,
                CertThumbprint = signature.Thumbprint,
                CertSubject = signature.Subject,
                CertIssuer = signature.Issuer,
                CompanyName = pe.CompanyName,
                ProductName = pe.ProductName,
                FileDescription = pe.FileDescription,
                OriginalFilename = pe.OriginalFilename,
                DirectoryInAppData = dir.Contains(@"\AppData\", StringComparison.OrdinalIgnoreCase),
            };
            item.Raw["sniffed"] = "true";
            item.Raw["sniffRoot"] = sniffRoot;
            return item;
        }
        catch
        {
            return null;
        }
    }

    private static bool IsSystemDirectory(string dir)
    {
        string normalized = TextNormalizer.NormalizePath(dir);
        if (normalized.Equals(@"c:\windows", StringComparison.OrdinalIgnoreCase)
            || normalized.StartsWith(@"c:\windows\", StringComparison.OrdinalIgnoreCase))
            return true;
        if (normalized.Contains(@"\$recycle.bin", StringComparison.OrdinalIgnoreCase)
            || normalized.Contains(@"\system volume information", StringComparison.OrdinalIgnoreCase))
            return true;
        return false;
    }

    /// <summary>Loads the catalog and returns its version alongside the snapshot.</summary>
    public static CatalogSnapshot LoadCatalog(out string version)
    {
        using var catalog = new CatalogDatabase();
        var snapshot = catalog.LoadSnapshot();
        version = snapshot.Version;
        return snapshot;
    }
}
