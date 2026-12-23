using System.Diagnostics;
using System.Runtime.Versioning;
using AdwareButcher.Core.Models;
using AdwareButcher.Core.Util;

namespace AdwareButcher.Core.Scan;

/// <summary>
/// Finds programs that exist on disk but have no uninstall entry.
///
/// Earlier versions were too strict: they only looked at Program Files and a few
/// AppData folders, required PE version resources, and dropped any folder that
/// contained an uninstaller. Real "green" software is often a folder on D:\ with
/// a single unsigned exe, no version resource, and an optional uninstaller, so the
/// scanner now also walks fixed-drive roots and accepts exe-only folders.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class PortableScanner
{
    private static readonly HashSet<string> SkipDirectoryNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "windows", "winsxs", "installer", "system32", "syswow64", "microsoft", "common files",
        "windowsapps", "package cache", "temp", "tmp", "cache", "caches", "node_modules", ".git",
        "logs", "log", "locales", "locale", "resources", "plugins", "extensions", "updater",
        "update", "updates", "crashpad", "crashreports", "crashdumps", "redist", "redistributables",
        "obj", "runtime", "runtimes", "python", "python3", "nodejs", "node",
        "drivers", "driverstore", "servicing", "softwaredistribution", "assembly", "dotnet",
        "internet explorer", "windows security", "windows defender", "windows mail", "windows media player",
        "ufd", "browsercore", "xboxservice", "installer2", "nvdlist", "pushscan", "wifitools",
        "shared", "core", "coreSync", "ruxim", "modifiablewindowsapps",
        "windows kits", "reference assemblies", "msbuild", "windows portable devices", "windows sidebar",
        "fix", "crack", "patch", "keygen", "bin", "binaries", "x64", "x86", "cef",
        "program files", "program files (x86)", "programdata", "users", "recovery", "perflogs",
        "$recycle.bin", "system volume information", "msocache", "config.msi", "windows.old",
        "intel", "amd", "nvidia", "application data", "default", "all users",
    };

    private static readonly HashSet<string> SkipFilePrefixes = new(StringComparer.OrdinalIgnoreCase)
    {
        "unins", "uninstall", "setup", "install", "update", "updater", "crash", "report",
        "helper", "service", "elevate", "vcredist", "dxsetup", "dotnet",
    };

    private static readonly string[] InstallerWords =
    {
        "setup", "installer", "install", "self-extract", "self extract", "sfx",
        "7-zip", "winrar", "inno", "nullsoft", "nsis",
    };

    private static readonly string[] DriveFolderNames =
    {
        "Tools", "Apps", "Programs", "Portable", "Green", "Software", "Soft", "软件", "绿色软件",
    };

    public List<ScanItem> Scan(
        IReadOnlyCollection<string> installedLocations,
        IProgress<ScanProgress>? progress,
        CancellationToken cancellationToken,
        bool verifySignatures = true,
        IReadOnlyCollection<string>? extraRoots = null,
        IReadOnlyCollection<string>? excludedDirs = null,
        IReadOnlyCollection<string>? manualRoots = null,
        IReadOnlyCollection<string>? folderKeywords = null,
        bool requireFolderKeyword = false,
        bool rootsOnly = false,
        int extraDepth = 3)
    {
        var allExtraRoots = (extraRoots ?? Array.Empty<string>())
            .Concat(manualRoots ?? Array.Empty<string>())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        var keywords = (folderKeywords ?? Array.Empty<string>())
            .Select(TextNormalizer.NormalizeName)
            .Where(k => k.Length >= 3)
            .Distinct(StringComparer.Ordinal)
            .ToList();
        var roots = BuildRoots(allExtraRoots, requireFolderKeyword, rootsOnly, extraDepth);
        var excluded = (excludedDirs ?? Array.Empty<string>())
            .Select(TextNormalizer.NormalizePath)
            .Where(p => p.Length > 3)
            .Distinct()
            .ToList();
        var manual = (manualRoots ?? Array.Empty<string>())
            .Select(TextNormalizer.NormalizePath)
            .Where(p => p.Length > 3)
            .Distinct()
            .ToList();
        var installed = installedLocations
            .Select(TextNormalizer.NormalizePath)
            .Where(p => p.Length > 3 && !IsBroadInstalledRoot(p))
            .Distinct()
            .ToList();

        var lenientRoots = allExtraRoots
            .Select(TextNormalizer.NormalizePath)
            .Where(p => p.Length > 3)
            .Distinct()
            .ToList();

        var items = new List<ScanItem>();
        var seenProducts = new HashSet<string>(StringComparer.Ordinal);
        var stopwatch = Stopwatch.StartNew();
        int maxVisitedDirs = rootsOnly ? 40000 : requireFolderKeyword ? 60000 : 18000;
        TimeSpan maxDuration = TimeSpan.FromMinutes(rootsOnly ? 8 : requireFolderKeyword ? 8 : 4);
        int totalFiles = 0;
        int visitedDirs = 0;

        for (int rootIndex = 0; rootIndex < roots.Count; rootIndex++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var (root, maxDepth) = roots[rootIndex];
            if (!Directory.Exists(root)) continue;

            progress?.Report(new ScanProgress
            {
                Phase = "portable",
                Message = $"扫描便携应用目录：{root}",
                Current = rootIndex,
                Total = roots.Count,
            });

            var stack = new Stack<(string Path, int Depth)>();
            stack.Push((root, 0));

            while (stack.Count > 0)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (visitedDirs++ > maxVisitedDirs || stopwatch.Elapsed > maxDuration) break;

                var (dir, depth) = stack.Pop();
                if (depth > maxDepth) continue;
                if (IsSystemDirectory(dir)) continue;
                if (IsUnderAny(dir, excluded)) continue;
                // A folder the user explicitly added is authoritative: do not let a
                // registry entry for the same directory hide portable apps and their
                // uninstallers inside it.
                bool manualDir = IsUnderAny(dir, manual);
                bool explicitDir = IsUnderAny(dir, lenientRoots);
                if (!manualDir && !explicitDir && IsUnderAny(dir, installed)) continue;

                List<string> exes;
                try
                {
                    exes = Directory.EnumerateFiles(dir, "*.exe", SearchOption.TopDirectoryOnly)
                        .Take(120)
                        .ToList();
                }
                catch { exes = new List<string>(); }

                totalFiles += exes.Count;
                bool keywordHit = FolderKeywordExtractor.Matches(
                    Path.GetFileName(dir.TrimEnd('\\')), keywords);
                // Folder-name mode still walks the tree, but it only spends PE/signature
                // work on folders whose name occurs in the catalog (or was explicitly
                // added by the user). This removes most installer/repack false positives
                // and cuts the scan from minutes to seconds.
                bool evaluate = !requireFolderKeyword || keywordHit || manualDir || explicitDir;
                if (evaluate && exes.Count > 0)
                {
                    var candidate = EvaluateDirectory(
                        dir, exes, verifySignatures, cancellationToken,
                        lenient: explicitDir || manualDir || keywordHit,
                        searchParentUninstaller: explicitDir || manualDir);
                    if (candidate is not null)
                    {
                        if (manualDir) candidate.Raw["portableManualRoot"] = "true";
                        if (keywordHit) candidate.Raw["portableKeywordMatch"] = "true";
                        string key = TextNormalizer.NormalizeName(candidate.ProductName ?? candidate.DisplayName)
                            + "|" + TextNormalizer.NormalizePublisher(candidate.CompanyName ?? candidate.Publisher);
                        if (key != "|" && seenProducts.Add(key))
                        {
                            items.Add(candidate);
                            if (items.Count >= 600) break;
                        }
                    }
                }

                if (depth >= maxDepth) continue;
                try
                {
                    foreach (string sub in Directory.EnumerateDirectories(dir))
                    {
                        cancellationToken.ThrowIfCancellationRequested();
                        string name = Path.GetFileName(sub);
                        // Under a user-specified root, names such as "bin" or "plugins"
                        // are normal application layout; only the OS directories are
                        // still filtered out by IsSystemDirectory below.
                        if (!manualDir && SkipDirectoryNames.Contains(name)) continue;
                        try
                        {
                            var attributes = File.GetAttributes(sub);
                            if ((attributes & FileAttributes.ReparsePoint) != 0) continue;
                            if ((attributes & FileAttributes.System) != 0 && depth > 0) continue;
                        }
                        catch { continue; }
                        stack.Push((sub, depth + 1));
                    }
                }
                catch { /* inaccessible directory */ }
            }

            if (items.Count >= 600) break;
        }

        progress?.Report(new ScanProgress
        {
            Phase = "portable",
            Message = $"便携应用扫描完成：{items.Count} 个候选（检查 {visitedDirs} 个目录 / {totalFiles} 个 exe）",
            Current = roots.Count,
            Total = roots.Count,
        });

        return items;
    }

    private static ScanItem? EvaluateDirectory(
        string dir, List<string> exes, bool verifySignatures, CancellationToken cancellationToken,
        bool lenient, bool searchParentUninstaller = false)
    {
        string dirName = Path.GetFileName(dir.TrimEnd('\\'));
        if (string.IsNullOrWhiteSpace(dirName)) dirName = dir;

        string? bestExe = null;
        PeInfo bestPe = new(null, null, null, null, null, null);
        long bestSize = -1;
        int bestScore = int.MinValue;
        int plausibleCount = 0;

        foreach (string exe in exes)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string name = Path.GetFileNameWithoutExtension(exe);
            if (SkipFilePrefixes.Any(p => name.StartsWith(p, StringComparison.OrdinalIgnoreCase))) continue;
            bool installerName = IsInstallerExeName(name)
                || name.StartsWith("setup", StringComparison.OrdinalIgnoreCase)
                || name.StartsWith("install", StringComparison.OrdinalIgnoreCase);
            // Never pick an uninstaller as the application's main executable.
            if (IsUninstallerExeName(name)) continue;
            if (!lenient && (installerName
                || name.EndsWith("update", StringComparison.OrdinalIgnoreCase)
                || name.EndsWith("updater", StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            long size;
            try { size = new FileInfo(exe).Length; } catch { continue; }
            if (size < 32 * 1024) continue;

            plausibleCount++;
            var pe = PeInfoReader.Read(exe);
            int score = 0;
            if (!string.IsNullOrWhiteSpace(pe.ProductName)) score += 3;
            if (!string.IsNullOrWhiteSpace(pe.CompanyName)) score += 2;
            if (!string.IsNullOrWhiteSpace(pe.FileDescription)) score += 1;
            if (size > 1_000_000) score += 1;
            if (!string.IsNullOrWhiteSpace(pe.OriginalFilename)) score += 1;
            // In an explicitly added folder an installer is allowed as a last resort,
            // but a real app exe still wins over setup/install stubs.
            if (installerName) score -= 5;

            if (score > bestScore || (score == bestScore && size > bestSize))
            {
                bestScore = score;
                bestExe = exe;
                bestPe = pe;
                bestSize = size;
            }
        }

        if (bestExe is null || plausibleCount == 0) return null;
        if (IsWindowsOsComponent(bestPe)) return null;

        bool hasVersionInfo = bestScore >= 3;
        string normalizedDir = TextNormalizer.NormalizeName(dirName);
        string normalizedExe = TextNormalizer.NormalizeName(Path.GetFileNameWithoutExtension(bestExe));
        bool nameMatch = normalizedDir.Length >= 2 && normalizedExe.Length >= 2
            && (normalizedDir.Contains(normalizedExe, StringComparison.Ordinal)
                || normalizedExe.Contains(normalizedDir, StringComparison.Ordinal));

        string normalizedCompany = TextNormalizer.NormalizeName(bestPe.CompanyName ?? "");
        bool companyMatch = normalizedCompany.Length >= 3 && normalizedDir.Length >= 2
            && (normalizedCompany.Contains(normalizedDir, StringComparison.Ordinal)
                || normalizedDir.Contains(normalizedCompany, StringComparison.Ordinal));

        // No version resource: only trust a folder with one obvious main exe, or
        // a folder whose name matches the exe (Foo\Foo.exe, Foo\foo-launcher.exe).
        if (!hasVersionInfo && plausibleCount > 1 && !nameMatch) return null;

        // A real application's product/company usually appears in its folder name.
        // If neither matches, it is normally a component or helper (a 7-Zip exe in
        // a repack folder, an "Adobe Extractor" inside Lightroom), not an app.
        if (!lenient && !nameMatch && !companyMatch) return null;

        string product = bestPe.ProductName ?? bestPe.FileDescription ?? dirName;
        product = product.Trim();
        if (product.Length == 0) product = dirName;
        product = TextNormalizer.TruncateSafe(product, 200);

        string? publisher = bestPe.CompanyName;
        string? version = bestPe.ProductVersion ?? bestPe.FileVersion;
        var signature = verifySignatures
            ? SignatureInspector.Inspect(bestExe)
            : new SignatureInfo(false, null, null, null, "Skipped", false);

        int fileCount = 0;
        bool hasConfig = false;
        try
        {
            foreach (string file in Directory.EnumerateFiles(dir).Take(3000))
            {
                fileCount++;
                string ext = Path.GetExtension(file);
                if (ext.Equals(".ini", StringComparison.OrdinalIgnoreCase)
                    || ext.Equals(".json", StringComparison.OrdinalIgnoreCase)
                    || ext.Equals(".xml", StringComparison.OrdinalIgnoreCase)
                    || ext.Equals(".conf", StringComparison.OrdinalIgnoreCase))
                    hasConfig = true;
            }
        }
        catch { /* ignore */ }

        string? uninstaller = FindUninstaller(dir);
        // A user-specified folder often keeps its uninstaller one level above the
        // actual program directory (for example Vendor\App\App.exe +
        // Vendor\unins000.exe). Only look one level up for explicit/manual roots,
        // where the user declared that the whole tree belongs together.
        if (uninstaller is null && searchParentUninstaller)
        {
            try
            {
                string? parent = Path.GetDirectoryName(dir.TrimEnd('\\'));
                if (!string.IsNullOrWhiteSpace(parent) && parent.Length > 3)
                    uninstaller = FindUninstaller(parent);
            }
            catch { /* ignore */ }
        }
        bool hasUninstaller = uninstaller is not null;
        var overlay = PeOverlayReader.Inspect(bestExe);
        if (!lenient && LooksLikeInstallerBundle(bestExe, bestPe, overlay, fileCount, hasConfig, hasVersionInfo))
        {
            return null;
        }

        double confidence = 0.35;
        if (hasVersionInfo) confidence += 0.15;
        if (!string.IsNullOrWhiteSpace(bestPe.CompanyName)) confidence += 0.1;
        if (plausibleCount == 1) confidence += 0.1;
        if (nameMatch) confidence += 0.1;
        if (fileCount >= 3) confidence += 0.05;
        if (hasConfig) confidence += 0.05;
        if (hasUninstaller) confidence += 0.05;
        confidence = Math.Min(0.95, confidence);

        var item = new ScanItem
        {
            Source = AppSource.Portable,
            DisplayName = TextNormalizer.CleanString(product, 300) ?? product,
            DisplayVersion = TextNormalizer.CleanString(version, 100),
            Publisher = TextNormalizer.CleanString(publisher, 300),
            InstallLocation = dir,
            MainExe = bestExe,
            UninstallString = string.IsNullOrWhiteSpace(uninstaller) ? null : "\"" + uninstaller + "\"",
            Signed = signature.HasSignature,
            SignatureStatus = signature.Status,
            CertThumbprint = signature.Thumbprint,
            CertSubject = signature.Subject,
            CertIssuer = signature.Issuer,
            CompanyName = bestPe.CompanyName,
            ProductName = bestPe.ProductName,
            FileDescription = bestPe.FileDescription,
            OriginalFilename = bestPe.OriginalFilename,
            FileCount = fileCount,
            DirectoryInAppData = IsInAppData(dir),
            InstallerFamily = "none",
        };

        item.Raw["portableConfidence"] = confidence.ToString("0.00");
        item.Raw["portableHasConfig"] = hasConfig ? "true" : "false";
        item.Raw["portableHasUninstaller"] = hasUninstaller ? "true" : "false";
        item.Raw["portableHasVersionInfo"] = hasVersionInfo ? "true" : "false";
        item.Raw["portableExeCount"] = plausibleCount.ToString();
        if (!string.IsNullOrWhiteSpace(uninstaller)) item.Raw["portableUninstaller"] = uninstaller;
        return item;
    }

    /// <summary>
    /// A self-extracting installer is usually one big exe with its payload in the
    /// PE overlay. It looks exactly like a single-exe portable app to the normal
    /// version-resource heuristics, so require an installer name/company plus
    /// overlay evidence before dropping it.
    /// </summary>
    private static bool LooksLikeInstallerBundle(
        string exe, PeInfo pe, PeOverlayInfo? overlay, int fileCount, bool hasConfig, bool hasVersionInfo)
    {
        string fileName = Path.GetFileNameWithoutExtension(exe);
        string product = pe.ProductName ?? "";
        string description = pe.FileDescription ?? "";
        string company = pe.CompanyName ?? "";

        bool nameHit = ContainsInstallerWord(fileName)
            || ContainsInstallerWord(product)
            || ContainsInstallerWord(description);
        bool companyHit = ContainsInstallerWord(company);
        bool archive = overlay?.HasEmbeddedArchive == true;
        bool bigOverlay = overlay?.OverlaySize >= 512 * 1024;

        if (nameHit && (archive || bigOverlay)) return true;
        if (archive && companyHit) return true;
        if (archive && !hasVersionInfo && fileCount <= 3) return true;
        if (nameHit && bigOverlay && !hasConfig) return true;
        if (archive && overlay!.ArchiveSignature is "inno" or "nsis" or "installshield" && fileCount <= 5)
        {
            return true;
        }

        return false;
    }

    /// <summary>
    /// Installer/updater payloads live next to the real app in many portable folders
    /// (7-Zip ships 7zFM.exe and 7z2408-x64.exe side by side). They must never be
    /// chosen as the app's main executable, otherwise the whole folder is either
    /// labelled with the installer's product name or dropped as an SFX.
    /// </summary>
    private static bool IsInstallerExeName(string name)
    {
        string n = name.ToLowerInvariant();
        if (n.StartsWith("setup") || n.StartsWith("install") || n.StartsWith("unins")
            || n.StartsWith("update") || n.StartsWith("vcredist") || n.StartsWith("dxsetup")
            || n.StartsWith("dotnet"))
        {
            return true;
        }
        // 7z2408-x64, 7z1900, 7zSD.sfx, 7zS.sfx: versioned 7-Zip installers/SFX stubs.
        if (n.StartsWith("7z") && n.Length > 2 && (char.IsDigit(n[2]) || n[2] is 's'))
        {
            return true;
        }
        return n.Contains("-setup") || n.Contains("_setup") || n.Contains("installer");
    }

    private static bool ContainsInstallerWord(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return false;
        foreach (string word in InstallerWords)
        {
            if (value.Contains(word, StringComparison.OrdinalIgnoreCase)) return true;
        }
        return false;
    }

    private static bool IsUninstallerExeName(string name)
    {
        string n = name.ToLowerInvariant();
        return n.StartsWith("unins", StringComparison.Ordinal)
            || n.StartsWith("uninstall", StringComparison.Ordinal)
            || n.StartsWith("uninst", StringComparison.Ordinal)
            || n.Contains("卸载", StringComparison.Ordinal)
            || n.Contains("uninstall", StringComparison.Ordinal);
    }

    /// <summary>Finds the uninstall entry shipped inside a portable/green folder.</summary>
    private static string? FindUninstaller(string dir)
    {
        try
        {
            string? fallback = null;
            foreach (string file in Directory.EnumerateFiles(dir, "*.exe", SearchOption.TopDirectoryOnly)
                         .Take(500))
            {
                string name = Path.GetFileName(file);
                if (!IsUninstallerExeName(name)) continue;
                if (name.StartsWith("uninstall", StringComparison.OrdinalIgnoreCase)
                    || name.StartsWith("unins", StringComparison.OrdinalIgnoreCase)
                    || name.Contains("卸载", StringComparison.Ordinal))
                {
                    return file;
                }
                fallback ??= file;
            }
            return fallback;
        }
        catch { /* ignore */ }
        return null;
    }

    private static bool IsWindowsOsComponent(PeInfo pe)
    {
        string company = pe.CompanyName ?? "";
        string product = pe.ProductName ?? "";
        string description = pe.FileDescription ?? "";
        bool microsoft = company.Contains("Microsoft", StringComparison.OrdinalIgnoreCase);
        bool windowsOs =
            (product.Contains("Windows", StringComparison.OrdinalIgnoreCase) || description.Contains("Windows", StringComparison.OrdinalIgnoreCase))
            && (product.Contains("Operating System", StringComparison.OrdinalIgnoreCase)
                || description.Contains("Operating System", StringComparison.OrdinalIgnoreCase)
                || product.Contains("操作系统", StringComparison.Ordinal)
                || description.Contains("操作系统", StringComparison.Ordinal));
        return microsoft && windowsOs;
    }

    private static bool IsSystemDirectory(string dir)
    {
        string normalized = TextNormalizer.NormalizePath(dir);
        if (normalized.StartsWith(@"c:\windows", StringComparison.Ordinal)) return true;
        foreach (string marker in new[]
        {
            @"\windows defender", @"\windows photo viewer", @"\windows security", @"\windows mail",
            @"\windows media player", @"\internet explorer", @"\windows installer clean up", @"\commonf_inst",
            @"\common files\", @"\ruxim", @"\modifiablewindowsapps", @"\windows kits",
            @"\reference assemblies", @"\msbuild", @"\windows portable devices", @"\windows sidebar",
        })
        {
            if (normalized.Contains(marker, StringComparison.Ordinal)) return true;
        }
        return false;
    }

    private static bool IsBroadInstalledRoot(string normalizedPath)
    {
        if (normalizedPath.Length <= 3) return true;
        string[] broad =
        {
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
        };
        foreach (string path in broad)
        {
            if (string.IsNullOrWhiteSpace(path)) continue;
            if (string.Equals(normalizedPath, TextNormalizer.NormalizePath(path), StringComparison.Ordinal)) return true;
        }
        return false;
    }

    private static List<(string Path, int MaxDepth)> BuildRoots(
        IReadOnlyCollection<string>? extraRoots, bool deep, bool rootsOnly, int extraDepth)
    {
        var roots = new List<(string Path, int MaxDepth)>();

        void Add(string? path, int maxDepth)
        {
            if (string.IsNullOrWhiteSpace(path)) return;
            try
            {
                string full = Path.GetFullPath(path);
                if (!(full.Length == 3 && full[1] == ':')) full = full.TrimEnd('\\');
                if (!Directory.Exists(full)) return;
                int index = roots.FindIndex(r => string.Equals(r.Path, full, StringComparison.OrdinalIgnoreCase));
                if (index >= 0)
                {
                    if (maxDepth > roots[index].MaxDepth) roots[index] = (full, maxDepth);
                }
                else
                {
                    roots.Add((full, maxDepth));
                }
            }
            catch { /* invalid path */ }
        }

        if (rootsOnly)
        {
            if (extraRoots is not null)
            {
                foreach (string root in extraRoots) Add(root, extraDepth);
            }
            return roots;
        }

        // Classic install roots. Program Files is two levels deep so vendor folders
        // such as "Program Files\Vendor\App" are still inspected.
        Add(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), deep ? 4 : 2);
        Add(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), deep ? 4 : 2);
        Add(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "Programs"), deep ? 4 : 3);
        Add(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), deep ? 4 : 0);
        Add(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), deep ? 4 : 3);
        Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), deep ? 3 : 2);

        // All ready fixed drives: root at depth 1/2 plus conventional portable folders.
        try
        {
            foreach (DriveInfo drive in DriveInfo.GetDrives())
            {
                if (drive.DriveType != DriveType.Fixed || !drive.IsReady) continue;
                string driveRoot = drive.RootDirectory.FullName;
                bool systemDrive = string.Equals(
                    Path.GetPathRoot(Environment.SystemDirectory),
                    driveRoot,
                    StringComparison.OrdinalIgnoreCase);
                Add(driveRoot, deep ? 3 : systemDrive ? 1 : 2);

                foreach (string folder in DriveFolderNames)
                    Add(Path.Combine(driveRoot, folder), deep ? 3 : 2);
            }
        }
        catch { /* drive enumeration is best effort */ }

        if (extraRoots is not null)
        {
            foreach (string root in extraRoots) Add(root, extraDepth);
        }

        return roots;
    }

    private static bool IsUnderAny(string dir, IReadOnlyCollection<string> roots)
    {
        string normalized = TextNormalizer.NormalizePath(dir);
        foreach (string root in roots)
        {
            if (normalized.Equals(root, StringComparison.Ordinal)) return true;
            if (normalized.StartsWith(root + "\\", StringComparison.Ordinal)) return true;
        }
        return false;
    }

    private static bool IsInAppData(string dir)
    {
        string normalized = TextNormalizer.NormalizePath(dir);
        return normalized.Contains(@"\appdata\local\", StringComparison.Ordinal)
            || normalized.Contains(@"\appdata\roaming\", StringComparison.Ordinal)
            || normalized.Contains(@"\appdata\locallow\", StringComparison.Ordinal);
    }
}
