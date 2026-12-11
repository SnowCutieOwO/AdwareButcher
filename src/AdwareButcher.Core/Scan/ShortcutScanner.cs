using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using AdwareButcher.Core.Models;
using AdwareButcher.Core.Util;

namespace AdwareButcher.Core.Scan;

/// <summary>
/// Finds portable programs through Start Menu / desktop shortcuts. This is how
/// most "green" software advertises itself: the folder is on D:\ but a .lnk in
/// the Start Menu points at the exe, even though no uninstall entry exists.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class ShortcutScanner
{
    private static readonly HashSet<string> SkipDirectoryNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "windows", "windowsapps", "temp", "tmp", "installer", "package cache", "system32",
        "syswow64", "winsxs", "microsoft", "common files", "program files", "program files (x86)",
        "programdata", "appdata", "users", "recovery", "$recycle.bin",
    };

    public List<ScanItem> Scan(
        IReadOnlyCollection<string> installedLocations,
        IProgress<ScanProgress>? progress,
        CancellationToken cancellationToken,
        bool verifySignatures = true)
    {
        var roots = GetShortcutRoots();
        var installed = installedLocations
            .Select(TextNormalizer.NormalizePath)
            .Where(p => p.Length > 3)
            .Distinct()
            .ToList();

        var byDirectory = new Dictionary<string, (string Target, string Shortcut)>(StringComparer.OrdinalIgnoreCase);
        int scannedLinks = 0;

        foreach (string root in roots)
        {
            cancellationToken.ThrowIfCancellationRequested();
            progress?.Report(new ScanProgress
            {
                Phase = "shortcut",
                Message = $"检查快捷方式：{root}",
            });

            var options = new EnumerationOptions
            {
                RecurseSubdirectories = true,
                IgnoreInaccessible = true,
                AttributesToSkip = FileAttributes.ReparsePoint | FileAttributes.System,
            };
            List<string> links;
            try { links = Directory.EnumerateFiles(root, "*.lnk", options).Take(5000).ToList(); }
            catch { continue; }

            foreach (string link in links)
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (scannedLinks++ > 5000) break;

                string? target = ResolveShortcut(link);
                if (string.IsNullOrWhiteSpace(target)) continue;
                if (!File.Exists(target)) continue;
                if (!target.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) continue;

                string name = Path.GetFileNameWithoutExtension(target);
                if (name.StartsWith("unins", StringComparison.OrdinalIgnoreCase)
                    || name.StartsWith("uninstall", StringComparison.OrdinalIgnoreCase))
                    continue;

                string? directory = Path.GetDirectoryName(target);
                if (string.IsNullOrWhiteSpace(directory)) continue;
                if (IsUnderAny(directory, installed)) continue;

                string dirName = Path.GetFileName(directory);
                if (SkipDirectoryNames.Contains(dirName)) continue;

                string normalized = TextNormalizer.NormalizePath(directory);
                if (normalized.Contains(@"\windows\", StringComparison.Ordinal)
                    || normalized.Contains(@"\windowsapps\", StringComparison.Ordinal)
                    || normalized.Contains(@"\temp\", StringComparison.Ordinal))
                    continue;

                if (!byDirectory.ContainsKey(directory))
                    byDirectory[directory] = (target, link);
            }
        }

        var items = new List<ScanItem>();
        foreach (var pair in byDirectory)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string directory = pair.Key;
            string target = pair.Value.Target;
            var pe = PeInfoReader.Read(target);
            var signature = verifySignatures
                ? SignatureInspector.Inspect(target)
                : new SignatureInfo(false, null, null, null, "Skipped", false);

            int fileCount = 0;
            try { fileCount = Directory.EnumerateFiles(directory).Take(3000).Count(); }
            catch { /* ignore */ }

            string displayName = pe.ProductName ?? pe.FileDescription ?? Path.GetFileNameWithoutExtension(pair.Value.Shortcut);
            if (string.IsNullOrWhiteSpace(displayName)) displayName = Path.GetFileName(directory);

            var item = new ScanItem
            {
                Source = AppSource.Portable,
                DisplayName = TextNormalizer.CleanString(displayName, 300) ?? displayName,
                DisplayVersion = TextNormalizer.CleanString(pe.ProductVersion ?? pe.FileVersion, 100),
                Publisher = TextNormalizer.CleanString(pe.CompanyName, 300),
                InstallLocation = directory,
                MainExe = target,
                Signed = signature.HasSignature,
                SignatureStatus = signature.Status,
                CertThumbprint = signature.Thumbprint,
                CertSubject = signature.Subject,
                CertIssuer = signature.Issuer,
                CompanyName = pe.CompanyName,
                ProductName = pe.ProductName,
                FileDescription = pe.FileDescription,
                OriginalFilename = pe.OriginalFilename,
                FileCount = fileCount,
                DirectoryInAppData = IsInAppData(directory),
                InstallerFamily = "none",
            };
            item.Raw["shortcutPath"] = pair.Value.Shortcut;
            item.Raw["portableConfidence"] = "0.55";
            item.Raw["portableFromShortcut"] = "true";
            items.Add(item);
        }

        progress?.Report(new ScanProgress
        {
            Phase = "shortcut",
            Message = $"快捷方式扫描完成：{items.Count} 个候选（检查 {scannedLinks} 个 .lnk）",
        });
        return items;
    }

    private static List<string> GetShortcutRoots()
    {
        var roots = new List<string>();
        void Add(string? path)
        {
            if (!string.IsNullOrWhiteSpace(path) && Directory.Exists(path)
                && !roots.Contains(path, StringComparer.OrdinalIgnoreCase))
                roots.Add(path);
        }

        Add(Environment.GetFolderPath(Environment.SpecialFolder.StartMenu));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonStartMenu));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory));
        Add(Environment.GetFolderPath(Environment.SpecialFolder.CommonDesktopDirectory));

        string appData = Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData);
        Add(Path.Combine(appData, @"Microsoft\Internet Explorer\Quick Launch"));
        Add(Path.Combine(appData, @"Microsoft\Windows\Start Menu\Programs"));
        return roots;
    }

    private static string? ResolveShortcut(string shortcutPath)
    {
        object? shell = null;
        object? shortcut = null;
        try
        {
            Type? shellType = Type.GetTypeFromProgID("WScript.Shell");
            if (shellType is null) return null;
            shell = Activator.CreateInstance(shellType);
            if (shell is null) return null;
            shortcut = shellType.InvokeMember(
                "CreateShortcut", System.Reflection.BindingFlags.InvokeMethod, null, shell,
                new object[] { shortcutPath });
            if (shortcut is null) return null;
            object? target = shellType.InvokeMember(
                "TargetPath", System.Reflection.BindingFlags.GetProperty, null, shortcut,
                Array.Empty<object>());
            return target as string;
        }
        catch
        {
            return null;
        }
        finally
        {
            if (shortcut is not null && Marshal.IsComObject(shortcut)) Marshal.FinalReleaseComObject(shortcut);
            if (shell is not null && Marshal.IsComObject(shell)) Marshal.FinalReleaseComObject(shell);
        }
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
