using Microsoft.Win32;
using AdwareButcher.Core.Models;
using AdwareButcher.Core.Util;

namespace AdwareButcher.Core.Scan;

/// <summary>
/// Reads the four uninstall registry views. This is intentionally read-only and
/// tolerant: a broken or inaccessible key must never abort a scan.
/// </summary>
public sealed class RegistryScanner
{
    private const string UninstallPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
    private const string UninstallWowPath = @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall";

    private static readonly (RegistryHive Hive, RegistryView View, string Label)[] Sources =
    {
        (RegistryHive.LocalMachine, RegistryView.Registry64, "HKLM\\64"),
        (RegistryHive.LocalMachine, RegistryView.Registry32, "HKLM\\32"),
        (RegistryHive.CurrentUser, RegistryView.Registry64, "HKCU\\64"),
        (RegistryHive.CurrentUser, RegistryView.Registry32, "HKCU\\32"),
    };

    public List<ScanItem> Scan(IProgress<ScanProgress>? progress, CancellationToken cancellationToken, bool verifySignatures = true)
    {
        var items = new List<ScanItem>();
        int sourceIndex = 0;

        foreach (var (hive, view, label) in Sources)
        {
            cancellationToken.ThrowIfCancellationRequested();
            sourceIndex++;
            progress?.Report(new ScanProgress
            {
                Phase = "registry",
                Message = $"读取安装列表 {label}",
                Current = sourceIndex,
                Total = Sources.Length,
            });

            try
            {
                using var baseKey = RegistryKey.OpenBaseKey(hive, view);
                using var uninstall = baseKey.OpenSubKey(UninstallPath, writable: false);
                if (uninstall is null) continue;

                string[] subKeys;
                try { subKeys = uninstall.GetSubKeyNames(); }
                catch { continue; }

                foreach (string subKeyName in subKeys)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    try
                    {
                        using var key = uninstall.OpenSubKey(subKeyName, writable: false);
                        if (key is null) continue;
                        var item = ReadKey(key, subKeyName, label, verifySignatures);
                        if (item is not null) items.Add(item);
                    }
                    catch (Exception)
                    {
                        // Skip unreadable keys; one broken installer must not stop the scan.
                    }
                }
            }
            catch (Exception ex) when (ex is UnauthorizedAccessException or System.Security.SecurityException or IOException)
            {
                // A hive/view may be unavailable in constrained contexts.
            }
        }

        progress?.Report(new ScanProgress
        {
            Phase = "registry",
            Message = $"安装列表读取完成，共 {items.Count} 项",
            Current = Sources.Length,
            Total = Sources.Length,
        });

        return items;
    }

    private static ScanItem? ReadKey(RegistryKey key, string subKeyName, string viewLabel, bool verifySignatures)
    {
        string? displayName = ReadString(key, "DisplayName");
        if (string.IsNullOrWhiteSpace(displayName)) return null;

        string? systemComponentRaw = ReadString(key, "SystemComponent");
        bool systemComponent = systemComponentRaw is "1" or "0x1";
        string? releaseType = ReadString(key, "ReleaseType");
        string? parentKey = ReadString(key, "ParentKeyName");
        bool isUpdate = !string.IsNullOrWhiteSpace(parentKey)
            || (releaseType is not null && (releaseType.Contains("Update", StringComparison.OrdinalIgnoreCase)
                || releaseType.Contains("Hotfix", StringComparison.OrdinalIgnoreCase)
                || releaseType.Contains("Security", StringComparison.OrdinalIgnoreCase)));

        string? installLocation = NormalizeDir(ReadString(key, "InstallLocation"));
        string? displayIcon = ParseIconPath(ReadString(key, "DisplayIcon"));
        string? uninstall = ReadString(key, "UninstallString");
        string? quietUninstall = ReadString(key, "QuietUninstallString");
        int? estimatedSize = ReadInt(key, "EstimatedSize");
        string? installDate = ReadString(key, "InstallDate");
        bool windowsInstaller = ReadInt(key, "WindowsInstaller") == 1;

        string? mainExe = displayIcon;
        if (mainExe is not null && !mainExe.EndsWith(".exe", StringComparison.OrdinalIgnoreCase))
            mainExe = null;

        if (string.IsNullOrWhiteSpace(installLocation) && mainExe is not null)
            installLocation = NormalizeDir(Path.GetDirectoryName(mainExe));

        if (string.IsNullOrWhiteSpace(mainExe) && !string.IsNullOrWhiteSpace(installLocation))
            mainExe = FindMainExe(installLocation!, displayName);

        var pe = PeInfoReader.Read(mainExe);
        var signature = verifySignatures ? SignatureInspector.Inspect(mainExe) : new SignatureInfo(false, null, null, null, "Skipped", false);

        var item = new ScanItem
        {
            Source = windowsInstaller ? AppSource.Msi : AppSource.Registry,
            RegistryKey = key.Name,
            RegistryView = viewLabel,
            DisplayName = TextNormalizer.CleanString(displayName, 300) ?? displayName,
            DisplayVersion = TextNormalizer.CleanString(ReadString(key, "DisplayVersion") ?? pe.ProductVersion, 100),
            Publisher = TextNormalizer.CleanString(ReadString(key, "Publisher") ?? pe.CompanyName, 300),
            InstallLocation = installLocation,
            UninstallString = TextNormalizer.CleanString(uninstall, 2000),
            QuietUninstallString = TextNormalizer.CleanString(quietUninstall, 2000),
            MainExe = mainExe,
            ProductCode = windowsInstaller && LooksLikeGuid(subKeyName) ? subKeyName : null,
            EstimatedSizeKb = estimatedSize,
            InstallDate = installDate,
            Signed = signature.HasSignature,
            SignatureStatus = signature.Status,
            CertThumbprint = signature.Thumbprint,
            CertSubject = signature.Subject,
            CertIssuer = signature.Issuer,
            IsSystemComponent = systemComponent,
            IsUpdate = isUpdate,
            CompanyName = pe.CompanyName,
            ProductName = pe.ProductName,
            FileDescription = pe.FileDescription,
            OriginalFilename = pe.OriginalFilename,
        };

        item.InstallerFamily = windowsInstaller
            ? "msi"
            : (!string.IsNullOrWhiteSpace(uninstall) && uninstall.Contains("unins", StringComparison.OrdinalIgnoreCase) ? "inno" : "custom");

        item.DirectoryInAppData = IsInAppData(installLocation ?? mainExe);
        if (!string.IsNullOrWhiteSpace(installLocation))
        {
            try
            {
                item.FileCount = Directory.EnumerateFileSystemEntries(installLocation!)
                    .Take(2000)
                    .Count();
            }
            catch { /* ignore */ }
        }

        foreach (string valueName in key.GetValueNames())
        {
            try
            {
                object? value = key.GetValue(valueName);
                item.Raw[valueName] = value switch
                {
                    null => null,
                    string s => TextNormalizer.SanitizeUtf16(s),
                    string[] arr => TextNormalizer.SanitizeUtf16(string.Join(";", arr)),
                    _ => TextNormalizer.SanitizeUtf16(value.ToString()),
                };
            }
            catch { /* ignore */ }
        }

        return item;
    }

    private static string? FindMainExe(string installLocation, string displayName)
    {
        try
        {
            if (!Directory.Exists(installLocation)) return null;
            string normalizedName = TextNormalizer.NormalizeName(displayName);
            var candidates = new List<(string Path, long Size, int Score)>();

            foreach (string file in Directory.EnumerateFiles(installLocation, "*.exe", SearchOption.TopDirectoryOnly))
            {
                Consider(file);
                if (candidates.Count > 400) break;
            }

            foreach (string dir in Directory.EnumerateDirectories(installLocation).Take(40))
            {
                try
                {
                    foreach (string file in Directory.EnumerateFiles(dir, "*.exe", SearchOption.TopDirectoryOnly))
                    {
                        Consider(file);
                        if (candidates.Count > 600) break;
                    }
                }
                catch { /* ignore */ }
            }

            void Consider(string file)
            {
                string name = Path.GetFileNameWithoutExtension(file);
                string normalized = TextNormalizer.NormalizeName(name);
                if (normalized.Contains("unins") || normalized.Contains("uninstall") || normalized.Contains("setup")
                    || normalized.Contains("update") || normalized.Contains("crash")) return;

                int score = 0;
                if (normalizedName.Length > 0 && normalized.Length > 0)
                {
                    if (normalizedName.Contains(normalized) || normalized.Contains(normalizedName)) score += 50;
                    else if (normalizedName.Length >= 4 && normalized.Contains(TextNormalizer.TruncateSafe(normalizedName, 4))) score += 10;
                }

                long size = 0;
                try { size = new FileInfo(file).Length; } catch { }
                if (size > 1_000_000) score += 10;
                if (size > 10_000_000) score += 5;
                candidates.Add((file, size, score));
            }

            return candidates
                .OrderByDescending(c => c.Score)
                .ThenByDescending(c => c.Size)
                .Select(c => c.Path)
                .FirstOrDefault();
        }
        catch
        {
            return null;
        }
    }

    private static string? ParseIconPath(string? displayIcon)
    {
        if (string.IsNullOrWhiteSpace(displayIcon)) return null;
        string value = displayIcon.Trim().Trim('"');
        int comma = value.LastIndexOf(',');
        if (comma > 0 && int.TryParse(value[(comma + 1)..].Trim(), out _))
            value = value[..comma].Trim().Trim('"');
        value = Environment.ExpandEnvironmentVariables(value);
        return value.EndsWith(".exe", StringComparison.OrdinalIgnoreCase) ? value : null;
    }

    private static string? NormalizeDir(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return null;
        string value = path.Trim().Trim('"');
        value = Environment.ExpandEnvironmentVariables(value);
        if (value.Length == 0) return null;
        try { value = Path.GetFullPath(value); } catch { }
        return value.TrimEnd('\\');
    }

    private static bool IsInAppData(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        string normalized = TextNormalizer.NormalizePath(path);
        return normalized.Contains(@"\appdata\local\", StringComparison.Ordinal)
            || normalized.Contains(@"\appdata\roaming\", StringComparison.Ordinal)
            || normalized.Contains(@"\appdata\locallow\", StringComparison.Ordinal);
    }

    private static bool LooksLikeGuid(string value) =>
        value.Length >= 36 && value.Trim('{', '}').Count(c => c == '-') == 4;

    private static string? ReadString(RegistryKey key, string name)
    {
        try
        {
            object? value = key.GetValue(name);
            return value switch
            {
                string s => string.IsNullOrWhiteSpace(s) ? null : s.Trim(),
                string[] arr => arr.Length == 0 ? null : string.Join(";", arr),
                _ => null,
            };
        }
        catch
        {
            return null;
        }
    }

    private static int? ReadInt(RegistryKey key, string name)
    {
        try
        {
            object? value = key.GetValue(name);
            if (value is null) return null;
            if (value is int i) return i;
            if (int.TryParse(value.ToString(), out int parsed)) return parsed;
            return null;
        }
        catch
        {
            return null;
        }
    }
}
