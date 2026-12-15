using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.Win32;
using AdwareButcher.Core.Data;
using AdwareButcher.Core.Models;
using AdwareButcher.Core.Util;

namespace AdwareButcher.Core.Uninstall;

public sealed record UninstallPlan(
    string Kind,
    string FileName,
    string Arguments,
    bool UsesOfficialUninstaller,
    bool CanForceDelete,
    string InstallRoot,
    string Description);

public sealed record UninstallResult(
    bool Success,
    string Message,
    int? ExitCode = null,
    string? QuarantinePath = null)
{
    /// <summary>True when the vendor uninstaller exited without removing the product
    /// (for example the user closed it, or cancelled the UAC prompt).</summary>
    public bool Cancelled { get; init; }
}

/// <summary>
/// Runs the vendor uninstaller when one exists; otherwise moves the install directory
/// into quarantine so that a bad decision can still be undone.
/// </summary>
public sealed class UninstallService
{
    private static readonly Regex MsiProductCode = new(@"\{[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}\}", RegexOptions.Compiled);
    private static readonly TimeSpan UninstallTimeout = TimeSpan.FromMinutes(15);

    public UninstallPlan BuildPlan(ScanItem item)
    {
        string root = item.EffectiveInstallRoot;
        bool canForce = IsSafeToDelete(root);
        string? commandLine = !string.IsNullOrWhiteSpace(item.QuietUninstallString)
            ? item.QuietUninstallString
            : item.UninstallString;

        if (string.IsNullOrWhiteSpace(commandLine))
        {
            return new UninstallPlan(
                "force-delete", "", "", false, canForce, root,
                canForce ? "未找到卸载程序，将把安装目录移入隔离区" : "未找到卸载程序，且安装目录不符合安全删除条件");
        }

        commandLine = Environment.ExpandEnvironmentVariables(commandLine.Trim());
        string normalized = commandLine.ToLowerInvariant();

        if (normalized.Contains("msiexec"))
        {
            var match = MsiProductCode.Match(commandLine);
            if (match.Success)
            {
                string code = match.Value;
                return new UninstallPlan(
                    "msi", "msiexec.exe", $"/x {code} /qn /norestart", true, canForce, root,
                    $"MSI 静默卸载 {code}");
            }
        }

        var (fileName, args) = SplitCommandLine(commandLine);
        string arguments = args;
        string exeName = Path.GetFileName(fileName).ToLowerInvariant();
        if (exeName.Contains("unins") || exeName.Contains("uninstall"))
        {
            if (normalized.Contains("inno") || exeName.StartsWith("unins0"))
            {
                arguments = $"{arguments} /VERYSILENT /SUPPRESSMSGBOXES /NORESTART".Trim();
                return new UninstallPlan("inno", fileName, arguments, true, canForce, root, "Inno Setup 静默卸载");
            }

            arguments = $"{arguments} /S".Trim();
            return new UninstallPlan("nsis", fileName, arguments, true, canForce, root, "NSIS 静默卸载");
        }

        return new UninstallPlan("custom", fileName, arguments, true, canForce, root, "厂商卸载程序");
    }

    public async Task<UninstallResult> UninstallAsync(ScanItem item, bool dryRun, IProgress<string>? progress, CancellationToken cancellationToken)
    {
        var plan = BuildPlan(item);
        if (dryRun)
        {
            return new UninstallResult(false, $"预演：{plan.Description}｜{plan.FileName} {plan.Arguments}".Trim());
        }

        if (plan.Kind == "force-delete")
        {
            if (!plan.CanForceDelete)
            {
                return new UninstallResult(false, plan.Description);
            }
            return await Task.Run(() => ForceDelete(item, plan, progress, cancellationToken), cancellationToken);
        }

        if (!File.Exists(plan.FileName) && !plan.FileName.Equals("msiexec.exe", StringComparison.OrdinalIgnoreCase))
        {
            return new UninstallResult(false, $"卸载程序不存在：{plan.FileName}");
        }

        using var local = new LocalDatabase();
        string actionId = local.LogAction(item.Id, "uninstall", $"{plan.FileName} {plan.Arguments}", "started", null, null);
        var started = DateTime.UtcNow;

        try
        {
            var startInfo = new ProcessStartInfo
            {
                FileName = plan.FileName,
                Arguments = plan.Arguments,
                UseShellExecute = false,
                CreateNoWindow = true,
                WorkingDirectory = Directory.Exists(plan.InstallRoot) ? plan.InstallRoot : Environment.SystemDirectory,
            };

            progress?.Report($"执行：{plan.FileName} {plan.Arguments}");
            using var process = Process.Start(startInfo);
            if (process is null)
            {
                return new UninstallResult(false, "无法启动卸载程序");
            }

            using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            linked.CancelAfter(UninstallTimeout);
            try
            {
                await process.WaitForExitAsync(linked.Token);
            }
            catch (OperationCanceledException) when (!cancellationToken.IsCancellationRequested)
            {
                local.LogAction(item.Id, "uninstall", $"{plan.FileName} {plan.Arguments}", "timeout", null, null, actionId);
                return new UninstallResult(false, "卸载程序超时（15 分钟），请手动处理");
            }

            int exitCode = process.ExitCode;

            // Give the uninstaller a moment to flush its own registry/file cleanup.
            try { await Task.Delay(600, cancellationToken); } catch (OperationCanceledException) { }

            bool stillInstalled = IsStillInstalled(item);
            if (IsUserCancelExitCode(exitCode) || (stillInstalled && exitCode is 0 or 1 or 2 or 3010 or 1641))
            {
                string message = IsUserCancelExitCode(exitCode)
                    ? $"用户取消：卸载程序报告用户已取消（退出码 {exitCode}）"
                    : $"用户取消：卸载程序已退出，但《{item.DisplayName}》仍然存在（退出码 {exitCode}）";
                local.LogAction(item.Id, "uninstall", $"{plan.FileName} {plan.Arguments}", "cancelled", exitCode, null, actionId);
                return new UninstallResult(false, message, exitCode)
                {
                    Cancelled = true
                };
            }

            bool success = exitCode is 0 or 3010 or 1641;
            local.LogAction(item.Id, "uninstall", $"{plan.FileName} {plan.Arguments}", success ? "success" : "failed", exitCode, null, actionId);
            return new UninstallResult(
                success,
                success
                    ? $"卸载完成（退出码 {exitCode}）"
                    : $"卸载程序返回退出码 {exitCode}，可能需要手动处理",
                exitCode);
        }
        catch (Exception ex)
        {
            local.LogAction(item.Id, "uninstall", $"{plan.FileName} {plan.Arguments}", "error", null, ex.ToString(), actionId);
            return new UninstallResult(false, $"卸载失败：{ex.Message}");
        }
        finally
        {
            _ = DateTime.UtcNow - started;
        }
    }

    private UninstallResult ForceDelete(ScanItem item, UninstallPlan plan, IProgress<string>? progress, CancellationToken cancellationToken)
    {
        string root = plan.InstallRoot;
        if (!IsSafeToDelete(root))
        {
            return new UninstallResult(false, "安装目录不符合安全删除条件，已拒绝");
        }

        string safeName = SanitizeName(item.DisplayName);
        string target = Path.Combine(AppPaths.QuarantineRoot, DateTime.Now.ToString("yyyyMMdd_HHmmss"), safeName);
        Directory.CreateDirectory(Path.GetDirectoryName(target)!);

        using var local = new LocalDatabase();
        string actionId = local.LogAction(item.Id, "force-delete", root, "started", null, null);

        try
        {
            progress?.Report($"隔离：{root} → {target}");
            MoveDirectory(root, target);
            cancellationToken.ThrowIfCancellationRequested();

            string? regExport = null;
            if (!string.IsNullOrWhiteSpace(item.RegistryKey) && item.RegistryKey!.StartsWith("HK", StringComparison.OrdinalIgnoreCase))
            {
                regExport = Path.Combine(Path.GetDirectoryName(target)!, "registry.reg");
                TryExportRegistry(item.RegistryKey!, regExport);
            }

            long size = 0;
            try { size = new DirectoryInfo(target).EnumerateFiles("*", SearchOption.AllDirectories).Sum(f => f.Length); } catch { }

            local.AddQuarantine(actionId, root, target, null, size, regExport, "quarantined");
            local.LogAction(item.Id, "force-delete", root, "success", null, $"隔离到 {target}", actionId);
            return new UninstallResult(true, $"已移入隔离区：{target}", 0, target);
        }
        catch (Exception ex)
        {
            local.LogAction(item.Id, "force-delete", root, "error", null, ex.ToString(), actionId);
            return new UninstallResult(false, $"强制删除失败：{ex.Message}");
        }
    }

    public static bool IsUserCancelExitCode(int exitCode) => exitCode is 1602 or 1223;

    private static bool IsStillInstalled(ScanItem item)
    {
        if (!string.IsNullOrWhiteSpace(item.RegistryKey))
        {
            return RegistryKeyExists(item.RegistryKey, item.RegistryView);
        }

        string? root = item.EffectiveInstallRoot;
        return !string.IsNullOrWhiteSpace(root) && Directory.Exists(root);
    }

    private static bool RegistryKeyExists(string? key, string? view)
    {
        if (string.IsNullOrWhiteSpace(key)) return false;

        try
        {
            RegistryHive hive;
            string subKey;
            const string hklm = @"HKEY_LOCAL_MACHINE\";
            const string hkcu = @"HKEY_CURRENT_USER\";

            if (key.StartsWith(hklm, StringComparison.OrdinalIgnoreCase))
            {
                hive = RegistryHive.LocalMachine;
                subKey = key[hklm.Length..];
            }
            else if (key.StartsWith(hkcu, StringComparison.OrdinalIgnoreCase))
            {
                hive = RegistryHive.CurrentUser;
                subKey = key[hkcu.Length..];
            }
            else
            {
                return false;
            }

            using var baseKey = RegistryKey.OpenBaseKey(
                hive, view == "32" ? RegistryView.Registry32 : RegistryView.Registry64);
            using var opened = baseKey.OpenSubKey(subKey, writable: false);
            return opened is not null;
        }
        catch
        {
            return false;
        }
    }

    /// <summary>
    /// Splits a registry UninstallString into executable and arguments. Handles quoted
    /// paths, unquoted paths that contain spaces, and bare executables.
    /// </summary>
    internal static (string FileName, string Arguments) SplitCommandLine(string commandLine)
    {
        commandLine = commandLine.Trim();
        if (commandLine.StartsWith('"'))
        {
            int closing = commandLine.IndexOf('"', 1);
            if (closing > 1)
            {
                return (commandLine[1..closing], commandLine[(closing + 1)..].Trim());
            }
        }

        int exeIndex = commandLine.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
        if (exeIndex > 0 && (exeIndex + 4 == commandLine.Length || char.IsWhiteSpace(commandLine[exeIndex + 4])))
        {
            return (commandLine[..(exeIndex + 4)], commandLine[(exeIndex + 4)..].Trim());
        }

        int space = commandLine.IndexOf(' ');
        return space > 0
            ? (commandLine[..space], commandLine[(space + 1)..].Trim())
            : (commandLine, "");
    }

    public static bool IsSafeToDelete(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        string full;
        try { full = Path.GetFullPath(path).TrimEnd('\\'); } catch { return false; }

        if (full.Length < 12) return false;
        if (full.EndsWith(":\\", StringComparison.Ordinal)) return false;
        string[] forbidden =
        {
            Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86),
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            Environment.GetFolderPath(Environment.SpecialFolder.Desktop),
            Environment.GetFolderPath(Environment.SpecialFolder.MyDocuments),
        };

        foreach (string item in forbidden)
        {
            if (string.IsNullOrWhiteSpace(item)) continue;
            string normalized = Path.GetFullPath(item).TrimEnd('\\');
            if (full.Equals(normalized, StringComparison.OrdinalIgnoreCase)) return false;
            if (normalized.StartsWith(@"C:\Windows", StringComparison.OrdinalIgnoreCase)
                && full.StartsWith(normalized + "\\", StringComparison.OrdinalIgnoreCase)) return false;
        }

        return true;
    }

    private static void MoveDirectory(string source, string target)
    {
        try
        {
            Directory.Move(source, target);
        }
        catch (IOException)
        {
            CopyDirectory(source, target);
            Directory.Delete(source, true);
        }
    }

    private static void CopyDirectory(string source, string target)
    {
        Directory.CreateDirectory(target);
        foreach (string file in Directory.EnumerateFiles(source))
        {
            File.Copy(file, Path.Combine(target, Path.GetFileName(file)), true);
        }
        foreach (string dir in Directory.EnumerateDirectories(source))
        {
            CopyDirectory(dir, Path.Combine(target, Path.GetFileName(dir)));
        }
    }

    private static void TryExportRegistry(string key, string file)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "reg.exe",
                Arguments = $"export \"{key}\" \"{file}\" /y",
                UseShellExecute = false,
                CreateNoWindow = true,
            };
            using var process = Process.Start(psi);
            process?.WaitForExit(30_000);
        }
        catch { /* best effort */ }
    }

    private static string SanitizeName(string name)
    {
        var builder = new StringBuilder(name.Length);
        foreach (char c in name)
        {
            builder.Append(Path.GetInvalidFileNameChars().Contains(c) ? '_' : c);
        }
        string result = builder.ToString().Trim();
        return result.Length == 0 ? "unknown" : AdwareButcher.Core.Util.TextNormalizer.TruncateSafe(result, 80);
    }
}
