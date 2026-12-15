using System.Globalization;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.Json;

namespace AdwareButcher.Core.Util;

/// <summary>
/// Writes a self-contained error/diagnostic text file that the user can send to the
/// developer. Automatic exception reports are written to exports\errors; the UI also
/// has a "生成诊断文件" button for non-crash problems (for example a scan that shows an
/// unexpected result or silently skips a folder).
/// </summary>
public static class DiagnosticReport
{
    public static string? WriteException(Exception exception, string source, string? context = null)
    {
        if (exception is null) return null;
        try
        {
            var sb = new StringBuilder();
            sb.AppendLine("AdwareButcher 错误报告");
            sb.AppendLine("请把整个 .txt 文件发给开发者用于排查。");
            sb.AppendLine();
            sb.AppendLine($"时间: {DateTimeOffset.Now:O}");
            sb.AppendLine($"来源: {source}");
            if (!string.IsNullOrWhiteSpace(context)) sb.AppendLine($"上下文: {context}");
            sb.AppendLine();
            sb.AppendLine("---- 异常详情 ----");
            AppendException(sb, exception);
            AppendEnvironment(sb);
            string path = WriteFile("error", sb);
            AppendDailyLog(source, exception);
            return path;
        }
        catch
        {
            // Reporting must never mask the original failure.
            return null;
        }
    }

    /// <summary>Writes a point-in-time diagnostic file, with recent log lines.</summary>
    public static string? WriteDiagnostic(string? note = null)
    {
        try
        {
            var sb = new StringBuilder();
            sb.AppendLine("AdwareButcher 诊断文件");
            sb.AppendLine("请把整个 .txt 文件发给开发者用于排查。");
            sb.AppendLine();
            sb.AppendLine($"时间: {DateTimeOffset.Now:O}");
            if (!string.IsNullOrWhiteSpace(note)) sb.AppendLine($"说明: {note}");
            sb.AppendLine();
            AppendEnvironment(sb);
            return WriteFile("diagnostic", sb);
        }
        catch
        {
            return null;
        }
    }

    private static void AppendException(StringBuilder sb, Exception exception)
    {
        int depth = 0;
        for (Exception? current = exception; current is not null && depth < 8; current = current.InnerException, depth++)
        {
            sb.AppendLine($"[{current.GetType().FullName}] {current.Message}");
            if (!string.IsNullOrWhiteSpace(current.StackTrace)) sb.AppendLine(current.StackTrace);
            if (current is AggregateException aggregate)
            {
                foreach (Exception inner in aggregate.InnerExceptions.Take(8))
                    sb.AppendLine($"  inner: [{inner.GetType().FullName}] {inner.Message}");
            }
            sb.AppendLine();
        }
    }

    private static void AppendEnvironment(StringBuilder sb)
    {
        sb.AppendLine("---- 环境信息 ----");
        sb.AppendLine($"程序版本: {EntryVersion()}");
        sb.AppendLine($"进程: {Environment.ProcessPath ?? "(unknown)"}");
        sb.AppendLine($"系统: {RuntimeInformation.OSDescription} ({RuntimeInformation.OSArchitecture})");
        sb.AppendLine($"运行时: {RuntimeInformation.FrameworkDescription}");
        sb.AppendLine($"区域: {CultureInfo.CurrentUICulture.Name} / {CultureInfo.CurrentCulture.Name}");
        try { sb.AppendLine($"数据目录: {AppPaths.LocalRoot}"); } catch { /* ignore */ }
        try { sb.AppendLine($"标签库目录: {AppPaths.CatalogRoot}"); } catch { /* ignore */ }
        try { sb.AppendLine($"错误文件目录: {AppPaths.ErrorRoot}"); } catch { /* ignore */ }
        sb.AppendLine($"标签库版本: {ReadCatalogVersion()}");
        sb.AppendLine($"命令行: {Environment.CommandLine}");
        sb.AppendLine();
        sb.AppendLine("---- 最近日志（最多 200 行） ----");
        AppendRecentLog(sb);
    }

    private static string EntryVersion()
    {
        try
        {
            string? process = Environment.ProcessPath;
            if (!string.IsNullOrWhiteSpace(process))
                return System.Diagnostics.FileVersionInfo.GetVersionInfo(process).FileVersion ?? "unknown";
            return Assembly.GetEntryAssembly()?.GetName().Version?.ToString() ?? "unknown";
        }
        catch
        {
            return Assembly.GetEntryAssembly()?.GetName().Version?.ToString() ?? "unknown";
        }
    }

    private static string ReadCatalogVersion()
    {
        try
        {
            if (!File.Exists(AppPaths.CatalogManifest)) return "(无 manifest)";
            using var doc = JsonDocument.Parse(File.ReadAllText(AppPaths.CatalogManifest));
            if (doc.RootElement.TryGetProperty("version", out var version)
                && version.ValueKind == JsonValueKind.String)
                return version.GetString() ?? "(空)";
            return "(manifest 无 version)";
        }
        catch (Exception ex)
        {
            return "(读取失败: " + ex.GetType().Name + ")";
        }
    }

    private static void AppendRecentLog(StringBuilder sb)
    {
        try
        {
            string logPath = AppPaths.EnsureLogFile();
            if (!File.Exists(logPath))
            {
                sb.AppendLine("(无日志文件)");
                return;
            }
            var lines = new List<string>();
            using (var stream = new FileStream(logPath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            using (var reader = new StreamReader(stream, Encoding.UTF8))
            {
                string? line;
                while ((line = reader.ReadLine()) is not null)
                {
                    lines.Add(line);
                    if (lines.Count > 400) lines.RemoveAt(0);
                }
            }
            foreach (string line in lines.TakeLast(200)) sb.AppendLine(line);
        }
        catch (Exception ex)
        {
            sb.AppendLine("(读取日志失败: " + ex.GetType().Name + ")");
        }
    }

    private static void AppendDailyLog(string source, Exception exception)
    {
        try
        {
            string path = AppPaths.EnsureLogFile();
            File.AppendAllText(path,
                $"[{DateTimeOffset.Now:O}] {source}{Environment.NewLine}{exception}{Environment.NewLine}{Environment.NewLine}",
                new UTF8Encoding(false));
        }
        catch
        {
            // ignore
        }
    }

    private static string WriteFile(string prefix, StringBuilder sb)
    {
        string content = TextNormalizer.SanitizeUtf16(sb.ToString());
        Directory.CreateDirectory(AppPaths.ErrorRoot);
        string stamp = DateTime.Now.ToString("yyyyMMdd-HHmmss-fff");
        string path = Path.Combine(AppPaths.ErrorRoot, $"{prefix}-{stamp}.txt");
        for (int i = 1; File.Exists(path) && i < 1000; i++)
            path = Path.Combine(AppPaths.ErrorRoot, $"{prefix}-{stamp}-{i}.txt");
        File.WriteAllText(path, content, new UTF8Encoding(false));
        return path;
    }
}
