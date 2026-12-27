using System.Text;
using System.Text.Json;
using AdwareButcher.Core.Catalog;
using AdwareButcher.Core.Data;
using AdwareButcher.Core.Match;
using AdwareButcher.Core.Models;
using AdwareButcher.Core.Scan;
using AdwareButcher.Core.Uninstall;
using AdwareButcher.Core.Update;
using AdwareButcher.Core.Util;

namespace AdwareButcher.Cli;

internal static class Program
{
    private static int Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;
        Console.InputEncoding = Encoding.UTF8;

        try
        {
            if (args.Length == 0 || args[0] is "-h" or "--help" or "help")
            {
                PrintUsage();
                return 0;
            }

            return args[0].ToLowerInvariant() switch
            {
                "scan" => RunScan(args.Skip(1).ToArray()),
                "db" => RunDatabaseInfo(),
                "update" => RunUpdate(args.Skip(1).ToArray()),
                "feed" => RunSetFeed(args.Skip(1).ToArray()),
                "import" => RunImport(args.Skip(1).ToArray()),
                "sniff" => RunSniff(args.Skip(1).ToArray()),
                "selftest" => RunSelfTest(),
                _ => Unknown(args[0]),
            };
        }
        catch (OperationCanceledException)
        {
            Console.Error.WriteLine("已取消。");
            return 2;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"错误：{ex.GetType().Name}: {ex.Message}");
            Console.Error.WriteLine(ex.StackTrace);
            return 1;
        }
    }

    private static int RunScan(string[] args)
    {
        var options = new ScanOptions();
        string? jsonPath = null;
        bool quiet = false;

        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--no-portable":
                    options.IncludePortable = false;
                    break;
                case "--no-shortcuts":
                    options.IncludeShortcuts = false;
                    break;
                case "--portable-full":
                    options.PortableFolderMatchOnly = false;
                    break;
                case "--no-signature":
                    options.VerifySignatures = false;
                    break;
                case "--no-save":
                    options.SaveToDatabase = false;
                    break;
                case "--quiet":
                    quiet = true;
                    break;
                case "--limit" when i + 1 < args.Length:
                    options.MaxItems = int.Parse(args[++i]);
                    break;
                case "--portable-root" when i + 1 < args.Length:
                    options.ExtraPortableRoots.Add(args[++i]);
                    options.ManualPortableRoots.Add(args[i]);
                    break;
                case "--json" when i + 1 < args.Length:
                    jsonPath = args[++i];
                    break;
                default:
                    Console.Error.WriteLine($"未知参数：{args[i]}");
                    PrintUsage();
                    return 1;
            }
        }

        using var cts = new CancellationTokenSource();
        ConsoleCancelEventHandler handler = (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };
        Console.CancelKeyPress += handler;

        var progress = new Progress<ScanProgress>(p => Console.WriteLine($"  [{p.Phase}] {p.Message}"));
        var result = new ScanService().Scan(options, progress, cts.Token);
        Console.CancelKeyPress -= handler;

        if (!quiet) PrintTable(result);
        else Console.WriteLine($"完成：{result.Items.Count} 项（安装 {result.InstalledCount}，便携 {result.PortableCount}），建议 {result.SuggestCount}，候选 {result.CandidateCount}");

        if (jsonPath is not null)
        {
            var export = result.Items.Select(i => new
            {
                i.Id,
                Source = i.Source.ToString(),
                i.DisplayName,
                i.DisplayVersion,
                i.Publisher,
                i.InstallLocation,
                i.MainExe,
                Signed = i.Signed,
                i.SignatureStatus,
                Decision = i.Match.Decision.ToString(),
                i.Match.Score,
                i.Match.Severity,
                i.Match.SoftwareName,
                i.Match.VendorName,
                Evidence = i.Match.Evidence.Select(e => new { e.Field, e.Expected, e.Actual, e.Contribution, e.Note }),
            }).ToList();

            File.WriteAllText(jsonPath, JsonSerializer.Serialize(new
            {
                result.SessionId,
                result.CatalogVersion,
                StartedAt = result.StartedAt,
                FinishedAt = result.FinishedAt,
                result.InstalledCount,
                result.PortableCount,
                result.SuggestCount,
                result.CandidateCount,
                Items = export,
            }, JsonUtil.Indented), Encoding.UTF8);
            Console.WriteLine($"已导出 JSON：{jsonPath}");
        }

        return 0;
    }

    private static int RunSniff(string[] args)
    {
        var roots = new List<string>();
        bool verify = true;
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--no-signature":
                    verify = false;
                    break;
                default:
                    if (args[i].StartsWith("--", StringComparison.Ordinal))
                    {
                        Console.Error.WriteLine($"未知参数：{args[i]}");
                        return 1;
                    }
                    roots.Add(args[i]);
                    break;
            }
        }
        if (roots.Count == 0)
        {
            Console.Error.WriteLine("用法：AdwareButcher.Cli sniff <目录> [更多目录] [--no-signature]");
            return 1;
        }

        using var cts = new CancellationTokenSource();
        ConsoleCancelEventHandler handler = (_, e) =>
        {
            e.Cancel = true;
            cts.Cancel();
        };
        Console.CancelKeyPress += handler;

        var progress = new Progress<ScanProgress>(p => Console.WriteLine($"  [{p.Phase}] {p.Message}"));
        var snapshot = SniffService.LoadCatalog(out string version);
        var items = new SniffService().Sniff(roots, progress, cts.Token, verify, snapshot);
        Console.CancelKeyPress -= handler;

        var result = new ScanResult { CatalogVersion = version, Items = items };
        PrintTable(result);
        return 0;
    }

    private static int RunDatabaseInfo()
    {
        using var db = new CatalogDatabase();
        var info = db.GetInfo();
        Console.WriteLine($"数据库：{info.Path}");
        Console.WriteLine($"版本：{info.Version}  schema：{info.SchemaVersion}");
        Console.WriteLine($"软件：{info.SoftwareCount}  指纹：{info.FingerprintCount}  规则：{info.RuleCount}");
        Console.WriteLine($"本机记录：{AppPaths.LocalDatabase}");

        using var local = new LocalDatabase();
        string? savedFeed = local.GetTag("catalog.feed_url");
        Console.WriteLine($"更新源：{savedFeed ?? CatalogUpdater.DefaultFeedUrl}{(savedFeed is null ? "（默认）" : "")}");
        return 0;
    }

    private static int RunUpdate(string[] args)
    {
        string? manifestUrl = null;
        bool allowUnsigned = false;

        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--manifest" when i + 1 < args.Length:
                    manifestUrl = args[++i];
                    break;
                case "--allow-unsigned":
                    allowUnsigned = true;
                    break;
                default:
                    Console.Error.WriteLine($"未知参数：{args[i]}");
                    return 1;
            }
        }

        using var local = new LocalDatabase();
        manifestUrl ??= local.GetTag("catalog.feed_url");
        if (string.IsNullOrWhiteSpace(manifestUrl))
        {
            manifestUrl = CatalogUpdater.DefaultFeedUrl;
            Console.WriteLine($"未配置更新源，使用默认源：{manifestUrl}");
        }

        var progress = new Progress<string>(Console.WriteLine);
        var result = new CatalogUpdater(allowUnsigned)
            .UpdateAsync(manifestUrl, progress, CancellationToken.None)
            .GetAwaiter().GetResult();

        Console.WriteLine((result.Updated ? "成功：" : "未更新：") + result.Message);
        return result.Updated || result.UpToDate ? 0 : 1;
    }

    private static int RunSetFeed(string[] args)
    {
        if (args.Length != 1 || !Uri.TryCreate(args[0], UriKind.Absolute, out var uri)
            || (uri.Scheme != Uri.UriSchemeHttp && uri.Scheme != Uri.UriSchemeHttps))
        {
            Console.Error.WriteLine("用法：AdwareButcher.Cli feed https://example.com/adwarebutcher/manifest.json");
            return 1;
        }

        using var local = new LocalDatabase();
        local.SaveTag("catalog.feed_url", uri.ToString());
        Console.WriteLine($"更新源已设置为：{uri}");
        return 0;
    }

    private static int RunImport(string[] args)
    {
        string? file = null;
        string? version = null;
        for (int i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--version" when i + 1 < args.Length:
                    version = args[++i];
                    break;
                default:
                    if (file is null && !args[i].StartsWith("--", StringComparison.Ordinal))
                    {
                        file = args[i];
                    }
                    else
                    {
                        Console.Error.WriteLine($"未知参数：{args[i]}");
                        return 1;
                    }
                    break;
            }
        }

        if (string.IsNullOrWhiteSpace(file) || !File.Exists(file))
        {
            Console.Error.WriteLine("用法：AdwareButcher.Cli import <采集导出.json> [--version 2026.12.11.1]");
            return 1;
        }

        try
        {
            var result = CatalogImporter.Import(file, version);
            Console.WriteLine($"已导入 {result.Imported} 个软件、{result.Fingerprints} 条指纹，跳过 {result.Skipped} 项。");
            Console.WriteLine($"标签库版本：{result.Version}");
            Console.WriteLine($"标签库路径：{result.Path}");
            return result.Imported > 0 ? 0 : 1;
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("导入失败：" + ex.Message);
            return 1;
        }
    }

    private static int RunSelfTest()
    {
        string dir = Path.Combine(Path.GetTempPath(), "adwarebutcher-selftest-" + Guid.NewGuid().ToString("N")[..8]);
        Directory.CreateDirectory(dir);
        // Isolate every writable path (quarantine, local db) inside the temp folder so the
        // self-test also works in sandboxes that deny %LocalAppData% / %ProgramData%.
        AppPaths.OverrideDataRoot(Path.Combine(dir, "data"));
        string catalogPath = Path.Combine(dir, "catalog.db");

        try
        {
            using var catalog = new CatalogDatabase(catalogPath);
            var snapshot = catalog.LoadSnapshot();
            var engine = new MatchEngine(snapshot);

            int failures = 0;
            void Check(string name, ScanItem item, MatchDecision expected, int minScore = 0)
            {
                var match = engine.Match(item);
                bool ok = match.Decision == expected && match.Score >= minScore;
                Console.WriteLine($"{(ok ? "PASS" : "FAIL")}  {name}: {match.Decision} 分数 {match.Score}");
                if (!ok) failures++;
            }

            Check("演示推广软件", new ScanItem
            {
                DisplayName = "推广助手 Demo",
                InstallLocation = @"C:\Tools\DemoAdware",
                MainExe = @"C:\Tools\DemoAdware\DemoAdAssist.exe",
            }, MatchDecision.Suggest, 80);

            Check("演示工具栏（证书）", new ScanItem
            {
                DisplayName = "DemoToolbar",
                InstallLocation = @"C:\Tools\DemoToolbar",
                MainExe = @"C:\Tools\DemoToolbar\DemoToolbar.exe",
                CertSubject = "CN=示例软件工作室",
            }, MatchDecision.Suggest, 80);

            Check("仅证书+厂商不构成匹配", new ScanItem
            {
                DisplayName = "其他示例组件",
                Publisher = "示例软件工作室",
                InstallLocation = @"C:\OtherVendor\Component",
                MainExe = @"C:\OtherVendor\Component\Component.exe",
                CertSubject = "CN=示例软件工作室",
            }, MatchDecision.None);

            Check("Microsoft 白名单", new ScanItem
            {
                DisplayName = "Microsoft Edge",
                Publisher = "Microsoft Corporation",
                CertSubject = "CN=Microsoft Corporation",
            }, MatchDecision.Whitelisted);

            Check("未知软件", new ScanItem
            {
                DisplayName = "Notepad",
                Publisher = "Microsoft Corporation",
                InstallLocation = @"C:\Windows\System32",
            }, MatchDecision.None);

            // Tags must only follow a confirmed (Suggest) product match. A weak
            // file/folder hit or a Candidate must not spread catalog tags onto an
            // unrelated program shown in the collector.
            var weak = engine.Match(new ScanItem
            {
                DisplayName = "无关工具",
                MainExe = @"C:\Other\DemoAdAssist.exe",
                InstallLocation = @"C:\Other",
            });
            bool weakOk = weak.Decision == MatchDecision.None
                          && string.IsNullOrEmpty(weak.SoftwareName)
                          && weak.Tags.Count == 0;
            Console.WriteLine($"{(weakOk ? "PASS" : "FAIL")}  弱匹配不携带软件名和标签: {weak.Decision} 分数 {weak.Score}");
            if (!weakOk) failures++;

            var candidateOnly = engine.Match(new ScanItem
            {
                DisplayName = "无关工具",
                MainExe = @"C:\DemoAdware\DemoAdAssist.exe",
                InstallLocation = @"C:\DemoAdware",
            });
            bool candidateOk = candidateOnly.Decision == MatchDecision.Candidate
                               && candidateOnly.Tags.Count == 0;
            Console.WriteLine($"{(candidateOk ? "PASS" : "FAIL")}  候选匹配不携带库标签: {candidateOnly.Decision} 分数 {candidateOnly.Score} 标签 {candidateOnly.Tags.Count}");
            if (!candidateOk) failures++;

            // A vendor-level whitelist can win over a sub-Candidate weak hit. That
            // fallback must not leave the weak product's name/tags on the result.
            var weakWhitelisted = engine.Match(new ScanItem
            {
                DisplayName = "Microsoft Helper",
                MainExe = @"C:\Other\DemoAdAssist.exe",
                InstallLocation = @"C:\Other",
                CertSubject = "CN=Microsoft Corporation",
            });
            bool weakWhitelistedOk = weakWhitelisted.Decision == MatchDecision.Whitelisted
                                     && string.IsNullOrEmpty(weakWhitelisted.SoftwareName)
                                     && weakWhitelisted.Tags.Count == 0;
            Console.WriteLine($"{(weakWhitelistedOk ? "PASS" : "FAIL")}  白名单回退不携带弱匹配标签: {weakWhitelisted.Decision} 标签 {weakWhitelisted.Tags.Count}");
            if (!weakWhitelistedOk) failures++;

            var confirmed = engine.Match(new ScanItem
            {
                DisplayName = "推广助手 Demo",
                InstallLocation = @"C:\Tools\DemoAdware",
                MainExe = @"C:\Tools\DemoAdware\DemoAdAssist.exe",
            });
            bool confirmedOk = confirmed.Decision == MatchDecision.Suggest && confirmed.Tags.Count > 0;
            Console.WriteLine($"{(confirmedOk ? "PASS" : "FAIL")}  确认匹配保留库标签: {confirmed.Decision} 标签 {confirmed.Tags.Count}");
            if (!confirmedOk) failures++;

            // Unicode regressions: names outside the BMP (surrogate pairs), unpaired
            // surrogates from broken registry values, and spaces inside paths.
            string unicodeName = AdwareButcher.Core.Util.TextNormalizer.NormalizeName("𠮷野家😀工具");
            bool unicodeNameOk = unicodeName.Contains("𠮷") && unicodeName.Contains("工具")
                                 && !unicodeName.Contains('\uFFFD');
            Console.WriteLine($"{(unicodeNameOk ? "PASS" : "FAIL")}  Unicode 名称规范化: {unicodeName}");
            if (!unicodeNameOk) failures++;

            string broken = "坏" + '\uD800' + "名字";
            string sanitized = AdwareButcher.Core.Util.TextNormalizer.NormalizeName(broken);
            bool brokenOk = sanitized.Length > 0;
            try { _ = AdwareButcher.Core.Util.TextNormalizer.NormalizePublisher(broken); }
            catch { brokenOk = false; }
            Console.WriteLine($"{(brokenOk ? "PASS" : "FAIL")}  非法 UTF-16 不再导致规范化异常: {sanitized}");
            if (!brokenOk) failures++;

            string emojiText = "a😀b";
            string truncated = AdwareButcher.Core.Util.TextNormalizer.TruncateSafe(emojiText, 3);
            bool truncateOk = truncated == "a😀"
                              && AdwareButcher.Core.Util.TextNormalizer.TruncateSafe("a😀b", 2) == "a";
            Console.WriteLine($"{(truncateOk ? "PASS" : "FAIL")}  安全截断不切开代理对: {truncated}");
            if (!truncateOk) failures++;

            string pathWithSpaces = AdwareButcher.Core.Util.TextNormalizer.NormalizePath(@"C:\工具　目录  A  B");
            bool pathOk = pathWithSpaces.EndsWith("工具　目录  a  b", StringComparison.Ordinal);
            Console.WriteLine($"{(pathOk ? "PASS" : "FAIL")}  路径保留 Unicode/连续空格: {pathWithSpaces}");
            if (!pathOk) failures++;

            var uninstall = new UninstallService();
            void CheckPlan(string name, ScanItem item, string expectedKind, bool official, string? argsContains = null)
            {
                var plan = uninstall.BuildPlan(item);
                bool ok = plan.Kind == expectedKind
                          && plan.UsesOfficialUninstaller == official
                          && (argsContains is null || plan.Arguments.Contains(argsContains, StringComparison.OrdinalIgnoreCase));
                Console.WriteLine($"{(ok ? "PASS" : "FAIL")}  卸载计划/{name}: {plan.Kind} {plan.FileName} {plan.Arguments}");
                if (!ok) failures++;
            }

            CheckPlan("MSI", new ScanItem
            {
                DisplayName = "MSI 示例",
                QuietUninstallString = @"MsiExec.exe /X{11111111-1111-1111-1111-111111111111}",
            }, "msi", true, "/qn");

            CheckPlan("Inno", new ScanItem
            {
                DisplayName = "Inno 示例",
                InstallerFamily = "inno",
                UninstallString = @"""C:\Tools\InnoApp\unins000.exe""",
            }, "inno", true, "/VERYSILENT");

            CheckPlan("NSIS", new ScanItem
            {
                DisplayName = "NSIS 示例",
                UninstallString = @"""C:\Tools\NsisApp\uninstall.exe""",
            }, "nsis", true, "/S");

            CheckPlan("强制删除", new ScanItem
            {
                DisplayName = "无卸载器示例",
                InstallLocation = Path.Combine(dir, "fake-app"),
            }, "force-delete", false);

            using (var local = new LocalDatabase(Path.Combine(dir, "local.db")))
            {
                local.AddLocalTag("demo|vendor", "广告");
                local.AddLocalTag("demo|vendor", "广告");
                local.AddLocalTag("demo|vendor", "捆绑");
                var tags = local.GetLocalTags();
                tags.TryGetValue("demo|vendor", out var list);
                bool ok = list is { Count: 2 };
                Console.WriteLine($"{(ok ? "PASS" : "FAIL")}  手工标签去重与持久化: {(list is null ? "缺失" : string.Join(",", list))}");
                if (!ok) failures++;
            }

            string fakeRoot = Path.Combine(dir, "fake-app");
            Directory.CreateDirectory(fakeRoot);
            File.WriteAllText(Path.Combine(fakeRoot, "payload.txt"), "adwarebutcher-selftest");
            var forceResult = uninstall.UninstallAsync(new ScanItem
            {
                DisplayName = "隔离测试",
                InstallLocation = fakeRoot,
            }, dryRun: false, progress: null, CancellationToken.None).GetAwaiter().GetResult();

            bool forceOk = forceResult.Success
                           && !Directory.Exists(fakeRoot)
                           && forceResult.QuarantinePath is not null
                           && Directory.Exists(forceResult.QuarantinePath);
            Console.WriteLine($"{(forceOk ? "PASS" : "FAIL")}  强制删除隔离: {forceResult.Message}");
            if (!forceOk) failures++;
            if (forceResult.QuarantinePath is not null && Directory.Exists(forceResult.QuarantinePath))
            {
                try { Directory.Delete(forceResult.QuarantinePath, recursive: true); } catch { /* ignore */ }
            }

            bool cancelCodeOk = UninstallService.IsUserCancelExitCode(1602)
                                && UninstallService.IsUserCancelExitCode(1223)
                                && !UninstallService.IsUserCancelExitCode(0);
            Console.WriteLine($"{(cancelCodeOk ? "PASS" : "FAIL")}  退出码识别: 1602/1223=取消, 0=正常");
            if (!cancelCodeOk) failures++;

            var quotedPlan = uninstall.BuildPlan(new ScanItem
            {
                DisplayName = "带参数引号路径",
                UninstallString = @"""C:\Program Files\Demo App\unins000.exe"" /SILENT",
            });
            bool quotedOk = quotedPlan.FileName.Equals(@"C:\Program Files\Demo App\unins000.exe", StringComparison.OrdinalIgnoreCase);
            Console.WriteLine($"{(quotedOk ? "PASS" : "FAIL")}  引号路径解析: {quotedPlan.FileName}");
            if (!quotedOk) failures++;

            string cancelRoot = Path.Combine(dir, "cancel-app");
            Directory.CreateDirectory(cancelRoot);
            var cancelByExit = uninstall.UninstallAsync(new ScanItem
            {
                Id = "si_selftest_cancel_1602",
                DisplayName = "取消码测试",
                UninstallString = @"""C:\Windows\System32\cmd.exe"" /c exit 1602",
            }, dryRun: false, progress: null, CancellationToken.None).GetAwaiter().GetResult();
            bool cancelByExitOk = cancelByExit.Cancelled && !cancelByExit.Success && cancelByExit.ExitCode == 1602;
            Console.WriteLine($"{(cancelByExitOk ? "PASS" : "FAIL")}  退出码 1602→用户取消: {cancelByExit.Message}");
            if (!cancelByExitOk) failures++;

            var cancelByState = uninstall.UninstallAsync(new ScanItem
            {
                Id = "si_selftest_cancel_state",
                DisplayName = "点退出测试",
                InstallLocation = cancelRoot,
                UninstallString = @"""C:\Windows\System32\cmd.exe"" /c exit 0",
            }, dryRun: false, progress: null, CancellationToken.None).GetAwaiter().GetResult();
            bool cancelByStateOk = cancelByState.Cancelled && !cancelByState.Success;
            Console.WriteLine($"{(cancelByStateOk ? "PASS" : "FAIL")}  退出码 0 但软件仍在→用户取消: {cancelByState.Message}");
            if (!cancelByStateOk) failures++;

            string? oldExportRoot = Environment.GetEnvironmentVariable("ADWAREBUTCHER_EXPORT_ROOT");
            Environment.SetEnvironmentVariable("ADWAREBUTCHER_EXPORT_ROOT", Path.Combine(dir, "exports"));
            try
            {
                string? errorReport = DiagnosticReport.WriteException(
                    new InvalidOperationException("selftest 错误 " + "坏" + '\uD800'), "selftest");
                bool errorReportOk = errorReport is not null && File.Exists(errorReport)
                                     && File.ReadAllText(errorReport).Contains("InvalidOperationException");
                Console.WriteLine($"{(errorReportOk ? "PASS" : "FAIL")}  自动错误报告: {errorReport}");
                if (!errorReportOk) failures++;

                string? diagnostic = DiagnosticReport.WriteDiagnostic("selftest 诊断");
                bool diagnosticOk = diagnostic is not null && File.Exists(diagnostic)
                                    && File.ReadAllText(diagnostic).Contains("AdwareButcher 诊断文件");
                Console.WriteLine($"{(diagnosticOk ? "PASS" : "FAIL")}  手动诊断文件: {diagnostic}");
                if (!diagnosticOk) failures++;
            }
            finally
            {
                Environment.SetEnvironmentVariable("ADWAREBUTCHER_EXPORT_ROOT", oldExportRoot);
            }

            Console.WriteLine(failures == 0 ? "SELFTEST OK" : $"SELFTEST FAILED ({failures})");
            return failures == 0 ? 0 : 1;
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { /* ignore */ }
        }
    }

    private static void PrintTable(ScanResult result)
    {
        Console.WriteLine();
        Console.WriteLine($"扫描完成：共 {result.Items.Count} 项（安装 {result.InstalledCount}，便携 {result.PortableCount}）");
        Console.WriteLine($"建议卸载 {result.SuggestCount} 项，候选 {result.CandidateCount} 项，标签库 {result.CatalogVersion}");
        Console.WriteLine();

        Console.WriteLine($"{"等级",-8} {"分数",4}  {"来源",-8} {"名称",-34} {"厂商",-20} {"版本",-14} 位置");
        Console.WriteLine(new string('-', 140));

        foreach (var item in result.Items)
        {
            string severity = item.Match.Severity switch
            {
                5 => "严重",
                4 => "高危",
                3 => "中",
                2 => "低",
                _ => "-",
            };
            string source = item.IsPortable ? "便携" : "安装";
            Console.WriteLine(
                $"{severity,-8} {item.Match.Score,4}  {source,-8} {Truncate(item.DisplayName, 34),-34} {Truncate(item.Publisher ?? "-", 20),-20} {Truncate(item.DisplayVersion ?? "-", 14),-14} {Truncate(item.InstallLocation ?? "-", 60)}");
            if (item.Match.Decision is MatchDecision.Suggest or MatchDecision.Candidate)
            {
                Console.WriteLine($"         命中：{item.Match.SoftwareName}");
                if (item.Match.Tags.Count > 0)
                    Console.WriteLine($"          标签：{string.Join(" / ", item.Match.Tags)}");
                foreach (var evidence in item.Match.Evidence.Take(3))
                {
                    Console.WriteLine($"           - {evidence.Note}");
                }
            }
        }

        Console.WriteLine();
        Console.WriteLine("提示：加 --json <文件> 可导出完整扫描结果，用于收集器/规则草稿。");
    }

    private static string Truncate(string value, int max)
    {
        string safe = AdwareButcher.Core.Util.TextNormalizer.SanitizeUtf16(value);
        return safe.Length <= max ? safe : AdwareButcher.Core.Util.TextNormalizer.TruncateSafe(safe, Math.Max(1, max - 1)) + "…";
    }

    private static int Unknown(string command)
    {
        Console.Error.WriteLine($"未知命令：{command}");
        PrintUsage();
        return 1;
    }

    private static void PrintUsage()
    {
        Console.WriteLine("""
            AdwareButcher CLI

            用法：
              AdwareButcher.Cli scan [选项]     扫描本机软件并与标签库匹配
              AdwareButcher.Cli db              查看标签库与本机信息
              AdwareButcher.Cli update [选项]   从网络更新标签库
              AdwareButcher.Cli feed <url>      设置标签库更新源
              AdwareButcher.Cli import <文件>   把审核后的采集导出写入标签库
              AdwareButcher.Cli selftest        运行匹配引擎自检

            scan 选项：
              --no-portable    不扫描便携/绿化软件
              --no-shortcuts   不通过开始菜单快捷方式发现便携软件
              --portable-full  关闭“只匹配已知文件夹名”，恢复全盘启发式扫描
              --no-signature   不校验数字签名（更快）
              --no-save        不写入本地数据库
              --limit N        最多保留 N 项
              --portable-root <目录>  额外扫描的便携软件目录（可多次）
              --json <文件>    导出扫描结果 JSON

            update 选项：
              --manifest <url>  指定清单地址（默认使用 feed 设置的地址）
              --allow-unsigned  允许无签名清单，仅校验 SHA-256

            import 选项：
              --version <版本>  指定写入标签库的版本号（默认按当前时间生成）

            示例：
              AdwareButcher.Cli scan
              AdwareButcher.Cli scan --no-signature --json result.json
              AdwareButcher.Cli feed https://example.com/adwarebutcher/manifest.json
              AdwareButcher.Cli update
            """);
    }
}
