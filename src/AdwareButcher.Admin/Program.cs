using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using AdwareButcher.Core.Catalog;
using AdwareButcher.Core.Data;
using AdwareButcher.Core.Util;

namespace AdwareButcher.Admin;

internal static class Program
{
    private const string ToolVersion = "1.0.0";

    private static int Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;
        try
        {
            string command = args.Length > 0 && !args[0].StartsWith("--", StringComparison.Ordinal)
                ? args[0].ToLowerInvariant()
                : "build";
            var options = Options.Parse(args, args.Length > 0 && !args[0].StartsWith("--", StringComparison.Ordinal) ? 1 : 0);

            if (options.Has("--help") || options.Has("-h") || command == "help")
            {
                PrintUsage();
                return 0;
            }

            return command switch
            {
                "build" => Build(options),
                "init" => Init(options),
                "verify" => Verify(options),
                _ => Unknown(command),
            };
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine($"错误：{ex.Message}");
            return 1;
        }
    }

    private static int Unknown(string command)
    {
        Console.Error.WriteLine($"未知命令：{command}");
        PrintUsage();
        return 2;
    }

    private static void PrintUsage()
    {
        Console.WriteLine($"""
            AdwareButcher.Admin {ToolVersion} — 把采集报告合并进标签库并生成可发布的 feed

            用法：
              AdwareButcher.Admin build  [选项]     合并报告、写主库、导出 feed（默认命令）
              AdwareButcher.Admin init   [选项]     创建一个空白的种子库
              AdwareButcher.Admin verify [选项]     校验 feed 的 SHA-256 与签名

            build 选项：
              --reports <目录>        报告目录（默认 .\reports），读取其中的 *.json
              --master <文件>         主库路径（默认 .\catalog\master.db）
              --seed <文件>           以该种子库为基底重建；不传则沿用现有主库
              --out <目录>            发布目录（默认 .\feed）
              --version <版本>        标签库版本（默认自动 yyyy.MM.dd.N，N 为当日第几次构建）
              --version-counter <文件> 自动版本计数文件（默认 .\catalog\version-counter.json）
              --key <私钥.pem>        ECDSA P-256 私钥，用于签名 manifest
              --key-id <名称>         签名密钥标识（默认 main）
              --base-url <URL>        catalog.db 的发布前缀；不传则清单里写相对路径 catalog.db
              --notes <文本>          发布说明
              --include-unreviewed    连未审核条目也导入（仅测试用）

            init 选项：
              --out <文件>            种子库路径（默认 .\catalog\seed.db）
              --version <版本>        初始版本（默认 0.1.0）
              --force                 覆盖已存在的文件

            verify 选项：
              --manifest <文件>       manifest.json 路径（默认 .\feed\manifest.json）
              --catalog <文件>        catalog.db 路径（默认与清单同目录）
              --public-key <文件>     公钥 PEM（默认与清单同目录的 catalog_public_key.pem）
            """);
    }

    private static int Build(Options options)
    {
        string reportsDir = Path.GetFullPath(options.Get("--reports", Path.Combine(Environment.CurrentDirectory, "reports")));
        string masterPath = Path.GetFullPath(options.Get("--master", Path.Combine(Environment.CurrentDirectory, "catalog", "master.db")));
        string outDir = Path.GetFullPath(options.Get("--out", Path.Combine(Environment.CurrentDirectory, "feed")));
        string explicitVersion = options.Get("--version", "");
        string counterPath = Path.GetFullPath(options.Get("--version-counter",
            Path.Combine(Environment.CurrentDirectory, "catalog", "version-counter.json")));
        bool autoVersion = string.IsNullOrWhiteSpace(explicitVersion);
        int versionSequence = 0;
        string version = autoVersion
            ? NextCatalogVersion(counterPath, out versionSequence)
            : explicitVersion;
        string? seedPath = options.OptionalPath("--seed");
        string? keyPath = options.OptionalPath("--key");
        string keyId = options.Get("--key-id", "main");
        string baseUrl = options.Get("--base-url", "");
        string notes = options.Get("--notes", "");
        bool includeUnreviewed = options.Has("--include-unreviewed");

        if (!Directory.Exists(reportsDir))
            throw new DirectoryNotFoundException($"报告目录不存在：{reportsDir}");

        string[] reports = Directory.GetFiles(reportsDir, "*.json")
            .OrderBy(f => f, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        if (reports.Length == 0)
            Console.WriteLine($"提示：报告目录里没有 *.json，将只构建空白/种子标签库：{reportsDir}");

        Console.WriteLine($"版本：{version}{(autoVersion ? "（自动）" : "")}");

        string tempRoot = Path.Combine(Path.GetTempPath(), "adwarebutcher-admin", Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempRoot);
        string workPath = Path.Combine(tempRoot, "catalog.db");

        try
        {
            if (seedPath is not null)
            {
                if (!File.Exists(seedPath)) throw new FileNotFoundException($"种子库不存在：{seedPath}");
                File.Copy(seedPath, workPath, overwrite: true);
                Console.WriteLine($"基底：种子库 {seedPath}");
            }
            else if (File.Exists(masterPath))
            {
                File.Copy(masterPath, workPath, overwrite: true);
                Console.WriteLine($"基底：现有主库 {masterPath}");
            }
            else
            {
                Console.WriteLine("基底：空白新库");
            }

            var perReport = new List<object>();
            int items = 0, imported = 0, fingerprints = 0, skipped = 0;
            int softwareCount, fingerprintCount, ruleCount;

            using (var catalog = new CatalogDatabase(workPath, seedDemo: false))
            {
                foreach (string report in reports)
                {
                    CatalogMergeResult result = CatalogImporter.MergeFile(catalog, report, includeUnreviewed);
                    items += result.Items;
                    imported += result.Imported;
                    fingerprints += result.Fingerprints;
                    skipped += result.Skipped;
                    perReport.Add(new
                    {
                        file = Path.GetFileName(report),
                        items = result.Items,
                        imported = result.Imported,
                        fingerprints = result.Fingerprints,
                        skipped = result.Skipped,
                    });
                    Console.WriteLine($"  {Path.GetFileName(report),-42} 接受 {result.Imported,3} / {result.Items,3}，指纹 +{result.Fingerprints}");
                }

                catalog.SetCatalogVersion(version);
                catalog.Checkpoint();
                CatalogInfo info = catalog.GetInfo();
                softwareCount = info.SoftwareCount;
                fingerprintCount = info.FingerprintCount;
                ruleCount = info.RuleCount;
            }

            Directory.CreateDirectory(Path.GetDirectoryName(masterPath)!);
            File.Copy(workPath, masterPath, overwrite: true);

            Directory.CreateDirectory(outDir);
            string feedDb = Path.Combine(outDir, "catalog.db");
            File.Copy(workPath, feedDb, overwrite: true);
            byte[] dbBytes = File.ReadAllBytes(feedDb);
            string sha256 = Convert.ToHexString(SHA256.HashData(dbBytes)).ToLowerInvariant();

            byte[]? signature = null;
            if (keyPath is not null)
            {
                if (!File.Exists(keyPath)) throw new FileNotFoundException($"私钥不存在：{keyPath}");
                using var ecdsa = ECDsa.Create();
                ecdsa.ImportFromPem(File.ReadAllText(keyPath));
                if (ecdsa.KeySize != 256)
                    throw new InvalidOperationException($"签名密钥必须是 ECDSA P-256（当前 {ecdsa.KeySize} 位）。");
                signature = ecdsa.SignData(dbBytes, HashAlgorithmName.SHA256);
            }

            string url = string.IsNullOrWhiteSpace(baseUrl)
                ? "catalog.db"
                : new Uri(new Uri(baseUrl.TrimEnd('/') + "/"), "catalog.db").ToString();

            var manifest = new
            {
                version,
                minAppVersion = "1.0.0",
                url,
                sha256,
                signature = signature is null ? null : Convert.ToBase64String(signature),
                keyId = signature is null ? null : keyId,
                notes,
                publishedAt = DateTime.UtcNow.ToString("O"),
            };
            string manifestPath = Path.Combine(outDir, "manifest.json");
            File.WriteAllText(manifestPath, JsonUtil.Serialize(manifest, indented: true), new UTF8Encoding(false));

            var buildReport = new
            {
                version,
                builtAt = DateTime.UtcNow.ToString("O"),
                reports = perReport,
                totals = new { files = reports.Length, items, imported, fingerprints, skipped },
                catalog = new { software = softwareCount, fingerprints = fingerprintCount, rules = ruleCount, bytes = dbBytes.Length, sha256 },
                signed = signature is not null,
            };
            File.WriteAllText(Path.Combine(outDir, "build.json"),
                JsonUtil.Serialize(buildReport, indented: true), new UTF8Encoding(false));

            Console.WriteLine();
            Console.WriteLine($"报告：{reports.Length} 个，共 {items} 条；接受 {imported} 条，新增指纹 {fingerprints} 条，跳过 {skipped} 条");
            Console.WriteLine($"主库：{masterPath}（软件 {softwareCount}，指纹 {fingerprintCount}，规则 {ruleCount}）");
            Console.WriteLine($"发布：{feedDb}");
            Console.WriteLine($"清单：{manifestPath}");
            Console.WriteLine($"SHA-256：{sha256}");
            Console.WriteLine($"签名：{(signature is null ? "未签名（客户端需 --allow-unsigned）" : $"已签名（key-id={keyId}）")}");
            Console.WriteLine();
            Console.WriteLine("下一步：把 feed 目录里的 catalog.db 与 manifest.json 一起上传到同一个 URL 目录；");
            Console.WriteLine("客户端执行  AdwareButcher.Cli feed <manifest 的 URL>  然后  update  即可。");

            if (autoVersion)
                WriteVersionCounter(counterPath, versionSequence);
            return 0;
        }
        finally
        {
            try { Directory.Delete(tempRoot, recursive: true); } catch { /* best effort */ }
        }
    }

    /// <summary>
    /// Automatic version: yyyy.MM.dd.N, where N is the number of catalog builds
    /// already made today. The counter is persisted so repeated builds on the same
    /// day do not reuse a version. An explicit --version bypasses this entirely.
    /// </summary>
    private static string NextCatalogVersion(string counterPath, out int sequence)
    {
        DateTime today = DateTime.Now;
        string date = today.ToString("yyyy-MM-dd");
        sequence = 1;

        try
        {
            if (File.Exists(counterPath))
            {
                var previous = JsonSerializer.Deserialize<VersionCounter>(
                    File.ReadAllText(counterPath), JsonUtil.Compact);
                if (previous is not null &&
                    string.Equals(previous.Date, date, StringComparison.Ordinal) &&
                    previous.Count >= 0)
                {
                    sequence = previous.Count + 1;
                }
            }
        }
        catch
        {
            // A malformed counter must not block a build; start the day at 1.
            sequence = 1;
        }

        return $"{today:yyyy.MM.dd}.{sequence}";
    }

    private static void WriteVersionCounter(string counterPath, int sequence)
    {
        try
        {
            string? dir = Path.GetDirectoryName(counterPath);
            if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
            var counter = new VersionCounter
            {
                Date = DateTime.Now.ToString("yyyy-MM-dd"),
                Count = sequence,
            };
            File.WriteAllText(counterPath,
                JsonSerializer.Serialize(counter, JsonUtil.Indented), new UTF8Encoding(false));
        }
        catch (Exception ex)
        {
            Console.WriteLine($"警告：版本计数写入失败：{ex.Message}");
        }
    }

    private sealed class VersionCounter
    {
        public string Date { get; set; } = "";
        public int Count { get; set; }
    }

    private static int Init(Options options)
    {
        string path = Path.GetFullPath(options.Get("--out", Path.Combine(Environment.CurrentDirectory, "catalog", "seed.db")));
        string version = options.Get("--version", "0.1.0");
        bool force = options.Has("--force");
        if (File.Exists(path) && !force)
            throw new InvalidOperationException($"文件已存在：{path}（加 --force 覆盖）");

        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        using (var catalog = new CatalogDatabase(path, seedDemo: false))
        {
            catalog.SetCatalogVersion(version);
            catalog.Checkpoint();
        }
        Console.WriteLine($"已创建空白种子库：{path}（版本 {version}）");
        return 0;
    }

    private static int Verify(Options options)
    {
        string manifestPath = Path.GetFullPath(options.Get("--manifest", Path.Combine(Environment.CurrentDirectory, "feed", "manifest.json")));
        if (!File.Exists(manifestPath)) throw new FileNotFoundException($"清单不存在：{manifestPath}");

        string dir = Path.GetDirectoryName(manifestPath)!;
        string catalogPath = Path.GetFullPath(options.Get("--catalog", Path.Combine(dir, "catalog.db")));
        string publicKeyPath = Path.GetFullPath(options.Get("--public-key", Path.Combine(dir, "catalog_public_key.pem")));

        using var doc = JsonDocument.Parse(File.ReadAllText(manifestPath));
        JsonElement root = doc.RootElement;
        string version = root.TryGetProperty("version", out var v) ? v.GetString() ?? "?" : "?";
        string expected = root.TryGetProperty("sha256", out var s) ? s.GetString() ?? "" : "";
        string? signature = root.TryGetProperty("signature", out var sig) && sig.ValueKind == JsonValueKind.String
            ? sig.GetString() : null;

        if (!File.Exists(catalogPath)) throw new FileNotFoundException($"catalog.db 不存在：{catalogPath}");
        byte[] bytes = File.ReadAllBytes(catalogPath);
        string actual = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
        bool hashOk = string.Equals(expected, actual, StringComparison.OrdinalIgnoreCase);

        Console.WriteLine($"版本：{version}");
        Console.WriteLine($"文件：{catalogPath}（{bytes.Length:N0} 字节）");
        Console.WriteLine($"SHA-256：{(hashOk ? "PASS" : "FAIL")}  清单 {expected}  实际 {actual}");

        bool signatureOk = false;
        if (signature is null)
        {
            Console.WriteLine("签名：未签名");
        }
        else if (!File.Exists(publicKeyPath))
        {
            Console.WriteLine($"签名：无法校验（找不到公钥 {publicKeyPath}）");
        }
        else
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(File.ReadAllText(publicKeyPath));
            signatureOk = ecdsa.VerifyData(bytes, Convert.FromBase64String(signature), HashAlgorithmName.SHA256);
            Console.WriteLine($"签名：{(signatureOk ? "PASS" : "FAIL")}（{publicKeyPath}）");
        }

        return hashOk && (signature is null || signatureOk) ? 0 : 1;
    }
}

/// <summary>Very small --name value parser. Flags are stored with an empty value.</summary>
internal sealed class Options
{
    private readonly Dictionary<string, string> _values = new(StringComparer.OrdinalIgnoreCase);

    public static Options Parse(string[] args, int start)
    {
        var options = new Options();
        for (int i = start; i < args.Length; i++)
        {
            string arg = args[i];
            if (!arg.StartsWith("--", StringComparison.Ordinal) && !arg.StartsWith("-", StringComparison.Ordinal))
                continue;
            string value = "";
            if (i + 1 < args.Length && !args[i + 1].StartsWith("-", StringComparison.Ordinal))
            {
                value = args[++i];
            }
            options._values[arg] = value;
        }
        return options;
    }

    public bool Has(string name) => _values.ContainsKey(name);

    public string Get(string name, string fallback) =>
        _values.TryGetValue(name, out string? value) && !string.IsNullOrWhiteSpace(value) ? value : fallback;

    public string? OptionalPath(string name) =>
        _values.TryGetValue(name, out string? value) && !string.IsNullOrWhiteSpace(value)
            ? Path.GetFullPath(value) : null;
}
