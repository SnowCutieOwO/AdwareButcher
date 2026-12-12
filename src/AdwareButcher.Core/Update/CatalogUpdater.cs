using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;
using AdwareButcher.Core.Data;
using AdwareButcher.Core.Util;

namespace AdwareButcher.Core.Update;

public sealed class CatalogManifest
{
    public string Version { get; set; } = "";
    public string Url { get; set; } = "";
    public string Sha256 { get; set; } = "";
    public string? Signature { get; set; }
    public string? KeyId { get; set; }
    public string? Notes { get; set; }
    public string? MinAppVersion { get; set; }
}

public sealed record CatalogUpdateResult(
    bool Updated,
    string Message,
    string? OldVersion = null,
    string? NewVersion = null,
    string? BackupPath = null)
{
    /// <summary>True when the local catalog already matches the manifest version.</summary>
    public bool UpToDate { get; init; }
}

/// <summary>
/// Downloads a signed catalog database and swaps it in atomically.
/// The signature is ECDSA P-256 over the raw database bytes; SHA-256 is always checked.
/// </summary>
public sealed class CatalogUpdater
{
    /// <summary>
    /// Official feed published from the GitHub Pages build of this repository.
    /// The UI only uses this as the initial value; users can still override it.
    /// </summary>
    public const string DefaultFeedUrl = "https://snowcutieowo.github.io/AdwareButcher/manifest.json";

    private static readonly HttpClient Http = new() { Timeout = TimeSpan.FromSeconds(90) };

    private readonly bool _allowUnsigned;

    public CatalogUpdater(bool allowUnsigned = false)
    {
        _allowUnsigned = allowUnsigned;
    }

    public async Task<CatalogUpdateResult> UpdateAsync(
        string manifestUrl,
        IProgress<string>? progress = null,
        CancellationToken cancellationToken = default)
    {
        if (string.IsNullOrWhiteSpace(manifestUrl))
            return new CatalogUpdateResult(false, "未配置标签库更新地址。");

        string oldVersion = "0";
        string localCatalog = AppPaths.CatalogDatabase;
        if (File.Exists(localCatalog))
        {
            try
            {
                using var current = new CatalogDatabase(readOnly: true);
                oldVersion = current.GetInfo().Version;
            }
            catch (Exception ex)
            {
                return new CatalogUpdateResult(false, "读取本地标签库失败：" + ex.Message);
            }
        }
        else
        {
            Directory.CreateDirectory(AppPaths.CatalogRoot);
        }

        progress?.Report("正在获取更新清单…");
        CatalogManifest? manifest;
        try
        {
            string json = await Http.GetStringAsync(manifestUrl, cancellationToken).ConfigureAwait(false);
            manifest = JsonSerializer.Deserialize<CatalogManifest>(json, JsonUtil.Compact);
        }
        catch (Exception ex)
        {
            return new CatalogUpdateResult(false, "下载更新清单失败：" + ex.Message, oldVersion);
        }

        if (manifest is null || string.IsNullOrWhiteSpace(manifest.Version) || string.IsNullOrWhiteSpace(manifest.Url))
            return new CatalogUpdateResult(false, "更新清单格式无效。", oldVersion);

        if (string.IsNullOrWhiteSpace(manifest.Sha256) || manifest.Sha256.Length != 64)
            return new CatalogUpdateResult(false, "更新清单缺少有效的 SHA-256。", oldVersion);

        if (string.Equals(manifest.Version, oldVersion, StringComparison.OrdinalIgnoreCase))
            return new CatalogUpdateResult(false, $"标签库已是最新版本（{oldVersion}）。", oldVersion, oldVersion) { UpToDate = true };

        string databaseUrl = ResolveUrl(manifestUrl, manifest.Url);
        progress?.Report("正在下载标签库…");

        byte[] bytes;
        try
        {
            bytes = await Http.GetByteArrayAsync(databaseUrl, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            return new CatalogUpdateResult(false, "下载标签库失败：" + ex.Message, oldVersion);
        }

        string actualSha = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
        if (!string.Equals(actualSha, manifest.Sha256.Trim().ToLowerInvariant(), StringComparison.Ordinal))
            return new CatalogUpdateResult(false, "标签库校验失败：SHA-256 不匹配。", oldVersion);

        progress?.Report("正在校验签名…");
        if (!string.IsNullOrWhiteSpace(manifest.Signature))
        {
            if (!TryLoadPublicKey(out string publicKeyPem))
            {
                if (!_allowUnsigned)
                    return new CatalogUpdateResult(false,
                        "未找到内置公钥，无法验证签名。可显式使用 --allow-unsigned 仅校验哈希。", oldVersion);
            }
            else if (!VerifySignature(bytes, manifest.Signature, publicKeyPem))
            {
                return new CatalogUpdateResult(false, "标签库签名验证失败，已拒绝更新。", oldVersion);
            }
        }
        else if (!_allowUnsigned)
        {
            return new CatalogUpdateResult(false, "更新清单未包含签名，已拒绝更新（可用 --allow-unsigned 跳过）。", oldVersion);
        }

        string target = AppPaths.CatalogDatabase;
        Directory.CreateDirectory(Path.GetDirectoryName(target)!);
        string temp = target + ".download";
        string backup = AppPaths.CatalogBackup;

        progress?.Report("正在安装标签库…");
        try
        {
            if (File.Exists(temp)) File.Delete(temp);
            await File.WriteAllBytesAsync(temp, bytes, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            return new CatalogUpdateResult(false, "写入临时文件失败：" + ex.Message, oldVersion);
        }

        string? movedBackup = null;
        try
        {
            if (File.Exists(target))
            {
                if (File.Exists(backup)) File.Delete(backup);
                File.Replace(temp, target, backup, ignoreMetadataErrors: true);
                movedBackup = backup;
            }
            else
            {
                File.Move(temp, target);
            }

            using var check = new CatalogDatabase(target, readOnly: true);
            var info = check.GetInfo();
            if (!string.Equals(info.Version, manifest.Version, StringComparison.OrdinalIgnoreCase))
            {
                throw new InvalidDataException($"版本不匹配：清单 {manifest.Version}，数据库 {info.Version}");
            }

            try
            {
                await File.WriteAllTextAsync(AppPaths.CatalogManifest,
                    JsonSerializer.Serialize(manifest, JsonUtil.Indented), cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                // The database is the source of truth; a stale manifest is harmless.
            }

            progress?.Report("标签库已更新。");
            return new CatalogUpdateResult(true,
                $"标签库已从 {oldVersion} 更新到 {info.Version}（{info.SoftwareCount} 个软件 / {info.FingerprintCount} 条指纹）。",
                oldVersion, info.Version, movedBackup);
        }
        catch (Exception ex)
        {
            TryRestore(target, temp, backup);
            return new CatalogUpdateResult(false, "标签库安装失败，已回滚：" + ex.Message, oldVersion);
        }
    }

    /// <summary>
    /// Loads the catalog signing public key. An external file beside the app (or in the
    /// catalog directory) wins so a key can be rotated without a rebuild; otherwise the
    /// public key embedded in this assembly is used, keeping the app a single file.
    /// </summary>
    private static bool TryLoadPublicKey(out string pem)
    {
        string? path = FindPublicKey();
        if (path is not null)
        {
            pem = File.ReadAllText(path);
            return true;
        }

        pem = EmbeddedPublicKey.Value ?? "";
        return pem.Length > 0;
    }

    private static readonly Lazy<string?> EmbeddedPublicKey = new(LoadEmbeddedPublicKey);

    private static string? LoadEmbeddedPublicKey()
    {
        try
        {
            using Stream? stream = typeof(CatalogUpdater).Assembly
                .GetManifestResourceStream("AdwareButcher.Core.Update.catalog_public_key.pem");
            if (stream is null) return null;
            using var reader = new StreamReader(stream);
            return reader.ReadToEnd();
        }
        catch
        {
            return null;
        }
    }

    private static string? FindPublicKey()
    {
        string[] candidates =
        {
            Path.Combine(AppContext.BaseDirectory, "catalog_public_key.pem"),
            Path.Combine(AppPaths.CatalogRoot, "catalog_public_key.pem"),
        };
        return candidates.FirstOrDefault(File.Exists);
    }

    private static bool VerifySignature(byte[] data, string signatureBase64, string publicKeyPem)
    {
        try
        {
            using var ecdsa = ECDsa.Create();
            ecdsa.ImportFromPem(publicKeyPem);
            byte[] signature = Convert.FromBase64String(signatureBase64);
            return ecdsa.VerifyData(data, signature, HashAlgorithmName.SHA256);
        }
        catch
        {
            return false;
        }
    }

    private static void TryRestore(string target, string temp, string backup)
    {
        try
        {
            if (File.Exists(temp)) File.Delete(temp);
            if (File.Exists(backup))
            {
                if (File.Exists(target)) File.Delete(target);
                File.Move(backup, target);
            }
        }
        catch
        {
            // Reported through the caller's error message.
        }
    }

    private static string ResolveUrl(string baseUrl, string value)
    {
        if (Uri.TryCreate(value, UriKind.Absolute, out var absolute)) return absolute.ToString();
        return new Uri(new Uri(baseUrl), value).ToString();
    }
}
