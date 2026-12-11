using System.Diagnostics;
using System.Security.Cryptography;

namespace AdwareButcher.Core.Scan;

public sealed record PeInfo(
    string? CompanyName,
    string? ProductName,
    string? FileDescription,
    string? FileVersion,
    string? ProductVersion,
    string? OriginalFilename);

public static class PeInfoReader
{
    public static PeInfo Read(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path))
            return new PeInfo(null, null, null, null, null, null);
        try
        {
            var info = FileVersionInfo.GetVersionInfo(path);
            return new PeInfo(
                Clean(info.CompanyName),
                Clean(info.ProductName),
                Clean(info.FileDescription),
                Clean(info.FileVersion),
                Clean(info.ProductVersion),
                Clean(info.OriginalFilename));
        }
        catch
        {
            return new PeInfo(null, null, null, null, null, null);
        }
    }

    public static string? ComputeSha256(string? path)
    {
        if (string.IsNullOrWhiteSpace(path) || !File.Exists(path)) return null;
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite, 1 << 20, FileOptions.SequentialScan);
            using var sha = SHA256.Create();
            return Convert.ToHexString(sha.ComputeHash(stream)).ToLowerInvariant();
        }
        catch
        {
            return null;
        }
    }

    private static string? Clean(string? value) =>
        string.IsNullOrWhiteSpace(value) ? null : value.Trim();
}
