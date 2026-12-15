using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;

namespace AdwareButcher.Core.Util;

/// <summary>
/// Normalization used by both the catalog compiler and the local matcher.
/// Keep this deterministic: every stored norm_* value must be reproducible offline.
/// </summary>
public static class TextNormalizer
{
    private static readonly Regex VersionSuffix = new(
        @"[\s\-_·]*(?:v(?:ersion)?\s*)?\d+(?:\.\d+){1,3}(?:[\s\-_·]*(?:x64|x86|64位|32位))?$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex BracketNoise = new(
        @"[\(（\[【]\s*(?:x64|x86|64\s*位|32\s*位|官方版|免费版|中文版|简体中文|绿色版|便携版|安装版)\s*[\)）\]】]",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex MultiSpace = new(@"\s+", RegexOptions.Compiled);

    private static readonly char[] ZeroWidth = { '\u200B', '\u200C', '\u200D', '\uFEFF', '\u2060' };

    // The user part of a profile path is machine-specific. Catalog fingerprints must
    // never contain it, otherwise a report from DESKTOP-A never matches DESKTOP-B.
    private static readonly Regex UserProfilePrefix = new(
        @"^(?<drive>[A-Za-z]:\\Users\\)[^\\]+(?=\\)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex LegacyProfilePrefix = new(
        @"^(?<drive>[A-Za-z]:\\Documents and Settings\\)[^\\]+(?=\\)",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public static string NormalizeName(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return string.Empty;
        string s = NormalizeFormKC(SanitizeUtf16(value));
        s = RemoveZeroWidth(s);
        s = s.Replace('　', ' ');
        s = BracketNoise.Replace(s, " ");
        s = VersionSuffix.Replace(s, string.Empty);
        s = s.ToLowerInvariant();
        s = MultiSpace.Replace(s, " ").Trim();
        // Punctuation is not meaningful for product-name identity; collapse it away.
        var sb = new StringBuilder(s.Length);
        // Enumerate Unicode scalar values, not UTF-16 chars: characters outside the BMP
        // (emoji, CJK extension B, rare symbols) are surrogate pairs and were previously
        // dropped entirely, which made such product/folder names unmatchable.
        foreach (Rune rune in s.EnumerateRunes())
        {
            if (Rune.IsLetterOrDigit(rune) || rune.Value == '+') sb.Append(rune.ToString());
        }
        return sb.ToString();
    }

    public static string NormalizePublisher(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return string.Empty;
        string s = NormalizeFormKC(SanitizeUtf16(value));
        s = RemoveZeroWidth(s).ToLowerInvariant();
        s = MultiSpace.Replace(s, " ").Trim();

        string[] suffixes =
        {
            "股份有限公司", "有限责任公司", "有限公司", "科技有限公司", "网络科技有限公司", "信息技术有限公司",
            "corporation", "incorporated", "company", "limited", "technologies", "technology",
            "gmbh", "s.a.r.l.", "sarl", "s.p.a.", "llc", "ltd.", "ltd", "inc.", "inc", "corp.", "corp", "co.,ltd", "co., ltd", "co.",
        };

        bool changed = true;
        while (changed)
        {
            changed = false;
            s = s.Trim().TrimEnd('.', ',', ' ');
            foreach (string suffix in suffixes)
            {
                if (s.EndsWith(suffix, StringComparison.Ordinal) && s.Length > suffix.Length)
                {
                    s = s[..^suffix.Length].Trim().TrimEnd('.', ',', ' ');
                    changed = true;
                }
            }
        }

        var sb = new StringBuilder(s.Length);
        foreach (Rune rune in s.EnumerateRunes())
        {
            if (Rune.IsLetterOrDigit(rune)) sb.Append(rune.ToString());
        }
        return sb.ToString();
    }

    public static string NormalizePath(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return string.Empty;
        string s = value.Trim().Trim('"');
        try { s = Environment.ExpandEnvironmentVariables(s); } catch { /* ignore malformed % */ }
        s = s.Replace('/', '\\');
        // Do not collapse whitespace here: spaces (including Unicode spaces) are valid
        // parts of a Windows directory name. Collapsing them made different folders
        // compare as the same path, or a path fail to match the real directory.
        s = s.Trim();
        try
        {
            if (s.Length > 1 && !s.StartsWith(@"\\", StringComparison.Ordinal))
                s = System.IO.Path.GetFullPath(s);
        }
        catch { /* keep original when it cannot be canonicalized */ }
        return s.TrimEnd('\\').ToLowerInvariant();
    }

    /// <summary>
    /// Replaces the per-machine user-profile segment with a wildcard. The result is a
    /// glob pattern suitable for <c>install_dir_glob</c> and is what reports should
    /// carry as <c>installPathPattern</c>; the raw path stays human-readable only.
    /// </summary>
    public static string GeneralizeUserPath(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return string.Empty;
        string s = value.Trim().Trim('"').Replace('/', '\\');
        s = UserProfilePrefix.Replace(s, "${drive}*");
        s = LegacyProfilePrefix.Replace(s, "${drive}*");
        return s;
    }

    /// <summary>The last path segment, without wildcards/extension, for folder-name matching.</summary>
    public static string FolderNameFromPath(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return string.Empty;
        string s = value.Trim().Trim('"').TrimEnd('\\', '/');
        int slash = s.LastIndexOfAny(new[] { '\\', '/' });
        if (slash >= 0) s = s[(slash + 1)..];
        s = s.Trim('*', '?', ' ', '.');
        if (s.EndsWith(".exe", StringComparison.OrdinalIgnoreCase)) s = s[..^4];
        return s;
    }

    public static string NormalizeForMatch(string? value)
    {
        if (string.IsNullOrWhiteSpace(value)) return string.Empty;
        string s = NormalizeFormKC(SanitizeUtf16(value));
        s = RemoveZeroWidth(s).ToLowerInvariant();
        return MultiSpace.Replace(s, " ").Trim();
    }

    public static bool TryParseVersion(string? text, out Version version)
    {
        version = new Version(0, 0);
        if (string.IsNullOrWhiteSpace(text)) return false;
        var match = Regex.Match(text, @"\d+(?:\.\d+){0,3}");
        if (!match.Success) return false;
        string raw = match.Value;
        int dots = raw.Count(c => c == '.');
        if (dots == 0) raw += ".0";
        else if (dots == 1) raw += ".0";
        return Version.TryParse(raw, out version!);
    }

    public static string? CleanString(string? value, int maxLength = 512)
    {
        if (string.IsNullOrWhiteSpace(value)) return null;
        // Registry values from some installers are padded with NUL characters. They are
        // invisible in the UI but would be stored in the catalog and poison later matches.
        string s = SanitizeUtf16(value).Replace("\0", "").Trim();
        if (s.Length == 0) return null;
        return TruncateSafe(s, maxLength);
    }

    /// <summary>
    /// Replaces unpaired UTF-16 surrogates with U+FFFD. Registry values, PE version
    /// resources and truncated strings can contain lone surrogates; .NET's
    /// <see cref="string.Normalize(NormalizationForm)"/> throws on them, which used to
    /// abort a scan (and even startup) on some unusual Unicode names/paths.
    /// </summary>
    public static string SanitizeUtf16(string? value)
    {
        if (string.IsNullOrEmpty(value)) return string.Empty;
        StringBuilder? sb = null;
        for (int i = 0; i < value.Length; i++)
        {
            char c = value[i];
            if (char.IsHighSurrogate(c))
            {
                if (i + 1 < value.Length && char.IsLowSurrogate(value[i + 1]))
                {
                    sb?.Append(c).Append(value[i + 1]);
                    i++;
                }
                else
                {
                    sb ??= new StringBuilder(value.Length).Append(value, 0, i);
                    sb.Append('\uFFFD');
                }
            }
            else if (char.IsLowSurrogate(c))
            {
                sb ??= new StringBuilder(value.Length).Append(value, 0, i);
                sb.Append('\uFFFD');
            }
            else
            {
                sb?.Append(c);
            }
        }
        return sb is null ? value : sb.ToString();
    }

    /// <summary>
    /// Truncates without splitting a surrogate pair or combining sequence. Older code
    /// used value[..max], which could produce an invalid string and trigger the
    /// Normalize/getString failures above.
    /// </summary>
    public static string TruncateSafe(string? value, int maxLength)
    {
        string s = SanitizeUtf16(value);
        if (maxLength <= 0) return string.Empty;
        if (s.Length <= maxLength) return s;
        int cut = 0;
        var e = StringInfo.GetTextElementEnumerator(s);
        while (e.MoveNext())
        {
            int start = e.ElementIndex;
            int end = start + e.GetTextElement().Length;
            if (end > maxLength) break;
            cut = end;
        }
        return cut == 0 ? string.Empty : s[..cut];
    }

    private static string NormalizeFormKC(string value)
    {
        try { return value.Normalize(NormalizationForm.FormKC); }
        catch { return value; }
    }

    private static string RemoveZeroWidth(string s)
    {
        if (s.IndexOfAny(ZeroWidth) < 0) return s;
        var sb = new StringBuilder(s.Length);
        foreach (char c in s)
        {
            if (Array.IndexOf(ZeroWidth, c) < 0) sb.Append(c);
        }
        return sb.ToString();
    }
}
