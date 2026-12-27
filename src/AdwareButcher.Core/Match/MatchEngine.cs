using System.Globalization;
using System.Text.RegularExpressions;
using AdwareButcher.Core.Models;
using AdwareButcher.Core.Util;

namespace AdwareButcher.Core.Match;

/// <summary>
/// Deterministic, offline scoring. Every decision must be explainable by the evidence
/// it returns: no hidden model, no network calls.
/// </summary>
public sealed class MatchEngine
{
    public const int SuggestThreshold = 80;
    public const int CandidateThreshold = 60;

    private readonly CatalogSnapshot _catalog;

    public MatchEngine(CatalogSnapshot catalog) => _catalog = catalog;

    public MatchResult Match(ScanItem item)
    {
        var result = new MatchResult();

        WhitelistEntry? whitelist = TryWhitelist(item, out WhitelistEntry? found) ? found : null;

        // Exact per-file/install whitelist entries always win: they identify a specific
        // known-good binary/location, not a whole vendor.
        if (whitelist is not null && IsHardWhitelist(whitelist.Kind))
        {
            return BuildWhitelistResult(result, item, whitelist);
        }

        string? bestSoftwareId = null;
        double bestScore = 0;
        bool bestStrong = false;
        List<MatchEvidence>? bestEvidence = null;

        foreach (var software in _catalog.ActiveSoftwares)
        {
            if (software.Status != "active") continue;

            double score = 0;
            bool strong = false;
            bool excluded = false;
            var evidence = new List<MatchEvidence>();

            if (_catalog.Fingerprints.TryGetValue(software.Id, out var fingerprints))
            {
                foreach (var fp in fingerprints)
                {
                    if (!VersionInRange(item.DisplayVersion, fp.VersionMin, fp.VersionMax)) continue;
                    if (!FingerprintMatches(item, fp, out string actual)) continue;

                    if (fp.Negate)
                    {
                        excluded = true;
                        break;
                    }

                    int contribution = Math.Clamp(fp.Weight, 0, 100);
                    score = Combine(score, contribution);
                    if (contribution >= 85) strong = true;
                    evidence.Add(new MatchEvidence
                    {
                        FingerprintId = fp.Id,
                        Field = fp.Kind,
                        Expected = fp.Value,
                        Actual = Truncate(actual),
                        Weight = fp.Weight,
                        Contribution = contribution,
                        Note = fp.Note,
                    });
                }
            }

            if (excluded) continue;

            if (_catalog.Rules.TryGetValue(software.Id, out var rules))
            {
                foreach (var rule in rules)
                {
                    if (!rule.Enabled) continue;
                    if (!VersionInRange(item.DisplayVersion, rule.VersionMin, rule.VersionMax)) continue;
                    var evaluation = EvaluateRule(item, rule);
                    if (!evaluation.Satisfied) continue;

                    int contribution = Math.Clamp(rule.Weight, 0, 100);
                    score = Combine(score, contribution);
                    if (contribution >= 85) strong = true;
                    evidence.Add(new MatchEvidence
                    {
                        RuleId = rule.Id,
                        Field = "rule",
                        Expected = rule.Name,
                        Actual = Truncate(evaluation.Detail),
                        Weight = rule.Weight,
                        Contribution = contribution,
                        Note = $"{evaluation.HitCount}/{rule.Conditions.Count} 条件命中，条件权重和 {evaluation.ConditionScore}",
                    });
                }
            }

            foreach (var globalRule in _catalog.GlobalRules)
            {
                if (!globalRule.Enabled) continue;
                var evaluation = EvaluateRule(item, globalRule);
                if (!evaluation.Satisfied) continue;
                // A global rule cannot name a software entry; it only raises evidence.
                evidence.Add(new MatchEvidence
                {
                    RuleId = globalRule.Id,
                    Field = "global-rule",
                    Expected = globalRule.Name,
                    Actual = Truncate(evaluation.Detail),
                    Weight = globalRule.Weight,
                    Contribution = 0,
                    Note = "全局规则命中（仅记录，不计分）",
                });
            }

            // A folder-name keyword hit means "this portable directory is one of the
            // catalogue's known folders". That is a strong signal on its own, but the
            // generic folder_name fingerprint alone stays below the Suggest threshold,
            // so add an explicit boost instead of letting curated entries sit at Candidate.
            if (item.Raw.TryGetValue("portableKeywordMatch", out string? keyword) &&
                string.Equals(keyword?.ToString(), "true", StringComparison.OrdinalIgnoreCase) &&
                evidence.Any(e => string.Equals(e.Field, "folder_name", StringComparison.OrdinalIgnoreCase)))
            {
                const int keywordBoost = 20;
                score = Math.Min(100, score + keywordBoost);
                evidence.Add(new MatchEvidence
                {
                    Field = "portable-folder-keyword",
                    Expected = "标签库目录名关键词",
                    Actual = item.EffectiveInstallRoot,
                    Weight = keywordBoost,
                    Contribution = keywordBoost,
                    Note = "便携目录名命中标签库，补足置信度",
                });
            }

            // Publisher and certificate fingerprints answer "who signed this file", not
            // "which product is this". A shared vendor certificate (for example the
            // Microsoft code-signing certificate used by OfficePLUS) must never turn
            // every signed Microsoft component into a hit on its own. Require at least
            // one product-identifying signal (name, path, product code, binary hash,
            // service/task, or a curated per-software rule) before a match can count.
            if (score <= 0 || evidence.Count == 0) continue;
            if (!evidence.Any(e => IsProductIdentityEvidence(e.Field))) continue;
            if (score > bestScore || (Math.Abs(score - bestScore) < 0.01 && strong && !bestStrong))
            {
                bestScore = score;
                bestSoftwareId = software.Id;
                bestStrong = strong;
                bestEvidence = evidence;
            }
        }

        if (bestSoftwareId is null || bestEvidence is null)
        {
            if (whitelist is not null)
            {
                return BuildWhitelistResult(result, item, whitelist);
            }

            result.Decision = MatchDecision.None;
            result.Score = 0;
            return result;
        }

        var matched = _catalog.Softwares[bestSoftwareId];
        result.SoftwareId = matched.Id;
        result.SoftwareName = matched.CanonicalName;
        result.VendorName = matched.VendorName;
        result.Category = matched.Category;
        result.Severity = matched.Severity;
        result.Tags = matched.Tags.ToList();
        result.Score = (int)Math.Round(bestScore);
        result.Evidence = bestEvidence;

        if (bestScore >= SuggestThreshold && (bestEvidence.Count >= 2 || bestStrong))
            result.Decision = MatchDecision.Suggest;
        else if (bestScore >= CandidateThreshold)
            result.Decision = MatchDecision.Candidate;
        else
            result.Decision = MatchDecision.None;

        // Below "Candidate" the entry is not treated as a match at all. Do not carry
        // the product name or its tags onto the scanned item, otherwise an unrelated
        // program that merely shares a weak folder/file signal inherits the rogue
        // software's labels and pollutes the collector view.
        if (result.Decision == MatchDecision.None)
        {
            if (whitelist is not null) return BuildWhitelistResult(result, item, whitelist);
            return new MatchResult { Decision = MatchDecision.None, Score = 0 };
        }

        // Catalog tags describe a confirmed catalogue entry. Only a "Suggest" match is
        // strong enough to show them; a Candidate must not spread rogue-program tags
        // onto a normal, unrelated installed application.
        if (result.Decision != MatchDecision.Suggest)
        {
            result.Tags.Clear();
        }

        // Vendor-wide whitelist entries (certificate/publisher) are a fallback: an exact
        // product match at Suggest level is more specific and wins. This keeps curated
        // low-priority entries (e.g. a signed Microsoft bundle partner) visible while
        // still suppressing unknown signed Microsoft components.
        if (whitelist is not null && result.Decision != MatchDecision.Suggest)
        {
            return BuildWhitelistResult(result, item, whitelist);
        }

        return result;
    }

    private static bool IsHardWhitelist(string kind) => kind.ToLowerInvariant() switch
    {
        "file_sha256" => true,
        "file_name" => true,
        "install_dir" => true,
        _ => false,
    };

    /// <summary>
    /// Evidence kinds that identify the product itself rather than the signing vendor.
    /// These may be combined with publisher/certificate evidence, but the latter can
    /// never be the only reason a software entry matches.
    /// </summary>
    private static bool IsProductIdentityEvidence(string field) => field.ToLowerInvariant() switch
    {
        "publisher_norm" or "publisher" => false,
        "cert_thumbprint" or "cert_subject" or "cert_issuer" => false,
        "version_pattern" => false,
        "pe_company_name" or "pe_file_description" => false,
        "global-rule" or "portable-folder-keyword" => false,
        _ => true,
    };

    private static MatchResult BuildWhitelistResult(MatchResult result, ScanItem item, WhitelistEntry whitelist)
    {
        // A vendor-level whitelist may fall back after a weak catalogue score. Discard
        // every product field from that unconfirmed attempt so a whitelisted normal
        // program never inherits the software name, severity, or tags.
        result.SoftwareId = null;
        result.SoftwareName = null;
        result.VendorName = null;
        result.Category = null;
        result.Severity = 0;
        result.Tags.Clear();
        result.Decision = MatchDecision.Whitelisted;
        result.IsWhitelisted = true;
        result.WhitelistReason = whitelist.Reason;
        result.Score = 0;
        result.Evidence.Clear();
        result.Evidence.Add(new MatchEvidence
        {
            Field = "whitelist:" + whitelist.Kind,
            Expected = whitelist.Value,
            Actual = DescribeWhitelistActual(item, whitelist.Kind),
            Note = whitelist.Reason,
        });
        return result;
    }

    private bool TryWhitelist(ScanItem item, out WhitelistEntry? entry)
    {
        entry = null;
        foreach (var w in _catalog.Whitelist)
        {
            if (!string.Equals(w.Scope, "global", StringComparison.OrdinalIgnoreCase)) continue;
            bool hit = w.Kind.ToLowerInvariant() switch
            {
                "cert_subject" => ContainsNormalized(item.CertSubject, w.Value),
                "cert_thumbprint" => FixedEquals(item.CertThumbprint, w.Value),
                "file_sha256" => FixedEquals(item.FileSha256, w.Value),
                "file_name" => string.Equals(item.ExeName, w.Value, StringComparison.OrdinalIgnoreCase),
                "install_dir" => TextNormalizer.NormalizePath(item.EffectiveInstallRoot)
                    .StartsWith(TextNormalizer.NormalizePath(w.Value), StringComparison.Ordinal),
                "publisher_norm" => ContainsNormalized(item.NormalizedPublisher, TextNormalizer.NormalizePublisher(w.Value)),
                "publisher" => ContainsNormalized(item.Publisher, w.Value),
                _ => false,
            };
            if (hit)
            {
                entry = w;
                return true;
            }
        }
        return false;
    }

    private static string DescribeWhitelistActual(ScanItem item, string kind) => kind.ToLowerInvariant() switch
    {
        "cert_subject" => item.CertSubject ?? "",
        "cert_thumbprint" => item.CertThumbprint ?? "",
        "file_sha256" => item.FileSha256 ?? "",
        "file_name" => item.ExeName,
        "install_dir" => item.EffectiveInstallRoot,
        "publisher" or "publisher_norm" => item.Publisher ?? "",
        _ => "",
    };

    private static bool FingerprintMatches(ScanItem item, CatalogFingerprint fp, out string actual)
    {
        actual = "";
        string kind = fp.Kind.ToLowerInvariant();
        string mode = string.IsNullOrWhiteSpace(fp.MatchMode) ? "exact" : fp.MatchMode.ToLowerInvariant();

        switch (kind)
        {
            case "display_name_norm":
                actual = item.NormalizedDisplayName;
                return StringMatch(actual, TextNormalizer.NormalizeName(fp.Value), mode);
            case "publisher_norm":
                actual = item.NormalizedPublisher;
                return StringMatch(actual, TextNormalizer.NormalizePublisher(fp.Value), mode);
            case "display_name":
                actual = item.DisplayName;
                return StringMatch(actual, fp.Value, mode);
            case "publisher":
                actual = item.Publisher ?? "";
                return StringMatch(actual, fp.Value, mode);
            case "file_name":
                actual = item.ExeName;
                return StringMatch(actual, fp.Value, mode);
            case "install_dir_glob":
            {
                actual = TextNormalizer.NormalizePath(item.EffectiveInstallRoot);
                string pattern = ExpandAndNormalizePath(fp.Value);
                return string.IsNullOrEmpty(actual) ? false : GlobMatcher.IsMatch(actual, pattern);
            }
            case "folder_name":
            {
                actual = TextNormalizer.FolderNameFromPath(item.EffectiveInstallRoot);
                return StringMatch(TextNormalizer.NormalizeName(actual),
                    TextNormalizer.NormalizeName(fp.Value), mode);
            }
            case "file_sha256":
                actual = item.FileSha256 ?? "";
                return FixedEquals(actual, fp.Value);
            case "cert_thumbprint":
                actual = item.CertThumbprint ?? "";
                return FixedEquals(actual, fp.Value);
            case "cert_subject":
                actual = item.CertSubject ?? "";
                return mode == "regex" ? SafeRegex(actual, fp.Value) : StringMatch(actual, fp.Value, mode);
            case "cert_issuer":
                actual = item.CertIssuer ?? "";
                return mode == "regex" ? SafeRegex(actual, fp.Value) : StringMatch(actual, fp.Value, mode);
            case "product_code":
                actual = item.ProductCode ?? "";
                return FixedEquals(TrimBraces(actual), TrimBraces(fp.Value));
            case "upgrade_code":
                actual = item.UpgradeCode ?? "";
                return FixedEquals(TrimBraces(actual), TrimBraces(fp.Value));
            case "version_pattern":
                actual = item.DisplayVersion ?? "";
                return SafeRegex(actual, fp.Value);
            case "pe_product_name":
                actual = item.ProductName ?? "";
                return StringMatch(TextNormalizer.NormalizeName(actual), TextNormalizer.NormalizeName(fp.Value), mode);
            case "pe_company_name":
                actual = item.CompanyName ?? "";
                return StringMatch(TextNormalizer.NormalizePublisher(actual), TextNormalizer.NormalizePublisher(fp.Value), mode);
            case "pe_original_filename":
                actual = item.OriginalFilename ?? "";
                return StringMatch(actual, fp.Value, mode);
            case "pe_file_description":
                actual = item.FileDescription ?? "";
                return StringMatch(actual, fp.Value, mode);
            case "uninstall_string_pattern":
                actual = item.UninstallString ?? item.QuietUninstallString ?? "";
                return SafeRegex(actual, fp.Value);
            case "service_name":
            case "task_path":
            case "app_user_model_id":
            case "clsid":
            case "protocol":
            {
                string key = "multi:" + kind;
                actual = item.Raw.TryGetValue(key, out string? multi) ? multi ?? "" : "";
                return actual.Length > 0 && actual.Split(';', StringSplitOptions.RemoveEmptyEntries)
                    .Any(v => StringMatch(v.Trim(), fp.Value, mode));
            }
            case "icon_phash":
            case "imphash":
            case "pdb_path":
            case "install_layout_hash":
                actual = item.Raw.TryGetValue(fp.Kind, out string? value) ? value ?? "" : "";
                return string.IsNullOrEmpty(actual) ? false : StringMatch(actual, fp.Value, mode);
            default:
                return false;
        }
    }

    private static RuleEvaluation EvaluateRule(ScanItem item, CatalogRule rule)
    {
        if (rule.Conditions.Count == 0) return new RuleEvaluation(false, 0, 0, "");

        int hits = 0;
        int sum = 0;
        var details = new List<string>();

        foreach (var condition in rule.Conditions)
        {
            bool hit = ConditionMatches(item, condition, out string actual);
            if (condition.Negate) hit = !hit;
            if (!hit) continue;
            hits++;
            sum += Math.Max(0, condition.Weight);
            if (details.Count < 4)
                details.Add($"{condition.Field}{condition.Op}{condition.Value ?? ""}（{Truncate(actual, 40)}）");
        }

        bool satisfied = rule.Logic.ToLowerInvariant() switch
        {
            "all" => hits == rule.Conditions.Count,
            "any" => hits > 0,
            _ => hits > 0 && sum >= rule.MinScore,
        };

        return new RuleEvaluation(satisfied, hits, sum, string.Join("; ", details));
    }

    private static bool ConditionMatches(ScanItem item, RuleCondition condition, out string actual)
    {
        actual = "";
        string field = condition.Field.ToLowerInvariant();
        string? value = condition.Value;
        string op = condition.Op.ToLowerInvariant();

        switch (field)
        {
            case "signed":
                actual = (item.Signed ?? false) ? "true" : "false";
                return CompareBool(item.Signed, value, op);
            case "has_uninstaller":
                actual = HasUninstaller(item) ? "true" : "false";
                return CompareBool(HasUninstaller(item), value, op);
            case "dir_in_appdata":
                actual = (item.DirectoryInAppData ?? false) ? "true" : "false";
                return CompareBool(item.DirectoryInAppData, value, op);
            case "is_portable":
                actual = item.IsPortable ? "true" : "false";
                return CompareBool(item.IsPortable, value, op);
            case "estimated_size":
                actual = (item.EstimatedSizeKb ?? 0).ToString(CultureInfo.InvariantCulture);
                return CompareNumber(item.EstimatedSizeKb, value, op);
            case "file_count":
                actual = (item.FileCount ?? 0).ToString(CultureInfo.InvariantCulture);
                return CompareNumber(item.FileCount, value, op);
            case "version":
                actual = item.DisplayVersion ?? "";
                return CompareVersion(actual, value, op);
            case "source":
                actual = item.IsPortable ? "portable" : "registry";
                return StringMatch(actual, value, op);
            case "registry_key":
                actual = item.RegistryKey ?? "";
                return StringMatch(actual, value, op);
            case "install_date":
                actual = item.InstallDate ?? "";
                return StringMatch(actual, value, op);
            default:
            {
                string text = ResolveText(item, field);
                actual = text;
                return StringMatch(text, value, op);
            }
        }
    }

    private static string ResolveText(ScanItem item, string field) => field switch
    {
        "display_name_norm" => item.NormalizedDisplayName,
        "display_name" => item.DisplayName,
        "publisher_norm" => item.NormalizedPublisher,
        "publisher" => item.Publisher ?? "",
        "install_dir" => TextNormalizer.NormalizePath(item.EffectiveInstallRoot),
        "exe_name" => item.ExeName,
        "file_sha256" => item.FileSha256 ?? "",
        "cert_thumbprint" => item.CertThumbprint ?? "",
        "cert_subject" => item.CertSubject ?? "",
        "cert_issuer" => item.CertIssuer ?? "",
        "signature_status" => item.SignatureStatus ?? "",
        "product_code" => item.ProductCode ?? "",
        "upgrade_code" => item.UpgradeCode ?? "",
        "company_name" => item.CompanyName ?? "",
        "product_name" => item.ProductName ?? "",
        "original_filename" => item.OriginalFilename ?? "",
        "file_description" => item.FileDescription ?? "",
        "registry_view" => item.RegistryView ?? "",
        _ => item.Raw.TryGetValue(field, out string? v) ? v ?? "" : "",
    };

    private static bool CompareBool(bool? actual, string? expected, string op)
    {
        if (string.IsNullOrWhiteSpace(expected)) return false;
        bool expectedBool = expected.Equals("true", StringComparison.OrdinalIgnoreCase)
            || expected == "1"
            || expected.Equals("yes", StringComparison.OrdinalIgnoreCase);
        bool value = actual ?? false;
        return op switch
        {
            "eq" or "ieq" or "is" => value == expectedBool,
            "ne" => value != expectedBool,
            _ => false,
        };
    }

    private static bool CompareNumber(long? actual, string? expected, string op)
    {
        if (!long.TryParse(expected, NumberStyles.Integer, CultureInfo.InvariantCulture, out long expectedNumber)) return false;
        long value = actual ?? 0;
        return op switch
        {
            "eq" => value == expectedNumber,
            "gt" => value > expectedNumber,
            "lt" => value < expectedNumber,
            "ge" => value >= expectedNumber,
            "le" => value <= expectedNumber,
            _ => false,
        };
    }

    private static bool CompareVersion(string? actual, string? expected, string op)
    {
        if (!TextNormalizer.TryParseVersion(actual, out Version left) ||
            !TextNormalizer.TryParseVersion(expected, out Version right))
            return false;
        int cmp = left.CompareTo(right);
        return op switch
        {
            "eq" => cmp == 0,
            "gt" => cmp > 0,
            "lt" => cmp < 0,
            "ge" => cmp >= 0,
            "le" => cmp <= 0,
            _ => false,
        };
    }

    private static bool StringMatch(string? actual, string? expected, string op)
    {
        if (string.IsNullOrEmpty(actual) || string.IsNullOrEmpty(expected)) return false;
        switch (op)
        {
            case "exact":
            case "eq":
                return string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase);
            case "iexact":
            case "ieq":
                return string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase);
            case "contains":
                return actual.Contains(expected, StringComparison.OrdinalIgnoreCase);
            case "startswith":
            case "prefix":
                return actual.StartsWith(expected, StringComparison.OrdinalIgnoreCase);
            case "endswith":
            case "suffix":
                return actual.EndsWith(expected, StringComparison.OrdinalIgnoreCase);
            case "glob":
                return GlobMatcher.IsMatch(actual, expected);
            case "regex":
                return SafeRegex(actual, expected);
            case "in":
                return expected.Split(new[] { ',', ';', '|' }, StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
                    .Any(v => string.Equals(actual, v, StringComparison.OrdinalIgnoreCase));
            default:
                return string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase);
        }
    }

    private static bool SafeRegex(string? actual, string? pattern)
    {
        if (string.IsNullOrEmpty(actual) || string.IsNullOrEmpty(pattern)) return false;
        try
        {
            return Regex.IsMatch(actual, pattern, RegexOptions.IgnoreCase | RegexOptions.CultureInvariant, TimeSpan.FromMilliseconds(300));
        }
        catch (ArgumentException)
        {
            return false;
        }
        catch (RegexMatchTimeoutException)
        {
            return false;
        }
    }

    private static bool FixedEquals(string? left, string? right)
    {
        if (string.IsNullOrEmpty(left) || string.IsNullOrEmpty(right)) return false;
        return string.Equals(left.Trim(), right.Trim(), StringComparison.OrdinalIgnoreCase)
            || string.Equals(left.Replace(" ", ""), right.Replace(" ", ""), StringComparison.OrdinalIgnoreCase);
    }

    private static string TrimBraces(string value) => value.Trim().Trim('{', '}');

    private static bool ContainsNormalized(string? actual, string? expected)
    {
        if (string.IsNullOrEmpty(actual) || string.IsNullOrEmpty(expected)) return false;
        return TextNormalizer.NormalizeForMatch(actual).Contains(TextNormalizer.NormalizeForMatch(expected), StringComparison.OrdinalIgnoreCase);
    }

    private static bool HasUninstaller(ScanItem item) =>
        !string.IsNullOrWhiteSpace(item.UninstallString) || !string.IsNullOrWhiteSpace(item.QuietUninstallString);

    private static bool VersionInRange(string? version, string? min, string? max)
    {
        if (string.IsNullOrWhiteSpace(min) && string.IsNullOrWhiteSpace(max)) return true;
        if (!TextNormalizer.TryParseVersion(version, out Version parsed)) return true;
        if (!string.IsNullOrWhiteSpace(min) && TextNormalizer.TryParseVersion(min, out Version minVersion) && parsed < minVersion) return false;
        if (!string.IsNullOrWhiteSpace(max) && TextNormalizer.TryParseVersion(max, out Version maxVersion) && parsed > maxVersion) return false;
        return true;
    }

    private static double Combine(double current, int contribution)
    {
        if (contribution <= 0) return current;
        if (contribution >= 100) return 100;
        return 100 - (100 - current) * (100 - contribution) / 100.0;
    }

    private static string ExpandAndNormalizePath(string pattern)
    {
        string expanded = Environment.ExpandEnvironmentVariables(pattern).Trim().Trim('"');
        // A glob pattern such as "*\demoadware*" is relative by nature. Passing it
        // through NormalizePath would call Path.GetFullPath, anchoring the wildcard
        // to the program's current directory and making the pattern never match a
        // real install path. Preserve wildcard patterns as-is (normalized for
        // separators/case); only fully-qualified literal paths need canonicalization.
        if (expanded.IndexOfAny(new[] { '*', '?' }) >= 0)
        {
            return expanded.Replace('/', '\\').TrimEnd('\\').ToLowerInvariant();
        }
        return TextNormalizer.NormalizePath(expanded);
    }

    private static string Truncate(string? value, int max = 200)
    {
        if (string.IsNullOrEmpty(value)) return "";
        string safe = TextNormalizer.SanitizeUtf16(value);
        return safe.Length <= max ? safe : TextNormalizer.TruncateSafe(safe, max) + "…";
    }

    private readonly record struct RuleEvaluation(bool Satisfied, int HitCount, int ConditionScore, string Detail);
}
