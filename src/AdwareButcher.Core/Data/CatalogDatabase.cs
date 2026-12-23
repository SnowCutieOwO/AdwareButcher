using System.Text.Json;
using AdwareButcher.Core.Interop;
using AdwareButcher.Core.Models;
using AdwareButcher.Core.Util;

namespace AdwareButcher.Core.Data;

public sealed record CatalogInfo(string Path, string Version, int SchemaVersion, int SoftwareCount, int FingerprintCount, int RuleCount, bool Created);

/// <summary>
/// Read/write access to the signed catalog. The catalog is data only; the matcher
/// never executes anything that comes out of it.
/// </summary>
public sealed class CatalogDatabase : IDisposable
{
    private const int CurrentSchemaVersion = 1;

    private readonly SqliteDatabase _db;

    public string Path { get; }

    public CatalogDatabase(string? path = null, bool readOnly = false, bool seedDemo = true)
    {
        Path = path ?? AppPaths.CatalogDatabase;
        _db = new SqliteDatabase(Path, readOnly: readOnly, create: !readOnly);
        if (!readOnly)
        {
            _db.ExecuteScript("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;");
            CreateSchema();
            if (seedDemo) SeedIfEmpty();
        }
    }

    /// <summary>Flushes the write-ahead log so the .db file is self-contained for copying.</summary>
    public void Checkpoint()
    {
        try { _db.Execute("PRAGMA wal_checkpoint(TRUNCATE);"); }
        catch (SqliteException) { /* read-only or already closed */ }
    }

    public CatalogInfo GetInfo()
    {
        string version = GetMeta("catalog_version") ?? "0";
        int schema = int.TryParse(GetMeta("schema_version"), out int s) ? s : 0;
        int software = (int)_db.Scalar<long>("SELECT COUNT(*) FROM software");
        int fingerprints = (int)_db.Scalar<long>("SELECT COUNT(*) FROM fingerprint");
        int rules = (int)_db.Scalar<long>("SELECT COUNT(*) FROM rule WHERE enabled = 1");
        return new CatalogInfo(Path, version, schema, software, fingerprints, rules, software == 0);
    }

    /// <summary>
    /// Adds or merges one software entry produced by the collector. Existing entries are
    /// matched by normalized canonical name; severity only ever increases.
    /// </summary>
    public string UpsertSoftware(string canonicalName, int severity, string category = "PUA",
        string? summary = null, string? source = null)
    {
        string norm = TextNormalizer.NormalizeName(canonicalName);
        string? existing = _db.Scalar<string>(
            "SELECT id FROM software WHERE norm_name=@n AND status='active' LIMIT 1", ("@n", norm));
        string now = IdGen.NowIso();

        if (!string.IsNullOrEmpty(existing))
        {
            _db.Execute("""
                UPDATE software SET
                    canonical_name = CASE
                        WHEN instr(canonical_name, char(0)) > 0 THEN @name
                        ELSE canonical_name
                    END,
                    severity = MAX(severity, @sev),
                    last_seen = @now,
                    updated_at = @now
                WHERE id = @id
                """,
                ("@name", canonicalName.Trim()), ("@sev", Math.Clamp(severity, 1, 5)),
                ("@now", now), ("@id", existing));
            return existing;
        }

        string id = IdGen.New("sw_");
        _db.Execute("""
            INSERT INTO software(id,canonical_name,norm_name,vendor_id,category,severity,summary,status,
                                 first_seen,last_seen,source,created_at,updated_at,updated_by)
            VALUES(@id,@name,@norm,NULL,@category,@sev,@summary,'active',@now,@now,@source,@now,@now,@by)
            """,
            ("@id", id), ("@name", canonicalName.Trim()), ("@norm", norm), ("@category", category),
            ("@sev", Math.Clamp(severity, 1, 5)), ("@summary", summary), ("@now", now),
            ("@source", string.IsNullOrWhiteSpace(source) ? "collector" : source),
            ("@by", Environment.UserName));
        return id;
    }

    /// <summary>Returns false when an identical fingerprint already exists.</summary>
    public bool AddFingerprint(string softwareId, string kind, string value, string matchMode, int weight, string? note = null)
    {
        if (string.IsNullOrWhiteSpace(value)) return false;
        long existing = _db.Scalar<long>(
            "SELECT COUNT(*) FROM fingerprint WHERE software_id=@s AND kind=@k AND value=@v",
            ("@s", softwareId), ("@k", kind), ("@v", value));
        if (existing > 0) return false;

        _db.Execute("""
            INSERT INTO fingerprint(id,software_id,kind,value,match_mode,weight,negate,platform,arch,
                                    version_min,version_max,confidence,source,note,created_at)
            VALUES(@id,@s,@k,@v,@mode,@weight,0,NULL,NULL,NULL,NULL,60,'collector',@note,@now)
            """,
            ("@id", IdGen.New("fp_")), ("@s", softwareId), ("@k", kind), ("@v", value),
            ("@mode", matchMode), ("@weight", Math.Clamp(weight, 0, 100)), ("@note", note),
            ("@now", IdGen.NowIso()));
        return true;
    }

    /// <summary>
    /// Attaches a free-text tag from a collector report to a software entry. Tags are
    /// matched case-insensitively by display text, so the same label is shared by many
    /// programs instead of creating one tag row per report.
    /// </summary>
    public bool AddSoftwareTag(string softwareId, string displayName)
    {
        string? cleaned = TextNormalizer.CleanString(displayName, 64);
        if (cleaned is null) return false;
        string display = cleaned.Trim();
        if (display.Length == 0) return false;

        string? tagId = _db.Scalar<string>(
            "SELECT id FROM tag WHERE display_name=@d COLLATE NOCASE LIMIT 1", ("@d", display));
        if (string.IsNullOrEmpty(tagId))
        {
            tagId = IdGen.New("tg_");
            _db.Execute("""
                INSERT INTO tag(id,name,display_name,description,severity,color)
                VALUES(@id,@name,@display,NULL,1,NULL)
                """,
                ("@id", tagId), ("@name", "collector:" + tagId), ("@display", display));
        }

        long existing = _db.Scalar<long>(
            "SELECT COUNT(*) FROM software_tag WHERE software_id=@s AND tag_id=@t",
            ("@s", softwareId), ("@t", tagId));
        if (existing > 0) return false;

        _db.Execute("""
            INSERT INTO software_tag(software_id,tag_id,confidence,note)
            VALUES(@s,@t,70,'collector report')
            """,
            ("@s", softwareId), ("@t", tagId));
        return true;
    }

    public void SetCatalogVersion(string version)
    {
        string now = IdGen.NowIso();
        SetMeta("catalog_version", version);
        SetMeta("built_at", now);
        SetMeta("updated_at", now);
    }

    public CatalogSnapshot LoadSnapshot()
    {
        var snapshot = new CatalogSnapshot
        {
            Version = GetMeta("catalog_version") ?? "0",
            BuiltAt = GetMeta("built_at") ?? "",
        };
        snapshot.SchemaVersion = int.TryParse(GetMeta("schema_version"), out int sv) ? sv : 0;

        foreach (var row in _db.Query("""
            SELECT s.id, s.canonical_name, s.vendor_id, s.category, s.severity, s.status, s.summary, v.name AS vendor_name
            FROM software s
            LEFT JOIN vendor v ON v.id = s.vendor_id
            """))
        {
            var software = new CatalogSoftware
            {
                Id = Str(row, "id"),
                CanonicalName = Str(row, "canonical_name"),
                VendorId = StrOrNull(row, "vendor_id"),
                VendorName = StrOrNull(row, "vendor_name"),
                Category = StrOrNull(row, "category"),
                Severity = (int)(Long(row, "severity") ?? 3),
                Status = StrOrNull(row, "status") ?? "active",
                Summary = StrOrNull(row, "summary"),
            };
            snapshot.Softwares[software.Id] = software;
        }

        foreach (var row in _db.Query("""
            SELECT st.software_id, t.display_name
            FROM software_tag st
            JOIN tag t ON t.id = st.tag_id
            ORDER BY t.severity DESC
            """))
        {
            string softwareId = Str(row, "software_id");
            if (snapshot.Softwares.TryGetValue(softwareId, out var software))
                software.Tags.Add(Str(row, "display_name"));
        }

        foreach (var row in _db.Query("SELECT * FROM fingerprint"))
        {
            var fp = new CatalogFingerprint
            {
                Id = Str(row, "id"),
                SoftwareId = Str(row, "software_id"),
                Kind = Str(row, "kind"),
                Value = Str(row, "value"),
                MatchMode = StrOrNull(row, "match_mode") ?? "exact",
                Weight = (int)(Long(row, "weight") ?? 50),
                Negate = Bool(row, "negate"),
                Platform = StrOrNull(row, "platform"),
                Arch = StrOrNull(row, "arch"),
                VersionMin = StrOrNull(row, "version_min"),
                VersionMax = StrOrNull(row, "version_max"),
                Note = StrOrNull(row, "note"),
            };
            if (!snapshot.Fingerprints.TryGetValue(fp.SoftwareId, out var list))
                snapshot.Fingerprints[fp.SoftwareId] = list = new List<CatalogFingerprint>();
            list.Add(fp);
        }

        foreach (var row in _db.Query("SELECT * FROM rule WHERE enabled = 1"))
        {
            var rule = new CatalogRule
            {
                Id = Str(row, "id"),
                SoftwareId = StrOrNull(row, "software_id"),
                Name = Str(row, "name"),
                Logic = StrOrNull(row, "logic") ?? "score",
                MinScore = (int)(Long(row, "min_score") ?? 0),
                Weight = (int)(Long(row, "weight") ?? 50),
                Enabled = Bool(row, "enabled"),
                Severity = (int)(Long(row, "severity") ?? 3),
                VersionMin = StrOrNull(row, "version_min"),
                VersionMax = StrOrNull(row, "version_max"),
            };
            string? json = StrOrNull(row, "conditions_json");
            if (!string.IsNullOrWhiteSpace(json))
            {
                try { rule.Conditions = JsonSerializer.Deserialize<List<RuleCondition>>(json, JsonUtil.Compact) ?? new(); }
                catch (JsonException) { rule.Conditions = new List<RuleCondition>(); }
            }

            if (string.IsNullOrEmpty(rule.SoftwareId))
            {
                snapshot.GlobalRules.Add(rule);
            }
            else
            {
                if (!snapshot.Rules.TryGetValue(rule.SoftwareId, out var list))
                    snapshot.Rules[rule.SoftwareId] = list = new List<CatalogRule>();
                list.Add(rule);
            }
        }

        foreach (var row in _db.Query("SELECT * FROM whitelist"))
        {
            snapshot.Whitelist.Add(new WhitelistEntry
            {
                Id = Str(row, "id"),
                Kind = Str(row, "kind"),
                Value = Str(row, "value"),
                Reason = StrOrNull(row, "reason"),
                Scope = StrOrNull(row, "scope") ?? "global",
            });
        }

        foreach (var row in _db.Query("SELECT * FROM uninstall_hint"))
        {
            var hint = new UninstallHint
            {
                SoftwareId = Str(row, "software_id"),
                InstallerFamily = StrOrNull(row, "installer_family") ?? "custom",
                SilentArgs = StrOrNull(row, "silent_args"),
                UninstallStringOverride = StrOrNull(row, "uninstall_string_override"),
                ForceDeletePaths = ParseStringList(StrOrNull(row, "force_delete_paths")),
                RegistryKeys = ParseStringList(StrOrNull(row, "registry_keys")),
                Services = ParseStringList(StrOrNull(row, "services")),
                Tasks = ParseStringList(StrOrNull(row, "tasks")),
                StopProcesses = ParseStringList(StrOrNull(row, "stop_processes")),
                RequiresReboot = Bool(row, "requires_reboot"),
                RiskNote = StrOrNull(row, "risk_note"),
            };
            snapshot.Hints[hint.SoftwareId] = hint;
        }

        return snapshot;
    }

    private string? GetMeta(string key)
    {
        var rows = _db.Query("SELECT value FROM meta WHERE key = @key", ("@key", key));
        return rows.Count == 0 ? null : StrOrNull(rows[0], "value");
    }

    private void SetMeta(string key, string value)
    {
        _db.Execute("""
            INSERT INTO meta(key, value, updated_at) VALUES(@key, @value, @now)
            ON CONFLICT(key) DO UPDATE SET value = excluded.value, updated_at = excluded.updated_at
            """, ("@key", key), ("@value", value), ("@now", IdGen.NowIso()));
    }

    private void CreateSchema()
    {
        _db.ExecuteScript("""
            CREATE TABLE IF NOT EXISTS meta (
                key TEXT PRIMARY KEY,
                value TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS vendor (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                norm_name TEXT,
                cert_thumbprints TEXT,
                domains TEXT,
                country TEXT,
                homepage TEXT,
                note TEXT,
                source TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS software (
                id TEXT PRIMARY KEY,
                canonical_name TEXT NOT NULL,
                norm_name TEXT,
                vendor_id TEXT REFERENCES vendor(id),
                category TEXT,
                severity INTEGER NOT NULL DEFAULT 3,
                summary TEXT,
                homepage TEXT,
                status TEXT NOT NULL DEFAULT 'active',
                merged_into TEXT REFERENCES software(id),
                first_seen TEXT,
                last_seen TEXT,
                refs_json TEXT,
                source TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL,
                updated_by TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_software_norm ON software(norm_name);
            CREATE INDEX IF NOT EXISTS idx_software_vendor ON software(vendor_id);

            CREATE TABLE IF NOT EXISTS software_alias (
                id TEXT PRIMARY KEY,
                software_id TEXT NOT NULL REFERENCES software(id) ON DELETE CASCADE,
                alias TEXT NOT NULL,
                norm_alias TEXT NOT NULL,
                lang TEXT,
                alias_type TEXT,
                source TEXT,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_alias_norm ON software_alias(norm_alias);

            CREATE TABLE IF NOT EXISTS software_relation (
                id TEXT PRIMARY KEY,
                from_software_id TEXT NOT NULL REFERENCES software(id) ON DELETE CASCADE,
                to_software_id TEXT NOT NULL REFERENCES software(id) ON DELETE CASCADE,
                relation TEXT NOT NULL,
                confidence INTEGER NOT NULL DEFAULT 50,
                note TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS fingerprint (
                id TEXT PRIMARY KEY,
                software_id TEXT NOT NULL REFERENCES software(id) ON DELETE CASCADE,
                kind TEXT NOT NULL,
                value TEXT NOT NULL,
                match_mode TEXT NOT NULL DEFAULT 'exact',
                weight INTEGER NOT NULL DEFAULT 50,
                negate INTEGER NOT NULL DEFAULT 0,
                platform TEXT,
                arch TEXT,
                version_min TEXT,
                version_max TEXT,
                confidence INTEGER NOT NULL DEFAULT 50,
                source TEXT,
                note TEXT,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_fp_software ON fingerprint(software_id);
            CREATE INDEX IF NOT EXISTS idx_fp_kind ON fingerprint(kind);

            CREATE TABLE IF NOT EXISTS uninstall_hint (
                id TEXT PRIMARY KEY,
                software_id TEXT NOT NULL REFERENCES software(id) ON DELETE CASCADE,
                installer_family TEXT,
                silent_args TEXT,
                uninstall_string_override TEXT,
                force_delete_paths TEXT,
                registry_keys TEXT,
                services TEXT,
                tasks TEXT,
                stop_processes TEXT,
                requires_reboot INTEGER NOT NULL DEFAULT 0,
                risk_note TEXT,
                source TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS tag (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL UNIQUE,
                display_name TEXT NOT NULL,
                description TEXT,
                severity INTEGER NOT NULL DEFAULT 1,
                color TEXT
            );

            CREATE TABLE IF NOT EXISTS software_tag (
                software_id TEXT NOT NULL REFERENCES software(id) ON DELETE CASCADE,
                tag_id TEXT NOT NULL REFERENCES tag(id) ON DELETE CASCADE,
                confidence INTEGER NOT NULL DEFAULT 50,
                note TEXT,
                PRIMARY KEY (software_id, tag_id)
            );

            CREATE TABLE IF NOT EXISTS rule (
                id TEXT PRIMARY KEY,
                software_id TEXT REFERENCES software(id) ON DELETE CASCADE,
                name TEXT NOT NULL,
                description TEXT,
                logic TEXT NOT NULL DEFAULT 'score',
                conditions_json TEXT NOT NULL,
                min_score INTEGER NOT NULL DEFAULT 0,
                weight INTEGER NOT NULL DEFAULT 50,
                enabled INTEGER NOT NULL DEFAULT 1,
                severity INTEGER NOT NULL DEFAULT 3,
                version_min TEXT,
                version_max TEXT,
                source TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_rule_software ON rule(software_id);

            CREATE TABLE IF NOT EXISTS whitelist (
                id TEXT PRIMARY KEY,
                kind TEXT NOT NULL,
                value TEXT NOT NULL,
                reason TEXT,
                scope TEXT NOT NULL DEFAULT 'global',
                source TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS catalog_release (
                version TEXT PRIMARY KEY,
                schema_version INTEGER NOT NULL,
                built_at TEXT NOT NULL,
                entry_count INTEGER NOT NULL,
                sha256 TEXT,
                signature TEXT,
                key_id TEXT,
                min_app_version TEXT,
                notes TEXT,
                published_at TEXT
            );
            """);

        SetMeta("schema_version", CurrentSchemaVersion.ToString());
    }

    private void SeedIfEmpty()
    {
        long count = _db.Scalar<long>("SELECT COUNT(*) FROM software");
        if (count > 0) return;

        string now = IdGen.NowIso();
        using var tx = _db.BeginTransaction();

        _db.Execute("INSERT OR IGNORE INTO vendor(id,name,norm_name,note,source,created_at,updated_at) VALUES(@id,@name,@norm,@note,@source,@now,@now)",
            ("@id", "vd_demo_001"), ("@name", "示例软件工作室"), ("@norm", TextNormalizer.NormalizePublisher("示例软件工作室")),
            ("@note", "演示数据，不对应真实厂商"), ("@source", "seed"), ("@now", now));

        void AddSoftware(string id, string name, string category, int severity, string summary)
        {
            _db.Execute("""
                INSERT OR IGNORE INTO software(id,canonical_name,norm_name,vendor_id,category,severity,summary,status,first_seen,last_seen,source,created_at,updated_at,updated_by)
                VALUES(@id,@name,@norm,@vendor,@category,@severity,@summary,'active',@now,@now,'seed',@now,@now,'seed')
                """,
                ("@id", id), ("@name", name), ("@norm", TextNormalizer.NormalizeName(name)),
                ("@vendor", "vd_demo_001"), ("@category", category), ("@severity", severity),
                ("@summary", summary), ("@now", now));
        }

        AddSoftware("sw_demo_bundle_001", "示例推广助手", "bundle", 4, "用于验证匹配链路的示例条目，不对应任何真实软件。");
        AddSoftware("sw_demo_toolbar_001", "示例浏览器工具栏", "adware", 4, "用于验证签名与文件名匹配的示例条目。");

        void AddTag(string id, string name, string display, string desc, int severity, string color)
        {
            _db.Execute("INSERT OR IGNORE INTO tag(id,name,display_name,description,severity,color) VALUES(@id,@name,@display,@desc,@severity,@color)",
                ("@id", id), ("@name", name), ("@display", display), ("@desc", desc), ("@severity", severity), ("@color", color));
        }

        AddTag("tg_bundle_001", "bundle", "捆绑推广", "安装时静默附带其他软件", 4, "#D9534F");
        AddTag("tg_adware_001", "adware", "广告弹窗", "存在广告或弹窗行为", 4, "#E67E22");
        AddTag("tg_tool_001", "tool", "工具软件", "普通工具类软件", 1, "#4A90D9");
        AddTag("tg_portable_001", "portable", "便携应用", "未写入安装列表的绿色/便携程序", 2, "#16A085");

        _db.Execute("INSERT OR IGNORE INTO software_tag(software_id,tag_id,confidence,note) VALUES('sw_demo_bundle_001','tg_bundle_001',80,'seed')");
        _db.Execute("INSERT OR IGNORE INTO software_tag(software_id,tag_id,confidence,note) VALUES('sw_demo_toolbar_001','tg_adware_001',80,'seed')");

        void AddFingerprint(string id, string softwareId, string kind, string value, string mode, int weight, string? note = null)
        {
            _db.Execute("""
                INSERT OR IGNORE INTO fingerprint(id,software_id,kind,value,match_mode,weight,negate,platform,confidence,source,note,created_at)
                VALUES(@id,@software,@kind,@value,@mode,@weight,0,'windows',70,'seed',@note,@now)
                """,
                ("@id", id), ("@software", softwareId), ("@kind", kind), ("@value", value),
                ("@mode", mode), ("@weight", weight), ("@note", note), ("@now", now));
        }

        AddFingerprint("fp_demo_001", "sw_demo_bundle_001", "display_name_norm", "推广助手", "contains", 40, "名称包含“推广助手”");
        AddFingerprint("fp_demo_002", "sw_demo_bundle_001", "install_dir_glob", @"*\demoadware*", "glob", 45, "安装目录包含 DemoAdware");
        AddFingerprint("fp_demo_003", "sw_demo_bundle_001", "file_name", "demoadassist.exe", "iexact", 55, "主程序文件名");
        AddFingerprint("fp_demo_004", "sw_demo_toolbar_001", "file_name", "demotoolbar.exe", "iexact", 60, "主程序文件名");
        AddFingerprint("fp_demo_005", "sw_demo_toolbar_001", "cert_subject", "示例软件工作室", "contains", 85, "签名主体");
        AddFingerprint("fp_demo_006", "sw_demo_toolbar_001", "install_dir_glob", @"*\demotoolbar*", "glob", 35, "安装目录");

        string rule1 = JsonSerializer.Serialize(new[]
        {
            new { field = "display_name_norm", op = "contains", value = "推广助手", weight = 40 },
            new { field = "signed", op = "eq", value = "false", weight = 20 },
            new { field = "dir_in_appdata", op = "eq", value = "true", weight = 15 },
        }, JsonUtil.Compact);

        _db.Execute("""
            INSERT OR IGNORE INTO rule(id,software_id,name,description,logic,conditions_json,min_score,weight,enabled,severity,source,created_at,updated_at)
            VALUES(@id,@software,@name,@desc,'score',@json,55,55,1,4,'seed',@now,@now)
            """,
            ("@id", "rl_demo_001"), ("@software", "sw_demo_bundle_001"), ("@name", "名称 + 无签名 + 用户目录"),
            ("@desc", "演示规则：三个条件加权满足阈值"), ("@json", rule1), ("@now", now));

        string rule2 = JsonSerializer.Serialize(new[]
        {
            new { field = "file_name", op = "iexact", value = "demotoolbar.exe", weight = 60 },
            new { field = "cert_subject", op = "contains", value = "示例软件工作室", weight = 30 },
        }, JsonUtil.Compact);

        _db.Execute("""
            INSERT OR IGNORE INTO rule(id,software_id,name,description,logic,conditions_json,min_score,weight,enabled,severity,source,created_at,updated_at)
            VALUES(@id,@software,@name,@desc,'score',@json,60,60,1,4,'seed',@now,@now)
            """,
            ("@id", "rl_demo_002"), ("@software", "sw_demo_toolbar_001"), ("@name", "文件名 + 签名主体"),
            ("@desc", "演示规则：文件名与证书共同命中"), ("@json", rule2), ("@now", now));

        void AddWhitelist(string id, string kind, string value, string reason)
        {
            _db.Execute("INSERT OR IGNORE INTO whitelist(id,kind,value,reason,scope,source,created_at) VALUES(@id,@kind,@value,@reason,'global','seed',@now)",
                ("@id", id), ("@kind", kind), ("@value", value), ("@reason", reason), ("@now", now));
        }

        AddWhitelist("wl_ms_001", "cert_subject", "Microsoft Corporation", "Microsoft 签名的系统组件");
        AddWhitelist("wl_ms_002", "cert_subject", "Microsoft Windows", "Windows 系统组件");
        AddWhitelist("wl_ms_003", "file_name", "msiexec.exe", "Windows Installer");

        _db.Execute("""
            INSERT OR IGNORE INTO uninstall_hint(id,software_id,installer_family,silent_args,force_delete_paths,registry_keys,services,tasks,stop_processes,requires_reboot,risk_note,source,created_at,updated_at)
            VALUES(@id,@software,'custom',NULL,@paths,'[]','[]','[]','[]',0,@note,'seed',@now,@now)
            """,
            ("@id", "uh_demo_001"), ("@software", "sw_demo_bundle_001"),
            ("@paths", JsonSerializer.Serialize(new[] { @"%ProgramFiles%\DemoAdware" })), ("@note", "演示数据"), ("@now", now));

        SetMeta("catalog_version", "2026.12.10.1");
        SetMeta("built_at", now);
        SetMeta("generator", "seed");
        SetMeta("entry_count", "2");

        tx.Commit();
    }

    private static List<string> ParseStringList(string? json)
    {
        if (string.IsNullOrWhiteSpace(json)) return new List<string>();
        try { return JsonSerializer.Deserialize<List<string>>(json, JsonUtil.Compact) ?? new(); }
        catch (JsonException) { return new List<string>(); }
    }

    private static string Str(Dictionary<string, object?> row, string key) =>
        row.TryGetValue(key, out object? v) ? v?.ToString() ?? string.Empty : string.Empty;

    private static string? StrOrNull(Dictionary<string, object?> row, string key) =>
        row.TryGetValue(key, out object? v) ? v?.ToString() : null;

    private static long? Long(Dictionary<string, object?> row, string key) =>
        row.TryGetValue(key, out object? v) && v is not null ? Convert.ToInt64(v) : null;

    private static bool Bool(Dictionary<string, object?> row, string key) =>
        row.TryGetValue(key, out object? v) && v is not null && Convert.ToInt64(v) != 0;

    public void Dispose() => _db.Dispose();
}
