using System.Text.Json;
using AdwareButcher.Core.Interop;
using AdwareButcher.Core.Models;
using AdwareButcher.Core.Util;

namespace AdwareButcher.Core.Data;

/// <summary>
/// Writable per-machine state: scan history, evidence, collector labels and actions.
/// </summary>
public sealed class LocalDatabase : IDisposable
{
    private readonly SqliteDatabase _db;

    public string Path { get; }

    public LocalDatabase(string? path = null)
    {
        Path = path ?? AppPaths.LocalDatabase;
        _db = new SqliteDatabase(Path);
        _db.ExecuteScript("PRAGMA journal_mode=WAL; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;");
        CreateSchema();
    }

    private void CreateSchema()
    {
        _db.ExecuteScript("""
            CREATE TABLE IF NOT EXISTS setting (
                key TEXT PRIMARY KEY,
                value TEXT,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS manual_portable_root (
                dir TEXT PRIMARY KEY,
                note TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS manual_excluded_dir (
                dir TEXT PRIMARY KEY,
                note TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS sniff_root (
                dir TEXT PRIMARY KEY,
                note TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS hidden_portable_item (
                item_key TEXT PRIMARY KEY,
                name TEXT,
                install_path TEXT,
                hidden_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS manual_scan_entry (
                id TEXT PRIMARY KEY,
                display_name TEXT NOT NULL,
                display_version TEXT,
                publisher TEXT,
                install_location TEXT,
                main_exe TEXT NOT NULL,
                uninstall_string TEXT,
                quiet_uninstall_string TEXT,
                file_sha256 TEXT,
                cert_thumbprint TEXT,
                cert_subject TEXT,
                cert_issuer TEXT,
                signed INTEGER,
                signature_status TEXT,
                product_name TEXT,
                company_name TEXT,
                file_description TEXT,
                original_filename TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS scan_session (
                id TEXT PRIMARY KEY,
                mode TEXT NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT,
                host TEXT,
                os_build TEXT,
                catalog_version TEXT,
                status TEXT NOT NULL,
                counts_json TEXT,
                error TEXT
            );

            CREATE TABLE IF NOT EXISTS scan_item (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL REFERENCES scan_session(id) ON DELETE CASCADE,
                source TEXT NOT NULL,
                registry_key TEXT,
                registry_view TEXT,
                display_name TEXT NOT NULL,
                display_version TEXT,
                publisher TEXT,
                install_location TEXT,
                uninstall_string TEXT,
                quiet_uninstall_string TEXT,
                main_exe TEXT,
                file_sha256 TEXT,
                cert_thumbprint TEXT,
                cert_subject TEXT,
                product_code TEXT,
                upgrade_code TEXT,
                estimated_size_kb INTEGER,
                install_date TEXT,
                signed INTEGER,
                signature_status TEXT,
                raw_json TEXT,
                matched_software_id TEXT,
                score INTEGER,
                decision TEXT,
                created_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_scan_item_session ON scan_item(session_id);
            CREATE INDEX IF NOT EXISTS idx_scan_item_name ON scan_item(display_name);

            CREATE TABLE IF NOT EXISTS match_evidence (
                id TEXT PRIMARY KEY,
                scan_item_id TEXT NOT NULL REFERENCES scan_item(id) ON DELETE CASCADE,
                rule_id TEXT,
                fingerprint_id TEXT,
                field TEXT,
                expected TEXT,
                actual TEXT,
                weight INTEGER,
                contribution INTEGER,
                note TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_evidence_item ON match_evidence(scan_item_id);

            CREATE TABLE IF NOT EXISTS collector_session (
                id TEXT PRIMARY KEY,
                started_at TEXT NOT NULL,
                finished_at TEXT,
                operator TEXT,
                catalog_version TEXT,
                note TEXT
            );

            CREATE TABLE IF NOT EXISTS collector_mark (
                id TEXT PRIMARY KEY,
                session_id TEXT NOT NULL REFERENCES collector_session(id) ON DELETE CASCADE,
                scan_item_id TEXT NOT NULL REFERENCES scan_item(id) ON DELETE CASCADE,
                label TEXT NOT NULL,
                tags_json TEXT,
                severity INTEGER,
                note TEXT,
                created_at TEXT NOT NULL,
                exported_at TEXT
            );

            CREATE TABLE IF NOT EXISTS rule_draft (
                id TEXT PRIMARY KEY,
                software_name TEXT,
                draft_json TEXT NOT NULL,
                status TEXT NOT NULL DEFAULT 'draft',
                created_by TEXT,
                reviewed_by TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS action_log (
                id TEXT PRIMARY KEY,
                scan_item_id TEXT REFERENCES scan_item(id),
                action TEXT NOT NULL,
                command TEXT,
                result TEXT,
                exit_code INTEGER,
                started_at TEXT,
                finished_at TEXT,
                detail_json TEXT
            );

            CREATE TABLE IF NOT EXISTS quarantine_item (
                id TEXT PRIMARY KEY,
                action_id TEXT REFERENCES action_log(id),
                original_path TEXT NOT NULL,
                quarantine_path TEXT NOT NULL,
                sha256 TEXT,
                size_bytes INTEGER,
                registry_export_path TEXT,
                services_json TEXT,
                tasks_json TEXT,
                status TEXT NOT NULL,
                restored_at TEXT
            );

            CREATE TABLE IF NOT EXISTS local_override (
                id TEXT PRIMARY KEY,
                target_type TEXT NOT NULL,
                target_id TEXT NOT NULL,
                action TEXT NOT NULL,
                reason TEXT,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS db_update_log (
                id TEXT PRIMARY KEY,
                from_version TEXT,
                to_version TEXT,
                applied_at TEXT NOT NULL,
                status TEXT NOT NULL,
                sha256 TEXT,
                error TEXT
            );
            """);
    }

    public void SaveScan(ScanResult result)
    {
        string now = IdGen.NowIso();
        using var tx = _db.BeginTransaction();

        _db.Execute("""
            INSERT OR REPLACE INTO scan_session(id,mode,started_at,finished_at,host,os_build,catalog_version,status,counts_json,error)
            VALUES(@id,@mode,@started,@finished,@host,@os_build,@catalog_version,@status,@counts,@error)
            """,
            ("@id", result.SessionId),
            ("@mode", "full"),
            ("@started", result.StartedAt.ToUniversalTime().ToString("O")),
            ("@finished", (result.FinishedAt == default ? DateTime.UtcNow : result.FinishedAt).ToUniversalTime().ToString("O")),
            ("@host", Environment.MachineName),
            ("@os_build", Environment.OSVersion.VersionString),
            ("@catalog_version", result.CatalogVersion),
            ("@status", result.Error is null ? "completed" : "failed"),
            ("@counts", JsonSerializer.Serialize(new
            {
                total = result.Items.Count,
                installed = result.InstalledCount,
                portable = result.PortableCount,
                suggest = result.SuggestCount,
                candidate = result.CandidateCount,
            }, JsonUtil.Compact)),
            ("@error", result.Error));

        foreach (var item in result.Items)
        {
            _db.Execute("""
                INSERT OR REPLACE INTO scan_item(id,session_id,source,registry_key,registry_view,display_name,display_version,publisher,install_location,uninstall_string,quiet_uninstall_string,main_exe,file_sha256,cert_thumbprint,cert_subject,product_code,upgrade_code,estimated_size_kb,install_date,signed,signature_status,raw_json,matched_software_id,score,decision,created_at)
                VALUES(@id,@session,@source,@reg_key,@reg_view,@name,@version,@publisher,@location,@uninstall,@quiet,@main_exe,@sha,@thumb,@cert_subject,@product_code,@upgrade_code,@size,@install_date,@signed,@sig_status,@raw,@matched,@score,@decision,@created)
                """,
                ("@id", item.Id),
                ("@session", result.SessionId),
                ("@source", item.Source switch
                {
                    AppSource.Portable => "portable",
                    AppSource.Manual => "manual",
                    _ => "registry",
                }),
                ("@reg_key", item.RegistryKey),
                ("@reg_view", item.RegistryView),
                ("@name", item.DisplayName),
                ("@version", item.DisplayVersion),
                ("@publisher", item.Publisher),
                ("@location", item.InstallLocation),
                ("@uninstall", item.UninstallString),
                ("@quiet", item.QuietUninstallString),
                ("@main_exe", item.MainExe),
                ("@sha", item.FileSha256),
                ("@thumb", item.CertThumbprint),
                ("@cert_subject", item.CertSubject),
                ("@product_code", item.ProductCode),
                ("@upgrade_code", item.UpgradeCode),
                ("@size", item.EstimatedSizeKb),
                ("@install_date", item.InstallDate),
                ("@signed", item.Signed),
                ("@sig_status", item.SignatureStatus),
                ("@raw", JsonSerializer.Serialize(item.Raw, JsonUtil.Compact)),
                ("@matched", item.Match.SoftwareId),
                ("@score", item.Match.Score),
                ("@decision", item.Match.Decision.ToString().ToLowerInvariant()),
                ("@created", now));

            foreach (var evidence in item.Match.Evidence)
            {
                _db.Execute("""
                    INSERT INTO match_evidence(id,scan_item_id,rule_id,fingerprint_id,field,expected,actual,weight,contribution,note)
                    VALUES(@id,@item,@rule,@fp,@field,@expected,@actual,@weight,@contribution,@note)
                    """,
                    ("@id", IdGen.New("me_")),
                    ("@item", item.Id),
                    ("@rule", evidence.RuleId),
                    ("@fp", evidence.FingerprintId),
                    ("@field", evidence.Field),
                    ("@expected", evidence.Expected),
                    ("@actual", evidence.Actual),
                    ("@weight", evidence.Weight),
                    ("@contribution", evidence.Contribution),
                    ("@note", evidence.Note));
            }
        }

        tx.Commit();
    }

    public void SaveTag(string key, string value)
    {
        _db.Execute("""
            INSERT INTO setting(key,value,updated_at) VALUES(@key,@value,@now)
            ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at
            """, ("@key", key), ("@value", value), ("@now", IdGen.NowIso()));
    }

    public string? GetTag(string key)
    {
        var rows = _db.Query("SELECT value FROM setting WHERE key=@key", ("@key", key));
        return rows.Count == 0 ? null : rows[0]["value"]?.ToString();
    }

    public string CreateCollectorSession(string? note = null)
    {
        string id = IdGen.New("cs_");
        _db.Execute("""
            INSERT INTO collector_session(id,started_at,operator,catalog_version,note)
            VALUES(@id,@started,@operator,'',@note)
            """, ("@id", id), ("@started", IdGen.NowIso()), ("@operator", Environment.UserName), ("@note", note));
        return id;
    }

    public void SaveCollectorMark(string sessionId, string scanItemId, string label, int severity, IEnumerable<string> tags, string? note)
    {
        _db.Execute("""
            INSERT INTO collector_mark(id,session_id,scan_item_id,label,tags_json,severity,note,created_at)
            VALUES(@id,@session,@item,@label,@tags,@severity,@note,@created)
            """,
            ("@id", IdGen.New("cm_")), ("@session", sessionId), ("@item", ExistingScanItemId(scanItemId)),
            ("@label", label),
            ("@tags", JsonSerializer.Serialize(tags, JsonUtil.Compact)), ("@severity", severity),
            ("@note", note), ("@created", IdGen.NowIso()));
    }

    /// <summary>
    /// Returns the id only when the referenced scan item still exists; actions and marks
    /// may target items that were never persisted, and the FK must not break the operation.
    /// </summary>
    private string? ExistingScanItemId(string? scanItemId)
    {
        if (string.IsNullOrWhiteSpace(scanItemId)) return null;
        long count = _db.Scalar<long>("SELECT COUNT(*) FROM scan_item WHERE id=@id", ("@id", scanItemId));
        return count > 0 ? scanItemId : null;
    }

    public string LogAction(string? scanItemId, string action, string? command, string result, int? exitCode, string? detailJson, string? existingId = null)
    {
        string id = existingId ?? IdGen.New("al_");
        if (existingId is null)
        {
            _db.Execute("""
                INSERT INTO action_log(id,scan_item_id,action,command,result,started_at)
                VALUES(@id,@item,@action,@command,'started',@started)
                """,
                ("@id", id), ("@item", ExistingScanItemId(scanItemId)), ("@action", action), ("@command", command), ("@started", IdGen.NowIso()));
        }
        else
        {
            _db.Execute("""
                UPDATE action_log SET result=@result, exit_code=@exit, finished_at=@finished, detail_json=@detail
                WHERE id=@id
                """,
                ("@id", id), ("@result", result), ("@exit", exitCode), ("@finished", IdGen.NowIso()), ("@detail", detailJson));
        }
        return id;
    }

    public void AddQuarantine(string actionId, string originalPath, string quarantinePath, string? sha256, long size, string? registryExport, string status)
    {
        _db.Execute("""
            INSERT INTO quarantine_item(id,action_id,original_path,quarantine_path,sha256,size_bytes,registry_export_path,status)
            VALUES(@id,@action,@original,@quarantine,@sha,@size,@reg,@status)
            """,
            ("@id", IdGen.New("qi_")), ("@action", actionId), ("@original", originalPath),
            ("@quarantine", quarantinePath), ("@sha", sha256), ("@size", size), ("@reg", registryExport), ("@status", status));
    }

    public void AddLocalTag(string softwareKey, string tag)
    {
        string cleaned = tag.Trim();
        if (cleaned.Length == 0) return;
        var existing = _db.Query("""
            SELECT id FROM local_override
            WHERE target_type='software_key' AND target_id=@key AND action='tag' AND reason=@tag
            """, ("@key", softwareKey), ("@tag", cleaned));
        if (existing.Count > 0) return;

        _db.Execute("""
            INSERT INTO local_override(id,target_type,target_id,action,reason,created_at)
            VALUES(@id,'software_key',@key,'tag',@reason,@created)
            """,
            ("@id", IdGen.New("lo_")), ("@key", softwareKey), ("@reason", cleaned), ("@created", IdGen.NowIso()));
    }

    public Dictionary<string, List<string>> GetLocalTags()
    {
        var result = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        foreach (var row in _db.Query("SELECT target_id, reason FROM local_override WHERE action='tag' ORDER BY created_at"))
        {
            string key = row["target_id"]?.ToString() ?? "";
            string tag = row["reason"]?.ToString() ?? "";
            if (key.Length == 0 || tag.Length == 0) continue;
            if (!result.TryGetValue(key, out var list)) result[key] = list = new List<string>();
            list.Add(tag);
        }
        return result;
    }

    public void AddManualPortableRoot(string dir)
    {
        string full = System.IO.Path.GetFullPath(dir).TrimEnd('\\');
        _db.Execute("""
            INSERT INTO manual_portable_root(dir,note,created_at) VALUES(@dir,NULL,@now)
            ON CONFLICT(dir) DO NOTHING
            """, ("@dir", full), ("@now", IdGen.NowIso()));
    }

    public void RemoveManualPortableRoot(string dir)
    {
        _db.Execute("DELETE FROM manual_portable_root WHERE dir=@dir", ("@dir", dir.TrimEnd('\\')));
    }

    public List<string> GetManualPortableRoots()
    {
        return _db.Query("SELECT dir FROM manual_portable_root ORDER BY created_at")
            .Select(r => r["dir"]?.ToString() ?? "")
            .Where(d => d.Length > 0)
            .ToList();
    }

    public void AddManualExcludedDir(string dir)
    {
        string full = System.IO.Path.GetFullPath(dir).TrimEnd('\\');
        _db.Execute("""
            INSERT INTO manual_excluded_dir(dir,note,created_at) VALUES(@dir,NULL,@now)
            ON CONFLICT(dir) DO NOTHING
            """, ("@dir", full), ("@now", IdGen.NowIso()));
    }

    public void RemoveManualExcludedDir(string dir)
    {
        _db.Execute("DELETE FROM manual_excluded_dir WHERE dir=@dir", ("@dir", dir.TrimEnd('\\')));
    }

    public List<string> GetManualExcludedDirs()
    {
        return _db.Query("SELECT dir FROM manual_excluded_dir ORDER BY created_at")
            .Select(r => r["dir"]?.ToString() ?? "")
            .Where(d => d.Length > 0)
            .ToList();
    }

    public void AddSniffRoot(string dir)
    {
        string full = System.IO.Path.GetFullPath(dir).TrimEnd('\\');
        _db.Execute("""
            INSERT INTO sniff_root(dir,note,created_at) VALUES(@dir,NULL,@now)
            ON CONFLICT(dir) DO NOTHING
            """, ("@dir", full), ("@now", IdGen.NowIso()));
    }

    public void RemoveSniffRoot(string dir)
    {
        _db.Execute("DELETE FROM sniff_root WHERE dir=@dir", ("@dir", dir.TrimEnd('\\')));
    }

    public List<string> GetSniffRoots()
    {
        return _db.Query("SELECT dir FROM sniff_root ORDER BY created_at")
            .Select(r => r["dir"]?.ToString() ?? "")
            .Where(d => d.Length > 0)
            .ToList();
    }

    public void AddManualScanEntry(ScanItem item)
    {
        if (string.IsNullOrWhiteSpace(item.MainExe)) return;
        // The main executable identifies a manual entry; replace an older record
        // for the same executable instead of accumulating duplicates.
        _db.Execute("DELETE FROM manual_scan_entry WHERE main_exe=@main_exe COLLATE NOCASE",
            ("@main_exe", item.MainExe));
        _db.Execute("""
            INSERT OR REPLACE INTO manual_scan_entry(
                id,display_name,display_version,publisher,install_location,main_exe,
                uninstall_string,quiet_uninstall_string,file_sha256,cert_thumbprint,
                cert_subject,cert_issuer,signed,signature_status,product_name,
                company_name,file_description,original_filename,created_at)
            VALUES(@id,@name,@version,@publisher,@location,@main_exe,@uninstall,@quiet,
                @sha,@thumb,@subject,@issuer,@signed,@sig_status,@product,@company,
                @description,@original,@now)
            """,
            ("@id", item.Id), ("@name", item.DisplayName), ("@version", item.DisplayVersion),
            ("@publisher", item.Publisher), ("@location", item.InstallLocation),
            ("@main_exe", item.MainExe), ("@uninstall", item.UninstallString),
            ("@quiet", item.QuietUninstallString), ("@sha", item.FileSha256),
            ("@thumb", item.CertThumbprint), ("@subject", item.CertSubject),
            ("@issuer", item.CertIssuer), ("@signed", item.Signed is null ? null : item.Signed.Value ? 1 : 0),
            ("@sig_status", item.SignatureStatus), ("@product", item.ProductName),
            ("@company", item.CompanyName), ("@description", item.FileDescription),
            ("@original", item.OriginalFilename), ("@now", IdGen.NowIso()));
    }

    public List<ScanItem> GetManualScanEntries()
    {
        var items = new List<ScanItem>();
        foreach (var row in _db.Query("SELECT * FROM manual_scan_entry ORDER BY created_at"))
        {
            string mainExe = row["main_exe"]?.ToString() ?? "";
            if (string.IsNullOrWhiteSpace(mainExe)) continue;
            var item = new ScanItem
            {
                Id = row["id"]?.ToString() ?? IdGen.New("mn_"),
                Source = AppSource.Manual,
                DisplayName = row["display_name"]?.ToString() ?? System.IO.Path.GetFileNameWithoutExtension(mainExe),
                DisplayVersion = row["display_version"]?.ToString(),
                Publisher = row["publisher"]?.ToString(),
                InstallLocation = row["install_location"]?.ToString(),
                MainExe = mainExe,
                UninstallString = row["uninstall_string"]?.ToString(),
                QuietUninstallString = row["quiet_uninstall_string"]?.ToString(),
                FileSha256 = row["file_sha256"]?.ToString(),
                CertThumbprint = row["cert_thumbprint"]?.ToString(),
                CertSubject = row["cert_subject"]?.ToString(),
                CertIssuer = row["cert_issuer"]?.ToString(),
                Signed = TryBool(row["signed"]),
                SignatureStatus = row["signature_status"]?.ToString(),
                ProductName = row["product_name"]?.ToString(),
                CompanyName = row["company_name"]?.ToString(),
                FileDescription = row["file_description"]?.ToString(),
                OriginalFilename = row["original_filename"]?.ToString(),
            };
            item.Raw["manualEntry"] = "true";
            if (!string.IsNullOrWhiteSpace(item.UninstallString)) item.Raw["manualUninstaller"] = item.UninstallString;
            items.Add(item);
        }
        return items;
    }

    public void RemoveManualScanEntry(string id)
    {
        _db.Execute("DELETE FROM manual_scan_entry WHERE id=@id", ("@id", id));
    }

    private static bool? TryBool(object? value)
    {
        if (value is null) return null;
        if (value is long l) return l != 0;
        if (value is int i) return i != 0;
        if (value is bool b) return b;
        return value.ToString() is "1" or "true" or "True";
    }

    public void HidePortableItem(string itemKey, string? name, string? installPath)
    {
        _db.Execute("""
            INSERT INTO hidden_portable_item(item_key,name,install_path,hidden_at) VALUES(@key,@name,@path,@now)
            ON CONFLICT(item_key) DO UPDATE SET name=excluded.name, install_path=excluded.install_path, hidden_at=excluded.hidden_at
            """, ("@key", itemKey), ("@name", name), ("@path", installPath), ("@now", IdGen.NowIso()));
    }

    public HashSet<string> GetHiddenPortableKeys()
    {
        return _db.Query("SELECT item_key FROM hidden_portable_item")
            .Select(r => r["item_key"]?.ToString() ?? "")
            .Where(k => k.Length > 0)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
    }

    public void Dispose() => _db.Dispose();
}
