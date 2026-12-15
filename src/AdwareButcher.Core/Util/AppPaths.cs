namespace AdwareButcher.Core.Util;

public static class AppPaths
{
    public const string ProductName = "AdwareButcher";

    private static string? _dataRootOverride =
        Environment.GetEnvironmentVariable("ADWAREBUTCHER_DATA_ROOT") is { Length: > 0 } value
            ? Path.GetFullPath(value)
            : null;

    /// <summary>
    /// Optional portable/test data root. When set, every writable path lives below it
    /// instead of ProgramData / LocalAppData / Documents.
    /// </summary>
    public static string? DataRootOverride => _dataRootOverride;

    /// <summary>
    /// Redirect all writable paths for the current process. The self-test uses this so it
    /// never touches the real %LocalAppData% / %ProgramData% tree.
    /// </summary>
    public static void OverrideDataRoot(string? path) =>
        _dataRootOverride = string.IsNullOrWhiteSpace(path) ? null : Path.GetFullPath(path);

    public static string LocalRoot
    {
        get
        {
            string dir = DataRootOverride is not null
                ? Path.Combine(DataRootOverride, "local")
                : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), ProductName);
            Directory.CreateDirectory(dir);
            return dir;
        }
    }

    public static string LocalDatabase => Path.Combine(LocalRoot, "local.db");

    public static string QuarantineRoot => Path.Combine(LocalRoot, "quarantine");

    public static string LogRoot => Path.Combine(LocalRoot, "logs");

    public static string CatalogRoot
    {
        get
        {
            string dir = DataRootOverride is not null
                ? Path.Combine(DataRootOverride, "catalog")
                : Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), ProductName, "catalog");
            Directory.CreateDirectory(dir);
            return dir;
        }
    }

    public static string CatalogDatabase => Path.Combine(CatalogRoot, "catalog.db");

    public static string CatalogManifest => Path.Combine(CatalogRoot, "manifest.json");

    public static string CatalogBackup => Path.Combine(CatalogRoot, "catalog.previous.db");

    /// <summary>
    /// Collector exports live next to the program (an "exports" folder beside the exe),
    /// not in the user's Documents folder. ADWAREBUTCHER_EXPORT_ROOT is a test-only override.
    /// </summary>
    public static string ExportRoot
    {
        get
        {
            string? overridePath = Environment.GetEnvironmentVariable("ADWAREBUTCHER_EXPORT_ROOT");
            string dir = string.IsNullOrWhiteSpace(overridePath)
                ? Path.Combine(AppContext.BaseDirectory, "exports")
                : Path.GetFullPath(overridePath);
            Directory.CreateDirectory(dir);
            return dir;
        }
    }

    public static string EnsureLogFile()
    {
        Directory.CreateDirectory(LogRoot);
        return Path.Combine(LogRoot, $"app-{DateTime.Now:yyyyMMdd}.log");
    }

    /// <summary>
    /// Error/diagnostic files live beside the program (in exports\errors) so the user
    /// can find and send them without digging into AppData; fall back to LocalAppData
    /// when the program directory is read-only.
    /// </summary>
    public static string ErrorRoot
    {
        get
        {
            try
            {
                string dir = Path.Combine(ExportRoot, "errors");
                Directory.CreateDirectory(dir);
                return dir;
            }
            catch
            {
                string dir = Path.Combine(LocalRoot, "errors");
                Directory.CreateDirectory(dir);
                return dir;
            }
        }
    }
}
