using System.Runtime.InteropServices;
using System.Text;

namespace AdwareButcher.Core.Interop;

/// <summary>
/// Thin, dependency-free wrapper over the in-box Windows SQLite (winsqlite3.dll).
/// The wrapper is deliberately small: one connection, serialized access, UTF-8 text.
/// </summary>
public sealed class SqliteDatabase : IDisposable
{
    private IntPtr _db;
    private readonly object _gate = new();
    private bool _disposed;

    public string Path { get; }

    public SqliteDatabase(string path, bool readOnly = false, bool create = true)
    {
        Path = path;
        int flags = readOnly ? SqliteNative.SQLITE_OPEN_READONLY : SqliteNative.SQLITE_OPEN_READWRITE;
        if (!readOnly && create) flags |= SqliteNative.SQLITE_OPEN_CREATE;
        flags |= SqliteNative.SQLITE_OPEN_FULLMUTEX;

        byte[] name = Encoding.UTF8.GetBytes(path + "\0");
        int rc = SqliteNative.sqlite3_open_v2(name, out _db, flags, IntPtr.Zero);
        if (rc != SqliteNative.SQLITE_OK)
        {
            string message = _db != IntPtr.Zero
                ? Marshal.PtrToStringUTF8(SqliteNative.sqlite3_errmsg(_db)) ?? "unknown error"
                : "unable to allocate SQLite handle";
            if (_db != IntPtr.Zero)
            {
                SqliteNative.sqlite3_close_v2(_db);
                _db = IntPtr.Zero;
            }
            throw new SqliteException($"Cannot open database '{path}': {message}", rc);
        }

        SqliteNative.sqlite3_busy_timeout(_db, 5000);
    }

    public void ExecuteScript(string sql)
    {
        lock (_gate)
        {
            ThrowIfDisposed();
            byte[] bytes = Encoding.UTF8.GetBytes(sql + "\0");
            int rc = SqliteNative.sqlite3_exec(_db, bytes, IntPtr.Zero, IntPtr.Zero, out IntPtr errmsg);
            if (rc != SqliteNative.SQLITE_OK)
            {
                string message = errmsg != IntPtr.Zero ? Marshal.PtrToStringUTF8(errmsg) ?? "unknown error" : "unknown error";
                if (errmsg != IntPtr.Zero) SqliteNative.sqlite3_free(errmsg);
                throw new SqliteException($"SQL error: {message}", rc);
            }
        }
    }

    public void Execute(string sql, params (string Name, object? Value)[] args)
    {
        lock (_gate)
        {
            ThrowIfDisposed();
            IntPtr stmt = Prepare(sql);
            try
            {
                BindAll(stmt, args);
                int rc;
                while ((rc = SqliteNative.sqlite3_step(stmt)) == SqliteNative.SQLITE_ROW)
                {
                    // statements used with Execute may still return rows; ignore them
                }
                if (rc != SqliteNative.SQLITE_DONE)
                    throw Error(rc);
            }
            finally
            {
                SqliteNative.sqlite3_finalize(stmt);
            }
        }
    }

    public List<Dictionary<string, object?>> Query(string sql, params (string Name, object? Value)[] args)
    {
        lock (_gate)
        {
            ThrowIfDisposed();
            IntPtr stmt = Prepare(sql);
            try
            {
                BindAll(stmt, args);
                var rows = new List<Dictionary<string, object?>>();
                int rc;
                while ((rc = SqliteNative.sqlite3_step(stmt)) == SqliteNative.SQLITE_ROW)
                {
                    int count = SqliteNative.sqlite3_column_count(stmt);
                    var row = new Dictionary<string, object?>(count, StringComparer.OrdinalIgnoreCase);
                    for (int i = 0; i < count; i++)
                    {
                        string column = Marshal.PtrToStringUTF8(SqliteNative.sqlite3_column_name(stmt, i)) ?? $"col{i}";
                        row[column] = ReadValue(stmt, i);
                    }
                    rows.Add(row);
                }
                if (rc != SqliteNative.SQLITE_DONE) throw Error(rc);
                return rows;
            }
            finally
            {
                SqliteNative.sqlite3_finalize(stmt);
            }
        }
    }

    public T? Scalar<T>(string sql, params (string Name, object? Value)[] args)
    {
        var rows = Query(sql, args);
        if (rows.Count == 0 || rows[0].Count == 0) return default;
        object? value = rows[0].Values.First();
        if (value is null or DBNull) return default;
        if (value is T typed) return typed;
        try
        {
            return (T)Convert.ChangeType(value, typeof(T));
        }
        catch
        {
            return default;
        }
    }

    public long LastInsertRowId()
    {
        lock (_gate)
        {
            ThrowIfDisposed();
            return SqliteNative.sqlite3_last_insert_rowid(_db);
        }
    }

    public SqliteTransaction BeginTransaction()
    {
        Execute("BEGIN IMMEDIATE");
        return new SqliteTransaction(this);
    }

    private IntPtr Prepare(string sql)
    {
        byte[] bytes = Encoding.UTF8.GetBytes(sql + "\0");
        int rc = SqliteNative.sqlite3_prepare_v2(_db, bytes, bytes.Length, out IntPtr stmt, IntPtr.Zero);
        if (rc != SqliteNative.SQLITE_OK || stmt == IntPtr.Zero)
            throw Error(rc);
        return stmt;
    }

    private void BindAll(IntPtr stmt, (string Name, object? Value)[] args)
    {
        foreach (var (name, value) in args)
        {
            byte[] nameBytes = Encoding.UTF8.GetBytes(name + "\0");
            int index = SqliteNative.sqlite3_bind_parameter_index(stmt, nameBytes);
            if (index <= 0)
                throw new SqliteException($"SQL parameter not found: {name}", SqliteNative.SQLITE_ERROR);
            BindValue(stmt, index, value);
        }
    }

    private static void BindValue(IntPtr stmt, int index, object? value)
    {
        switch (value)
        {
            case null:
            case DBNull:
                SqliteNative.sqlite3_bind_null(stmt, index);
                break;
            case string s:
            {
                // SQLite stores UTF-8. Sanitize lone surrogates first so a malformed
                // registry/PE value never gets silently replaced inconsistently.
                byte[] bytes = Encoding.UTF8.GetBytes(AdwareButcher.Core.Util.TextNormalizer.SanitizeUtf16(s));
                SqliteNative.sqlite3_bind_text(stmt, index, bytes, bytes.Length, SqliteNative.SQLITE_TRANSIENT);
                break;
            }
            case bool b:
                SqliteNative.sqlite3_bind_int64(stmt, index, b ? 1 : 0);
                break;
            case byte bb:
                SqliteNative.sqlite3_bind_int64(stmt, index, bb);
                break;
            case short sh:
                SqliteNative.sqlite3_bind_int64(stmt, index, sh);
                break;
            case int i:
                SqliteNative.sqlite3_bind_int64(stmt, index, i);
                break;
            case long l:
                SqliteNative.sqlite3_bind_int64(stmt, index, l);
                break;
            case uint ui:
                SqliteNative.sqlite3_bind_int64(stmt, index, ui);
                break;
            case float f:
                SqliteNative.sqlite3_bind_double(stmt, index, f);
                break;
            case double d:
                SqliteNative.sqlite3_bind_double(stmt, index, d);
                break;
            case decimal m:
                SqliteNative.sqlite3_bind_double(stmt, index, (double)m);
                break;
            case DateTime dt:
            {
                byte[] bytes = Encoding.UTF8.GetBytes(dt.ToUniversalTime().ToString("O"));
                SqliteNative.sqlite3_bind_text(stmt, index, bytes, bytes.Length, SqliteNative.SQLITE_TRANSIENT);
                break;
            }
            case byte[] blob:
                SqliteNative.sqlite3_bind_blob(stmt, index, blob, blob.Length, SqliteNative.SQLITE_TRANSIENT);
                break;
            default:
            {
                byte[] bytes = Encoding.UTF8.GetBytes(value.ToString() ?? string.Empty);
                SqliteNative.sqlite3_bind_text(stmt, index, bytes, bytes.Length, SqliteNative.SQLITE_TRANSIENT);
                break;
            }
        }
    }

    private static object? ReadValue(IntPtr stmt, int index)
    {
        int type = SqliteNative.sqlite3_column_type(stmt, index);
        switch (type)
        {
            case SqliteNative.SQLITE_INTEGER:
                return SqliteNative.sqlite3_column_int64(stmt, index);
            case SqliteNative.SQLITE_FLOAT:
                return SqliteNative.sqlite3_column_double(stmt, index);
            case SqliteNative.SQLITE_TEXT:
            {
                IntPtr ptr = SqliteNative.sqlite3_column_text(stmt, index);
                int len = SqliteNative.sqlite3_column_bytes(stmt, index);
                return ptr == IntPtr.Zero ? string.Empty : Marshal.PtrToStringUTF8(ptr, len);
            }
            case SqliteNative.SQLITE_BLOB:
            {
                IntPtr ptr = SqliteNative.sqlite3_column_blob(stmt, index);
                int len = SqliteNative.sqlite3_column_bytes(stmt, index);
                if (ptr == IntPtr.Zero || len <= 0) return Array.Empty<byte>();
                var bytes = new byte[len];
                Marshal.Copy(ptr, bytes, 0, len);
                return bytes;
            }
            default:
                return null;
        }
    }

    private SqliteException Error(int rc)
    {
        string message = _db != IntPtr.Zero
            ? Marshal.PtrToStringUTF8(SqliteNative.sqlite3_errmsg(_db)) ?? "unknown error"
            : "unknown error";
        return new SqliteException(message, rc);
    }

    private void ThrowIfDisposed()
    {
        if (_disposed) throw new ObjectDisposedException(nameof(SqliteDatabase));
        if (_db == IntPtr.Zero) throw new ObjectDisposedException(nameof(SqliteDatabase));
    }

    public void Dispose()
    {
        lock (_gate)
        {
            if (_disposed) return;
            _disposed = true;
            if (_db != IntPtr.Zero)
            {
                SqliteNative.sqlite3_close_v2(_db);
                _db = IntPtr.Zero;
            }
        }
    }
}

public sealed class SqliteTransaction : IDisposable
{
    private readonly SqliteDatabase _db;
    private bool _finished;

    internal SqliteTransaction(SqliteDatabase db) => _db = db;

    public void Commit()
    {
        if (_finished) return;
        _db.Execute("COMMIT");
        _finished = true;
    }

    public void Rollback()
    {
        if (_finished) return;
        try { _db.Execute("ROLLBACK"); } catch { /* connection may be gone */ }
        _finished = true;
    }

    public void Dispose()
    {
        if (!_finished) Rollback();
    }
}

public sealed class SqliteException : Exception
{
    public int ResultCode { get; }

    public SqliteException(string message, int resultCode) : base(message) => ResultCode = resultCode;
}

internal static class SqliteNative
{
    private const string Dll = "winsqlite3.dll";

    public const int SQLITE_OK = 0;
    public const int SQLITE_ERROR = 1;
    public const int SQLITE_ROW = 100;
    public const int SQLITE_DONE = 101;

    public const int SQLITE_INTEGER = 1;
    public const int SQLITE_FLOAT = 2;
    public const int SQLITE_TEXT = 3;
    public const int SQLITE_BLOB = 4;
    public const int SQLITE_NULL = 5;

    public const int SQLITE_OPEN_READONLY = 0x00000001;
    public const int SQLITE_OPEN_READWRITE = 0x00000002;
    public const int SQLITE_OPEN_CREATE = 0x00000004;
    public const int SQLITE_OPEN_FULLMUTEX = 0x00010000;

    public static readonly IntPtr SQLITE_TRANSIENT = new(-1);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    public static extern int sqlite3_open_v2(byte[] filename, out IntPtr db, int flags, IntPtr vfs);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    public static extern int sqlite3_close_v2(IntPtr db);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    public static extern int sqlite3_exec(IntPtr db, byte[] sql, IntPtr callback, IntPtr arg, out IntPtr errmsg);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    public static extern void sqlite3_free(IntPtr ptr);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    public static extern int sqlite3_prepare_v2(IntPtr db, byte[] sql, int nBytes, out IntPtr stmt, IntPtr tail);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    public static extern int sqlite3_step(IntPtr stmt);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    public static extern int sqlite3_finalize(IntPtr stmt);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    public static extern int sqlite3_reset(IntPtr stmt);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    public static extern int sqlite3_clear_bindings(IntPtr stmt);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    public static extern int sqlite3_bind_parameter_index(IntPtr stmt, byte[] name);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    public static extern int sqlite3_bind_null(IntPtr stmt, int index);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    public static extern int sqlite3_bind_int64(IntPtr stmt, int index, long value);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    public static extern int sqlite3_bind_double(IntPtr stmt, int index, double value);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    public static extern int sqlite3_bind_text(IntPtr stmt, int index, byte[] value, int nBytes, IntPtr destructor);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    public static extern int sqlite3_bind_blob(IntPtr stmt, int index, byte[] value, int nBytes, IntPtr destructor);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    public static extern int sqlite3_column_count(IntPtr stmt);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    public static extern IntPtr sqlite3_column_name(IntPtr stmt, int index);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    public static extern int sqlite3_column_type(IntPtr stmt, int index);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    public static extern long sqlite3_column_int64(IntPtr stmt, int index);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    public static extern double sqlite3_column_double(IntPtr stmt, int index);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    public static extern IntPtr sqlite3_column_text(IntPtr stmt, int index);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    public static extern IntPtr sqlite3_column_blob(IntPtr stmt, int index);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    public static extern int sqlite3_column_bytes(IntPtr stmt, int index);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    public static extern IntPtr sqlite3_errmsg(IntPtr db);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    public static extern int sqlite3_busy_timeout(IntPtr db, int ms);

    [DllImport(Dll, CallingConvention = CallingConvention.Cdecl)]
    public static extern long sqlite3_last_insert_rowid(IntPtr db);
}
