namespace AdwareButcher.Core.Util;

public static class IdGen
{
    public static string New(string prefix) => prefix + Guid.NewGuid().ToString("N")[..16];

    public static string NowIso() => DateTime.UtcNow.ToString("O");
}
