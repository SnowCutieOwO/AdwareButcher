using System.Text;

namespace AdwareButcher.Core.Scan;

/// <summary>
/// A PE overlay is the data appended after the last section. Installers and
/// self-extracting archives normally carry their payload there, while ordinary
/// portable applications usually do not. We only look at the first 64 KB of the
/// overlay so this stays cheap during a full-disk scan.
/// </summary>
public sealed record PeOverlayInfo(long OverlayOffset, long OverlaySize, string? ArchiveSignature)
{
    public bool HasEmbeddedArchive => ArchiveSignature is not null;
}

public static class PeOverlayReader
{
    private static readonly (byte[] Bytes, string Name)[] Signatures =
    {
        (new byte[] { 0x37, 0x7A, 0xBC, 0xAF, 0x27, 0x1C }, "7z"),
        (new byte[] { 0x52, 0x61, 0x72, 0x21, 0x1A, 0x07 }, "rar"),
        (new byte[] { 0x50, 0x4B, 0x03, 0x04 }, "zip"),
        (Encoding.ASCII.GetBytes("MSCF"), "cab"),
        (Encoding.ASCII.GetBytes("Inno Setup"), "inno"),
        (Encoding.ASCII.GetBytes("Nullsoft"), "nsis"),
        (Encoding.ASCII.GetBytes("InstallShield"), "installshield"),
        (Encoding.ASCII.GetBytes("7zS.sfx"), "7z-sfx"),
        (Encoding.ASCII.GetBytes("WinRAR SFX"), "rar-sfx"),
    };

    public static PeOverlayInfo? Inspect(string path)
    {
        try
        {
            using var stream = new FileStream(
                path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete,
                64 * 1024, FileOptions.RandomAccess);
            long length = stream.Length;
            if (length < 0x100) return null;

            using var reader = new BinaryReader(stream, Encoding.ASCII, leaveOpen: true);
            if (reader.ReadUInt16() != 0x5A4D) return null; // MZ

            stream.Position = 0x3C;
            int peOffset = reader.ReadInt32();
            if (peOffset < 0x40 || peOffset + 24L > length) return null;

            stream.Position = peOffset;
            if (reader.ReadUInt32() != 0x00004550) return null; // PE\0\0

            stream.Position = peOffset + 6;
            ushort sectionCount = reader.ReadUInt16();
            stream.Position = peOffset + 20;
            ushort optionalHeaderSize = reader.ReadUInt16();
            if (sectionCount == 0 || sectionCount > 96) return null;

            int optional = peOffset + 24;
            stream.Position = optional;
            ushort magic = reader.ReadUInt16();
            if (magic is not (0x10B or 0x20B)) return null;

            stream.Position = optional + 60;
            uint sizeOfHeaders = reader.ReadUInt32();
            long imageEnd = sizeOfHeaders;

            int sectionTable = optional + optionalHeaderSize;
            for (int i = 0; i < sectionCount; i++)
            {
                stream.Position = sectionTable + i * 40 + 16;
                uint rawSize = reader.ReadUInt32();
                uint rawPointer = reader.ReadUInt32();
                imageEnd = Math.Max(imageEnd, (long)rawPointer + rawSize);
            }

            if (imageEnd <= 0 || imageEnd >= length - 16) return null;

            long overlaySize = length - imageEnd;
            int toRead = (int)Math.Min(64 * 1024, overlaySize);
            stream.Position = imageEnd;
            byte[] buffer = reader.ReadBytes(toRead);
            string? signature = Detect(buffer);
            return new PeOverlayInfo(imageEnd, overlaySize, signature);
        }
        catch
        {
            return null;
        }
    }

    private static string? Detect(byte[] buffer)
    {
        foreach (var (bytes, name) in Signatures)
        {
            if (Contains(buffer, bytes)) return name;
        }
        return null;
    }

    private static bool Contains(byte[] haystack, byte[] needle)
    {
        if (needle.Length == 0 || haystack.Length < needle.Length) return false;
        for (int i = 0; i <= haystack.Length - needle.Length; i++)
        {
            bool match = true;
            for (int j = 0; j < needle.Length; j++)
            {
                if (haystack[i + j] != needle[j])
                {
                    match = false;
                    break;
                }
            }
            if (match) return true;
        }
        return false;
    }
}
