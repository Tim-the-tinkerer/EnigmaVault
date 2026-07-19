namespace EnigmaVault.Core;

/// <summary>Atomic archive writes and bounded reads for large-folder workflows.</summary>
public static class ArchiveWriter
{
    public static void WriteAtomic(string destinationPath, byte[] data) =>
        AtomicFile.WriteAllBytes(destinationPath, data);

    public static byte[] ReadBounded(string path, int maxBytes = EnigmaValidation.MaxArchiveBytes)
    {
        var info = new FileInfo(path);
        if (info.Length > maxBytes)
        {
            throw info.Length > EnigmaValidation.MaxArchiveBytes
                ? new EnigmaFileCodecException("This archive exceeds the maximum supported size.")
                : new EnigmaFileCodecException("The encrypted payload exceeds the maximum supported size.");
        }
        return File.ReadAllBytes(path);
    }
}