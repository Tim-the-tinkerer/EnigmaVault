using System.IO;

namespace EnigmaVault;

internal static class ReadableFile
{
    public static bool CanRead(string path)
    {
        if (Directory.Exists(path))
            return true;

        try
        {
            using var stream = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            return stream.CanRead;
        }
        catch
        {
            return false;
        }
    }
}