namespace EnigmaVault.Core;

public sealed record FolderFileCandidate(string SafeRelativePath, string FilePath, int FileSize);

public delegate void ContainerProgressHandler(int current, int total, string path);

public static class FolderContainerScan
{
    public static (List<FolderFileCandidate> Candidates, int SkippedPaths) Collect(string rootDirectory)
    {
        var root = Path.GetFullPath(rootDirectory);
        var candidates = new List<FolderFileCandidate>();
        var skippedPaths = 0;

        foreach (var file in Directory.EnumerateFiles(root, "*", SearchOption.AllDirectories))
        {
            var attrs = File.GetAttributes(file);
            if (attrs.HasFlag(FileAttributes.ReparsePoint) || attrs.HasFlag(FileAttributes.Hidden))
                continue;

            var rel = Path.GetRelativePath(root, file).Replace('\\', '/');
            var safeRel = EnigmaContainerCodec.SanitizeRelativePath(rel);
            if (safeRel is null)
            {
                skippedPaths++;
                continue;
            }

            var info = new FileInfo(file);
            EnigmaValidation.ValidateStreamPayloadMetadata((int)info.Length, (int)info.Length);
            candidates.Add(new FolderFileCandidate(safeRel, file, (int)info.Length));
        }

        return (candidates, skippedPaths);
    }
}