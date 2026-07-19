namespace EnigmaVault.Core;

/// <summary>
/// Phase 3 hybrid layout: <c>ENIGMAVAULT vN\n</c> + single-line JSON + <c>\n</c> + binary payloads.
/// Mirrors the Swift <c>EnigmaHybridArchive</c>.
/// </summary>
public static class EnigmaHybridArchive
{
    public sealed record Layout(int Version, byte[] Json, ulong BinaryOffset);

    public static int PeekVersion(string path)
    {
        using var stream = File.OpenRead(path);
        var line = ReadLine(stream)
            ?? throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");
        return ParseHeaderLine(line);
    }

    public static int PeekVersion(byte[] data) => ParseLayout(data).Version;

    public static Layout ParseLayout(string path)
    {
        using var stream = File.OpenRead(path);
        var headerLine = ReadLine(stream)
            ?? throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");
        var jsonLine = ReadLine(stream)
            ?? throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");

        var version = ParseHeaderLine(headerLine);
        var json = Encoding.UTF8.GetBytes(jsonLine);
        var offset = (ulong)stream.Position;
        return new Layout(version, json, offset);
    }

    public static Layout ParseLayout(byte[] data)
    {
        var bytes = data;
        if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
            bytes = bytes[3..];

        var text = Encoding.UTF8.GetString(bytes);
        var firstNewline = text.IndexOf('\n');
        if (firstNewline < 0)
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");

        var secondNewline = text.IndexOf('\n', firstNewline + 1);
        if (secondNewline < 0)
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");

        var headerPart = text[..firstNewline];
        var jsonPart = text[(firstNewline + 1)..secondNewline];
        var version = ParseHeaderLine(headerPart);
        var json = Encoding.UTF8.GetBytes(jsonPart);
        var consumed = Encoding.UTF8.GetByteCount(headerPart) + 1 + Encoding.UTF8.GetByteCount(jsonPart) + 1;
        if (consumed > bytes.Length)
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");

        return new Layout(version, json, (ulong)consumed);
    }

    public static byte[] ReadBinarySlice(string path, ulong baseOffset, int offset, int length)
    {
        if (offset < 0 || length < 0)
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");

        using var stream = File.OpenRead(path);
        stream.Seek((long)(baseOffset + (ulong)offset), SeekOrigin.Begin);
        var buffer = new byte[length];
        var read = stream.Read(buffer, 0, length);
        if (read != length)
            throw new EnigmaFileCodecException("The encrypted payload could not be decoded.");
        return buffer;
    }

    public static void CopyBinarySliceToFile(
        string path,
        ulong baseOffset,
        int offset,
        int length,
        string destination,
        ByteProgressHandler? onProgress = null,
        OperationCancellation? cancellation = null)
    {
        if (offset < 0 || length < 0)
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");

        var parent = Path.GetDirectoryName(destination);
        if (!string.IsNullOrEmpty(parent))
            Directory.CreateDirectory(parent);
        if (File.Exists(destination))
            File.Delete(destination);

        using var input = File.OpenRead(path);
        using var output = File.Create(destination);
        input.Seek((long)(baseOffset + (ulong)offset), SeekOrigin.Begin);

        var copied = 0L;
        var total = (long)length;
        var tracker = new ByteProgressTracker();
        var buffer = new byte[2_097_152];
        while (copied < total)
        {
            OperationCancel.Check(cancellation);
            var toRead = (int)Math.Min(buffer.Length, total - copied);
            var read = input.Read(buffer, 0, toRead);
            if (read <= 0)
                throw new EnigmaFileCodecException("The encrypted payload could not be decoded.");
            output.Write(buffer, 0, read);
            copied += read;
            ByteProgress.Report(copied, total, onProgress, tracker);
        }

        if (copied != total)
            throw new EnigmaFileCodecException("The encrypted payload could not be decoded.");
    }

    public static ulong ArchiveFileSize(string path)
    {
        var info = new FileInfo(path);
        if (!info.Exists)
            throw new EnigmaFileCodecException($"Cannot read file: {info.Name}");
        return (ulong)info.Length;
    }

    public static byte[] EncodeHeader(int version) =>
        Encoding.UTF8.GetBytes($"{EnigmaVaultFile.Magic} v{version}\n");

    public sealed class Writer : IDisposable
    {
        private readonly string _destination;
        private readonly string _tempPath;
        private readonly FileStream _binaryStream;
        private int _binaryLength;
        private bool _finished;

        public Writer(string destination)
        {
            _destination = destination;
            var parent = Path.GetDirectoryName(destination);
            if (!string.IsNullOrEmpty(parent))
                Directory.CreateDirectory(parent);

            _tempPath = Path.Combine(
                parent ?? Environment.CurrentDirectory,
                $".enigmavault-{Guid.NewGuid():N}.tmp");
            _binaryStream = new FileStream(_tempPath, FileMode.Create, FileAccess.Write, FileShare.None);
        }

        public (int Offset, int Length) AppendBinary(byte[] data)
        {
            var offset = _binaryLength;
            if (data.Length > 0)
            {
                _binaryStream.Write(data, 0, data.Length);
                _binaryLength += data.Length;
            }
            return (offset, data.Length);
        }

        public (int Offset, int Length) AppendBinaryFromFile(string path)
        {
            var offset = _binaryLength;
            var length = 0;
            using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            var buffer = new byte[2_097_152];
            int read;
            while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
            {
                _binaryStream.Write(buffer, 0, read);
                length += read;
            }
            _binaryLength += length;
            return (offset, length);
        }

        public void Finish(int version, byte[] json)
        {
            if (_finished)
                throw new InvalidOperationException("Writer already finished.");

            _binaryStream.Dispose();
            _finished = true;

            var parent = Path.GetDirectoryName(_destination) ?? Environment.CurrentDirectory;
            var assembled = Path.Combine(parent, $".enigmavault-{Guid.NewGuid():N}.assembled");
            try
            {
                using (var outStream = new FileStream(assembled, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    outStream.Write(EncodeHeader(version), 0, EncodeHeader(version).Length);
                    outStream.Write(json, 0, json.Length);
                    outStream.WriteByte((byte)'\n');

                    if (_binaryLength > 0)
                    {
                        using var input = new FileStream(_tempPath, FileMode.Open, FileAccess.Read, FileShare.Read);
                        var buffer = new byte[2_097_152];
                        int read;
                        while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
                            outStream.Write(buffer, 0, read);
                    }
                }

                File.Move(assembled, _destination, overwrite: true);
            }
            finally
            {
                if (File.Exists(assembled))
                {
                    try { File.Delete(assembled); } catch { /* best effort */ }
                }
                if (File.Exists(_tempPath))
                {
                    try { File.Delete(_tempPath); } catch { /* best effort */ }
                }
            }
        }

        public void Dispose()
        {
            if (!_finished)
                _binaryStream.Dispose();
        }
    }

    private static int ParseHeaderLine(string line)
    {
        var parts = line.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length != 2
            || parts[0] != EnigmaVaultFile.Magic
            || !parts[1].StartsWith('v')
            || !int.TryParse(parts[1][1..], out var version))
        {
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");
        }
        return version;
    }

    private static string? ReadLine(Stream stream)
    {
        var bytes = new List<byte>();
        while (true)
        {
            var b = stream.ReadByte();
            if (b < 0)
                return bytes.Count == 0 ? null : Encoding.UTF8.GetString([.. bytes]);
            if (b == '\n')
                return Encoding.UTF8.GetString([.. bytes]);
            bytes.Add((byte)b);
        }
    }
}