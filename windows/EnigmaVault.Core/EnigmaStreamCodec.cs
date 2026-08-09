using System.IO.Compression;
using System.Numerics;
using System.Runtime.InteropServices;

namespace EnigmaVault.Core;

/// <summary>
/// v3+ payload pipeline: optional zlib or vendored LZMA compression, then dense base-26 packing
/// (17 bytes -> 29 letters, ~1.706 letters/byte) so arbitrary bytes can ride
/// through the A–Z-only Enigma with minimal expansion.
///
/// Produces byte-identical letters to the Swift <c>EnigmaStreamCodec</c>.
/// zlib is RFC 1950 via <see cref="ZLibStream"/>; LZMA uses the vendored Igor Pavlov SDK.
/// </summary>
public static class EnigmaStreamCodec
{
    public readonly record struct StreamInfo(int OriginalBytes, int StoredBytes, PayloadCodec Codec)
    {
        public bool Compressed => Codec.IsCompressed();
    }

    private const int BlockBytes = 17;
    private const int BlockLetters = 29;

    /// <summary>Phase 2: payloads at or above this size use file/chunk streaming (zlib vs none only).</summary>
    public const int ChunkedPackThresholdBytes = 1_048_576;
    private const int IoChunkBytes = 2_097_152;

    public static bool ShouldPackInChunks(int byteCount) => byteCount >= ChunkedPackThresholdBytes;

    /// <summary>Phase 3: avoid building multi-hundred-megabyte letter strings in RAM.</summary>
    public static bool ShouldStreamLetterPipeline(int byteCount) =>
        byteCount > EnigmaValidation.MaxPayloadBytes;

    /// <summary>Compress (if it helps) and dense-encode <paramref name="data"/> to A–Z letters.</summary>
    public static (string Letters, StreamInfo Info) Pack(byte[] data, bool allowCompression = true)
    {
        var (wire, codec) = CompressWire(data, allowCompression);
        var info = new StreamInfo(data.Length, wire.Length, codec);
        return (DenseEncode(wire), info);
    }

    /// <summary>Reverse <see cref="Pack"/>: dense-decode then decompress per <paramref name="info"/>.</summary>
    public static byte[] Unpack(string letters, StreamInfo info)
    {
        ValidatePackMetadata(info.OriginalBytes, info.StoredBytes);
        var wire = DenseDecode(letters, info.StoredBytes)
            ?? throw new EnigmaFileCodecException("The encrypted payload could not be decoded.");

        return DecompressWire(wire, info);
    }

    private static void ValidatePackMetadata(int originalBytes, int storedBytes)
    {
        if (originalBytes > EnigmaValidation.MaxPayloadBytes
            || storedBytes > EnigmaValidation.MaxPayloadBytes)
            EnigmaValidation.ValidateStreamPayloadMetadata(originalBytes, storedBytes);
        else
            EnigmaValidation.ValidatePayloadMetadata(originalBytes, storedBytes);
    }

    /// <summary>Phase 2: compress and dense-encode from a file without holding the full plaintext in RAM.</summary>
    public static (string Letters, StreamInfo Info) PackFile(string path, bool allowCompression = true)
    {
        var originalBytes = checked((int)new FileInfo(path).Length);
        ValidatePackMetadata(originalBytes, originalBytes);

        if (originalBytes == 0)
            return ("", new StreamInfo(0, 0, PayloadCodec.None));

        if (!ShouldPackInChunks(originalBytes))
            return Pack(File.ReadAllBytes(path), allowCompression);

        var (wirePath, wireIsTemp, codec) = CompressWireFromFile(path, allowCompression);
        try
        {
            var storedBytes = checked((int)new FileInfo(wirePath).Length);
            var letters = DenseEncodeFromFile(wirePath, storedBytes);
            return (letters, new StreamInfo(originalBytes, storedBytes, codec));
        }
        finally
        {
            if (wireIsTemp)
                File.Delete(wirePath);
        }
    }

    /// <summary>Dense-encode a packed wire file to a letter file (UTF-8 A–Z) without a giant in-memory string.</summary>
    public static StreamInfo PackFileToLetterFile(
        string path,
        string lettersPath,
        bool allowCompression = true,
        ByteProgressHandler? onProgress = null,
        OperationCancellation? cancellation = null)
    {
        OperationCancel.Check(cancellation);
        var originalBytes = checked((int)new FileInfo(path).Length);
        ValidatePackMetadata(originalBytes, originalBytes);

        var parent = Path.GetDirectoryName(lettersPath);
        if (!string.IsNullOrEmpty(parent))
            Directory.CreateDirectory(parent);
        if (File.Exists(lettersPath))
            File.Delete(lettersPath);

        if (originalBytes == 0)
            return new StreamInfo(0, 0, PayloadCodec.None);

        if (!ShouldPackInChunks(originalBytes))
        {
            var packed = Pack(File.ReadAllBytes(path), allowCompression);
            File.WriteAllText(lettersPath, packed.Letters);
            return packed.Info;
        }

        string wirePath;
        var wireIsTemp = false;
        PayloadCodec codec;
        if (ShouldStreamLetterPipeline(originalBytes) || !allowCompression)
        {
            wirePath = path;
            codec = PayloadCodec.None;
        }
        else
        {
            (wirePath, wireIsTemp, codec) = CompressWireFromFile(path, allowCompression);
        }

        try
        {
            var storedBytes = checked((int)new FileInfo(wirePath).Length);
            using var output = new FileStream(lettersPath, FileMode.Create, FileAccess.Write, FileShare.None);
            DenseEncodeFromFile(wirePath, storedBytes, output, onProgress, cancellation);
            return new StreamInfo(originalBytes, storedBytes, codec);
        }
        finally
        {
            if (wireIsTemp)
                File.Delete(wirePath);
        }
    }

    /// <summary>Phase 2: reverse <see cref="Pack"/> directly to a file without holding the full payload in RAM.</summary>
    public static void UnpackToFile(string letters, StreamInfo info, string destinationPath)
    {
        ValidatePackMetadata(info.OriginalBytes, info.StoredBytes);

        var parent = Path.GetDirectoryName(destinationPath);
        if (!string.IsNullOrEmpty(parent))
            Directory.CreateDirectory(parent);
        if (File.Exists(destinationPath))
            File.Delete(destinationPath);

        switch (info.Codec)
        {
            case PayloadCodec.None:
                WriteRawWireToFile(letters, info.StoredBytes, destinationPath);
                break;
            case PayloadCodec.Zlib:
            {
                var zlibWire = DenseDecode(letters, info.StoredBytes)
                    ?? throw new EnigmaFileCodecException("The encrypted payload could not be decoded.");
                var inflated = RawInflate(zlibWire, info.OriginalBytes)
                    ?? throw new EnigmaFileCodecException("The encrypted payload could not be decoded.");
                File.WriteAllBytes(destinationPath, inflated);
                break;
            }
            case PayloadCodec.Lzma:
            {
                var lzmaWire = DenseDecode(letters, info.StoredBytes)
                    ?? throw new EnigmaFileCodecException("The encrypted payload could not be decoded.");
                var original = EnigmaLzma.Decompress(lzmaWire, info.OriginalBytes);
                File.WriteAllBytes(destinationPath, original);
                break;
            }
            default:
                throw new EnigmaFileCodecException("The encrypted payload could not be decoded.");
        }
    }

    private static (byte[] Wire, PayloadCodec Codec) CompressWire(byte[] data, bool allowCompression)
    {
        if (!allowCompression || data.Length == 0)
            return (data, PayloadCodec.None);

        var best = data;
        var codec = PayloadCodec.None;

        var deflated = RawDeflate(data);
        if (deflated.Length < best.Length)
        {
            best = deflated;
            codec = PayloadCodec.Zlib;
        }

        if (CompressionHeuristics.ShouldTryLzma(data))
        {
            var lzma = EnigmaLzma.Compress(data);
            if (lzma.Length < best.Length)
            {
                best = lzma;
                codec = PayloadCodec.Lzma;
            }
        }

        return (best, codec);
    }

    private static byte[] DecompressWire(byte[] wire, StreamInfo info)
    {
        switch (info.Codec)
        {
            case PayloadCodec.None:
                return wire;
            case PayloadCodec.Zlib:
                try
                {
                    return RawInflate(wire, info.OriginalBytes);
                }
                catch (InvalidDataException)
                {
                    throw new EnigmaFileCodecException("The encrypted payload could not be decoded.");
                }
            case PayloadCodec.Lzma:
                try
                {
                    return EnigmaLzma.Decompress(wire, info.OriginalBytes);
                }
                catch (InvalidDataException)
                {
                    throw new EnigmaFileCodecException("The encrypted payload could not be decoded.");
                }
            default:
                throw new EnigmaFileCodecException("The encrypted payload could not be decoded.");
        }
    }

    public static string DenseEncode(byte[] data)
    {
        if (data.Length == 0)
            return "";

        var blocks = (data.Length + BlockBytes - 1) / BlockBytes;
        var chars = new char[blocks * BlockLetters];

        var index = 0;
        var outPos = 0;
        while (index < data.Length)
        {
            var end = Math.Min(index + BlockBytes, data.Length);
            EncodeBlock(data.AsSpan(index, end - index), chars.AsSpan(outPos, BlockLetters));
            outPos += BlockLetters;
            index = end;
        }
        return new string(chars);
    }

    public static byte[]? DenseDecode(string letters, int storedLength)
    {
        if (storedLength < 0)
            return null;

        var compact = new string(letters.Where(c => c is >= 'A' and <= 'Z' || c is >= 'a' and <= 'z').ToArray())
            .ToUpperInvariant();

        var blocks = (storedLength + BlockBytes - 1) / BlockBytes;
        if (compact.Length != blocks * BlockLetters)
            return null;

        var output = new byte[storedLength];
        var written = 0;
        for (var block = 0; block < blocks; block++)
        {
            var span = compact.AsSpan(block * BlockLetters, BlockLetters);
            var buf = DecodeBlock(span);
            if (buf is null)
                return null;

            var take = Math.Min(BlockBytes, storedLength - written);
            Array.Copy(buf, BlockBytes - take, output, written, take);
            written += take;
        }
        return output;
    }

    private static void EncodeBlock(ReadOnlySpan<byte> block, Span<char> letters)
    {
        Span<byte> buf = stackalloc byte[BlockBytes];
        buf.Clear();
        block.CopyTo(buf[(BlockBytes - block.Length)..]);

        var value = new BigInteger(buf, isUnsigned: true, isBigEndian: true);
        for (var d = BlockLetters - 1; d >= 0; d--)
        {
            value = BigInteger.DivRem(value, 26, out var rem);
            letters[d] = (char)('A' + (int)rem);
        }
    }

    private static byte[]? DecodeBlock(ReadOnlySpan<char> letters)
    {
        if (letters.Length != BlockLetters)
            return null;

        BigInteger value = BigInteger.Zero;
        foreach (var ch in letters)
        {
            if (ch is < 'A' or > 'Z')
                return null;
            value = value * 26 + (ch - 'A');
        }

        var raw = value.ToByteArray(isUnsigned: true, isBigEndian: true);
        if (raw.Length > BlockBytes)
            return null;

        var buf = new byte[BlockBytes];
        Array.Copy(raw, 0, buf, BlockBytes - raw.Length, raw.Length);
        return buf;
    }

    private static byte[] RawDeflate(byte[] data)
    {
        using var output = new MemoryStream();
        using (var zlib = new ZLibStream(output, CompressionLevel.Optimal, leaveOpen: true))
        {
            zlib.Write(data, 0, data.Length);
        }
        return output.ToArray();
    }

    private static byte[] RawInflate(byte[] data, int expectedSize)
    {
        var maxSize = Math.Max((long)EnigmaValidation.MaxPayloadBytes, EnigmaValidation.MaxStreamPayloadBytes);
        if (expectedSize < 0 || expectedSize > maxSize)
            throw new InvalidDataException("Payload exceeds maximum supported size.");

        using var input = new MemoryStream(data);
        using var zlib = new ZLibStream(input, CompressionMode.Decompress);
        var output = new byte[expectedSize];
        var read = 0;
        while (read < expectedSize)
        {
            var n = zlib.Read(output, read, expectedSize - read);
            if (n == 0)
                throw new InvalidDataException("Compressed stream ended before expected size.");
            read += n;
        }
        if (zlib.ReadByte() != -1)
            throw new InvalidDataException("Compressed stream longer than expected size.");
        return output;
    }

    private static (string WirePath, bool IsTemp, PayloadCodec Codec) CompressWireFromFile(
        string path,
        bool allowCompression)
    {
        var originalBytes = new FileInfo(path).Length;
        if (!allowCompression)
            return (path, false, PayloadCodec.None);

        var tempPath = Path.Combine(Path.GetTempPath(), $"ev-wire-{Guid.NewGuid():N}");
        StreamZlibDeflate(path, tempPath);
        var deflatedBytes = new FileInfo(tempPath).Length;

        if (deflatedBytes < originalBytes)
            return (tempPath, true, PayloadCodec.Zlib);

        File.Delete(tempPath);
        return (path, false, PayloadCodec.None);
    }

    private static void StreamZlibDeflate(string sourcePath, string destinationPath)
    {
        using var input = File.OpenRead(sourcePath);
        using var output = File.Create(destinationPath);
        using var zlib = new ZLibStream(output, CompressionLevel.Optimal, leaveOpen: true);
        var buffer = new byte[IoChunkBytes];
        int read;
        while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
            zlib.Write(buffer, 0, read);
    }

    private static string DenseEncodeFromFile(string path, int storedBytes)
    {
        var chars = new List<char>((storedBytes / BlockBytes + 1) * BlockLetters);
        using var input = File.OpenRead(path);
        DenseEncodeWire(input, storedBytes, null, null, appendLetter: chars.Add);
        return new string(chars.ToArray());
    }

    private static void DenseEncodeFromFile(
        string path,
        int storedBytes,
        Stream output,
        ByteProgressHandler? onProgress = null,
        OperationCancellation? cancellation = null)
    {
        using var input = File.OpenRead(path);
        var writeBuf = new byte[65_536];
        var writeLen = 0;
        DenseEncodeWire(input, storedBytes, onProgress, cancellation, appendLetter: ch =>
        {
            writeBuf[writeLen++] = (byte)ch;
            if (writeLen >= writeBuf.Length)
            {
                output.Write(writeBuf, 0, writeLen);
                writeLen = 0;
            }
        });
        if (writeLen > 0)
            output.Write(writeBuf, 0, writeLen);
    }

    public static void UnpackFromLetterFile(
        string path,
        StreamInfo info,
        string destinationPath,
        ByteProgressHandler? onProgress = null,
        OperationCancellation? cancellation = null)
    {
        OperationCancel.Check(cancellation);
        ValidatePackMetadata(info.OriginalBytes, info.StoredBytes);

        var parent = Path.GetDirectoryName(destinationPath);
        if (!string.IsNullOrEmpty(parent))
            Directory.CreateDirectory(parent);
        if (File.Exists(destinationPath))
            File.Delete(destinationPath);

        switch (info.Codec)
        {
            case PayloadCodec.None:
                WriteRawWireFromLetterFile(path, info.StoredBytes, destinationPath, onProgress, cancellation);
                break;
            default:
                var letters = File.ReadAllText(path);
                UnpackToFile(letters, info, destinationPath);
                onProgress?.Invoke(info.OriginalBytes, info.OriginalBytes);
                break;
        }
    }

    private static void DenseEncodeWire(
        Stream input,
        int storedBytes,
        ByteProgressHandler? onProgress,
        OperationCancellation? cancellation,
        Action<char> appendLetter)
    {
        var remainder = new List<byte>();
        var buffer = new byte[IoChunkBytes];
        var processed = 0;
        var total = Math.Max(storedBytes, 1);
        var tracker = new ByteProgressTracker();

        while (true)
        {
            OperationCancel.Check(cancellation);
            var read = input.Read(buffer, 0, buffer.Length);
            if (read == 0 && remainder.Count == 0)
                break;

            if (read > 0)
                remainder.AddRange(buffer.AsSpan(0, read).ToArray());

            var fullBlockCount = remainder.Count / BlockBytes;
            var processBytes = fullBlockCount * BlockBytes;
            if (processBytes > 0)
            {
                for (var offset = 0; offset < processBytes; offset += BlockBytes)
                    AppendEncodedBlock(CollectionsMarshal.AsSpan(remainder).Slice(offset, BlockBytes), appendLetter);
                remainder.RemoveRange(0, processBytes);
                processed += processBytes;
                ByteProgress.Report(Math.Min(processed, total), total, onProgress, tracker);
            }

            if (read == 0)
            {
                if (remainder.Count > 0)
                {
                    AppendEncodedBlock(CollectionsMarshal.AsSpan(remainder), appendLetter);
                    processed += remainder.Count;
                    ByteProgress.Report(Math.Min(processed, total), total, onProgress, tracker);
                }
                break;
            }
        }
        ByteProgress.Report(total, total, onProgress, tracker);
    }

    private static void WriteRawWireFromLetterFile(
        string path,
        int storedBytes,
        string destinationPath,
        ByteProgressHandler? onProgress = null,
        OperationCancellation? cancellation = null)
    {
        var blocks = (storedBytes + BlockBytes - 1) / BlockBytes;
        using var input = File.OpenRead(path);
        using var output = File.Create(destinationPath);
        var letterBuf = new List<char>(BlockLetters * 64);
        var decodedBlocks = 0;
        var written = 0;
        var tracker = new ByteProgressTracker();
        var total = Math.Max(storedBytes, 1L);
        var buffer = new byte[IoChunkBytes];
        int read;
        while ((read = input.Read(buffer, 0, buffer.Length)) > 0 || letterBuf.Count >= BlockLetters)
        {
            OperationCancel.Check(cancellation);
            if (read > 0)
            {
                var text = Encoding.UTF8.GetString(buffer, 0, read);
                foreach (var ch in text)
                {
                    if (ch is >= 'A' and <= 'Z' or >= 'a' and <= 'z')
                        letterBuf.Add(char.ToUpperInvariant(ch));
                }
            }
            while (letterBuf.Count >= BlockLetters)
            {
                Span<char> slice = stackalloc char[BlockLetters];
                for (var i = 0; i < BlockLetters; i++)
                    slice[i] = letterBuf[i];
                letterBuf.RemoveRange(0, BlockLetters);
                var buf = DecodeBlock(slice)
                    ?? throw new EnigmaFileCodecException("The encrypted payload could not be decoded.");
                var take = Math.Min(BlockBytes, storedBytes - written);
                output.Write(buf, BlockBytes - take, take);
                written += take;
                decodedBlocks++;
                ByteProgress.Report(written, total, onProgress, tracker);
            }
            if (read == 0)
                break;
        }
        if (decodedBlocks != blocks)
            throw new EnigmaFileCodecException("The encrypted payload could not be decoded.");
    }

    private static void AppendEncodedBlock(ReadOnlySpan<byte> block, Action<char> appendLetter)
    {
        Span<char> letters = stackalloc char[BlockLetters];
        EncodeBlock(block, letters);
        foreach (var ch in letters)
            appendLetter(ch);
    }

    private static void WriteRawWireToFile(string letters, int storedBytes, string destinationPath)
    {
        var compact = new string(letters.Where(c => c is >= 'A' and <= 'Z' || c is >= 'a' and <= 'z')
            .Select(char.ToUpperInvariant).ToArray());
        var blocks = (storedBytes + BlockBytes - 1) / BlockBytes;
        if (compact.Length != blocks * BlockLetters)
            throw new EnigmaFileCodecException("The encrypted payload could not be decoded.");

        using var output = File.Create(destinationPath);
        var written = 0;
        for (var block = 0; block < blocks; block++)
        {
            var span = compact.AsSpan(block * BlockLetters, BlockLetters);
            var buf = DecodeBlock(span)
                ?? throw new EnigmaFileCodecException("The encrypted payload could not be decoded.");
            var take = Math.Min(BlockBytes, storedBytes - written);
            output.Write(buf, BlockBytes - take, take);
            written += take;
        }
    }

    private const int BlockSymbols36 = 27;

    public static (string Symbols, StreamInfo Info) PackAlpha36(byte[] data, bool allowCompression = true)
    {
        var (wire, codec) = CompressWire(data, allowCompression);
        var info = new StreamInfo(data.Length, wire.Length, codec);
        return (Dense36Encode(wire), info);
    }

    public static byte[] UnpackAlpha36(string symbols, StreamInfo info)
    {
        ValidatePackMetadata(info.OriginalBytes, info.StoredBytes);
        var wire = Dense36Decode(symbols, info.StoredBytes)
            ?? throw new EnigmaFileCodecException("The encrypted payload could not be decoded.");
        return DecompressWire(wire, info);
    }

    public static (string Symbols, StreamInfo Info) PackAlpha36File(string path, bool allowCompression = true)
    {
        var originalBytes = checked((int)new FileInfo(path).Length);
        ValidatePackMetadata(originalBytes, originalBytes);

        if (originalBytes == 0)
            return ("", new StreamInfo(0, 0, PayloadCodec.None));

        if (!ShouldPackInChunks(originalBytes))
            return PackAlpha36(File.ReadAllBytes(path), allowCompression);

        var (wirePath, wireIsTemp, codec) = CompressWireFromFile(path, allowCompression);
        try
        {
            var storedBytes = checked((int)new FileInfo(wirePath).Length);
            var symbols = Dense36EncodeFromFile(wirePath, storedBytes);
            return (symbols, new StreamInfo(originalBytes, storedBytes, codec));
        }
        finally
        {
            if (wireIsTemp)
                File.Delete(wirePath);
        }
    }

    public static string Dense36Encode(byte[] data)
    {
        if (data.Length == 0)
            return "";

        var blocks = (data.Length + BlockBytes - 1) / BlockBytes;
        var chars = new char[blocks * BlockSymbols36];

        var index = 0;
        var outPos = 0;
        while (index < data.Length)
        {
            var end = Math.Min(index + BlockBytes, data.Length);
            EncodeBlock36(data.AsSpan(index, end - index), chars.AsSpan(outPos, BlockSymbols36));
            outPos += BlockSymbols36;
            index = end;
        }
        return new string(chars);
    }

    public static byte[]? Dense36Decode(string symbols, int storedLength)
    {
        if (storedLength < 0)
            return null;

        var compact = Alpha36Letters.FilteredSymbols(symbols);
        var blocks = (storedLength + BlockBytes - 1) / BlockBytes;
        if (compact.Length != blocks * BlockSymbols36)
            return null;

        var output = new byte[storedLength];
        var written = 0;
        for (var block = 0; block < blocks; block++)
        {
            var span = compact.AsSpan(block * BlockSymbols36, BlockSymbols36);
            var buf = DecodeBlock36(span);
            if (buf is null)
                return null;

            var take = Math.Min(BlockBytes, storedLength - written);
            Array.Copy(buf, BlockBytes - take, output, written, take);
            written += take;
        }
        return output;
    }

    private static void EncodeBlock36(ReadOnlySpan<byte> block, Span<char> symbols)
    {
        Span<byte> buf = stackalloc byte[BlockBytes];
        buf.Clear();
        block.CopyTo(buf[(BlockBytes - block.Length)..]);

        var value = new BigInteger(buf, isUnsigned: true, isBigEndian: true);
        for (var d = BlockSymbols36 - 1; d >= 0; d--)
        {
            value = BigInteger.DivRem(value, 36, out var rem);
            symbols[d] = Alpha36Letters.IndexToChar((int)rem);
        }
    }

    private static byte[]? DecodeBlock36(ReadOnlySpan<char> symbols)
    {
        if (symbols.Length != BlockSymbols36)
            return null;

        BigInteger value = BigInteger.Zero;
        foreach (var ch in symbols)
        {
            if (Alpha36Letters.CharToIndex(ch) is not int digit)
                return null;
            value = value * 36 + digit;
        }

        var raw = value.ToByteArray(isUnsigned: true, isBigEndian: true);
        if (raw.Length > BlockBytes)
            return null;

        var buf = new byte[BlockBytes];
        Array.Copy(raw, 0, buf, BlockBytes - raw.Length, raw.Length);
        return buf;
    }

    /// <summary>Dense-encode a packed wire file to a symbol file (UTF-8 0-9A-Z) without a giant in-memory string.</summary>
    public static StreamInfo PackAlpha36FileToSymbolFile(
        string path,
        string symbolsPath,
        bool allowCompression = true,
        ByteProgressHandler? onProgress = null,
        OperationCancellation? cancellation = null)
    {
        OperationCancel.Check(cancellation);
        var originalBytes = checked((int)new FileInfo(path).Length);
        ValidatePackMetadata(originalBytes, originalBytes);

        var parent = Path.GetDirectoryName(symbolsPath);
        if (!string.IsNullOrEmpty(parent))
            Directory.CreateDirectory(parent);
        if (File.Exists(symbolsPath))
            File.Delete(symbolsPath);

        if (originalBytes == 0)
            return new StreamInfo(0, 0, PayloadCodec.None);

        if (!ShouldPackInChunks(originalBytes))
        {
            var packed = PackAlpha36(File.ReadAllBytes(path), allowCompression);
            File.WriteAllText(symbolsPath, packed.Symbols);
            return packed.Info;
        }

        string wirePath;
        var wireIsTemp = false;
        PayloadCodec codec;
        if (ShouldStreamLetterPipeline(originalBytes) || !allowCompression)
        {
            wirePath = path;
            codec = PayloadCodec.None;
        }
        else
        {
            (wirePath, wireIsTemp, codec) = CompressWireFromFile(path, allowCompression);
        }

        try
        {
            var storedBytes = checked((int)new FileInfo(wirePath).Length);
            using var output = new FileStream(symbolsPath, FileMode.Create, FileAccess.Write, FileShare.None);
            Dense36EncodeFromFile(wirePath, storedBytes, output, onProgress, cancellation);
            return new StreamInfo(originalBytes, storedBytes, codec);
        }
        finally
        {
            if (wireIsTemp)
                File.Delete(wirePath);
        }
    }

    /// <summary>Reverse <see cref="PackAlpha36"/> from a symbol file on disk (streaming).</summary>
    public static void UnpackFromSymbolFile(
        string path,
        StreamInfo info,
        string destinationPath,
        ByteProgressHandler? onProgress = null,
        OperationCancellation? cancellation = null)
    {
        OperationCancel.Check(cancellation);
        ValidatePackMetadata(info.OriginalBytes, info.StoredBytes);

        var parent = Path.GetDirectoryName(destinationPath);
        if (!string.IsNullOrEmpty(parent))
            Directory.CreateDirectory(parent);
        if (File.Exists(destinationPath))
            File.Delete(destinationPath);

        switch (info.Codec)
        {
            case PayloadCodec.None:
                WriteRawWireFromSymbolFile(path, info.StoredBytes, destinationPath, onProgress, cancellation);
                break;
            default:
                var symbols = File.ReadAllText(path);
                UnpackAlpha36ToFile(symbols, info, destinationPath);
                onProgress?.Invoke(info.OriginalBytes, info.OriginalBytes);
                break;
        }
    }

    private static string Dense36EncodeFromFile(string path, int storedBytes)
    {
        var chars = new List<char>((storedBytes / BlockBytes + 1) * BlockSymbols36);
        using var input = File.OpenRead(path);
        Dense36EncodeWire(input, storedBytes, null, null, chars.Add);
        return new string(chars.ToArray());
    }

    private static void Dense36EncodeFromFile(
        string path,
        int storedBytes,
        Stream output,
        ByteProgressHandler? onProgress = null,
        OperationCancellation? cancellation = null)
    {
        using var input = File.OpenRead(path);
        var writeBuf = new byte[65_536];
        var writeLen = 0;
        Dense36EncodeWire(input, storedBytes, onProgress, cancellation, symbol =>
        {
            writeBuf[writeLen++] = (byte)symbol;
            if (writeLen >= writeBuf.Length)
            {
                output.Write(writeBuf, 0, writeLen);
                writeLen = 0;
            }
        });
        if (writeLen > 0)
            output.Write(writeBuf, 0, writeLen);
    }

    private static void Dense36EncodeWire(
        Stream input,
        int storedBytes,
        ByteProgressHandler? onProgress,
        OperationCancellation? cancellation,
        Action<char> appendSymbol)
    {
        var remainder = new List<byte>();
        var buffer = new byte[IoChunkBytes];
        var processed = 0;
        var total = Math.Max(storedBytes, 1);
        var tracker = new ByteProgressTracker();

        while (true)
        {
            OperationCancel.Check(cancellation);
            var read = input.Read(buffer, 0, buffer.Length);
            if (read == 0 && remainder.Count == 0)
                break;

            if (read > 0)
                remainder.AddRange(buffer.AsSpan(0, read).ToArray());

            var fullBlockCount = remainder.Count / BlockBytes;
            var processBytes = fullBlockCount * BlockBytes;
            if (processBytes > 0)
            {
                for (var offset = 0; offset < processBytes; offset += BlockBytes)
                {
                    Span<char> symbols = stackalloc char[BlockSymbols36];
                    EncodeBlock36(CollectionsMarshal.AsSpan(remainder).Slice(offset, BlockBytes), symbols);
                    foreach (var ch in symbols)
                        appendSymbol(ch);
                }
                remainder.RemoveRange(0, processBytes);
                processed += processBytes;
                ByteProgress.Report(Math.Min(processed, total), total, onProgress, tracker);
            }

            if (read == 0)
            {
                if (remainder.Count > 0)
                {
                    Span<char> symbols = stackalloc char[BlockSymbols36];
                    EncodeBlock36(CollectionsMarshal.AsSpan(remainder), symbols);
                    foreach (var ch in symbols)
                        appendSymbol(ch);
                    processed += remainder.Count;
                    ByteProgress.Report(Math.Min(processed, total), total, onProgress, tracker);
                }
                break;
            }
        }
        ByteProgress.Report(total, total, onProgress, tracker);
    }

    private static void UnpackAlpha36ToFile(string symbols, StreamInfo info, string destinationPath)
    {
        var wire = Dense36Decode(symbols, info.StoredBytes)
            ?? throw new EnigmaFileCodecException("The encrypted payload could not be decoded.");
        File.WriteAllBytes(destinationPath, DecompressWire(wire, info));
    }

    private static void WriteRawWireFromSymbolFile(
        string path,
        int storedBytes,
        string destinationPath,
        ByteProgressHandler? onProgress = null,
        OperationCancellation? cancellation = null)
    {
        var blocks = (storedBytes + BlockBytes - 1) / BlockBytes;
        using var input = File.OpenRead(path);
        using var output = File.Create(destinationPath);
        var symbolBuf = new List<char>(BlockSymbols36 * 64);
        var decodedBlocks = 0;
        var written = 0;
        var tracker = new ByteProgressTracker();
        var total = Math.Max(storedBytes, 1L);
        var buffer = new byte[IoChunkBytes];
        int read;
        while ((read = input.Read(buffer, 0, buffer.Length)) > 0 || symbolBuf.Count >= BlockSymbols36)
        {
            OperationCancel.Check(cancellation);
            if (read > 0)
            {
                var text = Encoding.UTF8.GetString(buffer, 0, read);
                foreach (var ch in text)
                {
                    if (Alpha36Letters.IsValidSymbol(ch))
                        symbolBuf.Add(char.ToUpperInvariant(ch));
                }
            }
            while (symbolBuf.Count >= BlockSymbols36)
            {
                Span<char> slice = stackalloc char[BlockSymbols36];
                for (var i = 0; i < BlockSymbols36; i++)
                    slice[i] = symbolBuf[i];
                symbolBuf.RemoveRange(0, BlockSymbols36);
                var buf = DecodeBlock36(slice)
                    ?? throw new EnigmaFileCodecException("The encrypted payload could not be decoded.");
                var take = Math.Min(BlockBytes, storedBytes - written);
                output.Write(buf, BlockBytes - take, take);
                written += take;
                decodedBlocks++;
                ByteProgress.Report(written, total, onProgress, tracker);
            }
            if (read == 0)
                break;
        }
        if (decodedBlocks != blocks)
            throw new EnigmaFileCodecException("The encrypted payload could not be decoded.");
    }

    private const int BlockSymbols94 = Ascii94Letters.DenseBlockSymbols;
    private const int Radix94 = Ascii94Letters.AlphabetSize;

    public static (string Symbols, StreamInfo Info) PackAscii94(byte[] data, bool allowCompression = true)
    {
        var (wire, codec) = CompressWire(data, allowCompression);
        var info = new StreamInfo(data.Length, wire.Length, codec);
        return (Dense94Encode(wire), info);
    }

    public static byte[] UnpackAscii94(string symbols, StreamInfo info)
    {
        ValidatePackMetadata(info.OriginalBytes, info.StoredBytes);
        var wire = Dense94Decode(symbols, info.StoredBytes)
            ?? throw new EnigmaFileCodecException("The encrypted payload could not be decoded.");
        return DecompressWire(wire, info);
    }

    public static (string Symbols, StreamInfo Info) PackAscii94File(string path, bool allowCompression = true)
    {
        var originalBytes = checked((int)new FileInfo(path).Length);
        ValidatePackMetadata(originalBytes, originalBytes);

        if (originalBytes == 0)
            return ("", new StreamInfo(0, 0, PayloadCodec.None));

        if (!ShouldPackInChunks(originalBytes))
            return PackAscii94(File.ReadAllBytes(path), allowCompression);

        var (wirePath, wireIsTemp, codec) = CompressWireFromFile(path, allowCompression);
        try
        {
            var storedBytes = checked((int)new FileInfo(wirePath).Length);
            var symbols = Dense94EncodeFromFile(wirePath, storedBytes);
            return (symbols, new StreamInfo(originalBytes, storedBytes, codec));
        }
        finally
        {
            if (wireIsTemp)
                File.Delete(wirePath);
        }
    }

    public static StreamInfo PackAscii94FileToSymbolFile(
        string path,
        string symbolsPath,
        bool allowCompression = true,
        ByteProgressHandler? onProgress = null,
        OperationCancellation? cancellation = null)
    {
        OperationCancel.Check(cancellation);
        var originalBytes = checked((int)new FileInfo(path).Length);
        ValidatePackMetadata(originalBytes, originalBytes);

        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(symbolsPath))!);
        if (File.Exists(symbolsPath))
            File.Delete(symbolsPath);

        if (originalBytes == 0)
        {
            File.WriteAllText(symbolsPath, "");
            return new StreamInfo(0, 0, PayloadCodec.None);
        }

        if (!ShouldPackInChunks(originalBytes))
        {
            var packed = PackAscii94(File.ReadAllBytes(path), allowCompression);
            File.WriteAllText(symbolsPath, packed.Symbols);
            return packed.Info;
        }

        string wirePath;
        bool wireIsTemp;
        PayloadCodec codec;
        if (ShouldStreamLetterPipeline(originalBytes) || !allowCompression)
        {
            wirePath = path;
            wireIsTemp = false;
            codec = PayloadCodec.None;
        }
        else
        {
            (wirePath, wireIsTemp, codec) = CompressWireFromFile(path, allowCompression);
        }

        try
        {
            var storedBytes = checked((int)new FileInfo(wirePath).Length);
            using var output = File.Create(symbolsPath);
            Dense94EncodeFromFile(wirePath, storedBytes, output, onProgress, cancellation);
            return new StreamInfo(originalBytes, storedBytes, codec);
        }
        finally
        {
            if (wireIsTemp)
                File.Delete(wirePath);
        }
    }

    public static void UnpackAscii94FromSymbolFile(
        string path,
        StreamInfo info,
        string destinationPath,
        ByteProgressHandler? onProgress = null,
        OperationCancellation? cancellation = null)
    {
        OperationCancel.Check(cancellation);
        ValidatePackMetadata(info.OriginalBytes, info.StoredBytes);

        Directory.CreateDirectory(Path.GetDirectoryName(Path.GetFullPath(destinationPath))!);
        if (File.Exists(destinationPath))
            File.Delete(destinationPath);

        switch (info.Codec)
        {
            case PayloadCodec.None:
                WriteRawWireFromAscii94SymbolFile(path, info.StoredBytes, destinationPath, onProgress, cancellation);
                break;
            case PayloadCodec.Zlib:
            case PayloadCodec.Lzma:
                var symbols = File.ReadAllText(path);
                UnpackAscii94ToFile(symbols, info, destinationPath);
                onProgress?.Invoke(info.OriginalBytes, info.OriginalBytes);
                break;
        }
    }

    public static string Dense94Encode(byte[] data)
    {
        var chars = new List<char>((data.Length / BlockBytes + 1) * BlockSymbols94);
        for (var index = 0; index < data.Length; index += BlockBytes)
        {
            var count = Math.Min(BlockBytes, data.Length - index);
            var digits = EncodeBlock94(data.AsSpan(index, count));
            foreach (var digit in digits)
                chars.Add(Ascii94Letters.IndexToChar(digit));
        }
        return new string(chars.ToArray());
    }

    public static byte[]? Dense94Decode(string symbols, int storedLength)
    {
        var compact = Ascii94Letters.FilteredSymbols(symbols);
        if (storedLength < 0)
            return null;
        var blocks = (storedLength + BlockBytes - 1) / BlockBytes;
        if (compact.Length != blocks * BlockSymbols94)
            return null;

        var output = new byte[storedLength];
        var written = 0;
        for (var block = 0; block < blocks; block++)
        {
            var span = compact.AsSpan(block * BlockSymbols94, BlockSymbols94);
            var buf = DecodeBlock94(span);
            if (buf is null)
                return null;
            var take = Math.Min(BlockBytes, storedLength - written);
            Buffer.BlockCopy(buf, BlockBytes - take, output, written, take);
            written += take;
        }
        return output;
    }

    private static byte[] EncodeBlock94(ReadOnlySpan<byte> block)
    {
        var buf = new byte[BlockBytes];
        var start = BlockBytes - block.Length;
        for (var i = 0; i < block.Length; i++)
            buf[start + i] = block[i];

        var digits = new byte[BlockSymbols94];
        for (var d = BlockSymbols94 - 1; d >= 0; d--)
        {
            var rem = 0;
            for (var i = 0; i < BlockBytes; i++)
            {
                var cur = rem * 256 + buf[i];
                buf[i] = (byte)(cur / Radix94);
                rem = cur % Radix94;
            }
            digits[d] = (byte)rem;
        }
        return digits;
    }

    private static byte[]? DecodeBlock94(ReadOnlySpan<char> symbols)
    {
        if (symbols.Length != BlockSymbols94)
            return null;
        var buf = new byte[BlockBytes];
        foreach (var ch in symbols)
        {
            if (Ascii94Letters.CharToIndex(ch) is not int value)
                return null;
            var carry = value;
            for (var i = BlockBytes - 1; i >= 0; i--)
            {
                var cur = buf[i] * Radix94 + carry;
                buf[i] = (byte)(cur & 0xFF);
                carry = cur >> 8;
            }
            if (carry != 0)
                return null;
        }
        return buf;
    }

    private static string Dense94EncodeFromFile(string path, int storedBytes)
    {
        using var input = File.OpenRead(path);
        var chars = new List<char>((storedBytes / BlockBytes + 1) * BlockSymbols94);
        Dense94EncodeWire(input, storedBytes, null, null, ch => chars.Add(ch));
        return new string(chars.ToArray());
    }

    private static void Dense94EncodeFromFile(
        string path,
        int storedBytes,
        Stream output,
        ByteProgressHandler? onProgress,
        OperationCancellation? cancellation)
    {
        using var input = File.OpenRead(path);
        var writeBuf = new byte[65_536];
        var writeLen = 0;
        Dense94EncodeWire(input, storedBytes, onProgress, cancellation, symbol =>
        {
            writeBuf[writeLen++] = (byte)symbol;
            if (writeLen >= writeBuf.Length)
            {
                output.Write(writeBuf, 0, writeLen);
                writeLen = 0;
            }
        });
        if (writeLen > 0)
            output.Write(writeBuf, 0, writeLen);
    }

    private static void UnpackAscii94ToFile(string symbols, StreamInfo info, string destinationPath)
    {
        var wire = Dense94Decode(symbols, info.StoredBytes)
            ?? throw new EnigmaFileCodecException("The encrypted payload could not be decoded.");
        File.WriteAllBytes(destinationPath, DecompressWire(wire, info));
    }

    private static void WriteRawWireFromAscii94SymbolFile(
        string path,
        int storedBytes,
        string destinationPath,
        ByteProgressHandler? onProgress = null,
        OperationCancellation? cancellation = null)
    {
        var blocks = (storedBytes + BlockBytes - 1) / BlockBytes;
        using var input = File.OpenRead(path);
        using var output = File.Create(destinationPath);
        var symbolBuf = new List<char>(BlockSymbols94 * 64);
        var decodedBlocks = 0;
        var written = 0;
        var tracker = new ByteProgressTracker();
        var total = Math.Max(storedBytes, 1L);
        var buffer = new byte[IoChunkBytes];
        int read;
        while ((read = input.Read(buffer, 0, buffer.Length)) > 0 || symbolBuf.Count >= BlockSymbols94)
        {
            OperationCancel.Check(cancellation);
            if (read > 0)
            {
                var text = Encoding.UTF8.GetString(buffer, 0, read);
                foreach (var ch in text)
                {
                    if (Ascii94Letters.IsValidSymbol(ch))
                        symbolBuf.Add(ch);
                }
            }
            while (symbolBuf.Count >= BlockSymbols94)
            {
                Span<char> slice = stackalloc char[BlockSymbols94];
                for (var i = 0; i < BlockSymbols94; i++)
                    slice[i] = symbolBuf[i];
                symbolBuf.RemoveRange(0, BlockSymbols94);
                var buf = DecodeBlock94(slice)
                    ?? throw new EnigmaFileCodecException("The encrypted payload could not be decoded.");
                var take = Math.Min(BlockBytes, storedBytes - written);
                output.Write(buf, BlockBytes - take, take);
                written += take;
                decodedBlocks++;
                ByteProgress.Report(written, total, onProgress, tracker);
            }
            if (read == 0)
                break;
        }
        if (decodedBlocks != blocks)
            throw new EnigmaFileCodecException("The encrypted payload could not be decoded.");
    }

    private static void Dense94EncodeWire(
        Stream input,
        int storedBytes,
        ByteProgressHandler? onProgress,
        OperationCancellation? cancellation,
        Action<char> appendSymbol)
    {
        var remainder = Array.Empty<byte>();
        var processed = 0;
        var total = Math.Max(storedBytes, 1);
        var tracker = new ByteProgressTracker();
        var buffer = new byte[IoChunkBytes];
        int read;
        while (true)
        {
            OperationCancel.Check(cancellation);
            read = input.Read(buffer, 0, buffer.Length);
            if (read == 0)
            {
                if (remainder.Length == 0)
                    break;
                var digits = EncodeBlock94(remainder);
                foreach (var digit in digits)
                    appendSymbol(Ascii94Letters.IndexToChar(digit));
                processed += remainder.Length;
                ByteProgress.Report(Math.Min(processed, total), total, onProgress, tracker);
                break;
            }

            var combined = new byte[remainder.Length + read];
            Buffer.BlockCopy(remainder, 0, combined, 0, remainder.Length);
            Buffer.BlockCopy(buffer, 0, combined, remainder.Length, read);
            remainder = Array.Empty<byte>();

            var fullBlockCount = combined.Length / BlockBytes;
            var processBytes = fullBlockCount * BlockBytes;
            if (processBytes > 0)
            {
                for (var offset = 0; offset < processBytes; offset += BlockBytes)
                {
                    var digits = EncodeBlock94(combined.AsSpan(offset, BlockBytes));
                    foreach (var digit in digits)
                        appendSymbol(Ascii94Letters.IndexToChar(digit));
                }
                processed += processBytes;
                ByteProgress.Report(Math.Min(processed, total), total, onProgress, tracker);
                if (combined.Length > processBytes)
                {
                    remainder = new byte[combined.Length - processBytes];
                    Buffer.BlockCopy(combined, processBytes, remainder, 0, remainder.Length);
                }
            }
            else
            {
                remainder = combined;
            }
        }
        ByteProgress.Report(total, total, onProgress, tracker);
    }

}
