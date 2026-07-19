using System.Text.Json;

namespace EnigmaVault.Core;

/// <summary>
/// v8/v15 hybrid secure streaming container. JSON metadata + binary AES-GCM payload region.
/// Produces files interchangeable with the Swift <c>EnigmaSecureStreamContainerCodec</c>.
/// </summary>
public static class EnigmaSecureStreamContainerCodec
{
    public static string SuggestedContainerFilename() =>
        $"{RandomBasename()}.{EnigmaVaultFile.FileExtension}";

    public static void CreateContainer(
        string directory,
        string password,
        string destination,
        int iterations = EnigmaCrypto.DefaultIterations,
        ContainerProgressHandler? onProgress = null,
        EnigmaCipherSuite cipherSuite = EnigmaCipherSuite.Classic)
    {
        if (string.IsNullOrEmpty(password))
            throw new EnigmaCryptoException("A password is required.");

        var archiveVersion = ResolvedSecureVersion(cipherSuite);
        var root = Path.GetFullPath(directory);
        var (candidates, skippedPaths) = FolderContainerScan.Collect(directory);

        if (skippedPaths > 0)
            throw new EnigmaFileCodecException($"Cannot encrypt {skippedPaths} file(s) with unsupported paths.");
        if (candidates.Count == 0)
            throw new EnigmaFileCodecException("The folder contains no encryptable files.");

        EnigmaValidation.ValidateContainerEntryCount(candidates.Count);

        var seenPaths = new HashSet<string>();
        foreach (var candidate in candidates)
        {
            if (!seenPaths.Add(candidate.SafeRelativePath))
                throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
        }

        var salt = EnigmaCrypto.RandomSalt();
        var secrets = EnigmaCrypto.DeriveSecrets(password, salt, iterations, cipherSuite);
        var labelBlob = EnigmaCrypto.Seal(
            Encoding.UTF8.GetBytes(Path.GetFileName(root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar))),
            secrets.AesKey,
            EnigmaCrypto.RandomNonce(),
            LabelAad(archiveVersion));

        using var writer = new EnigmaHybridArchive.Writer(destination);
        var entries = new List<EnigmaSecureStreamEntry>();

        var encodedEntries = ParallelContainerEncode.Map(candidates, onProgress, null, (candidate, _) =>
            EncodeEntryFromFile(candidate.SafeRelativePath, candidate.FilePath, secrets, archiveVersion, cipherSuite));

        foreach (var encoded in encodedEntries)
        {
            var placement = encoded.BinaryFilePath is { } filePath
                ? writer.AppendBinaryFromFile(filePath)
                : writer.AppendBinary(encoded.Binary ?? throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container."));
            if (encoded.BinaryFilePath is { } tempPath)
                File.Delete(tempPath);
            entries.Add(new EnigmaSecureStreamEntry
            {
                EncryptedPath = encoded.EncryptedPath,
                PayloadOriginalBytes = encoded.PayloadOriginalBytes,
                PayloadStoredBytes = encoded.PayloadStoredBytes,
                PayloadCompressed = encoded.PayloadCompressed,
                PayloadCodec = encoded.PayloadCodec,
                PayloadOffset = placement.Offset,
                PayloadLength = placement.Length
            });
        }

        var container = new EnigmaSecureStreamContainer
        {
            Version = archiveVersion,
            CreatedAt = DateTime.UtcNow,
            KdfIterations = iterations,
            Salt = Convert.ToBase64String(salt),
            EncryptedLabel = Convert.ToBase64String(labelBlob),
            EntryCount = entries.Count,
            Entries = entries
        };
        var json = JsonSerializer.SerializeToUtf8Bytes(container, EnigmaJson.CompactArchiveOptions);
        writer.Finish(archiveVersion, json);
    }

    public static EnigmaEncryptResult EncryptSingleFile(
        string inputPath,
        string originalFilename,
        string password,
        bool encryptFilename,
        string destination,
        int iterations = EnigmaCrypto.DefaultIterations,
        EnigmaCipherSuite cipherSuite = EnigmaCipherSuite.Classic)
    {
        if (string.IsNullOrEmpty(password))
            throw new EnigmaCryptoException("A password is required.");

        var archiveVersion = ResolvedSecureVersion(cipherSuite);
        var byteCount = checked((int)new FileInfo(inputPath).Length);
        EnigmaValidation.ValidateStreamPayloadMetadata(byteCount, byteCount);
        var sanitized = EnigmaValidation.SanitizedFilename(originalFilename);

        var salt = EnigmaCrypto.RandomSalt();
        var secrets = EnigmaCrypto.DeriveSecrets(password, salt, iterations, cipherSuite);

        var (packed, info) = cipherSuite == EnigmaCipherSuite.Alpha36
            ? EnigmaStreamCodec.PackAlpha36File(inputPath)
            : EnigmaStreamCodec.PackFile(inputPath);
        var machine = new CipherMachine(secrets.Configuration);
        var enigmaCipher = byteCount == 0 ? "" : machine.ProcessMessageInChunks(packed);

        var payloadAad = SingleBodyAad(archiveVersion, encryptFilename, encryptFilename ? null : sanitized);
        var payloadBlob = EnigmaCrypto.Seal(
            Encoding.UTF8.GetBytes(enigmaCipher),
            secrets.AesKey,
            EnigmaCrypto.RandomNonce(),
            payloadAad);

        string encryptedPathField;
        string? filenameField = null;
        byte[] labelBlob;
        if (encryptFilename)
        {
            var nameBlob = EnigmaCrypto.Seal(
                Encoding.UTF8.GetBytes(sanitized),
                secrets.AesKey,
                EnigmaCrypto.RandomNonce(),
                NameAad(archiveVersion));
            encryptedPathField = Convert.ToBase64String(nameBlob);
            labelBlob = nameBlob;
        }
        else
        {
            var pathBlob = EnigmaCrypto.Seal(
                Encoding.UTF8.GetBytes(sanitized),
                secrets.AesKey,
                EnigmaCrypto.RandomNonce(),
                PathAad(archiveVersion));
            encryptedPathField = Convert.ToBase64String(pathBlob);
            filenameField = sanitized;
            labelBlob = pathBlob;
        }

        using var writer = new EnigmaHybridArchive.Writer(destination);
        var placement = writer.AppendBinary(payloadBlob);
        var entry = new EnigmaSecureStreamEntry
        {
            EncryptedPath = encryptedPathField,
            PayloadOriginalBytes = info.OriginalBytes,
            PayloadStoredBytes = info.StoredBytes,
            PayloadCompressed = info.Compressed,
            PayloadCodec = info.Codec.ToJsonField(),
            PayloadOffset = placement.Offset,
            PayloadLength = placement.Length
        };
        var container = new EnigmaSecureStreamContainer
        {
            Version = archiveVersion,
            CreatedAt = DateTime.UtcNow,
            KdfIterations = iterations,
            Salt = Convert.ToBase64String(salt),
            EncryptedLabel = Convert.ToBase64String(labelBlob),
            FilenameEncrypted = encryptFilename,
            Filename = filenameField,
            EntryCount = 1,
            Entries = [entry]
        };
        var json = JsonSerializer.SerializeToUtf8Bytes(container, EnigmaJson.CompactArchiveOptions);
        writer.Finish(archiveVersion, json);

        return new EnigmaEncryptResult
        {
            Data = [],
            EncryptedDiskFilename = RandomBasename()
        };
    }

    public static EnigmaSecureStreamContainer DecodeMetadata(string path)
    {
        EnigmaValidation.ValidateStreamArchiveFileSize(EnigmaHybridArchive.ArchiveFileSize(path));
        var layout = EnigmaHybridArchive.ParseLayout(path);
        if (layout.Version != EnigmaSecureStreamContainer.CurrentVersion
            && layout.Version != EnigmaSecureStreamContainer.Alpha36Version)
            throw new EnigmaFileCodecException($"Unsupported EnigmaVault format version: {layout.Version}.");

        EnigmaSecureStreamContainer container;
        try
        {
            container = JsonSerializer.Deserialize<EnigmaSecureStreamContainer>(layout.Json, EnigmaJson.ArchiveOptions)
                ?? throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
        }
        catch (JsonException)
        {
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
        }

        if (container.Version != layout.Version
            || (container.Version != EnigmaSecureStreamContainer.CurrentVersion
                && container.Version != EnigmaSecureStreamContainer.Alpha36Version)
            || container.EntryCount != container.Entries.Count)
        {
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
        }

        EnigmaValidation.ValidateContainerEntryCount(container.EntryCount);
        EnigmaValidation.ValidateKdfIterations(container.KdfIterations);
        var fileSize = EnigmaHybridArchive.ArchiveFileSize(path);
        var binaryBytes = fileSize > layout.BinaryOffset ? fileSize - layout.BinaryOffset : 0UL;
        ValidateContainerContents(container, binaryBytes);
        return container;
    }

    public static string FolderName(string path, string password)
    {
        var container = DecodeMetadata(path);
        var secrets = SecretsFor(container, password);
        var blob = Convert.FromBase64String(container.EncryptedLabel);
        var bytes = EnigmaCrypto.Open(blob, secrets.AesKey, LabelAad(container.Version));
        return EnigmaValidation.SanitizedFilename(Encoding.UTF8.GetString(bytes));
    }

    public static List<string> ListPaths(string path, string password)
    {
        var container = DecodeMetadata(path);
        var secrets = SecretsFor(container, password);
        return container.Entries.Select(entry =>
        {
            var blob = Convert.FromBase64String(entry.EncryptedPath);
            var bytes = EnigmaCrypto.Open(blob, secrets.AesKey, PathAad(container.Version));
            var rawPath = Encoding.UTF8.GetString(bytes);
            return SanitizeRelativePath(rawPath)
                ?? throw new EnigmaFileCodecException("The encrypted path could not be decoded.");
        }).ToList();
    }

    public static List<string> ExtractContainer(
        string archivePath,
        string password,
        string directory,
        ContainerProgressHandler? onProgress = null)
    {
        var layout = EnigmaHybridArchive.ParseLayout(archivePath);
        var container = DecodeMetadata(archivePath);
        var secrets = SecretsFor(container, password);
        var suite = CipherSuiteFor(container.Version);
        var root = Path.GetFullPath(directory);
        Directory.CreateDirectory(root);

        var written = new List<string>();
        var failed = new List<(string Path, Exception Error)>();
        var seenPaths = new HashSet<string>();
        var total = container.Entries.Count;
        for (var index = 0; index < container.Entries.Count; index++)
        {
            var entry = container.Entries[index];
            string rel;
            try
            {
                var pathBlob = Convert.FromBase64String(entry.EncryptedPath);
                var pathBytes = EnigmaCrypto.Open(pathBlob, secrets.AesKey, PathAad(container.Version));
                var rawPath = Encoding.UTF8.GetString(pathBytes);
                rel = SanitizeRelativePath(rawPath)
                    ?? throw new EnigmaFileCodecException("The encrypted path could not be decoded.");
            }
            catch (Exception ex)
            {
                failed.Add(($"entry #{index + 1}", ex));
                onProgress?.Invoke(index + 1, total, $"entry #{index + 1}");
                continue;
            }

            if (!seenPaths.Add(rel))
            {
                failed.Add((rel, new EnigmaFileCodecException("This file is not a valid EnigmaVault container.")));
                onProgress?.Invoke(index + 1, total, rel);
                continue;
            }

            var target = Path.Combine(root, rel);
            if (!EnigmaValidation.IsExtractPathContained(target, root))
            {
                failed.Add((rel, new EnigmaFileCodecException("This file is not a valid EnigmaVault container.")));
                onProgress?.Invoke(index + 1, total, rel);
                continue;
            }
            if (File.Exists(target))
            {
                failed.Add((rel, new EnigmaFileCodecException($"File already exists: {rel}")));
                onProgress?.Invoke(index + 1, total, rel);
                continue;
            }

            try
            {
                Directory.CreateDirectory(Path.GetDirectoryName(target)!);
                DecodeEntryToFile(entry, rel, archivePath, layout.BinaryOffset, secrets, suite, container.Version, target);
                written.Add(rel);
            }
            catch (Exception ex)
            {
                failed.Add((rel, ex));
            }
            onProgress?.Invoke(index + 1, total, rel);
        }
        return EnigmaValidation.ThrowIfPartialExtraction(written, failed);
    }

    public static (string Filename, EnigmaConfiguration Configuration) DecryptSingleFilePreview(
        string archivePath,
        string password)
    {
        var container = DecodeMetadata(archivePath);
        if (container.EntryCount != 1)
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");

        var secrets = SecretsFor(container, password);
        if (container.FilenameEncrypted == false && container.Filename is not null)
            return (EnigmaValidation.SanitizedFilename(container.Filename), secrets.Configuration);

        var blob = Convert.FromBase64String(container.EncryptedLabel);
        var bytes = EnigmaCrypto.Open(blob, secrets.AesKey, NameAad(container.Version));
        return (EnigmaValidation.SanitizedFilename(Encoding.UTF8.GetString(bytes)), secrets.Configuration);
    }

    public static int DecryptSingleFilePayload(string archivePath, string password, string destination)
    {
        var layout = EnigmaHybridArchive.ParseLayout(archivePath);
        var container = DecodeMetadata(archivePath);
        if (container.EntryCount != 1 || container.Entries.Count != 1)
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");

        var secrets = SecretsFor(container, password);
        var suite = CipherSuiteFor(container.Version);
        var entry = container.Entries[0];
        if (container.FilenameEncrypted == false && container.Filename is not null)
        {
            // plaintext name already known; keep for path safety only
            _ = container.Filename;
        }
        else
        {
            var pathBlob = Convert.FromBase64String(entry.EncryptedPath);
            var pathBytes = EnigmaCrypto.Open(pathBlob, secrets.AesKey, NameAad(container.Version));
            var rawPath = Encoding.UTF8.GetString(pathBytes);
            _ = SanitizeRelativePath(rawPath)
                ?? EnigmaContainerCodec.SanitizeRelativePath(rawPath)
                ?? throw new EnigmaFileCodecException("The encrypted path could not be decoded.");
        }

        var payloadBlob = EnigmaHybridArchive.ReadBinarySlice(
            archivePath, layout.BinaryOffset, entry.PayloadOffset, entry.PayloadLength);
        var payloadAad = SingleBodyAad(
            container.Version,
            container.FilenameEncrypted ?? true,
            container.FilenameEncrypted == false ? container.Filename : null);
        var enigmaCipherBytes = EnigmaCrypto.Open(payloadBlob, secrets.AesKey, payloadAad);
        var enigmaCipher = Encoding.UTF8.GetString(enigmaCipherBytes);

        var machine = new CipherMachine(secrets.Configuration);
        var compact = CompactCiphertext(enigmaCipher, suite);
        var packed = machine.ProcessMessage(compact);
        var info = new EnigmaStreamCodec.StreamInfo(
            entry.PayloadOriginalBytes,
            entry.PayloadStoredBytes,
            PayloadCodecExtensions.Resolve(entry.PayloadCodec, entry.PayloadCompressed));
        var bytes = suite == EnigmaCipherSuite.Alpha36
            ? EnigmaStreamCodec.UnpackAlpha36(packed, info)
            : EnigmaStreamCodec.Unpack(packed, info);

        AtomicFile.WriteAllBytes(destination, bytes);
        return bytes.Length;
    }

    // ---- private helpers ----

    private sealed record EncodedSecurePayload(
        string EncryptedPath,
        int PayloadOriginalBytes,
        int PayloadStoredBytes,
        bool PayloadCompressed,
        string? PayloadCodec,
        byte[]? Binary,
        string? BinaryFilePath);

    private static EncodedSecurePayload EncodeEntryFromFile(
        string path,
        string filePath,
        EnigmaCrypto.DerivedSecrets secrets,
        int version,
        EnigmaCipherSuite suite)
    {
        var rel = SanitizeRelativePath(path)
            ?? throw new EnigmaFileCodecException("The encrypted path could not be decoded.");

        var byteCount = checked((int)new FileInfo(filePath).Length);
        EnigmaValidation.ValidateStreamPayloadMetadata(byteCount, byteCount);
        var pathBlob = EnigmaCrypto.Seal(
            Encoding.UTF8.GetBytes(rel),
            secrets.AesKey,
            EnigmaCrypto.RandomNonce(),
            PathAad(version));
        var encryptedPath = Convert.ToBase64String(pathBlob);

        var machine = new CipherMachine(secrets.Configuration);
        if (EnigmaStreamCodec.ShouldStreamLetterPipeline(byteCount)
            || EnigmaStreamCodec.ShouldPackInChunks(byteCount))
        {
            var (info, cipherPath) = StreamCipherToFile(filePath, machine, suite);
            try
            {
                var sealedPath = SealCipherToTempFile(cipherPath, secrets, BodyAad(rel, version));
                return new EncodedSecurePayload(
                    encryptedPath,
                    info.OriginalBytes,
                    info.StoredBytes,
                    info.Compressed,
                    info.Codec.ToJsonField(),
                    null,
                    sealedPath);
            }
            finally
            {
                if (File.Exists(cipherPath))
                    File.Delete(cipherPath);
            }
        }

        var (packed, info2) = suite == EnigmaCipherSuite.Alpha36
            ? EnigmaStreamCodec.PackAlpha36File(filePath)
            : EnigmaStreamCodec.PackFile(filePath);
        var enigmaCipher = byteCount == 0 ? "" : machine.ProcessMessageInChunks(packed);
        var payloadBlob = EnigmaCrypto.Seal(
            Encoding.UTF8.GetBytes(enigmaCipher),
            secrets.AesKey,
            EnigmaCrypto.RandomNonce(),
            BodyAad(rel, version));

        return new EncodedSecurePayload(
            encryptedPath,
            info2.OriginalBytes,
            info2.StoredBytes,
            info2.Compressed,
            info2.Codec.ToJsonField(),
            payloadBlob,
            null);
    }

    private static string SealCipherToTempFile(
        string cipherPath,
        EnigmaCrypto.DerivedSecrets secrets,
        byte[] aad)
    {
        var cipherData = File.ReadAllBytes(cipherPath);
        var payloadBlob = EnigmaCrypto.Seal(
            cipherData, secrets.AesKey, EnigmaCrypto.RandomNonce(), aad);
        var sealedPath = Path.Combine(Path.GetTempPath(), $"ev-sealed-{Guid.NewGuid():N}");
        File.WriteAllBytes(sealedPath, payloadBlob);
        return sealedPath;
    }

    private static (EnigmaStreamCodec.StreamInfo Info, string CipherPath) StreamCipherToFile(
        string filePath,
        CipherMachine machine,
        EnigmaCipherSuite suite,
        OperationCancellation? cancellation = null)
    {
        var lettersPath = Path.Combine(Path.GetTempPath(), $"ev-letters-{Guid.NewGuid():N}");
        var cipherPath = Path.Combine(Path.GetTempPath(), $"ev-cipher-{Guid.NewGuid():N}");
        try
        {
            EnigmaStreamCodec.StreamInfo info;
            if (suite == EnigmaCipherSuite.Alpha36)
                info = EnigmaStreamCodec.PackAlpha36FileToSymbolFile(filePath, lettersPath, cancellation: cancellation);
            else
                info = EnigmaStreamCodec.PackFileToLetterFile(filePath, lettersPath, cancellation: cancellation);

            using (var output = File.Create(cipherPath))
            {
                if (info.OriginalBytes > 0)
                    machine.ProcessMessageFromSymbolFile(lettersPath, output, cancellation: cancellation);
            }
            return (info, cipherPath);
        }
        finally
        {
            if (File.Exists(lettersPath))
                File.Delete(lettersPath);
        }
    }

    private static int DecodeEntryToFile(
        EnigmaSecureStreamEntry entry,
        string rel,
        string archivePath,
        ulong binaryBase,
        EnigmaCrypto.DerivedSecrets secrets,
        EnigmaCipherSuite suite,
        int version,
        string destination)
    {
        var info = new EnigmaStreamCodec.StreamInfo(
            entry.PayloadOriginalBytes,
            entry.PayloadStoredBytes,
            PayloadCodecExtensions.Resolve(entry.PayloadCodec, entry.PayloadCompressed));

        if (entry.PayloadOriginalBytes == 0 && entry.PayloadLength == 0)
        {
            AtomicFile.WriteAllBytes(destination, []);
            return 0;
        }

        if (EnigmaStreamCodec.ShouldStreamLetterPipeline(entry.PayloadOriginalBytes))
        {
            var sealedPath = Path.Combine(Path.GetTempPath(), $"ev-sealed-{Guid.NewGuid():N}");
            var cipherPath = Path.Combine(Path.GetTempPath(), $"ev-cipher-{Guid.NewGuid():N}");
            var lettersPath = Path.Combine(Path.GetTempPath(), $"ev-letters-{Guid.NewGuid():N}");
            try
            {
                EnigmaHybridArchive.CopyBinarySliceToFile(
                    archivePath, binaryBase, entry.PayloadOffset, entry.PayloadLength, sealedPath);
                var payloadBlob = File.ReadAllBytes(sealedPath);
                var enigmaCipherBytes = EnigmaCrypto.Open(payloadBlob, secrets.AesKey, BodyAad(rel, version));
                File.WriteAllBytes(cipherPath, enigmaCipherBytes);
                using (var output = File.Create(lettersPath))
                {
                    var machine = new CipherMachine(secrets.Configuration);
                    machine.ProcessMessageFromSymbolFile(cipherPath, output);
                }
                if (suite == EnigmaCipherSuite.Alpha36)
                    EnigmaStreamCodec.UnpackFromSymbolFile(lettersPath, info, destination);
                else
                    EnigmaStreamCodec.UnpackFromLetterFile(lettersPath, info, destination);
                return entry.PayloadOriginalBytes;
            }
            finally
            {
                foreach (var path in new[] { sealedPath, cipherPath, lettersPath })
                    if (File.Exists(path))
                        File.Delete(path);
            }
        }

        var payloadBlob2 = EnigmaHybridArchive.ReadBinarySlice(
            archivePath, binaryBase, entry.PayloadOffset, entry.PayloadLength);
        var enigmaCipherBytes2 = EnigmaCrypto.Open(payloadBlob2, secrets.AesKey, BodyAad(rel, version));
        var enigmaCipher = Encoding.UTF8.GetString(enigmaCipherBytes2);
        var machine2 = new CipherMachine(secrets.Configuration);
        var packed = machine2.ProcessMessage(CompactCiphertext(enigmaCipher, suite));
        var bytes = suite == EnigmaCipherSuite.Alpha36
            ? EnigmaStreamCodec.UnpackAlpha36(packed, info)
            : EnigmaStreamCodec.Unpack(packed, info);
        AtomicFile.WriteAllBytes(destination, bytes);
        return bytes.Length;
    }

    private static void ValidateContainerContents(EnigmaSecureStreamContainer container, ulong binarySectionBytes)
    {
        if ((container.Version != EnigmaSecureStreamContainer.CurrentVersion
                && container.Version != EnigmaSecureStreamContainer.Alpha36Version)
            || container.EntryCount != container.Entries.Count)
        {
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
        }

        var seenEncryptedPaths = new HashSet<string>();
        foreach (var entry in container.Entries)
        {
            if (string.IsNullOrEmpty(entry.EncryptedPath)
                || entry.PayloadOffset < 0
                || entry.PayloadLength < 0)
            {
                throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
            }
            EnigmaValidation.ValidateStreamPayloadMetadata(entry.PayloadOriginalBytes, entry.PayloadStoredBytes);
            if (!seenEncryptedPaths.Add(entry.EncryptedPath))
                throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
        }

        EnigmaValidation.ValidateHybridBinaryPlacements(
            container.Entries.Select(e => (e.PayloadOffset, e.PayloadLength)),
            binarySectionBytes);
    }

    private static EnigmaCrypto.DerivedSecrets SecretsFor(EnigmaSecureStreamContainer container, string password)
    {
        var salt = Convert.FromBase64String(container.Salt);
        return EnigmaCrypto.DeriveSecrets(
            password, salt, container.KdfIterations, CipherSuiteFor(container.Version));
    }

    private static int ResolvedSecureVersion(EnigmaCipherSuite suite) =>
        suite == EnigmaCipherSuite.Alpha36
            ? EnigmaSecureStreamContainer.Alpha36Version
            : EnigmaSecureStreamContainer.CurrentVersion;

    private static EnigmaCipherSuite CipherSuiteFor(int version) =>
        version == EnigmaSecureStreamContainer.Alpha36Version
            ? EnigmaCipherSuite.Alpha36
            : EnigmaCipherSuite.Classic;

    private static string CompactCiphertext(string text, EnigmaCipherSuite suite) =>
        suite == EnigmaCipherSuite.Alpha36
            ? new string(text.Where(Alpha36Letters.IsValidSymbol).ToArray())
            : new string(text.Where(char.IsLetter).ToArray());

    private static byte[] PathAad(int version) => Encoding.UTF8.GetBytes($"EVv{version}-path");
    private static byte[] LabelAad(int version) => Encoding.UTF8.GetBytes($"EVv{version}-label");
    private static byte[] NameAad(int version) => Encoding.UTF8.GetBytes($"EVv{version}-name");

    private static byte[] BodyAad(string relativePath, int version)
    {
        var prefix = Encoding.UTF8.GetBytes($"EVv{version}-body");
        var path = Encoding.UTF8.GetBytes(relativePath);
        var aad = new byte[prefix.Length + path.Length];
        Buffer.BlockCopy(prefix, 0, aad, 0, prefix.Length);
        Buffer.BlockCopy(path, 0, aad, prefix.Length, path.Length);
        return aad;
    }

    private static byte[] SingleBodyAad(int version, bool filenameEncrypted, string? plaintextFilename)
    {
        var prefix = Encoding.UTF8.GetBytes($"EVv{version}");
        var name = (!filenameEncrypted && plaintextFilename is not null)
            ? Encoding.UTF8.GetBytes(plaintextFilename)
            : [];
        var aad = new byte[prefix.Length + 1 + name.Length];
        Buffer.BlockCopy(prefix, 0, aad, 0, prefix.Length);
        aad[prefix.Length] = (byte)(filenameEncrypted ? 1 : 0);
        Buffer.BlockCopy(name, 0, aad, prefix.Length + 1, name.Length);
        return aad;
    }

    private static string RandomBasename(int length = 24)
    {
        var chars = new char[length];
        for (var i = 0; i < length; i++)
            chars[i] = (char)('A' + Random.Shared.Next(26));
        return new string(chars);
    }

    private const string PairForbidden = "\\/:*?\"<>|";
    private static readonly HashSet<string> WindowsReserved = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    };

    private static string? SanitizeRelativePath(string raw)
    {
        var parts = raw.Split('/', '\\');
        var clean = new List<string>();
        foreach (var part in parts)
        {
            if (part.Length == 0 || part == ".")
                continue;
            if (part == "..")
                return null;

            var seg = SanitizeSegment(part);
            if (seg is null)
                return null;
            clean.Add(seg);
        }
        return clean.Count == 0 ? null : string.Join('/', clean);
    }

    private static string? SanitizeSegment(string segment)
    {
        var sb = new StringBuilder(segment.Length);
        foreach (var ch in segment)
            if (!char.IsControl(ch) && PairForbidden.IndexOf(ch) < 0)
                sb.Append(ch);

        var s = sb.ToString().TrimStart('.').TrimEnd('.', ' ');
        if (s.Length == 0 || s == "." || s == "..")
            return null;

        var stem = Path.GetFileNameWithoutExtension(s);
        if (WindowsReserved.Contains(stem))
        {
            var ext = Path.GetExtension(s);
            s = string.IsNullOrEmpty(ext) ? "file-" + s : "file-" + stem + ext;
        }
        return s;
    }

}
