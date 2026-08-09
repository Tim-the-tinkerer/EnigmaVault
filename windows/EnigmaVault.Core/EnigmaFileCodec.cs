using System.Text.Json;

namespace EnigmaVault.Core;

public static class EnigmaFileCodec
{
    private const int MaxDiskBasenameLetters = 248;

    public static string SuggestedArchiveFilename(string encryptedLetters)
    {
        var compact = new string(encryptedLetters
            .Where(EnigmaLetters.IsAsciiLetter)
            .Select(EnigmaLetters.ToUpperAsciiLetter)
            .Take(MaxDiskBasenameLetters)
            .ToArray());

        var basename = string.IsNullOrEmpty(compact) ? "ENCRYPTED" : compact;
        return $"{basename}.{EnigmaVaultFile.FileExtension}";
    }

    public static string SuggestedArchiveFilenameForSymbols(string encryptedSymbols)
    {
        var compact = new string(encryptedSymbols
            .Where(Alpha36Letters.IsValidSymbol)
            .Select(char.ToUpperInvariant)
            .Take(MaxDiskBasenameLetters)
            .ToArray());

        var basename = string.IsNullOrEmpty(compact) ? "ENCRYPTED" : compact;
        return $"{basename}.{EnigmaVaultFile.FileExtension}";
    }

    /// <summary>Windows-forbidden filename characters (shared with macOS so archives copy cleanly).</summary>
    private static readonly char[] WindowsUnsafeBasenameChars = ['\\', '/', ':', '*', '?', '"', '<', '>', '|'];

    /// <summary>DOS device basenames rejected by Windows even when all characters are legal.</summary>
    private static readonly HashSet<string> WindowsReservedDeviceBasenames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    };

    public static string SuggestedArchiveFilenameForAsciiSymbols(string encryptedSymbols)
    {
        var compact = new string(encryptedSymbols
            .Where(Ascii94Letters.IsValidSymbol)
            .Take(MaxDiskBasenameLetters)
            .Select(ch => WindowsUnsafeBasenameChars.Contains(ch) ? '_' : ch)
            .ToArray());
        // Keep case (ASCII-94 is case-sensitive); map Windows-forbidden chars to '_'.
        var basename = string.IsNullOrEmpty(compact) ? "ENCRYPTED" : compact;
        // Prefix '_' if the stem is a reserved DOS device name (e.g. COM1.enigma).
        if (WindowsReservedDeviceBasenames.Contains(basename))
            basename = "_" + basename;
        return $"{basename}.{EnigmaVaultFile.FileExtension}";
    }

    public static string SuggestedPlaintextArchiveFilename(string filename)
    {
        var sanitized = EnigmaValidation.SanitizedFilename(filename);
        var basename = string.IsNullOrEmpty(sanitized) ? "file" : sanitized;
        return $"{basename}.{EnigmaVaultFile.FileExtension}";
    }

    public static EnigmaEncryptResult EncryptFromFile(
        string inputPath,
        string originalFilename,
        EnigmaConfiguration configuration,
        int formatVersion = EnigmaVaultFile.CurrentVersion,
        bool encryptFilename = true)
    {
        var byteCount = checked((int)new FileInfo(inputPath).Length);
        if (formatVersion < EnigmaVaultFile.CurrentVersion
            && configuration.ResolvedCipherSuite == EnigmaCipherSuite.Classic)
        {
            var data = File.ReadAllBytes(inputPath);
            return Encrypt(data, originalFilename, configuration, formatVersion, encryptFilename);
        }

        EnigmaValidation.ValidatePayloadMetadata(byteCount, byteCount);
        var validated = configuration.Validated();
        var archiveVersion = ResolvedFormatVersion(validated, formatVersion);
        var sanitized = EnigmaValidation.SanitizedFilename(originalFilename);
        var machine = new CipherMachine(validated);

        string? originalFilenameField = null;
        string? encryptedFilenameField = null;
        string diskBasename;

        if (encryptFilename)
        {
            var encodedFilename = EncodeFilenameBytes(Encoding.UTF8.GetBytes(sanitized), validated.ResolvedCipherSuite);
            var encryptedFilename = machine.ProcessMessage(encodedFilename);
            encryptedFilenameField = encryptedFilename;
            diskBasename = encryptedFilename;
            machine.Reset(validated);
        }
        else
        {
            originalFilenameField = sanitized;
            diskBasename = sanitized;
        }

        var (packedPayload, streamInfo) = PackPayloadFromFile(inputPath, validated);
        var ciphertext = byteCount == 0 ? "" : machine.ProcessMessageInChunks(packedPayload);

        var archive = new EnigmaVaultFile
        {
            Version = archiveVersion,
            OriginalFilename = originalFilenameField,
            EncryptedFilename = encryptedFilenameField,
            Configuration = validated,
            Ciphertext = ciphertext,
            CreatedAt = DateTime.UtcNow,
            PayloadOriginalBytes = streamInfo.OriginalBytes,
            PayloadStoredBytes = streamInfo.StoredBytes,
            PayloadCompressed = streamInfo.Compressed,
            PayloadCodec = streamInfo.Codec.ToJsonField()
        };

        return new EnigmaEncryptResult
        {
            Data = EncodeArchive(archive),
            EncryptedDiskFilename = diskBasename
        };
    }

    public static EnigmaEncryptResult Encrypt(
        byte[] data,
        string originalFilename,
        EnigmaConfiguration configuration,
        int formatVersion = EnigmaVaultFile.CurrentVersion,
        bool encryptFilename = true)
    {
        if (formatVersion < EnigmaVaultFile.CurrentVersion
            && configuration.ResolvedCipherSuite == EnigmaCipherSuite.Classic)
        {
            return EncryptLegacy(data, originalFilename, configuration, formatVersion);
        }

        EnigmaValidation.ValidatePayloadMetadata(data.Length, data.Length);
        var validated = configuration.Validated();
        var archiveVersion = ResolvedFormatVersion(validated, formatVersion);
        var sanitized = EnigmaValidation.SanitizedFilename(originalFilename);
        var machine = new CipherMachine(validated);

        string? originalFilenameField = null;
        string? encryptedFilenameField = null;
        string diskBasename;

        if (encryptFilename)
        {
            var encodedFilename = EncodeFilenameBytes(Encoding.UTF8.GetBytes(sanitized), validated.ResolvedCipherSuite);
            var encryptedFilename = machine.ProcessMessage(encodedFilename);
            encryptedFilenameField = encryptedFilename;
            diskBasename = encryptedFilename;
            machine.Reset(validated);
        }
        else
        {
            originalFilenameField = sanitized;
            diskBasename = sanitized;
        }

        var (packedPayload, streamInfo) = PackPayload(data, validated);
        var ciphertext = data.Length == 0 ? "" : machine.ProcessMessageInChunks(packedPayload);

        var archive = new EnigmaVaultFile
        {
            Version = archiveVersion,
            OriginalFilename = originalFilenameField,
            EncryptedFilename = encryptedFilenameField,
            Configuration = validated,
            Ciphertext = ciphertext,
            CreatedAt = DateTime.UtcNow,
            PayloadOriginalBytes = streamInfo.OriginalBytes,
            PayloadStoredBytes = streamInfo.StoredBytes,
            PayloadCompressed = streamInfo.Compressed,
            PayloadCodec = streamInfo.Codec.ToJsonField()
        };

        return new EnigmaEncryptResult
        {
            Data = EncodeArchive(archive),
            EncryptedDiskFilename = diskBasename
        };
    }

    private static EnigmaEncryptResult EncryptLegacy(
        byte[] data,
        string originalFilename,
        EnigmaConfiguration configuration,
        int formatVersion)
    {
        if (formatVersion is not (1 or 2))
            throw new EnigmaFileCodecException($"Unsupported EnigmaVault format version: {formatVersion}.");

        ValidateLegacyPayloadSize(data.Length);
        var validated = configuration.Validated();
        var sanitized = EnigmaValidation.SanitizedFilename(originalFilename);
        var machine = new EnigmaMachine(validated);

        string? originalFilenameField = null;
        string? encryptedFilenameField = null;
        string diskBasename;

        switch (formatVersion)
        {
            case 1:
                originalFilenameField = sanitized;
                diskBasename = sanitized;
                break;
            case 2:
                var encodedFilename = EncodeBytes(Encoding.UTF8.GetBytes(sanitized));
                var encryptedFilename = machine.ProcessMessage(encodedFilename);
                encryptedFilenameField = encryptedFilename;
                diskBasename = encryptedFilename;
                machine.Reset(validated.RotorNames, validated.Reflector, validated.Rings, validated.Positions);
                break;
            default:
                throw new EnigmaFileCodecException($"Unsupported EnigmaVault format version: {formatVersion}.");
        }

        var payloadLetters = EncodeBytes(data);
        var ciphertext = data.Length == 0 ? "" : machine.ProcessMessageInChunks(payloadLetters);

        var archive = new EnigmaVaultFile
        {
            Version = formatVersion,
            OriginalFilename = originalFilenameField,
            EncryptedFilename = encryptedFilenameField,
            Configuration = validated,
            Ciphertext = ciphertext,
            CreatedAt = DateTime.UtcNow
        };

        return new EnigmaEncryptResult
        {
            Data = EncodeArchive(archive),
            EncryptedDiskFilename = diskBasename
        };
    }

    private static void ValidateLegacyPayloadSize(int byteCount)
    {
        if (byteCount < 0 || byteCount > EnigmaValidation.MaxPayloadBytes)
            throw new EnigmaFileCodecException("The encrypted payload exceeds the maximum supported size.");

        var estimatedArchiveBytes = byteCount * 2L + 4096;
        if (estimatedArchiveBytes > EnigmaValidation.MaxArchiveBytes)
            throw new EnigmaFileCodecException("This archive exceeds the maximum supported size.");
    }

    public static (byte[] Payload, string Filename, EnigmaConfiguration Configuration) Decrypt(byte[] data)
    {
        EnigmaValidation.ValidateArchiveDataSize(data.Length);
        var archive = DecodeArchive(data);
        var validated = archive.Configuration.Validated();
        var filename = ResolveFilename(archive, validated);
        var machine = new CipherMachine(validated);
        machine.Reset(validated);

        var compactCipher = FilteredCiphertext(archive.Ciphertext, archive.Version);
        if (compactCipher.Length == 0)
            return ([], filename, validated);

        var decodedSymbols = machine.ProcessMessageInChunks(compactCipher);
        var payload = DecodePayload(archive, decodedSymbols);

        return (payload, filename, validated);
    }

    public static (string Filename, EnigmaConfiguration Configuration, int PayloadOriginalBytes) DecryptPreview(byte[] data)
    {
        EnigmaValidation.ValidateArchiveDataSize(data.Length);
        var archive = DecodeArchive(data);
        var validated = archive.Configuration.Validated();
        var filename = ResolveFilename(archive, validated);
        var originalBytes = archive.Version >= 3 ? archive.PayloadOriginalBytes ?? 0 : 0;
        return (filename, validated, originalBytes);
    }

    public static (string Filename, EnigmaConfiguration Configuration, int ByteCount) DecryptPayloadToFile(
        byte[] data,
        string destinationPath,
        OperationCancellation? cancellation = null)
    {
        OperationCancel.Check(cancellation);
        EnigmaValidation.ValidateArchiveDataSize(data.Length);
        var archive = DecodeArchive(data);
        var validated = archive.Configuration.Validated();
        var filename = ResolveFilename(archive, validated);
        var machine = new CipherMachine(validated);
        machine.Reset(validated);

        var compactCipher = FilteredCiphertext(archive.Ciphertext, archive.Version);
        if (compactCipher.Length == 0)
        {
            File.WriteAllBytes(destinationPath, []);
            return (filename, validated, 0);
        }

        OperationCancel.Check(cancellation);
        var decodedSymbols = machine.ProcessMessageInChunks(compactCipher, cancellation: cancellation);
        if (archive.Version >= 3
            && archive.PayloadOriginalBytes is int originalBytes
            && archive.PayloadStoredBytes is int storedBytes
            && EnigmaStreamCodec.ShouldPackInChunks(originalBytes))
        {
            var info = new EnigmaStreamCodec.StreamInfo(
                originalBytes,
                storedBytes,
                PayloadCodecExtensions.Resolve(archive.PayloadCodec, archive.PayloadCompressed));
            UnpackPayloadToFile(decodedSymbols, archive.Version, info, destinationPath);
            return (filename, validated, originalBytes);
        }

        var payload = DecodePayload(archive, decodedSymbols);
        AtomicFile.WriteAllBytes(destinationPath, payload);
        return (filename, validated, payload.Length);
    }

    private static byte[] DecodePayload(EnigmaVaultFile archive, string symbols)
    {
        if (archive.Version >= 3)
        {
            if (archive.PayloadOriginalBytes is null
                || archive.PayloadStoredBytes is null)
            {
                throw new EnigmaFileCodecException("The encrypted payload could not be decoded.");
            }

            var info = new EnigmaStreamCodec.StreamInfo(
                archive.PayloadOriginalBytes.Value,
                archive.PayloadStoredBytes.Value,
                PayloadCodecExtensions.Resolve(archive.PayloadCodec, archive.PayloadCompressed));

            if (IsAsciiArchive(archive.Version))
                return EnigmaStreamCodec.UnpackAscii94(symbols, info);
            if (IsAlpha36Archive(archive.Version))
                return EnigmaStreamCodec.UnpackAlpha36(symbols, info);

            return EnigmaStreamCodec.Unpack(symbols, info);
        }

        return DecodeLetters(symbols)
            ?? throw new EnigmaFileCodecException("The encrypted payload could not be decoded.");
    }

    private static string EncodeFilenameBytes(byte[] data, EnigmaCipherSuite suite) =>
        suite switch
        {
            EnigmaCipherSuite.Alpha36 => Alpha36Codec.EncodeBytes(data),
            EnigmaCipherSuite.Ascii => Ascii94Codec.EncodeBytes(data),
            _ => EncodeBytes(data)
        };

    private static (string Payload, EnigmaStreamCodec.StreamInfo Info) PackPayloadFromFile(
        string path, EnigmaConfiguration configuration) =>
        configuration.ResolvedCipherSuite switch
        {
            EnigmaCipherSuite.Alpha36 => EnigmaStreamCodec.PackAlpha36File(path),
            EnigmaCipherSuite.Ascii => EnigmaStreamCodec.PackAscii94File(path),
            _ => EnigmaStreamCodec.PackFile(path)
        };

    private static (string Payload, EnigmaStreamCodec.StreamInfo Info) PackPayload(
        byte[] data, EnigmaConfiguration configuration) =>
        configuration.ResolvedCipherSuite switch
        {
            EnigmaCipherSuite.Alpha36 => EnigmaStreamCodec.PackAlpha36(data),
            EnigmaCipherSuite.Ascii => EnigmaStreamCodec.PackAscii94(data),
            _ => EnigmaStreamCodec.Pack(data)
        };

    private static string FilteredCiphertext(string value, int version) =>
        IsAsciiArchive(version)
            ? Ascii94Letters.FilteredSymbols(value)
            : IsAlpha36Archive(version)
            ? Alpha36Letters.FilteredSymbols(value)
            : new string(value.Where(char.IsLetter).ToArray());

    private static void UnpackPayloadToFile(
        string symbols,
        int archiveVersion,
        EnigmaStreamCodec.StreamInfo info,
        string destinationPath)
    {
        if (IsAsciiArchive(archiveVersion))
        {
            var payload = EnigmaStreamCodec.UnpackAscii94(symbols, info);
            AtomicFile.WriteAllBytes(destinationPath, payload);
            return;
        }
        if (IsAlpha36Archive(archiveVersion))
        {
            var payload = EnigmaStreamCodec.UnpackAlpha36(symbols, info);
            AtomicFile.WriteAllBytes(destinationPath, payload);
            return;
        }

        EnigmaStreamCodec.UnpackToFile(symbols, info, destinationPath);
    }

    private static string ResolveFilename(EnigmaVaultFile archive, EnigmaConfiguration configuration)
    {
        if (archive.Version >= 3 && archive.OriginalFilename is not null)
            return EnigmaValidation.SanitizedFilename(archive.OriginalFilename);

        if (archive.Version >= 2)
        {
            if (string.IsNullOrEmpty(archive.EncryptedFilename))
                throw new EnigmaFileCodecException("The encrypted filename could not be decoded.");

            var machine = new CipherMachine(configuration);
            machine.Reset(configuration);

            if (IsAsciiArchive(archive.Version))
            {
                var compactCipher = Ascii94Letters.FilteredSymbols(archive.EncryptedFilename!);
                if (string.IsNullOrEmpty(compactCipher))
                    throw new EnigmaFileCodecException("The encrypted filename could not be decoded.");
                var decodedSymbols = machine.ProcessMessage(compactCipher);
                var filenameData = Ascii94Codec.DecodeBytes(decodedSymbols)
                    ?? throw new EnigmaFileCodecException("The encrypted filename could not be decoded.");
                var filename = Encoding.UTF8.GetString(filenameData);
                return EnigmaValidation.SanitizedFilename(filename);
            }

            if (IsAlpha36Archive(archive.Version))
            {
                var compactCipher = Alpha36Letters.FilteredSymbols(archive.EncryptedFilename);
                if (compactCipher.Length == 0)
                    throw new EnigmaFileCodecException("The encrypted filename could not be decoded.");

                var decodedSymbols = machine.ProcessMessage(compactCipher);
                var filenameData = Alpha36Codec.DecodeBytes(decodedSymbols);
                if (filenameData is null)
                    throw new EnigmaFileCodecException("The encrypted filename could not be decoded.");

                var filename = EnigmaLetters.DecodeUtf8Filename(filenameData);
                if (filename is null)
                    throw new EnigmaFileCodecException("The encrypted filename could not be decoded.");

                return EnigmaValidation.SanitizedFilename(filename);
            }

            var compactLetters = new string(archive.EncryptedFilename.Where(char.IsLetter).ToArray());
            if (compactLetters.Length == 0)
                throw new EnigmaFileCodecException("The encrypted filename could not be decoded.");

            var decodedLetters = machine.ProcessMessage(compactLetters);
            var legacyFilenameData = DecodeLetters(decodedLetters);
            if (legacyFilenameData is null)
                throw new EnigmaFileCodecException("The encrypted filename could not be decoded.");

            var legacyFilename = EnigmaLetters.DecodeUtf8Filename(legacyFilenameData);
            if (legacyFilename is null)
                throw new EnigmaFileCodecException("The encrypted filename could not be decoded.");

            return EnigmaValidation.SanitizedFilename(legacyFilename);
        }

        var legacyName = archive.OriginalFilename ?? "decrypted-file";
        return EnigmaValidation.SanitizedFilename(legacyName);
    }

    private static int ResolvedFormatVersion(EnigmaConfiguration configuration, int requested) =>
        configuration.ResolvedCipherSuite switch
        {
            EnigmaCipherSuite.Ascii => EnigmaVaultFile.AsciiVersion,
            EnigmaCipherSuite.Alpha36 => EnigmaVaultFile.Alpha36Version,
            _ => requested
        };

    private static bool IsAlpha36Archive(int version) =>
        version == EnigmaVaultFile.Alpha36Version;

    private static bool IsAsciiArchive(int version) =>
        version == EnigmaVaultFile.AsciiVersion;

    private static byte[] EncodeArchive(EnigmaVaultFile archive)
    {
        var options = archive.Version >= EnigmaVaultFile.CurrentVersion
            || IsAlpha36Archive(archive.Version)
            || IsAsciiArchive(archive.Version)
            ? EnigmaJson.CompactArchiveOptions
            : EnigmaJson.ArchiveOptions;
        var json = JsonSerializer.Serialize(archive, options);
        var header = $"{EnigmaVaultFile.Magic} v{archive.Version}\n";
        return Encoding.UTF8.GetBytes(header + json);
    }

    private static EnigmaVaultFile DecodeArchive(byte[] data)
    {
        var text = Encoding.UTF8.GetString(data);
        if (text.Length > 0 && text[0] == '\uFEFF')
            text = text[1..];

        var newlineIndex = text.IndexOf('\n');
        if (newlineIndex < 0)
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");

        var header = text[..newlineIndex];
        if (!header.StartsWith(EnigmaVaultFile.Magic, StringComparison.Ordinal))
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");

        var headerVersion = ParseHeaderVersion(header);
        var jsonString = text[(newlineIndex + 1)..];

        EnigmaVaultFile archive;
        try
        {
            archive = JsonSerializer.Deserialize<EnigmaVaultFile>(jsonString, EnigmaJson.ArchiveOptions)
                ?? throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");
        }
        catch (JsonException)
        {
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");
        }

        if (archive.Version != headerVersion)
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");

        if (archive.Configuration is null)
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");

        ValidateArchiveContents(archive);
        return archive;
    }

    private static void ValidateArchiveContents(EnigmaVaultFile archive)
    {
        if (IsAsciiArchive(archive.Version) && !archive.Configuration.IsAscii)
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");
        if (IsAlpha36Archive(archive.Version) && !archive.Configuration.IsAlpha36)
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");

        if (archive.Version >= 3)
        {
            var hasEncryptedFilename = IsAsciiArchive(archive.Version)
                ? !string.IsNullOrEmpty(archive.EncryptedFilename)
                    && archive.EncryptedFilename.Any(Ascii94Letters.IsValidSymbol)
                : IsAlpha36Archive(archive.Version)
                ? !string.IsNullOrEmpty(archive.EncryptedFilename)
                    && archive.EncryptedFilename.Any(Alpha36Letters.IsValidSymbol)
                : !string.IsNullOrEmpty(archive.EncryptedFilename)
                    && archive.EncryptedFilename.Any(char.IsLetter);
            var hasPlaintextFilename = !string.IsNullOrEmpty(archive.OriginalFilename);
            if (!hasEncryptedFilename && !hasPlaintextFilename)
                throw new EnigmaFileCodecException("The encrypted filename could not be decoded.");
            if (hasEncryptedFilename && hasPlaintextFilename)
                throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");

            if (hasEncryptedFilename && !IsValidCiphertextField(archive.EncryptedFilename, archive.Version))
                throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");
        }
        else if (archive.Version >= 2)
        {
            if (string.IsNullOrEmpty(archive.EncryptedFilename)
                || archive.EncryptedFilename.All(ch => !char.IsLetter(ch)))
            {
                throw new EnigmaFileCodecException("The encrypted filename could not be decoded.");
            }

            if (!IsValidCiphertextField(archive.EncryptedFilename, archive.Version))
                throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");
        }
        else if (archive.OriginalFilename is null)
        {
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");
        }

        if (!IsValidCiphertextField(archive.Ciphertext, archive.Version))
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");

        if (archive.Version >= 3)
        {
            if (archive.PayloadOriginalBytes is null
                || archive.PayloadStoredBytes is null
                || (archive.PayloadCompressed is null && archive.PayloadCodec is null))
            {
                throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");
            }

            EnigmaValidation.ValidatePayloadMetadata(
                archive.PayloadOriginalBytes.Value,
                archive.PayloadStoredBytes.Value);
        }
    }

    private static bool IsValidCiphertextField(string? value, int version) =>
        IsAsciiArchive(version)
            ? EnigmaValidation.IsValidAscii94Field(value)
            : IsAlpha36Archive(version)
            ? EnigmaValidation.IsValidAlpha36Field(value)
            : EnigmaValidation.IsValidLetterField(value);

    private static int ParseHeaderVersion(string header)
    {
        var parts = header.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length != 2
            || parts[0] != EnigmaVaultFile.Magic
            || !parts[1].StartsWith("v", StringComparison.Ordinal)
            || !int.TryParse(parts[1][1..], out var version))
        {
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");
        }

        if (version > EnigmaVaultFile.MaxSupportedVersion)
            throw new EnigmaFileCodecException($"Unsupported EnigmaVault format version: {version}.");

        if (version < 1)
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");

        return version;
    }

    private static string EncodeBytes(byte[] data)
    {
        var letters = new char[data.Length * 2];
        for (var index = 0; index < data.Length; index++)
        {
            var value = data[index];
            var high = value / 26;
            var low = value % 26;
            letters[index * 2] = EnigmaLetters.IndexToChar(high);
            letters[index * 2 + 1] = EnigmaLetters.IndexToChar(low);
        }

        return new string(letters);
    }

    private static byte[]? DecodeLetters(string letters)
    {
        var filtered = new string(letters.Where(char.IsLetter).ToArray());
        if (filtered.Length % 2 != 0)
            return null;

        var output = new byte[filtered.Length / 2];
        for (var index = 0; index < filtered.Length; index += 2)
        {
            if (!EnigmaLetters.IsUpperAsciiLetter(filtered[index])
                || !EnigmaLetters.IsUpperAsciiLetter(filtered[index + 1]))
            {
                return null;
            }

            var value = EnigmaLetters.CharToIndex(filtered[index]) * 26
                + EnigmaLetters.CharToIndex(filtered[index + 1]);
            if (value > 255)
                return null;

            output[index / 2] = (byte)value;
        }

        return output;
    }
}