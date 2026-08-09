using System.Text;
using System.Text.Json;

namespace EnigmaVault.Core;

/// <summary>
/// Encodes and decodes v4 containers — one <c>.enigma</c> file holding many
/// encrypted entries, created from a folder and extracted back to a folder.
/// Each entry reuses the existing Enigma engine and stream codec; the container
/// is just a serializer around a list of entries plus folder I/O.
///
/// Produces files interchangeable with the Swift <c>EnigmaContainerCodec</c>.
/// </summary>
public static class EnigmaContainerCodec
{
    private const string PairForbidden = "\\/:*?\"<>|";

    private static readonly HashSet<string> WindowsReserved = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    };

    // ---- core API (bytes <-> model) ----

    public static string SuggestedContainerFilename(string encryptedLabel)
    {
        var symbols = new string(encryptedLabel.Where(Alpha36Letters.IsValidSymbol).ToArray());
        if (symbols.Length > 0 && symbols.Length == encryptedLabel.Length)
            return EnigmaFileCodec.SuggestedArchiveFilenameForSymbols(encryptedLabel);
        return EnigmaFileCodec.SuggestedArchiveFilename(encryptedLabel);
    }

    /// <summary>Suggested on-disk name from a folder basename before encoding (save-dialog default).</summary>
    public static string SuggestedContainerFilename(string folderName, EnigmaConfiguration baseConfiguration)
    {
        var baseValidated = baseConfiguration.Validated();
        var encoded = EncodeLabel(folderName, baseValidated);
        return SuggestedContainerFilename(encoded.Encrypted);
    }

    /// <summary>Build a container from in-memory files. Each entry gets a freshly
    /// randomized starting position ("message key") off the base configuration.</summary>
    public static byte[] Encode(
        IReadOnlyList<(string Path, byte[] Data)> files,
        EnigmaConfiguration baseConfiguration,
        string? folderName = null)
    {
        var baseValidated = baseConfiguration.Validated();
        EnigmaValidation.ValidateContainerEntryCount(files.Count);
        var seenPaths = new HashSet<string>();
        var entries = new List<EnigmaVaultEntry>(files.Count);
        foreach (var (path, data) in files)
        {
            var safePath = SanitizeRelativePath(path)
                ?? throw new EnigmaFileCodecException("The encrypted path could not be decoded.");
            if (!seenPaths.Add(safePath))
                throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
            entries.Add(EncodeEntry(safePath, data, baseValidated));
        }

        string? encryptedLabel = null;
        EnigmaConfiguration? labelConfiguration = null;
        if (!string.IsNullOrEmpty(folderName))
        {
            var encoded = EncodeLabel(folderName, baseValidated);
            encryptedLabel = encoded.Encrypted;
            labelConfiguration = encoded.Configuration;
        }

        var container = new EnigmaVaultContainer
        {
            Version = ResolvedContainerVersion(baseValidated),
            CreatedAt = DateTime.UtcNow,
            EncryptedLabel = encryptedLabel,
            LabelConfiguration = labelConfiguration,
            EntryCount = entries.Count,
            Entries = entries
        };
        return Serialize(container);
    }

    /// <summary>Parse and validate container bytes into the model (no payload decryption).</summary>
    public static EnigmaVaultContainer Decode(byte[] data)
    {
        EnigmaValidation.ValidateArchiveDataSize(data.Length);
        var (version, json) = SplitHeader(data);
        if (version != EnigmaVaultContainer.CurrentVersion
            && version != EnigmaVaultContainer.Alpha36Version
            && version != EnigmaVaultContainer.AsciiVersion)
            throw new EnigmaFileCodecException($"Unsupported EnigmaVault format version: {version}.");

        EnigmaVaultContainer container;
        try
        {
            container = JsonSerializer.Deserialize<EnigmaVaultContainer>(json, EnigmaJson.ArchiveOptions)
                ?? throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
        }
        catch (JsonException)
        {
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
        }

        ValidateContainerContents(container);
        return container;
    }

    /// <summary>Encrypted folder label as stored in the archive (A–Z only). For UI preview.</summary>
    public static string ListEncryptedLabel(byte[] data) =>
        Decode(data).EncryptedLabel ?? "";

    /// <summary>Encrypted entry paths as stored in the archive (A–Z only). For UI preview.</summary>
    public static List<string> ListEncryptedPaths(byte[] data) =>
        Decode(data).Entries.Select(entry => entry.EncryptedPath).ToList();

    /// <summary>Decrypt only the entry paths — fast, never touches payloads.</summary>
    public static List<string> ListPaths(byte[] data)
    {
        var container = Decode(data);
        return container.Entries.Select(DecodePath).ToList();
    }

    /// <summary>Decrypt the container folder name.</summary>
    public static string DecodeFolderName(byte[] data) =>
        DecodeLabel(Decode(data));

    /// <summary>Default extract root: parent of the archive path + decrypted folder name.</summary>
    public static string DefaultExtractDirectory(string archivePath, byte[] data)
    {
        var folderName = DecodeFolderName(data);
        return Path.Combine(Path.GetDirectoryName(Path.GetFullPath(archivePath)) ?? ".", folderName);
    }

    /// <summary>Decrypt a single entry into (relative path, bytes). The path is re-sanitized.</summary>
    public static (string Path, byte[] Data) DecodeEntry(EnigmaVaultEntry entry)
    {
        var config = entry.Configuration.Validated();
        var rawPath = DecodePath(entry);
        var safePath = SanitizeRelativePath(rawPath)
            ?? throw new EnigmaFileCodecException("The encrypted path could not be decoded.");

        var suite = config.ResolvedCipherSuite;
        var compactCipher = FilteredField(entry.Ciphertext, suite);
        if (entry.PayloadOriginalBytes == 0 && compactCipher.Length == 0)
            return (safePath, []);

        var machine = new CipherMachine(config);
        var decodedSymbols = machine.ProcessMessage(new string(compactCipher));
        var info = new EnigmaStreamCodec.StreamInfo(
            entry.PayloadOriginalBytes, entry.PayloadStoredBytes,
            PayloadCodecExtensions.Resolve(entry.PayloadCodec, entry.PayloadCompressed));
        var payload = UnpackEntryPayload(decodedSymbols, info, suite);
        return (safePath, payload);
    }

    // ---- I/O helpers (folder <-> container) ----

    /// <summary>Walk a folder and build a container. Symlinks/reparse points are skipped.
    /// Encodes one file at a time (parallel when multiple cores are available).</summary>
    public static byte[] CreateContainer(
        string directory,
        EnigmaConfiguration baseConfiguration,
        ContainerProgressHandler? onProgress = null)
    {
        var baseValidated = baseConfiguration.Validated();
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

        var entries = ParallelContainerEncode.Map(candidates, onProgress, null, (candidate, _) =>
        {
            var data = File.ReadAllBytes(candidate.FilePath);
            return EncodeEntry(candidate.SafeRelativePath, data, baseValidated);
        }).ToList();

        string? encryptedLabel = null;
        EnigmaConfiguration? labelConfiguration = null;
        var folderName = Path.GetFileName(root.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
        if (!string.IsNullOrEmpty(folderName))
        {
            var encoded = EncodeLabel(folderName, baseValidated);
            encryptedLabel = encoded.Encrypted;
            labelConfiguration = encoded.Configuration;
        }

        var container = new EnigmaVaultContainer
        {
            Version = ResolvedContainerVersion(baseValidated),
            CreatedAt = DateTime.UtcNow,
            EncryptedLabel = encryptedLabel,
            LabelConfiguration = labelConfiguration,
            EntryCount = entries.Count,
            Entries = entries
        };
        return Serialize(container);
    }

    /// <summary>Decrypt a container and write its files under <paramref name="directory"/>,
    /// rebuilding the tree. Refuses any entry that would escape the target directory.</summary>
    public static List<string> ExtractContainer(
        byte[] data,
        string directory,
        ContainerProgressHandler? onProgress = null)
    {
        var container = Decode(data);
        var root = Path.GetFullPath(directory);
        Directory.CreateDirectory(root);

        var written = new List<string>(container.Entries.Count);
        var seenPaths = new HashSet<string>();
        for (var index = 0; index < container.Entries.Count; index++)
        {
            var entry = container.Entries[index];
            var (relPath, bytes) = DecodeEntry(entry);
            if (!seenPaths.Add(relPath))
                throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");

            var nativeRel = relPath.Replace('/', Path.DirectorySeparatorChar);
            var target = Path.GetFullPath(Path.Combine(root, nativeRel));

            if (!IsContained(target, root))
                throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");

            if (File.Exists(target))
                throw new EnigmaFileCodecException($"Refusing to overwrite existing file: {relPath}.");

            var parent = Path.GetDirectoryName(target);
            if (!string.IsNullOrEmpty(parent))
                Directory.CreateDirectory(parent);

            AtomicFile.WriteAllBytes(target, bytes);
            written.Add(relPath);
            onProgress?.Invoke(index + 1, container.Entries.Count, relPath);
        }
        return written;
    }

    /// <summary>Peek the header version so the app can route an opened <c>.enigma</c>:
    /// 1–3 → <see cref="EnigmaFileCodec.Decrypt"/>, 4 → container extract.</summary>
    public static int PeekVersion(byte[] data) => SplitHeader(data).Version;

    private static bool IsAlpha36Container(int version) =>
        version == EnigmaVaultContainer.Alpha36Version;

    private static bool IsAsciiContainer(int version) =>
        version == EnigmaVaultContainer.AsciiVersion;

    private static int ResolvedContainerVersion(EnigmaConfiguration configuration) =>
        configuration.ResolvedCipherSuite switch
        {
            EnigmaCipherSuite.Ascii => EnigmaVaultContainer.AsciiVersion,
            EnigmaCipherSuite.Alpha36 => EnigmaVaultContainer.Alpha36Version,
            _ => EnigmaVaultContainer.CurrentVersion
        };

    private static string EncodePairBytes(byte[] data, EnigmaCipherSuite suite) =>
        suite switch
        {
            EnigmaCipherSuite.Ascii => Ascii94Codec.EncodeBytes(data),
            EnigmaCipherSuite.Alpha36 => Alpha36Codec.EncodeBytes(data),
            _ => EncodeBytes(data)
        };

    private static byte[]? DecodePairBytes(string symbols, EnigmaCipherSuite suite) =>
        suite switch
        {
            EnigmaCipherSuite.Ascii => Ascii94Codec.DecodeBytes(symbols),
            EnigmaCipherSuite.Alpha36 => Alpha36Codec.DecodeBytes(symbols),
            _ => DecodeLetters(symbols)
        };

    private static (string Payload, EnigmaStreamCodec.StreamInfo Info) PackEntryPayload(byte[] data, EnigmaCipherSuite suite) =>
        suite switch
        {
            EnigmaCipherSuite.Ascii => EnigmaStreamCodec.PackAscii94(data),
            EnigmaCipherSuite.Alpha36 => EnigmaStreamCodec.PackAlpha36(data),
            _ => EnigmaStreamCodec.Pack(data)
        };

    private static byte[] UnpackEntryPayload(string symbols, EnigmaStreamCodec.StreamInfo info, EnigmaCipherSuite suite) =>
        suite switch
        {
            EnigmaCipherSuite.Ascii => EnigmaStreamCodec.UnpackAscii94(symbols, info),
            EnigmaCipherSuite.Alpha36 => EnigmaStreamCodec.UnpackAlpha36(symbols, info),
            _ => EnigmaStreamCodec.Unpack(symbols, info)
        };

    private static char[] FilteredField(string value, EnigmaCipherSuite suite) =>
        suite switch
        {
            EnigmaCipherSuite.Ascii => value.Where(Ascii94Letters.IsValidSymbol).ToArray(),
            EnigmaCipherSuite.Alpha36 => value.Where(Alpha36Letters.IsValidSymbol).ToArray(),
            _ => value.Where(char.IsLetter).ToArray()
        };

    private static bool IsValidSymbolField(string value, EnigmaCipherSuite suite) =>
        suite switch
        {
            EnigmaCipherSuite.Ascii => EnigmaValidation.IsValidAscii94Field(value),
            EnigmaCipherSuite.Alpha36 => EnigmaValidation.IsValidAlpha36Field(value),
            _ => EnigmaValidation.IsValidLetterField(value)
        };

    private static void ValidateContainerContents(EnigmaVaultContainer container)
    {
        var suite = IsAsciiContainer(container.Version) ? EnigmaCipherSuite.Ascii
            : IsAlpha36Container(container.Version) ? EnigmaCipherSuite.Alpha36
            : EnigmaCipherSuite.Classic;
        var alpha36 = suite == EnigmaCipherSuite.Alpha36;
        var ascii = suite == EnigmaCipherSuite.Ascii;
        if ((container.Version != EnigmaVaultContainer.CurrentVersion
                && container.Version != EnigmaVaultContainer.Alpha36Version
                && container.Version != EnigmaVaultContainer.AsciiVersion)
            || container.Entries is null
            || container.EntryCount != container.Entries.Count)
        {
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
        }
        // suite used for field validation below

        EnigmaValidation.ValidateContainerEntryCount(container.EntryCount);

        if (!string.IsNullOrEmpty(container.EncryptedLabel))
        {
            if (container.LabelConfiguration is null
                || FilteredField(container.EncryptedLabel, suite).Length == 0
                || !IsValidSymbolField(container.EncryptedLabel, suite))
            {
                throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
            }
        }
        else if (container.LabelConfiguration is not null)
        {
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
        }

        var decodedPaths = new HashSet<string>();
        foreach (var entry in container.Entries)
        {
            if (FilteredField(entry.EncryptedPath, suite).Length == 0
                || !IsValidSymbolField(entry.EncryptedPath, suite)
                || !IsValidSymbolField(entry.Ciphertext, suite))
            {
                throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
            }

            if (ascii && !entry.Configuration.IsAscii)
                throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
            if (alpha36 && !entry.Configuration.IsAlpha36)
                throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");

            EnigmaValidation.ValidatePayloadMetadata(entry.PayloadOriginalBytes, entry.PayloadStoredBytes);

            var path = DecodePath(entry);
            var safePath = SanitizeRelativePath(path)
                ?? throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
            if (!decodedPaths.Add(safePath))
                throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
        }
    }

    // ---- label + entry encode / path decode ----

    private static EnigmaConfiguration CloneWithRandomPositions(EnigmaConfiguration baseValidated) =>
        new EnigmaConfiguration
        {
            CipherSuite = baseValidated.CipherSuite,
            Mode = baseValidated.Mode,
            RotorNames = new List<string>(baseValidated.RotorNames),
            Reflector = baseValidated.Reflector,
            Rings = baseValidated.Rings,
            Positions = RandomPositions(baseValidated.RotorNames.Count, baseValidated.ResolvedCipherSuite),
            PlugPairs = new List<string>(baseValidated.PlugPairs)
        }.Validated();

    private static (string Encrypted, EnigmaConfiguration Configuration) EncodeLabel(
        string folderName,
        EnigmaConfiguration baseValidated)
    {
        var config = CloneWithRandomPositions(baseValidated);
        var sanitized = EnigmaValidation.SanitizedFilename(folderName);
        var machine = new CipherMachine(config);
        var encoded = EncodePairBytes(Encoding.UTF8.GetBytes(sanitized), config.ResolvedCipherSuite);
        var encrypted = machine.ProcessMessage(encoded);
        return (encrypted, config);
    }

    private static string DecodeLabel(EnigmaVaultContainer container)
    {
        if (string.IsNullOrEmpty(container.EncryptedLabel) || container.LabelConfiguration is null)
            throw new EnigmaFileCodecException("The encrypted folder name could not be decoded.");

        var config = container.LabelConfiguration.Validated();
        var suite = config.ResolvedCipherSuite;
        var compact = new string(FilteredField(container.EncryptedLabel, suite));
        if (compact.Length == 0)
            throw new EnigmaFileCodecException("The encrypted folder name could not be decoded.");

        var machine = new CipherMachine(config);
        var decoded = machine.ProcessMessage(compact);
        var bytes = DecodePairBytes(decoded, suite);
        if (bytes is null)
            throw new EnigmaFileCodecException("The encrypted folder name could not be decoded.");
        return EnigmaValidation.SanitizedFilename(EnigmaLetters.DecodeUtf8Filename(bytes)
            ?? throw new EnigmaFileCodecException("The encrypted folder name could not be decoded."));
    }

    private static EnigmaVaultEntry EncodeEntry(string path, byte[] data, EnigmaConfiguration baseValidated)
    {
        var relPath = SanitizeRelativePath(path)
            ?? throw new EnigmaFileCodecException("The encrypted path could not be decoded.");

        var config = CloneWithRandomPositions(baseValidated);
        var machine = new CipherMachine(config);
        var encodedPath = EncodePairBytes(Encoding.UTF8.GetBytes(relPath), config.ResolvedCipherSuite);
        var encryptedPath = machine.ProcessMessage(encodedPath);
        machine.Reset(config);

        var (packed, info) = PackEntryPayload(data, config.ResolvedCipherSuite);
        var ciphertext = data.Length == 0 ? "" : machine.ProcessMessage(packed);

        return new EnigmaVaultEntry
        {
            EncryptedPath = encryptedPath,
            Configuration = config,
            Ciphertext = ciphertext,
            PayloadOriginalBytes = info.OriginalBytes,
            PayloadStoredBytes = info.StoredBytes,
            PayloadCompressed = info.Compressed,
            PayloadCodec = info.Codec.ToJsonField()
        };
    }

    private static string DecodePath(EnigmaVaultEntry entry)
    {
        var config = entry.Configuration.Validated();
        var suite = config.ResolvedCipherSuite;
        var compact = new string(FilteredField(entry.EncryptedPath, suite));
        if (compact.Length == 0)
            throw new EnigmaFileCodecException("The encrypted path could not be decoded.");

        var machine = new CipherMachine(config);
        var decoded = machine.ProcessMessage(compact);
        var bytes = DecodePairBytes(decoded, suite);
        if (bytes is null)
            throw new EnigmaFileCodecException("The encrypted path could not be decoded.");
        return EnigmaLetters.DecodeUtf8Filename(bytes)
            ?? throw new EnigmaFileCodecException("The encrypted path could not be decoded.");
    }

    // ---- path safety ----

    /// <summary>Normalize a raw path to a clean relative forward-slash path, or null if it
    /// is empty or attempts traversal. Each segment is stripped of control/forbidden
    /// characters; any <c>..</c> segment rejects the whole path.</summary>
    public static string? SanitizeRelativePath(string raw)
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

    private static bool IsContained(string target, string root)
    {
        var normalizedRoot = root.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        return string.Equals(target, root.TrimEnd(Path.DirectorySeparatorChar), StringComparison.Ordinal)
            || target.StartsWith(normalizedRoot, StringComparison.Ordinal);
    }

    private static string RandomPositions(int count, EnigmaCipherSuite suite = EnigmaCipherSuite.Classic)
    {
        var chars = new char[count];
        for (var i = 0; i < count; i++)
        {
            chars[i] = suite switch
            {
                EnigmaCipherSuite.Ascii => Ascii94Letters.IndexToChar(Random.Shared.Next(Ascii94Letters.AlphabetSize)),
                EnigmaCipherSuite.Alpha36 => Alpha36Letters.IndexToChar(Random.Shared.Next(Alpha36Letters.AlphabetSize)),
                _ => (char)('A' + Random.Shared.Next(26))
            };
        }
        return new string(chars);
    }

    // ---- header + serialization ----

    private static byte[] Serialize(EnigmaVaultContainer container)
    {
        var json = JsonSerializer.Serialize(container, EnigmaJson.CompactArchiveOptions);
        var header = $"{EnigmaVaultFile.Magic} v{container.Version}\n";
        return Encoding.UTF8.GetBytes(header + json);
    }

    private static (int Version, string Json) SplitHeader(byte[] data)
    {
        var text = Encoding.UTF8.GetString(data);
        if (text.Length > 0 && text[0] == '\uFEFF')
            text = text[1..];

        var newlineIndex = text.IndexOf('\n');
        if (newlineIndex < 0)
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");

        var header = text[..newlineIndex];
        var parts = header.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length != 2
            || parts[0] != EnigmaVaultFile.Magic
            || !parts[1].StartsWith("v", StringComparison.Ordinal)
            || !int.TryParse(parts[1][1..], out var version))
        {
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
        }
        return (version, text[(newlineIndex + 1)..]);
    }

    // ---- pair codec for paths (2 letters/byte, same scheme as v3 filenames) ----

    private static string EncodeBytes(byte[] data)
    {
        var letters = new char[data.Length * 2];
        for (var i = 0; i < data.Length; i++)
        {
            letters[i * 2] = EnigmaLetters.IndexToChar(data[i] / 26);
            letters[i * 2 + 1] = EnigmaLetters.IndexToChar(data[i] % 26);
        }
        return new string(letters);
    }

    private static byte[]? DecodeLetters(string letters)
    {
        var filtered = new string(letters.Where(char.IsLetter).ToArray());
        if (filtered.Length % 2 != 0)
            return null;

        var output = new byte[filtered.Length / 2];
        for (var i = 0; i < filtered.Length; i += 2)
        {
            if (!EnigmaLetters.IsAsciiLetter(filtered[i]) || !EnigmaLetters.IsAsciiLetter(filtered[i + 1]))
                return null;

            var value = EnigmaLetters.CharToIndex(filtered[i]) * 26 + EnigmaLetters.CharToIndex(filtered[i + 1]);
            if (value > 255)
                return null;
            output[i / 2] = (byte)value;
        }
        return output;
    }
}
