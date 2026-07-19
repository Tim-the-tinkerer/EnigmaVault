using System.Text;
using System.Text.Json;

namespace EnigmaVault.Core;

/// <summary>
/// Encodes and decodes v6/v14 secure containers: a password-protected folder. One password
/// derives one AES key + one Enigma config for the whole container; each file runs
/// through the Enigma then AES-256-GCM, and paths/label are AES-sealed. Produces files
/// interchangeable with the Swift <c>EnigmaSecureContainerCodec</c>.
/// </summary>
public static class EnigmaSecureContainerCodec
{
    private const string PairForbidden = "\\/:*?\"<>|";
    private static readonly HashSet<string> WindowsReserved = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    };

    // ---- encrypt ----

    public static byte[] Encrypt(
        IReadOnlyList<(string Path, byte[] Data)> files,
        string folderName,
        string password,
        int iterations = EnigmaCrypto.DefaultIterations,
        EnigmaCipherSuite cipherSuite = EnigmaCipherSuite.Classic)
    {
        if (string.IsNullOrEmpty(password))
            throw new EnigmaCryptoException("A password is required.");

        EnigmaValidation.ValidateContainerEntryCount(files.Count);
        if (files.Count == 0)
            throw new EnigmaFileCodecException("The folder contains no encryptable files.");

        var archiveVersion = ResolvedSecureVersion(cipherSuite);
        var salt = EnigmaCrypto.RandomSalt();
        var secrets = EnigmaCrypto.DeriveSecrets(password, salt, iterations, cipherSuite);

        var entries = new List<EnigmaSecureEntry>(files.Count);
        var seenPaths = new HashSet<string>();
        foreach (var (path, data) in files)
        {
            var rel = SanitizeRelativePath(path)
                ?? throw new EnigmaFileCodecException("The encrypted path could not be decoded.");
            if (!seenPaths.Add(rel))
                throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");

            entries.Add(EncodeEntry(rel, data, secrets, archiveVersion, cipherSuite));
        }

        var labelBlob = EnigmaCrypto.Seal(
            Encoding.UTF8.GetBytes(folderName), secrets.AesKey, EnigmaCrypto.RandomNonce(),
            LabelAad(archiveVersion));

        var container = new EnigmaSecureContainer
        {
            Version = archiveVersion,
            CreatedAt = DateTime.UtcNow,
            KdfIterations = iterations,
            Salt = Convert.ToBase64String(salt),
            EncryptedLabel = Convert.ToBase64String(labelBlob),
            EntryCount = entries.Count,
            Entries = entries
        };
        return Serialize(container);
    }

    public static byte[] CreateContainer(
        string directory,
        string password,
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

        var entries = ParallelContainerEncode.Map(candidates, onProgress, null, (candidate, _) =>
        {
            var data = File.ReadAllBytes(candidate.FilePath);
            return EncodeEntry(candidate.SafeRelativePath, data, secrets, archiveVersion, cipherSuite);
        }).ToList();

        var folderName = new DirectoryInfo(root).Name;
        var labelBlob = EnigmaCrypto.Seal(
            Encoding.UTF8.GetBytes(folderName), secrets.AesKey, EnigmaCrypto.RandomNonce(),
            LabelAad(archiveVersion));

        var container = new EnigmaSecureContainer
        {
            Version = archiveVersion,
            CreatedAt = DateTime.UtcNow,
            KdfIterations = iterations,
            Salt = Convert.ToBase64String(salt),
            EncryptedLabel = Convert.ToBase64String(labelBlob),
            EntryCount = entries.Count,
            Entries = entries
        };
        return Serialize(container);
    }

    // ---- read ----

    public static EnigmaSecureContainer Decode(byte[] data)
    {
        EnigmaValidation.ValidateArchiveDataSize(data.Length);
        var (version, json) = SplitHeader(data);
        if (version != EnigmaSecureContainer.CurrentVersion
            && version != EnigmaSecureContainer.Alpha36Version)
            throw new EnigmaFileCodecException($"Unsupported EnigmaVault format version: {version}.");

        EnigmaSecureContainer container;
        try
        {
            container = JsonSerializer.Deserialize<EnigmaSecureContainer>(json, EnigmaJson.ArchiveOptions)
                ?? throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
        }
        catch (JsonException)
        {
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
        }

        if (container.Version != version
            || (container.Version != EnigmaSecureContainer.CurrentVersion
                && container.Version != EnigmaSecureContainer.Alpha36Version)
            || container.Entries is null
            || container.EntryCount != container.Entries.Count)
        {
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
        }

        EnigmaValidation.ValidateContainerEntryCount(container.EntryCount);
        EnigmaValidation.ValidateKdfIterations(container.KdfIterations);
        return container;
    }

    /// <summary>Decrypt the folder label. Throws <see cref="EnigmaCryptoException"/> on a wrong password.</summary>
    public static string FolderName(byte[] data, string password)
    {
        var container = Decode(data);
        var secrets = SecretsFor(container, password);
        var blob = Convert.FromBase64String(container.EncryptedLabel);
        var bytes = EnigmaCrypto.Open(blob, secrets.AesKey, LabelAad(container.Version));
        var name = EnigmaLetters.DecodeUtf8Filename(bytes)
            ?? throw new EnigmaFileCodecException("The encrypted folder name could not be decoded.");
        return EnigmaValidation.SanitizedFilename(name);
    }

    /// <summary>Decrypt just the entry paths (needs the password). For UI listing/preview.</summary>
    public static List<string> ListPaths(byte[] data, string password)
    {
        var container = Decode(data);
        var secrets = SecretsFor(container, password);
        var paths = new List<string>(container.Entries.Count);
        foreach (var entry in container.Entries)
        {
            var blob = Convert.FromBase64String(entry.EncryptedPath);
            var bytes = EnigmaCrypto.Open(blob, secrets.AesKey, PathAad(container.Version));
            paths.Add(EnigmaLetters.DecodeUtf8Filename(bytes)
                ?? throw new EnigmaFileCodecException("The encrypted path could not be decoded."));
        }
        return paths;
    }

    /// <summary>Decrypt and write all files under <paramref name="directory"/>, rebuilding the tree.</summary>
    public static List<string> ExtractContainer(
        byte[] data,
        string password,
        string directory,
        ContainerProgressHandler? onProgress = null)
    {
        var container = Decode(data);
        var secrets = SecretsFor(container, password);
        var suite = CipherSuiteFor(container.Version);
        var root = Path.GetFullPath(directory);
        Directory.CreateDirectory(root);

        var written = new List<string>(container.Entries.Count);
        var seenPaths = new HashSet<string>();
        for (var index = 0; index < container.Entries.Count; index++)
        {
            var entry = container.Entries[index];
            var pathBlob = Convert.FromBase64String(entry.EncryptedPath);
            var pathBytes = EnigmaCrypto.Open(pathBlob, secrets.AesKey, PathAad(container.Version));
            var rawPath = EnigmaLetters.DecodeUtf8Filename(pathBytes)
                ?? throw new EnigmaFileCodecException("The encrypted path could not be decoded.");
            var rel = SanitizeRelativePath(rawPath)
                ?? throw new EnigmaFileCodecException("The encrypted path could not be decoded.");

            var payloadBlob = Convert.FromBase64String(entry.Payload);
            var enigmaCipherBytes = EnigmaCrypto.Open(
                payloadBlob, secrets.AesKey, BodyAad(rel, container.Version));
            var enigmaCipher = Encoding.UTF8.GetString(enigmaCipherBytes);

            if (!seenPaths.Add(rel))
                throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");

            var nativeRel = rel.Replace('/', Path.DirectorySeparatorChar);
            var target = Path.GetFullPath(Path.Combine(root, nativeRel));
            if (!IsContained(target, root))
                throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");

            if (File.Exists(target))
                throw new EnigmaFileCodecException($"Refusing to overwrite existing file: {rel}.");

            byte[] bytes;
            var compactCipher = CompactCiphertext(enigmaCipher, suite);
            if (entry.PayloadOriginalBytes == 0 && compactCipher.Length == 0)
            {
                bytes = [];
            }
            else
            {
                var machine = new CipherMachine(secrets.Configuration);
                var packed = machine.ProcessMessage(compactCipher);
                var info = new EnigmaStreamCodec.StreamInfo(
                    entry.PayloadOriginalBytes, entry.PayloadStoredBytes,
                    PayloadCodecExtensions.Resolve(entry.PayloadCodec, entry.PayloadCompressed));
                bytes = suite == EnigmaCipherSuite.Alpha36
                    ? EnigmaStreamCodec.UnpackAlpha36(packed, info)
                    : EnigmaStreamCodec.Unpack(packed, info);
            }

            var parent = Path.GetDirectoryName(target);
            if (!string.IsNullOrEmpty(parent))
                Directory.CreateDirectory(parent);

            AtomicFile.WriteAllBytes(target, bytes);
            written.Add(rel);
            onProgress?.Invoke(index + 1, container.Entries.Count, rel);
        }
        return written;
    }

    public static int PeekVersion(byte[] data) => SplitHeader(data).Version;

    public static bool IsSecureContainer(byte[] data)
    {
        try
        {
            var version = PeekVersion(data);
            return version == EnigmaSecureContainer.CurrentVersion
                || version == EnigmaSecureContainer.Alpha36Version;
        }
        catch (EnigmaFileCodecException) { return false; }
    }

    /// <summary>A neutral random A–Z basename (with extension) for the save dialog — a
    /// secure container's on-disk name reveals nothing about the folder it holds.</summary>
    public static string SuggestedContainerFilename() =>
        RandomBasename() + "." + EnigmaVaultFile.FileExtension;

    private static string RandomBasename(int length = 24)
    {
        var chars = new char[length];
        for (var i = 0; i < length; i++)
            chars[i] = (char)('A' + Random.Shared.Next(26));
        return new string(chars);
    }

    private static EnigmaSecureEntry EncodeEntry(
        string rel,
        byte[] data,
        EnigmaCrypto.DerivedSecrets secrets,
        int version,
        EnigmaCipherSuite suite)
    {
        var (packed, info) = suite == EnigmaCipherSuite.Alpha36
            ? EnigmaStreamCodec.PackAlpha36(data)
            : EnigmaStreamCodec.Pack(data);
        var machine = new CipherMachine(secrets.Configuration);
        var enigmaCipher = data.Length == 0 ? "" : machine.ProcessMessage(packed);
        var payloadBlob = EnigmaCrypto.Seal(
            Encoding.UTF8.GetBytes(enigmaCipher), secrets.AesKey, EnigmaCrypto.RandomNonce(),
            BodyAad(rel, version));
        var pathBlob = EnigmaCrypto.Seal(
            Encoding.UTF8.GetBytes(rel), secrets.AesKey, EnigmaCrypto.RandomNonce(),
            PathAad(version));
        return new EnigmaSecureEntry
        {
            EncryptedPath = Convert.ToBase64String(pathBlob),
            PayloadOriginalBytes = info.OriginalBytes,
            PayloadStoredBytes = info.StoredBytes,
            PayloadCompressed = info.Compressed,
            PayloadCodec = info.Codec.ToJsonField(),
            Payload = Convert.ToBase64String(payloadBlob)
        };
    }

    // ---- secrets / suite ----

    private static EnigmaCrypto.DerivedSecrets SecretsFor(EnigmaSecureContainer container, string password)
    {
        EnigmaValidation.ValidateKdfIterations(container.KdfIterations);
        byte[] salt;
        try { salt = Convert.FromBase64String(container.Salt); }
        catch (FormatException) { throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container."); }
        return EnigmaCrypto.DeriveSecrets(
            password, salt, container.KdfIterations, CipherSuiteFor(container.Version));
    }

    private static int ResolvedSecureVersion(EnigmaCipherSuite suite) =>
        suite == EnigmaCipherSuite.Alpha36
            ? EnigmaSecureContainer.Alpha36Version
            : EnigmaSecureContainer.CurrentVersion;

    private static EnigmaCipherSuite CipherSuiteFor(int version) =>
        version == EnigmaSecureContainer.Alpha36Version
            ? EnigmaCipherSuite.Alpha36
            : EnigmaCipherSuite.Classic;

    private static string CompactCiphertext(string text, EnigmaCipherSuite suite) =>
        suite == EnigmaCipherSuite.Alpha36
            ? new string(text.Where(Alpha36Letters.IsValidSymbol).ToArray())
            : new string(text.Where(char.IsLetter).ToArray());

    // ---- AAD ----

    private static byte[] PathAad(int version) => Encoding.UTF8.GetBytes($"EVv{version}-path");
    private static byte[] LabelAad(int version) => Encoding.UTF8.GetBytes($"EVv{version}-label");
    private static byte[] BodyAad(string relativePath, int version) =>
        Encoding.UTF8.GetBytes($"EVv{version}-body" + relativePath);

    // ---- path safety (self-contained) ----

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
            var safeStem = "file-" + stem.ToLowerInvariant();
            s = string.IsNullOrEmpty(ext) ? safeStem : safeStem + ext;
        }
        return s;
    }

    private static bool IsContained(string target, string root)
    {
        var normalizedRoot = root.TrimEnd(Path.DirectorySeparatorChar) + Path.DirectorySeparatorChar;
        return string.Equals(target, root.TrimEnd(Path.DirectorySeparatorChar), StringComparison.Ordinal)
            || target.StartsWith(normalizedRoot, StringComparison.Ordinal);
    }

    // ---- header + serialization ----

    private static byte[] Serialize(EnigmaSecureContainer container)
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
}
