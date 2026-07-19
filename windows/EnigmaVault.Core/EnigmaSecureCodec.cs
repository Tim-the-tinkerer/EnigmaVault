using System.Text;
using System.Text.Json;

namespace EnigmaVault.Core;

/// <summary>
/// Encodes and decodes v5/v13 secure files (Option B): the Enigma runs on the payload with
/// settings derived from the password, then AES-256-GCM seals and authenticates the result.
/// No machine configuration is stored. Produces files interchangeable with the Swift
/// <c>EnigmaSecureCodec</c>.
/// </summary>
public static class EnigmaSecureCodec
{
    public static EnigmaEncryptResult EncryptFromFile(
        string inputPath,
        string originalFilename,
        string password,
        bool encryptFilename,
        int iterations = EnigmaCrypto.DefaultIterations,
        EnigmaCipherSuite cipherSuite = EnigmaCipherSuite.Classic)
    {
        if (string.IsNullOrEmpty(password))
            throw new EnigmaCryptoException("A password is required.");

        var byteCount = checked((int)new FileInfo(inputPath).Length);
        EnigmaValidation.ValidatePayloadMetadata(byteCount, byteCount);
        var sanitized = EnigmaValidation.SanitizedFilename(originalFilename);
        var archiveVersion = ResolvedSecureVersion(cipherSuite);
        var salt = EnigmaCrypto.RandomSalt();
        var secrets = EnigmaCrypto.DeriveSecrets(password, salt, iterations, cipherSuite);

        var (packed, info) = PackPayloadFromFile(inputPath, cipherSuite);
        var machine = new CipherMachine(secrets.Configuration);
        var enigmaCipher = byteCount == 0 ? "" : machine.ProcessMessageInChunks(packed);

        var aad = PayloadAad(archiveVersion, encryptFilename, encryptFilename ? null : sanitized);
        var payloadBlob = EnigmaCrypto.Seal(
            Encoding.UTF8.GetBytes(enigmaCipher), secrets.AesKey, EnigmaCrypto.RandomNonce(), aad);

        string? filenameField = null;
        string? encryptedFilenameField = null;
        if (encryptFilename)
        {
            var nameBlob = EnigmaCrypto.Seal(
                Encoding.UTF8.GetBytes(sanitized), secrets.AesKey, EnigmaCrypto.RandomNonce(),
                NameAad(archiveVersion));
            encryptedFilenameField = Convert.ToBase64String(nameBlob);
        }
        else
        {
            filenameField = sanitized;
        }

        var archive = new EnigmaSecureFile
        {
            Version = archiveVersion,
            CreatedAt = DateTime.UtcNow,
            KdfIterations = iterations,
            Salt = Convert.ToBase64String(salt),
            FilenameEncrypted = encryptFilename,
            Filename = filenameField,
            EncryptedFilename = encryptedFilenameField,
            PayloadOriginalBytes = info.OriginalBytes,
            PayloadStoredBytes = info.StoredBytes,
            PayloadCompressed = info.Compressed,
            PayloadCodec = info.Codec.ToJsonField(),
            Payload = Convert.ToBase64String(payloadBlob)
        };

        return new EnigmaEncryptResult
        {
            Data = Serialize(archive),
            EncryptedDiskFilename = RandomBasename()
        };
    }

    /// <summary>Encrypt with a passphrase. Enigma (derived settings) first, then AES-256-GCM.</summary>
    public static EnigmaEncryptResult Encrypt(
        byte[] data,
        string originalFilename,
        string password,
        bool encryptFilename,
        int iterations = EnigmaCrypto.DefaultIterations,
        EnigmaCipherSuite cipherSuite = EnigmaCipherSuite.Classic)
    {
        if (string.IsNullOrEmpty(password))
            throw new EnigmaCryptoException("A password is required.");

        var sanitized = EnigmaValidation.SanitizedFilename(originalFilename);
        var archiveVersion = ResolvedSecureVersion(cipherSuite);
        var salt = EnigmaCrypto.RandomSalt();
        var secrets = EnigmaCrypto.DeriveSecrets(password, salt, iterations, cipherSuite);

        // Inner Enigma layer (settings derived from the password).
        var (packed, info) = PackPayload(data, cipherSuite);
        var machine = new CipherMachine(secrets.Configuration);
        var enigmaCipher = data.Length == 0 ? "" : machine.ProcessMessageInChunks(packed);

        // Outer AES-GCM layer for the payload.
        var aad = PayloadAad(archiveVersion, encryptFilename, encryptFilename ? null : sanitized);
        var payloadBlob = EnigmaCrypto.Seal(
            Encoding.UTF8.GetBytes(enigmaCipher), secrets.AesKey, EnigmaCrypto.RandomNonce(), aad);

        // Filename (sealed or in the clear, per the toggle).
        string? filenameField = null;
        string? encryptedFilenameField = null;
        if (encryptFilename)
        {
            var nameBlob = EnigmaCrypto.Seal(
                Encoding.UTF8.GetBytes(sanitized), secrets.AesKey, EnigmaCrypto.RandomNonce(),
                NameAad(archiveVersion));
            encryptedFilenameField = Convert.ToBase64String(nameBlob);
        }
        else
        {
            filenameField = sanitized;
        }

        var archive = new EnigmaSecureFile
        {
            Version = archiveVersion,
            CreatedAt = DateTime.UtcNow,
            KdfIterations = iterations,
            Salt = Convert.ToBase64String(salt),
            FilenameEncrypted = encryptFilename,
            Filename = filenameField,
            EncryptedFilename = encryptedFilenameField,
            PayloadOriginalBytes = info.OriginalBytes,
            PayloadStoredBytes = info.StoredBytes,
            PayloadCompressed = info.Compressed,
            PayloadCodec = info.Codec.ToJsonField(),
            Payload = Convert.ToBase64String(payloadBlob)
        };

        return new EnigmaEncryptResult
        {
            Data = Serialize(archive),
            EncryptedDiskFilename = RandomBasename()
        };
    }

    /// <summary>Decrypt a v5/v13 file. Throws <see cref="EnigmaCryptoException"/> on a wrong password.</summary>
    public static (byte[] Payload, string Filename, EnigmaConfiguration Configuration) Decrypt(byte[] data, string password)
    {
        var archive = DecodeSecure(data);
        EnigmaValidation.ValidateKdfIterations(archive.KdfIterations);

        byte[] salt;
        try { salt = Convert.FromBase64String(archive.Salt); }
        catch (FormatException) { throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive."); }

        var suite = CipherSuiteFor(archive.Version);
        var secrets = EnigmaCrypto.DeriveSecrets(password, salt, archive.KdfIterations, suite);

        // Filename.
        string filename;
        if (archive.FilenameEncrypted)
        {
            if (archive.EncryptedFilename is null)
                throw new EnigmaFileCodecException("The encrypted filename could not be decoded.");
            var nameBlob = Convert.FromBase64String(archive.EncryptedFilename);
            var nameBytes = EnigmaCrypto.Open(nameBlob, secrets.AesKey, NameAad(archive.Version));
            var name = EnigmaLetters.DecodeUtf8Filename(nameBytes)
                ?? throw new EnigmaFileCodecException("The encrypted filename could not be decoded.");
            filename = EnigmaValidation.SanitizedFilename(name);
        }
        else
        {
            filename = EnigmaValidation.SanitizedFilename(archive.Filename ?? "decrypted-file");
        }

        // Payload — AES-GCM verifies the password (and bound filename) before Enigma runs.
        var aad = PayloadAad(archive.Version, archive.FilenameEncrypted, archive.FilenameEncrypted ? null : archive.Filename);
        var payloadBlob = Convert.FromBase64String(archive.Payload);
        var enigmaCipherBytes = EnigmaCrypto.Open(payloadBlob, secrets.AesKey, aad);
        var enigmaCipher = Encoding.UTF8.GetString(enigmaCipherBytes);

        var compactCipher = CompactCiphertext(enigmaCipher, suite);
        if (archive.PayloadOriginalBytes == 0 && compactCipher.Length == 0)
            return ([], filename, secrets.Configuration);

        var machine = new CipherMachine(secrets.Configuration);
        var packed = machine.ProcessMessageInChunks(compactCipher);
        var info = new EnigmaStreamCodec.StreamInfo(
            archive.PayloadOriginalBytes, archive.PayloadStoredBytes,
            PayloadCodecExtensions.Resolve(archive.PayloadCodec, archive.PayloadCompressed));
        var payload = UnpackPayload(packed, info, suite);
        return (payload, filename, secrets.Configuration);
    }

    public static (string Filename, EnigmaConfiguration Configuration, int PayloadOriginalBytes) DecryptPreview(
        byte[] data,
        string password)
    {
        var archive = DecodeSecure(data);
        EnigmaValidation.ValidateKdfIterations(archive.KdfIterations);

        byte[] salt;
        try { salt = Convert.FromBase64String(archive.Salt); }
        catch (FormatException) { throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive."); }

        var suite = CipherSuiteFor(archive.Version);
        var secrets = EnigmaCrypto.DeriveSecrets(password, salt, archive.KdfIterations, suite);

        string filename;
        if (archive.FilenameEncrypted)
        {
            if (archive.EncryptedFilename is null)
                throw new EnigmaFileCodecException("The encrypted filename could not be decoded.");
            var nameBlob = Convert.FromBase64String(archive.EncryptedFilename);
            var nameBytes = EnigmaCrypto.Open(nameBlob, secrets.AesKey, NameAad(archive.Version));
            var name = EnigmaLetters.DecodeUtf8Filename(nameBytes)
                ?? throw new EnigmaFileCodecException("The encrypted filename could not be decoded.");
            filename = EnigmaValidation.SanitizedFilename(name);
        }
        else
        {
            filename = EnigmaValidation.SanitizedFilename(archive.Filename ?? "decrypted-file");
        }

        return (filename, secrets.Configuration, archive.PayloadOriginalBytes);
    }

    public static (string Filename, EnigmaConfiguration Configuration, int ByteCount) DecryptPayloadToFile(
        byte[] data,
        string password,
        string destinationPath,
        OperationCancellation? cancellation = null)
    {
        OperationCancel.Check(cancellation);
        var archive = DecodeSecure(data);
        EnigmaValidation.ValidateKdfIterations(archive.KdfIterations);

        byte[] salt;
        try { salt = Convert.FromBase64String(archive.Salt); }
        catch (FormatException) { throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive."); }

        var suite = CipherSuiteFor(archive.Version);
        var secrets = EnigmaCrypto.DeriveSecrets(password, salt, archive.KdfIterations, suite);

        string filename;
        if (archive.FilenameEncrypted)
        {
            if (archive.EncryptedFilename is null)
                throw new EnigmaFileCodecException("The encrypted filename could not be decoded.");
            var nameBlob = Convert.FromBase64String(archive.EncryptedFilename);
            var nameBytes = EnigmaCrypto.Open(nameBlob, secrets.AesKey, NameAad(archive.Version));
            var name = EnigmaLetters.DecodeUtf8Filename(nameBytes)
                ?? throw new EnigmaFileCodecException("The encrypted filename could not be decoded.");
            filename = EnigmaValidation.SanitizedFilename(name);
        }
        else
        {
            filename = EnigmaValidation.SanitizedFilename(archive.Filename ?? "decrypted-file");
        }

        var aad = PayloadAad(archive.Version, archive.FilenameEncrypted, archive.FilenameEncrypted ? null : archive.Filename);
        var payloadBlob = Convert.FromBase64String(archive.Payload);
        var enigmaCipherBytes = EnigmaCrypto.Open(payloadBlob, secrets.AesKey, aad);
        var enigmaCipher = Encoding.UTF8.GetString(enigmaCipherBytes);

        var compactCipher = CompactCiphertext(enigmaCipher, suite);
        if (archive.PayloadOriginalBytes == 0 && compactCipher.Length == 0)
        {
            File.WriteAllBytes(destinationPath, []);
            return (filename, secrets.Configuration, 0);
        }

        OperationCancel.Check(cancellation);
        var machine = new CipherMachine(secrets.Configuration);
        var packed = machine.ProcessMessageInChunks(compactCipher, cancellation: cancellation);
        var info = new EnigmaStreamCodec.StreamInfo(
            archive.PayloadOriginalBytes, archive.PayloadStoredBytes,
            PayloadCodecExtensions.Resolve(archive.PayloadCodec, archive.PayloadCompressed));

        if (EnigmaStreamCodec.ShouldPackInChunks(archive.PayloadOriginalBytes))
        {
            if (EnigmaStreamCodec.ShouldStreamLetterPipeline(archive.PayloadOriginalBytes))
            {
                var lettersPath = Path.Combine(Path.GetTempPath(), $"ev-letters-{Guid.NewGuid():N}");
                try
                {
                    File.WriteAllText(lettersPath, packed);
                    if (suite == EnigmaCipherSuite.Alpha36)
                        EnigmaStreamCodec.UnpackFromSymbolFile(lettersPath, info, destinationPath, cancellation: cancellation);
                    else
                        EnigmaStreamCodec.UnpackFromLetterFile(lettersPath, info, destinationPath, cancellation: cancellation);
                }
                finally
                {
                    if (File.Exists(lettersPath))
                        File.Delete(lettersPath);
                }
            }
            else if (suite == EnigmaCipherSuite.Alpha36)
            {
                AtomicFile.WriteAllBytes(destinationPath, EnigmaStreamCodec.UnpackAlpha36(packed, info));
            }
            else
            {
                EnigmaStreamCodec.UnpackToFile(packed, info, destinationPath);
            }
            return (filename, secrets.Configuration, archive.PayloadOriginalBytes);
        }

        var payload = UnpackPayload(packed, info, suite);
        AtomicFile.WriteAllBytes(destinationPath, payload);
        return (filename, secrets.Configuration, payload.Length);
    }

    /// <summary>True if <paramref name="data"/> is a v5 or v13 secure file (prompt for a password).</summary>
    public static bool IsSecure(byte[] data)
    {
        try
        {
            var version = PeekVersion(data);
            return version == EnigmaSecureFile.CurrentVersion || version == EnigmaSecureFile.Alpha36Version;
        }
        catch (EnigmaFileCodecException) { return false; }
    }

    public static int PeekVersion(byte[] data) => SplitHeader(data).Version;

    // ---- suite helpers ----

    private static int ResolvedSecureVersion(EnigmaCipherSuite suite) =>
        suite == EnigmaCipherSuite.Alpha36 ? EnigmaSecureFile.Alpha36Version : EnigmaSecureFile.CurrentVersion;

    private static EnigmaCipherSuite CipherSuiteFor(int version) =>
        version == EnigmaSecureFile.Alpha36Version ? EnigmaCipherSuite.Alpha36 : EnigmaCipherSuite.Classic;

    private static (string Packed, EnigmaStreamCodec.StreamInfo Info) PackPayload(byte[] data, EnigmaCipherSuite suite) =>
        suite == EnigmaCipherSuite.Alpha36
            ? EnigmaStreamCodec.PackAlpha36(data)
            : EnigmaStreamCodec.Pack(data);

    private static (string Packed, EnigmaStreamCodec.StreamInfo Info) PackPayloadFromFile(string path, EnigmaCipherSuite suite) =>
        suite == EnigmaCipherSuite.Alpha36
            ? EnigmaStreamCodec.PackAlpha36File(path)
            : EnigmaStreamCodec.PackFile(path);

    private static byte[] UnpackPayload(string symbols, EnigmaStreamCodec.StreamInfo info, EnigmaCipherSuite suite) =>
        suite == EnigmaCipherSuite.Alpha36
            ? EnigmaStreamCodec.UnpackAlpha36(symbols, info)
            : EnigmaStreamCodec.Unpack(symbols, info);

    private static string CompactCiphertext(string text, EnigmaCipherSuite suite) =>
        suite == EnigmaCipherSuite.Alpha36
            ? new string(text.Where(Alpha36Letters.IsValidSymbol).ToArray())
            : new string(text.Where(char.IsLetter).ToArray());

    // ---- AAD ----

    private static byte[] NameAad(int version) => Encoding.UTF8.GetBytes($"EVv{version}-name");

    private static byte[] PayloadAad(int version, bool filenameEncrypted, string? plaintextFilename)
    {
        var prefix = Encoding.UTF8.GetBytes($"EVv{version}");
        var name = (!filenameEncrypted && plaintextFilename != null)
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

    // ---- header + serialization ----

    private static byte[] Serialize(EnigmaSecureFile archive)
    {
        var json = JsonSerializer.Serialize(archive, EnigmaJson.CompactArchiveOptions);
        var header = $"{EnigmaVaultFile.Magic} v{archive.Version}\n";
        return Encoding.UTF8.GetBytes(header + json);
    }

    private static EnigmaSecureFile DecodeSecure(byte[] data)
    {
        EnigmaValidation.ValidateArchiveDataSize(data.Length);
        var (version, json) = SplitHeader(data);
        if (version != EnigmaSecureFile.CurrentVersion && version != EnigmaSecureFile.Alpha36Version)
            throw new EnigmaFileCodecException($"Unsupported EnigmaVault format version: {version}.");

        EnigmaSecureFile archive;
        try
        {
            archive = JsonSerializer.Deserialize<EnigmaSecureFile>(json, EnigmaJson.ArchiveOptions)
                ?? throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");
        }
        catch (JsonException)
        {
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");
        }

        if (archive.Version != version
            || (archive.Version != EnigmaSecureFile.CurrentVersion
                && archive.Version != EnigmaSecureFile.Alpha36Version))
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");

        if (archive.FilenameEncrypted)
        {
            if (archive.EncryptedFilename is null)
                throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");
        }
        else if (archive.Filename is null)
        {
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");
        }
        return archive;
    }

    private static (int Version, string Json) SplitHeader(byte[] data)
    {
        var text = Encoding.UTF8.GetString(data);
        if (text.Length > 0 && text[0] == '\uFEFF')
            text = text[1..];

        var newlineIndex = text.IndexOf('\n');
        if (newlineIndex < 0)
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");

        var header = text[..newlineIndex];
        var parts = header.Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length != 2
            || parts[0] != EnigmaVaultFile.Magic
            || !parts[1].StartsWith("v", StringComparison.Ordinal)
            || !int.TryParse(parts[1][1..], out var version))
        {
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");
        }
        return (version, text[(newlineIndex + 1)..]);
    }
}
