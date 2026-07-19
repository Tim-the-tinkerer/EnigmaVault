using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Konscious.Security.Cryptography; // NuGet: Konscious.Security.Cryptography.Argon2 1.3.1

namespace EnigmaVault.Core;

// EnigmaVault secure mode (no Enigma). AES-256-GCM under an Argon2id-derived key,
// wire-compatible with Enclave 1.7 (ENCLAVE1 v5 / ENCLPKG1 v1) so secure .enigma
// and .enclave archives interoperate. See FORMAT-SECURE.md. Faithful port of
// Enclave's verified, cross-platform core.

public sealed class SecureVaultException : Exception
{
    private SecureVaultException(string m) : base(m) { }
    public static SecureVaultException InvalidFormat() => new("Not a valid secure archive.");
    public static SecureVaultException UnsupportedVersion(byte v) => new($"Unsupported secure version: {v}.");
    public static SecureVaultException UnsupportedKdf(byte id) => new($"Unsupported key-derivation algorithm: {id}.");
    public static SecureVaultException WrongPassword() => new("Decryption failed. Check the password.");
    public static SecureVaultException EmptyPassword() => new("A password is required.");
    public static SecureVaultException PayloadTooLarge() => new("The file exceeds the maximum supported size.");
    public static SecureVaultException KeyDerivationFailed() => new("Key derivation failed.");
}

public enum KdfAlgorithm : byte { Pbkdf2Sha256 = 1, Argon2id = 2 }

public abstract class KdfParams
{
    public abstract byte Id { get; }
    public abstract byte[] EncodeBody();

    public sealed class Pbkdf2 : KdfParams
    {
        public uint Iterations { get; }
        public Pbkdf2(uint iterations) => Iterations = iterations;
        public override byte Id => (byte)KdfAlgorithm.Pbkdf2Sha256;
        public override byte[] EncodeBody() { var b = new byte[4]; BinaryPrimitives.WriteUInt32BigEndian(b, Iterations); return b; }
    }

    public sealed class Argon2 : KdfParams
    {
        public uint MemoryKiB { get; } public uint Iterations { get; } public byte Parallelism { get; }
        public Argon2(uint memoryKiB, uint iterations, byte parallelism)
            { MemoryKiB = memoryKiB; Iterations = iterations; Parallelism = parallelism; }
        public override byte Id => (byte)KdfAlgorithm.Argon2id;
        public override byte[] EncodeBody()
        {
            var b = new byte[9];
            BinaryPrimitives.WriteUInt32BigEndian(b.AsSpan(0, 4), MemoryKiB);
            BinaryPrimitives.WriteUInt32BigEndian(b.AsSpan(4, 4), Iterations);
            b[8] = Parallelism; return b;
        }
    }

    public static KdfParams Argon2idDefault => new Argon2(65_536, 3, 1); // 64 MiB / 3 / 1
    public static KdfParams Pbkdf2Default => new Pbkdf2(600_000);

    public static KdfParams Decode(byte id, byte[] body)
    {
        switch ((KdfAlgorithm)id)
        {
            case KdfAlgorithm.Pbkdf2Sha256:
                if (body.Length != 4) throw SecureVaultException.InvalidFormat();
                uint it = BinaryPrimitives.ReadUInt32BigEndian(body);
                if (it < 1 || it > 100_000_000) throw SecureVaultException.InvalidFormat();
                return new Pbkdf2(it);
            case KdfAlgorithm.Argon2id:
                if (body.Length != 9) throw SecureVaultException.InvalidFormat();
                uint m = BinaryPrimitives.ReadUInt32BigEndian(body.AsSpan(0, 4));
                uint ai = BinaryPrimitives.ReadUInt32BigEndian(body.AsSpan(4, 4));
                byte p = body[8];
                if (ai < 1 || ai > 64 || m < 8 || m > 4_194_304 || p < 1 || p > 8)
                    throw SecureVaultException.InvalidFormat();
                return new Argon2(m, ai, p);
            default: throw SecureVaultException.UnsupportedKdf(id);
        }
    }
}

public readonly record struct SecureEncryptResult(byte[] Data, string DiskFilename);
public readonly record struct SecureDecryptResult(byte[] Payload, string Filename);

public static class SecureVault
{
    public static readonly byte[] Magic = Encoding.ASCII.GetBytes("ENCLAVE1");
    public const byte Version = 5;
    public const byte FlagEncryptFilename = 1;
    public const int SaltLen = 32, NonceLen = 12, TagLen = 16;
    public const int MinSealed = NonceLen + TagLen;

    public static bool IsSecureArchive(ReadOnlySpan<byte> data) => data.StartsWith(Magic);

    // ---- key derivation ----
    public static byte[] DeriveKey(string password, byte[] salt, KdfParams kdf)
    {
        byte[] pwd = Encoding.UTF8.GetBytes(password);
        switch (kdf)
        {
            case KdfParams.Pbkdf2 p:
                return Rfc2898DeriveBytes.Pbkdf2(pwd, salt, (int)p.Iterations, HashAlgorithmName.SHA256, 32);
            case KdfParams.Argon2 a:
                try
                {
                    using var argon2 = new Argon2id(pwd)
                    {
                        Salt = salt,
                        DegreeOfParallelism = a.Parallelism,
                        MemorySize = checked((int)a.MemoryKiB),
                        Iterations = checked((int)a.Iterations)
                    };
                    return argon2.GetBytes(32);
                }
                catch { throw SecureVaultException.KeyDerivationFailed(); }
            default: throw SecureVaultException.KeyDerivationFailed();
        }
    }

    // ---- AES-256-GCM: nonce(12) || ciphertext || tag(16) ----
    private static byte[] Seal(byte[] pt, byte[] key, byte[] aad)
    {
        byte[] nonce = RandomNumberGenerator.GetBytes(NonceLen);
        byte[] ct = new byte[pt.Length], tag = new byte[TagLen];
        using var gcm = new AesGcm(key, TagLen);
        gcm.Encrypt(nonce, pt, ct, tag, aad);
        byte[] blob = new byte[NonceLen + ct.Length + TagLen];
        Buffer.BlockCopy(nonce, 0, blob, 0, NonceLen);
        Buffer.BlockCopy(ct, 0, blob, NonceLen, ct.Length);
        Buffer.BlockCopy(tag, 0, blob, NonceLen + ct.Length, TagLen);
        return blob;
    }

    private static byte[] Open(byte[] blob, byte[] key, byte[] aad)
    {
        if (blob.Length < MinSealed) throw SecureVaultException.WrongPassword();
        byte[] nonce = blob[..NonceLen];
        byte[] tag = blob[^TagLen..];
        byte[] ct = blob[NonceLen..^TagLen];
        byte[] pt = new byte[ct.Length];
        try { using var gcm = new AesGcm(key, TagLen); gcm.Decrypt(nonce, ct, tag, pt, aad); }
        catch { throw SecureVaultException.WrongPassword(); }
        return pt;
    }

    // ---- single-file encrypt / decrypt ----
    public static byte[] Encrypt(byte[] data, string filename, string password,
        bool encryptFilename = true, KdfParams? kdf = null)
    {
        if (string.IsNullOrWhiteSpace(password)) throw SecureVaultException.EmptyPassword();
        kdf ??= KdfParams.Argon2idDefault;
        byte[] salt = RandomNumberGenerator.GetBytes(SaltLen);
        byte[] key = DeriveKey(password, salt, kdf);

        byte[] body = kdf.EncodeBody();
        using var hs = new MemoryStream();
        hs.Write(Magic); hs.WriteByte(Version);
        hs.WriteByte(encryptFilename ? FlagEncryptFilename : (byte)0);
        hs.WriteByte(kdf.Id); hs.WriteByte((byte)body.Length); hs.Write(body); hs.Write(salt);
        byte[] header = hs.ToArray();

        byte[] nameData = Encoding.UTF8.GetBytes(filename);
        byte[] filenameBlob = encryptFilename ? Seal(nameData, key, header) : nameData;
        byte[] contentBlob = Seal(data, key, Concat(header, filenameBlob));

        using var os = new MemoryStream();
        os.Write(header);
        WriteBlob(os, filenameBlob);
        WriteBlob(os, contentBlob);
        return os.ToArray();
    }

    public static SecureDecryptResult Decrypt(byte[] data, string password)
    {
        if (string.IsNullOrWhiteSpace(password)) throw SecureVaultException.EmptyPassword();
        if (!IsSecureArchive(data)) throw SecureVaultException.InvalidFormat();
        int off = Magic.Length;
        byte version = data[off++]; if (version != Version) throw SecureVaultException.UnsupportedVersion(version);
        byte flags = data[off++];
        if ((flags & ~FlagEncryptFilename) != 0) throw SecureVaultException.InvalidFormat();
        bool encName = (flags & FlagEncryptFilename) != 0;
        byte kdfId = data[off++]; int bodyLen = data[off++];
        byte[] body = data[off..(off + bodyLen)]; off += bodyLen;
        KdfParams kdf = KdfParams.Decode(kdfId, body);
        byte[] salt = data[off..(off + SaltLen)]; off += SaltLen;
        byte[] header = data[..off];
        byte[] key = DeriveKey(password, salt, kdf);

        byte[] filenameBlob = ReadBlob(data, ref off);
        string filename = encName
            ? Encoding.UTF8.GetString(Open(filenameBlob, key, header))
            : Encoding.UTF8.GetString(filenameBlob);
        byte[] contentBlob = ReadBlob(data, ref off);
        byte[] payload = Open(contentBlob, key, Concat(header, filenameBlob));
        if (off != data.Length) throw SecureVaultException.InvalidFormat();
        return new SecureDecryptResult(payload, filename);
    }

    // ---- wire helpers ----
    private static void WriteBlob(Stream s, byte[] blob)
    {
        Span<byte> len = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(len, (uint)blob.Length);
        s.Write(len); s.Write(blob);
    }
    private static byte[] ReadBlob(byte[] data, ref int off)
    {
        if (off + 4 > data.Length) throw SecureVaultException.InvalidFormat();
        uint len = BinaryPrimitives.ReadUInt32BigEndian(data.AsSpan(off, 4)); off += 4;
        if (off + (long)len > data.Length) throw SecureVaultException.InvalidFormat();
        byte[] blob = data[off..(off + (int)len)]; off += (int)len;
        return blob;
    }
    internal static byte[] Concat(byte[] a, byte[] b)
    {
        byte[] r = new byte[a.Length + b.Length];
        Buffer.BlockCopy(a, 0, r, 0, a.Length); Buffer.BlockCopy(b, 0, r, a.Length, b.Length);
        return r;
    }
}

// Folder bundle (ENCLPKG1) -> encrypted as a single-file archive.
public static class SecureFolder
{
    public static readonly byte[] Magic = Encoding.ASCII.GetBytes("ENCLPKG1");
    public const byte Version = 1;

    public static byte[] Pack(IEnumerable<(string Path, byte[] Data)> entries)
    {
        var list = entries.ToList();
        list.Sort((a, b) => string.CompareOrdinal(a.Path, b.Path));
        using var s = new MemoryStream();
        s.Write(Magic); s.WriteByte(Version);
        Span<byte> u32 = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(u32, (uint)list.Count); s.Write(u32);
        foreach (var (path, data) in list)
        {
            byte[] pb = Encoding.UTF8.GetBytes(path);
            BinaryPrimitives.WriteUInt32BigEndian(u32, (uint)pb.Length); s.Write(u32); s.Write(pb);
            Span<byte> u64 = stackalloc byte[8];
            BinaryPrimitives.WriteUInt64BigEndian(u64, (ulong)data.LongLength); s.Write(u64); s.Write(data);
        }
        return s.ToArray();
    }

    public static List<(string Path, byte[] Data)> Unpack(byte[] payload)
    {
        if (!payload.AsSpan().StartsWith(Magic)) throw SecureVaultException.InvalidFormat();
        int off = Magic.Length;
        if (payload[off++] != Version) throw SecureVaultException.InvalidFormat();
        uint count = BinaryPrimitives.ReadUInt32BigEndian(payload.AsSpan(off, 4)); off += 4;
        var result = new List<(string, byte[])>();
        for (uint i = 0; i < count; i++)
        {
            uint plen = BinaryPrimitives.ReadUInt32BigEndian(payload.AsSpan(off, 4)); off += 4;
            string path = Encoding.UTF8.GetString(payload, off, (int)plen); off += (int)plen;
            ulong flen = BinaryPrimitives.ReadUInt64BigEndian(payload.AsSpan(off, 8)); off += 8;
            byte[] data = payload[off..(off + (int)flen)]; off += (int)flen;
            result.Add((path, data));
        }
        return result;
    }
}

// UI-integration helpers (2.6.0)
public static class SecureVaultUI
{
    public static bool FileIsSecureVault(string path)
    {
        try
        {
            using var fs = File.OpenRead(path);
            Span<byte> head = stackalloc byte[8];
            int n = fs.Read(head);
            return n == 8 && head.SequenceEqual(SecureVault.Magic);
        }
        catch { return false; }
    }

    public static string SuggestedBasename(string originalName, bool hideName)
    {
        if (hideName)
        {
            byte[] seed = Encoding.UTF8.GetBytes(originalName + Guid.NewGuid());
            return Convert.ToHexString(SHA256.HashData(seed)).ToLowerInvariant()[..32];
        }
        string b = Path.GetFileName(originalName);
        return (string.IsNullOrEmpty(b) ? "file" : b) + ".enigma-secure";
    }

    public static bool PayloadIsFolder(byte[] payload) => payload.AsSpan().StartsWith(SecureFolder.Magic);

    // Enumerate a directory into (relativePath, data) entries; skips reparse points and dotfiles.
    public static List<(string Path, byte[] Data)> FolderEntries(string root)
    {
        string full = Path.GetFullPath(root);
        var result = new List<(string, byte[])>();
        foreach (string file in Directory.EnumerateFiles(full, "*", SearchOption.AllDirectories))
        {
            var attr = File.GetAttributes(file);
            if ((attr & FileAttributes.ReparsePoint) != 0 || (attr & FileAttributes.Hidden) != 0) continue;
            string rel = Path.GetRelativePath(full, file).Replace('\\', '/');
            result.Add((rel, File.ReadAllBytes(file)));
        }
        result.Sort((a, b) => string.CompareOrdinal(a.Item1, b.Item1));
        return result;
    }

    // Write folder entries under destination, rejecting path escape. Returns count written.
    public static int WriteFolder(List<(string Path, byte[] Data)> entries, string destination)
    {
        string destFull = Path.GetFullPath(destination);
        Directory.CreateDirectory(destFull);
        int written = 0;
        foreach (var (rel, data) in entries)
        {
            var parts = rel.Split('/');
            if (parts.Any(p => p is "" or "." or "..")) continue;
            string target = Path.GetFullPath(Path.Combine(new[] { destFull }.Concat(parts).ToArray()));
            if (!target.StartsWith(destFull + Path.DirectorySeparatorChar, StringComparison.Ordinal)) continue;
            Directory.CreateDirectory(Path.GetDirectoryName(target)!);
            File.WriteAllBytes(target, data);
            written++;
        }
        return written;
    }
}
