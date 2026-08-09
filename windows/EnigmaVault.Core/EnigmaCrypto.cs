using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;

namespace EnigmaVault.Core;

public sealed class EnigmaCryptoException : Exception
{
    public EnigmaCryptoException(string message) : base(message) { }
}

/// <summary>
/// Step 1 of secure mode (Option B): password-derived key material, deterministic
/// derivation of the Enigma machine settings from that password, and AES-256-GCM
/// sealing of the payload. The Enigma still runs on every file (see the file codec);
/// AES-GCM is what actually protects and authenticates the result.
///
/// The settings-derivation algorithm is byte-for-byte identical to the Swift
/// <c>EnigmaCrypto</c>. See the known-answer tests for the pinned vectors.
/// </summary>
public static class EnigmaCrypto
{
    public const int AesKeyBytes = 32;   // AES-256
    public const int SeedBytes = 32;     // seed for machine-settings derivation
    public const int SaltBytes = 16;
    public const int NonceBytes = 12;    // AES-GCM standard nonce
    public const int TagBytes = 16;
    public const int DefaultIterations = 600_000;

    public sealed record DerivedSecrets(byte[] AesKey, EnigmaConfiguration Configuration);

    // ---- randomness (CSPRNG) ----

    public static byte[] RandomBytes(int count) => RandomNumberGenerator.GetBytes(count);
    public static byte[] RandomSalt() => RandomBytes(SaltBytes);
    public static byte[] RandomNonce() => RandomBytes(NonceBytes);

    // ---- PBKDF2-HMAC-SHA256 -> 64 bytes (32 AES key || 32 seed) ----

    public static byte[] DeriveKeyMaterial(string password, byte[] salt, int iterations)
    {
        EnigmaValidation.ValidateKdfIterations(iterations);
        if (salt.Length == 0)
            throw new EnigmaCryptoException("Invalid key-derivation parameters.");

        return Rfc2898DeriveBytes.Pbkdf2(
            Encoding.UTF8.GetBytes(password),
            salt,
            iterations,
            HashAlgorithmName.SHA256,
            AesKeyBytes + SeedBytes);
    }

    public static DerivedSecrets DeriveSecrets(
        string password,
        byte[] salt,
        int iterations,
        EnigmaCipherSuite cipherSuite = EnigmaCipherSuite.Classic)
    {
        var material = DeriveKeyMaterial(password, salt, iterations);
        var aesKey = material[..AesKeyBytes];
        var seed = material[AesKeyBytes..];
        var configuration = cipherSuite switch
        {
            EnigmaCipherSuite.Classic => DeriveConfiguration(seed),
            EnigmaCipherSuite.Alpha36 => DeriveConfigurationAlpha36(seed),
            EnigmaCipherSuite.Ascii => DeriveConfigurationAscii94(seed),
            _ => throw new ArgumentOutOfRangeException(nameof(cipherSuite))
        };
        return new DerivedSecrets(aesKey, configuration);
    }

    // ---- deterministic machine settings from the 32-byte seed ----

    public static EnigmaConfiguration DeriveConfiguration(byte[] seed)
    {
        var stream = new SeedStream(seed);
        var (rotorNames, reflector) = DeriveM4RotorsAndReflector(stream);

        var rings = new string(Enumerable.Range(0, 4).Select(_ => (char)('A' + stream.NextRandom(26))).ToArray());
        var positions = new string(Enumerable.Range(0, 4).Select(_ => (char)('A' + stream.NextRandom(26))).ToArray());

        var alphabet = Enumerable.Range(0, 26).Select(i => (char)('A' + i)).ToList();
        Shuffle(alphabet, stream);
        var plugPairs = new List<string>(10);
        for (var k = 0; k < 10; k++)
        {
            var a = alphabet[2 * k];
            var b = alphabet[2 * k + 1];
            plugPairs.Add(a < b ? $"{a}{b}" : $"{b}{a}");
        }

        var configuration = new EnigmaConfiguration
        {
            Mode = EnigmaMode.M4,
            RotorNames = rotorNames,
            Reflector = reflector,
            Rings = rings,
            Positions = positions,
            PlugPairs = plugPairs
        };
        return configuration.Validated();
    }

    /// <summary>
    /// Password-derived M4 settings for Alpha-36 secure archives (v13–v15).
    /// Same rotor/reflector selection stream as classic, but rings/positions/plugs use 36 symbols.
    /// AES key material is unchanged; only the Enigma configuration differs by suite.
    /// </summary>
    public static EnigmaConfiguration DeriveConfigurationAlpha36(byte[] seed)
    {
        var stream = new SeedStream(seed);
        var (rotorNames, reflector) = DeriveM4RotorsAndReflector(stream);

        var rings = new string(Enumerable.Range(0, 4)
            .Select(_ => Alpha36Letters.IndexToChar(stream.NextRandom(36))).ToArray());
        var positions = new string(Enumerable.Range(0, 4)
            .Select(_ => Alpha36Letters.IndexToChar(stream.NextRandom(36))).ToArray());

        var alphabet = Enumerable.Range(0, 36).Select(Alpha36Letters.IndexToChar).ToList();
        Shuffle(alphabet, stream);
        var plugPairs = new List<string>(10);
        for (var k = 0; k < 10; k++)
        {
            var a = alphabet[2 * k];
            var b = alphabet[2 * k + 1];
            var ia = Alpha36Letters.CharToIndex(a)!.Value;
            var ib = Alpha36Letters.CharToIndex(b)!.Value;
            plugPairs.Add(ia < ib ? $"{a}{b}" : $"{b}{a}");
        }

        var configuration = new EnigmaConfiguration
        {
            CipherSuite = EnigmaCipherSuite.Alpha36,
            Mode = EnigmaMode.M4,
            RotorNames = rotorNames,
            Reflector = reflector,
            Rings = rings,
            Positions = positions,
            PlugPairs = plugPairs
        };
        return configuration.Validated();
    }

    /// <summary>
    /// Password-derived M4 settings for ASCII-94 (reserved; keyless uses explicit config).
    /// </summary>
    public static EnigmaConfiguration DeriveConfigurationAscii94(byte[] seed)
    {
        var stream = new SeedStream(seed);
        var (rotorNames, reflector) = DeriveM4RotorsAndReflector(stream);
        var n = Ascii94Letters.AlphabetSize;

        var rings = new string(Enumerable.Range(0, 4)
            .Select(_ => Ascii94Letters.IndexToChar(stream.NextRandom(n))).ToArray());
        var positions = new string(Enumerable.Range(0, 4)
            .Select(_ => Ascii94Letters.IndexToChar(stream.NextRandom(n))).ToArray());

        var alphabet = Enumerable.Range(0, n).Select(Ascii94Letters.IndexToChar).ToList();
        Shuffle(alphabet, stream);
        var plugPairs = new List<string>(10);
        for (var k = 0; k < 10; k++)
        {
            var a = alphabet[2 * k];
            var b = alphabet[2 * k + 1];
            var ia = Ascii94Letters.CharToIndex(a)!.Value;
            var ib = Ascii94Letters.CharToIndex(b)!.Value;
            plugPairs.Add(ia < ib ? $"{a}{b}" : $"{b}{a}");
        }

        var configuration = new EnigmaConfiguration
        {
            CipherSuite = EnigmaCipherSuite.Ascii,
            Mode = EnigmaMode.M4,
            RotorNames = rotorNames,
            Reflector = reflector,
            Rings = rings,
            Positions = positions,
            PlugPairs = plugPairs
        };
        return configuration.Validated();
    }

    private static (List<string> RotorNames, string Reflector) DeriveM4RotorsAndReflector(SeedStream stream)
    {
        var greek = new[] { "Beta", "Gamma" }[stream.NextRandom(2)];
        var numbered = new List<string> { "I", "II", "III", "IV", "V", "VI", "VII", "VIII" };
        Shuffle(numbered, stream);
        var rotorNames = new List<string> { greek, numbered[0], numbered[1], numbered[2] };
        var reflector = new[] { "B-Thin", "C-Thin" }[stream.NextRandom(2)];
        return (rotorNames, reflector);
    }

    private static void Shuffle<T>(IList<T> array, SeedStream stream)
    {
        for (var i = array.Count - 1; i > 0; i--)
        {
            var j = stream.NextRandom(i + 1);
            (array[i], array[j]) = (array[j], array[i]);
        }
    }

    // ---- AES-256-GCM (stored form: nonce(12) || ciphertext || tag(16)) ----

    public static byte[] Seal(byte[] plaintext, byte[] key, byte[] nonce, byte[]? aad = null)
    {
        if (nonce.Length != NonceBytes)
            throw new EnigmaCryptoException("Invalid nonce length.");

        var ciphertext = new byte[plaintext.Length];
        var tag = new byte[TagBytes];
        using (var gcm = new AesGcm(key, TagBytes))
            gcm.Encrypt(nonce, plaintext, ciphertext, tag, aad);

        var combined = new byte[NonceBytes + ciphertext.Length + TagBytes];
        Buffer.BlockCopy(nonce, 0, combined, 0, NonceBytes);
        Buffer.BlockCopy(ciphertext, 0, combined, NonceBytes, ciphertext.Length);
        Buffer.BlockCopy(tag, 0, combined, NonceBytes + ciphertext.Length, TagBytes);
        return combined;
    }

    public static byte[] Open(byte[] combined, byte[] key, byte[]? aad = null)
    {
        if (combined.Length < NonceBytes + TagBytes)
            throw new EnigmaCryptoException("Incorrect password or corrupted file.");

        var nonce = combined[..NonceBytes];
        var tag = combined[^TagBytes..];
        var ciphertext = combined[NonceBytes..^TagBytes];
        var plaintext = new byte[ciphertext.Length];

        try
        {
            using var gcm = new AesGcm(key, TagBytes);
            gcm.Decrypt(nonce, ciphertext, tag, plaintext, aad);
            return plaintext;
        }
        catch (CryptographicException)
        {
            throw new EnigmaCryptoException("Incorrect password or corrupted file.");
        }
    }
}

/// <summary>
/// Deterministic byte stream: SHA-256(seed || counter_LE), consumed sequentially,
/// with unbiased reduction via rejection sampling. Identical on both platforms.
/// </summary>
internal sealed class SeedStream
{
    private readonly byte[] _seed;
    private uint _counter;
    private byte[] _buffer = [];
    private int _position;

    public SeedStream(byte[] seed) => _seed = seed;

    public byte NextByte()
    {
        if (_position >= _buffer.Length)
        {
            var input = new byte[_seed.Length + 4];
            Buffer.BlockCopy(_seed, 0, input, 0, _seed.Length);
            BinaryPrimitives.WriteUInt32LittleEndian(input.AsSpan(_seed.Length), _counter);
            _buffer = SHA256.HashData(input);
            _counter++;
            _position = 0;
        }
        return _buffer[_position++];
    }

    public int NextRandom(int bound)
    {
        var limit = 256 - (256 % bound);
        while (true)
        {
            int value = NextByte();
            if (value < limit)
                return value % bound;
        }
    }
}
