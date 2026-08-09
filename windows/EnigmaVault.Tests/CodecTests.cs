using System.IO.Compression;
using System.Text;
using System.Text.RegularExpressions;
using EnigmaVault.Core;

namespace EnigmaVault.Tests;

public class CodecTests
{
    [Fact]
    public void WikiVector_MatchesCanonicalResult()
    {
        var config = new EnigmaConfiguration
        {
            Mode = EnigmaMode.M3,
            RotorNames = ["I", "II", "III"],
            Reflector = "B",
            Rings = "AAA",
            Positions = "AAA",
            PlugPairs = []
        };

        var machine = new EnigmaMachine(config);
        Assert.Equal("BDZGO", machine.ProcessMessage("AAAAA"));
    }

    [Fact]
    public void Plugboard_IsReciprocal()
    {
        var config = new EnigmaConfiguration
        {
            Mode = EnigmaMode.M3,
            RotorNames = ["I", "II", "III"],
            Reflector = "B",
            Rings = "AAA",
            Positions = "AAA",
            PlugPairs = ["AB", "CD"]
        };

        var encrypt = new EnigmaMachine(config);
        var cipher = encrypt.ProcessMessage("HELLO");
        var decrypt = new EnigmaMachine(config);
        Assert.Equal("HELLO", decrypt.ProcessMessage(cipher));
    }

    [Fact]
    public void NoLetterMapsToItself()
    {
        var config = EnigmaConfiguration.Default(EnigmaMode.M3);
        var machine = new EnigmaMachine(config);
        const string alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
        var cipher = machine.ProcessMessage(alphabet);

        foreach (var pair in alphabet.Zip(cipher))
            Assert.NotEqual(pair.First, pair.Second);
    }

    [Fact]
    public void BinaryRoundTrip_PreservesAllBytes()
    {
        var bytes = Enumerable.Range(0, 256).Select(i => (byte)i).ToArray();
        var config = new EnigmaConfiguration
        {
            Mode = EnigmaMode.M3,
            RotorNames = ["IV", "V", "III"],
            Reflector = "C",
            Rings = "XYZ",
            Positions = "QWE",
            PlugPairs = ["ZX"]
        };

        var encrypted = EnigmaFileCodec.Encrypt(bytes, "binary.bin", config);
        var decrypted = EnigmaFileCodec.Decrypt(encrypted.Data);

        Assert.Equal(bytes, decrypted.Payload);
        Assert.Equal("binary.bin", decrypted.Filename);
    }

    [Fact]
    public void EmptyFile_RoundTrips()
    {
        var config = EnigmaConfiguration.Default(EnigmaMode.M3);
        var encrypted = EnigmaFileCodec.Encrypt([], "empty.txt", config);
        var decrypted = EnigmaFileCodec.Decrypt(encrypted.Data);
        Assert.Empty(decrypted.Payload);
    }

    [Fact]
    public void M4Configuration_ProcessesMessage()
    {
        var config = EnigmaConfiguration.Default(EnigmaMode.M4);
        var machine = new EnigmaMachine(config);
        Assert.Equal(4, machine.ProcessMessage("TEST").Length);
    }

    [Fact]
    public void Validation_RejectsBadInput()
    {
        Assert.Throws<EnigmaValidationException>(() => new EnigmaConfiguration
        {
            Mode = EnigmaMode.M3,
            RotorNames = ["I", "II"],
            Reflector = "B",
            Rings = "AAA",
            Positions = "AAA",
            PlugPairs = []
        }.Validated());

        Assert.Throws<EnigmaValidationException>(() => new EnigmaConfiguration
        {
            Mode = EnigmaMode.M3,
            RotorNames = ["I", "II", "III"],
            Reflector = "B",
            Rings = "AAA",
            Positions = "AAA",
            PlugPairs = ["AB", "AC"]
        }.Validated());

        Assert.Throws<EnigmaValidationException>(() => new EnigmaConfiguration
        {
            Mode = EnigmaMode.M3,
            RotorNames = ["I", "II", "III"],
            Reflector = "B-Thin",
            Rings = "AAA",
            Positions = "AAA",
            PlugPairs = []
        }.Validated());

        Assert.Throws<EnigmaValidationException>(() => new EnigmaConfiguration
        {
            Mode = EnigmaMode.M3,
            RotorNames = ["I", "I", "III"],
            Reflector = "B",
            Rings = "AAA",
            Positions = "AAA",
            PlugPairs = []
        }.Validated());

        Assert.Throws<EnigmaValidationException>(() => new EnigmaConfiguration
        {
            Mode = EnigmaMode.M3,
            RotorNames = ["I", "II", "III"],
            Reflector = "B",
            Rings = "AA1",
            Positions = "AAA",
            PlugPairs = []
        }.Validated());
    }

    [Fact]
    public void FilenameSanitization_StripsPathTraversal()
    {
        var config = EnigmaConfiguration.Default(EnigmaMode.M3);
        var payload = Encoding.UTF8.GetBytes("secret");
        var encrypted = EnigmaFileCodec.Encrypt(payload, "../../etc/passwd", config);
        var decrypted = EnigmaFileCodec.Decrypt(encrypted.Data);
        Assert.Equal("passwd", decrypted.Filename);
    }

    [Fact]
    public void RotorNameNormalization_UppercasesRomanNumerals()
    {
        var config = new EnigmaConfiguration
        {
            Mode = EnigmaMode.M3,
            RotorNames = ["i", "ii", "iii"],
            Reflector = "B",
            Rings = "AAA",
            Positions = "AAA",
            PlugPairs = []
        }.Validated();

        Assert.Equal(["I", "II", "III"], config.RotorNames);
    }

    [Fact]
    public void InvalidArchiveVersion_IsRejected()
    {
        const string badHeader = "ENIGMAVAULT v0\n{\"version\":0,\"originalFilename\":\"x\",\"configuration\":{\"mode\":\"m3\",\"rotorNames\":[\"I\",\"II\",\"III\"],\"reflector\":\"B\",\"rings\":\"AAA\",\"positions\":\"AAA\",\"plugPairs\":[]},\"ciphertext\":\"\",\"createdAt\":\"2020-01-01T00:00:00Z\"}";
        Assert.Throws<EnigmaFileCodecException>(() => EnigmaFileCodec.Decrypt(Encoding.UTF8.GetBytes(badHeader)));
    }

    [Fact]
    public void HeaderBodyVersionMismatch_IsRejected()
    {
        const string mismatched = "ENIGMAVAULT v1\n{\"version\":2,\"originalFilename\":\"x\",\"configuration\":{\"mode\":\"m3\",\"rotorNames\":[\"I\",\"II\",\"III\"],\"reflector\":\"B\",\"rings\":\"AAA\",\"positions\":\"AAA\",\"plugPairs\":[]},\"ciphertext\":\"\",\"createdAt\":\"2020-01-01T00:00:00Z\"}";
        Assert.Throws<EnigmaFileCodecException>(() => EnigmaFileCodec.Decrypt(Encoding.UTF8.GetBytes(mismatched)));
    }

    [Fact]
    public void DoubleStep_ProducesExpectedPositions()
    {
        var config = new EnigmaConfiguration
        {
            Mode = EnigmaMode.M3,
            RotorNames = ["I", "II", "III"],
            Reflector = "B",
            Rings = "AAA",
            Positions = "AEA",
            PlugPairs = []
        };

        var machine = new EnigmaMachine(config);
        _ = machine.ProcessMessage("A");
        Assert.Equal("BFB", machine.CurrentPositions());
    }

    [Fact]
    public void V3EncryptedFilename_RoundTripsWithoutPlaintextLeak()
    {
        var config = EnigmaConfiguration.MaximumSecurity;
        var payload = Encoding.UTF8.GetBytes("classified memo");
        var encrypted = EnigmaFileCodec.Encrypt(payload, "top-secret.txt", config);
        var archiveText = Encoding.UTF8.GetString(encrypted.Data);

        Assert.DoesNotContain("top-secret.txt", archiveText);
        Assert.StartsWith("ENIGMAVAULT v3\n", archiveText);
        Assert.Equal($"{encrypted.EncryptedDiskFilename}.enigma", encrypted.SuggestedArchiveFilename);
        Assert.True(encrypted.EncryptedDiskFilename.All(ch => ch is >= 'A' and <= 'Z'));

        var decrypted = EnigmaFileCodec.Decrypt(encrypted.Data);
        Assert.Equal(payload, decrypted.Payload);
        Assert.Equal("top-secret.txt", decrypted.Filename);
    }

    [Fact]
    public void V2NonAsciiFilename_RoundTrips()
    {
        var config = EnigmaConfiguration.Default(EnigmaMode.M3);
        const string filename = "文档-café.pdf";
        var payload = Encoding.UTF8.GetBytes("unicode test");
        var encrypted = EnigmaFileCodec.Encrypt(payload, filename, config);
        var decrypted = EnigmaFileCodec.Decrypt(encrypted.Data);

        Assert.Equal(filename, decrypted.Filename);
        Assert.Equal(payload, decrypted.Payload);
    }

    [Fact]
    public void V1BackwardCompatibility_IsSupported()
    {
        const string v1Archive = """
            ENIGMAVAULT v1
            {
              "version": 1,
              "originalFilename": "legacy.dat",
              "configuration": {
                "mode": "m3",
                "rotorNames": ["I", "II", "III"],
                "reflector": "B",
                "rings": "AAA",
                "positions": "AAA",
                "plugPairs": []
              },
              "ciphertext": "",
              "createdAt": "2020-01-01T00:00:00Z"
            }
            """;

        var decrypted = EnigmaFileCodec.Decrypt(Encoding.UTF8.GetBytes(v1Archive));
        Assert.Equal("legacy.dat", decrypted.Filename);
        Assert.Empty(decrypted.Payload);
    }

    [Fact]
    public void LongFilename_IsTruncatedWithinLimits()
    {
        var config = EnigmaConfiguration.Default(EnigmaMode.M3);
        var longName = new string('A', 300) + ".txt";
        var encrypted = EnigmaFileCodec.Encrypt(Encoding.UTF8.GetBytes("x"), longName, config);

        Assert.True(Encoding.UTF8.GetByteCount(encrypted.SuggestedArchiveFilename) <= 255);
        Assert.True(encrypted.EncryptedDiskFilename.Length <= 248);

        var decrypted = EnigmaFileCodec.Decrypt(encrypted.Data);
        Assert.True(decrypted.Filename.Length <= EnigmaValidation.MaxFilenameUtf8Bytes);
        Assert.EndsWith(".txt", decrypted.Filename);
    }

    [Fact]
    public void StrictHeaderParsing_RejectsMalformedHeader()
    {
        const string malformed = "ENIGMAVAULT v1 extra\n{\"version\":1,\"originalFilename\":\"x\",\"configuration\":{\"mode\":\"m3\",\"rotorNames\":[\"I\",\"II\",\"III\"],\"reflector\":\"B\",\"rings\":\"AAA\",\"positions\":\"AAA\",\"plugPairs\":[]},\"ciphertext\":\"\",\"createdAt\":\"2020-01-01T00:00:00Z\"}";
        Assert.Throws<EnigmaFileCodecException>(() => EnigmaFileCodec.Decrypt(Encoding.UTF8.GetBytes(malformed)));
    }

    [Fact]
    public void InvalidCiphertextCharacters_AreRejected()
    {
        const string tampered = "ENIGMAVAULT v2\n{\"version\":2,\"encryptedFilename\":\"abcde\",\"configuration\":{\"mode\":\"m3\",\"rotorNames\":[\"I\",\"II\",\"III\"],\"reflector\":\"B\",\"rings\":\"AAA\",\"positions\":\"AAA\",\"plugPairs\":[]},\"ciphertext\":\"\",\"createdAt\":\"2020-01-01T00:00:00Z\"}";
        Assert.Throws<EnigmaFileCodecException>(() => EnigmaFileCodec.Decrypt(Encoding.UTF8.GetBytes(tampered)));
    }

    [Fact]
    public void V2MissingEncryptedFilename_IsRejected()
    {
        const string missing = "ENIGMAVAULT v2\n{\"version\":2,\"configuration\":{\"mode\":\"m3\",\"rotorNames\":[\"I\",\"II\",\"III\"],\"reflector\":\"B\",\"rings\":\"AAA\",\"positions\":\"AAA\",\"plugPairs\":[]},\"ciphertext\":\"\",\"createdAt\":\"2020-01-01T00:00:00Z\"}";
        Assert.Throws<EnigmaFileCodecException>(() => EnigmaFileCodec.Decrypt(Encoding.UTF8.GetBytes(missing)));
    }

    [Fact]
    public void V1MissingOriginalFilename_IsRejected()
    {
        const string missing = "ENIGMAVAULT v1\n{\"version\":1,\"configuration\":{\"mode\":\"m3\",\"rotorNames\":[\"I\",\"II\",\"III\"],\"reflector\":\"B\",\"rings\":\"AAA\",\"positions\":\"AAA\",\"plugPairs\":[]},\"ciphertext\":\"\",\"createdAt\":\"2020-01-01T00:00:00Z\"}";
        Assert.Throws<EnigmaFileCodecException>(() => EnigmaFileCodec.Decrypt(Encoding.UTF8.GetBytes(missing)));
    }

    [Fact]
    public void MaximumSecurityDefault_IsValidated()
    {
        var config = EnigmaConfiguration.MaximumSecurity.Validated();
        Assert.Equal(EnigmaMode.M4, config.Mode);
        Assert.Equal(["Gamma", "VIII", "IV", "I"], config.RotorNames);
        Assert.Equal(10, config.PlugPairs.Count);
        Assert.Equal(EnigmaConfiguration.MaximumSecurity, EnigmaConfiguration.Default(EnigmaMode.M4));

        var machine = new EnigmaMachine(config);
        Assert.Equal(4, machine.ProcessMessage("TEST").Length);
    }

    [Fact]
    public void SelfTest_Passes()
    {
        Assert.True(EnigmaSelfTest.Run());
    }

    [Fact]
    public void Alpha36SelfTest_Passes()
    {
        Assert.True(Alpha36SelfTest.Run());
    }

    [Fact]
    public void Ascii94SelfTest_Passes()
    {
        Assert.True(Ascii94SelfTest.Run());
    }

    [Fact]
    public void Ascii94_M3_01_MatchesGoldenVector()
    {
        var config = EnigmaConfiguration.Ascii94Default(EnigmaMode.M3);
        var machine = new Ascii94Machine(config);
        Assert.Equal("1~CZa", machine.ProcessMessage("!\"#$%"));
    }

    [Fact]
    public void Ascii94_M3_02_PlugboardMatchesGoldenVector()
    {
        var config = new EnigmaConfiguration
        {
            CipherSuite = EnigmaCipherSuite.Ascii,
            Mode = EnigmaMode.M3,
            RotorNames = ["I", "II", "III"],
            Reflector = "B",
            Rings = "!!!",
            Positions = "!!!",
            PlugPairs = ["AZ"]
        };
        var machine = new Ascii94Machine(config);
        Assert.Equal("1~CAa", machine.ProcessMessage("!\"#$%"));
    }

    [Fact]
    public void Ascii94_M3_03_IsReciprocal()
    {
        var config = EnigmaConfiguration.Ascii94Default(EnigmaMode.M3);
        var encrypt = new Ascii94Machine(config);
        const string plaintext = "!\"#$%&'()*+,-./";
        var ciphertext = encrypt.ProcessMessage(plaintext);
        Assert.Equal("1~CZa0$<l8vAX|\"", ciphertext);

        var decrypt = new Ascii94Machine(config);
        Assert.Equal(plaintext, decrypt.ProcessMessage(ciphertext));
    }

    [Fact]
    public void Ascii94_M4_01_MatchesGoldenVector()
    {
        var config = EnigmaConfiguration.Ascii94MaximumSecurity;
        var machine = new Ascii94Machine(config);
        Assert.Equal("zz^&w", machine.ProcessMessage("!\"#$%"));
    }

    [Fact]
    public void Ascii94_M4_02_GammaDoesNotStep()
    {
        var config = new EnigmaConfiguration
        {
            CipherSuite = EnigmaCipherSuite.Ascii,
            Mode = EnigmaMode.M4,
            RotorNames = ["Gamma", "VIII", "IV", "I"],
            Reflector = "C-Thin",
            Rings = "RNCT",
            Positions = "JWMQ",
            PlugPairs = []
        };
        var machine = new Ascii94Machine(config);
        machine.ProcessMessage("!\"#$%");
        Assert.Equal("JWNV", machine.CurrentPositions());
        Assert.Equal('J', machine.CurrentPositions()[0]);
    }

    [Fact]
    public void Ascii94_Pair94_MatchesGoldenVector()
    {
        var input = Convert.FromHexString("0023ff8001");
        var symbols = Ascii94Codec.EncodeBytes(input);
        Assert.Equal("!!!D#d\"C!\"", symbols);
        Assert.Equal(input, Ascii94Codec.DecodeBytes(symbols));
    }

    [Fact]
    public void Ascii94_Dense94Encode_MatchesGoldenVector()
    {
        var data = Convert.FromHexString("000102030405060708090a0b0c0d0e0f10");
        var symbols = EnigmaStreamCodec.Dense94Encode(data);
        Assert.Equal("!!%(T~Q+G6E{j.o;Y:Zg!", symbols);

        var restored = EnigmaStreamCodec.Dense94Decode(symbols, data.Length);
        Assert.NotNull(restored);
        Assert.Equal(data, restored);
    }

    [Fact]
    public void Ascii94_PackAscii94_RoundTrips()
    {
        var data = Convert.FromHexString("000102030405060708090a0b0c0d0e0f10");
        var (symbols, info) = EnigmaStreamCodec.PackAscii94(data);
        Assert.False(info.Compressed);
        Assert.Equal(data, EnigmaStreamCodec.UnpackAscii94(symbols, info));
    }

    [Fact]
    public void Ascii94_ParsePlugPairs_PreservesCaseAndPunctuation()
    {
        var pairs = EnigmaValidation.ParsePlugPairTokens("Aa ,X ;z", EnigmaCipherSuite.Ascii);
        Assert.Equal(["Aa", ",X", ";z"], pairs);

        // Classic still uppercases and splits on comma/semicolon.
        var classic = EnigmaValidation.ParsePlugPairTokens("Aa ,X ;z", EnigmaCipherSuite.Classic);
        Assert.Equal(["AA", "X", "Z"], classic);
    }

    [Fact]
    public void Ascii94_SuggestedArchiveFilename_IsWindowsSafe()
    {
        var raw = @"z+tGgkurvOo<b[pZA4EuWtW3VU-6?z";
        var name = EnigmaFileCodec.SuggestedArchiveFilenameForAsciiSymbols(raw);
        Assert.Equal("z+tGgkurvOo_b[pZA4EuWtW3VU-6_z.enigma", name);
        foreach (var ch in new[] { '\\', '/', ':', '*', '?', '"', '<', '>', '|' })
            Assert.DoesNotContain(ch, name);
    }

    [Fact]
    public void Ascii94_SuggestedArchiveFilename_PrefixesReservedDosDeviceNames()
    {
        Assert.Equal("_COM1.enigma", EnigmaFileCodec.SuggestedArchiveFilenameForAsciiSymbols("COM1"));
        Assert.Equal("_com1.enigma", EnigmaFileCodec.SuggestedArchiveFilenameForAsciiSymbols("com1"));
        Assert.Equal("_LPT9.enigma", EnigmaFileCodec.SuggestedArchiveFilenameForAsciiSymbols("LPT9"));
        // Ordinary names are unchanged.
        Assert.Equal("NOTES.enigma", EnigmaFileCodec.SuggestedArchiveFilenameForAsciiSymbols("NOTES"));
    }

    [Fact]
    public void Ascii94_V16Archive_RoundTrips()
    {
        var config = EnigmaConfiguration.Ascii94MaximumSecurity;
        var payload = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("ASCII-94 v16 integration check. ", 32)));
        var encrypted = EnigmaFileCodec.Encrypt(payload, "ascii94-test.bin", config);
        var archiveText = Encoding.UTF8.GetString(encrypted.Data);

        Assert.StartsWith("ENIGMAVAULT v16\n", archiveText);
        Assert.Contains("\"cipherSuite\":\"ascii\"", archiveText);
        Assert.DoesNotContain("ascii94-test.bin", archiveText);

        var decrypted = EnigmaFileCodec.Decrypt(encrypted.Data);
        Assert.Equal(payload, decrypted.Payload);
        Assert.Equal("ascii94-test.bin", decrypted.Filename);
        Assert.Equal(config.CipherSuite, decrypted.Configuration.CipherSuite);
    }

    [Fact]
    public void Ascii94_V17_Folder_RoundTrips()
    {
        var root = Path.Combine(Path.GetTempPath(), "ev-ascii94-v17-" + Guid.NewGuid().ToString("N"));
        var extract = Path.Combine(Path.GetTempPath(), "ev-ascii94-v17-out-" + Guid.NewGuid().ToString("N"));
        try
        {
            Directory.CreateDirectory(Path.Combine(root, "docs"));
            Directory.CreateDirectory(Path.Combine(root, "data"));
            File.WriteAllText(Path.Combine(root, "readme.txt"), "");
            File.WriteAllBytes(Path.Combine(root, "docs", "notes.txt"), Encoding.UTF8.GetBytes(new string('n', 64)));
            File.WriteAllBytes(Path.Combine(root, "data", "blob.bin"), Enumerable.Range(0, 1024).Select(i => (byte)i).ToArray());

            var config = EnigmaConfiguration.Ascii94MaximumSecurity;
            var container = EnigmaContainerCodec.CreateContainer(root, config);
            Assert.Contains("\"cipherSuite\":\"ascii\"", Encoding.UTF8.GetString(container));
            Assert.StartsWith("ENIGMAVAULT v17\n", Encoding.UTF8.GetString(container));

            Directory.CreateDirectory(extract);
            EnigmaContainerCodec.ExtractContainer(container, extract);
            Assert.True(File.Exists(Path.Combine(extract, "readme.txt")));
            Assert.Equal(64, new FileInfo(Path.Combine(extract, "docs", "notes.txt")).Length);
            Assert.Equal(1024, new FileInfo(Path.Combine(extract, "data", "blob.bin")).Length);
        }
        finally
        {
            if (Directory.Exists(root)) Directory.Delete(root, true);
            if (Directory.Exists(extract)) Directory.Delete(extract, true);
        }
    }

    [Fact]
    public void Ascii94_V18_Streaming_RoundTrips()
    {
        var root = Path.Combine(Path.GetTempPath(), "ev-ascii94-v18-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        var input = Path.Combine(root, "payload.bin");
        var archive = Path.Combine(root, "out.enigma");
        var extractDir = Path.Combine(root, "out");
        try
        {
            // Just over the streaming threshold is unnecessary; force stream path via codec API.
            var payload = Enumerable.Range(0, 64 * 1024).Select(i => (byte)(i * 7)).ToArray();
            File.WriteAllBytes(input, payload);
            var config = EnigmaConfiguration.Ascii94MaximumSecurity;
            EnigmaStreamContainerCodec.EncryptSingleFile(input, "payload.bin", config, archive);
            Assert.Equal(EnigmaStreamContainer.AsciiVersion, EnigmaHybridArchive.PeekVersion(archive));

            Directory.CreateDirectory(extractDir);
            var written = EnigmaStreamContainerCodec.ExtractContainer(archive, extractDir);
            Assert.Single(written);
            Assert.Equal(payload, File.ReadAllBytes(Path.Combine(extractDir, written[0])));
        }
        finally
        {
            if (Directory.Exists(root)) Directory.Delete(root, true);
        }
    }

    [Fact]
    public void Alpha36_M3_01_MatchesGoldenVector()
    {
        var config = EnigmaConfiguration.Alpha36Default(EnigmaMode.M3);
        var machine = new Alpha36Machine(config);
        Assert.Equal("AJ2CC", machine.ProcessMessage("00000"));
    }

    [Fact]
    public void Alpha36_M3_02_PlugboardMatchesGoldenVector()
    {
        var config = new EnigmaConfiguration
        {
            CipherSuite = EnigmaCipherSuite.Alpha36,
            Mode = EnigmaMode.M3,
            RotorNames = ["I", "II", "III"],
            Reflector = "B",
            Rings = "000",
            Positions = "000",
            PlugPairs = ["A0"]
        };
        var machine = new Alpha36Machine(config);
        Assert.Equal("AZJ9Y", machine.ProcessMessage("00000"));
    }

    [Fact]
    public void Alpha36_M3_03_IsReciprocal()
    {
        var config = EnigmaConfiguration.Alpha36Default(EnigmaMode.M3);
        var encrypt = new Alpha36Machine(config);
        const string plaintext = "0123456789ABCDE";
        var ciphertext = encrypt.ProcessMessage(plaintext);
        Assert.Equal("AN0F7ZUHWZQ9AYF", ciphertext);

        var decrypt = new Alpha36Machine(config);
        Assert.Equal(plaintext, decrypt.ProcessMessage(ciphertext));
    }

    [Fact]
    public void Alpha36_Dense36Encode_MatchesGoldenVector()
    {
        var data = Convert.FromHexString("000102030405060708090a0b0c0d0e0f10");
        var symbols = EnigmaStreamCodec.Dense36Encode(data);
        Assert.Equal("00025BURFP0J7EPB0HQFCUW340G", symbols);

        var restored = EnigmaStreamCodec.Dense36Decode(symbols, data.Length);
        Assert.NotNull(restored);
        Assert.Equal(data, restored);
    }

    [Fact]
    public void Alpha36_Dense36_EmptyPayload()
    {
        Assert.Equal("", EnigmaStreamCodec.Dense36Encode([]));
        Assert.Equal([], EnigmaStreamCodec.Dense36Decode("", 0));
    }

    [Fact]
    public void Alpha36_PackAlpha36_RoundTrips()
    {
        var data = Convert.FromHexString("000102030405060708090a0b0c0d0e0f10");
        var (symbols, info) = EnigmaStreamCodec.PackAlpha36(data);
        Assert.False(info.Compressed);
        Assert.Equal(data, EnigmaStreamCodec.UnpackAlpha36(symbols, info));
    }

    [Fact]
    public void Alpha36_V10Archive_RoundTrips()
    {
        var config = EnigmaConfiguration.Alpha36MaximumSecurity;
        var payload = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("Alpha-36 v10 integration check. ", 32)));
        var encrypted = EnigmaFileCodec.Encrypt(payload, "alpha36-test.bin", config);
        var archiveText = Encoding.UTF8.GetString(encrypted.Data);

        Assert.StartsWith("ENIGMAVAULT v10\n", archiveText);
        Assert.Contains("\"cipherSuite\":\"alpha36\"", archiveText);
        Assert.DoesNotContain("alpha36-test.bin", archiveText);

        var decrypted = EnigmaFileCodec.Decrypt(encrypted.Data);
        Assert.Equal(payload, decrypted.Payload);
        Assert.Equal("alpha36-test.bin", decrypted.Filename);
        Assert.Equal(config.CipherSuite, decrypted.Configuration.CipherSuite);
    }

    [Fact]
    public void Alpha36_V10PlaintextFilename_RoundTrips()
    {
        var config = EnigmaConfiguration.Alpha36Default(EnigmaMode.M3);
        var payload = "visible alpha36"u8.ToArray();
        var encrypted = EnigmaFileCodec.Encrypt(payload, "visible-name.txt", config, encryptFilename: false);
        var archiveText = Encoding.UTF8.GetString(encrypted.Data);

        Assert.StartsWith("ENIGMAVAULT v10\n", archiveText);
        Assert.Contains("visible-name.txt", archiveText);

        var decrypted = EnigmaFileCodec.Decrypt(encrypted.Data);
        Assert.Equal(payload, decrypted.Payload);
        Assert.Equal("visible-name.txt", decrypted.Filename);
    }

    [Fact]
    public void Alpha36_V11_Folder_RoundTrips()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "ev-a36-v11-" + Guid.NewGuid().ToString("N"));
        var root = Path.Combine(tempDir, "fixture");
        Directory.CreateDirectory(Path.Combine(root, "docs"));
        Directory.CreateDirectory(Path.Combine(root, "data"));
        try
        {
            File.WriteAllText(Path.Combine(root, "readme.txt"), "");
            File.WriteAllBytes(
                Path.Combine(root, "docs", "notes.txt"),
                Enumerable.Range(0, 64).Select(i => (byte)(i & 0xFF)).ToArray());
            File.WriteAllBytes(
                Path.Combine(root, "data", "blob.bin"),
                Enumerable.Range(0, 1024).Select(i => (byte)(i & 0xFF)).ToArray());

            var config = EnigmaConfiguration.Alpha36MaximumSecurity;
            var container = EnigmaContainerCodec.CreateContainer(root, config);
            var header = Encoding.UTF8.GetString(container.AsSpan(0, Math.Min(container.Length, 32)));
            Assert.StartsWith("ENIGMAVAULT v11\n", header);
            Assert.Contains("\"cipherSuite\":\"alpha36\"", Encoding.UTF8.GetString(container));

            var extractDir = Path.Combine(tempDir, "out");
            var written = EnigmaContainerCodec.ExtractContainer(container, extractDir);
            Assert.Equal(3, written.Count);
            Assert.Contains("readme.txt", written);
            Assert.Contains("docs/notes.txt", written);
            Assert.Contains("data/blob.bin", written);

            Assert.Equal("", File.ReadAllText(Path.Combine(extractDir, "readme.txt")));
            Assert.Equal(
                Enumerable.Range(0, 64).Select(i => (byte)(i & 0xFF)).ToArray(),
                File.ReadAllBytes(Path.Combine(extractDir, "docs", "notes.txt")));
            Assert.Equal(
                Enumerable.Range(0, 1024).Select(i => (byte)(i & 0xFF)).ToArray(),
                File.ReadAllBytes(Path.Combine(extractDir, "data", "blob.bin")));
        }
        finally
        {
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void Alpha36_V12_Streaming_RoundTrips()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "ev-a36-v12-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var source = Path.Combine(tempDir, "payload.bin");
            var data = Enumerable.Range(0, 1_048_576).Select(i => (byte)(i & 0xFF)).ToArray();
            File.WriteAllBytes(source, data);

            var archive = Path.Combine(tempDir, "stream.enigma");
            var config = EnigmaConfiguration.Alpha36MaximumSecurity;
            EnigmaStreamContainerCodec.EncryptSingleFile(source, "payload.bin", config, archive);

            Assert.Equal(EnigmaStreamContainer.Alpha36Version, EnigmaHybridArchive.PeekVersion(archive));
            var preview = EnigmaStreamContainerCodec.DecryptSingleFilePreview(archive);
            Assert.Equal("payload.bin", preview.Filename);
            Assert.True(preview.Configuration.IsAlpha36);

            var restored = Path.Combine(tempDir, "restored.bin");
            var bytes = EnigmaStreamContainerCodec.DecryptSingleFilePayload(archive, restored);
            Assert.Equal(data.Length, bytes);
            Assert.Equal(data, File.ReadAllBytes(restored));
        }
        finally
        {
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void Alpha36_SecureV13_RoundTrips()
    {
        var payload = Encoding.UTF8.GetBytes("Alpha-36 secure v13 payload \u2615");
        var enc = EnigmaSecureCodec.Encrypt(
            payload, "notes.txt", "hunter2",
            encryptFilename: false, iterations: 1000,
            cipherSuite: EnigmaCipherSuite.Alpha36);

        var text = Encoding.UTF8.GetString(enc.Data);
        Assert.StartsWith("ENIGMAVAULT v13\n", text);
        Assert.True(EnigmaSecureCodec.IsSecure(enc.Data));
        Assert.Equal(EnigmaSecureFile.Alpha36Version, EnigmaSecureCodec.PeekVersion(enc.Data));

        var dec = EnigmaSecureCodec.Decrypt(enc.Data, "hunter2");
        Assert.Equal(payload, dec.Payload);
        Assert.Equal("notes.txt", dec.Filename);
        Assert.True(dec.Configuration.IsAlpha36);

        Assert.Throws<EnigmaCryptoException>(() => EnigmaSecureCodec.Decrypt(enc.Data, "wrong"));
    }

    [Fact]
    public void Alpha36_SecureV14_Folder_RoundTrips()
    {
        (string Path, byte[] Data)[] files =
        [
            ("readme.txt", Encoding.UTF8.GetBytes("secure alpha36 folder")),
            ("docs/notes.md", Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("line\n", 40)))),
            ("empty.dat", [])
        ];

        var blob = EnigmaSecureContainerCodec.Encrypt(
            files, "SecureA36", "folder-pw",
            iterations: 1000, cipherSuite: EnigmaCipherSuite.Alpha36);

        var header = Encoding.UTF8.GetString(blob.AsSpan(0, Math.Min(blob.Length, 32)));
        Assert.StartsWith("ENIGMAVAULT v14\n", header);
        Assert.True(EnigmaSecureContainerCodec.IsSecureContainer(blob));
        Assert.Equal("SecureA36", EnigmaSecureContainerCodec.FolderName(blob, "folder-pw"));

        var paths = EnigmaSecureContainerCodec.ListPaths(blob, "folder-pw");
        Assert.Equal(files.Select(f => f.Path).OrderBy(p => p), paths.OrderBy(p => p));

        var dir = Path.Combine(Path.GetTempPath(), "ev-a36-v14-" + Guid.NewGuid().ToString("N"));
        try
        {
            var written = EnigmaSecureContainerCodec.ExtractContainer(blob, "folder-pw", dir);
            Assert.Equal(files.Length, written.Count);
            foreach (var (path, data) in files)
            {
                var native = Path.Combine(dir, path.Replace('/', Path.DirectorySeparatorChar));
                Assert.Equal(data, File.ReadAllBytes(native));
            }
        }
        finally
        {
            if (Directory.Exists(dir))
                Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void Alpha36_SecureV15_Streaming_RoundTrips()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "ev-a36-v15-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var source = Path.Combine(tempDir, "payload.bin");
            var data = Encoding.UTF8.GetBytes("Alpha-36 secure streaming v15 payload.");
            File.WriteAllBytes(source, data);

            var archive = Path.Combine(tempDir, "secure-stream.enigma");
            EnigmaSecureStreamContainerCodec.EncryptSingleFile(
                source, "payload.bin", "stream-pw",
                encryptFilename: false, archive,
                iterations: 1000, cipherSuite: EnigmaCipherSuite.Alpha36);

            Assert.Equal(EnigmaSecureStreamContainer.Alpha36Version, EnigmaHybridArchive.PeekVersion(archive));
            var preview = EnigmaSecureStreamContainerCodec.DecryptSingleFilePreview(archive, "stream-pw");
            Assert.Equal("payload.bin", preview.Filename);
            Assert.True(preview.Configuration.IsAlpha36);

            var restored = Path.Combine(tempDir, "restored.bin");
            var bytes = EnigmaSecureStreamContainerCodec.DecryptSingleFilePayload(archive, "stream-pw", restored);
            Assert.Equal(data.Length, bytes);
            Assert.Equal(data, File.ReadAllBytes(restored));
        }
        finally
        {
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void ArchiveTimestamp_UsesIso8601UtcFormat()
    {
        var config = EnigmaConfiguration.Default(EnigmaMode.M3);
        var encrypted = EnigmaFileCodec.Encrypt(Encoding.UTF8.GetBytes("x"), "sample.txt", config);
        var archiveText = Encoding.UTF8.GetString(encrypted.Data);

        Assert.Matches("\"createdAt\"\\s*:\\s*\"\\d{4}-\\d{2}-\\d{2}T\\d{2}:\\d{2}:\\d{2}(?:\\.\\d+)?Z\"", archiveText);
    }

    [Fact]
    public void SwiftFormattedV3Archive_DecryptsSuccessfully()
    {
        var config = new EnigmaConfiguration
        {
            Mode = EnigmaMode.M3,
            RotorNames = ["I", "II", "III"],
            Reflector = "B",
            Rings = "AAA",
            Positions = "AAA",
            PlugPairs = []
        };

        var encrypted = EnigmaFileCodec.Encrypt(Encoding.UTF8.GetBytes("A"), "A", config);
        var archiveText = Encoding.UTF8.GetString(encrypted.Data);
        var jsonPart = archiveText[(archiveText.IndexOf('\n') + 1)..];

        var swiftArchive = $"""
            ENIGMAVAULT v3
            {jsonPart}
            """;

        var decrypted = EnigmaFileCodec.Decrypt(Encoding.UTF8.GetBytes(swiftArchive));
        Assert.Equal("A", decrypted.Filename);
        Assert.Equal("A"u8.ToArray(), decrypted.Payload);
    }

    [Fact]
    public void V2LegacyPayload_DecryptsSuccessfully()
    {
        var config = new EnigmaConfiguration
        {
            Mode = EnigmaMode.M3,
            RotorNames = ["I", "II", "III"],
            Reflector = "B",
            Rings = "AAA",
            Positions = "AAA",
            PlugPairs = []
        };

        var payload = Encoding.UTF8.GetBytes("legacy");
        var machine = new EnigmaMachine(config);
        var encryptedFilename = machine.ProcessMessage(LegacyEncodeBytes(Encoding.UTF8.GetBytes("legacy.txt")));
        machine.Reset(config.RotorNames, config.Reflector, config.Rings, config.Positions);
        var ciphertext = machine.ProcessMessage(LegacyEncodeBytes(payload));

        const string v2Archive = """
            ENIGMAVAULT v2
            {
              "version": 2,
              "encryptedFilename": "FILENAME",
              "configuration": {
                "mode": "m3",
                "rotorNames": ["I", "II", "III"],
                "reflector": "B",
                "rings": "AAA",
                "positions": "AAA",
                "plugPairs": []
              },
              "ciphertext": "CIPHERTEXT",
              "createdAt": "2020-01-01T00:00:00Z"
            }
            """;

        var archive = v2Archive
            .Replace("CIPHERTEXT", GroupLettersInFives(ciphertext))
            .Replace("FILENAME", GroupLettersInFives(encryptedFilename));

        var decrypted = EnigmaFileCodec.Decrypt(Encoding.UTF8.GetBytes(archive));
        Assert.Equal("legacy.txt", decrypted.Filename);
        Assert.Equal(payload, decrypted.Payload);
    }

    [Fact]
    public void V1Legacy_EncryptRoundTrips()
    {
        var config = EnigmaConfiguration.Default(EnigmaMode.M3);
        var payload = Encoding.UTF8.GetBytes("legacy v1 payload");
        var encrypted = EnigmaFileCodec.Encrypt(payload, "legacy-v1.txt", config, formatVersion: 1);

        var archiveText = Encoding.UTF8.GetString(encrypted.Data);
        Assert.StartsWith("ENIGMAVAULT v1\n", archiveText);
        Assert.Contains("\n  \"version\"", archiveText);
        Assert.Contains("legacy-v1.txt", archiveText);

        var decrypted = EnigmaFileCodec.Decrypt(encrypted.Data);
        Assert.Equal("legacy-v1.txt", decrypted.Filename);
        Assert.Equal(payload, decrypted.Payload);
    }

    [Fact]
    public void V2Legacy_EncryptRoundTrips()
    {
        var config = EnigmaConfiguration.Default(EnigmaMode.M3);
        var payload = Encoding.UTF8.GetBytes("legacy v2 payload");
        var encrypted = EnigmaFileCodec.Encrypt(payload, "legacy-v2.txt", config, formatVersion: 2);

        var archiveText = Encoding.UTF8.GetString(encrypted.Data);
        Assert.StartsWith("ENIGMAVAULT v2\n", archiveText);
        Assert.Contains("\n  \"version\"", archiveText);
        Assert.DoesNotContain("legacy-v2.txt", archiveText);

        var decrypted = EnigmaFileCodec.Decrypt(encrypted.Data);
        Assert.Equal("legacy-v2.txt", decrypted.Filename);
        Assert.Equal(payload, decrypted.Payload);
    }

    [Fact]
    public void V3PlaintextFilename_EncryptRoundTrips()
    {
        var config = EnigmaConfiguration.Default(EnigmaMode.M3);
        var payload = Encoding.UTF8.GetBytes("visible name");
        var encrypted = EnigmaFileCodec.Encrypt(payload, "visible-name.txt", config, encryptFilename: false);

        var archiveText = Encoding.UTF8.GetString(encrypted.Data);
        Assert.StartsWith("ENIGMAVAULT v3\n", archiveText);
        Assert.Contains("visible-name.txt", archiveText);

        var decrypted = EnigmaFileCodec.Decrypt(encrypted.Data);
        Assert.Equal("visible-name.txt", decrypted.Filename);
        Assert.Equal(payload, decrypted.Payload);
    }

    [Fact]
    public void V3_RejectsBothFilenameFields()
    {
        const string archive = """
            ENIGMAVAULT v3
            {"version":3,"originalFilename":"leak.txt","encryptedFilename":"ABCDE","configuration":{"mode":"m3","rotorNames":["I","II","III"],"reflector":"B","rings":"AAA","positions":"AAA","plugPairs":[]},"ciphertext":"","payloadOriginalBytes":0,"payloadStoredBytes":0,"payloadCompressed":false,"createdAt":"2020-01-01T00:00:00Z"}
            """;

        Assert.Throws<EnigmaFileCodecException>(() =>
            EnigmaFileCodec.Decrypt(Encoding.UTF8.GetBytes(archive)));
    }

    [Fact]
    public void V3_RejectsEmptyPlaintextFilename()
    {
        const string archive = """
            ENIGMAVAULT v3
            {"version":3,"originalFilename":"","configuration":{"mode":"m3","rotorNames":["I","II","III"],"reflector":"B","rings":"AAA","positions":"AAA","plugPairs":[]},"ciphertext":"","payloadOriginalBytes":0,"payloadStoredBytes":0,"payloadCompressed":false,"createdAt":"2020-01-01T00:00:00Z"}
            """;

        Assert.Throws<EnigmaFileCodecException>(() =>
            EnigmaFileCodec.Decrypt(Encoding.UTF8.GetBytes(archive)));
    }

    private static string LegacyEncodeBytes(byte[] data)
    {
        var letters = new char[data.Length * 2];
        for (var index = 0; index < data.Length; index++)
        {
            var value = data[index];
            letters[index * 2] = (char)('A' + value / 26);
            letters[index * 2 + 1] = (char)('A' + value % 26);
        }
        return new string(letters);
    }

    private static string GroupLettersInFives(string text)
    {
        var letters = new string(text.Where(char.IsLetter).ToArray());
        var groups = new List<string>();
        for (var index = 0; index < letters.Length; index += 5)
        {
            var length = Math.Min(5, letters.Length - index);
            groups.Add(letters.Substring(index, length));
        }
        return string.Join(" ", groups);
    }

    [Fact]
    public void Plugboard_RejectsNonAsciiLetters()
    {
        Assert.Throws<EnigmaValidationException>(() => new EnigmaConfiguration
        {
            Mode = EnigmaMode.M3,
            RotorNames = ["I", "II", "III"],
            Reflector = "B",
            Rings = "AAA",
            Positions = "AAA",
            PlugPairs = ["Aß"]
        }.Validated());
    }

    [Fact]
    public void ProcessMessage_IgnoresNonAsciiLetters()
    {
        var config = EnigmaConfiguration.Default(EnigmaMode.M3);
        var asciiOnly = new EnigmaMachine(config).ProcessMessage("HELLO");
        var withUnicode = new EnigmaMachine(config).ProcessMessage("HEßLLO");

        Assert.Equal(asciiOnly, withUnicode);
    }

    [Fact]
    public void CustomMachineConfiguration_RoundTripsThroughArchive()
    {
        var config = new EnigmaConfiguration
        {
            Mode = EnigmaMode.M3,
            RotorNames = ["IV", "V", "III"],
            Reflector = "C",
            Rings = "XYZ",
            Positions = "QWE",
            PlugPairs = ["ZX", "MN"]
        };

        var payload = Encoding.UTF8.GetBytes("custom settings check");
        var encrypted = EnigmaFileCodec.Encrypt(payload, "report.pdf", config);
        var decrypted = EnigmaFileCodec.Decrypt(encrypted.Data);

        Assert.Equal(payload, decrypted.Payload);
        Assert.Equal("report.pdf", decrypted.Filename);
        Assert.Equal(config, decrypted.Configuration);
    }

    [Fact]
    public void WindowsReservedFilename_IsSanitized()
    {
        if (!OperatingSystem.IsWindows())
            return;

        var config = EnigmaConfiguration.Default(EnigmaMode.M3);
        var encrypted = EnigmaFileCodec.Encrypt(Encoding.UTF8.GetBytes("x"), "CON.txt", config);
        var decrypted = EnigmaFileCodec.Decrypt(encrypted.Data);

        Assert.Equal("file-con.txt", decrypted.Filename);
    }

    [Fact]
    public void MissingConfiguration_IsRejected()
    {
        const string archive = """
            ENIGMAVAULT v2
            {
              "version": 2,
              "encryptedFilename": "ABCDE",
              "configuration": null,
              "ciphertext": "",
              "createdAt": "2020-01-01T00:00:00Z"
            }
            """;

        Assert.Throws<EnigmaFileCodecException>(() =>
            EnigmaFileCodec.Decrypt(Encoding.UTF8.GetBytes(archive)));
    }

    [Fact]
    public void InvalidFilenameCharacters_AreStripped()
    {
        var config = EnigmaConfiguration.Default(EnigmaMode.M3);
        var encrypted = EnigmaFileCodec.Encrypt(Encoding.UTF8.GetBytes("x"), "report|data.txt", config);
        var decrypted = EnigmaFileCodec.Decrypt(encrypted.Data);
        Assert.Equal("reportdata.txt", decrypted.Filename);
    }

    [Fact]
    public void InvalidFilenameCharacters_RoundTripOnAllPlatforms()
    {
        var config = EnigmaConfiguration.Default(EnigmaMode.M3);
        var encrypted = EnigmaFileCodec.Encrypt(Encoding.UTF8.GetBytes("x"), "bad:name*.txt", config);
        var decrypted = EnigmaFileCodec.Decrypt(encrypted.Data);
        Assert.Equal("badname.txt", decrypted.Filename);
    }

    [Fact]
    public void NullCiphertext_IsRejected()
    {
        const string archive = """
            ENIGMAVAULT v2
            {
              "version": 2,
              "encryptedFilename": "ABCDE",
              "configuration": {
                "mode": "m3",
                "rotorNames": ["I", "II", "III"],
                "reflector": "B",
                "rings": "AAA",
                "positions": "AAA",
                "plugPairs": []
              },
              "ciphertext": null,
              "createdAt": "2020-01-01T00:00:00Z"
            }
            """;

        Assert.Throws<EnigmaFileCodecException>(() =>
            EnigmaFileCodec.Decrypt(Encoding.UTF8.GetBytes(archive)));
    }

    [Fact]
    public void Utf8BomHeader_IsAccepted()
    {
        var config = EnigmaConfiguration.Default(EnigmaMode.M3);
        var encrypted = EnigmaFileCodec.Encrypt(Encoding.UTF8.GetBytes("bom"), "test.txt", config);
        var withBom = Encoding.UTF8.GetPreamble().Concat(encrypted.Data).ToArray();
        var decrypted = EnigmaFileCodec.Decrypt(withBom);
        Assert.Equal("bom"u8.ToArray(), decrypted.Payload);
        Assert.Equal("test.txt", decrypted.Filename);
    }

    [Fact]
    public void StreamCodec_DenseEncodeDecode_RoundTrips()
    {
        var data = Enumerable.Range(0, 256).Select(i => (byte)i).ToArray();
        var letters = EnigmaStreamCodec.DenseEncode(data);
        Assert.Equal(29 * ((data.Length + 16) / 17), letters.Length);
        var restored = EnigmaStreamCodec.DenseDecode(letters, data.Length);
        Assert.NotNull(restored);
        Assert.Equal(data, restored);
    }

    [Fact]
    public void StreamCodec_PackUnpack_UsesCompressionWhenHelpful()
    {
        var data = new byte[4096];
        Array.Fill(data, (byte)0x41);
        var (letters, info) = EnigmaStreamCodec.Pack(data);
        Assert.True(info.Compressed);
        Assert.True(info.Codec is PayloadCodec.Zlib or PayloadCodec.Lzma);
        Assert.True(info.StoredBytes < info.OriginalBytes);
        var restored = EnigmaStreamCodec.Unpack(letters, info);
        Assert.Equal(data, restored);
    }

    [Fact]
    public void Lzma_RoundTrips()
    {
        var data = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("EnigmaVault LZMA vendored codec check. ", 300)));
        var wire = EnigmaLzma.Compress(data);
        var restored = EnigmaLzma.Decompress(wire, data.Length);
        Assert.Equal(data, restored);
    }

    [Fact]
    public void StreamCodec_Pack_LargePayloadCompressesAndRoundTrips()
    {
        var data = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("The quick brown fox jumps over the lazy dog. ", 400)));
        var (letters, info) = EnigmaStreamCodec.Pack(data);
        Assert.True(info.Compressed);
        Assert.Equal(data, EnigmaStreamCodec.Unpack(letters, info));
    }

    [Fact]
    public void StreamCodec_Pack_UsesLzmaWhenSmallest()
    {
        var sb = new StringBuilder("<root>\n");
        for (var i = 0; i < 2500; i++)
            sb.Append("<item id=\"").Append(i).Append("\">value-").Append(i).Append("</item>\n");
        sb.Append("</root>");
        var data = Encoding.UTF8.GetBytes(sb.ToString());
        var lzmaWire = EnigmaLzma.Compress(data);
        var (letters, info) = EnigmaStreamCodec.Pack(data);
        if (info.StoredBytes == lzmaWire.Length)
            Assert.Equal(PayloadCodec.Lzma, info.Codec);
        Assert.Equal(data, EnigmaStreamCodec.Unpack(letters, info));
    }

    [Fact]
    public void StreamCodec_Pack_SkipsLzmaForSmallFiles()
    {
        var (_, info) = EnigmaStreamCodec.Pack("tiny"u8.ToArray());
        Assert.Equal(PayloadCodec.None, info.Codec);
    }

    [Fact]
    public void StreamCodec_LegacyZlibBoolArchiveRoundTrips()
    {
        var data = new byte[2048];
        Array.Fill(data, (byte)0x42);
        var (letters, info) = EnigmaStreamCodec.Pack(data);
        Assert.Equal(PayloadCodec.Zlib, info.Codec);
        var legacy = new EnigmaStreamCodec.StreamInfo(info.OriginalBytes, info.StoredBytes, PayloadCodec.Zlib);
        var restored = EnigmaStreamCodec.Unpack(letters, legacy);
        Assert.Equal(data, restored);
    }

    [Fact]
    public void StreamCodec_PackUnpack_EmptyData()
    {
        var (letters, info) = EnigmaStreamCodec.Pack([]);
        Assert.Equal("", letters);
        Assert.Equal(0, info.OriginalBytes);
        Assert.Equal(0, info.StoredBytes);
        Assert.False(info.Compressed);
        Assert.Equal([], EnigmaStreamCodec.Unpack(letters, info));
    }

    [Fact]
    public void V3Archive_RoundTripsBinaryPayload()
    {
        var bytes = Enumerable.Range(0, 256).Select(i => (byte)i).ToArray();
        var config = EnigmaConfiguration.Default(EnigmaMode.M3);
        var encrypted = EnigmaFileCodec.Encrypt(bytes, "binary.bin", config);
        var archiveText = Encoding.UTF8.GetString(encrypted.Data);
        Assert.StartsWith("ENIGMAVAULT v3\n", archiveText);
        Assert.True(
            archiveText.Contains("\"payloadOriginalBytes\":256")
            || archiveText.Contains("\"payloadOriginalBytes\": 256"),
            "archive should record payloadOriginalBytes");

        var decrypted = EnigmaFileCodec.Decrypt(encrypted.Data);
        Assert.Equal(bytes, decrypted.Payload);
        Assert.Equal("binary.bin", decrypted.Filename);
    }

    [Fact]
    public void V3Archive_MissingStreamMetadata_IsRejected()
    {
        const string archive = """
            ENIGMAVAULT v3
            {
              "version": 3,
              "encryptedFilename": "ABCDE",
              "configuration": {
                "mode": "m3",
                "rotorNames": ["I", "II", "III"],
                "reflector": "B",
                "rings": "AAA",
                "positions": "AAA",
                "plugPairs": []
              },
              "ciphertext": "",
              "createdAt": "2020-01-01T00:00:00Z"
            }
            """;

        Assert.Throws<EnigmaFileCodecException>(() =>
            EnigmaFileCodec.Decrypt(Encoding.UTF8.GetBytes(archive)));
    }

    [Fact]
    public void AtomicFile_WriteLeavesNoTempFiles()
    {
        var directory = Path.Combine(Path.GetTempPath(), "enigmavault-audit-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(directory);
        var target = Path.Combine(directory, "output.bin");
        var payload = Encoding.UTF8.GetBytes("atomic-write");

        try
        {
            AtomicFile.WriteAllBytes(target, payload);
            Assert.Equal(payload, File.ReadAllBytes(target));
            Assert.Empty(Directory.GetFiles(directory, "*.tmp"));
        }
        finally
        {
            if (Directory.Exists(directory))
                Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public void V3_StoredFields_HaveNoGroupingSpaces()
    {
        var config = EnigmaConfiguration.MaximumSecurity;
        var payload = Encoding.UTF8.GetBytes("the quick brown fox jumps over the lazy dog");
        var encrypted = EnigmaFileCodec.Encrypt(payload, "lever-three-check.txt", config);
        var json = Encoding.UTF8.GetString(encrypted.Data);

        Assert.DoesNotContain(" ", JsonStringValue(json, "ciphertext"));
        Assert.DoesNotContain(" ", JsonStringValue(json, "encryptedFilename"));

        var decrypted = EnigmaFileCodec.Decrypt(encrypted.Data);
        Assert.Equal(payload, decrypted.Payload);
        Assert.Equal("lever-three-check.txt", decrypted.Filename);
    }

    private static string JsonStringValue(string json, string key)
    {
        var match = System.Text.RegularExpressions.Regex.Match(
            json, "\"" + key + "\"\\s*:\\s*\"([^\"]*)\"");
        return match.Success ? match.Groups[1].Value : "";
    }

    // ----- EnigmaCrypto (step 1): pinned cross-platform vectors + AES round trip -----

    [Fact]
    public void Crypto_Pbkdf2_MatchesVector()
    {
        var salt = Enumerable.Range(0, 16).Select(i => (byte)i).ToArray();
        var material = EnigmaCrypto.DeriveKeyMaterial("EnigmaVault", salt, 1000);
        Assert.Equal(
            "bece3ae263137ae6fb491b282f50443639fe73f439f787d3f425fee7fb2d09a3ac001d8ae620bc3f5f1870aa04f222f61f6e0874353c39cac74e1a2bade2f286",
            Convert.ToHexString(material).ToLowerInvariant());
    }

    [Fact]
    public void Crypto_DerivedConfig_MatchesVector()
    {
        var seed = Convert.FromHexString("ac001d8ae620bc3f5f1870aa04f222f61f6e0874353c39cac74e1a2bade2f286");
        var c = EnigmaCrypto.DeriveConfiguration(seed);
        Assert.Equal(new[] { "Beta", "II", "VIII", "VII" }, c.RotorNames);
        Assert.Equal("B-Thin", c.Reflector);
        Assert.Equal("KPGU", c.Rings);
        Assert.Equal("VDHH", c.Positions);
        Assert.Equal(new[] { "BV", "EN", "PQ", "KO", "GJ", "DM", "YZ", "TW", "LX", "IS" }, c.PlugPairs);
    }

    [Fact]
    public void Crypto_RoundTrip_And_WrongPassword()
    {
        var salt = EnigmaCrypto.RandomSalt();
        var good = EnigmaCrypto.DeriveSecrets("correct", salt, 1000);
        var bad = EnigmaCrypto.DeriveSecrets("wrong", salt, 1000);
        var sealed_ = EnigmaCrypto.Seal(Encoding.UTF8.GetBytes("Tim was here!"), good.AesKey, EnigmaCrypto.RandomNonce());
        Assert.Equal("Tim was here!", Encoding.UTF8.GetString(EnigmaCrypto.Open(sealed_, good.AesKey)));
        Assert.Throws<EnigmaCryptoException>(() => EnigmaCrypto.Open(sealed_, bad.AesKey));
    }

    // ----- EnigmaSecureCodec (step 2): v5 secure format -----

    [Fact]
    public void Secure_RoundTrip_PlainName()
    {
        var payload = Encoding.UTF8.GetBytes("Tim was here! \u2615");
        var enc = EnigmaSecureCodec.Encrypt(payload, "notes.txt", "hunter2", encryptFilename: false, iterations: 1000);
        Assert.True(EnigmaSecureCodec.IsSecure(enc.Data));
        var dec = EnigmaSecureCodec.Decrypt(enc.Data, "hunter2");
        Assert.Equal(payload, dec.Payload);
        Assert.Equal("notes.txt", dec.Filename);
    }

    [Fact]
    public void Secure_RoundTrip_EncryptedName_DoesNotLeakName()
    {
        var payload = Enumerable.Repeat((byte)7, 4096).ToArray();
        var enc = EnigmaSecureCodec.Encrypt(payload, "secret plans.pdf", "correct horse", encryptFilename: true, iterations: 1000);
        var text = Encoding.UTF8.GetString(enc.Data);
        Assert.DoesNotContain("secret plans", text);
        var dec = EnigmaSecureCodec.Decrypt(enc.Data, "correct horse");
        Assert.Equal(payload, dec.Payload);
        Assert.Equal("secret plans.pdf", dec.Filename);
    }

    [Fact]
    public void Secure_WrongPassword_Throws()
    {
        var enc = EnigmaSecureCodec.Encrypt(Encoding.UTF8.GetBytes("classified"), "x.txt", "right", encryptFilename: true, iterations: 1000);
        Assert.Throws<EnigmaCryptoException>(() => EnigmaSecureCodec.Decrypt(enc.Data, "wrong"));
    }

    [Fact]
    public void Secure_FilenameTamper_Detected()
    {
        var enc = EnigmaSecureCodec.Encrypt(Encoding.UTF8.GetBytes("data"), "real.txt", "pw", encryptFilename: false, iterations: 1000);
        var text = Encoding.UTF8.GetString(enc.Data).Replace("real.txt", "fake.txt");
        Assert.Throws<EnigmaCryptoException>(() => EnigmaSecureCodec.Decrypt(Encoding.UTF8.GetBytes(text), "pw"));
    }

    [Fact]
    public void Secure_NoMachineSettings_Stored()
    {
        var enc = EnigmaSecureCodec.Encrypt(Encoding.UTF8.GetBytes("payload"), "f.bin", "pw", encryptFilename: false, iterations: 1000);
        var text = Encoding.UTF8.GetString(enc.Data);
        Assert.DoesNotContain("rotorNames", text);
        Assert.DoesNotContain("plugPairs", text);
        Assert.DoesNotContain("configuration", text);
    }

    // ----- EnigmaSecureContainerCodec (step 3): v6 secure container -----

    private static readonly (string Path, byte[] Data)[] V6Files =
    [
        ("readme.txt", Encoding.UTF8.GetBytes("Tim was here!")),
        ("docs/notes.md", Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("agenda\n", 200)))),
        ("empty.dat", []),
        ("deep/a/b/leaf.bin", Enumerable.Range(0, 400).Select(i => (byte)((i * 37) & 0xFF)).ToArray())
    ];

    [Fact]
    public void SecureContainer_RoundTrip()
    {
        var blob = EnigmaSecureContainerCodec.Encrypt(V6Files, "MyFolder", "hunter2", iterations: 1000);
        Assert.True(EnigmaSecureContainerCodec.IsSecureContainer(blob));
        Assert.Equal("MyFolder", EnigmaSecureContainerCodec.FolderName(blob, "hunter2"));

        var paths = EnigmaSecureContainerCodec.ListPaths(blob, "hunter2");
        Assert.Equal(V6Files.Select(f => f.Path).OrderBy(p => p), paths.OrderBy(p => p));

        var dir = Path.Combine(Path.GetTempPath(), "ev6-test-" + Guid.NewGuid().ToString("N"));
        try
        {
            var written = EnigmaSecureContainerCodec.ExtractContainer(blob, "hunter2", dir);
            Assert.Equal(V6Files.Length, written.Count);
            foreach (var (path, data) in V6Files)
            {
                var native = Path.Combine(dir, path.Replace('/', Path.DirectorySeparatorChar));
                Assert.Equal(data, File.ReadAllBytes(native));
            }
        }
        finally
        {
            if (Directory.Exists(dir))
                Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void SecureContainer_WrongPassword_Throws()
    {
        var blob = EnigmaSecureContainerCodec.Encrypt(
            [("a.txt", Encoding.UTF8.GetBytes("secret"))], "F", "right", iterations: 1000);
        Assert.Throws<EnigmaCryptoException>(() => EnigmaSecureContainerCodec.ListPaths(blob, "wrong"));
    }

    [Fact]
    public void SecureContainer_NoPlaintextPaths()
    {
        var blob = EnigmaSecureContainerCodec.Encrypt(V6Files, "MyFolder", "pw", iterations: 1000);
        var text = Encoding.UTF8.GetString(blob);
        Assert.DoesNotContain("readme.txt", text);
        Assert.DoesNotContain("docs/", text);
        Assert.DoesNotContain("notes.md", text);
        Assert.DoesNotContain("MyFolder", text);
        Assert.DoesNotContain("leaf.bin", text);
    }

    [Fact]
    public void InvalidPayloadCodec_IsRejected()
    {
        var data = new byte[4096];
        Array.Fill(data, (byte)0x41);
        var enc = EnigmaSecureCodec.Encrypt(data, "f.txt", "pw", encryptFilename: false, iterations: 1000);
        var text = Encoding.UTF8.GetString(enc.Data);
        if (Regex.IsMatch(text, "\"payloadCodec\"\\s*:\\s*\"[^\"]*\""))
            text = Regex.Replace(text, "\"payloadCodec\"\\s*:\\s*\"[^\"]*\"", "\"payloadCodec\":\"bogus\"");
        else
            text = Regex.Replace(
                text,
                "\"payloadCompressed\"\\s*:\\s*true",
                "\"payloadCodec\":\"bogus\",\"payloadCompressed\":true");
        Assert.Contains("bogus", text);
        Assert.Throws<EnigmaFileCodecException>(() =>
            EnigmaSecureCodec.Decrypt(Encoding.UTF8.GetBytes(text), "pw"));
    }

    [Fact]
    public void ExcessiveKdfIterations_IsRejected()
    {
        var enc = EnigmaSecureCodec.Encrypt("x"u8.ToArray(), "f.txt", "pw", encryptFilename: false, iterations: 1000);
        var text = Encoding.UTF8.GetString(enc.Data);
        text = Regex.Replace(
            text,
            "\"kdfIterations\"\\s*:\\s*1000",
            $"\"kdfIterations\":{EnigmaValidation.MaxKdfIterations + 1}");
        Assert.Throws<EnigmaFileCodecException>(() =>
            EnigmaSecureCodec.Decrypt(Encoding.UTF8.GetBytes(text), "pw"));
    }

    [Fact]
    public void SecureContainer_DuplicatePath_IsRejected()
    {
        Assert.Throws<EnigmaFileCodecException>(() =>
            EnigmaSecureContainerCodec.Encrypt(
                [("dup.txt", "a"u8.ToArray()), ("dup.txt", "b"u8.ToArray())],
                "F", "pw", iterations: 1000));
    }

    [Fact]
    public void SecureContainer_Empty_IsRejected()
    {
        Assert.Throws<EnigmaFileCodecException>(() =>
            EnigmaSecureContainerCodec.Encrypt([], "F", "pw", iterations: 1000));
    }

    [Fact]
    public void SecureContainer_Extract_RefusesOverwrite()
    {
        var blob = EnigmaSecureContainerCodec.Encrypt(
            [("a.txt", "AAA"u8.ToArray())], "F", "pw", iterations: 1000);
        var dir = Path.Combine(Path.GetTempPath(), "ev6-overwrite-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        var existing = Path.Combine(dir, "a.txt");
        File.WriteAllBytes(existing, "existing"u8.ToArray());
        try
        {
            Assert.Throws<EnigmaFileCodecException>(() =>
                EnigmaSecureContainerCodec.ExtractContainer(blob, "pw", dir));
        }
        finally
        {
            if (Directory.Exists(dir))
                Directory.Delete(dir, recursive: true);
        }
    }

    [Fact]
    public void FilenameSanitization_StripsTrailingDotAndSpace()
    {
        Assert.Equal("report.pdf", EnigmaValidation.SanitizedFilename("report.pdf.  "));
    }

    [Fact]
    public void CompressionHeuristics_SkipsLzmaOnUniform()
    {
        var uniform = new byte[65_536];
        Array.Fill(uniform, (byte)0x41);
        Assert.False(CompressionHeuristics.ShouldTryLzma(uniform));
        var (_, infoUniform) = EnigmaStreamCodec.Pack(uniform);
        Assert.NotEqual(PayloadCodec.Lzma, infoUniform.Codec);

        var sb = new StringBuilder("<root>\n");
        for (var i = 0; i < 800; i++)
            sb.Append("<item id=\"").Append(i).Append("\">value-").Append(i).Append("</item>\n");
        sb.Append("</root>");
        Assert.True(CompressionHeuristics.ShouldTryLzma(Encoding.UTF8.GetBytes(sb.ToString())));
    }

    [Fact]
    public void CompactJsonArchive_RoundTrips()
    {
        var payload = "compact json check"u8.ToArray();
        var encrypted = EnigmaFileCodec.Encrypt(payload, "note.txt", EnigmaConfiguration.Default(EnigmaMode.M3));
        var text = Encoding.UTF8.GetString(encrypted.Data);
        Assert.DoesNotContain("\n  ", text);
        var decrypted = EnigmaFileCodec.Decrypt(encrypted.Data);
        Assert.Equal(payload, decrypted.Payload);
    }

    [Fact]
    public void FolderCreateContainer_StreamingRoundTrip()
    {
        var root = Path.Combine(Path.GetTempPath(), "ev-stream-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(root);
        try
        {
            for (var i = 0; i < 8; i++)
            {
                var sub = Path.Combine(root, "dir" + i);
                Directory.CreateDirectory(sub);
                File.WriteAllBytes(Path.Combine(sub, "a.txt"), Encoding.UTF8.GetBytes("file-" + i));
            }

            var container = EnigmaContainerCodec.CreateContainer(root, EnigmaConfiguration.Default(EnigmaMode.M3));
            var extractDir = Path.Combine(Path.GetTempPath(), "ev-stream-out-" + Guid.NewGuid().ToString("N"));
            Directory.CreateDirectory(extractDir);
            try
            {
                EnigmaContainerCodec.ExtractContainer(container, extractDir);
                for (var i = 0; i < 8; i++)
                {
                    var content = File.ReadAllBytes(Path.Combine(extractDir, "dir" + i, "a.txt"));
                    Assert.Equal(Encoding.UTF8.GetBytes("file-" + i), content);
                }
            }
            finally
            {
                if (Directory.Exists(extractDir))
                    Directory.Delete(extractDir, recursive: true);
            }
        }
        finally
        {
            if (Directory.Exists(root))
                Directory.Delete(root, recursive: true);
        }
    }

    [Fact]
    public void ChunkedPackFile_MatchesBufferedPack()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "ev-chunk-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var data = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("The quick brown fox jumps over the lazy dog. ", 30_000)));
            Assert.True(data.Length >= EnigmaStreamCodec.ChunkedPackThresholdBytes);

            var source = Path.Combine(tempDir, "source.bin");
            File.WriteAllBytes(source, data);

            var (bufferedLetters, bufferedInfo) = EnigmaStreamCodec.Pack(data);
            var (fileLetters, fileInfo) = EnigmaStreamCodec.PackFile(source);
            Assert.Equal(bufferedLetters, fileLetters);
            Assert.Equal(bufferedInfo, fileInfo);

            var restoredBuffered = EnigmaStreamCodec.Unpack(bufferedLetters, bufferedInfo);
            var destination = Path.Combine(tempDir, "out.bin");
            EnigmaStreamCodec.UnpackToFile(fileLetters, fileInfo, destination);
            var restoredFile = File.ReadAllBytes(destination);
            Assert.Equal(data, restoredBuffered);
            Assert.Equal(data, restoredFile);
        }
        finally
        {
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void SecureDiskName_AlwaysObfuscated()
    {
        var hidden = EnigmaSecureCodec.Encrypt(
            "secret"u8.ToArray(), "notes.txt", "pw", encryptFilename: true, iterations: 1000);
        var visible = EnigmaSecureCodec.Encrypt(
            "secret"u8.ToArray(), "notes.txt", "pw", encryptFilename: false, iterations: 1000);
        foreach (var enc in new[] { hidden, visible })
        {
            Assert.NotEqual("notes.txt.enigma", enc.SuggestedArchiveFilename);
            Assert.Equal(24, enc.EncryptedDiskFilename.Length);
            Assert.True(enc.EncryptedDiskFilename.All(ch => ch is >= 'A' and <= 'Z'));
        }
    }

    [Fact]
    public void StreamContainerV7_SingleFile_RoundTrip()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "ev-v7-single-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var source = Path.Combine(tempDir, "large.txt");
            var data = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("Phase3 streaming test payload. ", 50_000)));
            File.WriteAllBytes(source, data);

            var archive = Path.Combine(tempDir, "out.enigma");
            EnigmaStreamContainerCodec.EncryptSingleFile(
                source, "large.txt", EnigmaConfiguration.MaximumSecurity, archive);

            Assert.Equal(EnigmaStreamContainer.CurrentVersion, EnigmaHybridArchive.PeekVersion(archive));
            var preview = EnigmaStreamContainerCodec.DecryptSingleFilePreview(archive);
            Assert.Equal("large.txt", preview.Filename);

            var restored = Path.Combine(tempDir, "restored.txt");
            var bytes = EnigmaStreamContainerCodec.DecryptSingleFilePayload(archive, restored);
            Assert.Equal(data.Length, bytes);
            Assert.Equal(data, File.ReadAllBytes(restored));
        }
        finally
        {
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void SecureStreamContainerV8_SingleFile_RoundTrip()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "ev-v8-single-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var source = Path.Combine(tempDir, "secret.bin");
            var data = Encoding.UTF8.GetBytes(string.Concat(Enumerable.Repeat("Secure v8 hybrid archive. ", 40_000)));
            File.WriteAllBytes(source, data);

            var archive = Path.Combine(tempDir, "secure.enigma");
            EnigmaSecureStreamContainerCodec.EncryptSingleFile(
                source, "secret.bin", "test-password", encryptFilename: true, archive, iterations: 1000);

            Assert.Equal(EnigmaSecureStreamContainer.CurrentVersion, EnigmaHybridArchive.PeekVersion(archive));
            var preview = EnigmaSecureStreamContainerCodec.DecryptSingleFilePreview(archive, "test-password");
            Assert.Equal("secret.bin", preview.Filename);

            var restored = Path.Combine(tempDir, "restored.bin");
            var bytes = EnigmaSecureStreamContainerCodec.DecryptSingleFilePayload(archive, "test-password", restored);
            Assert.Equal(data.Length, bytes);
            Assert.Equal(data, File.ReadAllBytes(restored));
        }
        finally
        {
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void StreamContainerV7_Folder_RoundTrip()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "ev-v7-folder-" + Guid.NewGuid().ToString("N"));
        var root = Path.Combine(tempDir, "MyFolder");
        Directory.CreateDirectory(Path.Combine(root, "sub"));
        try
        {
            File.WriteAllText(Path.Combine(root, "a.txt"), "alpha");
            File.WriteAllText(Path.Combine(root, "sub", "b.txt"), "beta");

            var archive = Path.Combine(tempDir, "folder.enigma");
            EnigmaStreamContainerCodec.CreateContainer(root, EnigmaConfiguration.MaximumSecurity, archive);

            Assert.Equal("MyFolder", EnigmaStreamContainerCodec.DecodeFolderName(archive));
            var paths = EnigmaStreamContainerCodec.ListPaths(archive);
            Assert.Equal(2, paths.Count);
            Assert.Contains("a.txt", paths);
            Assert.Contains("sub/b.txt", paths);

            var extractDir = Path.Combine(tempDir, "extracted");
            var written = EnigmaStreamContainerCodec.ExtractContainer(archive, extractDir);
            Assert.Equal(2, written.Count);
            Assert.Equal("alpha", File.ReadAllText(Path.Combine(extractDir, "a.txt")));
            Assert.Equal("beta", File.ReadAllText(Path.Combine(extractDir, "sub", "b.txt")));
        }
        finally
        {
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void SecureStreamContainerV8_Folder_RoundTrip()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "ev-v8-folder-" + Guid.NewGuid().ToString("N"));
        var root = Path.Combine(tempDir, "SecureFolder");
        Directory.CreateDirectory(Path.Combine(root, "nested"));
        try
        {
            File.WriteAllText(Path.Combine(root, "one.txt"), "111");
            File.WriteAllText(Path.Combine(root, "nested", "two.txt"), "222");

            var archive = Path.Combine(tempDir, "secure-folder.enigma");
            EnigmaSecureStreamContainerCodec.CreateContainer(root, "folder-pw", archive, iterations: 1000);

            Assert.Equal("SecureFolder", EnigmaSecureStreamContainerCodec.FolderName(archive, "folder-pw"));
            var paths = EnigmaSecureStreamContainerCodec.ListPaths(archive, "folder-pw");
            Assert.Equal(2, paths.Count);

            var extractDir = Path.Combine(tempDir, "extracted");
            var written = EnigmaSecureStreamContainerCodec.ExtractContainer(archive, "folder-pw", extractDir);
            Assert.Equal(2, written.Count);
            Assert.Equal("111", File.ReadAllText(Path.Combine(extractDir, "one.txt")));
            Assert.Equal("222", File.ReadAllText(Path.Combine(extractDir, "nested", "two.txt")));
        }
        finally
        {
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void SuggestedContainerFilenames_AreEncryptedLettersNotPlaceholders()
    {
        var config = EnigmaConfiguration.MaximumSecurity;
        var folderSuggested = EnigmaContainerCodec.SuggestedContainerFilename("MyFolder", config);
        Assert.EndsWith(".enigma", folderSuggested);
        Assert.NotEqual("FOLDER.enigma", folderSuggested);
        Assert.Matches("^[A-Z]+\\.enigma$", folderSuggested);

        var fileSuggested = EnigmaStreamContainerCodec.SuggestedArchiveFilename("notes.txt", config);
        Assert.EndsWith(".enigma", fileSuggested);
        Assert.NotEqual("STREAMING.enigma", fileSuggested);
        Assert.NotEqual("notes.txt.enigma", fileSuggested);
    }

    [Fact]
    public void PackFile_AcceptsStreamSizedPayload()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "ev-pack-stream-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var size = EnigmaValidation.MaxPayloadBytes + 1024;
            var source = Path.Combine(tempDir, "large.bin");
            using (var stream = File.Create(source))
                stream.SetLength(size);

            var lettersPath = Path.Combine(tempDir, "letters.txt");
            var info = EnigmaStreamCodec.PackFileToLetterFile(source, lettersPath);
            Assert.Equal(size, info.OriginalBytes);
            Assert.True(new FileInfo(lettersPath).Length > 0);
        }
        finally
        {
            if (Directory.Exists(tempDir))
                Directory.Delete(tempDir, recursive: true);
        }
    }

    [Fact]
    public void ShouldUseStreamingFormat_TriggersAboveLegacyCaps()
    {
        Assert.False(EnigmaValidation.ShouldUseStreamingFormat(
            EnigmaValidation.MaxPayloadBytes - 1, EnigmaValidation.MaxArchiveBytes));
        Assert.True(EnigmaValidation.ShouldUseStreamingFormat(
            EnigmaValidation.MaxPayloadBytes, 0));
        Assert.True(EnigmaValidation.ShouldUseStreamingFormat(
            EnigmaValidation.MaxPayloadBytes + 1, 0));
        Assert.True(EnigmaValidation.ShouldUseStreamingFormat(
            0, EnigmaValidation.MaxArchiveBytes + 1L));
    }

    [Fact]
    public void SecureContainer_BodyPathBinding_SwapDetected()
    {
        // Swap two entries' encrypted paths; bodies are AAD-bound to their own path,
        // so extraction must fail rather than deliver content under the wrong name.
        var blob = EnigmaSecureContainerCodec.Encrypt(
            [("a.txt", Encoding.UTF8.GetBytes("AAA")), ("b.txt", Encoding.UTF8.GetBytes("BBB"))],
            "F", "pw", iterations: 1000);
        var text = Encoding.UTF8.GetString(blob);

        var matches = System.Text.RegularExpressions.Regex.Matches(
            text, "\"encryptedPath\"\\s*:\\s*\"([^\"]*)\"");
        Assert.True(matches.Count == 2, "test setup: need two entries");
        var pathA = matches[0].Groups[1].Value;
        var pathB = matches[1].Groups[1].Value;
        Assert.NotEqual(pathA, pathB);

        var swapped = text.Replace(pathA, "@@TMP@@").Replace(pathB, pathA).Replace("@@TMP@@", pathB);

        var dir = Path.Combine(Path.GetTempPath(), "ev6-swap-" + Guid.NewGuid().ToString("N"));
        try
        {
            Assert.Throws<EnigmaCryptoException>(() =>
                EnigmaSecureContainerCodec.ExtractContainer(Encoding.UTF8.GetBytes(swapped), "pw", dir));
        }
        finally
        {
            if (Directory.Exists(dir))
                Directory.Delete(dir, recursive: true);
        }
    }
}