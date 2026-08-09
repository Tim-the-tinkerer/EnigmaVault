namespace EnigmaVault.Core;

public sealed class EnigmaValidationException : Exception
{
    public EnigmaValidationException(string message) : base(message) { }
}

public static class EnigmaValidation
{
    public static readonly HashSet<string> RotorNames =
    [
        "I", "II", "III", "IV", "V", "VI", "VII", "VIII", "Beta", "Gamma"
    ];

    public static readonly HashSet<string> ReflectorNames = ["B", "C", "B-Thin", "C-Thin"];

    public static readonly HashSet<string> GreekRotors = ["Beta", "Gamma"];

    public const int MaxFilenameUtf8Bytes = 120;

    public const int MaxPayloadBytes = 256 * 1024 * 1024;

    public const int MaxArchiveBytes = 512 * 1024 * 1024;

    /// <summary>Phase 3 (v7/v8): per-entry payload cap on disk (2 GiB).</summary>
    public const long MaxStreamPayloadBytes = 2L * 1024 * 1024 * 1024;

    /// <summary>Phase 3 (v7/v8): on-disk archive size cap (metadata is streamed; payload is not fully buffered).</summary>
    public const long MaxStreamArchiveBytes = 16L * 1024 * 1024 * 1024;

    public const int MaxContainerEntries = 10_000;

    public const int MaxKdfIterations = 10_000_000;

    private static readonly HashSet<string> WindowsReservedNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "CON", "PRN", "AUX", "NUL",
        "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    };

    private static readonly HashSet<char> CrossPlatformForbiddenFilenameChars =
        new("\\/:*?\"<>|");

    public static string NormalizeRotorName(string name)
    {
        var trimmed = name.Trim();
        return trimmed.ToLowerInvariant() switch
        {
            "beta" => "Beta",
            "gamma" => "Gamma",
            _ => trimmed.ToUpperInvariant()
        };
    }

    public static bool IsValidAlpha36Field(string? value) =>
        Alpha36Letters.IsValidField(value);

    public static bool IsValidAscii94Field(string? value) =>
        Ascii94Letters.IsValidField(value);

    public static EnigmaConfiguration Validate(EnigmaConfiguration configuration)
    {
        if (configuration.ResolvedCipherSuite == EnigmaCipherSuite.Alpha36)
            return ValidateAlpha36(configuration);
        if (configuration.ResolvedCipherSuite == EnigmaCipherSuite.Ascii)
            return ValidateAscii94(configuration);

        var config = configuration.Normalized();
        config.RotorNames ??= [];
        config.PlugPairs ??= [];
        config.Reflector ??= "B";
        config.Rings ??= "";
        config.Positions ??= "";

        var expectedRotors = config.Mode == EnigmaMode.M3 ? 3 : 4;

        if (config.RotorNames.Count != expectedRotors)
        {
            throw new EnigmaValidationException(
                $"{config.Mode.ToString().ToUpperInvariant()} mode requires {expectedRotors} rotors, but {config.RotorNames.Count} were provided.");
        }

        var seenRotors = new HashSet<string>();
        foreach (var name in config.RotorNames)
        {
            if (!RotorNames.Contains(name))
                throw new EnigmaValidationException($"Unknown rotor: {name}. Valid rotors are I–VIII, Beta, and Gamma.");

            if (!seenRotors.Add(name))
                throw new EnigmaValidationException($"Rotor {name} is used more than once. Each rotor can appear only once.");
        }

        if (config.Mode == EnigmaMode.M4)
        {
            var first = config.RotorNames.FirstOrDefault() ?? "";
            if (!GreekRotors.Contains(first))
                throw new EnigmaValidationException($"M4 mode requires Beta or Gamma as the leftmost rotor, not {first}.");
        }

        if (!ReflectorNames.Contains(config.Reflector))
            throw new EnigmaValidationException($"Unknown reflector: {config.Reflector}.");

        if (config.Mode == EnigmaMode.M3 && (config.Reflector == "B-Thin" || config.Reflector == "C-Thin"))
            throw new EnigmaValidationException($"{config.Reflector} requires M4 mode.");

        ValidateLetterSettings(config.Rings, expectedRotors, "Ring settings");
        ValidateLetterSettings(config.Positions, expectedRotors, "Starting positions");
        ValidatePlugPairs(config.PlugPairs);
        return config;
    }

    public static void ValidatePlugPairs(IReadOnlyList<string>? pairs)
    {
        pairs ??= [];
        if (pairs.Count > 10)
            throw new EnigmaValidationException($"The plugboard supports at most 10 pairs, but {pairs.Count} were provided.");

        var used = new HashSet<char>();
        foreach (var pair in pairs)
        {
            var letters = pair.Where(EnigmaLetters.IsAsciiLetter).Select(EnigmaLetters.ToUpperAsciiLetter).ToArray();
            if (letters.Length != 2)
                throw new EnigmaValidationException($"Invalid plugboard pair: {pair}. Each pair must be two distinct letters.");

            if (letters[0] == letters[1])
                throw new EnigmaValidationException($"Invalid plugboard pair: {pair}. Each pair must be two distinct letters.");

            foreach (var ch in letters)
            {
                if (!used.Add(ch))
                    throw new EnigmaValidationException($"Letter {ch} appears in more than one plugboard pair.");
            }
        }
    }

    /// <summary>
    /// Parse plugboard pairs from the UI field.
    /// Classic / Alpha-36: split on space, comma, tab, semicolon and uppercase (historical).
    /// ASCII-94: split on whitespace only and preserve case (',' and ';' are valid symbols; A ≠ a).
    /// </summary>
    public static List<string> ParsePlugPairTokens(string raw, EnigmaCipherSuite suite = EnigmaCipherSuite.Classic)
    {
        if (suite == EnigmaCipherSuite.Ascii)
        {
            return raw.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries)
                .Select(token => token.Trim())
                .Where(token => token.Length > 0)
                .ToList();
        }

        return raw.Split(new[] { ' ', ',', '\t', ';' }, StringSplitOptions.RemoveEmptyEntries)
            .Select(token => token.Trim().ToUpperInvariant())
            .Where(token => token.Length > 0)
            .ToList();
    }

    public static void ValidatePayloadMetadata(int originalBytes, int storedBytes)
    {
        if (originalBytes < 0 || storedBytes < 0
            || originalBytes > MaxPayloadBytes || storedBytes > MaxPayloadBytes)
        {
            throw new EnigmaFileCodecException("The encrypted payload exceeds the maximum supported size.");
        }
    }

    public static void ValidateArchiveDataSize(int byteCount)
    {
        if (byteCount < 0 || byteCount > MaxArchiveBytes)
            throw new EnigmaFileCodecException("This archive exceeds the maximum supported size.");
    }

    /// <summary>Phase 3: use hybrid v7/v8 when legacy caps would be exceeded.</summary>
    public static bool ShouldUseStreamingFormat(int largestFileBytes, long totalUncompressedBytes) =>
        largestFileBytes >= MaxPayloadBytes || totalUncompressedBytes > MaxArchiveBytes;

    public static void ValidateStreamPayloadMetadata(int originalBytes, int storedBytes)
    {
        if (originalBytes < 0 || storedBytes < 0
            || (long)originalBytes > MaxStreamPayloadBytes
            || (long)storedBytes > MaxStreamPayloadBytes)
        {
            throw new EnigmaFileCodecException("The encrypted payload exceeds the maximum supported size.");
        }
    }

    public static void ValidateStreamArchiveFileSize(ulong byteCount)
    {
        if (byteCount > (ulong)MaxStreamArchiveBytes)
            throw new EnigmaFileCodecException("This archive exceeds the maximum supported size.");
    }

    public static void ValidateContainerEntryCount(int count)
    {
        if (count < 0 || count > MaxContainerEntries)
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
    }

    public static void ValidateKdfIterations(int iterations)
    {
        if (iterations <= 0 || iterations > MaxKdfIterations)
            throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.");
    }

    public static void ValidateHybridBinaryPlacements(
        IEnumerable<(int Offset, int Length)> entries,
        ulong binarySectionBytes)
    {
        foreach (var (offset, length) in entries)
        {
            if (offset < 0 || length < 0)
                throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
            var end = (ulong)offset + (ulong)length;
            if (end > binarySectionBytes)
                throw new EnigmaFileCodecException("This file is not a valid EnigmaVault container.");
        }
    }

    public static bool IsExtractPathContained(string target, string root)
    {
        var rootFull = Path.GetFullPath(root);
        var targetFull = Path.GetFullPath(target);
        var rootPrefix = rootFull.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar)
            + Path.DirectorySeparatorChar;
        return targetFull.Equals(rootFull, StringComparison.OrdinalIgnoreCase)
            || targetFull.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase);
    }

    public static List<string> ThrowIfPartialExtraction(
        List<string> written,
        List<(string Path, Exception Error)> failed)
    {
        if (failed.Count == 0)
            return written;
        var preview = string.Join("; ", failed.Take(5).Select(f => $"{f.Path}: {f.Error.Message}"));
        if (failed.Count > 5)
            preview += " …";
        throw new PartialExtractionException(written.Count, failed.Count, preview);
    }

    public static bool IsValidLetterField(string? value) =>
        value is not null
        && value.All(ch => ch == ' ' || (char.IsLetter(ch) && ch is >= 'A' and <= 'Z'));

    public static EnigmaConfiguration ValidateAlpha36(EnigmaConfiguration configuration)
    {
        var config = configuration.Normalized();
        config.CipherSuite = EnigmaCipherSuite.Alpha36;
        config.RotorNames ??= [];
        config.PlugPairs ??= [];
        config.Reflector ??= "B";
        config.Rings ??= "";
        config.Positions ??= "";

        var expectedRotors = config.Mode == EnigmaMode.M3 ? 3 : 4;

        if (config.RotorNames.Count != expectedRotors)
        {
            throw new EnigmaValidationException(
                $"{config.Mode.ToString().ToUpperInvariant()} mode requires {expectedRotors} rotors, but {config.RotorNames.Count} were provided.");
        }

        var seenRotors = new HashSet<string>();
        foreach (var name in config.RotorNames)
        {
            if (!Alpha36Catalog.RotorWirings.ContainsKey(name))
                throw new EnigmaValidationException($"Unknown rotor: {name}. Valid rotors are I–VIII, Beta, and Gamma.");

            if (!seenRotors.Add(name))
                throw new EnigmaValidationException($"Rotor {name} is used more than once. Each rotor can appear only once.");
        }

        if (config.Mode == EnigmaMode.M4)
        {
            var first = config.RotorNames.FirstOrDefault() ?? "";
            if (!GreekRotors.Contains(first))
                throw new EnigmaValidationException($"M4 mode requires Beta or Gamma as the leftmost rotor, not {first}.");
        }

        if (!Alpha36Catalog.ReflectorWirings.ContainsKey(config.Reflector))
            throw new EnigmaValidationException($"Unknown reflector: {config.Reflector}.");

        if (config.Mode == EnigmaMode.M3 && (config.Reflector == "B-Thin" || config.Reflector == "C-Thin"))
            throw new EnigmaValidationException($"{config.Reflector} requires M4 mode.");

        ValidateAlpha36SymbolSettings(config.Rings, expectedRotors, "Ring settings");
        ValidateAlpha36SymbolSettings(config.Positions, expectedRotors, "Starting positions");
        ValidateAlpha36PlugPairs(config.PlugPairs);
        return config;
    }

    public static void ValidateAlpha36PlugPairs(IReadOnlyList<string>? pairs)
    {
        pairs ??= [];
        if (pairs.Count > 10)
            throw new EnigmaValidationException($"The plugboard supports at most 10 pairs, but {pairs.Count} were provided.");

        var used = new HashSet<int>();
        foreach (var pair in pairs)
        {
            var symbols = pair.Where(Alpha36Letters.IsValidSymbol).Select(char.ToUpperInvariant).ToArray();
            if (symbols.Length != 2)
                throw new EnigmaValidationException($"Invalid plugboard pair: {pair}. Each pair must be two distinct letters.");

            if (Alpha36Letters.CharToIndex(symbols[0]) is not int a
                || Alpha36Letters.CharToIndex(symbols[1]) is not int b
                || a == b)
            {
                throw new EnigmaValidationException($"Invalid plugboard pair: {pair}. Each pair must be two distinct letters.");
            }

            foreach (var index in new[] { a, b })
            {
                if (!used.Add(index))
                    throw new EnigmaValidationException($"Letter {Alpha36Letters.IndexToChar(index)} appears in more than one plugboard pair.");
            }
        }
    }

    private static void ValidateAlpha36SymbolSettings(string value, int expected, string label)
    {
        var upper = value.ToUpperInvariant();
        if (upper.Length != expected)
            throw new EnigmaValidationException($"{label} must contain exactly {expected} letters (A–Z).");

        foreach (var ch in upper)
        {
            if (!Alpha36Letters.IsValidSymbol(ch))
                throw new EnigmaValidationException($"{label} may only contain letters A–Z. Invalid character: {ch}.");
        }
    }

    public static EnigmaConfiguration ValidateAscii94(EnigmaConfiguration configuration)
    {
        var config = configuration.Normalized();
        config.CipherSuite = EnigmaCipherSuite.Ascii;
        config.RotorNames ??= [];
        config.PlugPairs ??= [];
        config.Reflector ??= "B";
        config.Rings ??= "";
        config.Positions ??= "";

        var expectedRotors = config.Mode == EnigmaMode.M3 ? 3 : 4;

        if (config.RotorNames.Count != expectedRotors)
        {
            throw new EnigmaValidationException(
                $"{config.Mode.ToString().ToUpperInvariant()} mode requires {expectedRotors} rotors, but {config.RotorNames.Count} were provided.");
        }

        var seenRotors = new HashSet<string>();
        foreach (var name in config.RotorNames)
        {
            if (!Ascii94Catalog.RotorWirings.ContainsKey(name))
                throw new EnigmaValidationException($"Unknown rotor: {name}. Valid rotors are I–VIII, Beta, and Gamma.");

            if (!seenRotors.Add(name))
                throw new EnigmaValidationException($"Rotor {name} is used more than once. Each rotor can appear only once.");
        }

        if (config.Mode == EnigmaMode.M4)
        {
            var first = config.RotorNames.FirstOrDefault() ?? "";
            if (!GreekRotors.Contains(first))
                throw new EnigmaValidationException($"M4 mode requires Beta or Gamma as the leftmost rotor, not {first}.");
        }

        if (!Ascii94Catalog.ReflectorWirings.ContainsKey(config.Reflector))
            throw new EnigmaValidationException($"Unknown reflector: {config.Reflector}.");

        if (config.Mode == EnigmaMode.M3 && (config.Reflector == "B-Thin" || config.Reflector == "C-Thin"))
            throw new EnigmaValidationException($"{config.Reflector} requires M4 mode.");

        ValidateAscii94SymbolSettings(config.Rings, expectedRotors, "Ring settings");
        ValidateAscii94SymbolSettings(config.Positions, expectedRotors, "Starting positions");
        ValidateAscii94PlugPairs(config.PlugPairs);
        return config;
    }

    public static void ValidateAscii94PlugPairs(IReadOnlyList<string>? pairs)
    {
        pairs ??= [];
        if (pairs.Count > 10)
            throw new EnigmaValidationException($"The plugboard supports at most 10 pairs, but {pairs.Count} were provided.");

        var used = new HashSet<int>();
        foreach (var pair in pairs)
        {
            var symbols = pair.Where(Ascii94Letters.IsValidSymbol).ToArray();
            if (symbols.Length != 2)
                throw new EnigmaValidationException($"Invalid plugboard pair: {pair}. Each pair must be two distinct symbols.");

            if (Ascii94Letters.CharToIndex(symbols[0]) is not int a
                || Ascii94Letters.CharToIndex(symbols[1]) is not int b
                || a == b)
            {
                throw new EnigmaValidationException($"Invalid plugboard pair: {pair}. Each pair must be two distinct symbols.");
            }

            foreach (var index in new[] { a, b })
            {
                if (!used.Add(index))
                    throw new EnigmaValidationException($"Symbol {Ascii94Letters.IndexToChar(index)} appears in more than one plugboard pair.");
            }
        }
    }

    private static void ValidateAscii94SymbolSettings(string value, int expected, string label)
    {
        if (value.Length != expected)
            throw new EnigmaValidationException($"{label} must contain exactly {expected} printable ASCII symbols.");

        foreach (var ch in value)
        {
            if (!Ascii94Letters.IsValidSymbol(ch))
                throw new EnigmaValidationException($"{label} may only contain printable ASCII (!–~). Invalid character: {ch}.");
        }
    }

    public static string SanitizedFilename(string name, int maxUtf8Bytes = MaxFilenameUtf8Bytes)
    {
        var baseName = Path.GetFileName(name);
        var invalidChars = Path.GetInvalidFileNameChars();
        baseName = new string(baseName.Where(ch =>
            !char.IsControl(ch)
            && !invalidChars.Contains(ch)
            && !CrossPlatformForbiddenFilenameChars.Contains(ch)).ToArray());

        while (baseName.StartsWith('.'))
            baseName = baseName[1..];

        baseName = baseName.TrimEnd('.', ' ');

        if (string.IsNullOrEmpty(baseName) || baseName is "." or "..")
            return "decrypted-file";

        baseName = GuardWindowsReservedFilename(baseName);
        return TruncateFilenamePreservingExtension(baseName, maxUtf8Bytes);
    }

    private static string GuardWindowsReservedFilename(string baseName)
    {
        var stem = Path.GetFileNameWithoutExtension(baseName);
        var extension = Path.GetExtension(baseName);
        if (!WindowsReservedNames.Contains(stem))
            return baseName;

        var safeStem = "file-" + stem.ToLowerInvariant();
        return string.IsNullOrEmpty(extension) ? safeStem : safeStem + extension;
    }

    private static void ValidateLetterSettings(string value, int expected, string label)
    {
        var upper = value.ToUpperInvariant();
        if (upper.Length != expected)
            throw new EnigmaValidationException($"{label} must contain exactly {expected} letters (A–Z).");

        foreach (var ch in upper)
        {
            if (ch is < 'A' or > 'Z')
                throw new EnigmaValidationException($"{label} may only contain letters A–Z. Invalid character: {ch}.");
        }
    }

    private static string TruncateFilenamePreservingExtension(string value, int maxBytes)
    {
        if (Encoding.UTF8.GetByteCount(value) <= maxBytes)
            return value;

        var extension = Path.GetExtension(value);
        if (string.IsNullOrEmpty(extension))
            return TruncateUtf8(value, maxBytes);

        var suffix = extension;
        var suffixBytes = Encoding.UTF8.GetByteCount(suffix);
        if (suffixBytes >= maxBytes)
            return TruncateUtf8(value, maxBytes);

        var stemLimit = maxBytes - suffixBytes;
        var stem = Path.GetFileNameWithoutExtension(value);
        var truncatedStem = TruncateUtf8(stem, stemLimit);
        if (string.IsNullOrEmpty(truncatedStem))
            return TruncateUtf8(value, maxBytes);

        return truncatedStem + suffix;
    }

    private static string TruncateUtf8(string value, int maxBytes)
    {
        var bytes = Encoding.UTF8.GetBytes(value);
        if (bytes.Length <= maxBytes)
            return value;

        var truncated = bytes.Take(maxBytes).ToArray();
        while (truncated.Length > 0 && (truncated[^1] & 0xC0) == 0x80)
            truncated = truncated[..^1];

        return EnigmaLetters.DecodeUtf8Filename(truncated) ?? "decrypted-file";
    }
}