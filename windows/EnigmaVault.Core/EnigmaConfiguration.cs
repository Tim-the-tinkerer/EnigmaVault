using System.Text.Json.Serialization;

namespace EnigmaVault.Core;

public enum EnigmaMode
{
    M3,
    M4
}

public enum EnigmaCipherSuite
{
    Classic,
    Alpha36,
    Ascii
}

public static class EnigmaCipherSuiteVersions
{
    /// <summary>Keyless single-file format version (v3 / v10 / v16).</summary>
    public static int KeylessSingleVersion(this EnigmaCipherSuite suite) => suite switch
    {
        EnigmaCipherSuite.Alpha36 => 10,
        EnigmaCipherSuite.Ascii => 16,
        _ => 3
    };

    /// <summary>Keyless folder container version (v4 / v11 / v17).</summary>
    public static int KeylessFolderVersion(this EnigmaCipherSuite suite) => suite switch
    {
        EnigmaCipherSuite.Alpha36 => 11,
        EnigmaCipherSuite.Ascii => 17,
        _ => 4
    };

    /// <summary>Keyless hybrid streaming version (v7 / v12 / v18).</summary>
    public static int KeylessStreamVersion(this EnigmaCipherSuite suite) => suite switch
    {
        EnigmaCipherSuite.Alpha36 => 12,
        EnigmaCipherSuite.Ascii => 18,
        _ => 7
    };
}

public sealed class EnigmaConfiguration : IEquatable<EnigmaConfiguration>
{
    [JsonPropertyOrder(0)]
    public EnigmaCipherSuite? CipherSuite { get; set; }

    [JsonPropertyOrder(1)]
    public EnigmaMode Mode { get; set; }

    [JsonPropertyOrder(2)]
    public List<string> RotorNames { get; set; } = [];

    [JsonPropertyOrder(3)]
    public string Reflector { get; set; } = "B";

    [JsonPropertyOrder(4)]
    public string Rings { get; set; } = "AAA";

    [JsonPropertyOrder(5)]
    public string Positions { get; set; } = "AAA";

    [JsonPropertyOrder(6)]
    public List<string> PlugPairs { get; set; } = [];

    public EnigmaCipherSuite ResolvedCipherSuite => CipherSuite ?? EnigmaCipherSuite.Classic;

    public bool IsAlpha36 => ResolvedCipherSuite == EnigmaCipherSuite.Alpha36;

    public bool IsAscii => ResolvedCipherSuite == EnigmaCipherSuite.Ascii;

    public static EnigmaConfiguration MaximumSecurity { get; } = new()
    {
        Mode = EnigmaMode.M4,
        RotorNames = ["Gamma", "VIII", "IV", "I"],
        Reflector = "C-Thin",
        Rings = "RNCT",
        Positions = "JWMQ",
        PlugPairs = ["AZ", "BY", "CX", "DW", "EV", "FU", "GT", "HS", "IR", "JQ"]
    };

    public static EnigmaConfiguration Default(EnigmaMode mode = EnigmaMode.M4) =>
        mode == EnigmaMode.M3
            ? new EnigmaConfiguration
            {
                Mode = EnigmaMode.M3,
                RotorNames = ["I", "II", "III"],
                Reflector = "B",
                Rings = "AAA",
                Positions = "AAA",
                PlugPairs = []
            }
            // Always clone — UI mutates Reflector/Positions on the working config.
            : MaximumSecurity.Normalized();

    public static EnigmaConfiguration Alpha36MaximumSecurity { get; } = new()
    {
        CipherSuite = EnigmaCipherSuite.Alpha36,
        Mode = EnigmaMode.M4,
        RotorNames = ["Gamma", "VIII", "IV", "I"],
        Reflector = "C-Thin",
        Rings = "RNCT",
        Positions = "JWMQ",
        PlugPairs = ["AZ", "BY", "CX", "DW", "EV", "FU", "GT", "HS", "IR", "JQ"]
    };

    public static EnigmaConfiguration Alpha36Default(EnigmaMode mode = EnigmaMode.M4) =>
        mode == EnigmaMode.M3
            ? new EnigmaConfiguration
            {
                CipherSuite = EnigmaCipherSuite.Alpha36,
                Mode = EnigmaMode.M3,
                RotorNames = ["I", "II", "III"],
                Reflector = "B",
                Rings = "000",
                Positions = "000",
                PlugPairs = []
            }
            // Always clone — UI mutates Reflector/Positions on the working config.
            : Alpha36MaximumSecurity.Normalized();

    public static EnigmaConfiguration Ascii94MaximumSecurity { get; } = new()
    {
        CipherSuite = EnigmaCipherSuite.Ascii,
        Mode = EnigmaMode.M4,
        RotorNames = ["Gamma", "VIII", "IV", "I"],
        Reflector = "C-Thin",
        Rings = "RNCT",
        Positions = "JWMQ",
        PlugPairs = ["AZ", "BY", "CX", "DW", "EV", "FU", "GT", "HS", "IR", "JQ"]
    };

    public static EnigmaConfiguration Ascii94Default(EnigmaMode mode = EnigmaMode.M4) =>
        mode == EnigmaMode.M3
            ? new EnigmaConfiguration
            {
                CipherSuite = EnigmaCipherSuite.Ascii,
                Mode = EnigmaMode.M3,
                RotorNames = ["I", "II", "III"],
                Reflector = "B",
                // Index-0 symbol is '!' (printable ASCII, no space).
                Rings = "!!!",
                Positions = "!!!",
                PlugPairs = []
            }
            : Ascii94MaximumSecurity.Normalized();

    public EnigmaConfiguration Normalized()
    {
        // ASCII-94 is case-sensitive; do not force uppercase.
        if (ResolvedCipherSuite == EnigmaCipherSuite.Ascii)
        {
            return new EnigmaConfiguration
            {
                CipherSuite = CipherSuite,
                Mode = Mode,
                RotorNames = (RotorNames ?? []).Select(EnigmaValidation.NormalizeRotorName).ToList(),
                Reflector = Reflector ?? "B",
                Rings = Rings ?? "",
                Positions = Positions ?? "",
                PlugPairs = (PlugPairs ?? []).ToList()
            };
        }

        return new EnigmaConfiguration
        {
            CipherSuite = CipherSuite,
            Mode = Mode,
            RotorNames = (RotorNames ?? []).Select(EnigmaValidation.NormalizeRotorName).ToList(),
            Reflector = Reflector ?? "B",
            Rings = (Rings ?? "").ToUpperInvariant(),
            Positions = (Positions ?? "").ToUpperInvariant(),
            PlugPairs = (PlugPairs ?? []).Select(p => p.ToUpperInvariant()).ToList()
        };
    }

    public EnigmaConfiguration Validated() => EnigmaValidation.Validate(this);

    public bool Equals(EnigmaConfiguration? other)
    {
        if (other is null) return false;
        return CipherSuite == other.CipherSuite
            && Mode == other.Mode
            && RotorNames.SequenceEqual(other.RotorNames)
            && Reflector == other.Reflector
            && Rings == other.Rings
            && Positions == other.Positions
            && PlugPairs.SequenceEqual(other.PlugPairs);
    }

    public override bool Equals(object? obj) => obj is EnigmaConfiguration other && Equals(other);

    public override int GetHashCode()
    {
        var hash = new HashCode();
        hash.Add(CipherSuite);
        hash.Add(Mode);
        foreach (var rotor in RotorNames) hash.Add(rotor);
        hash.Add(Reflector);
        hash.Add(Rings);
        hash.Add(Positions);
        foreach (var pair in PlugPairs) hash.Add(pair);
        return hash.ToHashCode();
    }
}