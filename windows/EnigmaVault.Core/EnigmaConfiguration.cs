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
    Alpha36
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

    public EnigmaConfiguration Normalized()
    {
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