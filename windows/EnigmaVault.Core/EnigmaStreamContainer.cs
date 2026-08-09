using System.Text.Json.Serialization;

namespace EnigmaVault.Core;

/// <summary>One encrypted file inside a v7 hybrid streaming container.</summary>
public sealed class EnigmaStreamEntry
{
    [JsonPropertyOrder(0)]
    public string EncryptedPath { get; set; } = "";

    [JsonPropertyOrder(1)]
    public EnigmaConfiguration Configuration { get; set; } = EnigmaConfiguration.Default();

    [JsonPropertyOrder(2)]
    public int PayloadOriginalBytes { get; set; }

    [JsonPropertyOrder(3)]
    public int PayloadStoredBytes { get; set; }

    [JsonPropertyOrder(4)]
    public bool PayloadCompressed { get; set; }

    [JsonPropertyOrder(5)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? PayloadCodec { get; set; }

    [JsonPropertyOrder(6)]
    public int PayloadOffset { get; set; }

    [JsonPropertyOrder(7)]
    public int PayloadLength { get; set; }
}

/// <summary>v7 hybrid streaming container: JSON metadata + binary payload region.</summary>
public sealed class EnigmaStreamContainer
{
    public const int CurrentVersion = 7;
    public const int Alpha36Version = 12;
    public const int AsciiVersion = 18;

    [JsonPropertyOrder(0)]
    public int Version { get; set; }

    [JsonPropertyOrder(1)]
    public DateTime CreatedAt { get; set; }

    [JsonPropertyOrder(2)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? EncryptedLabel { get; set; }

    [JsonPropertyOrder(3)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public EnigmaConfiguration? LabelConfiguration { get; set; }

    [JsonPropertyOrder(4)]
    public int EntryCount { get; set; }

    [JsonPropertyOrder(5)]
    public List<EnigmaStreamEntry> Entries { get; set; } = [];
}

/// <summary>One AES-sealed file inside a v8 hybrid secure streaming container.</summary>
public sealed class EnigmaSecureStreamEntry
{
    [JsonPropertyOrder(0)]
    public string EncryptedPath { get; set; } = "";

    [JsonPropertyOrder(1)]
    public int PayloadOriginalBytes { get; set; }

    [JsonPropertyOrder(2)]
    public int PayloadStoredBytes { get; set; }

    [JsonPropertyOrder(3)]
    public bool PayloadCompressed { get; set; }

    [JsonPropertyOrder(4)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? PayloadCodec { get; set; }

    [JsonPropertyOrder(5)]
    public int PayloadOffset { get; set; }

    [JsonPropertyOrder(6)]
    public int PayloadLength { get; set; }
}

/// <summary>v8 hybrid secure streaming container: JSON metadata + binary AES-GCM payloads.</summary>
public sealed class EnigmaSecureStreamContainer
{
    public const int CurrentVersion = 8;
    /// <summary>Alpha-36 secure hybrid streaming container (mirrors v8).</summary>
    public const int Alpha36Version = 15;

    [JsonPropertyOrder(0)]
    public int Version { get; set; }

    [JsonPropertyOrder(1)]
    public DateTime CreatedAt { get; set; }

    [JsonPropertyOrder(2)]
    public int KdfIterations { get; set; }

    [JsonPropertyOrder(3)]
    public string Salt { get; set; } = "";

    [JsonPropertyOrder(4)]
    public string EncryptedLabel { get; set; } = "";

    [JsonPropertyOrder(5)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? FilenameEncrypted { get; set; }

    [JsonPropertyOrder(6)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Filename { get; set; }

    [JsonPropertyOrder(7)]
    public int EntryCount { get; set; }

    [JsonPropertyOrder(8)]
    public List<EnigmaSecureStreamEntry> Entries { get; set; } = [];
}