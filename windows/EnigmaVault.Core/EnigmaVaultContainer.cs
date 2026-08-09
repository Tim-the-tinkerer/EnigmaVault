using System.Text.Json.Serialization;

namespace EnigmaVault.Core;

/// <summary>
/// One encrypted file inside a v4 container. Mirrors a v3 single-file body, with
/// the filename generalized to a relative path.
/// </summary>
public sealed class EnigmaVaultEntry
{
    [JsonPropertyOrder(0)]
    public string EncryptedPath { get; set; } = "";

    [JsonPropertyOrder(1)]
    public EnigmaConfiguration Configuration { get; set; } = EnigmaConfiguration.Default();

    [JsonPropertyOrder(2)]
    public string Ciphertext { get; set; } = "";

    [JsonPropertyOrder(3)]
    public int PayloadOriginalBytes { get; set; }

    [JsonPropertyOrder(4)]
    public int PayloadStoredBytes { get; set; }

    [JsonPropertyOrder(5)]
    public bool PayloadCompressed { get; set; }

    [JsonPropertyOrder(6)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? PayloadCodec { get; set; }
}

/// <summary>
/// A v4 container: one <c>.enigma</c> file holding many independently encrypted entries.
/// </summary>
public sealed class EnigmaVaultContainer
{
    public const int CurrentVersion = 4;
    public const int Alpha36Version = 11;
    public const int AsciiVersion = 17;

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
    public List<EnigmaVaultEntry> Entries { get; set; } = [];
}
