using System.Text.Json.Serialization;

namespace EnigmaVault.Core;

/// <summary>One AES-sealed file inside a v6 secure container.</summary>
public sealed class EnigmaSecureEntry
{
    [JsonPropertyOrder(0)]
    public string EncryptedPath { get; set; } = "";   // base64 AES-GCM blob (relative path)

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
    public string Payload { get; set; } = "";         // base64 AES-GCM blob (Enigma-inner, AES-outer)
}

/// <summary>
/// Password-secured folder container (format version 6). Combines v4 (folders) with
/// v5 (Option B): one password → one derived AES key + derived Enigma config for the
/// whole container. Each file runs through the Enigma, then AES-256-GCM. Paths and the
/// folder label are always AES-sealed. No machine configuration is stored.
/// </summary>
public sealed class EnigmaSecureContainer
{
    public const int CurrentVersion = 6;
    /// <summary>Alpha-36 secure folder container (mirrors v6).</summary>
    public const int Alpha36Version = 14;

    [JsonPropertyOrder(0)]
    public int Version { get; set; }

    [JsonPropertyOrder(1)]
    public DateTime CreatedAt { get; set; }

    [JsonPropertyOrder(2)]
    public int KdfIterations { get; set; }

    [JsonPropertyOrder(3)]
    public string Salt { get; set; } = "";            // base64

    [JsonPropertyOrder(4)]
    public string EncryptedLabel { get; set; } = "";  // base64 AES-GCM blob (folder name)

    [JsonPropertyOrder(5)]
    public int EntryCount { get; set; }

    [JsonPropertyOrder(6)]
    public List<EnigmaSecureEntry> Entries { get; set; } = [];
}
