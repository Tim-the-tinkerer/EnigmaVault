using System.Text.Json.Serialization;

namespace EnigmaVault.Core;

/// <summary>
/// Password-secured EnigmaVault file (format version 5, "Option B"). The payload runs
/// through the Enigma (settings derived from the password) and is then sealed with
/// AES-256-GCM. No machine configuration is stored — it is derived, so the file carries
/// only the KDF parameters, the sealed payload, and the filename (in the clear or sealed).
/// </summary>
public sealed class EnigmaSecureFile
{
    public const int CurrentVersion = 5;
    /// <summary>Alpha-36 secure single file (mirrors v5 layout; password-derived 36-symbol machine).</summary>
    public const int Alpha36Version = 13;

    [JsonPropertyOrder(0)]
    public int Version { get; set; }

    [JsonPropertyOrder(1)]
    public DateTime CreatedAt { get; set; }

    [JsonPropertyOrder(2)]
    public int KdfIterations { get; set; }

    [JsonPropertyOrder(3)]
    public string Salt { get; set; } = "";   // base64

    [JsonPropertyOrder(4)]
    public bool FilenameEncrypted { get; set; }

    [JsonPropertyOrder(5)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? Filename { get; set; }             // plaintext, when FilenameEncrypted == false

    [JsonPropertyOrder(6)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? EncryptedFilename { get; set; }    // base64 AES-GCM blob, when FilenameEncrypted == true

    [JsonPropertyOrder(7)]
    public int PayloadOriginalBytes { get; set; }

    [JsonPropertyOrder(8)]
    public int PayloadStoredBytes { get; set; }

    [JsonPropertyOrder(9)]
    public bool PayloadCompressed { get; set; }

    [JsonPropertyOrder(10)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? PayloadCodec { get; set; }

    [JsonPropertyOrder(11)]
    public string Payload { get; set; } = "";   // base64 AES-GCM blob (nonce || ciphertext || tag)
}
