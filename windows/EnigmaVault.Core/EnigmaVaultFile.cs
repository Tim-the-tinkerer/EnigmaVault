using System.Text.Json.Serialization;

namespace EnigmaVault.Core;

public sealed class EnigmaVaultFile
{
    public const string Magic = "ENIGMAVAULT";
    public const int CurrentVersion = 3;
    public const int Alpha36Version = 10;
    public const int AsciiVersion = 16;
    public const int MaxSupportedVersion = 18;
    public const string FileExtension = "enigma";

    [JsonPropertyOrder(0)]
    public int Version { get; set; }

    [JsonPropertyOrder(1)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? OriginalFilename { get; set; }

    [JsonPropertyOrder(2)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? EncryptedFilename { get; set; }

    [JsonPropertyOrder(3)]
    public EnigmaConfiguration Configuration { get; set; } = EnigmaConfiguration.Default();

    [JsonPropertyOrder(4)]
    public string Ciphertext { get; set; } = "";

    [JsonPropertyOrder(5)]
    public DateTime CreatedAt { get; set; }

    [JsonPropertyOrder(6)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? PayloadOriginalBytes { get; set; }

    [JsonPropertyOrder(7)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public int? PayloadStoredBytes { get; set; }

    [JsonPropertyOrder(8)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public bool? PayloadCompressed { get; set; }

    [JsonPropertyOrder(9)]
    [JsonIgnore(Condition = JsonIgnoreCondition.WhenWritingNull)]
    public string? PayloadCodec { get; set; }
}

public sealed class EnigmaEncryptResult
{
    public required byte[] Data { get; init; }
    public required string EncryptedDiskFilename { get; init; }

    public string SuggestedArchiveFilename
    {
        get
        {
            var alphaOnly = new string(EncryptedDiskFilename.Where(Alpha36Letters.IsValidSymbol).ToArray());
            if (alphaOnly.Length > 0 && alphaOnly.Length == EncryptedDiskFilename.Length)
                return EnigmaFileCodec.SuggestedArchiveFilenameForSymbols(EncryptedDiskFilename);

            var asciiOnly = new string(EncryptedDiskFilename.Where(Ascii94Letters.IsValidSymbol).ToArray());
            if (asciiOnly.Length > 0 && asciiOnly.Length == EncryptedDiskFilename.Length)
                return EnigmaFileCodec.SuggestedArchiveFilenameForAsciiSymbols(EncryptedDiskFilename);

            var lettersOnly = new string(EncryptedDiskFilename.Where(char.IsLetter).ToArray());
            if (lettersOnly.Length > 0 && lettersOnly.Length == EncryptedDiskFilename.Length)
                return EnigmaFileCodec.SuggestedArchiveFilename(EncryptedDiskFilename);
            return EnigmaFileCodec.SuggestedPlaintextArchiveFilename(EncryptedDiskFilename);
        }
    }
}

public sealed class EnigmaFileCodecException : Exception
{
    public EnigmaFileCodecException(string message) : base(message) { }
}

public sealed class PartialExtractionException : Exception
{
    public int Written { get; }
    public int Failed { get; }

    public PartialExtractionException(int written, int failed, string details)
        : base($"Extracted {written} file(s); {failed} could not be recovered. {details}")
    {
        Written = written;
        Failed = failed;
    }
}