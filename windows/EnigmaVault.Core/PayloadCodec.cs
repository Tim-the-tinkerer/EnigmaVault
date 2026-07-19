namespace EnigmaVault.Core;

/// <summary>How payload bytes were compressed before dense base-26 packing.</summary>
public enum PayloadCodec
{
    None,
    Zlib,
    Lzma
}

public static class PayloadCodecExtensions
{
    public static bool IsCompressed(this PayloadCodec codec) => codec != PayloadCodec.None;

    public static PayloadCodec Resolve(string? codecField, bool? legacyCompressed)
    {
        if (!string.IsNullOrEmpty(codecField))
        {
            return codecField switch
            {
                "none" => PayloadCodec.None,
                "zlib" => PayloadCodec.Zlib,
                "lzma" => PayloadCodec.Lzma,
                _ => throw new EnigmaFileCodecException("This file is not a valid EnigmaVault archive.")
            };
        }
        return legacyCompressed == true ? PayloadCodec.Zlib : PayloadCodec.None;
    }

    public static string? ToJsonField(this PayloadCodec codec) => codec switch
    {
        PayloadCodec.None => null,
        PayloadCodec.Zlib => "zlib",
        PayloadCodec.Lzma => "lzma",
        _ => null
    };
}