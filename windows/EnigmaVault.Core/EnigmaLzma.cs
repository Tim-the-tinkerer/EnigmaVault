using SevenZip;
using SevenZip.Compression.LZMA;

namespace EnigmaVault.Core;

/// <summary>
/// Vendored LZMA (Igor Pavlov SDK). Wire format: 5-byte properties || compressed stream.
/// Parameters match <c>enigma_lzma_bridge.c</c> on macOS.
/// </summary>
public static class EnigmaLzma
{
    public const int PropsSize = 5;
    public const int MinCandidateBytes = 4096;
    public const int MaxCandidateBytes = 512 * 1024;

    public static byte[] Compress(byte[] data)
    {
        if (data.Length == 0)
            return [];

        var encoder = new SevenZip.Compression.LZMA.Encoder();
        encoder.SetCoderProperties(
        [
            CoderPropID.DictionarySize,
            CoderPropID.PosStateBits,
            CoderPropID.LitContextBits,
            CoderPropID.LitPosBits,
            CoderPropID.NumFastBytes,
            CoderPropID.EndMarker
        ],
        [
            1 << 20,
            2,
            3,
            0,
            32,
            false
        ]);

        using var output = new MemoryStream(data.Length / 2 + PropsSize);
        encoder.WriteCoderProperties(output);
        using var input = new MemoryStream(data, writable: false);
        encoder.Code(input, output, data.Length, -1, null);
        return output.ToArray();
    }

    public static byte[] Decompress(byte[] wire, int expectedSize)
    {
        if (expectedSize == 0)
            return wire.Length == PropsSize ? [] : throw new InvalidDataException();
        if (wire.Length <= PropsSize)
            throw new InvalidDataException();
        if (expectedSize > EnigmaValidation.MaxPayloadBytes)
            throw new InvalidDataException();

        var props = wire.AsSpan(0, PropsSize).ToArray();
        var decoder = new SevenZip.Compression.LZMA.Decoder();
        decoder.SetDecoderProperties(props);

        using var input = new MemoryStream(wire, PropsSize, wire.Length - PropsSize, writable: false);
        using var output = new MemoryStream(expectedSize);
        decoder.Code(input, output, wire.Length - PropsSize, expectedSize, null);
        return output.ToArray();
    }
}