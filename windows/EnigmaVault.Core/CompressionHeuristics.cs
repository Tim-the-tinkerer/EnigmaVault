namespace EnigmaVault.Core;

/// <summary>
/// Shared rules for when LZMA compression trial is worth the CPU cost.
/// zlib is still attempted when compression is enabled; only LZMA is gated.
/// </summary>
public static class CompressionHeuristics
{
    private const int SampleBytes = 4096;
    private const int MaxUniqueBytesForLzmaSkip = 4;

    public static bool ShouldTryLzma(ReadOnlySpan<byte> data)
    {
        if (data.Length < EnigmaLzma.MinCandidateBytes || data.Length > EnigmaLzma.MaxCandidateBytes)
            return false;
        return UniqueByteCount(data) > MaxUniqueBytesForLzmaSkip;
    }

    private static int UniqueByteCount(ReadOnlySpan<byte> data)
    {
        var sampleCount = Math.Min(SampleBytes, data.Length);
        if (sampleCount == 0)
            return 0;

        Span<bool> seen = stackalloc bool[256];
        seen.Clear();
        var unique = 0;
        for (var i = 0; i < sampleCount; i++)
        {
            if (!seen[data[i]])
            {
                seen[data[i]] = true;
                unique++;
                if (unique > MaxUniqueBytesForLzmaSkip)
                    return unique;
            }
        }
        return unique;
    }
}