import Foundation

/// Shared rules for when LZMA compression trial is worth the CPU cost.
/// zlib is still attempted when compression is enabled; only LZMA is gated.
enum CompressionHeuristics {
    private static let sampleBytes = 4096
    /// Payloads with at most this many distinct byte values in the sample rarely benefit from LZMA.
    private static let maxUniqueBytesForLzmaSkip = 4

    static func shouldTryLzma(_ data: Data) -> Bool {
        let count = data.count
        guard count >= EnigmaLzma.minCandidateBytes,
              count <= EnigmaLzma.maxCandidateBytes else {
            return false
        }
        return uniqueByteCount(in: data) > maxUniqueBytesForLzmaSkip
    }

    private static func uniqueByteCount(in data: Data) -> Int {
        let sampleCount = min(sampleBytes, data.count)
        guard sampleCount > 0 else { return 0 }

        var seen = [Bool](repeating: false, count: 256)
        var unique = 0
        for i in 0..<sampleCount {
            let b = Int(data[i])
            if !seen[b] {
                seen[b] = true
                unique += 1
                if unique > maxUniqueBytesForLzmaSkip { return unique }
            }
        }
        return unique
    }
}