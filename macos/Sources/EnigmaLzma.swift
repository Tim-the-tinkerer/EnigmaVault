import Foundation

enum EnigmaLzma {
    static let propsSize = ENIGMA_LZMA_PROPS_SIZE
    static let minCandidateBytes = ENIGMA_LZMA_MIN_CANDIDATE_BYTES
    static let maxCandidateBytes = ENIGMA_LZMA_MAX_CANDIDATE_BYTES

    static func compress(_ data: Data) -> Data? {
        if data.isEmpty { return Data() }
        var outPtr: UnsafeMutablePointer<UInt8>?
        var outLen: size_t = 0
        let status = data.withUnsafeBytes { src -> Int32 in
            guard let base = src.bindMemory(to: UInt8.self).baseAddress else { return -1 }
            return enigma_lzma_compress(base, src.count, &outPtr, &outLen)
        }
        guard status == 0 else { return nil }
        guard let outPtr, outLen > 0 else { return Data() }
        defer { free(outPtr) }
        return Data(bytes: outPtr, count: outLen)
    }

    static func decompress(_ wire: Data, expectedSize: Int) -> Data? {
        if expectedSize == 0 { return Data() }
        guard wire.count > propsSize, expectedSize <= EnigmaValidation.maxPayloadBytes else { return nil }
        var output = Data(count: expectedSize)
        let status = output.withUnsafeMutableBytes { dest -> Int32 in
            guard let destBase = dest.bindMemory(to: UInt8.self).baseAddress else { return -1 }
            return wire.withUnsafeBytes { src in
                guard let srcBase = src.bindMemory(to: UInt8.self).baseAddress else { return -1 }
                return enigma_lzma_decompress(destBase, expectedSize, srcBase, src.count)
            }
        }
        guard status == 0 else { return nil }
        return output
    }
}