import Foundation

/// Atomic archive writes and bounded reads for large-folder workflows.
enum ArchiveWriter {
    static func writeAtomic(_ data: Data, to destination: URL) throws {
        let parent = destination.deletingLastPathComponent()
        try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
        try data.write(to: destination, options: .atomic)
    }

    static func readBounded(from url: URL, maxBytes: Int = EnigmaValidation.maxArchiveBytes) throws -> Data {
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        if let size = attrs[.size] as? NSNumber, size.intValue > maxBytes {
            throw size.intValue > EnigmaValidation.maxArchiveBytes
                ? EnigmaFileCodecError.archiveTooLarge
                : EnigmaFileCodecError.payloadTooLarge
        }
        return try Data(contentsOf: url)
    }
}