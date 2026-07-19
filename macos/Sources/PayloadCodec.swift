import Foundation

/// How payload bytes were compressed before dense base-26 packing.
enum PayloadCodec: String, Codable, Equatable {
    case none
    case zlib
    case lzma

    var isCompressed: Bool { self != .none }

    /// Decode from archive JSON, supporting legacy `payloadCompressed`-only archives.
    static func resolve(codecField: String?, legacyCompressed: Bool?) throws -> PayloadCodec {
        if let codecField {
            guard let parsed = PayloadCodec(rawValue: codecField) else {
                throw EnigmaFileCodecError.invalidFormat
            }
            return parsed
        }
        if legacyCompressed == true { return .zlib }
        return .none
    }

    /// Value written to new archives (`nil` when uncompressed keeps JSON lean).
    var jsonField: String? {
        switch self {
        case .none: return nil
        case .zlib: return "zlib"
        case .lzma: return "lzma"
        }
    }
}