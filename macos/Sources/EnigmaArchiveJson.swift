import Foundation

enum EnigmaArchiveJson {
    static func makeEncoder(compact: Bool = true) -> JSONEncoder {
        let encoder = JSONEncoder()
        if compact {
            encoder.outputFormatting = [.sortedKeys]
        } else {
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        }
        encoder.dateEncodingStrategy = .iso8601
        return encoder
    }

    static func encodeHeader(version: Int) -> Data {
        let header = "\(EnigmaVaultFile.magic) v\(version)\n"
        return Data(header.utf8)
    }

    static func wrap(version: Int, json: Data) -> Data {
        var output = encodeHeader(version: version)
        output.append(json)
        return output
    }
}