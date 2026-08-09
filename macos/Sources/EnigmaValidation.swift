import Foundation

enum EnigmaValidationError: LocalizedError {
    case invalidRotorCount(mode: EnigmaMode, expected: Int, actual: Int)
    case unknownRotor(String)
    case duplicateRotor(String)
    case invalidReflector(String)
    case invalidRingLength(expected: Int)
    case invalidPositionLength(expected: Int)
    case invalidRingCharacter(Character)
    case invalidPositionCharacter(Character)
    case invalidPlugPair(String)
    case tooManyPlugPairs(Int)
    case duplicatePlugLetter(Character)
    case invalidM4GreekRotor(String)

    var errorDescription: String? {
        switch self {
        case .invalidRotorCount(let mode, let expected, let actual):
            return "\(mode.rawValue.uppercased()) mode requires \(expected) rotors, but \(actual) were provided."
        case .unknownRotor(let name):
            return "Unknown rotor: \(name). Valid rotors are I–VIII, Beta, and Gamma."
        case .duplicateRotor(let name):
            return "Rotor \(name) is used more than once. Each rotor can appear only once."
        case .invalidReflector(let name):
            return "Unknown reflector: \(name)."
        case .invalidRingLength(let expected):
            return "Ring settings must contain exactly \(expected) letters (A–Z)."
        case .invalidPositionLength(let expected):
            return "Starting positions must contain exactly \(expected) letters (A–Z)."
        case .invalidRingCharacter(let letter):
            return "Ring settings may only contain letters A–Z. Invalid character: \(letter)."
        case .invalidPositionCharacter(let letter):
            return "Starting positions may only contain letters A–Z. Invalid character: \(letter)."
        case .invalidPlugPair(let pair):
            return "Invalid plugboard pair: \(pair). Each pair must be two distinct letters."
        case .tooManyPlugPairs(let count):
            return "The plugboard supports at most 10 pairs, but \(count) were provided."
        case .duplicatePlugLetter(let letter):
            return "Letter \(letter) appears in more than one plugboard pair."
        case .invalidM4GreekRotor(let name):
            return "M4 mode requires Beta or Gamma as the leftmost rotor, not \(name)."
        }
    }
}

enum EnigmaValidation {
    static let rotorNames: Set<String> = [
        "I", "II", "III", "IV", "V", "VI", "VII", "VIII", "Beta", "Gamma"
    ]

    static let reflectorNames: Set<String> = ["B", "C", "B-Thin", "C-Thin"]

    static let greekRotors: Set<String> = ["Beta", "Gamma"]

    static func normalizeRotorName(_ name: String) -> String {
        let trimmed = name.trimmingCharacters(in: .whitespacesAndNewlines)
        switch trimmed.lowercased() {
        case "beta": return "Beta"
        case "gamma": return "Gamma"
        default: return trimmed.uppercased()
        }
    }

    static func validate(_ configuration: EnigmaConfiguration) throws -> EnigmaConfiguration {
        switch configuration.resolvedCipherSuite {
        case .alpha36:
            return try validateAlpha36(configuration)
        case .ascii:
            return try validateAscii94(configuration)
        case .classic:
            break
        }

        var config = configuration.normalized
        config.rotorNames = config.rotorNames.map(normalizeRotorName)
        let expectedRotors = config.mode == .m3 ? 3 : 4

        guard config.rotorNames.count == expectedRotors else {
            throw EnigmaValidationError.invalidRotorCount(
                mode: config.mode,
                expected: expectedRotors,
                actual: config.rotorNames.count
            )
        }

        var seenRotors = Set<String>()
        for name in config.rotorNames {
            guard rotorNames.contains(name) else {
                throw EnigmaValidationError.unknownRotor(name)
            }
            guard seenRotors.insert(name).inserted else {
                throw EnigmaValidationError.duplicateRotor(name)
            }
        }

        if config.mode == .m4 {
            guard let first = config.rotorNames.first, greekRotors.contains(first) else {
                throw EnigmaValidationError.invalidM4GreekRotor(config.rotorNames.first ?? "")
            }
        }

        guard reflectorNames.contains(config.reflector) else {
            throw EnigmaValidationError.invalidReflector(config.reflector)
        }

        if config.mode == .m3 && ["B-Thin", "C-Thin"].contains(config.reflector) {
            throw EnigmaValidationError.invalidReflector("\(config.reflector) requires M4 mode.")
        }

        try validateLetterSettings(config.rings, expected: expectedRotors, invalidCharacter: EnigmaValidationError.invalidRingCharacter, invalidLength: EnigmaValidationError.invalidRingLength)
        try validateLetterSettings(config.positions, expected: expectedRotors, invalidCharacter: EnigmaValidationError.invalidPositionCharacter, invalidLength: EnigmaValidationError.invalidPositionLength)

        try validatePlugPairs(config.plugPairs)
        return config
    }

    static func validatePlugPairs(_ pairs: [String]) throws {
        guard pairs.count <= 10 else {
            throw EnigmaValidationError.tooManyPlugPairs(pairs.count)
        }

        var used = Set<Character>()
        for pair in pairs {
            let letters = pair.uppercased().filter(\.isLetter)
            guard letters.count == 2 else {
                throw EnigmaValidationError.invalidPlugPair(pair)
            }

            let chars = Array(letters)
            guard chars[0] != chars[1] else {
                throw EnigmaValidationError.invalidPlugPair(pair)
            }

            for char in chars {
                guard used.insert(char).inserted else {
                    throw EnigmaValidationError.duplicatePlugLetter(char)
                }
            }
        }
    }

    /// Parse plugboard pairs from the UI field.
    /// Classic / Alpha-36: split on space, comma, tab, semicolon and uppercase (historical).
    /// ASCII-94: split on whitespace only and preserve case (`,` and `;` are valid symbols; `A` ≠ `a`).
    static func parsePlugPairTokens(_ raw: String, suite: EnigmaCipherSuite = .classic) -> [String] {
        switch suite {
        case .ascii:
            return raw.split(whereSeparator: \.isWhitespace)
                .map { String($0).trimmingCharacters(in: .whitespacesAndNewlines) }
                .filter { !$0.isEmpty }
        case .classic, .alpha36:
            return raw.split(whereSeparator: { $0 == " " || $0 == "," || $0 == "\t" || $0 == ";" })
                .map { String($0).trimmingCharacters(in: .whitespacesAndNewlines).uppercased() }
                .filter { !$0.isEmpty }
        }
    }

    /// Keeps encrypted disk basenames under the macOS 255-byte filename limit
    /// (ciphertext uses two letters per UTF-8 byte, plus ".enigma").
    static let maxFilenameUTF8Bytes = 120

    /// Maximum decompressed payload size (single file or container entry) for v1–v6.
    static let maxPayloadBytes = 256 * 1024 * 1024

    /// Maximum `.enigma` archive size loaded into memory for v1–v6.
    static let maxArchiveBytes = 512 * 1024 * 1024

    /// Phase 3 (v7/v8): per-entry payload cap on disk.
    static let maxStreamPayloadBytes = 2 * 1024 * 1024 * 1024

    /// Phase 3 (v7/v8): on-disk archive size cap (metadata is streamed; payload is not fully buffered).
    static let maxStreamArchiveBytes = 16 * 1024 * 1024 * 1024

    /// Maximum files in a v4/v6 container.
    static let maxContainerEntries = 10_000

    /// Upper bound for PBKDF2 iteration counts accepted from archives (DoS guard).
    static let maxKdfIterations = 10_000_000

    private static let windowsReservedNames: Set<String> = [
        "CON", "PRN", "AUX", "NUL",
        "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    ]

    private static let crossPlatformForbiddenScalars = CharacterSet(charactersIn: "\\/:*?\"<>|")

    static func validatePayloadMetadata(originalBytes: Int, storedBytes: Int) throws {
        guard originalBytes >= 0, storedBytes >= 0,
              originalBytes <= maxPayloadBytes,
              storedBytes <= maxPayloadBytes else {
            throw EnigmaFileCodecError.payloadTooLarge
        }
    }

    static func validateArchiveDataSize(_ byteCount: Int) throws {
        guard byteCount >= 0, byteCount <= maxArchiveBytes else {
            throw EnigmaFileCodecError.archiveTooLarge
        }
    }

    /// Phase 3: use hybrid v7/v8 when legacy caps would be exceeded.
    static func shouldUseStreamingFormat(largestFileBytes: Int, totalUncompressedBytes: Int) -> Bool {
        largestFileBytes >= maxPayloadBytes || totalUncompressedBytes > maxArchiveBytes
    }

    static func validateStreamPayloadMetadata(originalBytes: Int, storedBytes: Int) throws {
        guard originalBytes >= 0, storedBytes >= 0,
              originalBytes <= maxStreamPayloadBytes,
              storedBytes <= maxStreamPayloadBytes else {
            throw EnigmaFileCodecError.payloadTooLarge
        }
    }

    static func validateStreamArchiveFileSize(_ byteCount: UInt64) throws {
        guard byteCount <= UInt64(maxStreamArchiveBytes) else {
            throw EnigmaFileCodecError.archiveTooLarge
        }
    }

    static func validateContainerEntryCount(_ count: Int) throws {
        guard count >= 0, count <= maxContainerEntries else {
            throw EnigmaFileCodecError.invalidFormat
        }
    }

    static func validateKdfIterations(_ iterations: Int) throws {
        guard iterations > 0,
              iterations <= maxKdfIterations,
              iterations <= Int(UInt32.max) else {
            throw EnigmaFileCodecError.invalidFormat
        }
    }

    static func validateHybridBinaryPlacements(
        entries: [(offset: Int, length: Int)],
        binarySectionBytes: UInt64
    ) throws {
        for entry in entries {
            guard entry.offset >= 0, entry.length >= 0 else {
                throw EnigmaFileCodecError.invalidFormat
            }
            let end = UInt64(entry.offset) + UInt64(entry.length)
            guard end <= binarySectionBytes else {
                throw EnigmaFileCodecError.invalidFormat
            }
        }
    }

    static func isExtractPathContained(_ target: URL, within root: URL) -> Bool {
        let rootPath = root.standardizedFileURL.path
        let targetPath = target.standardizedFileURL.path
        let rootPrefix = rootPath.hasSuffix("/") ? rootPath : rootPath + "/"
        return targetPath == rootPath || targetPath.hasPrefix(rootPrefix)
    }

    static func throwIfPartialExtraction(
        written: [String],
        failed: [(path: String, error: Error)]
    ) throws -> [String] {
        guard !failed.isEmpty else { return written }
        var preview = failed.prefix(5).map { "\($0.path): \($0.error.localizedDescription)" }.joined(separator: "; ")
        if failed.count > 5 { preview += " …" }
        throw EnigmaFileCodecError.partialExtraction(
            written: written.count, failed: failed.count, details: preview)
    }

    static func isValidLetterField(_ value: String) -> Bool {
        value.allSatisfy { character in
            character == " " || (character.isLetter && character.isASCII && character.isUppercase)
        }
    }

    static func isValidAlpha36Field(_ value: String) -> Bool {
        Alpha36Symbols.isValidField(value)
    }

    static func isValidAscii94Field(_ value: String) -> Bool {
        Ascii94Symbols.isValidField(value)
    }

    static func validateAscii94(_ configuration: EnigmaConfiguration) throws -> EnigmaConfiguration {
        var config = configuration.normalized
        config.cipherSuite = .ascii
        config.rotorNames = config.rotorNames.map(normalizeRotorName)
        let expectedRotors = config.mode == .m3 ? 3 : 4

        guard config.rotorNames.count == expectedRotors else {
            throw EnigmaValidationError.invalidRotorCount(
                mode: config.mode,
                expected: expectedRotors,
                actual: config.rotorNames.count
            )
        }

        var seenRotors = Set<String>()
        for name in config.rotorNames {
            guard Ascii94Catalog.rotorWirings[name] != nil else {
                throw EnigmaValidationError.unknownRotor(name)
            }
            guard seenRotors.insert(name).inserted else {
                throw EnigmaValidationError.duplicateRotor(name)
            }
        }

        if config.mode == .m4 {
            guard let first = config.rotorNames.first, greekRotors.contains(first) else {
                throw EnigmaValidationError.invalidM4GreekRotor(config.rotorNames.first ?? "")
            }
        }

        guard Ascii94Catalog.reflectorWirings[config.reflector] != nil else {
            throw EnigmaValidationError.invalidReflector(config.reflector)
        }

        if config.mode == .m3 && ["B-Thin", "C-Thin"].contains(config.reflector) {
            throw EnigmaValidationError.invalidReflector("\(config.reflector) requires M4 mode.")
        }

        try validateAscii94SymbolSettings(
            config.rings,
            expected: expectedRotors,
            invalidCharacter: EnigmaValidationError.invalidRingCharacter,
            invalidLength: EnigmaValidationError.invalidRingLength
        )
        try validateAscii94SymbolSettings(
            config.positions,
            expected: expectedRotors,
            invalidCharacter: EnigmaValidationError.invalidPositionCharacter,
            invalidLength: EnigmaValidationError.invalidPositionLength
        )

        try validateAscii94PlugPairs(config.plugPairs)
        return config
    }

    static func validateAscii94PlugPairs(_ pairs: [String]) throws {
        guard pairs.count <= 10 else {
            throw EnigmaValidationError.tooManyPlugPairs(pairs.count)
        }

        var used = Set<Int>()
        for pair in pairs {
            let symbols = pair.filter { Ascii94Symbols.isValidSymbol($0) }
            guard symbols.count == 2 else {
                throw EnigmaValidationError.invalidPlugPair(pair)
            }

            let chars = Array(symbols)
            guard let a = Ascii94Symbols.charToIndex(chars[0]),
                  let b = Ascii94Symbols.charToIndex(chars[1]),
                  a != b else {
                throw EnigmaValidationError.invalidPlugPair(pair)
            }

            for index in [a, b] {
                guard used.insert(index).inserted else {
                    throw EnigmaValidationError.duplicatePlugLetter(Ascii94Symbols.indexToChar(index))
                }
            }
        }
    }

    private static func validateAscii94SymbolSettings(
        _ value: String,
        expected: Int,
        invalidCharacter: (Character) -> EnigmaValidationError,
        invalidLength: (Int) -> EnigmaValidationError
    ) throws {
        guard value.count == expected else {
            throw invalidLength(expected)
        }
        for character in value {
            guard Ascii94Symbols.isValidSymbol(character) else {
                throw invalidCharacter(character)
            }
        }
    }

    static func validateAlpha36(_ configuration: EnigmaConfiguration) throws -> EnigmaConfiguration {
        var config = configuration.normalized
        config.cipherSuite = .alpha36
        config.rotorNames = config.rotorNames.map(normalizeRotorName)
        let expectedRotors = config.mode == .m3 ? 3 : 4

        guard config.rotorNames.count == expectedRotors else {
            throw EnigmaValidationError.invalidRotorCount(
                mode: config.mode,
                expected: expectedRotors,
                actual: config.rotorNames.count
            )
        }

        var seenRotors = Set<String>()
        for name in config.rotorNames {
            guard Alpha36Catalog.rotorWirings[name] != nil else {
                throw EnigmaValidationError.unknownRotor(name)
            }
            guard seenRotors.insert(name).inserted else {
                throw EnigmaValidationError.duplicateRotor(name)
            }
        }

        if config.mode == .m4 {
            guard let first = config.rotorNames.first, greekRotors.contains(first) else {
                throw EnigmaValidationError.invalidM4GreekRotor(config.rotorNames.first ?? "")
            }
        }

        guard Alpha36Catalog.reflectorWirings[config.reflector] != nil else {
            throw EnigmaValidationError.invalidReflector(config.reflector)
        }

        if config.mode == .m3 && ["B-Thin", "C-Thin"].contains(config.reflector) {
            throw EnigmaValidationError.invalidReflector("\(config.reflector) requires M4 mode.")
        }

        try validateAlpha36SymbolSettings(
            config.rings,
            expected: expectedRotors,
            invalidCharacter: EnigmaValidationError.invalidRingCharacter,
            invalidLength: EnigmaValidationError.invalidRingLength
        )
        try validateAlpha36SymbolSettings(
            config.positions,
            expected: expectedRotors,
            invalidCharacter: EnigmaValidationError.invalidPositionCharacter,
            invalidLength: EnigmaValidationError.invalidPositionLength
        )

        try validateAlpha36PlugPairs(config.plugPairs)
        return config
    }

    static func validateAlpha36PlugPairs(_ pairs: [String]) throws {
        guard pairs.count <= 10 else {
            throw EnigmaValidationError.tooManyPlugPairs(pairs.count)
        }

        var used = Set<Int>()
        for pair in pairs {
            let symbols = pair.uppercased().filter { Alpha36Symbols.isValidSymbol($0) }
            guard symbols.count == 2 else {
                throw EnigmaValidationError.invalidPlugPair(pair)
            }

            let chars = Array(symbols)
            guard let a = Alpha36Symbols.charToIndex(chars[0]),
                  let b = Alpha36Symbols.charToIndex(chars[1]),
                  a != b else {
                throw EnigmaValidationError.invalidPlugPair(pair)
            }

            for index in [a, b] {
                guard used.insert(index).inserted else {
                    throw EnigmaValidationError.duplicatePlugLetter(Alpha36Symbols.indexToChar(index))
                }
            }
        }
    }

    private static func validateAlpha36SymbolSettings(
        _ value: String,
        expected: Int,
        invalidCharacter: (Character) -> EnigmaValidationError,
        invalidLength: (Int) -> EnigmaValidationError
    ) throws {
        let upper = value.uppercased()
        guard upper.count == expected else {
            throw invalidLength(expected)
        }
        for character in upper {
            guard Alpha36Symbols.isValidSymbol(character) else {
                throw invalidCharacter(character)
            }
        }
    }

    static func sanitizedFilename(_ name: String, maxUTF8Bytes: Int = maxFilenameUTF8Bytes) -> String {
        var base = (name as NSString).lastPathComponent
        base = String(base.unicodeScalars.filter { scalar in
            !CharacterSet.controlCharacters.contains(scalar)
                && !crossPlatformForbiddenScalars.contains(scalar)
        })

        while base.hasPrefix(".") {
            base.removeFirst()
        }

        while base.hasSuffix(".") || base.hasSuffix(" ") {
            base.removeLast()
        }

        if base.isEmpty || base == "." || base == ".." {
            return "decrypted-file"
        }

        base = guardWindowsReservedFilename(base)
        return truncateFilenamePreservingExtension(base, maxBytes: maxUTF8Bytes)
    }

    private static func guardWindowsReservedFilename(_ baseName: String) -> String {
        let stem = (baseName as NSString).deletingPathExtension
        let ext = (baseName as NSString).pathExtension
        guard windowsReservedNames.contains(stem.uppercased()) else { return baseName }
        let safeStem = "file-\(stem.lowercased())"
        return ext.isEmpty ? safeStem : "\(safeStem).\(ext)"
    }

    private static func truncateFilenamePreservingExtension(_ string: String, maxBytes: Int) -> String {
        guard string.utf8.count > maxBytes else { return string }

        let ext = (string as NSString).pathExtension
        if ext.isEmpty {
            return truncateUTF8(string, maxBytes: maxBytes)
        }

        let suffix = ".\(ext)"
        let suffixBytes = Data(suffix.utf8).count
        guard suffixBytes < maxBytes else {
            return truncateUTF8(string, maxBytes: maxBytes)
        }

        let stemLimit = maxBytes - suffixBytes
        let stem = String((string as NSString).deletingPathExtension)
        let truncatedStem = truncateUTF8(stem, maxBytes: stemLimit)
        if truncatedStem.isEmpty {
            return truncateUTF8(string, maxBytes: maxBytes)
        }

        return truncatedStem + suffix
    }

    private static func truncateUTF8(_ string: String, maxBytes: Int) -> String {
        var bytes = Data(string.utf8)
        guard bytes.count > maxBytes else { return string }

        bytes = Data(bytes.prefix(maxBytes))
        while let last = bytes.last, (last & 0xC0) == 0x80 {
            bytes.removeLast()
        }

        return String(data: bytes, encoding: .utf8) ?? "decrypted-file"
    }

    private static func validateLetterSettings(
        _ value: String,
        expected: Int,
        invalidCharacter: (Character) -> EnigmaValidationError,
        invalidLength: (Int) -> EnigmaValidationError
    ) throws {
        let uppercased = value.uppercased()
        guard uppercased.count == expected else {
            throw invalidLength(expected)
        }

        for character in uppercased {
            guard character.isLetter, character.isASCII, character >= "A", character <= "Z" else {
                throw invalidCharacter(character)
            }
        }
    }
}

extension EnigmaConfiguration {
    func validated() throws -> EnigmaConfiguration {
        try EnigmaValidation.validate(self)
    }
}