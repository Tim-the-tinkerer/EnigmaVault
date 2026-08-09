import Foundation

struct EnigmaVaultFile: Codable {
    var version: Int
    var originalFilename: String?
    var encryptedFilename: String?
    var configuration: EnigmaConfiguration
    var ciphertext: String
    var createdAt: Date
    var payloadOriginalBytes: Int?
    var payloadStoredBytes: Int?
    var payloadCompressed: Bool?
    var payloadCodec: String?

    static let magic = "ENIGMAVAULT"
    static let currentVersion = 3
    static let alpha36Version = 10
    static let asciiVersion = 16
    static let maxSupportedVersion = 18
    static let fileExtension = "enigma"

    enum CodingKeys: String, CodingKey {
        case version
        case originalFilename
        case encryptedFilename
        case configuration
        case ciphertext
        case createdAt
        case payloadOriginalBytes
        case payloadStoredBytes
        case payloadCompressed
        case payloadCodec
    }

    func encode(to encoder: Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(version, forKey: .version)
        try container.encodeIfPresent(originalFilename, forKey: .originalFilename)
        try container.encodeIfPresent(encryptedFilename, forKey: .encryptedFilename)
        try container.encode(configuration, forKey: .configuration)
        try container.encode(ciphertext, forKey: .ciphertext)
        try container.encode(createdAt, forKey: .createdAt)
        try container.encodeIfPresent(payloadOriginalBytes, forKey: .payloadOriginalBytes)
        try container.encodeIfPresent(payloadStoredBytes, forKey: .payloadStoredBytes)
        try container.encodeIfPresent(payloadCompressed, forKey: .payloadCompressed)
        try container.encodeIfPresent(payloadCodec, forKey: .payloadCodec)
    }

    init(
        version: Int,
        originalFilename: String? = nil,
        encryptedFilename: String? = nil,
        configuration: EnigmaConfiguration,
        ciphertext: String,
        createdAt: Date,
        payloadOriginalBytes: Int? = nil,
        payloadStoredBytes: Int? = nil,
        payloadCompressed: Bool? = nil,
        payloadCodec: String? = nil
    ) {
        self.version = version
        self.originalFilename = originalFilename
        self.encryptedFilename = encryptedFilename
        self.configuration = configuration
        self.ciphertext = ciphertext
        self.createdAt = createdAt
        self.payloadOriginalBytes = payloadOriginalBytes
        self.payloadStoredBytes = payloadStoredBytes
        self.payloadCompressed = payloadCompressed
        self.payloadCodec = payloadCodec
    }

    init(from decoder: Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        version = try container.decode(Int.self, forKey: .version)
        originalFilename = try container.decodeIfPresent(String.self, forKey: .originalFilename)
        encryptedFilename = try container.decodeIfPresent(String.self, forKey: .encryptedFilename)
        configuration = try container.decode(EnigmaConfiguration.self, forKey: .configuration)
        ciphertext = try container.decode(String.self, forKey: .ciphertext)
        createdAt = try container.decode(Date.self, forKey: .createdAt)
        payloadOriginalBytes = try container.decodeIfPresent(Int.self, forKey: .payloadOriginalBytes)
        payloadStoredBytes = try container.decodeIfPresent(Int.self, forKey: .payloadStoredBytes)
        payloadCompressed = try container.decodeIfPresent(Bool.self, forKey: .payloadCompressed)
        payloadCodec = try container.decodeIfPresent(String.self, forKey: .payloadCodec)
    }
}

struct EnigmaEncryptResult {
    let data: Data
    /// Compact A–Z ciphertext of the original filename, suitable as a disk basename.
    let encryptedDiskFilename: String

    var suggestedArchiveFilename: String {
        let alphaOnly = encryptedDiskFilename.filter { Alpha36Symbols.isValidSymbol($0) }
        if !alphaOnly.isEmpty && alphaOnly.count == encryptedDiskFilename.count {
            return EnigmaFileCodec.suggestedArchiveFilename(encryptedSymbols: encryptedDiskFilename)
        }
        let asciiOnly = encryptedDiskFilename.filter { Ascii94Symbols.isValidSymbol($0) }
        if !asciiOnly.isEmpty && asciiOnly.count == encryptedDiskFilename.count {
            return EnigmaFileCodec.suggestedArchiveFilename(encryptedAsciiSymbols: encryptedDiskFilename)
        }
        let lettersOnly = encryptedDiskFilename.filter(\.isLetter)
        if !lettersOnly.isEmpty && lettersOnly.count == encryptedDiskFilename.count {
            return EnigmaFileCodec.suggestedArchiveFilename(encryptedLetters: encryptedDiskFilename)
        }
        return EnigmaFileCodec.suggestedPlaintextArchiveFilename(encryptedDiskFilename)
    }
}

enum EnigmaFileCodecError: LocalizedError {
    case invalidFormat
    case unsupportedVersion(Int)
    case corruptPayload
    case corruptFilename
    case emptyInput
    case unreadableFile(String)
    case payloadTooLarge
    case archiveTooLarge
    case fileAlreadyExists(String)
    case emptyContainer
    case unsupportedPathsSkipped(Int)
    case operationCancelled
    case partialExtraction(written: Int, failed: Int, details: String)

    var errorDescription: String? {
        switch self {
        case .invalidFormat:
            return "This file is not a valid EnigmaVault archive."
        case .unsupportedVersion(let version):
            return "Unsupported EnigmaVault format version: \(version)."
        case .corruptPayload:
            return "The encrypted payload could not be decoded."
        case .corruptFilename:
            return "The encrypted filename could not be decoded."
        case .emptyInput:
            return "No file was selected to process."
        case .unreadableFile(let name):
            return "Cannot read file: \(name)."
        case .payloadTooLarge:
            return "The encrypted payload exceeds the maximum supported size."
        case .archiveTooLarge:
            return "This archive exceeds the maximum supported size."
        case .fileAlreadyExists(let path):
            return "Refusing to overwrite existing file: \(path)."
        case .emptyContainer:
            return "The folder contains no encryptable files."
        case .unsupportedPathsSkipped(let count):
            return "Cannot encrypt \(count) file(s) with unsupported paths."
        case .operationCancelled:
            return "Operation cancelled."
        case .partialExtraction(let written, let failed, let details):
            return "Extracted \(written) file(s); \(failed) could not be recovered. \(details)"
        }
    }
}

extension EnigmaFileCodecError {
    static func isCancelled(_ error: Error) -> Bool {
        guard let codecError = error as? EnigmaFileCodecError else { return false }
        if case .operationCancelled = codecError { return true }
        return false
    }

    static func isPartialExtraction(_ error: Error) -> Bool {
        guard let codecError = error as? EnigmaFileCodecError else { return false }
        if case .partialExtraction = codecError { return true }
        return false
    }
}

enum EnigmaFileCodec {
    private static let maxDiskBasenameLetters = 248

    static func suggestedArchiveFilename(encryptedLetters: String) -> String {
        let compact = encryptedLetters
            .filter(\.isLetter)
            .uppercased()
            .prefix(maxDiskBasenameLetters)
        let basename = compact.isEmpty ? "ENCRYPTED" : String(compact)
        return "\(basename).\(EnigmaVaultFile.fileExtension)"
    }

    static func suggestedArchiveFilename(encryptedSymbols: String) -> String {
        let compact = encryptedSymbols
            .filter { Alpha36Symbols.isValidSymbol($0) }
            .uppercased()
            .prefix(maxDiskBasenameLetters)
        let basename = compact.isEmpty ? "ENCRYPTED" : String(compact)
        return "\(basename).\(EnigmaVaultFile.fileExtension)"
    }

    /// Windows-forbidden filename characters (shared with Windows so Mac-created
    /// basenames copy cleanly without rename).
    private static let windowsUnsafeBasenameChars = CharacterSet(charactersIn: #"\/:*?"<>|"#)

    /// DOS device basenames rejected by Windows even when all characters are legal.
    private static let windowsReservedDeviceBasenames: Set<String> = [
        "CON", "PRN", "AUX", "NUL",
        "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    ]

    static func suggestedArchiveFilename(encryptedAsciiSymbols: String) -> String {
        let compact = encryptedAsciiSymbols
            .filter { Ascii94Symbols.isValidSymbol($0) }
            .prefix(maxDiskBasenameLetters)
        // Keep case (ASCII-94 is case-sensitive); map Windows-forbidden chars to `_`.
        let safe = String(compact).unicodeScalars.map { scalar -> Character in
            windowsUnsafeBasenameChars.contains(scalar) ? "_" : Character(scalar)
        }
        var basename = safe.isEmpty ? "ENCRYPTED" : String(safe)
        // Prefix `_` if the stem is a reserved DOS device name (e.g. COM1.enigma).
        if windowsReservedDeviceBasenames.contains(basename.uppercased()) {
            basename = "_" + basename
        }
        return "\(basename).\(EnigmaVaultFile.fileExtension)"
    }

    private static func resolvedFormatVersion(
        for configuration: EnigmaConfiguration,
        requested: Int
    ) -> Int {
        if configuration.isAscii {
            return EnigmaVaultFile.asciiVersion
        }
        if configuration.isAlpha36 {
            return EnigmaVaultFile.alpha36Version
        }
        return requested
    }

    private static func isAlpha36Archive(_ version: Int) -> Bool {
        version == EnigmaVaultFile.alpha36Version
    }

    private static func isAsciiArchive(_ version: Int) -> Bool {
        version == EnigmaVaultFile.asciiVersion
    }

    static func suggestedPlaintextArchiveFilename(_ filename: String) -> String {
        let sanitized = EnigmaValidation.sanitizedFilename(filename)
        let basename = sanitized.isEmpty ? "file" : sanitized
        return "\(basename).\(EnigmaVaultFile.fileExtension)"
    }

    /// Phase 2: encrypt a large file from disk without loading the full plaintext into RAM.
    static func encrypt(
        fromFile inputURL: URL,
        originalFilename: String,
        configuration: EnigmaConfiguration,
        formatVersion: Int = EnigmaVaultFile.currentVersion,
        encryptFilename: Bool = true
    ) throws -> EnigmaEncryptResult {
        let byteCount = try fileByteCount(at: inputURL)
        if formatVersion < EnigmaVaultFile.currentVersion,
           configuration.resolvedCipherSuite == .classic {
            let data = try Data(contentsOf: inputURL, options: .mappedIfSafe)
            return try encrypt(
                data: data,
                originalFilename: originalFilename,
                configuration: configuration,
                formatVersion: formatVersion,
                encryptFilename: encryptFilename
            )
        }

        try EnigmaValidation.validatePayloadMetadata(originalBytes: byteCount, storedBytes: byteCount)
        let validated = try configuration.validated()
        let archiveVersion = resolvedFormatVersion(for: validated, requested: formatVersion)
        let sanitized = EnigmaValidation.sanitizedFilename(originalFilename)
        let machine = try CipherMachine(configuration: validated)

        var originalFilenameField: String?
        var encryptedFilenameField: String?
        var diskBasename: String

        if encryptFilename {
            let encodedFilename = encodeFilenameBytes(Data(sanitized.utf8), suite: validated.resolvedCipherSuite)
            let encryptedFilename = machine.processMessage(encodedFilename)
            encryptedFilenameField = encryptedFilename
            diskBasename = encryptedFilename
            machine.reset(to: validated)
        } else {
            originalFilenameField = sanitized
            diskBasename = sanitized
        }

        let (packedPayload, streamInfo) = try packPayload(from: inputURL, configuration: validated)
        let ciphertext = byteCount == 0 ? "" : machine.processMessageInChunks(packedPayload)

        let archive = EnigmaVaultFile(
            version: archiveVersion,
            originalFilename: originalFilenameField,
            encryptedFilename: encryptedFilenameField,
            configuration: validated,
            ciphertext: ciphertext,
            createdAt: Date(),
            payloadOriginalBytes: streamInfo.originalBytes,
            payloadStoredBytes: streamInfo.storedBytes,
            payloadCompressed: streamInfo.compressed,
            payloadCodec: streamInfo.codec.jsonField
        )

        return EnigmaEncryptResult(
            data: try encodeArchive(archive),
            encryptedDiskFilename: diskBasename
        )
    }

    static func encrypt(
        data: Data,
        originalFilename: String,
        configuration: EnigmaConfiguration,
        formatVersion: Int = EnigmaVaultFile.currentVersion,
        encryptFilename: Bool = true
    ) throws -> EnigmaEncryptResult {
        if formatVersion < EnigmaVaultFile.currentVersion,
           configuration.resolvedCipherSuite == .classic {
            return try encryptLegacy(
                data: data,
                originalFilename: originalFilename,
                configuration: configuration,
                formatVersion: formatVersion
            )
        }

        try EnigmaValidation.validatePayloadMetadata(originalBytes: data.count, storedBytes: data.count)
        let validated = try configuration.validated()
        let archiveVersion = resolvedFormatVersion(for: validated, requested: formatVersion)
        let sanitized = EnigmaValidation.sanitizedFilename(originalFilename)
        let machine = try CipherMachine(configuration: validated)

        var originalFilenameField: String?
        var encryptedFilenameField: String?
        var diskBasename: String

        if encryptFilename {
            let encodedFilename = encodeFilenameBytes(Data(sanitized.utf8), suite: validated.resolvedCipherSuite)
            let encryptedFilename = machine.processMessage(encodedFilename)
            encryptedFilenameField = encryptedFilename
            diskBasename = encryptedFilename
            machine.reset(to: validated)
        } else {
            originalFilenameField = sanitized
            diskBasename = sanitized
        }

        let (packedPayload, streamInfo) = packPayload(data: data, configuration: validated)
        let ciphertext = data.isEmpty ? "" : machine.processMessageInChunks(packedPayload)

        let archive = EnigmaVaultFile(
            version: archiveVersion,
            originalFilename: originalFilenameField,
            encryptedFilename: encryptedFilenameField,
            configuration: validated,
            ciphertext: ciphertext,
            createdAt: Date(),
            payloadOriginalBytes: streamInfo.originalBytes,
            payloadStoredBytes: streamInfo.storedBytes,
            payloadCompressed: streamInfo.compressed,
            payloadCodec: streamInfo.codec.jsonField
        )

        return EnigmaEncryptResult(
            data: try encodeArchive(archive),
            encryptedDiskFilename: diskBasename
        )
    }

    private static func encryptLegacy(
        data: Data,
        originalFilename: String,
        configuration: EnigmaConfiguration,
        formatVersion: Int
    ) throws -> EnigmaEncryptResult {
        guard formatVersion == 1 || formatVersion == 2 else {
            throw EnigmaFileCodecError.unsupportedVersion(formatVersion)
        }
        try validateLegacyPayloadSize(data.count)
        let validated = try configuration.validated()
        let sanitized = EnigmaValidation.sanitizedFilename(originalFilename)
        let machine = try EnigmaMachine(configuration: validated)

        var originalFilenameField: String?
        var encryptedFilenameField: String?
        var diskBasename: String

        switch formatVersion {
        case 1:
            originalFilenameField = sanitized
            diskBasename = sanitized
        case 2:
            let encodedFilename = encodeBytes(Data(sanitized.utf8))
            let encryptedFilename = machine.processMessage(encodedFilename)
            encryptedFilenameField = encryptedFilename
            diskBasename = encryptedFilename
            resetMachine(machine, to: validated)
        default:
            throw EnigmaFileCodecError.unsupportedVersion(formatVersion)
        }

        let payloadLetters = encodeBytes(data)
        let ciphertext = data.isEmpty ? "" : machine.processMessageInChunks(payloadLetters)

        let archive = EnigmaVaultFile(
            version: formatVersion,
            originalFilename: originalFilenameField,
            encryptedFilename: encryptedFilenameField,
            configuration: validated,
            ciphertext: ciphertext,
            createdAt: Date()
        )

        return EnigmaEncryptResult(
            data: try encodeArchive(archive),
            encryptedDiskFilename: diskBasename
        )
    }

    private static func validateLegacyPayloadSize(_ byteCount: Int) throws {
        guard byteCount >= 0, byteCount <= EnigmaValidation.maxPayloadBytes else {
            throw EnigmaFileCodecError.payloadTooLarge
        }
        let estimatedArchiveBytes = byteCount * 2 + 4096
        guard estimatedArchiveBytes <= EnigmaValidation.maxArchiveBytes else {
            throw EnigmaFileCodecError.archiveTooLarge
        }
    }

    static func decrypt(data: Data) throws -> (payload: Data, filename: String, configuration: EnigmaConfiguration) {
        try EnigmaValidation.validateArchiveDataSize(data.count)
        let archive = try decodeArchive(data)
        let validated = try archive.configuration.validated()
        let filename = try resolveFilename(from: archive, configuration: validated)
        let machine = try CipherMachine(configuration: validated)
        machine.reset(to: validated)

        let compactCipher = filteredCiphertext(archive.ciphertext, version: archive.version)
        if compactCipher.isEmpty {
            return (Data(), filename, validated)
        }

        let decodedSymbols = machine.processMessageInChunks(String(compactCipher))
        let payload = try decodePayload(from: archive, symbols: decodedSymbols)

        return (payload, filename, validated)
    }

    /// Phase 2: read archive metadata for the save dialog without decoding the payload.
    static func decryptPreview(
        data: Data
    ) throws -> (filename: String, configuration: EnigmaConfiguration, payloadOriginalBytes: Int) {
        try EnigmaValidation.validateArchiveDataSize(data.count)
        let archive = try decodeArchive(data)
        let validated = try archive.configuration.validated()
        let filename = try resolveFilename(from: archive, configuration: validated)
        let originalBytes = archive.version >= 3 ? (archive.payloadOriginalBytes ?? 0) : 0
        return (filename, validated, originalBytes)
    }

    /// Phase 2: decrypt the payload directly to disk for large single-file archives.
    static func decryptPayloadToFile(
        data: Data,
        destination: URL,
        cancellation: OperationCancellation? = nil
    ) throws -> (filename: String, configuration: EnigmaConfiguration, byteCount: Int) {
        try OperationCancel.check(cancellation)
        try EnigmaValidation.validateArchiveDataSize(data.count)
        let archive = try decodeArchive(data)
        let validated = try archive.configuration.validated()
        let filename = try resolveFilename(from: archive, configuration: validated)
        let machine = try CipherMachine(configuration: validated)
        machine.reset(to: validated)

        let compactCipher = filteredCiphertext(archive.ciphertext, version: archive.version)
        if compactCipher.isEmpty {
            FileManager.default.createFile(atPath: destination.path, contents: Data(), attributes: nil)
            return (filename, validated, 0)
        }

        try OperationCancel.check(cancellation)
        let decodedSymbols = machine.processMessageInChunks(String(compactCipher), cancellation: cancellation)
        if archive.version >= 3,
           let originalBytes = archive.payloadOriginalBytes,
           let storedBytes = archive.payloadStoredBytes,
           EnigmaStreamCodec.shouldPackInChunks(byteCount: originalBytes) {
            let info = EnigmaStreamCodec.StreamInfo(
                originalBytes: originalBytes,
                storedBytes: storedBytes,
                codec: try PayloadCodec.resolve(
                    codecField: archive.payloadCodec,
                    legacyCompressed: archive.payloadCompressed
                )
            )
            if EnigmaStreamCodec.shouldStreamLetterPipeline(byteCount: originalBytes) {
                let fm = FileManager.default
                let lettersURL = fm.temporaryDirectory.appendingPathComponent("ev-letters-\(UUID().uuidString)")
                defer { try? fm.removeItem(at: lettersURL) }
                try decodedSymbols.write(to: lettersURL, atomically: true, encoding: .utf8)
                try unpackPayloadFromSymbolFile(
                    at: lettersURL,
                    archiveVersion: archive.version,
                    info: info,
                    destination: destination,
                    cancellation: cancellation
                )
            } else {
                try unpackPayloadToFile(
                    symbols: decodedSymbols,
                    archiveVersion: archive.version,
                    info: info,
                    destination: destination
                )
            }
            return (filename, validated, originalBytes)
        }

        try OperationCancel.check(cancellation)
        let payload = try decodePayload(from: archive, symbols: decodedSymbols)
        try payload.write(to: destination, options: .atomic)
        return (filename, validated, payload.count)
    }

    private static func fileByteCount(at url: URL) throws -> Int {
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        guard let size = attrs[.size] as? NSNumber else {
            throw EnigmaFileCodecError.unreadableFile(url.lastPathComponent)
        }
        return size.intValue
    }

    private static func decodePayload(from archive: EnigmaVaultFile, symbols: String) throws -> Data {
        if archive.version >= 3 {
            guard let originalBytes = archive.payloadOriginalBytes,
                  let storedBytes = archive.payloadStoredBytes else {
                throw EnigmaFileCodecError.corruptPayload
            }

            let info = EnigmaStreamCodec.StreamInfo(
                originalBytes: originalBytes,
                storedBytes: storedBytes,
                codec: try PayloadCodec.resolve(
                    codecField: archive.payloadCodec,
                    legacyCompressed: archive.payloadCompressed
                )
            )
            if isAsciiArchive(archive.version) {
                return try EnigmaStreamCodec.unpackAscii94(symbols, info: info)
            }
            if isAlpha36Archive(archive.version) {
                return try EnigmaStreamCodec.unpackAlpha36(symbols, info: info)
            }
            return try EnigmaStreamCodec.unpack(symbols, info: info)
        }

        guard let payload = decodeLetters(symbols) else {
            throw EnigmaFileCodecError.corruptPayload
        }
        return payload
    }

    private static func encodeFilenameBytes(_ data: Data, suite: EnigmaCipherSuite) -> String {
        switch suite {
        case .classic:
            return encodeBytes(data)
        case .alpha36:
            return Alpha36Codec.encodeBytes(data)
        case .ascii:
            return Ascii94Codec.encodeBytes(data)
        }
    }

    private static func packPayload(from url: URL, configuration: EnigmaConfiguration) throws -> (String, EnigmaStreamCodec.StreamInfo) {
        switch configuration.resolvedCipherSuite {
        case .alpha36:
            return try EnigmaStreamCodec.packAlpha36File(at: url)
        case .ascii:
            return try EnigmaStreamCodec.packAscii94File(at: url)
        case .classic:
            return try EnigmaStreamCodec.packFile(at: url)
        }
    }

    private static func packPayload(data: Data, configuration: EnigmaConfiguration) -> (String, EnigmaStreamCodec.StreamInfo) {
        switch configuration.resolvedCipherSuite {
        case .alpha36:
            return EnigmaStreamCodec.packAlpha36(data)
        case .ascii:
            return EnigmaStreamCodec.packAscii94(data)
        case .classic:
            return EnigmaStreamCodec.pack(data)
        }
    }

    private static func filteredCiphertext(_ value: String, version: Int) -> [Character] {
        if isAsciiArchive(version) {
            return value.filter { Ascii94Symbols.isValidSymbol($0) }
        }
        if isAlpha36Archive(version) {
            return value.filter { Alpha36Symbols.isValidSymbol($0) }
        }
        return value.filter(\.isLetter)
    }

    private static func unpackPayloadToFile(
        symbols: String,
        archiveVersion: Int,
        info: EnigmaStreamCodec.StreamInfo,
        destination: URL
    ) throws {
        if isAsciiArchive(archiveVersion) {
            let payload = try EnigmaStreamCodec.unpackAscii94(symbols, info: info)
            try payload.write(to: destination, options: .atomic)
            return
        }
        if isAlpha36Archive(archiveVersion) {
            let payload = try EnigmaStreamCodec.unpackAlpha36(symbols, info: info)
            try payload.write(to: destination, options: .atomic)
            return
        }
        try EnigmaStreamCodec.unpackToFile(symbols, info: info, destination: destination)
    }

    private static func unpackPayloadFromSymbolFile(
        at url: URL,
        archiveVersion: Int,
        info: EnigmaStreamCodec.StreamInfo,
        destination: URL,
        cancellation: OperationCancellation?
    ) throws {
        if isAsciiArchive(archiveVersion) {
            try EnigmaStreamCodec.unpackAscii94FromSymbolFile(at: url, info: info, destination: destination)
            return
        }
        if isAlpha36Archive(archiveVersion) {
            let symbols = try String(contentsOf: url, encoding: .utf8)
            let payload = try EnigmaStreamCodec.unpackAlpha36(symbols, info: info)
            try payload.write(to: destination, options: .atomic)
            return
        }
        try EnigmaStreamCodec.unpackFromLetterFile(
            at: url, info: info, destination: destination, cancellation: cancellation)
    }

    private static func resolveFilename(
        from archive: EnigmaVaultFile,
        configuration: EnigmaConfiguration
    ) throws -> String {
        if archive.version >= 3, let plaintext = archive.originalFilename {
            return EnigmaValidation.sanitizedFilename(plaintext)
        }

        if archive.version >= 2 {
            guard let encryptedFilename = archive.encryptedFilename else {
                throw EnigmaFileCodecError.corruptFilename
            }

            let machine = try CipherMachine(configuration: configuration)
            machine.reset(to: configuration)

            if isAsciiArchive(archive.version) {
                let compactCipher = encryptedFilename.filter { Ascii94Symbols.isValidSymbol($0) }
                guard !compactCipher.isEmpty else {
                    throw EnigmaFileCodecError.corruptFilename
                }
                let decodedSymbols = machine.processMessage(String(compactCipher))
                guard let filenameData = Ascii94Codec.decodeBytes(decodedSymbols),
                      let filename = String(data: filenameData, encoding: .utf8) else {
                    throw EnigmaFileCodecError.corruptFilename
                }
                return EnigmaValidation.sanitizedFilename(filename)
            }

            if isAlpha36Archive(archive.version) {
                let compactCipher = encryptedFilename.filter { Alpha36Symbols.isValidSymbol($0) }
                guard !compactCipher.isEmpty else {
                    throw EnigmaFileCodecError.corruptFilename
                }
                let decodedSymbols = machine.processMessage(String(compactCipher))
                guard let filenameData = Alpha36Codec.decodeBytes(decodedSymbols),
                      let filename = String(data: filenameData, encoding: .utf8) else {
                    throw EnigmaFileCodecError.corruptFilename
                }
                return EnigmaValidation.sanitizedFilename(filename)
            }

            let compactCipher = encryptedFilename.filter(\.isLetter)
            guard !compactCipher.isEmpty else {
                throw EnigmaFileCodecError.corruptFilename
            }

            let decodedLetters = machine.processMessage(String(compactCipher))
            guard let filenameData = decodeLetters(decodedLetters),
                  let filename = String(data: filenameData, encoding: .utf8) else {
                throw EnigmaFileCodecError.corruptFilename
            }

            return EnigmaValidation.sanitizedFilename(filename)
        }

        let legacyName = archive.originalFilename ?? "decrypted-file"
        return EnigmaValidation.sanitizedFilename(legacyName)
    }

    private static func resetMachine(_ machine: EnigmaMachine, to configuration: EnigmaConfiguration) {
        machine.reset(
            rotorNames: configuration.rotorNames,
            reflector: configuration.reflector,
            rings: configuration.rings,
            positions: configuration.positions
        )
    }

    private static func encodeArchive(_ archive: EnigmaVaultFile) throws -> Data {
        let compact = archive.version >= EnigmaVaultFile.currentVersion
            || isAlpha36Archive(archive.version)
            || isAsciiArchive(archive.version)
        let json = try EnigmaArchiveJson.makeEncoder(compact: compact).encode(archive)
        return EnigmaArchiveJson.wrap(version: archive.version, json: json)
    }

    private static func decodeArchive(_ data: Data) throws -> EnigmaVaultFile {
        var archiveData = data
        if archiveData.starts(with: [0xEF, 0xBB, 0xBF]) {
            archiveData = archiveData.dropFirst(3)
        }

        guard let text = String(data: archiveData, encoding: .utf8) else {
            throw EnigmaFileCodecError.invalidFormat
        }

        guard let range = text.range(of: "\n") else {
            throw EnigmaFileCodecError.invalidFormat
        }

        let header = String(text[..<range.lowerBound])
        guard header.hasPrefix(EnigmaVaultFile.magic) else {
            throw EnigmaFileCodecError.invalidFormat
        }

        let headerVersion = try parseHeaderVersion(header)

        let jsonString = String(text[range.upperBound...])
        guard let jsonData = jsonString.data(using: .utf8) else {
            throw EnigmaFileCodecError.invalidFormat
        }

        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let archive: EnigmaVaultFile
        do {
            archive = try decoder.decode(EnigmaVaultFile.self, from: jsonData)
        } catch {
            throw EnigmaFileCodecError.invalidFormat
        }

        guard archive.version == headerVersion else {
            throw EnigmaFileCodecError.invalidFormat
        }

        try validateArchiveContents(archive)
        return archive
    }

    private static func validateArchiveContents(_ archive: EnigmaVaultFile) throws {
        if isAsciiArchive(archive.version) {
            guard archive.configuration.isAscii else {
                throw EnigmaFileCodecError.invalidFormat
            }
        }
        if isAlpha36Archive(archive.version) {
            guard archive.configuration.isAlpha36 else {
                throw EnigmaFileCodecError.invalidFormat
            }
        }

        if archive.version >= 3 {
            let hasEncryptedFilename: Bool
            if isAsciiArchive(archive.version) {
                hasEncryptedFilename = archive.encryptedFilename.map {
                    !$0.filter { Ascii94Symbols.isValidSymbol($0) }.isEmpty
                } ?? false
            } else if isAlpha36Archive(archive.version) {
                hasEncryptedFilename = archive.encryptedFilename.map {
                    !$0.filter { Alpha36Symbols.isValidSymbol($0) }.isEmpty
                } ?? false
            } else {
                hasEncryptedFilename = archive.encryptedFilename.map {
                    !$0.filter(\.isLetter).isEmpty
                } ?? false
            }
            let hasPlaintextFilename = !(archive.originalFilename ?? "").isEmpty
            guard hasEncryptedFilename || hasPlaintextFilename else {
                throw EnigmaFileCodecError.corruptFilename
            }
            guard !(hasEncryptedFilename && hasPlaintextFilename) else {
                throw EnigmaFileCodecError.invalidFormat
            }
            if hasEncryptedFilename, let encryptedFilename = archive.encryptedFilename {
                guard isValidCiphertextField(encryptedFilename, version: archive.version) else {
                    throw EnigmaFileCodecError.invalidFormat
                }
            }
        } else if archive.version >= 2 {
            guard let encryptedFilename = archive.encryptedFilename,
                  !encryptedFilename.filter(\.isLetter).isEmpty else {
                throw EnigmaFileCodecError.corruptFilename
            }
            guard isValidCiphertextField(encryptedFilename, version: archive.version) else {
                throw EnigmaFileCodecError.invalidFormat
            }
        } else if archive.originalFilename == nil {
            throw EnigmaFileCodecError.invalidFormat
        }

        guard isValidCiphertextField(archive.ciphertext, version: archive.version) else {
            throw EnigmaFileCodecError.invalidFormat
        }

        if archive.version >= 3 {
            guard let originalBytes = archive.payloadOriginalBytes,
                  let storedBytes = archive.payloadStoredBytes,
                  archive.payloadCompressed != nil || archive.payloadCodec != nil else {
                throw EnigmaFileCodecError.invalidFormat
            }
            try EnigmaValidation.validatePayloadMetadata(originalBytes: originalBytes, storedBytes: storedBytes)
        }
    }

    private static func isValidCiphertextField(_ value: String, version: Int) -> Bool {
        if isAsciiArchive(version) {
            return EnigmaValidation.isValidAscii94Field(value)
        }
        if isAlpha36Archive(version) {
            return EnigmaValidation.isValidAlpha36Field(value)
        }
        return EnigmaValidation.isValidLetterField(value)
    }

    private static func parseHeaderVersion(_ header: String) throws -> Int {
        let parts = header.split(separator: " ", omittingEmptySubsequences: true)
        guard parts.count == 2,
              parts[0] == EnigmaVaultFile.magic,
              parts[1].hasPrefix("v"),
              let version = Int(parts[1].dropFirst()) else {
            throw EnigmaFileCodecError.invalidFormat
        }

        if version > EnigmaVaultFile.maxSupportedVersion {
            throw EnigmaFileCodecError.unsupportedVersion(version)
        }
        if version < 1 {
            throw EnigmaFileCodecError.invalidFormat
        }
        return version
    }

    private static func encodeBytes(_ data: Data) -> String {
        var letters = ""
        letters.reserveCapacity(data.count * 2)
        for byte in data {
            let value = Int(byte)
            let high = value / 26
            let low = value % 26
            letters.append(indexToChar(high))
            letters.append(indexToChar(low))
        }
        return letters
    }

    private static func decodeLetters(_ letters: String) -> Data? {
        let filtered = letters.filter(\.isLetter)
        guard filtered.count % 2 == 0 else { return nil }

        var output = Data()
        output.reserveCapacity(filtered.count / 2)

        var iterator = filtered.makeIterator()
        while let first = iterator.next(), let second = iterator.next() {
            guard let high = charToIndex(first),
                  let low = charToIndex(second) else {
                return nil
            }
            let value = high * 26 + low
            guard value <= 255 else { return nil }
            output.append(UInt8(value))
        }

        return output
    }

    private static func charToIndex(_ character: Character) -> Int? {
        guard let scalar = character.uppercased().first,
              scalar.isASCII,
              scalar.isLetter,
              scalar >= "A",
              scalar <= "Z",
              let value = scalar.asciiValue,
              let base = Character("A").asciiValue else {
            return nil
        }
        return Int(value - base)
    }

    private static func indexToChar(_ index: Int) -> Character {
        let base: UInt8 = 65 // 'A'
        return Character(UnicodeScalar(base + UInt8(index % 26)))
    }
}