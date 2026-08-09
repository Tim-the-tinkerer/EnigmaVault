import Foundation

// MARK: - v4 container model

/// One encrypted file inside a v4 container. Mirrors a v3 single-file body,
/// with the filename generalized to a relative path.
struct EnigmaVaultEntry: Codable {
    var encryptedPath: String          // Enigma-encrypted relative path (pair-encoded, like v3 filenames)
    var configuration: EnigmaConfiguration
    var ciphertext: String             // Enigma-encrypted, dense-packed payload (may be "")
    var payloadOriginalBytes: Int
    var payloadStoredBytes: Int
    var payloadCompressed: Bool
    var payloadCodec: String?
}

/// A v4 container: one `.enigma` file holding many independently encrypted entries.
struct EnigmaVaultContainer: Codable {
    var version: Int
    var createdAt: Date
    var encryptedLabel: String?
    var labelConfiguration: EnigmaConfiguration?
    var entryCount: Int
    var entries: [EnigmaVaultEntry]

    static let currentVersion = 4
    static let alpha36Version = 11
    static let asciiVersion = 17

    enum CodingKeys: String, CodingKey {
        case version, createdAt, encryptedLabel, labelConfiguration, entryCount, entries
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(version, forKey: .version)
        try c.encode(createdAt, forKey: .createdAt)
        try c.encodeIfPresent(encryptedLabel, forKey: .encryptedLabel)
        try c.encodeIfPresent(labelConfiguration, forKey: .labelConfiguration)
        try c.encode(entryCount, forKey: .entryCount)
        try c.encode(entries, forKey: .entries)
    }

    init(
        version: Int,
        createdAt: Date,
        encryptedLabel: String?,
        labelConfiguration: EnigmaConfiguration?,
        entryCount: Int,
        entries: [EnigmaVaultEntry]
    ) {
        self.version = version
        self.createdAt = createdAt
        self.encryptedLabel = encryptedLabel
        self.labelConfiguration = labelConfiguration
        self.entryCount = entryCount
        self.entries = entries
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        version = try c.decode(Int.self, forKey: .version)
        createdAt = try c.decode(Date.self, forKey: .createdAt)
        encryptedLabel = try c.decodeIfPresent(String.self, forKey: .encryptedLabel)
        labelConfiguration = try c.decodeIfPresent(EnigmaConfiguration.self, forKey: .labelConfiguration)
        entryCount = try c.decode(Int.self, forKey: .entryCount)
        entries = try c.decode([EnigmaVaultEntry].self, forKey: .entries)
    }
}

// MARK: - v4 container codec

enum EnigmaContainerCodec {

    // ---- public core API (pure: bytes <-> model) ----

    /// Build a container from in-memory files. `files` are (relativePath, bytes).
    /// Each entry reuses `baseConfiguration` but gets a freshly randomized starting
    /// position (its "message key"), so identical files never share ciphertext.
    static func suggestedContainerFilename(encryptedLabel: String) -> String {
        let alpha = encryptedLabel.filter { Alpha36Symbols.isValidSymbol($0) }
        if !alpha.isEmpty, alpha.count == encryptedLabel.count {
            return EnigmaFileCodec.suggestedArchiveFilename(encryptedSymbols: encryptedLabel)
        }
        let ascii = encryptedLabel.filter { Ascii94Symbols.isValidSymbol($0) }
        if !ascii.isEmpty, ascii.count == encryptedLabel.count {
            return EnigmaFileCodec.suggestedArchiveFilename(encryptedAsciiSymbols: encryptedLabel)
        }
        return EnigmaFileCodec.suggestedArchiveFilename(encryptedLetters: encryptedLabel)
    }

    /// Suggested on-disk name from a folder basename before encoding (save-dialog default).
    static func suggestedContainerFilename(
        folderName: String,
        baseConfiguration: EnigmaConfiguration
    ) throws -> String {
        let base = try baseConfiguration.validated()
        let encoded = try encodeLabel(folderName, base: base)
        return suggestedContainerFilename(encryptedLabel: encoded.encrypted)
    }

    static func encode(
        files: [(path: String, data: Data)],
        baseConfiguration: EnigmaConfiguration,
        folderName: String? = nil
    ) throws -> Data {
        let base = try baseConfiguration.validated()
        try EnigmaValidation.validateContainerEntryCount(files.count)
        var seenPaths = Set<String>()
        var entries: [EnigmaVaultEntry] = []
        entries.reserveCapacity(files.count)
        for file in files {
            guard let safePath = sanitizedRelativePath(file.path) else {
                throw EnigmaFileCodecError.corruptFilename
            }
            guard seenPaths.insert(safePath).inserted else {
                throw EnigmaFileCodecError.invalidFormat
            }
            entries.append(try encodeEntry(path: safePath, data: file.data, base: base))
        }

        var encryptedLabel: String?
        var labelConfiguration: EnigmaConfiguration?
        if let folderName {
            let encoded = try encodeLabel(folderName, base: base)
            encryptedLabel = encoded.encrypted
            labelConfiguration = encoded.configuration
        }
        let container = EnigmaVaultContainer(
            version: resolvedContainerVersion(for: base),
            createdAt: Date(),
            encryptedLabel: encryptedLabel,
            labelConfiguration: labelConfiguration,
            entryCount: entries.count,
            entries: entries
        )
        return try serialize(container)
    }

    /// Parse and validate a container's bytes into the model (does not decrypt payloads).
    static func decode(_ data: Data) throws -> EnigmaVaultContainer {
        try EnigmaValidation.validateArchiveDataSize(data.count)
        let (headerVersion, json) = try splitHeader(data)
        guard headerVersion == EnigmaVaultContainer.currentVersion
                || headerVersion == EnigmaVaultContainer.alpha36Version
                || headerVersion == EnigmaVaultContainer.asciiVersion else {
            throw EnigmaFileCodecError.unsupportedVersion(headerVersion)
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let container: EnigmaVaultContainer
        do {
            container = try decoder.decode(EnigmaVaultContainer.self, from: json)
        } catch {
            throw EnigmaFileCodecError.invalidFormat
        }
        try validateContainerContents(container)
        return container
    }
    /// Encrypted folder label as stored in the archive (A–Z only). For UI preview.
    static func listEncryptedLabel(_ data: Data) throws -> String {
        try decode(data).encryptedLabel ?? ""
    }

    /// Encrypted entry paths as stored in the archive (A–Z only). For UI preview.
    static func listEncryptedPaths(_ data: Data) throws -> [String] {
        try decode(data).entries.map(\.encryptedPath)
    }
    /// Decrypt only the entry paths — fast, never touches payloads.
    static func listPaths(_ data: Data) throws -> [String] {
        let container = try decode(data)
        return try container.entries.map { try decodePath($0) }
    }

    /// Decrypt the container folder name.
    static func decodeFolderName(_ data: Data) throws -> String {
        try decodeLabel(from: try decode(data))
    }

    /// Default extract root: parent directory of `archiveURL` + decrypted folder name.
    static func defaultExtractDirectory(for archiveURL: URL, data: Data) throws -> URL {
        let folderName = try decodeFolderName(data)
        return archiveURL.deletingLastPathComponent().appendingPathComponent(folderName, isDirectory: true)
    }

    /// Decrypt a single entry into (relativePath, bytes). Path is re-sanitized.
    static func decodeEntry(_ entry: EnigmaVaultEntry) throws -> (path: String, data: Data) {
        let config = try entry.configuration.validated()
        let rawPath = try decodePath(entry)
        guard let safePath = sanitizedRelativePath(rawPath) else {
            throw EnigmaFileCodecError.corruptFilename
        }

        let suite = config.resolvedCipherSuite
        let compactCipher = filteredField(entry.ciphertext, suite: suite)
        if entry.payloadOriginalBytes == 0 && compactCipher.isEmpty {
            return (safePath, Data())
        }
        let machine = try CipherMachine(configuration: config)
        let decodedSymbols = machine.processMessage(String(compactCipher))
        let info = EnigmaStreamCodec.StreamInfo(
            originalBytes: entry.payloadOriginalBytes,
            storedBytes: entry.payloadStoredBytes,
            codec: try PayloadCodec.resolve(
                codecField: entry.payloadCodec,
                legacyCompressed: entry.payloadCompressed
            )
        )
        let payload = try unpackEntryPayload(decodedSymbols, info: info, suite: suite)
        return (safePath, payload)
    }

    // ---- IO helpers (folder <-> container) ----

    /// Walk a folder and build a container. Symlinks are skipped for safety.
    /// Encodes one file at a time (parallel when multiple cores are available).
    static func createContainer(
        fromDirectory directory: URL,
        baseConfiguration: EnigmaConfiguration,
        onProgress: ContainerProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws -> Data {
        try OperationCancel.check(cancellation)
        let base = try baseConfiguration.validated()
        let root = directory.standardizedFileURL
        let (candidates, skippedPaths) = try FolderContainerScan.collect(from: root)
        if skippedPaths > 0 {
            throw EnigmaFileCodecError.unsupportedPathsSkipped(skippedPaths)
        }
        guard !candidates.isEmpty else {
            throw EnigmaFileCodecError.emptyContainer
        }
        try EnigmaValidation.validateContainerEntryCount(candidates.count)

        var seenPaths = Set<String>()
        for candidate in candidates {
            guard seenPaths.insert(candidate.safeRelativePath).inserted else {
                throw EnigmaFileCodecError.invalidFormat
            }
        }

        let entries = try ParallelContainerEncode.map(
            candidates: candidates, onProgress: onProgress, cancellation: cancellation
        ) { candidate, _ in
            let data = try Data(contentsOf: candidate.fileURL)
            return try encodeEntry(path: candidate.safeRelativePath, data: data, base: base)
        }

        var encryptedLabel: String?
        var labelConfiguration: EnigmaConfiguration?
        let encoded = try encodeLabel(root.lastPathComponent, base: base)
        encryptedLabel = encoded.encrypted
        labelConfiguration = encoded.configuration

        let container = EnigmaVaultContainer(
            version: resolvedContainerVersion(for: base),
            createdAt: Date(),
            encryptedLabel: encryptedLabel,
            labelConfiguration: labelConfiguration,
            entryCount: entries.count,
            entries: entries
        )
        return try serialize(container)
    }

    /// Decrypt a container and write its files under `directory`, rebuilding the tree.
    /// Returns the relative paths written. Refuses any entry that would escape `directory`.
    @discardableResult
    static func extractContainer(
        _ data: Data,
        toDirectory directory: URL,
        onProgress: ContainerProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws -> [String] {
        let container = try decode(data)
        let fm = FileManager.default
        let root = directory.standardizedFileURL
        try fm.createDirectory(at: root, withIntermediateDirectories: true)

        var written: [String] = []
        var failed: [(path: String, error: Error)] = []
        var seenPaths = Set<String>()
        let total = container.entries.count
        for (index, entry) in container.entries.enumerated() {
            try OperationCancel.check(cancellation)
            let relPath: String
            let bytes: Data
            do {
                (relPath, bytes) = try decodeEntry(entry)
            } catch {
                failed.append(("entry #\(index + 1)", error))
                onProgress?(index + 1, total, "entry #\(index + 1)")
                continue
            }
            guard seenPaths.insert(relPath).inserted else {
                failed.append((relPath, EnigmaFileCodecError.invalidFormat))
                onProgress?(index + 1, total, relPath)
                continue
            }
            let target = root.appendingPathComponent(relPath)

            guard EnigmaValidation.isExtractPathContained(target, within: root) else {
                failed.append((relPath, EnigmaFileCodecError.invalidFormat))
                onProgress?(index + 1, total, relPath)
                continue
            }

            if fm.fileExists(atPath: target.path) {
                failed.append((relPath, EnigmaFileCodecError.fileAlreadyExists(relPath)))
                onProgress?(index + 1, total, relPath)
                continue
            }

            do {
                try fm.createDirectory(at: target.deletingLastPathComponent(), withIntermediateDirectories: true)
                try bytes.write(to: target, options: .atomic)
                written.append(relPath)
            } catch {
                failed.append((relPath, error))
            }
            onProgress?(index + 1, total, relPath)
        }
        return try EnigmaValidation.throwIfPartialExtraction(written: written, failed: failed)
    }

    /// Peek the header version so the app can route an opened `.enigma` to the
    /// right path: 1–3 → `EnigmaFileCodec.decrypt`, 4 → container extract.
    static func peekVersion(_ data: Data) throws -> Int {
        try splitHeader(data).version
    }

    // MARK: - Container validation

    private static func isAlpha36Container(_ version: Int) -> Bool {
        version == EnigmaVaultContainer.alpha36Version
    }

    private static func isAsciiContainer(_ version: Int) -> Bool {
        version == EnigmaVaultContainer.asciiVersion
    }

    private static func resolvedContainerVersion(for configuration: EnigmaConfiguration) -> Int {
        switch configuration.resolvedCipherSuite {
        case .ascii: return EnigmaVaultContainer.asciiVersion
        case .alpha36: return EnigmaVaultContainer.alpha36Version
        case .classic: return EnigmaVaultContainer.currentVersion
        }
    }

    private static func filteredField(_ value: String, suite: EnigmaCipherSuite) -> [Character] {
        switch suite {
        case .ascii:
            return value.filter { Ascii94Symbols.isValidSymbol($0) }
        case .alpha36:
            return value.filter { Alpha36Symbols.isValidSymbol($0) }
        case .classic:
            return value.filter(\.isLetter)
        }
    }

    private static func isValidSymbolField(_ value: String, suite: EnigmaCipherSuite) -> Bool {
        switch suite {
        case .ascii: return EnigmaValidation.isValidAscii94Field(value)
        case .alpha36: return EnigmaValidation.isValidAlpha36Field(value)
        case .classic: return EnigmaValidation.isValidLetterField(value)
        }
    }

    private static func encodePairBytes(_ data: Data, suite: EnigmaCipherSuite) -> String {
        switch suite {
        case .ascii: return Ascii94Codec.encodeBytes(data)
        case .alpha36: return Alpha36Codec.encodeBytes(data)
        case .classic: return encodeBytes(data)
        }
    }

    private static func decodePairBytes(_ symbols: String, suite: EnigmaCipherSuite) -> Data? {
        switch suite {
        case .ascii: return Ascii94Codec.decodeBytes(symbols)
        case .alpha36: return Alpha36Codec.decodeBytes(symbols)
        case .classic: return decodeLetters(symbols)
        }
    }

    private static func packEntryPayload(_ data: Data, suite: EnigmaCipherSuite) -> (String, EnigmaStreamCodec.StreamInfo) {
        switch suite {
        case .ascii: return EnigmaStreamCodec.packAscii94(data)
        case .alpha36: return EnigmaStreamCodec.packAlpha36(data)
        case .classic: return EnigmaStreamCodec.pack(data)
        }
    }

    private static func unpackEntryPayload(_ symbols: String, info: EnigmaStreamCodec.StreamInfo, suite: EnigmaCipherSuite) throws -> Data {
        switch suite {
        case .ascii: return try EnigmaStreamCodec.unpackAscii94(symbols, info: info)
        case .alpha36: return try EnigmaStreamCodec.unpackAlpha36(symbols, info: info)
        case .classic: return try EnigmaStreamCodec.unpack(symbols, info: info)
        }
    }

    private static func validateContainerContents(_ container: EnigmaVaultContainer) throws {
        let suite: EnigmaCipherSuite
        if isAsciiContainer(container.version) { suite = .ascii }
        else if isAlpha36Container(container.version) { suite = .alpha36 }
        else { suite = .classic }
        guard container.version == EnigmaVaultContainer.currentVersion
                || container.version == EnigmaVaultContainer.alpha36Version
                || container.version == EnigmaVaultContainer.asciiVersion,
              container.entryCount == container.entries.count else {
            throw EnigmaFileCodecError.invalidFormat
        }
        try EnigmaValidation.validateContainerEntryCount(container.entryCount)
        if let encryptedLabel = container.encryptedLabel {
            guard container.labelConfiguration != nil,
                  !filteredField(encryptedLabel, suite: suite).isEmpty,
                  isValidSymbolField(encryptedLabel, suite: suite) else {
                throw EnigmaFileCodecError.invalidFormat
            }
        } else if container.labelConfiguration != nil {
            throw EnigmaFileCodecError.invalidFormat
        }
        var decodedPaths = Set<String>()
        for entry in container.entries {
            guard !filteredField(entry.encryptedPath, suite: suite).isEmpty,
                  isValidSymbolField(entry.encryptedPath, suite: suite),
                  isValidSymbolField(entry.ciphertext, suite: suite) else {
                throw EnigmaFileCodecError.invalidFormat
            }
            if suite == .ascii, !entry.configuration.isAscii {
                throw EnigmaFileCodecError.invalidFormat
            }
            if suite == .alpha36, !entry.configuration.isAlpha36 {
                throw EnigmaFileCodecError.invalidFormat
            }
            try EnigmaValidation.validatePayloadMetadata(
                originalBytes: entry.payloadOriginalBytes,
                storedBytes: entry.payloadStoredBytes
            )
            let path = try decodePath(entry)
            guard let safePath = sanitizedRelativePath(path) else {
                throw EnigmaFileCodecError.invalidFormat
            }
            guard decodedPaths.insert(safePath).inserted else {
                throw EnigmaFileCodecError.invalidFormat
            }
        }
    }

    // MARK: - Label + entry encode / path decode

    private static func encodeLabel(
        _ folderName: String,
        base: EnigmaConfiguration
    ) throws -> (encrypted: String, configuration: EnigmaConfiguration) {
        var config = base
        config.positions = randomPositions(count: base.rotorNames.count, suite: base.resolvedCipherSuite)
        let validated = try config.validated()
        let sanitized = EnigmaValidation.sanitizedFilename(folderName)
        let machine = try CipherMachine(configuration: validated)
        let encoded = encodePairBytes(Data(sanitized.utf8), suite: validated.resolvedCipherSuite)
        let encrypted = machine.processMessage(encoded)
        return (encrypted, validated)
    }

    private static func decodeLabel(from container: EnigmaVaultContainer) throws -> String {
        guard let encryptedLabel = container.encryptedLabel,
              let labelConfiguration = container.labelConfiguration else {
            throw EnigmaFileCodecError.corruptFilename
        }
        let config = try labelConfiguration.validated()
        let suite = config.resolvedCipherSuite
        let compact = String(filteredField(encryptedLabel, suite: suite))
        guard !compact.isEmpty else { throw EnigmaFileCodecError.corruptFilename }
        let machine = try CipherMachine(configuration: config)
        let decoded = machine.processMessage(compact)
        guard let bytes = decodePairBytes(decoded, suite: suite),
              let name = String(data: bytes, encoding: .utf8) else {
            throw EnigmaFileCodecError.corruptFilename
        }
        return EnigmaValidation.sanitizedFilename(name)
    }

    private static func encodeEntry(path: String, data: Data, base: EnigmaConfiguration) throws -> EnigmaVaultEntry {
        guard let relPath = sanitizedRelativePath(path) else {
            throw EnigmaFileCodecError.corruptFilename
        }
        var config = base
        config.positions = randomPositions(count: base.rotorNames.count, suite: base.resolvedCipherSuite)
        let validated = try config.validated()

        let machine = try CipherMachine(configuration: validated)
        let encodedPath = encodePairBytes(Data(relPath.utf8), suite: validated.resolvedCipherSuite)
        let encryptedPath = machine.processMessage(encodedPath)
        machine.reset(to: validated)
        let (packed, info) = packEntryPayload(data, suite: validated.resolvedCipherSuite)
        let ciphertext = data.isEmpty ? "" : machine.processMessage(packed)

        return EnigmaVaultEntry(
            encryptedPath: encryptedPath,
            configuration: validated,
            ciphertext: ciphertext,
            payloadOriginalBytes: info.originalBytes,
            payloadStoredBytes: info.storedBytes,
            payloadCompressed: info.compressed,
            payloadCodec: info.codec.jsonField
        )
    }

    private static func decodePath(_ entry: EnigmaVaultEntry) throws -> String {
        let config = try entry.configuration.validated()
        let suite = config.resolvedCipherSuite
        let compact = String(filteredField(entry.encryptedPath, suite: suite))
        guard !compact.isEmpty else { throw EnigmaFileCodecError.corruptFilename }
        let machine = try CipherMachine(configuration: config)
        let decoded = machine.processMessage(compact)
        guard let bytes = decodePairBytes(decoded, suite: suite),
              let path = String(data: bytes, encoding: .utf8) else {
            throw EnigmaFileCodecError.corruptFilename
        }
        return path
    }

    // MARK: - Path safety

    private static let windowsReserved: Set<String> = [
        "CON", "PRN", "AUX", "NUL",
        "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    ]
    private static let forbidden = CharacterSet(charactersIn: "\\/:*?\"<>|")

    /// Normalize a raw path to a clean relative forward-slash path, or nil if it is
    /// empty or attempts traversal. Each segment is stripped of control/forbidden
    /// characters; any `..` segment rejects the whole path.
    static func sanitizedRelativePath(_ raw: String) -> String? {
        let parts = raw.split(whereSeparator: { $0 == "/" || $0 == "\\" })
        var clean: [String] = []
        for part in parts {
            let p = String(part)
            if p.isEmpty || p == "." { continue }
            if p == ".." { return nil }
            guard let seg = sanitizeSegment(p) else { return nil }
            clean.append(seg)
        }
        return clean.isEmpty ? nil : clean.joined(separator: "/")
    }

    private static func sanitizeSegment(_ segment: String) -> String? {
        var s = String(segment.unicodeScalars.filter { scalar in
            !CharacterSet.controlCharacters.contains(scalar) && !forbidden.contains(scalar)
        })
        while s.hasPrefix(".") { s.removeFirst() }
        while s.hasSuffix(".") || s.hasSuffix(" ") { s.removeLast() }
        if s.isEmpty || s == "." || s == ".." { return nil }
        // Guard Windows reserved device names per segment.
        let stem = (s as NSString).deletingPathExtension
        if windowsReserved.contains(stem.uppercased()) {
            let ext = (s as NSString).pathExtension
            s = ext.isEmpty ? "file-\(s)" : "file-\(stem).\(ext)"
        }
        return s
    }

    private static func relativePath(of url: URL, under root: URL) -> String {
        let rootComponents = root.standardizedFileURL.pathComponents
        let urlComponents = url.standardizedFileURL.pathComponents
        guard urlComponents.count > rootComponents.count,
              Array(urlComponents.prefix(rootComponents.count)) == rootComponents else {
            return url.lastPathComponent
        }
        return urlComponents.dropFirst(rootComponents.count).joined(separator: "/")
    }

    private static func randomPositions(count: Int, suite: EnigmaCipherSuite) -> String {
        switch suite {
        case .ascii:
            return String((0..<count).map { _ in Ascii94Symbols.indexToChar(Int.random(in: 0..<Ascii94Symbols.alphabetSize)) })
        case .alpha36:
            return String((0..<count).map { _ in Alpha36Symbols.indexToChar(Int.random(in: 0..<36)) })
        case .classic:
            return String((0..<count).map { _ in Character(UnicodeScalar(65 + UInt8(Int.random(in: 0..<26)))) })
        }
    }

    // MARK: - Header + serialization

    private static func serialize(_ container: EnigmaVaultContainer) throws -> Data {
        let json = try EnigmaArchiveJson.makeEncoder().encode(container)
        return EnigmaArchiveJson.wrap(version: container.version, json: json)
    }
    private static func splitHeader(_ data: Data) throws -> (version: Int, json: Data) {
        var bytes = data
        if bytes.starts(with: [0xEF, 0xBB, 0xBF]) { bytes = bytes.dropFirst(3) }
        guard let text = String(data: bytes, encoding: .utf8),
              let range = text.range(of: "\n") else {
            throw EnigmaFileCodecError.invalidFormat
        }
        let header = String(text[..<range.lowerBound])
        let parts = header.split(separator: " ", omittingEmptySubsequences: true)
        guard parts.count == 2,
              parts[0] == EnigmaVaultFile.magic,
              parts[1].hasPrefix("v"),
              let version = Int(parts[1].dropFirst()) else {
            throw EnigmaFileCodecError.invalidFormat
        }
        let jsonString = String(text[range.upperBound...])
        guard let json = jsonString.data(using: .utf8) else {
            throw EnigmaFileCodecError.invalidFormat
        }
        return (version, json)
    }

    // MARK: - Pair codec for paths (2 letters/byte, same scheme as v3 filenames)

    private static func encodeBytes(_ data: Data) -> String {
        var letters = ""
        letters.reserveCapacity(data.count * 2)
        for byte in data {
            let value = Int(byte)
            letters.append(indexToChar(value / 26))
            letters.append(indexToChar(value % 26))
        }
        return letters
    }

    private static func decodeLetters(_ letters: String) -> Data? {
        let filtered = letters.filter(\.isLetter)
        guard filtered.count % 2 == 0 else { return nil }
        var output = Data()
        output.reserveCapacity(filtered.count / 2)
        var iterator = filtered.makeIterator()
        while let a = iterator.next(), let b = iterator.next() {
            guard let high = charToIndex(a), let low = charToIndex(b) else { return nil }
            let value = high * 26 + low
            guard value <= 255 else { return nil }
            output.append(UInt8(value))
        }
        return output
    }
    private static func indexToChar(_ index: Int) -> Character {
        Character(UnicodeScalar(65 + UInt8(index % 26)))
    }

    private static func charToIndex(_ character: Character) -> Int? {
        guard let scalar = character.uppercased().unicodeScalars.first,
              scalar.value >= 65, scalar.value <= 90 else { return nil }
        return Int(scalar.value) - 65
    }
}
