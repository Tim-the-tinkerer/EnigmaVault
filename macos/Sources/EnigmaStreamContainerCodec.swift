import Foundation

// MARK: - v7 hybrid streaming container

struct EnigmaStreamEntry: Codable {
    var encryptedPath: String
    var configuration: EnigmaConfiguration
    var payloadOriginalBytes: Int
    var payloadStoredBytes: Int
    var payloadCompressed: Bool
    var payloadCodec: String?
    var payloadOffset: Int
    var payloadLength: Int
}

struct EnigmaStreamContainer: Codable {
    var version: Int
    var createdAt: Date
    var encryptedLabel: String?
    var labelConfiguration: EnigmaConfiguration?
    var entryCount: Int
    var entries: [EnigmaStreamEntry]

    static let currentVersion = 7
    static let alpha36Version = 12
}

enum EnigmaStreamContainerCodec {
    static func suggestedContainerFilename(encryptedLabel: String) -> String {
        EnigmaContainerCodec.suggestedContainerFilename(encryptedLabel: encryptedLabel)
    }

    /// Suggested on-disk name for a keyless v7 single-file archive before streaming encode.
    static func suggestedArchiveFilename(
        originalFilename: String,
        configuration: EnigmaConfiguration
    ) throws -> String {
        let base = try configuration.validated()
        let sanitized = EnigmaValidation.sanitizedFilename(originalFilename)
        var config = base
        config.positions = randomPositions(count: base.rotorNames.count, alpha36: base.isAlpha36)
        let validated = try config.validated()
        let machine = try CipherMachine(configuration: validated)
        let encoded = validated.isAlpha36
            ? Alpha36Codec.encodeBytes(Data(sanitized.utf8))
            : encodeBytes(Data(sanitized.utf8))
        let encryptedPath = machine.processMessage(encoded)
        if validated.isAlpha36 {
            return EnigmaFileCodec.suggestedArchiveFilename(encryptedSymbols: encryptedPath)
        }
        return EnigmaFileCodec.suggestedArchiveFilename(encryptedLetters: encryptedPath)
    }

    static func peekVersion(at url: URL) throws -> Int {
        try EnigmaHybridArchive.peekVersion(at: url)
    }

    static func decodeMetadata(at url: URL) throws -> EnigmaStreamContainer {
        let fileSize = try EnigmaHybridArchive.archiveFileSize(at: url)
        try EnigmaValidation.validateStreamArchiveFileSize(fileSize)
        let layout = try EnigmaHybridArchive.parseLayout(at: url)
        guard layout.version == EnigmaStreamContainer.currentVersion
                || layout.version == EnigmaStreamContainer.alpha36Version else {
            throw EnigmaFileCodecError.unsupportedVersion(layout.version)
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let container = try decoder.decode(EnigmaStreamContainer.self, from: layout.json)
        let binaryBytes = fileSize > layout.binaryOffset ? fileSize - layout.binaryOffset : 0
        try validateContainerContents(container, binarySectionBytes: binaryBytes)
        return container
    }

    static func listEncryptedPaths(at url: URL) throws -> [String] {
        try decodeMetadata(at: url).entries.map(\.encryptedPath)
    }
    static func listPaths(at url: URL) throws -> [String] {
        let container = try decodeMetadata(at: url)
        return try container.entries.map { try decodePath($0) }
    }

    static func decodeFolderName(at url: URL) throws -> String {
        try decodeLabel(from: try decodeMetadata(at: url))
    }

    static func decodeEntry(_ entry: EnigmaStreamEntry, archiveURL: URL, binaryBase: UInt64) throws -> (path: String, data: Data) {
        let config = try entry.configuration.validated()
        let rawPath = try decodePath(entry)
        guard let safePath = EnigmaContainerCodec.sanitizedRelativePath(rawPath) else {
            throw EnigmaFileCodecError.corruptFilename
        }

        if entry.payloadOriginalBytes == 0 && entry.payloadLength == 0 {
            return (safePath, Data())
        }
        let ciphertextData = try EnigmaHybridArchive.readBinarySlice(
            at: archiveURL, baseOffset: binaryBase, offset: entry.payloadOffset, length: entry.payloadLength)
        guard let ciphertext = String(data: ciphertextData, encoding: .utf8) else {
            throw EnigmaFileCodecError.corruptPayload
        }

        let alpha36 = config.isAlpha36
        let compact = alpha36
            ? ciphertext.filter { Alpha36Symbols.isValidSymbol($0) }
            : ciphertext.filter(\.isLetter)
        let machine = try CipherMachine(configuration: config)
        let decodedSymbols = machine.processMessage(String(compact))
        let info = EnigmaStreamCodec.StreamInfo(
            originalBytes: entry.payloadOriginalBytes,
            storedBytes: entry.payloadStoredBytes,
            codec: try PayloadCodec.resolve(codecField: entry.payloadCodec, legacyCompressed: entry.payloadCompressed)
        )
        let payload = try alpha36
            ? EnigmaStreamCodec.unpackAlpha36(decodedSymbols, info: info)
            : EnigmaStreamCodec.unpack(decodedSymbols, info: info)
        return (safePath, payload)
    }

    static func createContainer(
        fromDirectory directory: URL,
        baseConfiguration: EnigmaConfiguration,
        to destination: URL,
        onProgress: ContainerProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws {
        try OperationCancel.check(cancellation)
        let base = try baseConfiguration.validated()
        let root = directory.standardizedFileURL
        let (candidates, skippedPaths) = try FolderContainerScan.collect(from: root)
        if skippedPaths > 0 { throw EnigmaFileCodecError.unsupportedPathsSkipped(skippedPaths) }
        guard !candidates.isEmpty else { throw EnigmaFileCodecError.emptyContainer }
        try EnigmaValidation.validateContainerEntryCount(candidates.count)

        var seenPaths = Set<String>()
        for candidate in candidates {
            guard seenPaths.insert(candidate.safeRelativePath).inserted else {
                throw EnigmaFileCodecError.invalidFormat
            }
        }

        let writer = try EnigmaHybridArchive.Writer(destination: destination)
        var entries: [EnigmaStreamEntry] = []
        entries.reserveCapacity(candidates.count)

        let encodedEntries = try ParallelContainerEncode.map(
            candidates: candidates, onProgress: onProgress, cancellation: cancellation
        ) { candidate, _ in
            try encodeEntryFromFile(path: candidate.safeRelativePath, fileURL: candidate.fileURL, base: base)
        }

        for encoded in encodedEntries {
            let placement: (offset: Int, length: Int)
            if let fileURL = encoded.binaryFileURL {
                placement = try writer.appendBinary(fromFile: fileURL)
                try? FileManager.default.removeItem(at: fileURL)
            } else {
                placement = try writer.appendBinary(encoded.binary ?? Data())
            }
            entries.append(EnigmaStreamEntry(
                encryptedPath: encoded.entry.encryptedPath,
                configuration: encoded.entry.configuration,
                payloadOriginalBytes: encoded.entry.payloadOriginalBytes,
                payloadStoredBytes: encoded.entry.payloadStoredBytes,
                payloadCompressed: encoded.entry.payloadCompressed,
                payloadCodec: encoded.entry.payloadCodec,
                payloadOffset: placement.offset,
                payloadLength: placement.length
            ))
        }

        let encodedLabel = try encodeLabel(root.lastPathComponent, base: base)
        let streamVersion = resolvedStreamVersion(for: base)
        let container = EnigmaStreamContainer(
            version: streamVersion,
            createdAt: Date(),
            encryptedLabel: encodedLabel.encrypted,
            labelConfiguration: encodedLabel.configuration,
            entryCount: entries.count,
            entries: entries
        )
        let json = try EnigmaArchiveJson.makeEncoder().encode(container)
        try writer.finish(version: streamVersion, json: json)
    }

    /// Single large file as a one-entry v7 container (encrypted filename in `encryptedPath`).
    static func encryptSingleFile(
        fromFile inputURL: URL,
        originalFilename: String,
        configuration: EnigmaConfiguration,
        to destination: URL,
        onProgress: ByteProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws -> EnigmaEncryptResult {
        try OperationCancel.check(cancellation)
        let byteCount = try fileByteCount(at: inputURL)
        try EnigmaValidation.validateStreamPayloadMetadata(originalBytes: byteCount, storedBytes: byteCount)
        let base = try configuration.validated()
        let sanitized = EnigmaValidation.sanitizedFilename(originalFilename)

        let writer = try EnigmaHybridArchive.Writer(destination: destination)
        let encoded = try encodeFilenameEntry(
            filename: sanitized, fileURL: inputURL, base: base, byteCount: byteCount,
            writer: writer, onProgress: onProgress, cancellation: cancellation)
        let entry = EnigmaStreamEntry(
            encryptedPath: encoded.encryptedPath,
            configuration: encoded.configuration,
            payloadOriginalBytes: encoded.payloadOriginalBytes,
            payloadStoredBytes: encoded.payloadStoredBytes,
            payloadCompressed: encoded.payloadCompressed,
            payloadCodec: encoded.payloadCodec,
            payloadOffset: encoded.payloadOffset,
            payloadLength: encoded.payloadLength
        )
        let streamVersion = resolvedStreamVersion(for: base)
        let container = EnigmaStreamContainer(
            version: streamVersion,
            createdAt: Date(),
            encryptedLabel: nil,
            labelConfiguration: nil,
            entryCount: 1,
            entries: [entry]
        )
        let json = try EnigmaArchiveJson.makeEncoder().encode(container)
        try writer.finish(version: streamVersion, json: json)

        let diskName: String
        if base.isAlpha36 {
            diskName = EnigmaFileCodec.suggestedArchiveFilename(
                encryptedSymbols: encoded.encryptedPath.filter { Alpha36Symbols.isValidSymbol($0) })
        } else {
            diskName = EnigmaFileCodec.suggestedArchiveFilename(
                encryptedLetters: encoded.encryptedPath.filter(\.isLetter))
        }
        return EnigmaEncryptResult(data: Data(), encryptedDiskFilename: diskName.replacingOccurrences(of: ".enigma", with: ""))
    }

    @discardableResult
    static func extractContainer(
        at archiveURL: URL,
        toDirectory directory: URL,
        onProgress: ContainerProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws -> [String] {
        let layout = try EnigmaHybridArchive.parseLayout(at: archiveURL)
        guard layout.version == EnigmaStreamContainer.currentVersion
                || layout.version == EnigmaStreamContainer.alpha36Version else {
            throw EnigmaFileCodecError.unsupportedVersion(layout.version)
        }
        let container = try decodeMetadata(at: archiveURL)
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
            do {
                relPath = try decodePath(entry)
            } catch {
                failed.append(("entry #\(index + 1)", error))
                onProgress?(index + 1, total, "entry #\(index + 1)")
                continue
            }
            guard let safePath = EnigmaContainerCodec.sanitizedRelativePath(relPath) else {
                failed.append((relPath, EnigmaFileCodecError.corruptFilename))
                onProgress?(index + 1, total, relPath)
                continue
            }
            guard seenPaths.insert(safePath).inserted else {
                failed.append((safePath, EnigmaFileCodecError.invalidFormat))
                onProgress?(index + 1, total, safePath)
                continue
            }
            let target = root.appendingPathComponent(safePath)
            guard EnigmaValidation.isExtractPathContained(target, within: root) else {
                failed.append((safePath, EnigmaFileCodecError.invalidFormat))
                onProgress?(index + 1, total, safePath)
                continue
            }
            if fm.fileExists(atPath: target.path) {
                failed.append((safePath, EnigmaFileCodecError.fileAlreadyExists(safePath)))
                onProgress?(index + 1, total, safePath)
                continue
            }
            do {
                try fm.createDirectory(at: target.deletingLastPathComponent(), withIntermediateDirectories: true)
                _ = try decodeEntryToFile(
                    entry, archiveURL: archiveURL, binaryBase: layout.binaryOffset,
                    destination: target, cancellation: cancellation)
                written.append(safePath)
            } catch {
                failed.append((safePath, error))
            }
            onProgress?(index + 1, total, safePath)
        }
        return try EnigmaValidation.throwIfPartialExtraction(written: written, failed: failed)
    }

    static func decryptSingleFilePreview(at archiveURL: URL) throws -> (filename: String, configuration: EnigmaConfiguration) {
        let container = try decodeMetadata(at: archiveURL)
        guard container.entryCount == 1, let entry = container.entries.first else {
            throw EnigmaFileCodecError.invalidFormat
        }
        let filename = try decodePath(entry)
        let config = try entry.configuration.validated()
        return (EnigmaValidation.sanitizedFilename(filename), config)
    }

    static func decryptSingleFilePayload(
        at archiveURL: URL,
        to destination: URL,
        onProgress: ByteProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws -> Int {
        let layout = try EnigmaHybridArchive.parseLayout(at: archiveURL)
        let container = try decodeMetadata(at: archiveURL)
        guard container.entryCount == 1, let entry = container.entries.first else {
            throw EnigmaFileCodecError.invalidFormat
        }
        return try decodeEntryToFile(
            entry, archiveURL: archiveURL, binaryBase: layout.binaryOffset,
            destination: destination, onProgress: onProgress, cancellation: cancellation)
    }

    // MARK: - Private helpers

    private struct EncodedEntryPayload {
        let encryptedPath: String
        let configuration: EnigmaConfiguration
        let payloadOriginalBytes: Int
        let payloadStoredBytes: Int
        let payloadCompressed: Bool
        let payloadCodec: String?
        let binary: Data?
        let payloadOffset: Int
        let payloadLength: Int
    }

    private struct EncodedPathEntry {
        let entry: EnigmaStreamEntry
        let binary: Data?
        let binaryFileURL: URL?
    }

    private static func encodeEntryFromFile(
        path: String,
        fileURL: URL,
        base: EnigmaConfiguration
    ) throws -> EncodedPathEntry {
        guard let relPath = EnigmaContainerCodec.sanitizedRelativePath(path) else {
            throw EnigmaFileCodecError.corruptFilename
        }
        var config = base
        config.positions = randomPositions(count: base.rotorNames.count, alpha36: base.isAlpha36)
        let validated = try config.validated()

        let machine = try CipherMachine(configuration: validated)
        let encodedPath = validated.isAlpha36
            ? Alpha36Codec.encodeBytes(Data(relPath.utf8))
            : encodeBytes(Data(relPath.utf8))
        let encryptedPath = machine.processMessage(encodedPath)
        machine.reset(to: validated)

        let byteCount = try fileByteCount(at: fileURL)
        try EnigmaValidation.validateStreamPayloadMetadata(originalBytes: byteCount, storedBytes: byteCount)
        if EnigmaStreamCodec.shouldStreamLetterPipeline(byteCount: byteCount)
            || EnigmaStreamCodec.shouldPackInChunks(byteCount: byteCount) {
            let (info, cipherURL) = try streamCipherToFile(
                fileURL: fileURL, machine: machine, alpha36: validated.isAlpha36)
            let placeholder = EnigmaStreamEntry(
                encryptedPath: encryptedPath,
                configuration: validated,
                payloadOriginalBytes: info.originalBytes,
                payloadStoredBytes: info.storedBytes,
                payloadCompressed: info.compressed,
                payloadCodec: info.codec.jsonField,
                payloadOffset: 0,
                payloadLength: 0
            )
            return EncodedPathEntry(entry: placeholder, binary: nil, binaryFileURL: cipherURL)
        }

        let (packed, info) = validated.isAlpha36
            ? try EnigmaStreamCodec.packAlpha36File(at: fileURL)
            : try EnigmaStreamCodec.packFile(at: fileURL)
        let ciphertext = byteCount == 0 ? "" : machine.processMessageInChunks(packed)
        let binary = Data(ciphertext.utf8)
        let placeholder = EnigmaStreamEntry(
            encryptedPath: encryptedPath,
            configuration: validated,
            payloadOriginalBytes: info.originalBytes,
            payloadStoredBytes: info.storedBytes,
            payloadCompressed: info.compressed,
            payloadCodec: info.codec.jsonField,
            payloadOffset: 0,
            payloadLength: binary.count
        )
        return EncodedPathEntry(entry: placeholder, binary: binary, binaryFileURL: nil)
    }

    private static func encodeFilenameEntry(
        filename: String,
        fileURL: URL,
        base: EnigmaConfiguration,
        byteCount: Int,
        writer: EnigmaHybridArchive.Writer? = nil,
        onProgress: ByteProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws -> EncodedEntryPayload {
        var config = base
        config.positions = randomPositions(count: base.rotorNames.count, alpha36: base.isAlpha36)
        let validated = try config.validated()
        let machine = try CipherMachine(configuration: validated)
        let encodedPath = validated.isAlpha36
            ? Alpha36Codec.encodeBytes(Data(filename.utf8))
            : encodeBytes(Data(filename.utf8))
        let encryptedPath = machine.processMessage(encodedPath)
        machine.reset(to: validated)

        if EnigmaStreamCodec.shouldStreamLetterPipeline(byteCount: byteCount), let writer {
            let (info, placement) = try streamEncodePayload(
                fileURL: fileURL, machine: machine, alpha36: validated.isAlpha36, writer: writer,
                onProgress: onProgress, cancellation: cancellation)
            return EncodedEntryPayload(
                encryptedPath: encryptedPath,
                configuration: validated,
                payloadOriginalBytes: info.originalBytes,
                payloadStoredBytes: info.storedBytes,
                payloadCompressed: info.compressed,
                payloadCodec: info.codec.jsonField,
                binary: nil,
                payloadOffset: placement.offset,
                payloadLength: placement.length
            )
        }

        let (packed, info) = validated.isAlpha36
            ? try EnigmaStreamCodec.packAlpha36File(at: fileURL)
            : try EnigmaStreamCodec.packFile(at: fileURL)
        let ciphertext = byteCount == 0 ? "" : machine.processMessageInChunks(packed)
        let binary = Data(ciphertext.utf8)
        var payloadOffset = 0
        var payloadLength = binary.count
        if let writer {
            let placement = try writer.appendBinary(binary)
            payloadOffset = placement.offset
            payloadLength = placement.length
        }
        return EncodedEntryPayload(
            encryptedPath: encryptedPath,
            configuration: validated,
            payloadOriginalBytes: info.originalBytes,
            payloadStoredBytes: info.storedBytes,
            payloadCompressed: info.compressed,
            payloadCodec: info.codec.jsonField,
            binary: writer == nil ? binary : nil,
            payloadOffset: payloadOffset,
            payloadLength: payloadLength
        )
    }

    private static func streamEncodePayload(
        fileURL: URL,
        machine: CipherMachine,
        alpha36: Bool,
        writer: EnigmaHybridArchive.Writer,
        onProgress: ByteProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws -> (info: EnigmaStreamCodec.StreamInfo, placement: (offset: Int, length: Int)) {
        let (info, cipherURL) = try streamCipherToFile(
            fileURL: fileURL, machine: machine, alpha36: alpha36,
            onProgress: onProgress, cancellation: cancellation)
        defer { try? FileManager.default.removeItem(at: cipherURL) }
        let placement = try writer.appendBinary(fromFile: cipherURL)
        return (info, placement)
    }

    private static func streamCipherToFile(
        fileURL: URL,
        machine: CipherMachine,
        alpha36: Bool,
        onProgress: ByteProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws -> (info: EnigmaStreamCodec.StreamInfo, cipherURL: URL) {
        let fm = FileManager.default
        let symbolsURL = fm.temporaryDirectory.appendingPathComponent("ev-symbols-\(UUID().uuidString)")
        let cipherURL = fm.temporaryDirectory.appendingPathComponent("ev-cipher-\(UUID().uuidString)")
        defer { try? fm.removeItem(at: symbolsURL) }

        let storedBytes = try fileByteCount(at: fileURL)
        let totalWork = Int64(max(storedBytes, 1) * 2)
        let tracker = ByteProgressTracker()
        let info: EnigmaStreamCodec.StreamInfo
        if alpha36 {
            info = try EnigmaStreamCodec.packAlpha36FileToSymbolFile(
                at: fileURL, symbolsURL: symbolsURL,
                onProgress: { done, total in
                    let mapped = total > 0 ? (done * Int64(storedBytes)) / total : 0
                    ByteProgress.report(mapped, total: totalWork, handler: onProgress, tracker: tracker)
                },
                cancellation: cancellation)
        } else {
            info = try EnigmaStreamCodec.packFileToLetterFile(
                at: fileURL, lettersURL: symbolsURL,
                onProgress: { done, total in
                    let mapped = total > 0 ? (done * Int64(storedBytes)) / total : 0
                    ByteProgress.report(mapped, total: totalWork, handler: onProgress, tracker: tracker)
                },
                cancellation: cancellation)
        }
        fm.createFile(atPath: cipherURL.path, contents: nil)
        let cipherHandle = try FileHandle(forWritingTo: cipherURL)
        if info.originalBytes > 0 {
            try machine.processMessageFromSymbolFile(
                at: symbolsURL, to: cipherHandle,
                onProgress: { done, total in
                    let mapped = Int64(storedBytes) + (total > 0 ? (done * Int64(storedBytes)) / total : 0)
                    ByteProgress.report(mapped, total: totalWork, handler: onProgress, tracker: tracker)
                },
                cancellation: cancellation)
        }
        try cipherHandle.close()
        ByteProgress.report(totalWork, total: totalWork, handler: onProgress, tracker: tracker)
        return (info, cipherURL)
    }

    private static func decodeEntryToFile(
        _ entry: EnigmaStreamEntry,
        archiveURL: URL,
        binaryBase: UInt64,
        destination: URL,
        onProgress: ByteProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws -> Int {
        try OperationCancel.check(cancellation)
        if entry.payloadOriginalBytes == 0 && entry.payloadLength == 0 {
            let parent = destination.deletingLastPathComponent()
            try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
            if FileManager.default.fileExists(atPath: destination.path) {
                try FileManager.default.removeItem(at: destination)
            }
            FileManager.default.createFile(atPath: destination.path, contents: Data())
            onProgress?(1, 1)
            return 0
        }

        if EnigmaStreamCodec.shouldStreamLetterPipeline(byteCount: entry.payloadOriginalBytes) {
            let fm = FileManager.default
            let cipherURL = fm.temporaryDirectory.appendingPathComponent("ev-cipher-\(UUID().uuidString)")
            let lettersURL = fm.temporaryDirectory.appendingPathComponent("ev-letters-\(UUID().uuidString)")
            defer {
                try? fm.removeItem(at: cipherURL)
                try? fm.removeItem(at: lettersURL)
            }

            let cipherLen = Int64(max(entry.payloadLength, 1))
            let storedBytes = Int64(max(entry.payloadStoredBytes, 1))
            let totalWork = cipherLen + storedBytes
            let tracker = ByteProgressTracker()

            try EnigmaHybridArchive.copyBinarySliceToFile(
                at: archiveURL, baseOffset: binaryBase,
                offset: entry.payloadOffset, length: entry.payloadLength,
                to: cipherURL,
                onProgress: { done, total in
                    let mapped = total > 0 ? (done * cipherLen) / total : 0
                    ByteProgress.report(mapped, total: totalWork, handler: onProgress, tracker: tracker)
                },
                cancellation: cancellation)

            fm.createFile(atPath: lettersURL.path, contents: nil)
            let symbolsHandle = try FileHandle(forWritingTo: lettersURL)
            defer { try? symbolsHandle.close() }
            let config = try entry.configuration.validated()
            let alpha36 = config.isAlpha36
            let machine = try CipherMachine(configuration: config)
            try machine.processMessageFromSymbolFile(
                at: cipherURL, to: symbolsHandle,
                onProgress: { done, total in
                    let mapped = cipherLen + (total > 0 ? (done * storedBytes) / total : 0)
                    ByteProgress.report(mapped, total: totalWork, handler: onProgress, tracker: tracker)
                },
                cancellation: cancellation)

            let info = EnigmaStreamCodec.StreamInfo(
                originalBytes: entry.payloadOriginalBytes,
                storedBytes: entry.payloadStoredBytes,
                codec: try PayloadCodec.resolve(
                    codecField: entry.payloadCodec, legacyCompressed: entry.payloadCompressed)
            )
            if alpha36 {
                try EnigmaStreamCodec.unpackFromSymbolFile(
                    at: lettersURL, info: info, destination: destination,
                    onProgress: { done, total in
                        let mapped = cipherLen + (total > 0 ? (done * storedBytes) / total : 0)
                        ByteProgress.report(mapped, total: totalWork, handler: onProgress, tracker: tracker)
                    },
                    cancellation: cancellation)
            } else {
                try EnigmaStreamCodec.unpackFromLetterFile(
                    at: lettersURL, info: info, destination: destination,
                    onProgress: { done, total in
                        let mapped = cipherLen + (total > 0 ? (done * storedBytes) / total : 0)
                        ByteProgress.report(mapped, total: totalWork, handler: onProgress, tracker: tracker)
                    },
                    cancellation: cancellation)
            }
            ByteProgress.report(totalWork, total: totalWork, handler: onProgress, tracker: tracker)
            return entry.payloadOriginalBytes
        }

        let (_, bytes) = try decodeEntry(entry, archiveURL: archiveURL, binaryBase: binaryBase)
        try bytes.write(to: destination, options: .atomic)
        let count = bytes.count
        onProgress?(Int64(count), Int64(max(count, 1)))
        return count
    }

    private static func isAlpha36StreamContainer(_ version: Int) -> Bool {
        version >= EnigmaStreamContainer.alpha36Version
    }

    private static func resolvedStreamVersion(for configuration: EnigmaConfiguration) -> Int {
        configuration.isAlpha36 ? EnigmaStreamContainer.alpha36Version : EnigmaStreamContainer.currentVersion
    }

    private static func filteredField(_ value: String, alpha36: Bool) -> [Character] {
        if alpha36 {
            return value.filter { Alpha36Symbols.isValidSymbol($0) }
        }
        return value.filter(\.isLetter)
    }

    private static func isValidSymbolField(_ value: String, alpha36: Bool) -> Bool {
        alpha36 ? EnigmaValidation.isValidAlpha36Field(value) : EnigmaValidation.isValidLetterField(value)
    }

    private static func validateContainerContents(
        _ container: EnigmaStreamContainer,
        binarySectionBytes: UInt64
    ) throws {
        let alpha36 = isAlpha36StreamContainer(container.version)
        guard container.version == EnigmaStreamContainer.currentVersion
                || container.version == EnigmaStreamContainer.alpha36Version,
              container.entryCount == container.entries.count else {
            throw EnigmaFileCodecError.invalidFormat
        }
        try EnigmaValidation.validateContainerEntryCount(container.entryCount)
        if let encryptedLabel = container.encryptedLabel {
            guard container.labelConfiguration != nil,
                  !filteredField(encryptedLabel, alpha36: alpha36).isEmpty,
                  isValidSymbolField(encryptedLabel, alpha36: alpha36) else {
                throw EnigmaFileCodecError.invalidFormat
            }
        } else if container.labelConfiguration != nil {
            throw EnigmaFileCodecError.invalidFormat
        }

        var decodedPaths = Set<String>()
        for entry in container.entries {
            guard !filteredField(entry.encryptedPath, alpha36: alpha36).isEmpty,
                  isValidSymbolField(entry.encryptedPath, alpha36: alpha36),
                  entry.payloadOffset >= 0, entry.payloadLength >= 0 else {
                throw EnigmaFileCodecError.invalidFormat
            }
            if alpha36, !entry.configuration.isAlpha36 {
                throw EnigmaFileCodecError.invalidFormat
            }
            try EnigmaValidation.validateStreamPayloadMetadata(
                originalBytes: entry.payloadOriginalBytes,
                storedBytes: entry.payloadStoredBytes
            )
            let path = try decodePath(entry)
            guard let safePath = EnigmaContainerCodec.sanitizedRelativePath(path) else {
                throw EnigmaFileCodecError.invalidFormat
            }
            guard decodedPaths.insert(safePath).inserted else {
                throw EnigmaFileCodecError.invalidFormat
            }
        }
        try EnigmaValidation.validateHybridBinaryPlacements(
            entries: container.entries.map { ($0.payloadOffset, $0.payloadLength) },
            binarySectionBytes: binarySectionBytes)
    }

    private static func encodeLabel(
        _ folderName: String,
        base: EnigmaConfiguration
    ) throws -> (encrypted: String, configuration: EnigmaConfiguration) {
        var config = base
        config.positions = randomPositions(count: base.rotorNames.count, alpha36: base.isAlpha36)
        let validated = try config.validated()
        let sanitized = EnigmaValidation.sanitizedFilename(folderName)
        let machine = try CipherMachine(configuration: validated)
        let encoded = validated.isAlpha36
            ? Alpha36Codec.encodeBytes(Data(sanitized.utf8))
            : encodeBytes(Data(sanitized.utf8))
        let encrypted = machine.processMessage(encoded)
        return (encrypted, validated)
    }

    private static func decodeLabel(from container: EnigmaStreamContainer) throws -> String {
        guard let encryptedLabel = container.encryptedLabel,
              let labelConfiguration = container.labelConfiguration else {
            throw EnigmaFileCodecError.corruptFilename
        }
        let config = try labelConfiguration.validated()
        let alpha36 = config.isAlpha36
        let compact = String(filteredField(encryptedLabel, alpha36: alpha36))
        guard !compact.isEmpty else { throw EnigmaFileCodecError.corruptFilename }
        let machine = try CipherMachine(configuration: config)
        let decoded = machine.processMessage(compact)
        guard let bytes = alpha36 ? Alpha36Codec.decodeBytes(decoded) : decodeLetters(decoded),
              let name = String(data: bytes, encoding: .utf8) else {
            throw EnigmaFileCodecError.corruptFilename
        }
        return EnigmaValidation.sanitizedFilename(name)
    }

    private static func decodePath(_ entry: EnigmaStreamEntry) throws -> String {
        let config = try entry.configuration.validated()
        let alpha36 = config.isAlpha36
        let compact = String(filteredField(entry.encryptedPath, alpha36: alpha36))
        guard !compact.isEmpty else { throw EnigmaFileCodecError.corruptFilename }
        let machine = try CipherMachine(configuration: config)
        let decoded = machine.processMessage(compact)
        guard let bytes = alpha36 ? Alpha36Codec.decodeBytes(decoded) : decodeLetters(decoded),
              let path = String(data: bytes, encoding: .utf8) else {
            throw EnigmaFileCodecError.corruptFilename
        }
        return path
    }

    private static func fileByteCount(at url: URL) throws -> Int {
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        guard let size = attrs[.size] as? NSNumber else {
            throw EnigmaFileCodecError.unreadableFile(url.lastPathComponent)
        }
        return size.intValue
    }
    private static func randomPositions(count: Int, alpha36: Bool) -> String {
        if alpha36 {
            return String((0..<count).map { _ in Alpha36Symbols.indexToChar(Int.random(in: 0..<36)) })
        }
        return String((0..<count).map { _ in Character(UnicodeScalar(65 + UInt8(Int.random(in: 0..<26)))) })
    }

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
