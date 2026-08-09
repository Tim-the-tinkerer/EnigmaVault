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
    static let asciiVersion = 18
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
        config.positions = randomPositions(count: base.rotorNames.count, suite: base.resolvedCipherSuite)
        let validated = try config.validated()
        let machine = try CipherMachine(configuration: validated)
        let encoded = encodePairBytes(Data(sanitized.utf8), suite: validated.resolvedCipherSuite)
        let encryptedPath = machine.processMessage(encoded)
        switch validated.resolvedCipherSuite {
        case .ascii:
            return EnigmaFileCodec.suggestedArchiveFilename(encryptedAsciiSymbols: encryptedPath)
        case .alpha36:
            return EnigmaFileCodec.suggestedArchiveFilename(encryptedSymbols: encryptedPath)
        case .classic:
            return EnigmaFileCodec.suggestedArchiveFilename(encryptedLetters: encryptedPath)
        }
    }

    static func peekVersion(at url: URL) throws -> Int {
        try EnigmaHybridArchive.peekVersion(at: url)
    }

    static func decodeMetadata(at url: URL) throws -> EnigmaStreamContainer {
        let fileSize = try EnigmaHybridArchive.archiveFileSize(at: url)
        try EnigmaValidation.validateStreamArchiveFileSize(fileSize)
        let layout = try EnigmaHybridArchive.parseLayout(at: url)
        guard layout.version == EnigmaStreamContainer.currentVersion
                || layout.version == EnigmaStreamContainer.alpha36Version
                || layout.version == EnigmaStreamContainer.asciiVersion else {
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

        let suite = config.resolvedCipherSuite
        let compact = filteredField(ciphertext, suite: suite)
        let machine = try CipherMachine(configuration: config)
        let decodedSymbols = machine.processMessage(String(compact))
        let info = EnigmaStreamCodec.StreamInfo(
            originalBytes: entry.payloadOriginalBytes,
            storedBytes: entry.payloadStoredBytes,
            codec: try PayloadCodec.resolve(codecField: entry.payloadCodec, legacyCompressed: entry.payloadCompressed)
        )
        let payload = try unpackPayloadSymbols(decodedSymbols, info: info, suite: suite)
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
        switch base.resolvedCipherSuite {
        case .ascii:
            diskName = EnigmaFileCodec.suggestedArchiveFilename(
                encryptedAsciiSymbols: encoded.encryptedPath.filter { Ascii94Symbols.isValidSymbol($0) })
        case .alpha36:
            diskName = EnigmaFileCodec.suggestedArchiveFilename(
                encryptedSymbols: encoded.encryptedPath.filter { Alpha36Symbols.isValidSymbol($0) })
        case .classic:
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
                || layout.version == EnigmaStreamContainer.alpha36Version
                || layout.version == EnigmaStreamContainer.asciiVersion else {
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
        config.positions = randomPositions(count: base.rotorNames.count, suite: base.resolvedCipherSuite)
        let validated = try config.validated()

        let machine = try CipherMachine(configuration: validated)
        let encodedPath = encodePairBytes(Data(relPath.utf8), suite: validated.resolvedCipherSuite)
        let encryptedPath = machine.processMessage(encodedPath)
        machine.reset(to: validated)

        let byteCount = try fileByteCount(at: fileURL)
        try EnigmaValidation.validateStreamPayloadMetadata(originalBytes: byteCount, storedBytes: byteCount)
        if EnigmaStreamCodec.shouldStreamLetterPipeline(byteCount: byteCount)
            || EnigmaStreamCodec.shouldPackInChunks(byteCount: byteCount) {
            let (info, cipherURL) = try streamCipherToFile(
                fileURL: fileURL, machine: machine, suite: validated.resolvedCipherSuite)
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

        let (packed, info) = try packFilePayload(at: fileURL, suite: validated.resolvedCipherSuite)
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
        config.positions = randomPositions(count: base.rotorNames.count, suite: base.resolvedCipherSuite)
        let validated = try config.validated()
        let machine = try CipherMachine(configuration: validated)
        let encodedPath = encodePairBytes(Data(filename.utf8), suite: validated.resolvedCipherSuite)
        let encryptedPath = machine.processMessage(encodedPath)
        machine.reset(to: validated)

        if EnigmaStreamCodec.shouldStreamLetterPipeline(byteCount: byteCount), let writer {
            let (info, placement) = try streamEncodePayload(
                fileURL: fileURL, machine: machine, suite: validated.resolvedCipherSuite, writer: writer,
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

        let (packed, info) = try packFilePayload(at: fileURL, suite: validated.resolvedCipherSuite)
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
        suite: EnigmaCipherSuite,
        writer: EnigmaHybridArchive.Writer,
        onProgress: ByteProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws -> (info: EnigmaStreamCodec.StreamInfo, placement: (offset: Int, length: Int)) {
        let (info, cipherURL) = try streamCipherToFile(
            fileURL: fileURL, machine: machine, suite: suite,
            onProgress: onProgress, cancellation: cancellation)
        defer { try? FileManager.default.removeItem(at: cipherURL) }
        let placement = try writer.appendBinary(fromFile: cipherURL)
        return (info, placement)
    }

    private static func streamCipherToFile(
        fileURL: URL,
        machine: CipherMachine,
        suite: EnigmaCipherSuite,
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
        switch suite {
        case .ascii:
            info = try EnigmaStreamCodec.packAscii94FileToSymbolFile(
                at: fileURL, symbolsURL: symbolsURL,
                onProgress: { done, total in
                    let mapped = total > 0 ? (done * Int64(storedBytes)) / total : 0
                    ByteProgress.report(mapped, total: totalWork, handler: onProgress, tracker: tracker)
                },
                cancellation: cancellation)
        case .alpha36:
            info = try EnigmaStreamCodec.packAlpha36FileToSymbolFile(
                at: fileURL, symbolsURL: symbolsURL,
                onProgress: { done, total in
                    let mapped = total > 0 ? (done * Int64(storedBytes)) / total : 0
                    ByteProgress.report(mapped, total: totalWork, handler: onProgress, tracker: tracker)
                },
                cancellation: cancellation)
        case .classic:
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
            let suite = config.resolvedCipherSuite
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
            switch suite {
            case .ascii:
                try EnigmaStreamCodec.unpackAscii94FromSymbolFile(
                    at: lettersURL, info: info, destination: destination,
                    onProgress: { done, total in
                        let mapped = cipherLen + (total > 0 ? (done * storedBytes) / total : 0)
                        ByteProgress.report(mapped, total: totalWork, handler: onProgress, tracker: tracker)
                    },
                    cancellation: cancellation)
            case .alpha36:
                try EnigmaStreamCodec.unpackFromSymbolFile(
                    at: lettersURL, info: info, destination: destination,
                    onProgress: { done, total in
                        let mapped = cipherLen + (total > 0 ? (done * storedBytes) / total : 0)
                        ByteProgress.report(mapped, total: totalWork, handler: onProgress, tracker: tracker)
                    },
                    cancellation: cancellation)
            case .classic:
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
        version == EnigmaStreamContainer.alpha36Version
    }

    private static func isAsciiStreamContainer(_ version: Int) -> Bool {
        version == EnigmaStreamContainer.asciiVersion
    }

    private static func resolvedStreamVersion(for configuration: EnigmaConfiguration) -> Int {
        switch configuration.resolvedCipherSuite {
        case .ascii: return EnigmaStreamContainer.asciiVersion
        case .alpha36: return EnigmaStreamContainer.alpha36Version
        case .classic: return EnigmaStreamContainer.currentVersion
        }
    }

    private static func filteredField(_ value: String, suite: EnigmaCipherSuite) -> [Character] {
        switch suite {
        case .ascii: return value.filter { Ascii94Symbols.isValidSymbol($0) }
        case .alpha36: return value.filter { Alpha36Symbols.isValidSymbol($0) }
        case .classic: return value.filter(\.isLetter)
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

    private static func packFilePayload(at url: URL, suite: EnigmaCipherSuite) throws -> (String, EnigmaStreamCodec.StreamInfo) {
        switch suite {
        case .ascii: return try EnigmaStreamCodec.packAscii94File(at: url)
        case .alpha36: return try EnigmaStreamCodec.packAlpha36File(at: url)
        case .classic: return try EnigmaStreamCodec.packFile(at: url)
        }
    }

    private static func unpackPayloadSymbols(_ symbols: String, info: EnigmaStreamCodec.StreamInfo, suite: EnigmaCipherSuite) throws -> Data {
        switch suite {
        case .ascii: return try EnigmaStreamCodec.unpackAscii94(symbols, info: info)
        case .alpha36: return try EnigmaStreamCodec.unpackAlpha36(symbols, info: info)
        case .classic: return try EnigmaStreamCodec.unpack(symbols, info: info)
        }
    }

    private static func validateContainerContents(
        _ container: EnigmaStreamContainer,
        binarySectionBytes: UInt64
    ) throws {
        let suite: EnigmaCipherSuite
        if isAsciiStreamContainer(container.version) { suite = .ascii }
        else if isAlpha36StreamContainer(container.version) { suite = .alpha36 }
        else { suite = .classic }
        guard container.version == EnigmaStreamContainer.currentVersion
                || container.version == EnigmaStreamContainer.alpha36Version
                || container.version == EnigmaStreamContainer.asciiVersion,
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
                  entry.payloadOffset >= 0, entry.payloadLength >= 0 else {
                throw EnigmaFileCodecError.invalidFormat
            }
            if suite == .ascii, !entry.configuration.isAscii {
                throw EnigmaFileCodecError.invalidFormat
            }
            if suite == .alpha36, !entry.configuration.isAlpha36 {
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
        config.positions = randomPositions(count: base.rotorNames.count, suite: base.resolvedCipherSuite)
        let validated = try config.validated()
        let sanitized = EnigmaValidation.sanitizedFilename(folderName)
        let machine = try CipherMachine(configuration: validated)
        let encoded = encodePairBytes(Data(sanitized.utf8), suite: validated.resolvedCipherSuite)
        let encrypted = machine.processMessage(encoded)
        return (encrypted, validated)
    }

    private static func decodeLabel(from container: EnigmaStreamContainer) throws -> String {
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

    private static func decodePath(_ entry: EnigmaStreamEntry) throws -> String {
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

    private static func fileByteCount(at url: URL) throws -> Int {
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        guard let size = attrs[.size] as? NSNumber else {
            throw EnigmaFileCodecError.unreadableFile(url.lastPathComponent)
        }
        return size.intValue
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
