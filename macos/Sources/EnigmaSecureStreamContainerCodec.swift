import Foundation

// MARK: - v8 hybrid secure streaming container

struct EnigmaSecureStreamEntry: Codable {
    var encryptedPath: String
    var payloadOriginalBytes: Int
    var payloadStoredBytes: Int
    var payloadCompressed: Bool
    var payloadCodec: String?
    var payloadOffset: Int
    var payloadLength: Int
}

struct EnigmaSecureStreamContainer: Codable {
    var version: Int
    var createdAt: Date
    var kdfIterations: Int
    var salt: String
    var encryptedLabel: String
    var filenameEncrypted: Bool?
    var filename: String?
    var entryCount: Int
    var entries: [EnigmaSecureStreamEntry]

    static let currentVersion = 8
    /// Alpha-36 secure hybrid streaming (mirrors v8).
    static let alpha36Version = 15
}

enum EnigmaSecureStreamContainerCodec {
    static func suggestedContainerFilename() -> String {
        "\(randomBasename()).\(EnigmaVaultFile.fileExtension)"
    }

    static func createContainer(
        fromDirectory directory: URL,
        password: String,
        to destination: URL,
        iterations: Int = EnigmaCrypto.defaultIterations,
        cipherSuite: EnigmaCipherSuite = .classic,
        onProgress: ContainerProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws {
        try OperationCancel.check(cancellation)
        guard !password.isEmpty else { throw EnigmaCryptoError.invalidParameters }
        let archiveVersion = resolvedSecureVersion(cipherSuite)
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

        let salt = EnigmaCrypto.randomSalt()
        let secrets = try EnigmaCrypto.deriveSecrets(
            password: password, salt: salt, iterations: iterations, cipherSuite: cipherSuite)
        let labelBlob = try EnigmaCrypto.seal(
            Data(root.lastPathComponent.utf8), key: secrets.aesKey,
            nonce: EnigmaCrypto.randomNonce(), aad: labelAAD(version: archiveVersion))

        let writer = try EnigmaHybridArchive.Writer(destination: destination)
        var entries: [EnigmaSecureStreamEntry] = []

        let encodedEntries = try ParallelContainerEncode.map(
            candidates: candidates, onProgress: onProgress, cancellation: cancellation
        ) { candidate, _ in
            try encodeEntryFromFile(
                path: candidate.safeRelativePath, fileURL: candidate.fileURL,
                secrets: secrets, version: archiveVersion, suite: cipherSuite)
        }

        for encoded in encodedEntries {
            let placement: (offset: Int, length: Int)
            if let fileURL = encoded.binaryFileURL {
                placement = try writer.appendBinary(fromFile: fileURL)
                try? FileManager.default.removeItem(at: fileURL)
            } else if let binary = encoded.binary {
                placement = try writer.appendBinary(binary)
            } else {
                throw EnigmaFileCodecError.invalidFormat
            }
            entries.append(EnigmaSecureStreamEntry(
                encryptedPath: encoded.encryptedPath,
                payloadOriginalBytes: encoded.payloadOriginalBytes,
                payloadStoredBytes: encoded.payloadStoredBytes,
                payloadCompressed: encoded.payloadCompressed,
                payloadCodec: encoded.payloadCodec,
                payloadOffset: placement.offset,
                payloadLength: placement.length
            ))
        }

        let container = EnigmaSecureStreamContainer(
            version: archiveVersion,
            createdAt: Date(),
            kdfIterations: iterations,
            salt: salt.base64EncodedString(),
            encryptedLabel: labelBlob.base64EncodedString(),
            entryCount: entries.count,
            entries: entries
        )
        let json = try EnigmaArchiveJson.makeEncoder().encode(container)
        try writer.finish(version: archiveVersion, json: json)
    }

    static func encryptSingleFile(
        fromFile inputURL: URL,
        originalFilename: String,
        password: String,
        encryptFilename: Bool,
        to destination: URL,
        iterations: Int = EnigmaCrypto.defaultIterations,
        cipherSuite: EnigmaCipherSuite = .classic,
        onProgress: ByteProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws -> EnigmaEncryptResult {
        try OperationCancel.check(cancellation)
        guard !password.isEmpty else { throw EnigmaCryptoError.invalidParameters }
        let archiveVersion = resolvedSecureVersion(cipherSuite)
        let byteCount = try fileByteCount(at: inputURL)
        try EnigmaValidation.validateStreamPayloadMetadata(originalBytes: byteCount, storedBytes: byteCount)
        let sanitized = EnigmaValidation.sanitizedFilename(originalFilename)

        let salt = EnigmaCrypto.randomSalt()
        let secrets = try EnigmaCrypto.deriveSecrets(
            password: password, salt: salt, iterations: iterations, cipherSuite: cipherSuite)

        let payloadAAD = singleBodyAAD(
            version: archiveVersion, filenameEncrypted: encryptFilename,
            plaintextFilename: encryptFilename ? nil : sanitized)
        let info: EnigmaStreamCodec.StreamInfo
        let payloadBlob: Data
        if EnigmaStreamCodec.shouldStreamLetterPipeline(byteCount: byteCount) {
            let (streamInfo, cipherURL) = try streamCipherToFile(
                fileURL: inputURL,
                machine: try CipherMachine(configuration: secrets.configuration),
                alpha36: cipherSuite == .alpha36,
                onProgress: onProgress, cancellation: cancellation)
            defer { try? FileManager.default.removeItem(at: cipherURL) }
            info = streamInfo
            try OperationCancel.check(cancellation)
            payloadBlob = try sealCipherFromFile(
                cipherURL: cipherURL, secrets: secrets, aad: payloadAAD)
        } else {
            let (packed, packedInfo) = cipherSuite == .alpha36
                ? try EnigmaStreamCodec.packAlpha36File(at: inputURL)
                : try EnigmaStreamCodec.packFile(at: inputURL)
            info = packedInfo
            let machine = try CipherMachine(configuration: secrets.configuration)
            let enigmaCipher = byteCount == 0 ? "" : machine.processMessageInChunks(packed)
            try OperationCancel.check(cancellation)
            payloadBlob = try EnigmaCrypto.seal(
                Data(enigmaCipher.utf8), key: secrets.aesKey,
                nonce: EnigmaCrypto.randomNonce(), aad: payloadAAD)
        }

        var encryptedPathField: String
        var filenameField: String?
        var labelBlob: Data
        if encryptFilename {
            let nameBlob = try EnigmaCrypto.seal(
                Data(sanitized.utf8), key: secrets.aesKey,
                nonce: EnigmaCrypto.randomNonce(), aad: nameAAD(version: archiveVersion))
            encryptedPathField = nameBlob.base64EncodedString()
            labelBlob = nameBlob
        } else {
            let pathBlob = try EnigmaCrypto.seal(
                Data(sanitized.utf8), key: secrets.aesKey,
                nonce: EnigmaCrypto.randomNonce(), aad: pathAAD(version: archiveVersion))
            encryptedPathField = pathBlob.base64EncodedString()
            filenameField = sanitized
            labelBlob = pathBlob
        }

        let writer = try EnigmaHybridArchive.Writer(destination: destination)
        let placement = try writer.appendBinary(payloadBlob)
        let entry = EnigmaSecureStreamEntry(
            encryptedPath: encryptedPathField,
            payloadOriginalBytes: info.originalBytes,
            payloadStoredBytes: info.storedBytes,
            payloadCompressed: info.compressed,
            payloadCodec: info.codec.jsonField,
            payloadOffset: placement.offset,
            payloadLength: placement.length
        )
        let container = EnigmaSecureStreamContainer(
            version: archiveVersion,
            createdAt: Date(),
            kdfIterations: iterations,
            salt: salt.base64EncodedString(),
            encryptedLabel: labelBlob.base64EncodedString(),
            filenameEncrypted: encryptFilename,
            filename: filenameField,
            entryCount: 1,
            entries: [entry]
        )
        let json = try EnigmaArchiveJson.makeEncoder().encode(container)
        try writer.finish(version: archiveVersion, json: json)

        return EnigmaEncryptResult(data: Data(), encryptedDiskFilename: randomBasename())
    }

    static func decodeMetadata(at url: URL) throws -> EnigmaSecureStreamContainer {
        let fileSize = try EnigmaHybridArchive.archiveFileSize(at: url)
        try EnigmaValidation.validateStreamArchiveFileSize(fileSize)
        let layout = try EnigmaHybridArchive.parseLayout(at: url)
        guard layout.version == EnigmaSecureStreamContainer.currentVersion
                || layout.version == EnigmaSecureStreamContainer.alpha36Version else {
            throw EnigmaFileCodecError.unsupportedVersion(layout.version)
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let container = try decoder.decode(EnigmaSecureStreamContainer.self, from: layout.json)
        let binaryBytes = fileSize > layout.binaryOffset ? fileSize - layout.binaryOffset : 0
        try validateContainerContents(container, binarySectionBytes: binaryBytes)
        return container
    }

    static func folderName(at url: URL, password: String) throws -> String {
        let container = try decodeMetadata(at: url)
        let secrets = try secrets(for: container, password: password)
        guard let blob = Data(base64Encoded: container.encryptedLabel) else {
            throw EnigmaFileCodecError.invalidFormat
        }
        let bytes = try EnigmaCrypto.open(
            blob, key: secrets.aesKey, aad: labelAAD(version: container.version))
        guard let name = String(data: bytes, encoding: .utf8) else {
            throw EnigmaFileCodecError.corruptFilename
        }
        return EnigmaValidation.sanitizedFilename(name)
    }

    static func listPaths(at url: URL, password: String) throws -> [String] {
        let container = try decodeMetadata(at: url)
        let secrets = try secrets(for: container, password: password)
        return try container.entries.map { entry in
            guard let blob = Data(base64Encoded: entry.encryptedPath) else {
                throw EnigmaFileCodecError.corruptFilename
            }
            let bytes = try EnigmaCrypto.open(
                blob, key: secrets.aesKey, aad: pathAAD(version: container.version))
            guard let path = String(data: bytes, encoding: .utf8),
                  let safe = sanitizedRelativePath(path) else {
                throw EnigmaFileCodecError.corruptFilename
            }
            return safe
        }
    }

    @discardableResult
    static func extractContainer(
        at archiveURL: URL,
        password: String,
        toDirectory directory: URL,
        onProgress: ContainerProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws -> [String] {
        let layout = try EnigmaHybridArchive.parseLayout(at: archiveURL)
        let container = try decodeMetadata(at: archiveURL)
        let secrets = try secrets(for: container, password: password)
        let fm = FileManager.default
        let root = directory.standardizedFileURL
        try fm.createDirectory(at: root, withIntermediateDirectories: true)

        var written: [String] = []
        var failed: [(path: String, error: Error)] = []
        var seenPaths = Set<String>()
        let total = container.entries.count
        for (index, entry) in container.entries.enumerated() {
            try OperationCancel.check(cancellation)
            let rel: String
            do {
                guard let pathBlob = Data(base64Encoded: entry.encryptedPath) else {
                    throw EnigmaFileCodecError.corruptFilename
                }
                let pathBytes = try EnigmaCrypto.open(
                    pathBlob, key: secrets.aesKey, aad: pathAAD(version: container.version))
                guard let rawPath = String(data: pathBytes, encoding: .utf8),
                      let decoded = sanitizedRelativePath(rawPath) else {
                    throw EnigmaFileCodecError.corruptFilename
                }
                rel = decoded
            } catch {
                failed.append(("entry #\(index + 1)", error))
                onProgress?(index + 1, total, "entry #\(index + 1)")
                continue
            }
            guard seenPaths.insert(rel).inserted else {
                failed.append((rel, EnigmaFileCodecError.invalidFormat))
                onProgress?(index + 1, total, rel)
                continue
            }
            let target = root.appendingPathComponent(rel)
            guard EnigmaValidation.isExtractPathContained(target, within: root) else {
                failed.append((rel, EnigmaFileCodecError.invalidFormat))
                onProgress?(index + 1, total, rel)
                continue
            }
            if fm.fileExists(atPath: target.path) {
                failed.append((rel, EnigmaFileCodecError.fileAlreadyExists(rel)))
                onProgress?(index + 1, total, rel)
                continue
            }
            do {
                try fm.createDirectory(at: target.deletingLastPathComponent(), withIntermediateDirectories: true)
                _ = try decodeEntryToFile(
                    entry, rel: rel, archiveURL: archiveURL, binaryBase: layout.binaryOffset,
                    secrets: secrets, version: container.version, destination: target,
                    cancellation: cancellation)
                written.append(rel)
            } catch {
                failed.append((rel, error))
            }
            onProgress?(index + 1, total, rel)
        }
        return try EnigmaValidation.throwIfPartialExtraction(written: written, failed: failed)
    }

    static func decryptSingleFilePreview(at archiveURL: URL, password: String) throws -> (filename: String, configuration: EnigmaConfiguration) {
        let container = try decodeMetadata(at: archiveURL)
        guard container.entryCount == 1 else { throw EnigmaFileCodecError.invalidFormat }
        let secrets = try secrets(for: container, password: password)
        if container.filenameEncrypted == false, let plaintext = container.filename {
            return (EnigmaValidation.sanitizedFilename(plaintext), secrets.configuration)
        }
        guard let blob = Data(base64Encoded: container.encryptedLabel) else {
            throw EnigmaFileCodecError.corruptFilename
        }
        let bytes = try EnigmaCrypto.open(
            blob, key: secrets.aesKey, aad: nameAAD(version: container.version))
        guard let name = String(data: bytes, encoding: .utf8) else {
            throw EnigmaFileCodecError.corruptFilename
        }
        return (EnigmaValidation.sanitizedFilename(name), secrets.configuration)
    }

    static func decryptSingleFilePayload(
        at archiveURL: URL,
        password: String,
        to destination: URL,
        onProgress: ByteProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws -> Int {
        try OperationCancel.check(cancellation)
        let layout = try EnigmaHybridArchive.parseLayout(at: archiveURL)
        let container = try decodeMetadata(at: archiveURL)
        guard container.entryCount == 1, let entry = container.entries.first else {
            throw EnigmaFileCodecError.invalidFormat
        }
        let secrets = try secrets(for: container, password: password)
        let suite = cipherSuite(for: container.version)
        let alpha36 = suite == .alpha36
        let payloadAAD: Data
        if container.filenameEncrypted == false, let plaintext = container.filename {
            payloadAAD = singleBodyAAD(
                version: container.version, filenameEncrypted: false, plaintextFilename: plaintext)
        } else {
            guard let pathBlob = Data(base64Encoded: entry.encryptedPath) else {
                throw EnigmaFileCodecError.corruptFilename
            }
            let pathBytes = try EnigmaCrypto.open(
                pathBlob, key: secrets.aesKey, aad: nameAAD(version: container.version))
            guard let rawPath = String(data: pathBytes, encoding: .utf8) else {
                throw EnigmaFileCodecError.corruptFilename
            }
            _ = rawPath
            payloadAAD = singleBodyAAD(
                version: container.version, filenameEncrypted: true, plaintextFilename: nil)
        }

        let info = EnigmaStreamCodec.StreamInfo(
            originalBytes: entry.payloadOriginalBytes,
            storedBytes: entry.payloadStoredBytes,
            codec: try PayloadCodec.resolve(codecField: entry.payloadCodec, legacyCompressed: entry.payloadCompressed)
        )

        if entry.payloadOriginalBytes == 0 && entry.payloadLength == 0 {
            let parent = destination.deletingLastPathComponent()
            try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
            if FileManager.default.fileExists(atPath: destination.path) {
                try FileManager.default.removeItem(at: destination)
            }
            FileManager.default.createFile(atPath: destination.path, contents: Data())
            return 0
        }

        if EnigmaStreamCodec.shouldStreamLetterPipeline(byteCount: entry.payloadOriginalBytes) {
            let fm = FileManager.default
            let sealedURL = fm.temporaryDirectory.appendingPathComponent("ev-sealed-\(UUID().uuidString)")
            let cipherURL = fm.temporaryDirectory.appendingPathComponent("ev-cipher-\(UUID().uuidString)")
            let symbolsURL = fm.temporaryDirectory.appendingPathComponent("ev-symbols-\(UUID().uuidString)")
            defer {
                try? fm.removeItem(at: sealedURL)
                try? fm.removeItem(at: cipherURL)
                try? fm.removeItem(at: symbolsURL)
            }

            let sealedLen = Int64(max(entry.payloadLength, 1))
            let storedBytes = Int64(max(entry.payloadStoredBytes, 1))
            let totalWork = sealedLen + storedBytes
            let tracker = ByteProgressTracker()

            try EnigmaHybridArchive.copyBinarySliceToFile(
                at: archiveURL, baseOffset: layout.binaryOffset,
                offset: entry.payloadOffset, length: entry.payloadLength,
                to: sealedURL,
                onProgress: { done, total in
                    let mapped = total > 0 ? (done * sealedLen) / total : 0
                    ByteProgress.report(mapped, total: totalWork, handler: onProgress, tracker: tracker)
                },
                cancellation: cancellation)
            try OperationCancel.check(cancellation)

            let payloadBlob = try Data(contentsOf: sealedURL)
            let enigmaCipherBytes = try EnigmaCrypto.open(payloadBlob, key: secrets.aesKey, aad: payloadAAD)
            try enigmaCipherBytes.write(to: cipherURL)

            fm.createFile(atPath: symbolsURL.path, contents: nil)
            let symbolsHandle = try FileHandle(forWritingTo: symbolsURL)
            defer { try? symbolsHandle.close() }
            let machine = try CipherMachine(configuration: secrets.configuration)
            try machine.processMessageFromSymbolFile(
                at: cipherURL, to: symbolsHandle,
                onProgress: { done, total in
                    let mapped = sealedLen + (total > 0 ? (done * storedBytes) / total : 0)
                    ByteProgress.report(mapped, total: totalWork, handler: onProgress, tracker: tracker)
                },
                cancellation: cancellation)
            if alpha36 {
                try EnigmaStreamCodec.unpackFromSymbolFile(
                    at: symbolsURL, info: info, destination: destination,
                    onProgress: { done, total in
                        let mapped = sealedLen + (total > 0 ? (done * storedBytes) / total : 0)
                        ByteProgress.report(mapped, total: totalWork, handler: onProgress, tracker: tracker)
                    },
                    cancellation: cancellation)
            } else {
                try EnigmaStreamCodec.unpackFromLetterFile(
                    at: symbolsURL, info: info, destination: destination,
                    onProgress: { done, total in
                        let mapped = sealedLen + (total > 0 ? (done * storedBytes) / total : 0)
                        ByteProgress.report(mapped, total: totalWork, handler: onProgress, tracker: tracker)
                    },
                    cancellation: cancellation)
            }
            ByteProgress.report(totalWork, total: totalWork, handler: onProgress, tracker: tracker)
            return entry.payloadOriginalBytes
        }

        let payloadBlob = try EnigmaHybridArchive.readBinarySlice(
            at: archiveURL, baseOffset: layout.binaryOffset,
            offset: entry.payloadOffset, length: entry.payloadLength)
        try OperationCancel.check(cancellation)
        let enigmaCipherBytes = try EnigmaCrypto.open(payloadBlob, key: secrets.aesKey, aad: payloadAAD)
        let enigmaCipher = String(data: enigmaCipherBytes, encoding: .utf8) ?? ""
        let machine = try CipherMachine(configuration: secrets.configuration)
        let compact = alpha36
            ? enigmaCipher.filter { Alpha36Symbols.isValidSymbol($0) }
            : enigmaCipher.filter(\.isLetter)
        let packed = machine.processMessage(String(compact))
        let bytes = alpha36
            ? try EnigmaStreamCodec.unpackAlpha36(packed, info: info)
            : try EnigmaStreamCodec.unpack(packed, info: info)
        try bytes.write(to: destination, options: .atomic)
        return bytes.count
    }

    // MARK: - Private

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

    private struct EncodedSecurePayload {
        let encryptedPath: String
        let payloadOriginalBytes: Int
        let payloadStoredBytes: Int
        let payloadCompressed: Bool
        let payloadCodec: String?
        let binary: Data?
        let binaryFileURL: URL?
    }

    private static func encodeEntryFromFile(
        path: String,
        fileURL: URL,
        secrets: EnigmaCrypto.DerivedSecrets,
        version: Int,
        suite: EnigmaCipherSuite
    ) throws -> EncodedSecurePayload {
        guard let rel = sanitizedRelativePath(path) else {
            throw EnigmaFileCodecError.corruptFilename
        }
        let byteCount = try fileByteCount(at: fileURL)
        try EnigmaValidation.validateStreamPayloadMetadata(originalBytes: byteCount, storedBytes: byteCount)
        let pathBlob = try EnigmaCrypto.seal(
            Data(rel.utf8), key: secrets.aesKey,
            nonce: EnigmaCrypto.randomNonce(), aad: pathAAD(version: version))
        let alpha36 = suite == .alpha36
        let bodyAADBytes = bodyAAD(rel, version: version)

        let machine = try CipherMachine(configuration: secrets.configuration)
        if EnigmaStreamCodec.shouldStreamLetterPipeline(byteCount: byteCount)
            || EnigmaStreamCodec.shouldPackInChunks(byteCount: byteCount) {
            let (info, cipherURL) = try streamCipherToFile(
                fileURL: fileURL, machine: machine, alpha36: alpha36)
            defer { try? FileManager.default.removeItem(at: cipherURL) }
            let sealedURL = try sealCipherToTempFile(
                cipherURL: cipherURL, secrets: secrets, aad: bodyAADBytes)
            return EncodedSecurePayload(
                encryptedPath: pathBlob.base64EncodedString(),
                payloadOriginalBytes: info.originalBytes,
                payloadStoredBytes: info.storedBytes,
                payloadCompressed: info.compressed,
                payloadCodec: info.codec.jsonField,
                binary: nil,
                binaryFileURL: sealedURL
            )
        }

        let (packed, info) = alpha36
            ? try EnigmaStreamCodec.packAlpha36File(at: fileURL)
            : try EnigmaStreamCodec.packFile(at: fileURL)
        let enigmaCipher = byteCount == 0 ? "" : machine.processMessageInChunks(packed)
        let payloadBlob = try EnigmaCrypto.seal(
            Data(enigmaCipher.utf8), key: secrets.aesKey,
            nonce: EnigmaCrypto.randomNonce(), aad: bodyAADBytes)
        return EncodedSecurePayload(
            encryptedPath: pathBlob.base64EncodedString(),
            payloadOriginalBytes: info.originalBytes,
            payloadStoredBytes: info.storedBytes,
            payloadCompressed: info.compressed,
            payloadCodec: info.codec.jsonField,
            binary: payloadBlob,
            binaryFileURL: nil
        )
    }

    private static func sealCipherFromFile(
        cipherURL: URL,
        secrets: EnigmaCrypto.DerivedSecrets,
        aad: Data
    ) throws -> Data {
        let cipherData = try Data(contentsOf: cipherURL)
        return try EnigmaCrypto.seal(
            cipherData, key: secrets.aesKey,
            nonce: EnigmaCrypto.randomNonce(), aad: aad)
    }

    private static func sealCipherToTempFile(
        cipherURL: URL,
        secrets: EnigmaCrypto.DerivedSecrets,
        aad: Data
    ) throws -> URL {
        let payloadBlob = try sealCipherFromFile(cipherURL: cipherURL, secrets: secrets, aad: aad)
        let sealedURL = FileManager.default.temporaryDirectory
            .appendingPathComponent("ev-sealed-\(UUID().uuidString)")
        try payloadBlob.write(to: sealedURL)
        return sealedURL
    }

    private static func decodeEntryToFile(
        _ entry: EnigmaSecureStreamEntry,
        rel: String,
        archiveURL: URL,
        binaryBase: UInt64,
        secrets: EnigmaCrypto.DerivedSecrets,
        version: Int,
        destination: URL,
        onProgress: ByteProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws -> Int {
        try OperationCancel.check(cancellation)
        let alpha36 = cipherSuite(for: version) == .alpha36
        let bodyAADBytes = bodyAAD(rel, version: version)
        let info = EnigmaStreamCodec.StreamInfo(
            originalBytes: entry.payloadOriginalBytes,
            storedBytes: entry.payloadStoredBytes,
            codec: try PayloadCodec.resolve(codecField: entry.payloadCodec, legacyCompressed: entry.payloadCompressed)
        )

        if entry.payloadOriginalBytes == 0 && entry.payloadLength == 0 {
            let parent = destination.deletingLastPathComponent()
            try FileManager.default.createDirectory(at: parent, withIntermediateDirectories: true)
            if FileManager.default.fileExists(atPath: destination.path) {
                try FileManager.default.removeItem(at: destination)
            }
            FileManager.default.createFile(atPath: destination.path, contents: Data())
            return 0
        }

        if EnigmaStreamCodec.shouldStreamLetterPipeline(byteCount: entry.payloadOriginalBytes) {
            let fm = FileManager.default
            let sealedURL = fm.temporaryDirectory.appendingPathComponent("ev-sealed-\(UUID().uuidString)")
            let cipherURL = fm.temporaryDirectory.appendingPathComponent("ev-cipher-\(UUID().uuidString)")
            let symbolsURL = fm.temporaryDirectory.appendingPathComponent("ev-symbols-\(UUID().uuidString)")
            defer {
                try? fm.removeItem(at: sealedURL)
                try? fm.removeItem(at: cipherURL)
                try? fm.removeItem(at: symbolsURL)
            }

            try EnigmaHybridArchive.copyBinarySliceToFile(
                at: archiveURL, baseOffset: binaryBase,
                offset: entry.payloadOffset, length: entry.payloadLength,
                to: sealedURL, cancellation: cancellation)
            try OperationCancel.check(cancellation)

            let payloadBlob = try Data(contentsOf: sealedURL)
            let enigmaCipherBytes = try EnigmaCrypto.open(
                payloadBlob, key: secrets.aesKey, aad: bodyAADBytes)
            try enigmaCipherBytes.write(to: cipherURL)

            fm.createFile(atPath: symbolsURL.path, contents: nil)
            let symbolsHandle = try FileHandle(forWritingTo: symbolsURL)
            defer { try? symbolsHandle.close() }
            let machine = try CipherMachine(configuration: secrets.configuration)
            try machine.processMessageFromSymbolFile(
                at: cipherURL, to: symbolsHandle, cancellation: cancellation)
            if alpha36 {
                try EnigmaStreamCodec.unpackFromSymbolFile(
                    at: symbolsURL, info: info, destination: destination, cancellation: cancellation)
            } else {
                try EnigmaStreamCodec.unpackFromLetterFile(
                    at: symbolsURL, info: info, destination: destination, cancellation: cancellation)
            }
            return entry.payloadOriginalBytes
        }

        let payloadBlob = try EnigmaHybridArchive.readBinarySlice(
            at: archiveURL, baseOffset: binaryBase,
            offset: entry.payloadOffset, length: entry.payloadLength)
        try OperationCancel.check(cancellation)
        let enigmaCipherBytes = try EnigmaCrypto.open(
            payloadBlob, key: secrets.aesKey, aad: bodyAADBytes)
        let enigmaCipher = String(data: enigmaCipherBytes, encoding: .utf8) ?? ""
        let machine = try CipherMachine(configuration: secrets.configuration)
        let compact = alpha36
            ? enigmaCipher.filter { Alpha36Symbols.isValidSymbol($0) }
            : enigmaCipher.filter(\.isLetter)
        let packed = machine.processMessage(String(compact))
        let bytes = alpha36
            ? try EnigmaStreamCodec.unpackAlpha36(packed, info: info)
            : try EnigmaStreamCodec.unpack(packed, info: info)
        try bytes.write(to: destination, options: .atomic)
        return bytes.count
    }

    private static func validateContainerContents(
        _ container: EnigmaSecureStreamContainer,
        binarySectionBytes: UInt64
    ) throws {
        guard container.version == EnigmaSecureStreamContainer.currentVersion
                || container.version == EnigmaSecureStreamContainer.alpha36Version,
              container.entryCount == container.entries.count else {
            throw EnigmaFileCodecError.invalidFormat
        }
        try EnigmaValidation.validateContainerEntryCount(container.entryCount)
        try EnigmaValidation.validateKdfIterations(container.kdfIterations)
        guard Data(base64Encoded: container.salt) != nil,
              Data(base64Encoded: container.encryptedLabel) != nil else {
            throw EnigmaFileCodecError.invalidFormat
        }

        var seenEncryptedPaths = Set<String>()
        for entry in container.entries {
            guard !entry.encryptedPath.isEmpty,
                  Data(base64Encoded: entry.encryptedPath) != nil,
                  entry.payloadOffset >= 0, entry.payloadLength >= 0 else {
                throw EnigmaFileCodecError.invalidFormat
            }
            try EnigmaValidation.validateStreamPayloadMetadata(
                originalBytes: entry.payloadOriginalBytes,
                storedBytes: entry.payloadStoredBytes
            )
            guard seenEncryptedPaths.insert(entry.encryptedPath).inserted else {
                throw EnigmaFileCodecError.invalidFormat
            }
        }
        try EnigmaValidation.validateHybridBinaryPlacements(
            entries: container.entries.map { ($0.payloadOffset, $0.payloadLength) },
            binarySectionBytes: binarySectionBytes)
    }

    private static func secrets(for container: EnigmaSecureStreamContainer, password: String) throws -> EnigmaCrypto.DerivedSecrets {
        guard let salt = Data(base64Encoded: container.salt) else {
            throw EnigmaFileCodecError.invalidFormat
        }
        try EnigmaValidation.validateKdfIterations(container.kdfIterations)
        return try EnigmaCrypto.deriveSecrets(
            password: password, salt: salt, iterations: container.kdfIterations,
            cipherSuite: cipherSuite(for: container.version))
    }

    private static func resolvedSecureVersion(_ suite: EnigmaCipherSuite) -> Int {
        suite == .alpha36 ? EnigmaSecureStreamContainer.alpha36Version : EnigmaSecureStreamContainer.currentVersion
    }

    private static func cipherSuite(for version: Int) -> EnigmaCipherSuite {
        version == EnigmaSecureStreamContainer.alpha36Version ? .alpha36 : .classic
    }

    private static func pathAAD(version: Int) -> Data {
        Data("EVv\(version)-path".utf8)
    }

    private static func labelAAD(version: Int) -> Data {
        Data("EVv\(version)-label".utf8)
    }

    private static func nameAAD(version: Int) -> Data {
        Data("EVv\(version)-name".utf8)
    }

    private static func bodyAAD(_ relativePath: String, version: Int) -> Data {
        var aad = Data("EVv\(version)-body".utf8)
        aad.append(Data(relativePath.utf8))
        return aad
    }

    private static func singleBodyAAD(version: Int, filenameEncrypted: Bool, plaintextFilename: String?) -> Data {
        var aad = Data("EVv\(version)".utf8)
        aad.append(filenameEncrypted ? 0x01 : 0x00)
        if let plaintextFilename {
            aad.append(Data(plaintextFilename.utf8))
        }
        return aad
    }
    private static func fileByteCount(at url: URL) throws -> Int {
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        guard let size = attrs[.size] as? NSNumber else {
            throw EnigmaFileCodecError.unreadableFile(url.lastPathComponent)
        }
        return size.intValue
    }

    private static func randomBasename(length: Int = 24) -> String {
        String((0..<length).map { _ in
            Character(UnicodeScalar(65 + UInt8(Int.random(in: 0..<26))))
        })
    }

    private static let windowsReserved: Set<String> = [
        "CON", "PRN", "AUX", "NUL",
        "COM0", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7", "COM8", "COM9",
        "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9"
    ]
    private static let forbidden = CharacterSet(charactersIn: "\\/:*?\"<>|")

    private static func sanitizedRelativePath(_ raw: String) -> String? {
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
        let stem = (s as NSString).deletingPathExtension
        if windowsReserved.contains(stem.uppercased()) {
            let ext = (s as NSString).pathExtension
            s = ext.isEmpty ? "file-\(s)" : "file-\(stem).\(ext)"
        }
        return s
    }

}
