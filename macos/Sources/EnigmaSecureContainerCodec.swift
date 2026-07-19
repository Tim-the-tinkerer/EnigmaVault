import Foundation

// MARK: - v6 secure container model

/// One AES-sealed file inside a v6 secure container.
struct EnigmaSecureEntry: Codable {
    var encryptedPath: String          // base64 AES-GCM blob (relative path)
    var payloadOriginalBytes: Int
    var payloadStoredBytes: Int
    var payloadCompressed: Bool
    var payloadCodec: String?
    var payload: String                // base64 AES-GCM blob (Enigma-inner, AES-outer)
}

/// Password-secured folder container (format version 6). Combines v4 (folders) with
/// v5 (Option B): one password → one derived AES key + derived Enigma config for the
/// whole container. Each file runs through the Enigma, then AES-256-GCM. Paths and the
/// folder label are always AES-sealed. No machine configuration is stored.
struct EnigmaSecureContainer: Codable {
    var version: Int
    var createdAt: Date
    var kdfIterations: Int
    var salt: String                   // base64
    var encryptedLabel: String         // base64 AES-GCM blob (folder name)
    var entryCount: Int
    var entries: [EnigmaSecureEntry]

    static let currentVersion = 6
    /// Alpha-36 secure folder container (mirrors v6).
    static let alpha36Version = 14
}

// MARK: - v6 secure container codec

enum EnigmaSecureContainerCodec {

    // ---- encrypt ----

    /// Build a secure container from in-memory files (relativePath, bytes).
    static func encrypt(
        files: [(path: String, data: Data)],
        folderName: String,
        password: String,
        iterations: Int = EnigmaCrypto.defaultIterations,
        cipherSuite: EnigmaCipherSuite = .classic
    ) throws -> Data {
        guard !password.isEmpty else { throw EnigmaCryptoError.invalidParameters }
        try EnigmaValidation.validateContainerEntryCount(files.count)
        guard !files.isEmpty else { throw EnigmaFileCodecError.emptyContainer }
        let archiveVersion = resolvedSecureVersion(cipherSuite)

        let salt = EnigmaCrypto.randomSalt()
        let secrets = try EnigmaCrypto.deriveSecrets(
            password: password, salt: salt, iterations: iterations, cipherSuite: cipherSuite)

        var entries: [EnigmaSecureEntry] = []
        var seenPaths = Set<String>()
        entries.reserveCapacity(files.count)
        for file in files {
            guard let rel = sanitizedRelativePath(file.path) else {
                throw EnigmaFileCodecError.corruptFilename
            }
            guard seenPaths.insert(rel).inserted else {
                throw EnigmaFileCodecError.invalidFormat
            }
            entries.append(try encodeEntry(
                path: rel, data: file.data, secrets: secrets, version: archiveVersion, suite: cipherSuite))
        }

        let labelBlob = try EnigmaCrypto.seal(
            Data(folderName.utf8), key: secrets.aesKey,
            nonce: EnigmaCrypto.randomNonce(), aad: labelAAD(version: archiveVersion))

        let container = EnigmaSecureContainer(
            version: archiveVersion,
            createdAt: Date(),
            kdfIterations: iterations,
            salt: salt.base64EncodedString(),
            encryptedLabel: labelBlob.base64EncodedString(),
            entryCount: entries.count,
            entries: entries
        )
        return try serialize(container)
    }
    /// Walk a folder and build a secure container. Symlinks/hidden files are skipped.
    /// Encodes one file at a time (parallel when multiple cores are available).
    static func createContainer(
        fromDirectory directory: URL,
        password: String,
        iterations: Int = EnigmaCrypto.defaultIterations,
        cipherSuite: EnigmaCipherSuite = .classic,
        onProgress: ContainerProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws -> Data {
        try OperationCancel.check(cancellation)
        guard !password.isEmpty else { throw EnigmaCryptoError.invalidParameters }
        let archiveVersion = resolvedSecureVersion(cipherSuite)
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

        let salt = EnigmaCrypto.randomSalt()
        let secrets = try EnigmaCrypto.deriveSecrets(
            password: password, salt: salt, iterations: iterations, cipherSuite: cipherSuite)

        let entries = try ParallelContainerEncode.map(
            candidates: candidates, onProgress: onProgress, cancellation: cancellation
        ) { candidate, _ in
            let data = try Data(contentsOf: candidate.fileURL)
            return try encodeEntry(
                path: candidate.safeRelativePath, data: data, secrets: secrets,
                version: archiveVersion, suite: cipherSuite)
        }

        let labelBlob = try EnigmaCrypto.seal(
            Data(root.lastPathComponent.utf8), key: secrets.aesKey,
            nonce: EnigmaCrypto.randomNonce(), aad: labelAAD(version: archiveVersion))

        let container = EnigmaSecureContainer(
            version: archiveVersion,
            createdAt: Date(),
            kdfIterations: iterations,
            salt: salt.base64EncodedString(),
            encryptedLabel: labelBlob.base64EncodedString(),
            entryCount: entries.count,
            entries: entries
        )
        return try serialize(container)
    }

    // ---- read ----

    static func decode(_ data: Data) throws -> EnigmaSecureContainer {
        try EnigmaValidation.validateArchiveDataSize(data.count)
        let (headerVersion, json) = try splitHeader(data)
        guard headerVersion == EnigmaSecureContainer.currentVersion
                || headerVersion == EnigmaSecureContainer.alpha36Version else {
            throw EnigmaFileCodecError.unsupportedVersion(headerVersion)
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let container: EnigmaSecureContainer
        do {
            container = try decoder.decode(EnigmaSecureContainer.self, from: json)
        } catch {
            throw EnigmaFileCodecError.invalidFormat
        }
        guard container.version == headerVersion,
              (container.version == EnigmaSecureContainer.currentVersion
                || container.version == EnigmaSecureContainer.alpha36Version),
              container.entryCount == container.entries.count else {
            throw EnigmaFileCodecError.invalidFormat
        }
        try EnigmaValidation.validateContainerEntryCount(container.entryCount)
        try EnigmaValidation.validateKdfIterations(container.kdfIterations)
        return container
    }

    /// Decrypt the folder label. Throws `EnigmaCryptoError.authenticationFailed` on a wrong password.
    static func folderName(_ data: Data, password: String) throws -> String {
        let container = try decode(data)
        let secrets = try secrets(for: container, password: password)
        guard let blob = Data(base64Encoded: container.encryptedLabel) else {
            throw EnigmaFileCodecError.invalidFormat
        }
        let bytes = try EnigmaCrypto.open(blob, key: secrets.aesKey, aad: labelAAD(version: container.version))
        guard let name = String(data: bytes, encoding: .utf8) else {
            throw EnigmaFileCodecError.corruptFilename
        }
        return EnigmaValidation.sanitizedFilename(name)
    }

    /// Decrypt just the entry paths (needs the password). For UI listing/preview.
    static func listPaths(_ data: Data, password: String) throws -> [String] {
        let container = try decode(data)
        let secrets = try secrets(for: container, password: password)
        return try container.entries.map { entry in
            guard let blob = Data(base64Encoded: entry.encryptedPath) else {
                throw EnigmaFileCodecError.corruptFilename
            }
            let bytes = try EnigmaCrypto.open(
                blob, key: secrets.aesKey, aad: pathAAD(version: container.version))
            guard let path = String(data: bytes, encoding: .utf8) else {
                throw EnigmaFileCodecError.corruptFilename
            }
            return path
        }
    }

    /// Decrypt and write all files under `directory`, rebuilding the tree.
    /// Refuses any entry that would escape `directory`.
    @discardableResult
    static func extractContainer(
        _ data: Data,
        password: String,
        toDirectory directory: URL,
        onProgress: ContainerProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws -> [String] {
        let container = try decode(data)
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
                guard let payloadBlob = Data(base64Encoded: entry.payload) else {
                    throw EnigmaFileCodecError.corruptPayload
                }
                let enigmaCipherBytes = try EnigmaCrypto.open(
                    payloadBlob, key: secrets.aesKey, aad: bodyAAD(rel, version: container.version))
                let enigmaCipher = String(data: enigmaCipherBytes, encoding: .utf8) ?? ""
                let suite = cipherSuite(for: container.version)
                let compact = suite == .alpha36
                    ? enigmaCipher.filter { Alpha36Symbols.isValidSymbol($0) }
                    : enigmaCipher.filter(\.isLetter)

                let bytes: Data
                if entry.payloadOriginalBytes == 0 && compact.isEmpty {
                    bytes = Data()
                } else {
                    let machine = try CipherMachine(configuration: secrets.configuration)
                    let packed = machine.processMessage(String(compact))
                    let info = EnigmaStreamCodec.StreamInfo(
                        originalBytes: entry.payloadOriginalBytes,
                        storedBytes: entry.payloadStoredBytes,
                        codec: try PayloadCodec.resolve(
                            codecField: entry.payloadCodec,
                            legacyCompressed: entry.payloadCompressed
                        ))
                    bytes = suite == .alpha36
                        ? try EnigmaStreamCodec.unpackAlpha36(packed, info: info)
                        : try EnigmaStreamCodec.unpack(packed, info: info)
                }

                try fm.createDirectory(at: target.deletingLastPathComponent(), withIntermediateDirectories: true)
                try bytes.write(to: target, options: .atomic)
                written.append(rel)
            } catch {
                failed.append((rel, error))
            }
            onProgress?(index + 1, total, rel)
        }
        return try EnigmaValidation.throwIfPartialExtraction(written: written, failed: failed)
    }

    static func peekVersion(_ data: Data) throws -> Int { try splitHeader(data).version }

    static func isSecureContainer(_ data: Data) -> Bool {
        guard let version = try? peekVersion(data) else { return false }
        return version == EnigmaSecureContainer.currentVersion
            || version == EnigmaSecureContainer.alpha36Version
    }

    /// A neutral random A–Z basename (with extension) for the save dialog — a secure
    /// container's on-disk name reveals nothing about the folder it holds.
    static func suggestedContainerFilename() -> String {
        "\(randomBasename()).\(EnigmaVaultFile.fileExtension)"
    }

    private static func randomBasename(length: Int = 24) -> String {
        String((0..<length).map { _ in
            Character(UnicodeScalar(65 + UInt8(Int.random(in: 0..<26))))
        })
    }

    private static func encodeEntry(
        path: String,
        data: Data,
        secrets: EnigmaCrypto.DerivedSecrets,
        version: Int,
        suite: EnigmaCipherSuite
    ) throws -> EnigmaSecureEntry {
        let (packed, info) = suite == .alpha36
            ? EnigmaStreamCodec.packAlpha36(data)
            : EnigmaStreamCodec.pack(data)
        let machine = try CipherMachine(configuration: secrets.configuration)
        let enigmaCipher = data.isEmpty ? "" : machine.processMessage(packed)
        let payloadBlob = try EnigmaCrypto.seal(
            Data(enigmaCipher.utf8), key: secrets.aesKey,
            nonce: EnigmaCrypto.randomNonce(), aad: bodyAAD(path, version: version))
        let pathBlob = try EnigmaCrypto.seal(
            Data(path.utf8), key: secrets.aesKey,
            nonce: EnigmaCrypto.randomNonce(), aad: pathAAD(version: version))
        return EnigmaSecureEntry(
            encryptedPath: pathBlob.base64EncodedString(),
            payloadOriginalBytes: info.originalBytes,
            payloadStoredBytes: info.storedBytes,
            payloadCompressed: info.compressed,
            payloadCodec: info.codec.jsonField,
            payload: payloadBlob.base64EncodedString()
        )
    }

    // MARK: - Secrets

    private static func secrets(for container: EnigmaSecureContainer, password: String) throws -> EnigmaCrypto.DerivedSecrets {
        guard let salt = Data(base64Encoded: container.salt) else {
            throw EnigmaFileCodecError.invalidFormat
        }
        try EnigmaValidation.validateKdfIterations(container.kdfIterations)
        return try EnigmaCrypto.deriveSecrets(
            password: password, salt: salt, iterations: container.kdfIterations,
            cipherSuite: cipherSuite(for: container.version))
    }

    private static func resolvedSecureVersion(_ suite: EnigmaCipherSuite) -> Int {
        suite == .alpha36 ? EnigmaSecureContainer.alpha36Version : EnigmaSecureContainer.currentVersion
    }

    private static func cipherSuite(for version: Int) -> EnigmaCipherSuite {
        version == EnigmaSecureContainer.alpha36Version ? .alpha36 : .classic
    }

    // MARK: - AAD

    private static func pathAAD(version: Int) -> Data {
        Data("EVv\(version)-path".utf8)
    }

    private static func labelAAD(version: Int) -> Data {
        Data("EVv\(version)-label".utf8)
    }

    private static func bodyAAD(_ relativePath: String, version: Int) -> Data {
        var aad = Data("EVv\(version)-body".utf8)
        aad.append(Data(relativePath.utf8))
        return aad
    }

    // MARK: - Path safety (self-contained)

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

    private static func relativePath(of url: URL, under root: URL) -> String {
        let rootComponents = root.standardizedFileURL.pathComponents
        let urlComponents = url.standardizedFileURL.pathComponents
        guard urlComponents.count > rootComponents.count,
              Array(urlComponents.prefix(rootComponents.count)) == rootComponents else {
            return url.lastPathComponent
        }
        return urlComponents.dropFirst(rootComponents.count).joined(separator: "/")
    }

    // MARK: - Header + serialization
    private static func serialize(_ container: EnigmaSecureContainer) throws -> Data {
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
}
