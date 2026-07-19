import Foundation

// MARK: - v5 secure single-file model

/// Password-secured EnigmaVault file (format version 5, "Option B").
/// The payload runs through the Enigma (settings derived from the password) and is
/// then sealed with AES-256-GCM. No machine configuration is stored — it is derived,
/// so the file carries only the KDF parameters, the sealed payload, and the filename
/// (either in the clear or sealed, per the toggle). GCM authenticates everything.
struct EnigmaSecureFile: Codable {
    var version: Int
    var createdAt: Date
    var kdfIterations: Int
    var salt: String                 // base64
    var filenameEncrypted: Bool
    var filename: String?            // plaintext, present when filenameEncrypted == false
    var encryptedFilename: String?   // base64 AES-GCM blob, present when filenameEncrypted == true
    var payloadOriginalBytes: Int
    var payloadStoredBytes: Int
    var payloadCompressed: Bool
    var payloadCodec: String?
    var payload: String              // base64 AES-GCM blob (nonce ‖ ciphertext ‖ tag)

    static let currentVersion = 5
    /// Alpha-36 secure single file (mirrors v5 layout; password-derived 36-symbol machine).
    static let alpha36Version = 13

    enum CodingKeys: String, CodingKey {
        case version, createdAt, kdfIterations, salt, filenameEncrypted
        case filename, encryptedFilename
        case payloadOriginalBytes, payloadStoredBytes, payloadCompressed, payloadCodec, payload
    }

    init(version: Int, createdAt: Date, kdfIterations: Int, salt: String,
         filenameEncrypted: Bool, filename: String?, encryptedFilename: String?,
         payloadOriginalBytes: Int, payloadStoredBytes: Int, payloadCompressed: Bool,
         payloadCodec: String?, payload: String) {
        self.version = version
        self.createdAt = createdAt
        self.kdfIterations = kdfIterations
        self.salt = salt
        self.filenameEncrypted = filenameEncrypted
        self.filename = filename
        self.encryptedFilename = encryptedFilename
        self.payloadOriginalBytes = payloadOriginalBytes
        self.payloadStoredBytes = payloadStoredBytes
        self.payloadCompressed = payloadCompressed
        self.payloadCodec = payloadCodec
        self.payload = payload
    }

    func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(version, forKey: .version)
        try c.encode(createdAt, forKey: .createdAt)
        try c.encode(kdfIterations, forKey: .kdfIterations)
        try c.encode(salt, forKey: .salt)
        try c.encode(filenameEncrypted, forKey: .filenameEncrypted)
        try c.encodeIfPresent(filename, forKey: .filename)
        try c.encodeIfPresent(encryptedFilename, forKey: .encryptedFilename)
        try c.encode(payloadOriginalBytes, forKey: .payloadOriginalBytes)
        try c.encode(payloadStoredBytes, forKey: .payloadStoredBytes)
        try c.encode(payloadCompressed, forKey: .payloadCompressed)
        try c.encodeIfPresent(payloadCodec, forKey: .payloadCodec)
        try c.encode(payload, forKey: .payload)
    }

    init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        version = try c.decode(Int.self, forKey: .version)
        createdAt = try c.decode(Date.self, forKey: .createdAt)
        kdfIterations = try c.decode(Int.self, forKey: .kdfIterations)
        salt = try c.decode(String.self, forKey: .salt)
        filenameEncrypted = try c.decode(Bool.self, forKey: .filenameEncrypted)
        filename = try c.decodeIfPresent(String.self, forKey: .filename)
        encryptedFilename = try c.decodeIfPresent(String.self, forKey: .encryptedFilename)
        payloadOriginalBytes = try c.decode(Int.self, forKey: .payloadOriginalBytes)
        payloadStoredBytes = try c.decode(Int.self, forKey: .payloadStoredBytes)
        payloadCompressed = try c.decode(Bool.self, forKey: .payloadCompressed)
        payloadCodec = try c.decodeIfPresent(String.self, forKey: .payloadCodec)
        payload = try c.decode(String.self, forKey: .payload)
    }
}

// MARK: - v5 secure codec

enum EnigmaSecureCodec {

    /// Phase 2: encrypt a large file from disk without loading the full plaintext into RAM.
    static func encrypt(
        fromFile inputURL: URL,
        originalFilename: String,
        password: String,
        encryptFilename: Bool,
        iterations: Int = EnigmaCrypto.defaultIterations,
        cipherSuite: EnigmaCipherSuite = .classic
    ) throws -> EnigmaEncryptResult {
        guard !password.isEmpty else { throw EnigmaCryptoError.invalidParameters }
        let byteCount = try fileByteCount(at: inputURL)
        try EnigmaValidation.validatePayloadMetadata(originalBytes: byteCount, storedBytes: byteCount)
        let sanitized = EnigmaValidation.sanitizedFilename(originalFilename)
        let archiveVersion = resolvedSecureVersion(cipherSuite)

        let salt = EnigmaCrypto.randomSalt()
        let secrets = try EnigmaCrypto.deriveSecrets(
            password: password, salt: salt, iterations: iterations, cipherSuite: cipherSuite)

        let (packed, info) = try packPayload(from: inputURL, cipherSuite: cipherSuite)
        let machine = try CipherMachine(configuration: secrets.configuration)
        let enigmaCipher = byteCount == 0 ? "" : machine.processMessageInChunks(packed)

        let aad = payloadAAD(
            version: archiveVersion, filenameEncrypted: encryptFilename,
            plaintextFilename: encryptFilename ? nil : sanitized)
        let payloadBlob = try EnigmaCrypto.seal(
            Data(enigmaCipher.utf8), key: secrets.aesKey, nonce: EnigmaCrypto.randomNonce(), aad: aad)

        var filenameField: String?
        var encryptedFilenameField: String?
        if encryptFilename {
            let nameBlob = try EnigmaCrypto.seal(
                Data(sanitized.utf8), key: secrets.aesKey, nonce: EnigmaCrypto.randomNonce(),
                aad: nameAAD(version: archiveVersion))
            encryptedFilenameField = nameBlob.base64EncodedString()
        } else {
            filenameField = sanitized
        }

        let archive = EnigmaSecureFile(
            version: archiveVersion,
            createdAt: Date(),
            kdfIterations: iterations,
            salt: salt.base64EncodedString(),
            filenameEncrypted: encryptFilename,
            filename: filenameField,
            encryptedFilename: encryptedFilenameField,
            payloadOriginalBytes: info.originalBytes,
            payloadStoredBytes: info.storedBytes,
            payloadCompressed: info.compressed,
            payloadCodec: info.codec.jsonField,
            payload: payloadBlob.base64EncodedString()
        )

        return EnigmaEncryptResult(
            data: try serialize(archive),
            encryptedDiskFilename: randomBasename()
        )
    }

    /// Encrypt with a passphrase. Enigma (derived settings) runs first, AES-256-GCM seals the result.
    static func encrypt(
        data: Data,
        originalFilename: String,
        password: String,
        encryptFilename: Bool,
        iterations: Int = EnigmaCrypto.defaultIterations,
        cipherSuite: EnigmaCipherSuite = .classic
    ) throws -> EnigmaEncryptResult {
        guard !password.isEmpty else { throw EnigmaCryptoError.invalidParameters }
        let sanitized = EnigmaValidation.sanitizedFilename(originalFilename)
        let archiveVersion = resolvedSecureVersion(cipherSuite)

        let salt = EnigmaCrypto.randomSalt()
        let secrets = try EnigmaCrypto.deriveSecrets(
            password: password, salt: salt, iterations: iterations, cipherSuite: cipherSuite)

        // Inner Enigma layer (settings derived from the password).
        let (packed, info) = packPayload(data: data, cipherSuite: cipherSuite)
        let machine = try CipherMachine(configuration: secrets.configuration)
        let enigmaCipher = data.isEmpty ? "" : machine.processMessageInChunks(packed)

        // Outer AES-GCM layer for the payload.
        let aad = payloadAAD(
            version: archiveVersion, filenameEncrypted: encryptFilename,
            plaintextFilename: encryptFilename ? nil : sanitized)
        let payloadBlob = try EnigmaCrypto.seal(
            Data(enigmaCipher.utf8), key: secrets.aesKey, nonce: EnigmaCrypto.randomNonce(), aad: aad)

        // Filename (sealed or in the clear, per the toggle).
        var filenameField: String?
        var encryptedFilenameField: String?
        if encryptFilename {
            let nameBlob = try EnigmaCrypto.seal(
                Data(sanitized.utf8), key: secrets.aesKey, nonce: EnigmaCrypto.randomNonce(),
                aad: nameAAD(version: archiveVersion))
            encryptedFilenameField = nameBlob.base64EncodedString()
        } else {
            filenameField = sanitized
        }

        let archive = EnigmaSecureFile(
            version: archiveVersion,
            createdAt: Date(),
            kdfIterations: iterations,
            salt: salt.base64EncodedString(),
            filenameEncrypted: encryptFilename,
            filename: filenameField,
            encryptedFilename: encryptedFilenameField,
            payloadOriginalBytes: info.originalBytes,
            payloadStoredBytes: info.storedBytes,
            payloadCompressed: info.compressed,
            payloadCodec: info.codec.jsonField,
            payload: payloadBlob.base64EncodedString()
        )

        return EnigmaEncryptResult(
            data: try serialize(archive),
            encryptedDiskFilename: randomBasename()
        )
    }

    /// Decrypt a v5 file. Throws `EnigmaCryptoError.authenticationFailed` on a wrong password.
    static func decrypt(
        data: Data,
        password: String
    ) throws -> (payload: Data, filename: String, configuration: EnigmaConfiguration) {
        let archive = try decodeSecure(data)
        guard let salt = Data(base64Encoded: archive.salt) else {
            throw EnigmaFileCodecError.invalidFormat
        }
        try EnigmaValidation.validateKdfIterations(archive.kdfIterations)
        let suite = cipherSuite(for: archive.version)
        let secrets = try EnigmaCrypto.deriveSecrets(
            password: password, salt: salt, iterations: archive.kdfIterations, cipherSuite: suite)

        // Filename.
        let filename: String
        if archive.filenameEncrypted {
            guard let encName = archive.encryptedFilename,
                  let nameBlob = Data(base64Encoded: encName) else {
                throw EnigmaFileCodecError.corruptFilename
            }
            let nameBytes = try EnigmaCrypto.open(
                nameBlob, key: secrets.aesKey, aad: nameAAD(version: archive.version))
            guard let name = String(data: nameBytes, encoding: .utf8) else {
                throw EnigmaFileCodecError.corruptFilename
            }
            filename = EnigmaValidation.sanitizedFilename(name)
        } else {
            filename = EnigmaValidation.sanitizedFilename(archive.filename ?? "decrypted-file")
        }

        // Payload — AES-GCM verifies the password (and bound filename) before Enigma runs.
        let aad = payloadAAD(
            version: archive.version,
            filenameEncrypted: archive.filenameEncrypted,
            plaintextFilename: archive.filenameEncrypted ? nil : archive.filename)
        guard let payloadBlob = Data(base64Encoded: archive.payload) else {
            throw EnigmaFileCodecError.corruptPayload
        }
        let enigmaCipherBytes = try EnigmaCrypto.open(payloadBlob, key: secrets.aesKey, aad: aad)
        let enigmaCipher = String(data: enigmaCipherBytes, encoding: .utf8) ?? ""
        let compact = compactCiphertext(enigmaCipher, suite: suite)

        if archive.payloadOriginalBytes == 0 && compact.isEmpty {
            return (Data(), filename, secrets.configuration)
        }
        let machine = try CipherMachine(configuration: secrets.configuration)
        let packed = machine.processMessageInChunks(String(compact))
        let info = EnigmaStreamCodec.StreamInfo(
            originalBytes: archive.payloadOriginalBytes,
            storedBytes: archive.payloadStoredBytes,
            codec: try PayloadCodec.resolve(
                codecField: archive.payloadCodec,
                legacyCompressed: archive.payloadCompressed
            )
        )
        let payload = try unpackPayload(packed, info: info, suite: suite)
        return (payload, filename, secrets.configuration)
    }

    /// Phase 2: read archive metadata for the save dialog without decoding the payload.
    static func decryptPreview(
        data: Data,
        password: String
    ) throws -> (filename: String, configuration: EnigmaConfiguration, payloadOriginalBytes: Int) {
        let archive = try decodeSecure(data)
        guard let salt = Data(base64Encoded: archive.salt) else {
            throw EnigmaFileCodecError.invalidFormat
        }
        try EnigmaValidation.validateKdfIterations(archive.kdfIterations)
        let suite = cipherSuite(for: archive.version)
        let secrets = try EnigmaCrypto.deriveSecrets(
            password: password, salt: salt, iterations: archive.kdfIterations, cipherSuite: suite)

        let filename: String
        if archive.filenameEncrypted {
            guard let encName = archive.encryptedFilename,
                  let nameBlob = Data(base64Encoded: encName) else {
                throw EnigmaFileCodecError.corruptFilename
            }
            let nameBytes = try EnigmaCrypto.open(
                nameBlob, key: secrets.aesKey, aad: nameAAD(version: archive.version))
            guard let name = String(data: nameBytes, encoding: .utf8) else {
                throw EnigmaFileCodecError.corruptFilename
            }
            filename = EnigmaValidation.sanitizedFilename(name)
        } else {
            filename = EnigmaValidation.sanitizedFilename(archive.filename ?? "decrypted-file")
        }

        return (filename, secrets.configuration, archive.payloadOriginalBytes)
    }

    /// Phase 2: decrypt the payload directly to disk for large secure single-file archives.
    static func decryptPayloadToFile(
        data: Data,
        password: String,
        destination: URL,
        cancellation: OperationCancellation? = nil
    ) throws -> (filename: String, configuration: EnigmaConfiguration, byteCount: Int) {
        try OperationCancel.check(cancellation)
        let archive = try decodeSecure(data)
        guard let salt = Data(base64Encoded: archive.salt) else {
            throw EnigmaFileCodecError.invalidFormat
        }
        try EnigmaValidation.validateKdfIterations(archive.kdfIterations)
        let suite = cipherSuite(for: archive.version)
        let secrets = try EnigmaCrypto.deriveSecrets(
            password: password, salt: salt, iterations: archive.kdfIterations, cipherSuite: suite)

        let filename: String
        if archive.filenameEncrypted {
            guard let encName = archive.encryptedFilename,
                  let nameBlob = Data(base64Encoded: encName) else {
                throw EnigmaFileCodecError.corruptFilename
            }
            let nameBytes = try EnigmaCrypto.open(
                nameBlob, key: secrets.aesKey, aad: nameAAD(version: archive.version))
            guard let name = String(data: nameBytes, encoding: .utf8) else {
                throw EnigmaFileCodecError.corruptFilename
            }
            filename = EnigmaValidation.sanitizedFilename(name)
        } else {
            filename = EnigmaValidation.sanitizedFilename(archive.filename ?? "decrypted-file")
        }

        let aad = payloadAAD(
            version: archive.version,
            filenameEncrypted: archive.filenameEncrypted,
            plaintextFilename: archive.filenameEncrypted ? nil : archive.filename)
        guard let payloadBlob = Data(base64Encoded: archive.payload) else {
            throw EnigmaFileCodecError.corruptPayload
        }
        let enigmaCipherBytes = try EnigmaCrypto.open(payloadBlob, key: secrets.aesKey, aad: aad)
        let enigmaCipher = String(data: enigmaCipherBytes, encoding: .utf8) ?? ""
        let compact = compactCiphertext(enigmaCipher, suite: suite)

        if archive.payloadOriginalBytes == 0 && compact.isEmpty {
            FileManager.default.createFile(atPath: destination.path, contents: Data(), attributes: nil)
            return (filename, secrets.configuration, 0)
        }

        try OperationCancel.check(cancellation)
        let machine = try CipherMachine(configuration: secrets.configuration)
        let packed = machine.processMessageInChunks(String(compact))
        let info = EnigmaStreamCodec.StreamInfo(
            originalBytes: archive.payloadOriginalBytes,
            storedBytes: archive.payloadStoredBytes,
            codec: try PayloadCodec.resolve(
                codecField: archive.payloadCodec,
                legacyCompressed: archive.payloadCompressed
            )
        )

        if EnigmaStreamCodec.shouldPackInChunks(byteCount: archive.payloadOriginalBytes) {
            if EnigmaStreamCodec.shouldStreamLetterPipeline(byteCount: archive.payloadOriginalBytes) {
                let fm = FileManager.default
                let lettersURL = fm.temporaryDirectory.appendingPathComponent("ev-letters-\(UUID().uuidString)")
                defer { try? fm.removeItem(at: lettersURL) }
                try packed.write(to: lettersURL, atomically: true, encoding: .utf8)
                if suite == .alpha36 {
                    try EnigmaStreamCodec.unpackFromSymbolFile(
                        at: lettersURL, info: info, destination: destination, cancellation: cancellation)
                } else {
                    try EnigmaStreamCodec.unpackFromLetterFile(
                        at: lettersURL, info: info, destination: destination, cancellation: cancellation)
                }
            } else if suite == .alpha36 {
                let payload = try EnigmaStreamCodec.unpackAlpha36(packed, info: info)
                try payload.write(to: destination, options: .atomic)
            } else {
                try EnigmaStreamCodec.unpackToFile(packed, info: info, destination: destination)
            }
            return (filename, secrets.configuration, archive.payloadOriginalBytes)
        }

        try OperationCancel.check(cancellation)
        let payload = try unpackPayload(packed, info: info, suite: suite)
        try payload.write(to: destination, options: .atomic)
        return (filename, secrets.configuration, payload.count)
    }

    private static func fileByteCount(at url: URL) throws -> Int {
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        guard let size = attrs[.size] as? NSNumber else {
            throw EnigmaFileCodecError.unreadableFile(url.lastPathComponent)
        }
        return size.intValue
    }

    /// True if `data` is a v5 or v13 secure single-file archive.
    static func isSecure(_ data: Data) -> Bool {
        guard let version = try? peekVersion(data) else { return false }
        return version == EnigmaSecureFile.currentVersion || version == EnigmaSecureFile.alpha36Version
    }

    static func peekVersion(_ data: Data) throws -> Int {
        try splitHeader(data).version
    }

    // MARK: - Suite helpers

    private static func resolvedSecureVersion(_ suite: EnigmaCipherSuite) -> Int {
        suite == .alpha36 ? EnigmaSecureFile.alpha36Version : EnigmaSecureFile.currentVersion
    }

    private static func cipherSuite(for version: Int) -> EnigmaCipherSuite {
        version == EnigmaSecureFile.alpha36Version ? .alpha36 : .classic
    }

    private static func packPayload(data: Data, cipherSuite: EnigmaCipherSuite) -> (String, EnigmaStreamCodec.StreamInfo) {
        cipherSuite == .alpha36
            ? EnigmaStreamCodec.packAlpha36(data)
            : EnigmaStreamCodec.pack(data)
    }

    private static func packPayload(from url: URL, cipherSuite: EnigmaCipherSuite) throws -> (String, EnigmaStreamCodec.StreamInfo) {
        cipherSuite == .alpha36
            ? try EnigmaStreamCodec.packAlpha36File(at: url)
            : try EnigmaStreamCodec.packFile(at: url)
    }

    private static func unpackPayload(
        _ symbols: String,
        info: EnigmaStreamCodec.StreamInfo,
        suite: EnigmaCipherSuite
    ) throws -> Data {
        suite == .alpha36
            ? try EnigmaStreamCodec.unpackAlpha36(symbols, info: info)
            : try EnigmaStreamCodec.unpack(symbols, info: info)
    }

    private static func compactCiphertext(_ text: String, suite: EnigmaCipherSuite) -> [Character] {
        suite == .alpha36
            ? text.filter { Alpha36Symbols.isValidSymbol($0) }
            : text.filter(\.isLetter)
    }

    // MARK: - AAD

    private static func nameAAD(version: Int) -> Data {
        Data("EVv\(version)-name".utf8)
    }

    private static func payloadAAD(version: Int, filenameEncrypted: Bool, plaintextFilename: String?) -> Data {
        var aad = Data("EVv\(version)".utf8)
        aad.append(filenameEncrypted ? 1 : 0)
        if !filenameEncrypted, let name = plaintextFilename {
            aad.append(Data(name.utf8))
        }
        return aad
    }

    private static func randomBasename(length: Int = 24) -> String {
        String((0..<length).map { _ in
            Character(UnicodeScalar(65 + UInt8(Int.random(in: 0..<26))))
        })
    }

    // MARK: - Header + serialization

    private static func serialize(_ archive: EnigmaSecureFile) throws -> Data {
        let json = try EnigmaArchiveJson.makeEncoder().encode(archive)
        return EnigmaArchiveJson.wrap(version: archive.version, json: json)
    }

    private static func decodeSecure(_ data: Data) throws -> EnigmaSecureFile {
        try EnigmaValidation.validateArchiveDataSize(data.count)
        let (headerVersion, json) = try splitHeader(data)
        guard headerVersion == EnigmaSecureFile.currentVersion
                || headerVersion == EnigmaSecureFile.alpha36Version else {
            throw EnigmaFileCodecError.unsupportedVersion(headerVersion)
        }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let archive: EnigmaSecureFile
        do {
            archive = try decoder.decode(EnigmaSecureFile.self, from: json)
        } catch {
            throw EnigmaFileCodecError.invalidFormat
        }
        guard archive.version == headerVersion,
              archive.version == EnigmaSecureFile.currentVersion
                || archive.version == EnigmaSecureFile.alpha36Version else {
            throw EnigmaFileCodecError.invalidFormat
        }
        if archive.filenameEncrypted {
            guard archive.encryptedFilename != nil else { throw EnigmaFileCodecError.invalidFormat }
        } else {
            guard archive.filename != nil else { throw EnigmaFileCodecError.invalidFormat }
        }
        return archive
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
