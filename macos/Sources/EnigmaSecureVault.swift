import Foundation
import CryptoKit
import CommonCrypto
import Security
// Argon2id comes from the CArgon2 module vendored under Sources/CArgon2.
// The build compiles argon2.c and exposes the module via -I Sources/CArgon2/include.
import CArgon2

/// EnigmaVault secure mode (no Enigma). AES-256-GCM under an Argon2id-derived
/// key, wire-compatible with Enclave 1.7 (ENCLAVE1 v5 / ENCLPKG1 v1) so secure
/// .enigma and .enclave archives interoperate. See FORMAT-SECURE.md.
///
/// This is a faithful adaptation of Enclave's verified, cross-platform core. The
/// only behavioural change is that new archives live under the .enigma extension
/// and coexist with classic Enigma formats via `SecureArchiveRouter`.
enum SecureVaultError: LocalizedError {
    case invalidFormat, unsupportedVersion(UInt8), unsupportedKDF(UInt8)
    case wrongPassword, emptyPassword, payloadTooLarge, keyDerivationFailed
    var errorDescription: String? {
        switch self {
        case .invalidFormat: return "Not a valid secure archive."
        case .unsupportedVersion(let v): return "Unsupported secure version: \(v)."
        case .unsupportedKDF(let id): return "Unsupported key-derivation algorithm: \(id)."
        case .wrongPassword: return "Decryption failed. Check the password."
        case .emptyPassword: return "A password is required."
        case .payloadTooLarge: return "The file exceeds the maximum supported size."
        case .keyDerivationFailed: return "Key derivation failed."
        }
    }
}

// MARK: - KDF parameters (self-describing header block)

enum KDFParams {
    case pbkdf2(iterations: UInt32)
    case argon2id(memoryKiB: UInt32, iterations: UInt32, parallelism: UInt8)

    static let argon2idDefault = KDFParams.argon2id(memoryKiB: 65_536, iterations: 3, parallelism: 1)
    static let pbkdf2Default = KDFParams.pbkdf2(iterations: 600_000)

    var id: UInt8 { if case .pbkdf2 = self { return 1 } else { return 2 } }

    func encodeBody() -> Data {
        switch self {
        case .pbkdf2(let it): return SecureVault.uint32BE(it)
        case .argon2id(let m, let it, let p):
            var d = SecureVault.uint32BE(m); d.append(SecureVault.uint32BE(it)); d.append(p); return d
        }
    }

    static func decode(id: UInt8, body: Data) throws -> KDFParams {
        let b = [UInt8](body)
        switch id {
        case 1:
            guard b.count == 4 else { throw SecureVaultError.invalidFormat }
            let it = SecureVault.readUInt32BE(b, 0)
            guard it >= 1, it <= 100_000_000 else { throw SecureVaultError.invalidFormat }
            return .pbkdf2(iterations: it)
        case 2:
            guard b.count == 9 else { throw SecureVaultError.invalidFormat }
            let m = SecureVault.readUInt32BE(b, 0), it = SecureVault.readUInt32BE(b, 4), p = b[8]
            guard it >= 1, it <= 64, m >= 8, m <= 4_194_304, p >= 1, p <= 8 else { throw SecureVaultError.invalidFormat }
            return .argon2id(memoryKiB: m, iterations: it, parallelism: p)
        default: throw SecureVaultError.unsupportedKDF(id)
        }
    }
}

// MARK: - Core

enum SecureVault {
    static let magic = Data("ENCLAVE1".utf8)
    static let version: UInt8 = 5
    static let flagEncryptFilename: UInt8 = 1
    static let saltLen = 32, nonceLen = 12, tagLen = 16
    static let minSealed = 12 + 16

    // ---- byte helpers ----
    static func uint32BE(_ v: UInt32) -> Data { withUnsafeBytes(of: v.bigEndian) { Data($0) } }
    static func uint64BE(_ v: UInt64) -> Data { withUnsafeBytes(of: v.bigEndian) { Data($0) } }
    static func readUInt32BE(_ b: [UInt8], _ o: Int) -> UInt32 {
        (UInt32(b[o]) << 24)|(UInt32(b[o+1]) << 16)|(UInt32(b[o+2]) << 8)|UInt32(b[o+3])
    }

    // ---- key derivation ----
    static func deriveKey(_ password: String, salt: Data, kdf: KDFParams) throws -> SymmetricKey {
        let pwd = [UInt8](password.utf8), s = [UInt8](salt)
        switch kdf {
        case .pbkdf2(let iters):
            var out = [UInt8](repeating: 0, count: 32)
            let st = out.withUnsafeMutableBufferPointer { o in
                s.withUnsafeBufferPointer { sp in
                    CCKeyDerivationPBKDF(CCPBKDFAlgorithm(kCCPBKDF2),
                        password, pwd.count, sp.baseAddress, sp.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256), UInt32(iters),
                        o.baseAddress, o.count)
                }
            }
            guard st == Int32(kCCSuccess) else { throw SecureVaultError.keyDerivationFailed }
            return SymmetricKey(data: Data(out))
        case .argon2id(let mem, let iters, let par):
            var out = [UInt8](repeating: 0, count: 32)
            // enclave_argon2id_raw(pwd, pwdlen, salt, saltlen, t_cost, m_cost_kib, parallelism, out, outlen)
            let rc = out.withUnsafeMutableBufferPointer { o in
                s.withUnsafeBufferPointer { sp in
                    pwd.withUnsafeBufferPointer { pp in
                        enclave_argon2id_raw(
                            pp.baseAddress, pp.count,
                            sp.baseAddress, sp.count,
                            iters, mem, UInt32(par),
                            o.baseAddress, o.count)
                    }
                }
            }
            guard rc == 0 else { throw SecureVaultError.keyDerivationFailed }
            return SymmetricKey(data: Data(out))
        }
    }

    // ---- AES-256-GCM: nonce(12) || ciphertext || tag(16) ----
    static func seal(_ pt: Data, key: SymmetricKey, aad: Data) throws -> Data {
        let nonce = try AES.GCM.Nonce(data: randomBytes(nonceLen))
        let box = try AES.GCM.seal(pt, using: key, nonce: nonce, authenticating: aad)
        return Data(nonce) + box.ciphertext + box.tag
    }
    static func open(_ blob: Data, key: SymmetricKey, aad: Data) throws -> Data {
        guard blob.count >= minSealed else { throw SecureVaultError.wrongPassword }
        let nonce = try AES.GCM.Nonce(data: blob.prefix(nonceLen))
        let ct = blob[(blob.startIndex+nonceLen)..<(blob.endIndex-tagLen)]
        let tag = blob.suffix(tagLen)
        do {
            let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ct, tag: tag)
            return try AES.GCM.open(box, using: key, authenticating: aad)
        } catch { throw SecureVaultError.wrongPassword }
    }

    static func randomBytes(_ n: Int) -> Data {
        var d = Data(count: n)
        _ = d.withUnsafeMutableBytes { SecRandomCopyBytes(kSecRandomDefault, n, $0.baseAddress!) }
        return d
    }

    // ---- single-file encrypt / decrypt ----
    static func encrypt(_ data: Data, filename: String, password: String,
                        encryptFilename: Bool = true, kdf: KDFParams = .argon2idDefault) throws -> Data {
        guard !password.trimmingCharacters(in: .whitespaces).isEmpty else { throw SecureVaultError.emptyPassword }
        let salt = randomBytes(saltLen)
        let key = try deriveKey(password, salt: salt, kdf: kdf)

        var header = Data()
        header.append(magic); header.append(version)
        header.append(encryptFilename ? flagEncryptFilename : 0)
        header.append(kdf.id)
        let body = kdf.encodeBody(); header.append(UInt8(body.count)); header.append(body)
        header.append(salt)

        let nameData = Data(filename.utf8)
        let filenameBlob = encryptFilename ? try seal(nameData, key: key, aad: header) : nameData
        let contentBlob = try seal(data, key: key, aad: header + filenameBlob)

        var out = header
        out.append(uint32BE(UInt32(filenameBlob.count))); out.append(filenameBlob)
        out.append(uint32BE(UInt32(contentBlob.count))); out.append(contentBlob)
        return out
    }

    static func decrypt(_ data: Data, password: String) throws -> (payload: Data, filename: String) {
        guard !password.trimmingCharacters(in: .whitespaces).isEmpty else { throw SecureVaultError.emptyPassword }
        let b = [UInt8](data)
        guard data.count >= magic.count + 1, data.prefix(magic.count) == magic else { throw SecureVaultError.invalidFormat }
        var off = magic.count
        guard b[off] == version else { throw SecureVaultError.unsupportedVersion(b[off]) }; off += 1
        let flags = b[off]; off += 1
        guard flags & ~flagEncryptFilename == 0 else { throw SecureVaultError.invalidFormat }
        let encName = flags & flagEncryptFilename != 0
        let kdfId = b[off]; off += 1
        let bodyLen = Int(b[off]); off += 1
        let body = data.subdata(in: (data.startIndex+off)..<(data.startIndex+off+bodyLen)); off += bodyLen
        let kdf = try KDFParams.decode(id: kdfId, body: body)
        let salt = data.subdata(in: (data.startIndex+off)..<(data.startIndex+off+saltLen)); off += saltLen
        let header = data.prefix(off)
        let key = try deriveKey(password, salt: salt, kdf: kdf)

        func readBlob() throws -> Data {
            guard off + 4 <= data.count else { throw SecureVaultError.invalidFormat }
            let len = Int(readUInt32BE(b, off)); off += 4
            guard off + len <= data.count else { throw SecureVaultError.invalidFormat }
            let blob = data.subdata(in: (data.startIndex+off)..<(data.startIndex+off+len)); off += len
            return blob
        }
        let filenameBlob = try readBlob()
        let filename = encName ? String(decoding: try open(filenameBlob, key: key, aad: Data(header)), as: UTF8.self)
                               : String(decoding: filenameBlob, as: UTF8.self)
        let contentBlob = try readBlob()
        let payload = try open(contentBlob, key: key, aad: Data(header) + filenameBlob)
        guard off == data.count else { throw SecureVaultError.invalidFormat }
        return (payload, filename)
    }
}

// MARK: - Folder bundle (ENCLPKG1)

enum SecureFolder {
    static let magic = Data("ENCLPKG1".utf8)
    static let version: UInt8 = 1

    static func pack(_ entries: [(path: String, data: Data)]) -> Data {
        let sorted = entries.sorted { $0.path < $1.path }
        var out = magic; out.append(version); out.append(SecureVault.uint32BE(UInt32(sorted.count)))
        for e in sorted {
            let p = Data(e.path.utf8)
            out.append(SecureVault.uint32BE(UInt32(p.count))); out.append(p)
            out.append(SecureVault.uint64BE(UInt64(e.data.count))); out.append(e.data)
        }
        return out
    }

    static func unpack(_ payload: Data) throws -> [(path: String, data: Data)] {
        let b = [UInt8](payload); var off = 0
        guard payload.prefix(magic.count) == magic else { throw SecureVaultError.invalidFormat }
        off = magic.count
        guard b[off] == version else { throw SecureVaultError.invalidFormat }; off += 1
        let count = Int(SecureVault.readUInt32BE(b, off)); off += 4
        var result: [(String, Data)] = []
        for _ in 0..<count {
            let plen = Int(SecureVault.readUInt32BE(b, off)); off += 4
            let path = String(decoding: payload.subdata(in: (payload.startIndex+off)..<(payload.startIndex+off+plen)), as: UTF8.self); off += plen
            var flen = 0; for i in 0..<8 { flen = (flen << 8) | Int(b[off+i]) }; off += 8
            let fdata = payload.subdata(in: (payload.startIndex+off)..<(payload.startIndex+off+flen)); off += flen
            result.append((path, fdata))
        }
        return result
    }
}

// MARK: - Router: lets secure archives coexist with classic Enigma in one .enigma reader

enum SecureArchiveRouter {
    /// True if the bytes are a new-secure archive (as opposed to a classic
    /// `ENIGMAVAULT vN` text archive). Call this first in the open path.
    static func isSecureArchive(_ data: Data) -> Bool { data.prefix(SecureVault.magic.count) == SecureVault.magic }
}

// MARK: - UI helpers (2.6.0 integration)

extension SecureArchiveRouter {
    /// Peek the first bytes of a file without loading it all.
    static func fileIsSecureVault(at url: URL) -> Bool {
        guard let fh = try? FileHandle(forReadingFrom: url) else { return false }
        defer { try? fh.close() }
        let head = (try? fh.read(upToCount: SecureVault.magic.count)) ?? Data()
        return head == SecureVault.magic
    }
}

enum SecureVaultUI {
    /// Cosmetic on-disk basename suggestion (user can rename in the save panel).
    static func suggestedBasename(originalName: String, hideName: Bool) -> String {
        if hideName {
            let seed = Data((originalName + UUID().uuidString).utf8)
            return SHA256.hash(data: seed).map { String(format: "%02x", $0) }.joined().prefix(32).description
        }
        let base = (originalName as NSString).lastPathComponent
        let safe = base.isEmpty ? "file" : base
        return safe + ".enigma-secure"
    }

    /// Enumerate a directory into (relative-path, data) entries for folder encryption.
    /// Skips symlinks and dotfiles, '/'-separated relative paths, ordinal-sorted.
    static func folderEntries(at root: URL) throws -> [(path: String, data: Data)] {
        let fm = FileManager.default
        var out: [(String, Data)] = []
        let rootPath = root.standardizedFileURL.path
        guard let en = fm.enumerator(at: root, includingPropertiesForKeys: [.isRegularFileKey, .isSymbolicLinkKey],
                                     options: [.skipsHiddenFiles]) else { return out }
        for case let fileURL as URL in en {
            let vals = try fileURL.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey])
            if vals.isSymbolicLink == true { continue }
            guard vals.isRegularFile == true else { continue }
            let full = fileURL.standardizedFileURL.path
            guard full.hasPrefix(rootPath + "/") else { continue }
            let rel = String(full.dropFirst(rootPath.count + 1))
            out.append((rel, try Data(contentsOf: fileURL)))
        }
        return out.sorted { $0.0 < $1.0 }
    }

    /// True if a decrypted payload is a folder bundle.
    static func payloadIsFolder(_ data: Data) -> Bool { data.prefix(SecureFolder.magic.count) == SecureFolder.magic }

    /// Write folder entries under `destination`, rejecting path escape. Returns count.
    @discardableResult
    static func writeFolder(_ entries: [(path: String, data: Data)], to destination: URL) throws -> Int {
        let fm = FileManager.default
        let destPath = destination.standardizedFileURL.path
        try fm.createDirectory(at: destination, withIntermediateDirectories: true)
        var written = 0
        for (rel, bytes) in entries {
            let comps = rel.split(separator: "/").map(String.init)
            if comps.contains("..") || comps.contains(".") || comps.isEmpty { continue }
            let target = destination.appendingPathComponent(comps.joined(separator: "/"))
            guard target.standardizedFileURL.path.hasPrefix(destPath + "/") else { continue }
            try fm.createDirectory(at: target.deletingLastPathComponent(), withIntermediateDirectories: true)
            try bytes.write(to: target)
            written += 1
        }
        return written
    }
}
