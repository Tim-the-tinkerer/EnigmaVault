import Foundation
import CommonCrypto
import CryptoKit

/// Step 1 of secure mode (Option B): password-derived key material, deterministic
/// derivation of the Enigma machine settings from that password, and AES-256-GCM
/// sealing of the payload. The Enigma still runs on every file (see the file codec);
/// AES-GCM is what actually protects and authenticates the result.
///
/// The settings-derivation algorithm is byte-for-byte identical to the C#
/// `EnigmaCrypto`, so a file sealed on one platform derives the same machine on the
/// other. See the known-answer tests for the pinned vectors.
enum EnigmaCryptoError: LocalizedError {
    case invalidParameters
    case keyDerivationFailed
    case authenticationFailed

    var errorDescription: String? {
        switch self {
        case .invalidParameters: return "Invalid key-derivation parameters."
        case .keyDerivationFailed: return "Failed to derive a key from the password."
        case .authenticationFailed: return "Incorrect password or corrupted file."
        }
    }
}

enum EnigmaCrypto {
    static let aesKeyBytes = 32       // AES-256
    static let seedBytes = 32         // seed for machine-settings derivation
    static let saltBytes = 16
    static let nonceBytes = 12        // AES-GCM standard nonce
    static let tagBytes = 16
    static let defaultIterations = 600_000

    struct DerivedSecrets {
        let aesKey: SymmetricKey
        let configuration: EnigmaConfiguration
    }

    // MARK: - Randomness (CSPRNG)

    static func randomBytes(_ count: Int) -> Data {
        var rng = SystemRandomNumberGenerator()   // cryptographically secure on Apple platforms
        var data = Data(count: count)
        for i in 0..<count { data[i] = UInt8.random(in: UInt8.min...UInt8.max, using: &rng) }
        return data
    }
    static func randomSalt() -> Data { randomBytes(saltBytes) }
    static func randomNonce() -> Data { randomBytes(nonceBytes) }

    // MARK: - PBKDF2-HMAC-SHA256 -> 64 bytes (32 AES key || 32 seed)

    static func deriveKeyMaterial(password: String, salt: Data, iterations: Int) throws -> Data {
        try EnigmaValidation.validateKdfIterations(iterations)
        guard !salt.isEmpty else { throw EnigmaCryptoError.invalidParameters }
        let passwordBytes = Array(password.utf8)
        let saltBytes = Array(salt)
        var output = [UInt8](repeating: 0, count: aesKeyBytes + seedBytes)

        let status: Int32 = output.withUnsafeMutableBufferPointer { outPtr in
            saltBytes.withUnsafeBufferPointer { saltPtr in
                passwordBytes.withUnsafeBufferPointer { pwPtr in
                    CCKeyDerivationPBKDF(
                        CCPBKDFAlgorithm(kCCPBKDF2),
                        pwPtr.baseAddress.map { UnsafeRawPointer($0).assumingMemoryBound(to: CChar.self) },
                        pwPtr.count,
                        saltPtr.baseAddress,
                        saltPtr.count,
                        CCPseudoRandomAlgorithm(kCCPRFHmacAlgSHA256),
                        UInt32(iterations),
                        outPtr.baseAddress,
                        outPtr.count
                    )
                }
            }
        }
        guard status == Int32(kCCSuccess) else { throw EnigmaCryptoError.keyDerivationFailed }
        return Data(output)
    }

    static func deriveSecrets(
        password: String,
        salt: Data,
        iterations: Int,
        cipherSuite: EnigmaCipherSuite = .classic
    ) throws -> DerivedSecrets {
        let material = try deriveKeyMaterial(password: password, salt: salt, iterations: iterations)
        let keyData = material.prefix(aesKeyBytes)
        let seed = Data(material.suffix(seedBytes))
        let configuration: EnigmaConfiguration
        switch cipherSuite {
        case .classic:
            configuration = try deriveConfiguration(seed: seed)
        case .alpha36:
            configuration = try deriveConfigurationAlpha36(seed: seed)
        case .ascii:
            configuration = try deriveConfigurationAscii94(seed: seed)
        }
        return DerivedSecrets(aesKey: SymmetricKey(data: keyData), configuration: configuration)
    }

    // MARK: - Deterministic machine settings from the 32-byte seed

    static func deriveConfiguration(seed: Data) throws -> EnigmaConfiguration {
        let stream = SeedStream(seed: seed)
        let (rotorNames, reflector) = deriveM4RotorsAndReflector(stream: stream)

        let rings = String((0..<4).map { _ in letter(stream.nextRandom(26)) })
        let positions = String((0..<4).map { _ in letter(stream.nextRandom(26)) })

        var alphabet = (0..<26).map { letter($0) }
        shuffle(&alphabet, stream)
        var plugPairs: [String] = []
        plugPairs.reserveCapacity(10)
        for k in 0..<10 {
            let pair = [alphabet[2 * k], alphabet[2 * k + 1]].sorted()
            plugPairs.append(String(pair))
        }

        let configuration = EnigmaConfiguration(
            mode: .m4,
            rotorNames: rotorNames,
            reflector: reflector,
            rings: rings,
            positions: positions,
            plugPairs: plugPairs
        )
        return try configuration.validated()
    }

    /// Password-derived M4 settings for Alpha-36 secure archives (v13–v15).
    /// Same rotor/reflector selection stream as classic, but rings/positions/plugs use 36 symbols.
    static func deriveConfigurationAlpha36(seed: Data) throws -> EnigmaConfiguration {
        let stream = SeedStream(seed: seed)
        let (rotorNames, reflector) = deriveM4RotorsAndReflector(stream: stream)

        let rings = String((0..<4).map { _ in Alpha36Symbols.indexToChar(stream.nextRandom(36)) })
        let positions = String((0..<4).map { _ in Alpha36Symbols.indexToChar(stream.nextRandom(36)) })

        var alphabet = (0..<36).map { Alpha36Symbols.indexToChar($0) }
        shuffle(&alphabet, stream)
        var plugPairs: [String] = []
        plugPairs.reserveCapacity(10)
        for k in 0..<10 {
            let a = alphabet[2 * k]
            let b = alphabet[2 * k + 1]
            let ia = Alpha36Symbols.charToIndex(a)!
            let ib = Alpha36Symbols.charToIndex(b)!
            plugPairs.append(ia < ib ? String([a, b]) : String([b, a]))
        }

        let configuration = EnigmaConfiguration(
            cipherSuite: .alpha36,
            mode: .m4,
            rotorNames: rotorNames,
            reflector: reflector,
            rings: rings,
            positions: positions,
            plugPairs: plugPairs
        )
        return try configuration.validated()
    }

    /// Password-derived M4 settings for ASCII-94 (reserved; keyless uses explicit config).
    static func deriveConfigurationAscii94(seed: Data) throws -> EnigmaConfiguration {
        let stream = SeedStream(seed: seed)
        let (rotorNames, reflector) = deriveM4RotorsAndReflector(stream: stream)
        let n = Ascii94Symbols.alphabetSize

        let rings = String((0..<4).map { _ in Ascii94Symbols.indexToChar(stream.nextRandom(n)) })
        let positions = String((0..<4).map { _ in Ascii94Symbols.indexToChar(stream.nextRandom(n)) })

        var alphabet = (0..<n).map { Ascii94Symbols.indexToChar($0) }
        shuffle(&alphabet, stream)
        var plugPairs: [String] = []
        plugPairs.reserveCapacity(10)
        for k in 0..<10 {
            let a = alphabet[2 * k]
            let b = alphabet[2 * k + 1]
            let ia = Ascii94Symbols.charToIndex(a)!
            let ib = Ascii94Symbols.charToIndex(b)!
            plugPairs.append(ia < ib ? String([a, b]) : String([b, a]))
        }

        let configuration = EnigmaConfiguration(
            cipherSuite: .ascii,
            mode: .m4,
            rotorNames: rotorNames,
            reflector: reflector,
            rings: rings,
            positions: positions,
            plugPairs: plugPairs
        )
        return try configuration.validated()
    }

    private static func deriveM4RotorsAndReflector(stream: SeedStream) -> (rotorNames: [String], reflector: String) {
        let greek = ["Beta", "Gamma"][stream.nextRandom(2)]
        var numbered = ["I", "II", "III", "IV", "V", "VI", "VII", "VIII"]
        shuffle(&numbered, stream)
        let rotorNames = [greek] + Array(numbered.prefix(3))
        let reflector = ["B-Thin", "C-Thin"][stream.nextRandom(2)]
        return (rotorNames, reflector)
    }

    private static func letter(_ index: Int) -> Character {
        Character(UnicodeScalar(65 + UInt8(index % 26)))
    }

    private static func shuffle<T>(_ array: inout [T], _ stream: SeedStream) {
        var i = array.count - 1
        while i > 0 {
            let j = stream.nextRandom(i + 1)
            array.swapAt(i, j)
            i -= 1
        }
    }

    // MARK: - AES-256-GCM (stored form: nonce(12) || ciphertext || tag(16))

    static func seal(_ plaintext: Data, key: SymmetricKey, nonce: Data, aad: Data = Data()) throws -> Data {
        guard nonce.count == nonceBytes else { throw EnigmaCryptoError.invalidParameters }
        let gcmNonce = try AES.GCM.Nonce(data: nonce)
        let box = try AES.GCM.seal(plaintext, using: key, nonce: gcmNonce, authenticating: aad)
        guard let combined = box.combined else { throw EnigmaCryptoError.keyDerivationFailed }
        return combined
    }

    static func open(_ combined: Data, key: SymmetricKey, aad: Data = Data()) throws -> Data {
        do {
            let box = try AES.GCM.SealedBox(combined: combined)
            return try AES.GCM.open(box, using: key, authenticating: aad)
        } catch {
            throw EnigmaCryptoError.authenticationFailed
        }
    }
}

/// Deterministic byte stream: SHA-256(seed || counter_LE), consumed sequentially,
/// with unbiased reduction via rejection sampling. Identical on both platforms.
final class SeedStream {
    private let seed: [UInt8]
    private var counter: UInt32 = 0
    private var buffer: [UInt8] = []
    private var position = 0

    init(seed: Data) { self.seed = [UInt8](seed) }

    func nextByte() -> UInt8 {
        if position >= buffer.count {
            var input = seed
            withUnsafeBytes(of: counter.littleEndian) { input.append(contentsOf: $0) }
            buffer = Array(SHA256.hash(data: Data(input)))
            counter &+= 1
            position = 0
        }
        let byte = buffer[position]
        position += 1
        return byte
    }

    func nextRandom(_ bound: Int) -> Int {
        precondition(bound >= 1 && bound <= 256)
        let limit = 256 - (256 % bound)
        while true {
            let value = Int(nextByte())
            if value < limit { return value % bound }
        }
    }
}
