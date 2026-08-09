import Foundation

enum EnigmaMode: String, Codable {
    case m3
    case m4
}

enum EnigmaCipherSuite: String, Codable {
    case classic
    case alpha36
    case ascii

    /// Keyless single-file format version for this suite (v3 / v10 / v16).
    var keylessSingleVersion: Int {
        switch self {
        case .classic: return 3
        case .alpha36: return 10
        case .ascii: return 16
        }
    }

    /// Keyless folder container version (v4 / v11 / v17).
    var keylessFolderVersion: Int {
        switch self {
        case .classic: return 4
        case .alpha36: return 11
        case .ascii: return 17
        }
    }

    /// Keyless hybrid streaming version (v7 / v12 / v18).
    var keylessStreamVersion: Int {
        switch self {
        case .classic: return 7
        case .alpha36: return 12
        case .ascii: return 18
        }
    }
}

struct EnigmaConfiguration: Codable, Equatable {
    var cipherSuite: EnigmaCipherSuite?
    var mode: EnigmaMode
    var rotorNames: [String]
    var reflector: String
    var rings: String
    var positions: String
    var plugPairs: [String]

    var resolvedCipherSuite: EnigmaCipherSuite {
        cipherSuite ?? .classic
    }

    var isAlpha36: Bool {
        resolvedCipherSuite == .alpha36
    }

    var isAscii: Bool {
        resolvedCipherSuite == .ascii
    }

    /// Maximum-entropy preset: M4, uncommon rotors, full plugboard, non-trivial rings/positions.
    static let maximumSecurity = EnigmaConfiguration(
        mode: .m4,
        rotorNames: ["Gamma", "VIII", "IV", "I"],
        reflector: "C-Thin",
        rings: "RNCT",
        positions: "JWMQ",
        plugPairs: ["AZ", "BY", "CX", "DW", "EV", "FU", "GT", "HS", "IR", "JQ"]
    )

    static func `default`(mode: EnigmaMode = .m4) -> EnigmaConfiguration {
        switch mode {
        case .m3:
            return EnigmaConfiguration(
                mode: .m3,
                rotorNames: ["I", "II", "III"],
                reflector: "B",
                rings: "AAA",
                positions: "AAA",
                plugPairs: []
            )
        case .m4:
            return maximumSecurity
        }
    }

    static let alpha36MaximumSecurity = EnigmaConfiguration(
        cipherSuite: .alpha36,
        mode: .m4,
        rotorNames: ["Gamma", "VIII", "IV", "I"],
        reflector: "C-Thin",
        rings: "RNCT",
        positions: "JWMQ",
        plugPairs: ["AZ", "BY", "CX", "DW", "EV", "FU", "GT", "HS", "IR", "JQ"]
    )

    static func alpha36Default(mode: EnigmaMode = .m4) -> EnigmaConfiguration {
        switch mode {
        case .m3:
            return EnigmaConfiguration(
                cipherSuite: .alpha36,
                mode: .m3,
                rotorNames: ["I", "II", "III"],
                reflector: "B",
                rings: "000",
                positions: "000",
                plugPairs: []
            )
        case .m4:
            return alpha36MaximumSecurity
        }
    }

    static let ascii94MaximumSecurity = EnigmaConfiguration(
        cipherSuite: .ascii,
        mode: .m4,
        rotorNames: ["Gamma", "VIII", "IV", "I"],
        reflector: "C-Thin",
        rings: "RNCT",
        positions: "JWMQ",
        plugPairs: ["AZ", "BY", "CX", "DW", "EV", "FU", "GT", "HS", "IR", "JQ"]
    )

    static func ascii94Default(mode: EnigmaMode = .m4) -> EnigmaConfiguration {
        switch mode {
        case .m3:
            // Index-0 symbol is '!' (printable ASCII, no space).
            return EnigmaConfiguration(
                cipherSuite: .ascii,
                mode: .m3,
                rotorNames: ["I", "II", "III"],
                reflector: "B",
                rings: "!!!",
                positions: "!!!",
                plugPairs: []
            )
        case .m4:
            return ascii94MaximumSecurity
        }
    }

    var normalized: EnigmaConfiguration {
        var copy = self
        // ASCII-94 is case-sensitive; do not force uppercase.
        if copy.resolvedCipherSuite == .ascii {
            return copy
        }
        copy.rings = copy.rings.uppercased()
        copy.positions = copy.positions.uppercased()
        copy.plugPairs = copy.plugPairs.map { $0.uppercased() }
        return copy
    }
}

final class EnigmaMachine {
    private struct Rotor {
        let forward: [Int]
        let reverse: [Int]
        let notchMask: UInt32
    }

    private static let rotorData: [String: (wiring: String, notch: String)] = [
        "I": ("EKMFLGDQVZNTOWYHXUSPAIBRCJ", "Q"),
        "II": ("AJDKSIRUXBLHWTMCQGZNPYFVOE", "E"),
        "III": ("BDFHJLCPRTXVZNYEIWGAKMUSQO", "V"),
        "IV": ("ESOVPZJAYQUIRHXLNFTGKDCMWB", "J"),
        "V": ("VZBRGITYUPSDNHLXAWMJQOFECK", "Z"),
        "VI": ("JPGVOUMFYQBENHZRDKASXLICTW", "ZM"),
        "VII": ("NZJHGRCXMYSWBOUFAIVLPEKQDT", "ZM"),
        "VIII": ("FKQHTLXOCBJSPDZRAMEWNIUYGV", "ZM"),
        "Beta": ("LEYJVCNIXWPBQMDRTAKZGFUHOS", ""),
        "Gamma": ("FSOKANUERHMBTIYCWLQPZXVGJD", "")
    ]

    private static let reflectorData: [String: String] = [
        "B": "YRUHQSLDPXNGOKMIEBFZCWVJAT",
        "C": "FVPJIAOYEDRZXWGCTKUQSBNMHL",
        "B-Thin": "ENKQAUYWJICOPBLMDXZVFTHRGS",
        "C-Thin": "RDOBJNTKVEHMLFCWZAXGYIPSUQ"
    ]

    private var mode: EnigmaMode
    private var rotorNames: [String]
    private var reflectorName: String
    private var rotors: [Rotor] = []
    private var reflector: [Int] = []
    private var rings: [Int] = []
    private var positions: [Int] = []
    private var plugboard: [Int] = Array(0..<26)

    init(configuration: EnigmaConfiguration) throws {
        let config = try configuration.validated()
        mode = config.mode
        rotorNames = config.rotorNames
        reflectorName = config.reflector
        reset(
            rotorNames: config.rotorNames,
            reflector: config.reflector,
            rings: config.rings,
            positions: config.positions
        )
        try setPlugboard(pairs: config.plugPairs)
    }

    func reset(
        rotorNames: [String],
        reflector reflectorKey: String,
        rings: String,
        positions: String
    ) {
        self.rotorNames = rotorNames
        rotors = rotorNames.map { Self.makeRotor(name: $0) }

        let fallback = rotorNames.count == 4 ? "B-Thin" : "B"
        reflectorName = Self.reflectorData[reflectorKey] != nil ? reflectorKey : fallback
        guard let refData = Self.reflectorData[reflectorName] else {
            preconditionFailure("Invalid reflector after validation/fallback: \(reflectorName)")
        }
        self.reflector = refData.map(Self.charToIndex)

        self.rings = Self.lettersToIndices(rings)
        self.positions = Self.lettersToIndices(positions)
    }

    func setPlugboard(pairs: [String]) throws {
        try EnigmaValidation.validatePlugPairs(pairs)
        plugboard = Array(0..<26)
        for pair in pairs {
            let letters = pair.uppercased().filter(\.isLetter)
            let chars = Array(letters)
            let a = Self.charToIndex(chars[0])
            let b = Self.charToIndex(chars[1])
            plugboard[a] = b
            plugboard[b] = a
        }
    }

    func currentPositions() -> String {
        positions.map(Self.indexToChar).map(String.init).joined()
    }

    func encryptLetter(_ character: Character) -> Character {
        guard character.isLetter, let scalar = character.uppercased().first else {
            return character
        }
        return Self.indexToChar(encryptLetterIndex(Self.charToIndex(scalar)))
    }

    func encryptText(_ text: String) -> String {
        text.map { encryptLetter($0) }.map(String.init).joined()
    }

    func processMessage(_ text: String) -> String {
        guard !text.isEmpty else { return "" }
        var result = ""
        result.reserveCapacity(text.count)
        for character in text {
            guard character.isASCII,
                  (character >= "A" && character <= "Z") || (character >= "a" && character <= "z") else {
                continue
            }
            let index = Self.charToIndex(Character(character.uppercased()))
            result.append(Self.indexToChar(encryptLetterIndex(index)))
        }
        return result
    }

    /// Phase 2: encrypt long letter streams without building intermediate substrings for the full payload.
    func processMessageInChunks(_ text: String, chunkSize: Int = 1_048_576) -> String {
        guard !text.isEmpty else { return "" }
        var result = ""
        result.reserveCapacity(text.count)
        var index = text.startIndex
        while index < text.endIndex {
            let end = text.index(index, offsetBy: chunkSize, limitedBy: text.endIndex) ?? text.endIndex
            appendProcessedLetters(text[index..<end], to: &result)
            index = end
        }
        return result
    }

    /// Phase 3: stream A–Z letter bytes from disk through the machine into a ciphertext file.
    func processMessageFromLetterFile(
        at url: URL,
        to output: FileHandle,
        chunkSize: Int = 1_048_576,
        onProgress: ByteProgressHandler? = nil,
        cancellation: OperationCancellation? = nil
    ) throws {
        let attrs = try FileManager.default.attributesOfItem(atPath: url.path)
        let total = Int64((attrs[.size] as? NSNumber)?.intValue ?? 0)
        let input = try FileHandle(forReadingFrom: url)
        defer { try? input.close() }
        var writeBuf = Data()
        writeBuf.reserveCapacity(65_536)
        var processed: Int64 = 0
        let tracker = ByteProgressTracker()
        while true {
            try OperationCancel.check(cancellation)
            let chunk = try input.read(upToCount: chunkSize) ?? Data()
            if chunk.isEmpty { break }
            for byte in chunk {
                guard let index = Self.letterIndex(byte) else { continue }
                writeBuf.append(UInt8(ascii: "A") + UInt8(encryptLetterIndex(index)))
                if writeBuf.count >= 65_536 {
                    output.write(writeBuf)
                    writeBuf.removeAll(keepingCapacity: true)
                }
            }
            processed += Int64(chunk.count)
            ByteProgress.report(processed, total: max(total, 1), handler: onProgress, tracker: tracker)
        }
        if !writeBuf.isEmpty { output.write(writeBuf) }
        if total > 0 {
            ByteProgress.report(total, total: total, handler: onProgress, tracker: tracker)
        }
    }

    private func encryptLetterIndex(_ signal: Int) -> Int {
        var value = plugboard[signal]
        step()
        for index in stride(from: rotors.count - 1, through: 0, by: -1) {
            value = applyRotor(value, rotor: rotors[index], position: positions[index], ring: rings[index], forward: true)
        }
        value = reflector[value]
        for index in 0..<rotors.count {
            value = applyRotor(value, rotor: rotors[index], position: positions[index], ring: rings[index], forward: false)
        }
        return plugboard[value]
    }

    private func appendProcessedLetters(_ text: String.SubSequence, to result: inout String) {
        for character in text {
            guard character.isASCII,
                  (character >= "A" && character <= "Z") || (character >= "a" && character <= "z") else {
                continue
            }
            let index = Self.charToIndex(Character(character.uppercased()))
            result.append(Self.indexToChar(encryptLetterIndex(index)))
        }
    }

    private func step() {
        let count = rotors.count
        guard count > 0 else { return }

        let stepStart = mode == .m4 ? 1 : 0

        let rightIndex = count - 1
        let middleIndex = count - 2
        let leftIndex = count - 3

        let rightPosition = positions[rightIndex]
        let middlePosition = middleIndex >= stepStart ? positions[middleIndex] : -1

        let stepMiddle = (rotors[rightIndex].notchMask & (1 << UInt32(rightPosition))) != 0
        let stepLeft = middleIndex >= stepStart
            && (rotors[middleIndex].notchMask & (1 << UInt32(middlePosition))) != 0

        positions[rightIndex] = (rightPosition + 1) % 26

        if stepMiddle, middleIndex >= stepStart {
            positions[middleIndex] = (middlePosition + 1) % 26
        }

        if stepMiddle && stepLeft, leftIndex >= stepStart {
            positions[leftIndex] = (positions[leftIndex] + 1) % 26
        } else if stepLeft && !stepMiddle, middleIndex >= stepStart, leftIndex >= stepStart {
            positions[leftIndex] = (positions[leftIndex] + 1) % 26
            positions[middleIndex] = (positions[middleIndex] + 1) % 26
        }
    }

    private func applyRotor(_ value: Int, rotor: Rotor, position: Int, ring: Int, forward: Bool) -> Int {
        let offset = (position - ring + 26) % 26
        var signal = (value + offset) % 26
        signal = forward ? rotor.forward[signal] : rotor.reverse[signal]
        return (signal - offset + 26) % 26
    }

    private static func makeRotor(name: String) -> Rotor {
        guard let data = rotorData[name] else {
            preconditionFailure("Invalid rotor name after validation: \(name)")
        }
        let forward = data.wiring.map(charToIndex)
        var reverse = Array(repeating: 0, count: 26)
        for (input, output) in forward.enumerated() {
            reverse[output] = input
        }

        var notchMask: UInt32 = 0
        for character in data.notch {
            notchMask |= 1 << UInt32(charToIndex(character))
        }
        return Rotor(forward: forward, reverse: reverse, notchMask: notchMask)
    }

    private static func letterIndex(_ byte: UInt8) -> Int? {
        switch byte {
        case UInt8(ascii: "A")...UInt8(ascii: "Z"):
            return Int(byte - UInt8(ascii: "A"))
        case UInt8(ascii: "a")...UInt8(ascii: "z"):
            return Int(byte - UInt8(ascii: "a"))
        default:
            return nil
        }
    }

    private static func lettersToIndices(_ value: String) -> [Int] {
        value.uppercased().map(charToIndex)
    }

    private static func charToIndex(_ character: Character) -> Int {
        guard let value = character.uppercased().first?.asciiValue,
              let base = Character("A").asciiValue else {
            return 0
        }
        return Int(value - base)
    }

    private static func indexToChar(_ index: Int) -> Character {
        let base: UInt8 = 65 // 'A'
        return Character(UnicodeScalar(base + UInt8(index % 26)))
    }
}

enum EnigmaSelfTest {
    static func run() -> Bool {
        let config = EnigmaConfiguration(
            mode: .m3,
            rotorNames: ["I", "II", "III"],
            reflector: "B",
            rings: "AAA",
            positions: "AAA",
            plugPairs: []
        )
        guard let machine = try? EnigmaMachine(configuration: config) else {
            return false
        }
        let result = machine.processMessage("AAAAA")
        return result == "BDZGO"
    }
}