import Foundation

final class Ascii94Machine {
    private struct Rotor {
        let forward: [Int]
        let reverse: [Int]
        let notchSet: Set<Int>
    }

    private var mode: EnigmaMode
    private var rotors: [Rotor] = []
    private var reflector: [Int] = []
    private var rings: [Int] = []
    private var positions: [Int] = []
    private var plugboard: [Int] = Array(0..<Ascii94Symbols.alphabetSize)

    init(configuration: EnigmaConfiguration) throws {
        let config = try EnigmaValidation.validateAscii94(configuration)
        mode = config.mode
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
        rotors = rotorNames.map { Self.makeRotor(name: $0) }

        let fallback = rotorNames.count == 4 ? "B-Thin" : "B"
        let reflectorName = Ascii94Catalog.reflectorWirings[reflectorKey] != nil ? reflectorKey : fallback
        guard let refData = Ascii94Catalog.reflectorWirings[reflectorName] else {
            preconditionFailure("Invalid reflector after validation/fallback: \(reflectorName)")
        }
        reflector = refData.compactMap { Ascii94Symbols.charToIndex($0) }

        self.rings = Self.symbolsToIndices(rings)
        self.positions = Self.symbolsToIndices(positions)
    }

    func setPlugboard(pairs: [String]) throws {
        try EnigmaValidation.validateAscii94PlugPairs(pairs)
        plugboard = Array(0..<Ascii94Symbols.alphabetSize)
        for pair in pairs {
            let symbols = pair.filter { Ascii94Symbols.isValidSymbol($0) }
            let chars = Array(symbols)
            let a = Ascii94Symbols.charToIndex(chars[0])!
            let b = Ascii94Symbols.charToIndex(chars[1])!
            plugboard[a] = b
            plugboard[b] = a
        }
    }

    func currentPositions() -> String {
        positions.map(Ascii94Symbols.indexToChar).map(String.init).joined()
    }

    func processMessage(_ text: String) -> String {
        guard !text.isEmpty else { return "" }
        var result = ""
        result.reserveCapacity(text.count)
        for character in text {
            guard Ascii94Symbols.isValidSymbol(character),
                  let index = Ascii94Symbols.charToIndex(character) else { continue }
            result.append(Ascii94Symbols.indexToChar(encryptSymbolIndex(index)))
        }
        return result
    }

    /// Stream dense-94 symbol bytes from disk through the machine into a ciphertext file.
    func processMessageFromSymbolFile(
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
                let character = Character(UnicodeScalar(byte))
                guard Ascii94Symbols.isValidSymbol(character),
                      let index = Ascii94Symbols.charToIndex(character),
                      let ascii = Ascii94Symbols.indexToChar(encryptSymbolIndex(index)).asciiValue else { continue }
                writeBuf.append(ascii)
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

    func processMessageInChunks(
        _ text: String,
        chunkSize: Int = 1_048_576,
        cancellation: OperationCancellation? = nil
    ) -> String {
        guard !text.isEmpty else { return "" }
        var result = ""
        result.reserveCapacity(text.count)
        var index = text.startIndex
        while index < text.endIndex {
            try? OperationCancel.check(cancellation)
            let end = text.index(index, offsetBy: chunkSize, limitedBy: text.endIndex) ?? text.endIndex
            appendProcessedSymbols(text[index..<end], to: &result)
            index = end
        }
        return result
    }

    private func encryptSymbolIndex(_ signal: Int) -> Int {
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

    private func appendProcessedSymbols(_ text: String.SubSequence, to result: inout String) {
        for character in text {
            guard Ascii94Symbols.isValidSymbol(character),
                  let index = Ascii94Symbols.charToIndex(character) else { continue }
            result.append(Ascii94Symbols.indexToChar(encryptSymbolIndex(index)))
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

        let stepMiddle = rotors[rightIndex].notchSet.contains(rightPosition)
        let stepLeft = middleIndex >= stepStart
            && rotors[middleIndex].notchSet.contains(middlePosition)

        positions[rightIndex] = (rightPosition + 1) % Ascii94Symbols.alphabetSize

        if stepMiddle, middleIndex >= stepStart {
            positions[middleIndex] = (middlePosition + 1) % Ascii94Symbols.alphabetSize
        }

        if stepMiddle && stepLeft, leftIndex >= stepStart {
            positions[leftIndex] = (positions[leftIndex] + 1) % Ascii94Symbols.alphabetSize
        } else if stepLeft && !stepMiddle, middleIndex >= stepStart, leftIndex >= stepStart {
            positions[leftIndex] = (positions[leftIndex] + 1) % Ascii94Symbols.alphabetSize
            positions[middleIndex] = (positions[middleIndex] + 1) % Ascii94Symbols.alphabetSize
        }
    }

    private func applyRotor(_ value: Int, rotor: Rotor, position: Int, ring: Int, forward: Bool) -> Int {
        let modulus = Ascii94Symbols.alphabetSize
        let offset = (position - ring + modulus) % modulus
        var signal = (value + offset) % modulus
        signal = forward ? rotor.forward[signal] : rotor.reverse[signal]
        return (signal - offset + modulus) % modulus
    }

    private static func makeRotor(name: String) -> Rotor {
        guard let wiring = Ascii94Catalog.rotorWirings[name] else {
            preconditionFailure("Invalid rotor name after validation: \(name)")
        }
        let forward = wiring.compactMap { Ascii94Symbols.charToIndex($0) }
        var reverse = Array(repeating: 0, count: Ascii94Symbols.alphabetSize)
        for (input, output) in forward.enumerated() {
            reverse[output] = input
        }

        var notchSet = Set<Int>()
        for character in Ascii94Catalog.rotorNotches[name] ?? "" {
            if let index = Ascii94Symbols.charToIndex(character) {
                notchSet.insert(index)
            }
        }
        return Rotor(forward: forward, reverse: reverse, notchSet: notchSet)
    }

    private static func symbolsToIndices(_ value: String) -> [Int] {
        value.compactMap { Ascii94Symbols.charToIndex($0) }
    }
}

enum Ascii94SelfTest {
    static func run() -> Bool {
        let config = EnigmaConfiguration.ascii94Default(mode: .m3)
        guard let machine = try? Ascii94Machine(configuration: config) else { return false }
        // Golden A94-M3-01
        return machine.processMessage("!\"#$%") == "1~CZa"
    }
}
